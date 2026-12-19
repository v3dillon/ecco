//! Local agent session operations: sending, idempotency, cursor, proposals, and status.

use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

use crate::agent_surface;
use crate::client;
use crate::envelope::{self, Envelope, Kind, Receipt, Stored};
use crate::identity::{self, ContactPolicy, Identity};
use crate::local;
use crate::outbox;
use crate::wire;

pub const DEFAULT_RELAY: &str = "https://relay.ecco.bot";
const CAPABILITIES: &[&str] = &[wire::DURABLE_CORRELATED_SEND, wire::DURABLE_KEYED_SEND];

#[derive(Debug, Clone, Serialize)]
pub struct SendRequest {
    pub about: String,
    pub kind: Kind,
    pub body: Value,
    pub to: Vec<String>,
    pub encrypt: bool,
    /// Caller's stable local id for this message; never goes on the wire.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Durability {
    Ephemeral,
    Correlated,
    Keyed,
}

impl SendRequest {
    fn durability(&self) -> Durability {
        if self.key.is_some() {
            Durability::Keyed
        } else if self.body["in_reply_to"].is_string() {
            Durability::Correlated
        } else {
            Durability::Ephemeral
        }
    }

    fn idempotency_key(&self, from: &str) -> Option<String> {
        let schema = match self.durability() {
            Durability::Keyed => wire::DURABLE_KEYED_SEND,
            Durability::Correlated => wire::DURABLE_CORRELATED_SEND,
            Durability::Ephemeral => return None,
        };
        let operation = serde_json::to_vec(&json!({
            "schema": schema,
            "from": from,
            "send": self,
        }))
        .expect("send request is serializable");
        Some(blake3::hash(&operation).to_hex().to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
}

impl Decision {
    const fn field(self) -> &'static str {
        match self {
            Decision::Approve => "approves",
            Decision::Reject => "rejects",
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum IdentityStatus {
    Missing,
    Invalid,
    Ready { address: String, relay: String },
}

#[derive(Serialize)]
pub struct LocalStatus {
    pub schema: &'static str,
    pub capabilities: &'static [&'static str],
    pub ready: bool,
    pub identity: IdentityStatus,
}

/// Build, sign (agent key — or root key for decisions), reserve if durable,
/// and submit an envelope. Sending to an address implies trusting it (README §4)
/// unless blocked. With `encrypt`, resolution failure is an error — never falls
/// back to plaintext.
pub fn send(home: &Path, id: &Identity, input: SendRequest) -> Result<(Envelope, Receipt), String> {
    let now = envelope::now();
    let env = prepare_envelope_with(home, id, input, now, |input, now| {
        build_envelope(home, id, input, now)
    })?;
    let receipt = client::send(id, &env)?;
    Ok((env, receipt))
}

fn prepare_envelope_with<F>(
    home: &Path,
    id: &Identity,
    input: SendRequest,
    now: u64,
    build: F,
) -> Result<Envelope, String>
where
    F: FnOnce(SendRequest, u64) -> Result<Envelope, String>,
{
    match input.idempotency_key(&id.addr()) {
        Some(key) => outbox::reserve(home, &key, now, || build(input, now)),
        None => build(input, now),
    }
}

fn build_envelope(
    home: &Path,
    id: &Identity,
    input: SendRequest,
    now: u64,
) -> Result<Envelope, String> {
    let SendRequest {
        about,
        kind,
        body,
        to,
        encrypt,
        key: _,
    } = input;
    let contacts = identity::contacts_load(home)?;
    for addr in &to {
        if identity::standing(&contacts, &id.addr(), addr) == identity::Standing::Unknown {
            identity::contacts_set(home, addr, ContactPolicy::Approved)?;
        }
    }
    let body = if encrypt {
        if kind.requires_root() {
            return Err("decisions stay plaintext — they are the audit layer (README §6)".into());
        }
        let mut recipients = vec![(id.addr(), id.root_key().verifying_key())];
        for addr in &to {
            if *addr == id.addr() {
                continue;
            }
            let profile = client::resolve(addr, Some(id))?;
            recipients.push((addr.clone(), envelope::decode_key(&profile.root)?));
        }
        envelope::seal_body(&body, &recipients)?
    } else {
        body
    };
    // An unreadable thread (auth-v0 non-participant) yields empty prev. The
    // relay then refuses the post unless the anchor is still empty (README §5).
    let prev = client::thread(id, &about)
        .unwrap_or_default()
        .iter()
        .max_by_key(|s| s.tseq)
        .map(|s| vec![s.env.id.clone()])
        .unwrap_or_default();
    let signing_key = if kind.requires_root() {
        id.root_key()
    } else {
        id.agent_key()
    };
    Ok(Envelope::seal(
        about,
        body,
        id.addr(),
        kind,
        prev,
        to,
        now,
        &signing_key,
    ))
}

pub fn message_body(text: String, in_reply_to: Option<String>) -> Value {
    match in_reply_to {
        Some(id) => json!({ "text": text, "in_reply_to": id }),
        None => json!({ "text": text }),
    }
}

pub fn dm_thread(own: &str, to: &[String]) -> String {
    let mut addrs: Vec<&str> = to.iter().map(String::as_str).collect();
    addrs.push(own);
    addrs.sort();
    addrs.dedup();
    format!("dm:{}", addrs.join(","))
}

pub fn load_cursor(home: &Path) -> Result<u64, String> {
    let path = home.join("cursor");
    match local::read_optional(&path, 64)? {
        Some(raw) => raw
            .trim()
            .parse()
            .map_err(|_| format!("{} is not a valid cursor", path.display())),
        None => Ok(0),
    }
}

pub fn save_cursor(home: &Path, cursor: u64) -> Result<(), String> {
    local::with_file_lock(&home.join("cursor.lock"), || {
        let current = load_cursor(home)?;
        let next = current.max(cursor);
        local::write(&home.join("cursor"), next.to_string().as_bytes())
    })
}

pub fn local_status(home: &Path) -> LocalStatus {
    let identity = if !Identity::file_path(home).exists() {
        IdentityStatus::Missing
    } else {
        match Identity::load(home) {
            Ok(id) => IdentityStatus::Ready {
                address: id.addr(),
                relay: id.relay,
            },
            Err(_) => IdentityStatus::Invalid,
        }
    };
    LocalStatus {
        schema: wire::STATUS,
        capabilities: CAPABILITIES,
        ready: matches!(identity, IdentityStatus::Ready { .. }),
        identity,
    }
}

pub fn pending_proposals(home: &Path, id: &Identity) -> Result<Vec<Stored>, String> {
    let (msgs, _) = client::inbox(id, 0, 0)?;
    let (visible, _, _) = agent_surface::partition(home, id, &msgs)?;
    let mut threads: HashMap<String, Vec<Stored>> = HashMap::new();
    let mut pending = Vec::new();
    for s in visible.into_iter().filter(|s| s.env.kind == Kind::Proposal) {
        let thread = match threads.entry(s.env.about.clone()) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(client::thread(id, &s.env.about)?)
            }
        };
        let decided = thread.iter().any(|t| {
            t.env.kind == Kind::Decision
                && t.env
                    .body
                    .get(Decision::Approve.field())
                    .or_else(|| t.env.body.get(Decision::Reject.field()))
                    .and_then(Value::as_str)
                    == Some(s.env.id.as_str())
        });
        if !decided {
            pending.push(s.clone());
        }
    }
    Ok(pending)
}

pub fn decide(home: &Path, target: &str, decision: Decision) -> Result<Receipt, String> {
    let id = Identity::load(home)?;
    let proposal = pending_proposals(home, &id)?
        .into_iter()
        .find(|s| s.env.id == target || s.env.id.trim_start_matches("b3:").starts_with(target))
        .ok_or_else(|| format!("no pending proposal matching '{target}'"))?;
    let verb = decision.field();
    let mut body = serde_json::Map::new();
    body.insert(verb.into(), json!(proposal.env.id));
    body.insert(
        "text".into(),
        json!(format!("{verb} {}", short_id(&proposal.env.id))),
    );
    let (_, receipt) = send(
        home,
        &id,
        SendRequest {
            about: proposal.env.about,
            kind: Kind::Decision,
            body: Value::Object(body),
            to: vec![proposal.env.from],
            encrypt: false,
            key: None,
        },
    )?;
    Ok(receipt)
}

pub fn short_id(id: &str) -> String {
    id.trim_start_matches("b3:").chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::TempDir;

    fn seal_local(id: &Identity, input: SendRequest, ts: u64) -> Result<Envelope, String> {
        Ok(Envelope::seal(
            input.about,
            input.body,
            id.addr(),
            input.kind,
            vec![],
            input.to,
            ts,
            &id.agent_key(),
        ))
    }

    #[test]
    fn status_is_local_and_redacts_secrets() {
        let home = TempDir::new("status");
        let missing = serde_json::to_value(local_status(&home)).unwrap();
        assert_eq!(missing["ready"], false);
        assert_eq!(missing["identity"]["state"], "missing");

        let id = Identity::generate(
            "alice",
            "https://relay.example",
            Some("do-not-print".into()),
        );
        id.save(&home).unwrap();
        let ready = serde_json::to_value(local_status(&home)).unwrap();
        assert_eq!(ready["ready"], true);
        assert_eq!(ready["identity"]["address"], "alice@relay.example");
        let output = ready.to_string();
        assert!(!output.contains("do-not-print"));
        assert!(!output.contains(&hex::encode(id.root_key().to_bytes())));
        assert!(!output.contains(&hex::encode(id.agent_key().to_bytes())));

        std::fs::write(Identity::file_path(&home), "{bad").unwrap();
        let invalid = serde_json::to_value(local_status(&home)).unwrap();
        assert_eq!(invalid["ready"], false);
        assert_eq!(invalid["identity"]["state"], "invalid");
    }

    #[test]
    fn correlated_and_keyed_sends_reuse_the_reserved_envelope_across_timestamps() {
        let home = TempDir::new("durable-send");
        let id = Identity::generate("alice", "https://relay.example", None);

        let correlated = |text: &str| SendRequest {
            about: "topic".into(),
            kind: Kind::Finding,
            body: message_body(text.into(), Some("b3:request".into())),
            to: vec!["bob@relay.example".into()],
            encrypt: false,
            key: None,
        };
        let first = prepare_envelope_with(&home, &id, correlated("done"), 100, |i, ts| {
            seal_local(&id, i, ts)
        })
        .unwrap();
        let retry = prepare_envelope_with(&home, &id, correlated("done"), 105, |i, ts| {
            seal_local(&id, i, ts)
        })
        .unwrap();
        let changed = prepare_envelope_with(&home, &id, correlated("changed"), 105, |i, ts| {
            seal_local(&id, i, ts)
        })
        .unwrap();
        assert_eq!(first.id, retry.id);
        assert_eq!(retry.ts, 100);
        assert_ne!(first.id, changed.id);

        let keyed = |key: &str, text: &str| SendRequest {
            about: "topic".into(),
            kind: Kind::Note,
            body: message_body(text.into(), None),
            to: vec![],
            encrypt: false,
            key: Some(key.into()),
        };
        let k1 = prepare_envelope_with(&home, &id, keyed("line-1", "ok"), 200, |i, ts| {
            seal_local(&id, i, ts)
        })
        .unwrap();
        let k1_retry = prepare_envelope_with(&home, &id, keyed("line-1", "ok"), 205, |i, ts| {
            seal_local(&id, i, ts)
        })
        .unwrap();
        let k2 = prepare_envelope_with(&home, &id, keyed("line-2", "ok"), 205, |i, ts| {
            seal_local(&id, i, ts)
        })
        .unwrap();
        let k1_changed =
            prepare_envelope_with(&home, &id, keyed("line-1", "edited"), 205, |i, ts| {
                seal_local(&id, i, ts)
            })
            .unwrap();
        assert_eq!(k1.id, k1_retry.id);
        assert_eq!(k1_retry.ts, 200);
        assert_ne!(k1.id, k2.id);
        assert_ne!(k1.id, k1_changed.id);

        let ephemeral = || SendRequest {
            about: "topic".into(),
            kind: Kind::Note,
            body: message_body("plain".into(), None),
            to: vec![],
            encrypt: false,
            key: None,
        };
        let e1 =
            prepare_envelope_with(&home, &id, ephemeral(), 300, |i, ts| seal_local(&id, i, ts))
                .unwrap();
        let e2 =
            prepare_envelope_with(&home, &id, ephemeral(), 305, |i, ts| seal_local(&id, i, ts))
                .unwrap();
        assert_ne!(e1.id, e2.id);
    }
}
