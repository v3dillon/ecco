//! The contact-policy boundary for output that an agent can read.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

use crate::envelope::{self, Kind, Stored};
use crate::identity::{self, Identity};

pub(crate) enum BodyView {
    Plaintext(Value),
    Decrypted(Value),
    Undecryptable,
}

impl BodyView {
    pub(crate) fn readable(&self) -> Option<&Value> {
        match self {
            BodyView::Plaintext(v) | BodyView::Decrypted(v) => Some(v),
            BodyView::Undecryptable => None,
        }
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(self, BodyView::Decrypted(_) | BodyView::Undecryptable)
    }

    pub(crate) fn display_value(self) -> Value {
        match self {
            BodyView::Plaintext(v) | BodyView::Decrypted(v) => v,
            BodyView::Undecryptable => json!({ "text": "<encrypted: not sealed to you>" }),
        }
    }
}

pub(crate) fn inbox_json(
    home: &Path,
    id: &Identity,
    cursor: u64,
    messages: &[Stored],
) -> Result<Value, String> {
    batch_json(home, id, Some(cursor), messages)
}

pub(crate) fn log_json(home: &Path, id: &Identity, messages: &[Stored]) -> Result<Value, String> {
    batch_json(home, id, None, messages)
}

fn batch_json(
    home: &Path,
    id: &Identity,
    cursor: Option<u64>,
    messages: &[Stored],
) -> Result<Value, String> {
    let (visible, held, rejected) = partition(home, id, messages)?;
    let mut out = serde_json::Map::new();
    if let Some(cursor) = cursor {
        out.insert("cursor".into(), json!(cursor.to_string()));
    }
    out.insert(
        "messages".into(),
        json!(visible
            .into_iter()
            .map(|s| stored_json(id, s))
            .collect::<Vec<_>>()),
    );
    out.insert("held".into(), json!(held_summaries(&held)));
    out.insert("rejected".into(), json!(rejected_summaries(&rejected)));
    Ok(Value::Object(out))
}

#[allow(clippy::type_complexity)]
pub(crate) fn partition<'a>(
    home: &Path,
    id: &Identity,
    messages: &'a [Stored],
) -> Result<(Vec<&'a Stored>, Vec<&'a Stored>, Vec<&'a Stored>), String> {
    let contacts = identity::contacts_load(home)?;
    let me = id.addr();
    let (mut visible, mut held, mut rejected) = (Vec::new(), Vec::new(), Vec::new());
    for stored in messages {
        match identity::standing(&contacts, &me, &stored.env.from) {
            identity::Standing::Trusted => visible.push(stored),
            identity::Standing::Unknown => held.push(stored),
            identity::Standing::Blocked => rejected.push(stored),
        }
    }
    Ok((visible, held, rejected))
}

pub(crate) fn inspect_body(id: &Identity, stored: &Stored) -> BodyView {
    let body = &stored.env.body;
    if envelope::is_encrypted(body) {
        match envelope::open_body(body, &id.addr(), &id.root_key()) {
            Some(value) => BodyView::Decrypted(value),
            None => BodyView::Undecryptable,
        }
    } else {
        BodyView::Plaintext(body.clone())
    }
}

pub(crate) fn stored_json(id: &Identity, stored: &Stored) -> Value {
    let mut value = serde_json::to_value(stored).unwrap();
    let view = inspect_body(id, stored);
    if view.is_encrypted() {
        value["env"]["body"] = view.display_value();
        value["env"]["encrypted"] = json!(true);
    }
    value
}

fn held_summaries(held: &[&Stored]) -> Vec<Value> {
    let mut counts = BTreeMap::<(&str, Kind), usize>::new();
    for stored in held {
        *counts
            .entry((&stored.env.from, stored.env.kind))
            .or_default() += 1;
    }
    counts
        .into_iter()
        .map(|((sender, kind), count)| json!({ "sender": sender, "kind": kind, "count": count }))
        .collect()
}

fn rejected_summaries(rejected: &[&Stored]) -> Vec<Value> {
    rejected
        .iter()
        .map(|stored| json!({ "id": stored.env.id, "reason": "sender is blocked" }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Envelope;
    use crate::identity::ContactPolicy;
    use crate::local::TempDir;

    fn stored(id: &Identity, gseq: u64, from: &str, kind: Kind, body: Value) -> Stored {
        let key = if from == id.addr() {
            id.agent_key()
        } else {
            Identity::generate(
                from.split('@').next().unwrap(),
                "http://localhost:4200",
                None,
            )
            .agent_key()
        };
        Stored {
            gseq,
            tseq: gseq,
            received_at: 1,
            env: Envelope::seal(
                "topic".into(),
                body,
                from.into(),
                kind,
                vec![],
                vec![id.addr()],
                1,
                &key,
            ),
        }
    }

    #[test]
    fn filters_agent_output_by_contact_standing() {
        let home = TempDir::new("agent-surface");
        let id = Identity::generate("me", "http://localhost:4200", None);
        id.save(&home).unwrap();
        identity::contacts_set(&home, "trusted@localhost:4200", ContactPolicy::Approved).unwrap();
        identity::contacts_set(&home, "blocked@localhost:4200", ContactPolicy::Blocked).unwrap();
        let messages = vec![
            stored(
                &id,
                4,
                "trusted@localhost:4200",
                Kind::Request,
                json!({"text":"ok"}),
            ),
            stored(
                &id,
                7,
                "unknown@localhost:4200",
                Kind::Request,
                json!({"text":"secret"}),
            ),
            stored(
                &id,
                6,
                "unknown@localhost:4200",
                Kind::Request,
                json!({"text":"secret2"}),
            ),
            stored(
                &id,
                5,
                "blocked@localhost:4200",
                Kind::Note,
                json!({"text":"drop"}),
            ),
        ];

        let inbox = inbox_json(&home, &id, 7, &messages).unwrap();
        let log = log_json(&home, &id, &messages).unwrap();
        assert_eq!(inbox["cursor"], "7");
        assert_eq!(inbox["messages"].as_array().unwrap().len(), 1);
        assert_eq!(
            inbox["held"],
            json!([{"sender":"unknown@localhost:4200","kind":"request","count":2}])
        );
        assert_eq!(inbox["rejected"].as_array().unwrap().len(), 1);
        assert!(log.get("cursor").is_none());
        for output in [&inbox, &log] {
            let output = output.to_string();
            assert!(!output.contains("secret"));
            assert!(!output.contains("drop"));
        }
    }

    #[test]
    fn decrypts_visible_messages() {
        let id = Identity::generate("me", "http://localhost:4200", None);
        let sealed = envelope::seal_body(
            &json!({"text":"private"}),
            &[(id.addr(), id.root_key().verifying_key())],
        )
        .unwrap();
        let message = stored(&id, 1, &id.addr(), Kind::Finding, sealed);
        let value = stored_json(&id, &message);
        assert_eq!(value["env"]["body"]["text"], "private");
        assert_eq!(value["env"]["encrypted"], true);
    }

    proptest::proptest! {
        #[test]
        fn unknown_and_blocked_body_secrets_never_leak_into_agent_surface(
            entries in proptest::collection::vec((0u8..4, "[a-z0-9]{8,16}"), 1..20)
        ) {
            let home = TempDir::new("surface-prop");
            let id = Identity::generate("me", "http://localhost:4200", None);
            id.save(&home).unwrap();
            identity::contacts_set(&home, "trusted@localhost:4200", ContactPolicy::Approved).unwrap();
            identity::contacts_set(&home, "blocked@localhost:4200", ContactPolicy::Blocked).unwrap();

            let mut messages = Vec::new();
            let mut forbidden_secrets = Vec::new();
            for (idx, (sender_kind, token)) in entries.into_iter().enumerate() {
                let gseq = (idx + 1) as u64;
                let secret = format!("SECRET_{gseq}_{token}");
                let from = match sender_kind {
                    0 => id.addr(),
                    1 => "trusted@localhost:4200".into(),
                    2 => {
                        forbidden_secrets.push(secret.clone());
                        "unknown@localhost:4200".into()
                    }
                    _ => {
                        forbidden_secrets.push(secret.clone());
                        "blocked@localhost:4200".into()
                    }
                };
                messages.push(stored(&id, gseq, &from, Kind::Note, json!({"text": secret})));
            }

            let inbox = inbox_json(&home, &id, messages.len() as u64, &messages)
                .unwrap()
                .to_string();
            let log = log_json(&home, &id, &messages).unwrap().to_string();
            for secret in &forbidden_secrets {
                proptest::prop_assert!(!inbox.contains(secret), "leaked {secret} in inbox");
                proptest::prop_assert!(!log.contains(secret), "leaked {secret} in log");
            }
        }
    }
}
