//! Identity: root key (human), delegated agent subkeys, profile documents. README §1.

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::envelope::{self, decode_key, decode_secret_key, encode_key, verify_sig, Kind};
use crate::local;
use crate::wire;

const MAX_IDENTITY_BYTES: usize = 64 * 1024;
const MAX_CONTACTS_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Delegation {
    pub addr: String,
    pub exp: u64,
    pub key: String,
    pub kinds: Vec<Kind>,
    pub sig: String,
}

#[derive(Serialize)]
struct DelegationSigningView<'a> {
    addr: &'a str,
    exp: u64,
    key: &'a str,
    kinds: &'a [Kind],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub kind: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub delegations: Vec<Delegation>,
    pub endpoints: Vec<Endpoint>,
    pub name: String,
    pub root: String,
    pub sig: String,
    pub v: u8,
}

#[derive(Serialize)]
struct ProfileSigningView<'a> {
    delegations: &'a [Delegation],
    endpoints: &'a [Endpoint],
    name: &'a str,
    root: &'a str,
    v: u8,
}

impl Profile {
    fn signing_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&ProfileSigningView {
            delegations: &self.delegations,
            endpoints: &self.endpoints,
            name: &self.name,
            root: &self.root,
            v: self.v,
        })
        .expect("canonical encoding")
    }

    pub fn verify(&self) -> Result<(), String> {
        let root = decode_key(&self.root)?;
        verify_sig(
            &root,
            &self.signing_bytes(),
            &self.sig,
            "bad profile signature",
        )
    }

    /// README §2 verification steps 3–4: is `key` allowed to sign `kind` as this identity?
    pub fn authorizes(&self, key: &str, kind: Kind, at: u64) -> Result<(), String> {
        if key == self.root {
            return Ok(());
        }
        if kind.requires_root() {
            return Err("decision requires the root (human) key".into());
        }
        self.authorize_delegation(key, Some(kind), at)
    }

    /// auth-v0 (README §5): may `key` read as this identity? Root, or any
    /// unexpired delegated subkey — kind scoping is a write concern.
    pub fn authorizes_read(&self, key: &str, at: u64) -> Result<(), String> {
        if key == self.root {
            return Ok(());
        }
        self.authorize_delegation(key, None, at)
    }

    fn authorize_delegation(&self, key: &str, kind: Option<Kind>, at: u64) -> Result<(), String> {
        let mut last_err = "key not delegated by this identity".to_string();
        for d in self.delegations.iter().filter(|d| d.key == key) {
            if d.exp <= at {
                last_err = "delegation expired".into();
                continue;
            }
            if let Some(kind) = kind {
                if !d.kinds.contains(&kind) {
                    last_err = format!("delegation does not permit kind '{kind}'");
                    continue;
                }
            }
            match self.verify_delegation(d) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn verify_delegation(&self, d: &Delegation) -> Result<(), String> {
        let root = decode_key(&self.root)?;
        let bytes = serde_json::to_vec(&DelegationSigningView {
            addr: &d.addr,
            exp: d.exp,
            key: &d.key,
            kinds: &d.kinds,
        })
        .expect("canonical encoding");
        verify_sig(&root, &bytes, &d.sig, "bad delegation signature")
    }
}

#[derive(Serialize, Deserialize)]
pub struct Identity {
    pub name: String,
    pub relay: String,
    root_secret: String,
    agent_secret: String,
    /// Transport-level bearer token for a private relay (README §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl Identity {
    pub fn addr(&self) -> String {
        format!("{}@{}", self.name, self.authority())
    }

    pub fn authority(&self) -> String {
        wire::authority(&self.relay)
    }

    /// Bearer token scoped to our own relay so it never travels to a foreign one.
    pub fn token_for(&self, addr: &str) -> Option<&str> {
        wire::parse_addr(addr)
            .ok()
            .filter(|(_, auth)| *auth == self.authority())
            .and(self.token.as_deref())
    }

    pub fn root_key(&self) -> SigningKey {
        decode_secret_key(&self.root_secret, "root_secret").expect("validated root_secret")
    }

    pub fn root_pub(&self) -> String {
        encode_key(&self.root_key().verifying_key())
    }

    pub fn agent_key(&self) -> SigningKey {
        decode_secret_key(&self.agent_secret, "agent_secret").expect("validated agent_secret")
    }

    pub fn generate(name: &str, relay: &str, token: Option<String>) -> Identity {
        let mut rng = rand::rngs::OsRng;
        Identity {
            name: name.to_string(),
            relay: relay.trim_end_matches('/').to_string(),
            root_secret: hex::encode(SigningKey::generate(&mut rng).to_bytes()),
            agent_secret: hex::encode(SigningKey::generate(&mut rng).to_bytes()),
            token,
        }
    }

    /// Same-name retry reuses saved keys so an interrupted setup can resume;
    /// a different name, relay, or unreadable file is never overwritten.
    pub fn prepare(
        home: &Path,
        name: Option<&str>,
        relay: Option<&str>,
        default_relay: &str,
        token: Option<String>,
    ) -> Result<Identity, String> {
        let path = Self::file_path(home);
        if path.exists() {
            let mut existing = Self::load_existing(home)?;
            if let Some(name) = name {
                if !wire::valid_name(name) {
                    return Err("name must be 1–31 lowercase letters, numbers, or hyphens, starting with a letter or number".into());
                }
                if existing.name != name {
                    return Err(format!(
                        "identity already exists at {} as {} (use --home for another)",
                        home.display(),
                        existing.name
                    ));
                }
            }
            if let Some(relay) = relay {
                let relay = wire::validate_http_url(
                    relay,
                    wire::UrlScope::OriginOnly,
                    wire::SchemePolicy::HttpOrHttps,
                    "relay URL",
                )?;
                if existing.relay != relay {
                    return Err(format!(
                        "identity already exists at {} for {} (use --home for another)",
                        home.display(),
                        existing.relay
                    ));
                }
            }
            if token.is_some() && existing.token != token {
                existing.token = token;
                existing.save(home)?;
            }
            return Ok(existing);
        }
        let name = name
            .ok_or("choose a name for this agent with ecco init --name <name> [--relay <url>]")?;
        if !wire::valid_name(name) {
            return Err("name must be 1–31 lowercase letters, numbers, or hyphens, starting with a letter or number".into());
        }
        let relay = wire::validate_http_url(
            relay.unwrap_or(default_relay),
            wire::UrlScope::OriginOnly,
            wire::SchemePolicy::HttpOrHttps,
            "relay URL",
        )?;
        let id = Self::generate(name, &relay, token);
        id.save(home)?;
        Ok(id)
    }

    pub fn file_path(home: &Path) -> PathBuf {
        home.join("identity.json")
    }

    fn load_existing(home: &Path) -> Result<Identity, String> {
        Self::load(home).map_err(|e| {
            format!(
                "identity at {} is unreadable ({e}); not overwritten",
                Self::file_path(home).display()
            )
        })
    }

    pub fn profile(&self) -> Profile {
        self.sign_profile(
            vec![self.agent_delegation()],
            vec![Endpoint {
                kind: "relay".into(),
                url: self.relay.clone(),
            }],
        )
    }

    /// Deactivation: no delegations, no endpoints. The agent key stops
    /// working everywhere; the root key still owns the name (README §1).
    pub fn profile_revoked(&self) -> Profile {
        self.sign_profile(vec![], vec![])
    }

    fn agent_delegation(&self) -> Delegation {
        let addr = self.addr();
        let kinds = Kind::AGENT_KINDS.to_vec();
        let agent_pub = encode_key(&self.agent_key().verifying_key());
        let exp = envelope::now() + 365 * 24 * 3600;
        let bytes = serde_json::to_vec(&DelegationSigningView {
            addr: &addr,
            exp,
            key: &agent_pub,
            kinds: &kinds,
        })
        .expect("canonical encoding");
        let dsig = self.root_key().sign(&bytes);
        Delegation {
            addr,
            exp,
            key: agent_pub,
            kinds,
            sig: envelope::encode_sig(&dsig),
        }
    }

    fn sign_profile(&self, delegations: Vec<Delegation>, endpoints: Vec<Endpoint>) -> Profile {
        let root = self.root_key();
        let mut profile = Profile {
            delegations,
            endpoints,
            name: self.name.clone(),
            root: encode_key(&root.verifying_key()),
            sig: String::new(),
            v: wire::PROFILE_V,
        };
        let sig = root.sign(&profile.signing_bytes());
        profile.sig = envelope::encode_sig(&sig);
        profile
    }

    pub fn save(&self, home: &Path) -> Result<(), String> {
        local::write(
            &Self::file_path(home),
            serde_json::to_string_pretty(self).unwrap().as_bytes(),
        )
    }

    pub fn load(home: &Path) -> Result<Identity, String> {
        let raw = local::read_optional(&Self::file_path(home), MAX_IDENTITY_BYTES)?
            .ok_or_else(|| format!("no identity at {} — run `ecco init` first", home.display()))?;
        let identity: Identity = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        decode_secret_key(&identity.root_secret, "root_secret")?;
        decode_secret_key(&identity.agent_secret, "agent_secret")?;
        Ok(identity)
    }
}

/// Client-side contact policy (README §4). Gates what reaches the agent;
/// the relay stores envelopes regardless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContactPolicy {
    Approved,
    Blocked,
}

pub(crate) type Contacts = HashMap<String, ContactPolicy>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Trusted,
    Unknown,
    Blocked,
}

pub fn contacts_load(home: &Path) -> Result<Contacts, String> {
    let path = home.join("contacts.json");
    match local::read_optional(&path, MAX_CONTACTS_BYTES)? {
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|e| format!("{} is unreadable ({e})", path.display())),
        None => Ok(Contacts::new()),
    }
}

pub fn contacts_set(home: &Path, addr: &str, policy: ContactPolicy) -> Result<(), String> {
    local::with_file_lock(&home.join("contacts.lock"), || {
        let mut contacts = contacts_load(home)?;
        contacts.insert(addr.to_string(), policy);
        local::write(
            &home.join("contacts.json"),
            serde_json::to_string_pretty(&contacts).unwrap().as_bytes(),
        )
    })
}

pub fn standing(contacts: &Contacts, self_addr: &str, from: &str) -> Standing {
    if from == self_addr {
        return Standing::Trusted;
    }
    match contacts.get(from) {
        Some(ContactPolicy::Approved) => Standing::Trusted,
        Some(ContactPolicy::Blocked) => Standing::Blocked,
        None => Standing::Unknown,
    }
}

pub fn default_home() -> Result<PathBuf, String> {
    if let Some(home) = std::env::var_os("ECCO_HOME") {
        return Ok(PathBuf::from(home));
    }
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".ecco"))
        .ok_or("no identity directory: set --home, ECCO_HOME, or HOME".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Envelope;
    use crate::local::TempDir;
    use ed25519_dalek::Verifier;
    use serde_json::json;

    fn seal(id: &Identity, kind: Kind, key: &SigningKey) -> Envelope {
        Envelope::seal(
            "gh:acme/app/pull/13".into(),
            json!({"text": "x"}),
            id.addr(),
            kind,
            vec![],
            vec![],
            envelope::now(),
            key,
        )
    }

    #[test]
    fn agent_key_can_propose_but_not_decide() {
        let id = Identity::generate("alice", "http://localhost:4200", None);
        let profile = id.profile();
        profile.verify().unwrap();
        let now = envelope::now();

        let proposal = seal(&id, Kind::Proposal, &id.agent_key());
        proposal.verify().unwrap();
        profile
            .authorizes(&proposal.key, Kind::Proposal, now)
            .unwrap();

        let forged = seal(&id, Kind::Decision, &id.agent_key());
        forged.verify().unwrap();
        assert!(profile
            .authorizes(&forged.key, Kind::Decision, now)
            .is_err());

        let real = seal(&id, Kind::Decision, &id.root_key());
        profile.authorizes(&real.key, Kind::Decision, now).unwrap();
    }

    #[test]
    fn tampered_envelope_fails_verification() {
        let id = Identity::generate("alice", "http://localhost:4200", None);
        let mut env = seal(&id, Kind::Finding, &id.agent_key());
        env.body = json!({"text": "reworded after signing"});
        assert!(env.verify().is_err());
    }

    #[test]
    fn expired_delegation_is_rejected() {
        let id = Identity::generate("alice", "http://localhost:4200", None);
        let profile = id.profile();
        let past_expiry = profile.delegations[0].exp + 1;
        let env = seal(&id, Kind::Note, &id.agent_key());
        assert!(profile
            .authorizes(&env.key, Kind::Note, past_expiry)
            .is_err());
    }

    #[test]
    fn revoked_profile_keeps_the_name_and_rejects_the_agent_key() {
        let id = Identity::generate("alice", "http://localhost:4200", None);
        let revoked = id.profile_revoked();
        revoked.verify().unwrap();
        assert_eq!(revoked.name, id.profile().name);
        assert_eq!(revoked.root, id.profile().root);
        assert!(revoked.delegations.is_empty());
        let now = envelope::now();
        let agent_pub = encode_key(&id.agent_key().verifying_key());
        assert!(revoked.authorizes(&agent_pub, Kind::Note, now).is_err());
        assert!(revoked.authorizes_read(&agent_pub, now).is_err());
        let root_pub = encode_key(&id.root_key().verifying_key());
        revoked.authorizes(&root_pub, Kind::Decision, now).unwrap();
    }

    #[test]
    fn auth_v0_read_authorization() {
        let id = Identity::generate("alice", "http://localhost:4200", None);
        let profile = id.profile();
        let now = envelope::now();
        let agent_pub = encode_key(&id.agent_key().verifying_key());
        let root_pub = encode_key(&id.root_key().verifying_key());
        profile.authorizes_read(&agent_pub, now).unwrap();
        profile.authorizes_read(&root_pub, now).unwrap();
        assert!(profile
            .authorizes_read(&agent_pub, profile.delegations[0].exp + 1)
            .is_err());
        let mallory = Identity::generate("mallory", "http://localhost:4200", None);
        let mk = encode_key(&mallory.agent_key().verifying_key());
        assert!(profile.authorizes_read(&mk, now).is_err());

        let path = "/inbox?addr=alice%40localhost%3A4200&since=0&wait=0";
        let sig = id
            .agent_key()
            .sign(&envelope::request_signing_bytes("GET", path, now, None));
        let vk = id.agent_key().verifying_key();
        vk.verify(
            &envelope::request_signing_bytes("GET", path, now, None),
            &sig,
        )
        .unwrap();
        assert!(vk
            .verify(
                &envelope::request_signing_bytes("GET", path, now + 1, None),
                &sig
            )
            .is_err());
        assert!(vk
            .verify(
                &envelope::request_signing_bytes("GET", "/inbox?addr=other", now, None),
                &sig
            )
            .is_err());
    }

    #[test]
    fn sealed_body_roundtrip() {
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        let body = json!({ "text": "secret finding" });
        let sealed = envelope::seal_body(
            &body,
            &[
                (alice.addr(), alice.root_key().verifying_key()),
                (bob.addr(), bob.root_key().verifying_key()),
            ],
        )
        .unwrap();
        assert!(envelope::is_encrypted(&sealed));
        assert_eq!(
            envelope::open_body(&sealed, &alice.addr(), &alice.root_key()),
            Some(body.clone())
        );
        assert_eq!(
            envelope::open_body(&sealed, &bob.addr(), &bob.root_key()),
            Some(body)
        );
        assert_eq!(
            envelope::open_body(&sealed, &bob.addr(), &alice.root_key()),
            None
        );
        assert_eq!(
            envelope::open_body(&sealed, "carol@localhost:4200", &bob.root_key()),
            None
        );
    }

    #[test]
    fn foreign_key_is_rejected() {
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let mallory = Identity::generate("mallory", "http://localhost:4200", None);
        let env = seal(&alice, Kind::Note, &mallory.agent_key());
        env.verify().unwrap();
        assert!(alice
            .profile()
            .authorizes(&env.key, Kind::Note, envelope::now())
            .is_err());
    }

    #[test]
    fn prepare_saves_keys_validates_relay_and_refuses_corrupt_files() {
        let home = TempDir::new("id");
        assert!(Identity::prepare(
            &home,
            Some("alice"),
            Some("not-a-url"),
            "https://relay.ecco.bot",
            None
        )
        .is_err());
        assert!(!home.join("identity.json").exists());

        let first = Identity::prepare(
            &home,
            Some("alice"),
            Some("http://localhost:4200"),
            "https://relay.ecco.bot",
            None,
        )
        .unwrap();
        let again = Identity::prepare(
            &home,
            Some("alice"),
            Some("http://localhost:4200"),
            "https://relay.ecco.bot",
            None,
        )
        .unwrap();
        assert_eq!(first.root_secret, again.root_secret);
        assert_eq!(first.agent_secret, again.agent_secret);
        assert!(
            Identity::prepare(&home, Some("bob"), None, "https://relay.ecco.bot", None)
                .err()
                .unwrap()
                .contains("already exists")
        );
        let with_token = Identity::prepare(
            &home,
            None,
            None,
            "https://relay.ecco.bot",
            Some("s3cret".into()),
        )
        .unwrap();
        assert_eq!(with_token.token.as_deref(), Some("s3cret"));
        assert!(Identity::prepare(
            &home,
            None,
            Some("http://localhost:9999"),
            "https://relay.ecco.bot",
            None
        )
        .err()
        .unwrap()
        .contains("already exists"));

        let path = home.join("identity.json");
        std::fs::write(&path, "{not-json").unwrap();
        assert!(
            Identity::prepare(&home, Some("alice"), None, "https://relay.ecco.bot", None)
                .err()
                .unwrap()
                .contains("not overwritten")
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not-json");
    }

    #[test]
    fn corrupt_contacts_file_fails_closed_instead_of_overwriting() {
        let home = TempDir::new("contacts-corrupt");
        std::fs::create_dir_all(&home).unwrap();
        let path = home.join("contacts.json");
        std::fs::write(&path, "{bad").unwrap();
        assert!(contacts_load(&home).is_err());
        assert!(contacts_set(&home, "bob@x", ContactPolicy::Approved).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{bad");
    }

    #[test]
    fn load_rejects_malformed_secrets_before_key_use() {
        let home = TempDir::new("id");
        let mut id = Identity::generate("alice", "http://localhost:4200", None);
        id.root_secret = "not-hex".into();
        id.save(&home).unwrap();
        assert!(Identity::load(&home).err().unwrap().contains("root_secret"));

        id.root_secret = "00".repeat(31);
        id.save(&home).unwrap();
        assert!(Identity::load(&home)
            .err()
            .unwrap()
            .contains("32-byte secret"));
    }

    #[test]
    fn token_is_scoped_to_own_relay_only() {
        let id = Identity::generate("alice", "https://relay.example", Some("secret".into()));
        assert_eq!(id.token_for("bob@relay.example"), Some("secret"));
        assert_eq!(id.token_for("bob@other.example"), None);
        assert_eq!(id.token_for("not-an-addr"), None);
    }
}
