//! The envelope, stored wrapper, receipt, and shared crypto primitives. README §2–§6.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Note,
    Claim,
    Release,
    Request,
    Finding,
    Proposal,
    Decision,
}

impl Kind {
    /// Kinds an agent subkey may sign. Everything except `Decision`.
    pub const AGENT_KINDS: &[Kind] = &[
        Kind::Note,
        Kind::Claim,
        Kind::Release,
        Kind::Request,
        Kind::Finding,
        Kind::Proposal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Note => "note",
            Kind::Claim => "claim",
            Kind::Release => "release",
            Kind::Request => "request",
            Kind::Finding => "finding",
            Kind::Proposal => "proposal",
            Kind::Decision => "decision",
        }
    }

    /// Protocol §2 rule 4: only the human root key may sign decisions.
    pub const fn requires_root(self) -> bool {
        matches!(self, Kind::Decision)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Kind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "note" => Ok(Kind::Note),
            "claim" => Ok(Kind::Claim),
            "release" => Ok(Kind::Release),
            "request" => Ok(Kind::Request),
            "finding" => Ok(Kind::Finding),
            "proposal" => Ok(Kind::Proposal),
            "decision" => Ok(Kind::Decision),
            _ => Err(format!("unknown kind '{s}'")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub id: String,
    pub about: String,
    pub body: Value,
    pub from: String,
    pub key: String,
    pub kind: Kind,
    pub prev: Vec<String>,
    pub sig: String,
    pub to: Vec<String>,
    pub ts: u64,
    pub v: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    pub gseq: u64,
    pub tseq: u64,
    pub received_at: u64,
    pub env: Envelope,
}

/// A relay's signed acknowledgement of one accepted envelope (README §5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Receipt {
    pub gseq: u64,
    pub id: String,
    pub received_at: u64,
    pub relay: String,
    pub sig: String,
    pub tseq: u64,
}

// Canonical views: serde_json emits struct fields in declaration order, and these
// are declared alphabetically, satisfying README §3.
#[derive(Serialize)]
struct SigningView<'a> {
    about: &'a str,
    body: &'a Value,
    from: &'a str,
    key: &'a str,
    kind: Kind,
    prev: &'a [String],
    to: &'a [String],
    ts: u64,
    v: u8,
}

#[derive(Serialize)]
struct IdView<'a> {
    about: &'a str,
    body: &'a Value,
    from: &'a str,
    key: &'a str,
    kind: Kind,
    prev: &'a [String],
    sig: &'a str,
    to: &'a [String],
    ts: u64,
    v: u8,
}

#[derive(Serialize)]
struct ReceiptSigningView<'a> {
    gseq: u64,
    id: &'a str,
    received_at: u64,
    relay: &'a str,
    tseq: u64,
}

impl Envelope {
    fn signing_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&SigningView {
            about: &self.about,
            body: &self.body,
            from: &self.from,
            key: &self.key,
            kind: self.kind,
            prev: &self.prev,
            to: &self.to,
            ts: self.ts,
            v: self.v,
        })
        .expect("canonical encoding")
    }

    fn computed_id(&self) -> String {
        let bytes = serde_json::to_vec(&IdView {
            about: &self.about,
            body: &self.body,
            from: &self.from,
            key: &self.key,
            kind: self.kind,
            prev: &self.prev,
            sig: &self.sig,
            to: &self.to,
            ts: self.ts,
            v: self.v,
        })
        .expect("canonical encoding");
        digest(&bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        about: String,
        body: Value,
        from: String,
        kind: Kind,
        prev: Vec<String>,
        to: Vec<String>,
        ts: u64,
        signing_key: &SigningKey,
    ) -> Envelope {
        let mut env = Envelope {
            id: String::new(),
            about,
            body,
            from,
            key: encode_key(&signing_key.verifying_key()),
            kind,
            prev,
            sig: String::new(),
            to,
            ts,
            v: crate::wire::ENVELOPE_V,
        };
        let sig: Signature = signing_key.sign(&env.signing_bytes());
        env.sig = encode_sig(&sig);
        env.id = env.computed_id();
        env
    }

    /// Structural verification: version, id, and signature (README §2 steps 1–2).
    /// Delegation rules (steps 3–4) need a Profile and live in identity.rs.
    pub fn verify(&self) -> Result<(), String> {
        if self.v != crate::wire::ENVELOPE_V {
            return Err(format!("unsupported envelope version {}", self.v));
        }
        if self.about.is_empty() {
            return Err("empty about".into());
        }
        if self.computed_id() != self.id {
            return Err("id does not match content".into());
        }
        let key = decode_key(&self.key)?;
        verify_sig(&key, &self.signing_bytes(), &self.sig, "bad signature")
    }
}

impl Receipt {
    fn signing_bytes(gseq: u64, id: &str, received_at: u64, relay: &str, tseq: u64) -> Vec<u8> {
        serde_json::to_vec(&ReceiptSigningView {
            gseq,
            id,
            received_at,
            relay,
            tseq,
        })
        .expect("canonical receipt encoding")
    }

    pub fn sign(stored: &Stored, key: &SigningKey) -> Receipt {
        let relay = encode_key(&key.verifying_key());
        let bytes = Self::signing_bytes(
            stored.gseq,
            &stored.env.id,
            stored.received_at,
            &relay,
            stored.tseq,
        );
        let sig = encode_sig(&key.sign(&bytes));
        Receipt {
            gseq: stored.gseq,
            id: stored.env.id.clone(),
            received_at: stored.received_at,
            relay,
            sig,
            tseq: stored.tseq,
        }
    }

    pub fn verify(&self, env: &Envelope) -> Result<(), String> {
        if self.id != env.id {
            return Err("receipt does not identify the sent envelope".into());
        }
        let key = decode_key(&self.relay)?;
        let bytes = Self::signing_bytes(
            self.gseq,
            &self.id,
            self.received_at,
            &self.relay,
            self.tseq,
        );
        verify_sig(&key, &bytes, &self.sig, "bad receipt signature")
    }
}

pub fn encode_key(key: &VerifyingKey) -> String {
    format!("ed25519:{}", hex::encode(key.to_bytes()))
}

pub fn encode_sig(sig: &Signature) -> String {
    format!("ed25519:{}", hex::encode(sig.to_bytes()))
}

pub fn decode_key(s: &str) -> Result<VerifyingKey, String> {
    let bytes: [u8; 32] = decode_prefixed(s, "ed25519:")?
        .try_into()
        .map_err(|_| "bad key length".to_string())?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid key".into())
}

fn decode_sig(s: &str) -> Result<Signature, String> {
    let bytes: [u8; 64] = decode_prefixed(s, "ed25519:")?
        .try_into()
        .map_err(|_| "bad signature length".to_string())?;
    Ok(Signature::from_bytes(&bytes))
}

pub fn verify_sig(
    key: &VerifyingKey,
    bytes: &[u8],
    sig: &str,
    error_message: &str,
) -> Result<(), String> {
    let sig = decode_sig(sig)?;
    key.verify(bytes, &sig)
        .map_err(|_| error_message.to_string())
}

pub fn decode_secret_key(secret_hex: &str, label: &str) -> Result<SigningKey, String> {
    let bytes: [u8; 32] = hex::decode(secret_hex.trim())
        .map_err(|_| format!("{label} is not valid hex"))?
        .try_into()
        .map_err(|_| format!("{label} must be a 32-byte secret"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn decode_prefixed(s: &str, prefix: &str) -> Result<Vec<u8>, String> {
    let hex_part = s
        .strip_prefix(prefix)
        .ok_or_else(|| format!("expected '{prefix}' prefix"))?;
    hex::decode(hex_part).map_err(|_| "bad hex".into())
}

pub fn digest(bytes: &[u8]) -> String {
    format!("b3:{}", blake3::hash(bytes).to_hex())
}

/// auth-v0 canonical request string: `{METHOD}\n{path-and-query}\n{ts}`, with
/// a fourth line `\n{body digest}` when the request carries a body (README §5).
pub fn request_signing_bytes(
    method: &str,
    path_query: &str,
    ts: u64,
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut canonical = format!("{method}\n{path_query}\n{ts}");
    if let Some(body) = body {
        canonical.push('\n');
        canonical.push_str(&digest(body));
    }
    canonical.into_bytes()
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---- encryption (README §6) ----
// Libsodium-compatible sealed boxes over X25519 keys derived from the existing
// Ed25519 root keys (standard birational map). The encrypted object replaces
// `body`; signing, ids, and the relay are untouched — the relay stores
// ciphertext it cannot read.

pub fn is_encrypted(body: &Value) -> bool {
    body.get("enc").and_then(Value::as_str) == Some("x25519-sealed")
}

pub fn seal_body(body: &Value, recipients: &[(String, VerifyingKey)]) -> Result<Value, String> {
    let plaintext = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let mut sealed = serde_json::Map::new();
    for (addr, ed_pk) in recipients {
        let x_pk = crypto_box::PublicKey::from(ed_pk.to_montgomery().to_bytes());
        let ct = x_pk
            .seal(&mut rand::rngs::OsRng, &plaintext)
            .map_err(|_| "sealing failed".to_string())?;
        sealed.insert(
            addr.clone(),
            Value::String(format!("x25519-sealed:{}", hex::encode(ct))),
        );
    }
    Ok(serde_json::json!({ "enc": "x25519-sealed", "sealed": sealed }))
}

pub fn open_body(body: &Value, self_addr: &str, ed_sk: &SigningKey) -> Option<Value> {
    let ct_str = body.get("sealed")?.get(self_addr)?.as_str()?;
    let ct = decode_prefixed(ct_str, "x25519-sealed:").ok()?;
    let x_sk = crypto_box::SecretKey::from(ed_sk.to_scalar_bytes());
    let pt = x_sk.unseal(&ct).ok()?;
    serde_json::from_slice(&pt).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use serde_json::json;

    #[test]
    fn receipt_signs_verifies_and_binds_sent_envelope() {
        let relay = SigningKey::generate(&mut OsRng);
        let sender = SigningKey::generate(&mut OsRng);
        let env = Envelope::seal(
            "gh:owner/repo/pull/456".into(),
            json!({"x":1}),
            "a@x".into(),
            Kind::Note,
            vec![],
            vec![],
            1,
            &sender,
        );
        let stored = Stored {
            gseq: 9,
            tseq: 3,
            received_at: 20,
            env: env.clone(),
        };
        let receipt = Receipt::sign(&stored, &relay);
        let roundtrip: Receipt =
            serde_json::from_str(&serde_json::to_string(&receipt).unwrap()).unwrap();
        roundtrip.verify(&env).unwrap();

        let other = Envelope::seal(
            "gh:owner/repo/pull/456".into(),
            json!({"x":2}),
            "a@x".into(),
            Kind::Note,
            vec![],
            vec![],
            1,
            &sender,
        );
        assert!(roundtrip.verify(&other).is_err());
    }
}
