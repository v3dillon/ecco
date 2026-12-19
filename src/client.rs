//! HTTP client for the relay API and signed outbound calls. README §5.

use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use std::io::Read;
use std::time::Duration;

use crate::envelope::{self, encode_key, Envelope, Receipt, Stored};
use crate::identity::{Identity, Profile};
use crate::local;
use crate::wire;

const MAX_ERROR_BYTES: usize = 8 * 1024;
const MAX_SMALL_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_LARGE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct MsgsResponse {
    msgs: Vec<Stored>,
}

pub(crate) fn no_redirect_agent(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(timeout)
        .build()
}

pub(crate) fn attach_bearer(req: ureq::Request, token: Option<&str>) -> ureq::Request {
    match token {
        Some(t) => req.set("authorization", &format!("Bearer {t}")),
        None => req,
    }
}

pub(crate) fn read_response_string(
    resp: ureq::Response,
    maximum: usize,
    label: &str,
) -> Result<String, String> {
    let mut reader = resp.into_reader();
    let bytes = local::read_bounded(&mut reader, maximum, label)?;
    String::from_utf8(bytes).map_err(|_| format!("{label} is not UTF-8"))
}

pub(crate) fn http_error(service: &str, err: ureq::Error) -> String {
    match err {
        ureq::Error::Status(code, resp) => {
            let mut buf = Vec::new();
            let _ = std::io::Read::take(resp.into_reader(), MAX_ERROR_BYTES as u64)
                .read_to_end(&mut buf);
            let body = String::from_utf8_lossy(&buf);
            format!("{service} returned {code}: {}", body.trim())
        }
        other => format!("could not reach {service}: {other}"),
    }
}

/// Attach auth-v0 signature headers (README §5) using `key`.
pub(crate) fn sign_request(
    mut req: ureq::Request,
    addr: Option<&str>,
    key: &SigningKey,
    method: &str,
    path_query: &str,
    body: Option<&[u8]>,
) -> ureq::Request {
    let ts = envelope::now();
    let sig = key.sign(&envelope::request_signing_bytes(
        method, path_query, ts, body,
    ));
    if let Some(addr) = addr {
        req = req.set(wire::HEADER_ADDR, addr);
    }
    req.set(wire::HEADER_KEY, &encode_key(&key.verifying_key()))
        .set(wire::HEADER_TS, &ts.to_string())
        .set(wire::HEADER_SIG, &envelope::encode_sig(&sig))
}

/// Register or update our profile on our own relay. Same root key, same
/// name: the relay replaces the document (README §1).
pub fn publish(id: &Identity, profile: &Profile) -> Result<(), String> {
    let body = serde_json::to_string(profile).unwrap();
    post(&format!("{}/addr", id.relay), id.token.as_deref(), &body).map(|_| ())
}

pub fn resolve(addr: &str, requester: Option<&Identity>) -> Result<Profile, String> {
    let (name, _) = wire::parse_addr(addr)?;
    if !wire::valid_name(name) {
        return Err(format!("invalid name in address '{addr}'"));
    }
    let relay = wire::addr_relay_url(addr)?;
    let token = requester.and_then(|id| id.token_for(addr));
    let req = attach_bearer(
        no_redirect_agent(Duration::from_secs(15)).get(&format!("{relay}/addr/{name}")),
        token,
    );
    let resp = req.call().map_err(|e| http_error("relay", e))?;
    let raw = read_response_string(resp, MAX_SMALL_RESPONSE_BYTES, "profile response")?;
    let profile: Profile = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    profile.verify()?;
    if profile.v != wire::PROFILE_V {
        return Err(format!("unsupported profile version {}", profile.v));
    }
    if profile.name != name {
        return Err(format!(
            "profile name '{}' does not match requested address '{addr}'",
            profile.name
        ));
    }
    Ok(profile)
}

pub fn send(id: &Identity, env: &Envelope) -> Result<Receipt, String> {
    let body = serde_json::to_string(env).unwrap();
    let raw = post(&format!("{}/msgs", id.relay), id.token.as_deref(), &body)?;
    let receipt: Receipt =
        serde_json::from_str(&raw).map_err(|e| format!("bad relay receipt: {e}"))?;
    receipt.verify(env)?;
    Ok(receipt)
}

pub fn thread(id: &Identity, about: &str) -> Result<Vec<Stored>, String> {
    let path = format!("/threads?about={}&since=0&wait=0", urlencode(about));
    Ok(take_verified(fetch(id, &path, 0)?))
}

/// Messages plus the batch high-water mark. The mark is taken before dropping
/// unverified envelopes so a forged message cannot stall the cursor.
pub fn inbox(id: &Identity, since: u64, wait: u64) -> Result<(Vec<Stored>, u64), String> {
    let path = format!(
        "/inbox?addr={}&since={since}&wait={wait}",
        urlencode(&id.addr())
    );
    let raw = fetch(id, &path, wait)?;
    let until = raw.iter().map(|s| s.gseq).fold(since, u64::max);
    Ok((take_verified(raw), until))
}

fn fetch(id: &Identity, path: &str, wait: u64) -> Result<Vec<Stored>, String> {
    let raw = get_signed(id, path, wait.saturating_add(10))?;
    let resp: MsgsResponse = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    Ok(resp.msgs)
}

/// The one place relay output is verified (README §2 steps 1–2). Everything
/// downstream sees verified envelopes only.
fn take_verified(msgs: Vec<Stored>) -> Vec<Stored> {
    msgs.into_iter()
        .filter(|stored| stored.env.verify().is_ok())
        .collect()
}

fn post(url: &str, token: Option<&str>, body: &str) -> Result<String, String> {
    let req = attach_bearer(
        no_redirect_agent(Duration::from_secs(15))
            .post(url)
            .set("content-type", "application/json"),
        token,
    );
    let resp = req.send_string(body).map_err(|e| http_error("relay", e))?;
    read_response_string(resp, MAX_SMALL_RESPONSE_BYTES, "relay response")
}

/// Own-relay GET with auth-v0 headers (README §5) — signed reads are
/// required on multi-tenant relays and harmlessly ignored on open ones.
fn get_signed(id: &Identity, path: &str, timeout_secs: u64) -> Result<String, String> {
    let req = attach_bearer(
        no_redirect_agent(Duration::from_secs(timeout_secs)).get(&format!("{}{path}", id.relay)),
        id.token.as_deref(),
    );
    let addr = id.addr();
    let resp = sign_request(req, Some(&addr), &id.agent_key(), "GET", path, None)
        .call()
        .map_err(|e| http_error("relay", e))?;
    read_response_string(resp, MAX_LARGE_RESPONSE_BYTES, "relay response")
}

/// Register or update a payload-less wake URL on our own relay (`POST /wake`).
pub fn set_wake(id: &Identity, url: &str) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({ "url": url }).to_string();
    let req = attach_bearer(
        no_redirect_agent(Duration::from_secs(15))
            .post(&format!("{}/wake", id.relay))
            .set("content-type", "application/json"),
        id.token.as_deref(),
    );
    let addr = id.addr();
    let resp = sign_request(
        req,
        Some(&addr),
        &id.agent_key(),
        "POST",
        "/wake",
        Some(body.as_bytes()),
    )
    .send_string(&body)
    .map_err(|e| http_error("relay", e))?;
    let raw = read_response_string(resp, MAX_SMALL_RESPONSE_BYTES, "wake response")?;
    serde_json::from_str(&raw).map_err(|e| format!("bad wake response: {e}"))
}

/// Inspect our registered wake URL on our own relay (`GET /wake`).
pub fn get_wake(id: &Identity) -> Result<serde_json::Value, String> {
    let raw = get_signed(id, "/wake", 15)?;
    serde_json::from_str(&raw).map_err(|e| format!("bad wake response: {e}"))
}

/// Remove our registered wake URL on our own relay (`DELETE /wake`).
pub fn clear_wake(id: &Identity) -> Result<serde_json::Value, String> {
    let req = attach_bearer(
        no_redirect_agent(Duration::from_secs(15)).delete(&format!("{}/wake", id.relay)),
        id.token.as_deref(),
    );
    let addr = id.addr();
    let resp = sign_request(req, Some(&addr), &id.agent_key(), "DELETE", "/wake", None)
        .call()
        .map_err(|e| http_error("relay", e))?;
    let raw = read_response_string(resp, MAX_SMALL_RESPONSE_BYTES, "wake response")?;
    serde_json::from_str(&raw).map_err(|e| format!("bad wake response: {e}"))
}

/// A signed POST as this identity (README §5): the caller's JSON body to any
/// service that verifies those headers. Core does not interpret the body.
pub fn call(id: &Identity, url: &str, body: &str) -> Result<String, String> {
    let normalized = wire::validate_http_url(
        url,
        wire::UrlScope::PathAllowed,
        wire::SchemePolicy::HttpsOrLoopback,
        "ecco call URL",
    )?;
    let parsed = url::Url::parse(&normalized).map_err(|e| e.to_string())?;
    let req = no_redirect_agent(Duration::from_secs(60))
        .post(&normalized)
        .set("content-type", "application/json");
    let addr = id.addr();
    let resp = sign_request(
        req,
        Some(&addr),
        &id.agent_key(),
        "POST",
        parsed.path(),
        Some(body.as_bytes()),
    )
    .send_string(body)
    .map_err(|e| http_error("service", e))?;
    read_response_string(resp, MAX_LARGE_RESPONSE_BYTES, "service response")
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Kind;
    use rand::rngs::OsRng;
    use serde_json::json;

    #[test]
    fn call_signs_the_body_and_returns_the_reply_or_the_error() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", server.server_addr());
        let id = Identity::generate("alice", "https://relay.test", None);
        let key = id.agent_key().verifying_key();
        let worker = std::thread::spawn(move || {
            for (code, reply) in [(200, r#"{"ok":true}"#), (400, "bad body")] {
                let mut request = server
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .expect("request");
                let header = |name: &str| {
                    request
                        .headers()
                        .iter()
                        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
                        .map(|h| h.value.as_str().to_string())
                        .unwrap()
                };
                assert_eq!(request.url(), "/hook");
                assert_eq!(header(wire::HEADER_ADDR), "alice@relay.test");
                assert_eq!(header(wire::HEADER_KEY), encode_key(&key));
                let ts: u64 = header(wire::HEADER_TS).parse().unwrap();
                let sig = header(wire::HEADER_SIG);
                let mut body = String::new();
                std::io::Read::read_to_string(request.as_reader(), &mut body).unwrap();
                envelope::verify_sig(
                    &key,
                    &envelope::request_signing_bytes("POST", "/hook", ts, Some(body.as_bytes())),
                    &sig,
                    "bad sig",
                )
                .unwrap();
                request
                    .respond(tiny_http::Response::from_string(reply).with_status_code(code))
                    .unwrap();
            }
        });
        assert_eq!(call(&id, &url, r#"{"x":1}"#).unwrap(), r#"{"ok":true}"#);
        let err = call(&id, &url, "{}").unwrap_err();
        assert!(err.contains("400") && err.contains("bad body"), "{err}");
        worker.join().unwrap();
        for bad in [
            format!("{url}?token=x"),
            "http://remote.test/hook".to_string(),
            "not a url".to_string(),
        ] {
            assert!(call(&id, &bad, "{}").is_err(), "{bad}");
        }
    }

    #[test]
    fn resolve_rejects_mismatched_profile_name_and_bad_names() {
        assert!(resolve("../admin@127.0.0.1:4200", None).is_err());
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let relay = format!("http://{addr}");
        let wrong = Identity::generate("mallory", &relay, None);
        let body = serde_json::to_string(&wrong.profile()).unwrap();
        let worker = std::thread::spawn(move || {
            let req = server
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            req.respond(tiny_http::Response::from_string(body)).unwrap();
        });
        let err = resolve(&format!("alice@{addr}"), None).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        worker.join().unwrap();
    }

    #[test]
    fn unverified_envelopes_are_dropped_without_failing_the_batch() {
        let sender = SigningKey::generate(&mut OsRng);
        let valid = Envelope::seal(
            "topic".into(),
            json!({"text":"ok"}),
            "a@x".into(),
            Kind::Note,
            vec![],
            vec![],
            1,
            &sender,
        );
        let mut invalid = valid.clone();
        invalid.body = json!({"text":"forged"});
        let msgs = take_verified(vec![
            Stored {
                gseq: 1,
                tseq: 1,
                received_at: 1,
                env: valid,
            },
            Stored {
                gseq: 2,
                tseq: 2,
                received_at: 1,
                env: invalid,
            },
        ]);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].gseq, 1);
        assert_eq!(msgs[0].env.body["text"], "ok");
    }
}
