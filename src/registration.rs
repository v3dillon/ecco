//! Account authorization for hosted names. The identity is saved before this
//! flow begins. Only public profiles and purpose-bound root signatures leave it.

use ed25519_dalek::Signer;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

use crate::{client, envelope, identity::Identity, wire};

/// Optional deployment metadata, not part of the signed messaging protocol.
/// Relays without this extension keep ordinary key-based registration.
pub fn discover(relay: &str) -> Result<Option<String>, String> {
    let relay = wire::validate_http_url(
        relay,
        wire::UrlScope::OriginOnly,
        wire::SchemePolicy::HttpOrHttps,
        "relay URL",
    )?;
    let agent = client::no_redirect_agent(Duration::from_secs(15));
    let response = match agent.get(&format!("{relay}/.well-known/ecco")).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(404 | 401, _)) => return Ok(None),
        Err(e) => {
            return Err(format!(
                "could not discover relay registration service: {e}"
            ))
        }
    };
    let raw = client::read_response_string(response, 64 * 1024, "relay registration metadata")?;
    let metadata: serde_json::Value =
        serde_json::from_str(&raw).map_err(|_| "invalid relay registration metadata")?;
    match metadata.get("registration_url") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(url)) => wire::validate_http_url(
            url,
            wire::UrlScope::OriginOnly,
            wire::SchemePolicy::HttpsOrLoopback,
            "dashboard URL",
        )
        .map(Some),
        _ => Err("invalid relay registration URL".into()),
    }
}

#[derive(Serialize)]
struct ConnectionRequest {
    addr: String,
    profile: crate::identity::Profile,
    nonce: String,
    ts: u64,
    sig: String,
}

fn connection_request(id: &Identity) -> ConnectionRequest {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let nonce = hex::encode(bytes);
    let ts = envelope::now();
    let profile = id.profile();
    let message = format!(
        "{}\n{}\n{}\n{nonce}\n{ts}\n{}",
        wire::CONNECT,
        id.addr(),
        profile.root,
        profile.sig
    );
    let sig = envelope::encode_sig(&id.root_key().sign(message.as_bytes()));
    ConnectionRequest {
        addr: id.addr(),
        profile,
        nonce,
        ts,
        sig,
    }
}

#[derive(Deserialize)]
struct Started {
    id: String,
    device_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum PollState {
    Approved,
    Pending,
    #[serde(other)]
    Expired,
}

#[derive(Deserialize)]
struct Status {
    status: PollState,
}

fn post<T: for<'de> Deserialize<'de>>(
    api: &str,
    path: &str,
    body: &impl Serialize,
) -> Result<T, String> {
    let response = client::no_redirect_agent(Duration::from_secs(20))
        .post(&format!("{api}{path}"))
        .set("Content-Type", "application/json")
        .send_string(&serde_json::to_string(body).map_err(|e| e.to_string())?)
        .map_err(|e| client::http_error("dashboard", e))?;
    let raw = client::read_response_string(response, 64 * 1024, "dashboard response")?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid dashboard response: {e}"))
}

pub fn authorize(id: &Identity, api: &str, no_browser: bool) -> Result<(), String> {
    let api = wire::validate_http_url(
        api,
        wire::UrlScope::OriginOnly,
        wire::SchemePolicy::HttpsOrLoopback,
        "dashboard URL",
    )?;
    let started: Started = post(&api, "/api/connections", &connection_request(id))?;
    if !wire::is_hex_id_32(&started.id) {
        return Err("invalid connection identifier from dashboard".into());
    }
    let url = format!("{api}/connect?request={}", started.id);
    println!("Open this link to authorize {}:\n{url}", id.addr());
    if !no_browser {
        let (program, args): (&str, Vec<&str>) = if cfg!(target_os = "macos") {
            ("open", vec![&url])
        } else if cfg!(target_os = "windows") {
            ("rundll32", vec!["url.dll,FileProtocolHandler", &url])
        } else {
            ("xdg-open", vec![&url])
        };
        let _ = std::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    let deadline = Instant::now() + Duration::from_secs(15 * 60);
    while Instant::now() < deadline {
        let status: Status = post(
            &api,
            "/api/connections/poll",
            &serde_json::json!({"deviceToken": started.device_token}),
        )?;
        match status.status {
            PollState::Approved => {
                println!("connected {}", id.addr());
                return Ok(());
            }
            PollState::Pending => std::thread::sleep(Duration::from_secs(2)),
            PollState::Expired => {
                return Err(
                    "authorization expired; run this command again (your saved keys will be reused)"
                        .into(),
                );
            }
        }
    }
    Err("authorization timed out; run this command again (your saved keys will be reused)".into())
}

pub fn transfer(id: &Identity, to: &str) -> Result<(), String> {
    envelope::decode_key(to)?;
    let ts = envelope::now();
    let message = wire::transfer_signing_message(&id.addr(), to, ts);
    let sig = envelope::encode_sig(&id.root_key().sign(message.as_bytes()));
    let request = client::attach_bearer(
        client::no_redirect_agent(Duration::from_secs(20))
            .post(&format!("{}/addr/transfer", id.relay))
            .set("Content-Type", "application/json"),
        id.token.as_deref(),
    );
    request
        .send_string(
            &serde_json::json!({
                "name": id.name,
                "root": id.root_pub(),
                "to": to,
                "ts": ts,
                "sig": sig
            })
            .to_string(),
        )
        .map_err(|e| client::http_error("relay", e))?;
    println!("Transfer offered for {}. The recipient must run ecco init using the identity with root key {to}. Your old keys lose access when they accept.", id.addr());
    Ok(())
}
