//! End to end through the binary: relay reporting, signed `ecco call`, and
//! dispatcher execution, retries, encryption, and failure notices.

use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const ECCO: &str = env!("CARGO_BIN_EXE_ecco");
#[path = "../src/wire.rs"]
#[allow(dead_code)]
mod wire;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ecco-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Relay(Child);
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TestRelay {
    _root: TempDir,
    _child: Relay,
    url: String,
    authority: String,
    alice: PathBuf,
    bob: PathBuf,
    alice_addr: String,
    bob_addr: String,
}

impl TestRelay {
    fn start(tag: &str, reporting_url: Option<&str>) -> Self {
        let root = TempDir::new(tag);
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cmd = Command::new(ECCO);
        cmd.args(["relay", "--port", &port.to_string(), "--signed", "--data"])
            .arg(root.join("relay"))
            .env_remove("HOME")
            .env_remove("ECCO_HOME")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(url) = reporting_url {
            cmd.env("ECCO_REPORTING_URL", url);
        }
        let child = Relay(cmd.spawn().unwrap());
        wait_until("relay", || TcpStream::connect(("127.0.0.1", port)).is_ok());

        let url = format!("http://localhost:{port}");
        let authority = format!("localhost:{port}");
        let alice = root.join("alice");
        let bob = root.join("bob");
        for (home, name) in [(&alice, "alice"), (&bob, "bob")] {
            ecco(home, &[], &["init", "--name", name, "--relay", &url]).unwrap();
        }
        Self {
            _root: root,
            _child: child,
            url,
            alice_addr: format!("alice@{authority}"),
            bob_addr: format!("bob@{authority}"),
            authority,
            alice,
            bob,
        }
    }

    fn root(&self) -> &Path {
        &self._root
    }
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn header(request: &tiny_http::Request, name: &str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

fn ecco(home: &Path, env: &[(&str, &str)], args: &[&str]) -> Result<String, String> {
    let output = Command::new(ECCO)
        .arg("--home")
        .arg(home)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    if output.status.success() {
        Ok(String::from_utf8(output.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

fn thread(home: &Path, about: &str) -> Vec<Value> {
    let log: Value =
        serde_json::from_str(&ecco(home, &[], &["log", about, "--json"]).unwrap()).unwrap();
    log["messages"].as_array().unwrap().clone()
}

type Seen<T> = Arc<Mutex<Vec<T>>>;

fn collector() -> (String, Seen<Value>, Seen<String>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}/collector", server.server_addr());
    let events = Arc::new(Mutex::new(Vec::new()));
    let keys = Arc::new(Mutex::new(Vec::new()));
    let (seen, signers) = (Arc::clone(&events), Arc::clone(&keys));
    std::thread::spawn(move || {
        while let Ok(mut request) = server.recv() {
            if request.method().as_str() != "POST" || request.url() != "/collector" {
                let _ = request.respond(tiny_http::Response::empty(404));
                continue;
            }
            let mut body = String::new();
            request.as_reader().read_to_string(&mut body).unwrap();
            assert!(header(&request, wire::HEADER_SIG).is_some());
            signers
                .lock()
                .unwrap()
                .push(header(&request, wire::HEADER_KEY).unwrap());
            seen.lock()
                .unwrap()
                .push(serde_json::from_str(&body).unwrap());
            let ack = json!({"accepted": format!("b3:{}", blake3::hash(body.as_bytes()).to_hex())});
            request
                .respond(tiny_http::Response::from_string(ack.to_string()))
                .unwrap();
        }
    });
    (url, events, keys)
}

fn handler(dir: &Path, calls: &Path) -> PathBuf {
    let path = dir.join("adapter");
    fs::write(
        &path,
        format!(
            r#"#!/usr/bin/env python3
import json, os, sys

payload = json.load(sys.stdin)
assert payload["schema"] == "{dispatch}", f"bad schema: {{payload}}"
assert os.environ.get("WORKER_TEST_SETTING") == "configured", "missing env"
assert "UNRELATED_SECRET" not in os.environ, "leaked env"
with open("{calls}", "a") as f:
    f.write(str(len(payload["thread"])))
print(json.dumps({{"kind": "finding", "text": "pong", "follow_up": "one clarification"}}))
"#,
            calls = calls.display(),
            dispatch = wire::DISPATCH,
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn init_call_and_relay_reporting_work_end_to_end() {
    let (url, events, keys) = collector();
    let env = TestRelay::start("runtime-call", Some(&url));

    let no_home = Command::new(ECCO)
        .arg("status")
        .env_clear()
        .output()
        .unwrap();
    assert!(!no_home.status.success());
    assert!(String::from_utf8_lossy(&no_home.stderr).contains("set --home, ECCO_HOME, or HOME"));

    let before = fs::read(env.alice.join("identity.json")).unwrap();
    ecco(&env.alice, &[], &["init"]).unwrap();
    assert_eq!(fs::read(env.alice.join("identity.json")).unwrap(), before);

    let hook = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let hook_url = format!("http://{}/hook", hook.server_addr());
    let profile: Value = serde_json::from_str(
        &ureq::get(&format!("{}/addr/alice", env.url))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    let agent_key = {
        let hex_key = profile["delegations"][0]["key"].as_str().unwrap();
        let bytes: [u8; 32] = hex::decode(hex_key.strip_prefix("ed25519:").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(&bytes).unwrap()
    };
    let expected_addr = env.alice_addr.clone();
    let hook_thread = std::thread::spawn(move || {
        use ed25519_dalek::Verifier;
        let mut request = hook
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .expect("call");
        assert_eq!(header(&request, wire::HEADER_ADDR).unwrap(), expected_addr);
        let ts: u64 = header(&request, wire::HEADER_TS).unwrap().parse().unwrap();
        let sig: [u8; 64] = hex::decode(
            header(&request, wire::HEADER_SIG)
                .unwrap()
                .strip_prefix("ed25519:")
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let mut body = String::new();
        request.as_reader().read_to_string(&mut body).unwrap();
        let message = format!(
            "POST\n/hook\n{ts}\nb3:{}",
            blake3::hash(body.as_bytes()).to_hex()
        );
        agent_key
            .verify(
                message.as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&sig),
            )
            .unwrap();
        request
            .respond(tiny_http::Response::from_string(r#"{"stored":true}"#))
            .unwrap();
        body
    });
    let mut child = Command::new(ECCO)
        .arg("--home")
        .arg(&env.alice)
        .args(["call", &hook_url])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"agent":"x","transcript":"y"}"#)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), r#"{"stored":true}"#);
    assert_eq!(
        hook_thread.join().unwrap(),
        r#"{"agent":"x","transcript":"y"}"#
    );
    assert!(ecco(&env.alice, &[], &["call", "/hook"])
        .unwrap_err()
        .contains("advertises no service"));

    let request: Value = serde_json::from_str(
        &ecco(
            &env.bob,
            &[],
            &[
                "send",
                "--to",
                &env.alice_addr,
                "--about",
                "smoke",
                "--kind",
                "request",
                "ping",
            ],
        )
        .unwrap(),
    )
    .unwrap();
    let reported = |id: &str| {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e["msg"]["env"]["id"] == id)
            .count()
    };
    wait_until("report", || reported(request["id"].as_str().unwrap()) == 1);
    let metadata: Value = serde_json::from_str(
        &ureq::get(&format!("{}/.well-known/ecco", env.url))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        keys.lock().unwrap()[0],
        metadata["relay_key"].as_str().unwrap()
    );
    // Repeated reads must never emit duplicate activity reports.
    for _ in 0..3 {
        ecco(&env.alice, &[], &["log", "smoke", "--json"]).unwrap();
    }
    let follow: Value = serde_json::from_str(
        &ecco(
            &env.bob,
            &[],
            &[
                "send",
                "--to",
                &env.alice_addr,
                "--about",
                "smoke",
                "--kind",
                "note",
                "second",
            ],
        )
        .unwrap(),
    )
    .unwrap();
    wait_until("second report", || {
        reported(follow["id"].as_str().unwrap()) == 1
    });
    assert_eq!(reported(request["id"].as_str().unwrap()), 1);
    let event = events.lock().unwrap()[0].clone();
    assert_eq!(event["schema"], wire::ACTIVITY);
    assert_eq!(event["relay"], env.authority);
    assert_eq!(event["msg"]["env"]["from"], env.bob_addr);
}

#[test]
fn dispatcher_handles_retries_context_encryption_and_failure_notices() {
    let (url, events, _) = collector();
    let env = TestRelay::start("runtime-dispatch", Some(&url));

    let request: Value = serde_json::from_str(
        &ecco(
            &env.bob,
            &[],
            &[
                "send",
                "--to",
                &env.alice_addr,
                "--about",
                "smoke",
                "--kind",
                "request",
                "ping",
            ],
        )
        .unwrap(),
    )
    .unwrap();

    let calls = env.root().join("calls");
    let adapter = handler(env.root(), &calls);
    let held = ecco(&env.alice, &[], &["inbox", "--json", "--since", "0"]).unwrap();
    assert!(held.contains("\"held\":[{"));
    ecco(
        &env.alice,
        &[],
        &[
            "dispatcher",
            "configure",
            "--handler",
            adapter.to_str().unwrap(),
            "--handler-env",
            "WORKER_TEST_SETTING",
            "--allow",
            &env.bob_addr,
            "--workdir",
            env.root().to_str().unwrap(),
        ],
    )
    .unwrap();
    ecco(&env.alice, &[], &["dispatcher", "run", "--once"]).unwrap();
    let worker = [
        ("WORKER_TEST_SETTING", "configured"),
        ("UNRELATED_SECRET", "do not inherit"),
    ];
    let db = rusqlite::Connection::open(env.alice.join("dispatcher.sqlite")).unwrap();
    let status = || -> Vec<(String, i64)> {
        db.prepare("SELECT status,attempts FROM jobs ORDER BY rowid")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(status(), vec![("retrying".to_string(), 1)]);
    db.execute("UPDATE jobs SET next_at=0", []).unwrap();
    ecco(&env.alice, &worker, &["dispatcher", "run", "--once"]).unwrap();
    assert_eq!(fs::read_to_string(&calls).unwrap(), "0");
    assert_eq!(status(), vec![("completed".to_string(), 2)]);
    let messages = thread(&env.bob, "smoke");
    let replies: Vec<&Value> = messages
        .iter()
        .filter(|m| m["env"]["from"] == env.alice_addr)
        .collect();
    assert_eq!(replies.len(), 2, "{messages:?}");
    assert!(replies
        .iter()
        .all(|m| m["env"]["body"]["in_reply_to"] == request["id"]));
    assert_eq!(replies[0]["env"]["kind"], "finding");
    assert_eq!(replies[0]["env"]["body"]["text"], "pong");
    assert_eq!(replies[1]["env"]["kind"], "request");

    db.execute("UPDATE jobs SET status='running'", []).unwrap();
    ecco(&env.alice, &worker, &["dispatcher", "run", "--once"]).unwrap();
    assert_eq!(fs::read_to_string(&calls).unwrap(), "0");
    assert_eq!(thread(&env.bob, "smoke").len(), 3);

    ecco(
        &env.bob,
        &[],
        &[
            "send",
            "--to",
            &env.alice_addr,
            "--about",
            "smoke",
            "--kind",
            "request",
            "ping again",
        ],
    )
    .unwrap();
    ecco(&env.alice, &worker, &["dispatcher", "run", "--once"]).unwrap();
    assert_eq!(fs::read_to_string(&calls).unwrap(), "03");

    ecco(
        &env.bob,
        &[],
        &[
            "send",
            "--to",
            &env.alice_addr,
            "--about",
            "private",
            "--kind",
            "request",
            "--encrypt",
            "secret-dispatch",
        ],
    )
    .unwrap();
    ecco(&env.alice, &worker, &["dispatcher", "run", "--once"]).unwrap();
    assert_eq!(fs::read_to_string(&calls).unwrap(), "030");
    let private = thread(&env.bob, "private");
    let reply = private
        .iter()
        .find(|m| m["env"]["kind"] == "finding")
        .unwrap();
    assert_eq!(reply["env"]["encrypted"], true);
    assert_eq!(reply["env"]["body"]["text"], "pong");
    wait_until("private reports", || {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e["msg"]["env"]["about"] == "private")
            .count()
            >= 2
    });
    let private_events: Vec<Value> = events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e["msg"]["env"]["about"] == "private")
        .cloned()
        .collect();
    let seen = serde_json::to_string(&private_events).unwrap();
    assert!(!seen.contains("secret-dispatch") && !seen.contains("pong"));

    ecco(
        &env.bob,
        &[],
        &[
            "send",
            "--to",
            &env.alice_addr,
            "--about",
            "broken",
            "--kind",
            "request",
            "this will fail",
        ],
    )
    .unwrap();
    let broken = || -> (String, i64) {
        db.query_row(
            "SELECT status,attempts FROM jobs ORDER BY rowid DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    for attempt in 1..=4 {
        db.execute("UPDATE jobs SET next_at=0", []).unwrap();
        ecco(&env.alice, &[], &["dispatcher", "run", "--once"]).unwrap();
        let expected = if attempt < 4 {
            ("retrying".to_string(), attempt)
        } else {
            ("notify".to_string(), 0)
        };
        assert_eq!(broken(), expected);
    }
    assert!(thread(&env.bob, "broken")
        .iter()
        .all(|m| m["env"]["from"] != env.alice_addr));
    ecco(&env.alice, &[], &["dispatcher", "run", "--once"]).unwrap();
    assert_eq!(broken(), ("failed".to_string(), 1));
    db.execute(
        "UPDATE jobs SET status='notify',next_at=0 WHERE status='failed'",
        [],
    )
    .unwrap();
    ecco(&env.alice, &[], &["dispatcher", "run", "--once"]).unwrap();
    let notices: Vec<Value> = thread(&env.bob, "broken")
        .into_iter()
        .filter(|m| m["env"]["from"] == env.alice_addr)
        .collect();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0]["env"]["kind"], "finding");
    let failed_request = thread(&env.bob, "broken")
        .into_iter()
        .find(|m| m["env"]["kind"] == "request")
        .unwrap();
    assert_eq!(
        notices[0]["env"]["body"]["in_reply_to"],
        failed_request["env"]["id"]
    );
    assert!(notices[0]["env"]["body"]["text"]
        .as_str()
        .unwrap()
        .starts_with("This request was not handled."));
    assert_eq!(fs::read_to_string(&calls).unwrap(), "030");

    let status_text = ecco(&env.alice, &[], &["dispatcher", "status"]).unwrap();
    assert!(status_text.contains("completed: 3"), "{status_text}");
    assert!(status_text.contains("failed: 1"), "{status_text}");
}
