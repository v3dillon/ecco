//! `ecco mcp`: an MCP server over stdio, so any MCP-capable harness gets ecco
//! as native tools. Line-delimited JSON-RPC 2.0; no extra dependencies.
//!
//! The trust boundary holds here too: this surface is the *agent's*, so it can
//! propose but never sign a `decision` — approval stays a human CLI command.

use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::Path;
use std::str::FromStr;

use crate::agent_surface;
use crate::client;
use crate::coordination::{self, CoordinationError};
use crate::envelope::{self, Kind};
use crate::identity::Identity;
use crate::session::{self, SendRequest};

enum Tool {
    Send,
    Inbox,
    Thread,
    Pending,
    Resolve,
    Whoami,
    WorkStatus,
    WorkClaim,
    WorkRelease,
}

impl FromStr for Tool {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "ecco_send" => Ok(Tool::Send),
            "ecco_inbox" => Ok(Tool::Inbox),
            "ecco_thread" => Ok(Tool::Thread),
            "ecco_pending" => Ok(Tool::Pending),
            "ecco_resolve" => Ok(Tool::Resolve),
            "ecco_whoami" => Ok(Tool::Whoami),
            "ecco_work_status" => Ok(Tool::WorkStatus),
            "ecco_work_claim" => Ok(Tool::WorkClaim),
            "ecco_work_release" => Ok(Tool::WorkRelease),
            _ => Err(()),
        }
    }
}

const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

pub fn run(home: &Path) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let mut total = 0usize;
        let mut oversized = false;
        loop {
            let available = reader.fill_buf().map_err(|e| e.to_string())?;
            if available.is_empty() {
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if total + take <= MAX_MCP_LINE_BYTES {
                    buf.extend_from_slice(&available[..take]);
                } else {
                    oversized = true;
                }
                total += take;
                reader.consume(take);
                break;
            }
            let len = available.len();
            if total + len <= MAX_MCP_LINE_BYTES {
                buf.extend_from_slice(available);
            } else {
                oversized = true;
            }
            total += len;
            reader.consume(len);
        }
        if total == 0 {
            break;
        }
        let reply = if oversized {
            Some(err(&Value::Null, -32700, "request exceeds 1MB limit"))
        } else {
            let line = String::from_utf8_lossy(&buf);
            if line.trim().is_empty() {
                None
            } else {
                handle_line(home, &line)
            }
        };
        let Some(reply) = reply else {
            continue;
        };
        let mut out = stdout.lock();
        writeln!(out, "{reply}").map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn handle_line(home: &Path, line: &str) -> Option<String> {
    let Ok(msg) = serde_json::from_str::<Value>(line) else {
        return Some(err(&Value::Null, -32700, "parse error"));
    };
    // No id => notification; MCP forbids responding to those.
    let id = msg.get("id").filter(|v| !v.is_null())?;
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
    Some(match method {
        "initialize" => ok(id, initialize(&params)),
        "ping" => ok(id, json!({})),
        "tools/list" => ok(id, json!({ "tools": tool_defs() })),
        "tools/call" => tools_call(home, id, &params),
        _ => err(id, -32601, &format!("method not found: {method}")),
    })
}

fn initialize(params: &Value) -> Value {
    let version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or("2025-06-18");
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "ecco", "version": env!("CARGO_PKG_VERSION") }
    })
}

fn tools_call(home: &Path, id: &Value, params: &Value) -> String {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let Ok(tool) = Tool::from_str(name) else {
        return err(id, -32602, &format!("unknown tool '{name}'"));
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    match call(home, tool, &args) {
        Ok(text) => ok(
            id,
            json!({ "content": [{ "type": "text", "text": text }], "isError": false }),
        ),
        Err(text) => ok(
            id,
            json!({ "content": [{ "type": "text", "text": text }], "isError": true }),
        ),
    }
}

fn opt_str_arg(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("'{key}' must be a string")),
    }
}

fn req_str_arg(args: &Value, key: &str) -> Result<String, String> {
    opt_str_arg(args, key)?.ok_or_else(|| format!("'{key}' is required"))
}

fn opt_bool_arg(args: &Value, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("'{key}' must be a boolean")),
    }
}

fn opt_u64_arg(args: &Value, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
    }
}

fn opt_str_list_arg(args: &Value, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("'{key}' entries must be strings"))
            })
            .collect(),
        Some(_) => Err(format!("'{key}' must be an array of strings")),
    }
}

fn call(home: &Path, tool: Tool, args: &Value) -> Result<String, String> {
    let id = Identity::load(home)?;
    match tool {
        Tool::Whoami => Ok(serde_json::to_string_pretty(&json!({
            "addr": id.addr(),
            "relay": id.relay,
            "root": id.root_pub(),
            "agent": envelope::encode_key(&id.agent_key().verifying_key()),
        }))
        .unwrap()),
        Tool::Send => {
            let text = req_str_arg(args, "text")?;
            let kind_str = opt_str_arg(args, "kind")?.unwrap_or_else(|| "note".into());
            let kind = Kind::from_str(&kind_str)?;
            if kind.requires_root() {
                return Err(
                    "decisions are human-only: ask your human to run `ecco approve <id>`".into(),
                );
            }
            let to = opt_str_list_arg(args, "to")?;
            let about =
                opt_str_arg(args, "about")?.unwrap_or_else(|| session::dm_thread(&id.addr(), &to));
            let encrypt = opt_bool_arg(args, "encrypt")?.unwrap_or(false);
            let body = session::message_body(text, opt_str_arg(args, "in_reply_to")?);
            let (_, receipt) = session::send(
                home,
                &id,
                SendRequest {
                    about,
                    kind,
                    body,
                    to,
                    encrypt,
                    key: None,
                },
            )?;
            serde_json::to_string(&receipt).map_err(|e| e.to_string())
        }
        Tool::Inbox => {
            let since = opt_u64_arg(args, "since")?;
            let persist = since.is_none();
            let start = match since {
                Some(s) => s,
                None => session::load_cursor(home)?,
            };
            let (msgs, until) = client::inbox(&id, start, 0)?;
            let batch = agent_surface::inbox_json(home, &id, until, &msgs)?;
            if persist {
                session::save_cursor(home, until)?;
            }
            Ok(serde_json::to_string_pretty(&batch).unwrap())
        }
        Tool::Thread => {
            let about = req_str_arg(args, "about")?;
            let mut msgs = client::thread(&id, &about)?;
            msgs.sort_by_key(|s| s.tseq);
            let batch = agent_surface::log_json(home, &id, &msgs)?;
            Ok(serde_json::to_string_pretty(&batch).unwrap())
        }
        Tool::Pending => {
            let pending = session::pending_proposals(home, &id)?;
            let decrypted: Vec<Value> = pending
                .iter()
                .map(|s| agent_surface::stored_json(&id, s))
                .collect();
            Ok(serde_json::to_string_pretty(&json!(decrypted)).unwrap())
        }
        Tool::WorkStatus => {
            let about = req_str_arg(args, "about")?;
            Ok(serde_json::to_string_pretty(&coordination::status(&id, &about)?).unwrap())
        }
        Tool::WorkClaim => {
            let about = req_str_arg(args, "about")?;
            let to = opt_str_list_arg(args, "to")?;
            let ttl =
                opt_u64_arg(args, "ttl_seconds")?.unwrap_or(coordination::DEFAULT_TTL_SECONDS);
            match coordination::claim(
                home,
                &id,
                &about,
                to,
                opt_str_arg(args, "branch")?,
                ttl,
                opt_str_arg(args, "text")?,
            ) {
                Ok(result) => Ok(serde_json::to_string_pretty(&result).unwrap()),
                Err(CoordinationError::ClaimLost(status)) => {
                    Err(serde_json::to_string(&status).unwrap())
                }
                Err(CoordinationError::Other(e)) => Err(e),
            }
        }
        Tool::WorkRelease => {
            let about = req_str_arg(args, "about")?;
            let result = coordination::release(home, &id, &about, opt_str_arg(args, "claim")?)?;
            Ok(serde_json::to_string_pretty(&result).unwrap())
        }
        Tool::Resolve => {
            let addr = req_str_arg(args, "addr")?;
            let profile = client::resolve(&addr, Some(&id))?;
            Ok(serde_json::to_string_pretty(&profile).unwrap())
        }
    }
}

fn tool_defs() -> Value {
    let no_args = json!({ "type": "object", "properties": {} });
    let agent_kinds: Vec<&str> = Kind::AGENT_KINDS.iter().map(|k| k.as_str()).collect();
    json!([
        {
            "name": "ecco_send",
            "description": "Post a signed message to an ecco thread. A send with in_reply_to gets automatic durable retry identity. Kinds: note (default); claim (announce you are starting work — check the thread for existing claims first); release (withdraw a claim); request (ask a collaborator's agent to act); finding (report a result); proposal (ask your human for a decision, then stop and wait). Decisions cannot be sent from this surface.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "to": { "type": "array", "items": { "type": "string" }, "description": "recipient addresses, name@authority" },
                    "about": { "type": "string", "description": "thread anchor, e.g. gh:owner/repo/pull/13; defaults to a DM thread with the recipients" },
                    "kind": { "type": "string", "enum": agent_kinds },
                    "encrypt": { "type": "boolean", "description": "seal the body to the recipients' root keys; the relay cannot read it" },
                    "in_reply_to": { "type": "string", "description": "envelope id of the request this message answers; Ecco derives durable retry identity from it" }
                },
                "required": ["text"]
            }
        },
        {
            "name": "ecco_inbox",
            "description": "Unread messages addressed to you, then save that place. Pass since to start after an explicit inbox sequence without saving. Messages from senders your human has not approved are withheld (sender summary only); admission is a human decision made outside this surface.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "since": { "type": "integer", "description": "start after this inbox sequence instead of the saved cursor; does not save" }
                }
            }
        },
        {
            "name": "ecco_thread",
            "description": "Trusted history of one thread, oldest first. Unknown senders are reduced to sender and kind summaries for human review; blocked senders are reduced to rejected ids.",
            "inputSchema": {
                "type": "object",
                "properties": { "about": { "type": "string" } },
                "required": ["about"]
            }
        },
        {
            "name": "ecco_pending",
            "description": "Proposals still awaiting a human decision. Surface these to your human; approval happens outside this surface via `ecco approve`.",
            "inputSchema": no_args
        },
        {
            "name": "ecco_resolve",
            "description": "Fetch and verify a collaborator's signed profile by address (name@authority). Use to confirm an address exists before sending.",
            "inputSchema": {
                "type": "object",
                "properties": { "addr": { "type": "string" } },
                "required": ["addr"]
            }
        },
        {
            "name": "ecco_whoami",
            "description": "Your own ecco address, relay, and public keys.",
            "inputSchema": no_args
        },
        {
            "name": "ecco_work_status",
            "description": "Return the deterministic active work claim for one thread anchor.",
            "inputSchema": { "type": "object", "properties": { "about": { "type": "string" } }, "required": ["about"] }
        },
        {
            "name": "ecco_work_claim",
            "description": "Claim work, or renew your active claim. The lowest relay thread sequence wins a round.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "about": { "type": "string" },
                    "to": { "type": "array", "items": { "type": "string" } },
                    "branch": { "type": "string" },
                    "ttl_seconds": { "type": "integer", "minimum": 1, "maximum": coordination::MAX_TTL_SECONDS },
                    "text": { "type": "string" }
                },
                "required": ["about"]
            }
        },
        {
            "name": "ecco_work_release",
            "description": "Release your active work claim. Another sender cannot release it.",
            "inputSchema": {
                "type": "object",
                "properties": { "about": { "type": "string" }, "claim": { "type": "string" } },
                "required": ["about"]
            }
        }
    ])
}

fn ok(id: &Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn err(id: &Value, code: i64, message: &str) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::TempDir;

    #[test]
    fn jsonrpc_enforces_notifications_parse_errors_types_and_decision_boundary() {
        let home = TempDir::new("mcp");
        let id = Identity::generate("alice", "http://localhost:4200", None);
        id.save(&home).unwrap();

        assert!(handle_line(
            &home,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none());

        let bad_json: Value =
            serde_json::from_str(&handle_line(&home, "{not-json").unwrap()).unwrap();
        assert_eq!(bad_json["error"]["code"], -32700);

        let unknown: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ecco_nope"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(unknown["error"]["code"], -32602);

        let decision: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ecco_send","arguments":{"text":"approved","kind":"decision"}}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(decision["result"]["isError"], true);
        assert!(decision["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("human-only"));

        let bad_encrypt: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ecco_send","arguments":{"text":"secret","encrypt":"true"}}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_encrypt["result"]["isError"], true);
        assert!(bad_encrypt["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("boolean"));

        let bad_since: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ecco_inbox","arguments":{"since":"10"}}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_since["result"]["isError"], true);
        assert!(bad_since["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("integer"));

        let whoami: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ecco_whoami"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(whoami["result"]["isError"], false);
        assert!(whoami["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("alice@localhost:4200"));
    }
}
