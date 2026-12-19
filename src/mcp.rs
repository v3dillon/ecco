//! `ecco mcp`: an MCP server over stdio, so any MCP-capable harness gets ecco
//! as native tools and MCP Events (`io.modelcontextprotocol/events`, SEP-3415).
//! Line-delimited JSON-RPC 2.0; no extra dependencies.
//!
//! The trust boundary holds here too: this surface is the *agent's*, so it can
//! propose but never sign a `decision` — approval stays a human CLI command.
//! Unknown and blocked senders' message bodies never cross this surface.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::agent_surface;
use crate::client;
use crate::coordination::{self, CoordinationError};
use crate::envelope::{self, Kind, Stored};
use crate::identity::Identity;
use crate::local;
use crate::session::{self, SendRequest};
use crate::wire;

const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_STREAMS: usize = 32;
const DEFAULT_POLL_MAX_EVENTS: usize = 100;
const MAX_POLL_EVENTS: usize = 500;
const DEFAULT_NEXT_POLL_MS: u64 = 5_000;
const DEFAULT_HEARTBEAT_MS: u64 = 30_000;
const MIN_HEARTBEAT_MS: u64 = 100;
const MAX_HEARTBEAT_MS: u64 = 60_000;
const MAX_STREAM_WAIT_SECS: u64 = 5;
const MAX_HEAD_SEEK_PAGES: usize = 200;
const RELAY_PAGE_LIMIT: usize = 500;

// MCP Events extension error codes (SEP-3415).
const ERR_PARSE: i64 = -32700;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_NOT_FOUND: i64 = -32023;
const ERR_RESOURCE_EXHAUSTED: i64 = -32025;
const ERR_UNSUPPORTED: i64 = -32026;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind {
    Message,
    Held,
}

impl EventKind {
    const fn as_str(self) -> &'static str {
        match self {
            EventKind::Message => "message.received",
            EventKind::Held => "message.held",
        }
    }
}

impl FromStr for EventKind {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "message.received" => Ok(EventKind::Message),
            "message.held" => Ok(EventKind::Held),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct EventFilter {
    about: Option<String>,
    from: Option<String>,
    kinds: Option<Vec<Kind>>,
}

impl EventFilter {
    fn parse(event_kind: EventKind, args: &Value) -> Result<Self, String> {
        let obj = match args {
            Value::Null => return Ok(Self::default()),
            Value::Object(map) => map,
            _ => return Err("'arguments' must be an object".into()),
        };
        for key in obj.keys() {
            let allowed = match event_kind {
                EventKind::Message => matches!(key.as_str(), "about" | "from" | "kinds"),
                EventKind::Held => matches!(key.as_str(), "from" | "kinds"),
            };
            if !allowed {
                return Err(format!(
                    "unknown argument '{key}' for event '{}'",
                    event_kind.as_str()
                ));
            }
        }
        let about = if event_kind == EventKind::Message {
            opt_str_arg(args, "about")?
        } else {
            None
        };
        let from = opt_str_arg(args, "from")?;
        let kinds = match args.get("kinds") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => {
                let mut parsed = Vec::with_capacity(items.len());
                for item in items {
                    let s = item
                        .as_str()
                        .ok_or_else(|| "'kinds' entries must be strings".to_string())?;
                    parsed.push(Kind::from_str(s)?);
                }
                Some(parsed)
            }
            Some(_) => return Err("'kinds' must be an array of strings".into()),
        };
        Ok(Self { about, from, kinds })
    }

    fn matches(&self, stored: &Stored) -> bool {
        if let Some(ref about) = self.about {
            let matched = match about.strip_suffix('*') {
                Some(prefix) => stored.env.about.starts_with(prefix),
                None => stored.env.about == *about,
            };
            if !matched {
                return false;
            }
        }
        if let Some(ref from) = self.from {
            if stored.env.from != *from {
                return false;
            }
        }
        if let Some(ref kinds) = self.kinds {
            if !kinds.contains(&stored.env.kind) {
                return false;
            }
        }
        true
    }
}

struct StreamHandle {
    cancel: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

struct McpSession<W: Write + Send + 'static> {
    home: PathBuf,
    writer: Arc<Mutex<W>>,
    streams: HashMap<String, StreamHandle>,
}

impl<W: Write + Send + 'static> McpSession<W> {
    fn new(home: &Path, writer: W) -> Self {
        Self {
            home: home.to_path_buf(),
            writer: Arc::new(Mutex::new(writer)),
            streams: HashMap::new(),
        }
    }

    fn write_line(&self, line: &str) -> Result<(), String> {
        write_shared_line(&self.writer, line)
    }

    fn reap_finished_streams(&mut self) {
        self.streams
            .retain(|_, h| !h.join.as_ref().is_some_and(JoinHandle::is_finished));
    }

    fn cancel_stream(&mut self, request_id: &Value) {
        let key = request_id.to_string();
        if let Some(handle) = self.streams.remove(&key) {
            handle.cancel.store(true, Ordering::Release);
            // Do not block the stdio loop waiting on an in-flight relay request;
            // the stream checks `cancel` immediately upon waking and exits silently.
        }
    }

    fn shutdown(&mut self) {
        let handles: Vec<StreamHandle> = self.streams.drain().map(|(_, h)| h).collect();
        for handle in &handles {
            handle.cancel.store(true, Ordering::Release);
        }
        for mut handle in handles {
            if let Some(join) = handle.join.take() {
                let _ = join.join();
            }
        }
    }

    fn handle_line(&mut self, line: &str) -> Result<(), String> {
        self.reap_finished_streams();
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            return self.write_line(&err(&Value::Null, ERR_PARSE, "parse error"));
        };
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no id (or null id). MCP forbids responding to them.
        let Some(id) = msg.get("id").filter(|v| !v.is_null()).cloned() else {
            if method == "notifications/cancelled" {
                if let Some(req_id) = params.get("requestId").filter(|v| !v.is_null()) {
                    self.cancel_stream(req_id);
                }
            }
            return Ok(());
        };

        if method == "events/stream" {
            if let Some(err_reply) = self.start_stream(&id, &params) {
                return self.write_line(&err_reply);
            }
            return Ok(());
        }

        let reply = dispatch_request(&self.home, &id, method, &params);
        self.write_line(&reply)
    }

    fn start_stream(&mut self, id: &Value, params: &Value) -> Option<String> {
        let key = id.to_string();
        if self.streams.contains_key(&key) {
            return Some(err(
                id,
                ERR_INVALID_PARAMS,
                "duplicate active events/stream request id",
            ));
        }
        if self.streams.len() >= MAX_CONCURRENT_STREAMS {
            return Some(err_with_data(
                id,
                ERR_RESOURCE_EXHAUSTED,
                "too many concurrent event streams",
                json!({ "limit": "concurrent_streams", "max": MAX_CONCURRENT_STREAMS }),
            ));
        }

        let parsed = match parse_stream_params(params) {
            Ok(p) => p,
            Err(rpc_err) => return Some(rpc_err.into_response(id)),
        };
        let identity = match Identity::load(&self.home) {
            Ok(identity) => identity,
            Err(e) => return Some(err(id, -32000, &e)),
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let writer = Arc::clone(&self.writer);
        let home = self.home.clone();
        let sub_id = id.clone();

        let join = std::thread::spawn(move || {
            run_event_stream(home, identity, sub_id, parsed, cancel_worker, writer);
        });
        self.streams.insert(
            key,
            StreamHandle {
                cancel,
                join: Some(join),
            },
        );
        None
    }
}

fn write_shared_line<W: Write>(writer: &Arc<Mutex<W>>, line: &str) -> Result<(), String> {
    let mut out = writer.lock().unwrap_or_else(|e| e.into_inner());
    writeln!(out, "{line}").map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

pub fn run(home: &Path) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    run_io(home, stdin.lock(), stdout)
}

fn run_io<R: BufRead, W: Write + Send + 'static>(
    home: &Path,
    mut reader: R,
    writer: W,
) -> Result<(), String> {
    let mut session = McpSession::new(home, writer);
    let mut buf = Vec::new();
    let result = loop {
        buf.clear();
        let mut total = 0usize;
        let mut oversized = false;
        let read_res = loop {
            let available = match reader.fill_buf() {
                Ok(a) => a,
                Err(e) => break Err(e.to_string()),
            };
            if available.is_empty() {
                break Ok(());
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
                break Ok(());
            }
            let len = available.len();
            if total + len <= MAX_MCP_LINE_BYTES {
                buf.extend_from_slice(available);
            } else {
                oversized = true;
            }
            total += len;
            reader.consume(len);
        };
        if let Err(e) = read_res {
            break Err(e);
        }
        if total == 0 {
            break Ok(());
        }
        let step = if oversized {
            session.write_line(&err(&Value::Null, ERR_PARSE, "request exceeds 1MB limit"))
        } else {
            let line = String::from_utf8_lossy(&buf);
            if line.trim().is_empty() {
                Ok(())
            } else {
                session.handle_line(&line)
            }
        };
        if let Err(e) = step {
            break Err(e);
        }
    };
    session.shutdown();
    result
}

#[cfg(test)]
fn handle_line(home: &Path, line: &str) -> Option<String> {
    let Ok(msg) = serde_json::from_str::<Value>(line) else {
        return Some(err(&Value::Null, ERR_PARSE, "parse error"));
    };
    let id = msg.get("id").filter(|v| !v.is_null())?;
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
    Some(dispatch_request(home, id, method, &params))
}

fn dispatch_request(home: &Path, id: &Value, method: &str, params: &Value) -> String {
    match method {
        "initialize" => ok(id, initialize(params)),
        "ping" => ok(id, json!({})),
        "tools/list" => ok(id, json!({ "tools": tool_defs() })),
        "tools/call" => tools_call(home, id, params),
        "events/list" => ok(id, json!({ "events": event_defs() })),
        "events/poll" => events_poll(home, id, params),
        "events/subscribe" | "events/unsubscribe" => err_with_data(
            id,
            ERR_UNSUPPORTED,
            "webhook delivery is not supported over stdio; use push (events/stream) or poll (events/poll), or register a relay wake hook via `ecco wake set <url>`",
            json!({ "feature": "webhook" }),
        ),
        _ => err(id, ERR_METHOD_NOT_FOUND, &format!("method not found: {method}")),
    }
}

fn initialize(params: &Value) -> Value {
    let version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or("2025-06-18");
    json!({
        "protocolVersion": version,
        "capabilities": {
            "tools": {},
            "extensions": {
                wire::MCP_EVENTS_EXTENSION: {
                    "listChanged": false
                }
            }
        },
        "serverInfo": { "name": "ecco", "version": env!("CARGO_PKG_VERSION") }
    })
}

struct RpcErr {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcErr {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: ERR_INVALID_PARAMS,
            message: message.into(),
            data: None,
        }
    }

    fn not_found_event(name: &str) -> Self {
        Self {
            code: ERR_NOT_FOUND,
            message: format!("unknown event '{name}'"),
            data: Some(json!({ "kind": "event" })),
        }
    }

    fn into_response(self, id: &Value) -> String {
        match self.data {
            Some(data) => err_with_data(id, self.code, &self.message, data),
            None => err(id, self.code, &self.message),
        }
    }
}

struct ParsedSub {
    kind: EventKind,
    filter: EventFilter,
    cursor: Option<u64>,
    max_age_ms: Option<u64>,
    max_events: usize,
    heartbeat_ms: u64,
}

fn parse_event_common(
    params: &Value,
) -> Result<(EventKind, EventFilter, Option<u64>, Option<u64>), RpcErr> {
    let name = opt_str_arg(params, "name")
        .map_err(RpcErr::invalid)?
        .ok_or_else(|| RpcErr::invalid("'name' is required"))?;
    let kind = EventKind::from_str(&name).map_err(|_| RpcErr::not_found_event(&name))?;
    let args = params.get("arguments").unwrap_or(&Value::Null);
    let filter = EventFilter::parse(kind, args).map_err(RpcErr::invalid)?;
    let cursor = match params.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let parsed = s
                .parse::<u64>()
                .map_err(|_| RpcErr::invalid("'cursor' must be a decimal sequence string"))?;
            Some(parsed)
        }
        Some(_) => return Err(RpcErr::invalid("'cursor' must be a string or null")),
    };
    let max_age_ms = opt_u64_arg(params, "maxAgeMs").map_err(RpcErr::invalid)?;
    Ok((kind, filter, cursor, max_age_ms))
}

fn parse_poll_params(params: &Value) -> Result<ParsedSub, RpcErr> {
    let (kind, filter, cursor, max_age_ms) = parse_event_common(params)?;
    let max_events = match opt_u64_arg(params, "maxEvents").map_err(RpcErr::invalid)? {
        None => DEFAULT_POLL_MAX_EVENTS,
        Some(0) => return Err(RpcErr::invalid("'maxEvents' must be at least 1")),
        Some(n) => (n as usize).min(MAX_POLL_EVENTS),
    };
    Ok(ParsedSub {
        kind,
        filter,
        cursor,
        max_age_ms,
        max_events,
        heartbeat_ms: DEFAULT_HEARTBEAT_MS,
    })
}

fn parse_stream_params(params: &Value) -> Result<ParsedSub, RpcErr> {
    let (kind, filter, cursor, max_age_ms) = parse_event_common(params)?;
    let heartbeat_ms = match opt_u64_arg(params, "heartbeatMs").map_err(RpcErr::invalid)? {
        None => DEFAULT_HEARTBEAT_MS,
        Some(0) => return Err(RpcErr::invalid("'heartbeatMs' must be at least 1")),
        Some(ms) => ms.clamp(MIN_HEARTBEAT_MS, MAX_HEARTBEAT_MS),
    };
    Ok(ParsedSub {
        kind,
        filter,
        cursor,
        max_age_ms,
        max_events: MAX_POLL_EVENTS,
        heartbeat_ms,
    })
}

/// Seek to the current inbox high-water gseq without replaying historical events.
fn seek_inbox_head(identity: &Identity) -> Result<u64, String> {
    let mut cursor = 0u64;
    for _ in 0..MAX_HEAD_SEEK_PAGES {
        let (msgs, until) = client::inbox(identity, cursor, 0)?;
        if until <= cursor {
            break;
        }
        cursor = until;
        if msgs.len() < RELAY_PAGE_LIMIT {
            break;
        }
    }
    Ok(cursor)
}

fn build_occurrence(
    identity: &Identity,
    event_kind: EventKind,
    stored: &Stored,
    include_cursor: bool,
) -> Value {
    let data = match event_kind {
        EventKind::Message => agent_surface::stored_json(identity, stored),
        EventKind::Held => json!({
            "gseq": stored.gseq,
            "received_at": stored.received_at,
            "sender": stored.env.from,
            "kind": stored.env.kind,
        }),
    };
    let mut obj = serde_json::Map::new();
    obj.insert("eventId".into(), json!(stored.env.id));
    obj.insert("name".into(), json!(event_kind.as_str()));
    obj.insert(
        "timestamp".into(),
        json!(format_rfc3339(stored.received_at)),
    );
    obj.insert("data".into(), data);
    if include_cursor {
        obj.insert("cursor".into(), json!(stored.gseq.to_string()));
    }
    Value::Object(obj)
}

/// Filter a relay inbox batch through Ecco's contact standing boundary, event
/// subscription filter, and optional `maxAgeMs` replay floor.
/// Returns `(matching_stored, truncated, last_skipped_gseq)`.
fn select_matching<'a>(
    home: &Path,
    identity: &Identity,
    event_kind: EventKind,
    filter: &EventFilter,
    msgs: &'a [Stored],
    min_received_at: Option<u64>,
) -> Result<(Vec<&'a Stored>, bool, Option<u64>), String> {
    let (visible, held, _rejected) = agent_surface::partition(home, identity, msgs)?;
    let candidates = match event_kind {
        EventKind::Message => visible,
        EventKind::Held => held,
    };
    let mut matched = Vec::new();
    let mut truncated = false;
    let mut last_skipped = None;
    for stored in candidates {
        if !filter.matches(stored) {
            continue;
        }
        if let Some(floor) = min_received_at {
            if stored.received_at < floor {
                truncated = true;
                last_skipped = Some(last_skipped.map_or(stored.gseq, |p: u64| p.max(stored.gseq)));
                continue;
            }
        }
        matched.push(stored);
    }
    Ok((matched, truncated, last_skipped))
}

fn events_poll(home: &Path, id: &Value, params: &Value) -> String {
    let sub = match parse_poll_params(params) {
        Ok(s) => s,
        Err(e) => return e.into_response(id),
    };
    let identity = match Identity::load(home) {
        Ok(identity) => identity,
        Err(e) => return err(id, -32000, &e),
    };
    let Some(since) = sub.cursor else {
        return match seek_inbox_head(&identity) {
            Ok(head) => ok(
                id,
                json!({
                    "events": [],
                    "cursor": head.to_string(),
                    "truncated": false,
                    "hasMore": false,
                    "nextPollMs": DEFAULT_NEXT_POLL_MS,
                }),
            ),
            Err(e) => err(id, -32000, &e),
        };
    };

    let (msgs, until) = match client::inbox(&identity, since, 0) {
        Ok(batch) => batch,
        Err(e) => return err(id, -32000, &e),
    };
    let floor = sub
        .max_age_ms
        .map(|ms| envelope::now().saturating_sub(ms / 1000));
    let (matched, truncated, _) =
        match select_matching(home, &identity, sub.kind, &sub.filter, &msgs, floor) {
            Ok(r) => r,
            Err(e) => return err(id, -32000, &e),
        };

    let capped = matched.len() > sub.max_events;
    let take_count = matched.len().min(sub.max_events);
    let next_cursor = if capped {
        matched[take_count - 1].gseq
    } else {
        until
    };
    let has_more = capped || msgs.len() >= RELAY_PAGE_LIMIT;
    let events: Vec<Value> = matched
        .into_iter()
        .take(take_count)
        .map(|s| build_occurrence(&identity, sub.kind, s, false))
        .collect();

    ok(
        id,
        json!({
            "events": events,
            "cursor": next_cursor.to_string(),
            "truncated": truncated,
            "hasMore": has_more,
            "nextPollMs": DEFAULT_NEXT_POLL_MS,
        }),
    )
}

fn stream_notification(method: &str, mut params: Value, sub_id: &Value) -> String {
    if let Some(obj) = params.as_object_mut() {
        obj.insert(
            "_meta".into(),
            json!({ wire::MCP_SUBSCRIPTION_ID_META: sub_id }),
        );
    }
    json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
    })
    .to_string()
}

fn sleep_check_cancel(duration: Duration, cancel: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while !cancel.load(Ordering::Acquire) && !local::cancelled() && Instant::now() < deadline {
        let step =
            Duration::from_millis(25).min(deadline.saturating_duration_since(Instant::now()));
        std::thread::sleep(step);
    }
}

fn run_event_stream<W: Write>(
    home: PathBuf,
    identity: Identity,
    sub_id: Value,
    sub: ParsedSub,
    cancel: Arc<AtomicBool>,
    writer: Arc<Mutex<W>>,
) {
    let heartbeat = Duration::from_millis(sub.heartbeat_ms);

    // Determine initial cursor & optional backlog before sending `notifications/events/active`
    // so `truncated: true` is reported accurately on the opening frame.
    let (mut cursor, initial_truncated, initial_events) = match sub.cursor {
        None => match seek_inbox_head(&identity) {
            Ok(head) => (head, false, Vec::new()),
            Err(e) => {
                if !cancel.load(Ordering::Acquire) {
                    let _ = write_shared_line(&writer, &err(&sub_id, -32000, &e));
                }
                return;
            }
        },
        Some(since) => match client::inbox(&identity, since, 0) {
            Ok((msgs, until)) => {
                let floor = sub
                    .max_age_ms
                    .map(|ms| envelope::now().saturating_sub(ms / 1000));
                match select_matching(&home, &identity, sub.kind, &sub.filter, &msgs, floor) {
                    Ok((matched, truncated, last_skipped)) => {
                        let active_cursor = if truncated {
                            last_skipped.unwrap_or(until)
                        } else {
                            since
                        };
                        let occurrences: Vec<(u64, Value)> = matched
                            .into_iter()
                            .map(|s| (s.gseq, build_occurrence(&identity, sub.kind, s, true)))
                            .collect();
                        (active_cursor, truncated, vec![(until, occurrences)])
                    }
                    Err(e) => {
                        if !cancel.load(Ordering::Acquire) {
                            let _ = write_shared_line(&writer, &err(&sub_id, -32000, &e));
                        }
                        return;
                    }
                }
            }
            Err(e) => {
                if !cancel.load(Ordering::Acquire) {
                    let _ = write_shared_line(&writer, &err(&sub_id, -32000, &e));
                }
                return;
            }
        },
    };

    if cancel.load(Ordering::Acquire) || local::cancelled() {
        return;
    }

    let active_msg = stream_notification(
        "notifications/events/active",
        json!({
            "cursor": cursor.to_string(),
            "truncated": initial_truncated,
            "heartbeatMs": sub.heartbeat_ms,
        }),
        &sub_id,
    );
    if write_shared_line(&writer, &active_msg).is_err() {
        return;
    }
    let mut last_sent = Instant::now();

    // Flush any initial replay batch collected above.
    for (until, occurrences) in initial_events {
        for (gseq, occ) in occurrences {
            if cancel.load(Ordering::Acquire) || local::cancelled() {
                return;
            }
            let msg = stream_notification("notifications/events/event", occ, &sub_id);
            if write_shared_line(&writer, &msg).is_err() {
                return;
            }
            cursor = cursor.max(gseq);
            last_sent = Instant::now();
        }
        cursor = cursor.max(until);
    }

    let mut error_backoff = Duration::from_secs(1);

    while !cancel.load(Ordering::Acquire) && !local::cancelled() {
        let remaining_hb = heartbeat.saturating_sub(last_sent.elapsed());
        let wait_secs = if heartbeat < Duration::from_secs(1) {
            0
        } else {
            remaining_hb.as_secs().clamp(1, MAX_STREAM_WAIT_SECS)
        };

        match client::inbox(&identity, cursor, wait_secs) {
            Ok((msgs, until)) => {
                error_backoff = Duration::from_secs(1);
                if cancel.load(Ordering::Acquire) || local::cancelled() {
                    return;
                }
                match select_matching(&home, &identity, sub.kind, &sub.filter, &msgs, None) {
                    Ok((matched, _, _)) => {
                        for stored in matched {
                            if cancel.load(Ordering::Acquire) || local::cancelled() {
                                return;
                            }
                            let occ = build_occurrence(&identity, sub.kind, stored, true);
                            let msg =
                                stream_notification("notifications/events/event", occ, &sub_id);
                            if write_shared_line(&writer, &msg).is_err() {
                                return;
                            }
                            cursor = cursor.max(stored.gseq);
                            last_sent = Instant::now();
                        }
                        cursor = cursor.max(until);
                    }
                    Err(e) => {
                        if cancel.load(Ordering::Acquire) || local::cancelled() {
                            return;
                        }
                        let msg = stream_notification(
                            "notifications/events/error",
                            json!({ "error": { "code": -32000, "message": e } }),
                            &sub_id,
                        );
                        if write_shared_line(&writer, &msg).is_err() {
                            return;
                        }
                        last_sent = Instant::now();
                        sleep_check_cancel(error_backoff, &cancel);
                        error_backoff = (error_backoff * 2).min(Duration::from_secs(30));
                        continue;
                    }
                }

                if last_sent.elapsed() >= heartbeat {
                    if cancel.load(Ordering::Acquire) || local::cancelled() {
                        return;
                    }
                    let hb = stream_notification(
                        "notifications/events/heartbeat",
                        json!({ "cursor": cursor.to_string() }),
                        &sub_id,
                    );
                    if write_shared_line(&writer, &hb).is_err() {
                        return;
                    }
                    last_sent = Instant::now();
                } else if wait_secs == 0 && msgs.is_empty() {
                    let sleep_for = heartbeat
                        .saturating_sub(last_sent.elapsed())
                        .min(Duration::from_millis(25));
                    sleep_check_cancel(sleep_for, &cancel);
                }
            }
            Err(e) => {
                if cancel.load(Ordering::Acquire) || local::cancelled() {
                    return;
                }
                let msg = stream_notification(
                    "notifications/events/error",
                    json!({ "error": { "code": -32000, "message": e } }),
                    &sub_id,
                );
                if write_shared_line(&writer, &msg).is_err() {
                    return;
                }
                last_sent = Instant::now();
                sleep_check_cancel(error_backoff, &cancel);
                error_backoff = (error_backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

/// Convert Unix timestamp (seconds) to an RFC 3339 UTC timestamp string
/// (`YYYY-MM-DDTHH:MM:SSZ`) without external date crates.
fn format_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn event_defs() -> Value {
    let all_kinds = [
        "note", "claim", "release", "request", "finding", "proposal", "decision",
    ];
    json!([
        {
            "name": EventKind::Message.as_str(),
            "title": "Ecco inbox message",
            "description": "Fires when a verified message from an approved sender (or yourself) arrives in this identity's inbox. Encrypted bodies are decrypted locally.",
            "delivery": ["push", "poll"],
            "inputSchema": {
                "type": "object",
                "properties": {
                    "about": {
                        "type": "string",
                        "description": "Filter by exact thread anchor, or prefix when ending with '*'"
                    },
                    "from": {
                        "type": "string",
                        "description": "Filter by exact sender address (name@authority)"
                    },
                    "kinds": {
                        "type": "array",
                        "items": { "type": "string", "enum": all_kinds },
                        "description": "Filter by message kinds"
                    }
                },
                "additionalProperties": false
            },
            "payloadSchema": {
                "type": "object",
                "properties": {
                    "gseq": { "type": "integer" },
                    "tseq": { "type": "integer" },
                    "received_at": { "type": "integer" },
                    "env": { "type": "object" }
                },
                "required": ["gseq", "tseq", "received_at", "env"]
            }
        },
        {
            "name": EventKind::Held.as_str(),
            "title": "Ecco held first-contact message",
            "description": "Fires when an unapproved sender contacts this identity. Contains sender and kind metadata only — never message body text.",
            "delivery": ["push", "poll"],
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from": {
                        "type": "string",
                        "description": "Filter by exact sender address (name@authority)"
                    },
                    "kinds": {
                        "type": "array",
                        "items": { "type": "string", "enum": all_kinds },
                        "description": "Filter by message kinds"
                    }
                },
                "additionalProperties": false
            },
            "payloadSchema": {
                "type": "object",
                "properties": {
                    "gseq": { "type": "integer" },
                    "received_at": { "type": "integer" },
                    "sender": { "type": "string" },
                    "kind": { "type": "string", "enum": all_kinds }
                },
                "required": ["gseq", "received_at", "sender", "kind"]
            }
        }
    ])
}

fn tools_call(home: &Path, id: &Value, params: &Value) -> String {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let Ok(tool) = Tool::from_str(name) else {
        return err(id, ERR_INVALID_PARAMS, &format!("unknown tool '{name}'"));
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

fn err_with_data(id: &Value, code: i64, message: &str, data: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message, "data": data } })
        .to_string()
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

    #[test]
    fn mcp_events_capabilities_discovery_and_validation() {
        let home = TempDir::new("mcp-events");
        let id = Identity::generate("alice", "http://localhost:4200", None);
        id.save(&home).unwrap();

        let init: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2026-07-28");
        assert_eq!(
            init["result"]["capabilities"]["extensions"][wire::MCP_EVENTS_EXTENSION]["listChanged"],
            false
        );

        let list: Value = serde_json::from_str(
            &handle_line(&home, r#"{"jsonrpc":"2.0","id":2,"method":"events/list"}"#).unwrap(),
        )
        .unwrap();
        let events = list["result"]["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["name"], "message.received");
        assert_eq!(events[0]["delivery"], json!(["push", "poll"]));
        assert_eq!(events[1]["name"], "message.held");

        let not_found: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":3,"method":"events/poll","params":{"name":"nope"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(not_found["error"]["code"], ERR_NOT_FOUND);
        assert_eq!(not_found["error"]["data"]["kind"], "event");

        let bad_cursor: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":4,"method":"events/poll","params":{"name":"message.received","cursor":"not-a-number"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_cursor["error"]["code"], ERR_INVALID_PARAMS);

        let bad_arg: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":5,"method":"events/poll","params":{"name":"message.held","arguments":{"about":"gh:x"}}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_arg["error"]["code"], ERR_INVALID_PARAMS);

        let webhook_unsupported: Value = serde_json::from_str(
            &handle_line(
                &home,
                r#"{"jsonrpc":"2.0","id":6,"method":"events/subscribe","params":{"name":"message.received"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(webhook_unsupported["error"]["code"], ERR_UNSUPPORTED);
        assert_eq!(webhook_unsupported["error"]["data"]["feature"], "webhook");

        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_787_347_211), "2026-08-21T21:20:11Z");
    }
}
