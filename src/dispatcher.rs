//! Local durable dispatch: a trusted, allow-listed `request` starts your
//! handler, and its one result goes back as a correlated `finding` or
//! `proposal`. A request whose handler fails every attempt gets one
//! correlated `finding` that says so, never silence. Agent launch,
//! credentials, and permissions live in the handler.

use crate::{
    agent_surface::{self, BodyView},
    client,
    envelope::{self, Kind, Stored},
    identity::{self, ContactPolicy, Identity},
    local,
    session::{self, SendRequest},
    wire,
};
use handler::{Handler, HandlerResult};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

mod handler;

const MAX_ATTEMPTS: i64 = 4;
const MAX_REQUEST_TEXT_BYTES: usize = 64 * 1024;
pub const DEFAULT_TIMEOUT_SECONDS: u32 = 900;
pub const MAX_TIMEOUT_SECONDS: u32 = 86_400;
pub const DEFAULT_CONTEXT_BYTES: u32 = 24 * 1024;
pub const MAX_CONTEXT_BYTES: u32 = 1024 * 1024;
pub const DEFAULT_MAX_THREAD_REQUESTS: u32 = 8;
pub const MAX_THREAD_REQUESTS: u32 = 32;
pub const DEFAULT_THREAD_TTL_SECONDS: u32 = 3600;
pub const MAX_THREAD_TTL_SECONDS: u32 = 86_400;

const SQLITE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT OR IGNORE INTO state VALUES ('cursor','0');
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY,
  payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'received',
  attempts INTEGER NOT NULL DEFAULT 0,
  result TEXT,
  next_at INTEGER NOT NULL DEFAULT 0
);";

const SQLITE_READY: &str = "SELECT id,payload,result,attempts,status FROM jobs
     WHERE status IN (?1,?2,?3) AND next_at<=unixepoch() ORDER BY rowid LIMIT 20";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobStatus {
    Received,
    Running,
    Retrying,
    Notify,
    Completed,
    NeedsHuman,
    Failed,
}

impl JobStatus {
    const fn as_str(self) -> &'static str {
        match self {
            JobStatus::Received => "received",
            JobStatus::Running => "running",
            JobStatus::Retrying => "retrying",
            JobStatus::Notify => "notify",
            JobStatus::Completed => "completed",
            JobStatus::NeedsHuman => "needs-human",
            JobStatus::Failed => "failed",
        }
    }

    fn phase(self) -> Result<JobPhase, String> {
        match self {
            JobStatus::Received | JobStatus::Retrying => Ok(JobPhase::Execute),
            JobStatus::Notify => Ok(JobPhase::NotifyFailure),
            other => Err(format!("job status '{}' is not runnable", other.as_str())),
        }
    }
}

impl FromStr for JobStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "received" => Ok(JobStatus::Received),
            "running" => Ok(JobStatus::Running),
            "retrying" => Ok(JobStatus::Retrying),
            "notify" => Ok(JobStatus::Notify),
            "completed" => Ok(JobStatus::Completed),
            "needs-human" => Ok(JobStatus::NeedsHuman),
            "failed" => Ok(JobStatus::Failed),
            _ => Err(format!("unknown job status '{s}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Transition {
    status: JobStatus,
    attempts: i64,
    delay: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobPhase {
    Execute,
    NotifyFailure,
}

impl JobPhase {
    /// A notice stays `notify` while it is sent, so a crash never runs
    /// the handler again; the correlated check keeps it to one message.
    const fn in_flight_status(self) -> JobStatus {
        match self {
            JobPhase::Execute => JobStatus::Running,
            JobPhase::NotifyFailure => JobStatus::Notify,
        }
    }

    fn on_failure(self, attempt: i64) -> Transition {
        let exp = attempt.clamp(0, 12);
        match self {
            JobPhase::Execute if attempt >= MAX_ATTEMPTS => Transition {
                status: JobStatus::Notify,
                attempts: 0,
                delay: 0,
            },
            JobPhase::Execute => Transition {
                status: JobStatus::Retrying,
                attempts: attempt,
                delay: 2i64 << exp,
            },
            JobPhase::NotifyFailure if attempt >= MAX_ATTEMPTS => Transition {
                status: JobStatus::Failed,
                attempts: attempt,
                delay: 0,
            },
            JobPhase::NotifyFailure => Transition {
                status: JobStatus::Notify,
                attempts: attempt,
                delay: 2i64 << exp,
            },
        }
    }
}

#[derive(Clone, Copy)]
enum Correlation {
    Reply,
    FollowUp,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    allow: Vec<String>,
    work_dir: PathBuf,
    handler: Handler,
    timeout_seconds: u32,
    context_bytes: u32,
    max_thread_requests: u32,
    thread_ttl_seconds: u32,
}

pub struct ConfigureOptions {
    pub allow: Vec<String>,
    pub workdir: PathBuf,
    pub handler: PathBuf,
    pub handler_arg: Vec<String>,
    pub handler_env: Vec<String>,
    pub timeout_seconds: u32,
    pub thread_context_bytes: u32,
    pub max_thread_requests: u32,
    pub thread_ttl_seconds: u32,
}

fn config_path(home: &Path) -> PathBuf {
    home.join("dispatcher.json")
}

fn load_config(home: &Path) -> Result<Config, String> {
    let path = config_path(home);
    if !path.exists() {
        return Err("dispatcher is not configured; run ecco dispatcher configure".into());
    }
    let cfg: Config = serde_json::from_str(&local::read(&path, 65536)?)
        .map_err(|e| format!("invalid dispatcher config: {e}"))?;
    validate(home, &cfg)?;
    Ok(cfg)
}

fn validate(home: &Path, cfg: &Config) -> Result<(), String> {
    let authority = Identity::load(home)?.authority();
    if cfg.allow.is_empty()
        || cfg
            .allow
            .iter()
            .any(|a| wire::parse_addr(a).map_or(true, |(_, relay)| relay != authority))
    {
        return Err("dispatcher needs same-relay --allow addresses".into());
    }
    if !cfg.work_dir.is_absolute() || !cfg.work_dir.is_dir() || cfg.work_dir.parent().is_none() {
        return Err("--workdir must be an existing absolute directory other than /".into());
    }
    if !(1..=MAX_TIMEOUT_SECONDS).contains(&cfg.timeout_seconds)
        || !(1..=MAX_CONTEXT_BYTES).contains(&cfg.context_bytes)
        || !(1..=MAX_THREAD_REQUESTS).contains(&cfg.max_thread_requests)
        || !(1..=MAX_THREAD_TTL_SECONDS).contains(&cfg.thread_ttl_seconds)
    {
        return Err("invalid dispatcher limits".into());
    }
    cfg.handler.validate()
}

pub fn configure(home: &Path, options: ConfigureOptions) -> Result<(), String> {
    let cfg = Config {
        allow: options.allow,
        work_dir: options.workdir,
        handler: Handler {
            executable: options.handler.to_string_lossy().into_owned(),
            args: options.handler_arg,
            env: options.handler_env,
        },
        timeout_seconds: options.timeout_seconds,
        context_bytes: options.thread_context_bytes,
        max_thread_requests: options.max_thread_requests,
        thread_ttl_seconds: options.thread_ttl_seconds,
    };
    validate(home, &cfg)?;
    for addr in &cfg.allow {
        identity::contacts_set(home, addr, ContactPolicy::Approved)?;
    }
    local::write(
        &config_path(home),
        serde_json::to_string_pretty(&cfg).unwrap().as_bytes(),
    )?;
    println!(
        "dispatcher configured for {}; start it with ecco dispatcher run",
        cfg.allow.join(", ")
    );
    Ok(())
}

pub fn status(home: &Path) -> Result<(), String> {
    let cfg = load_config(home)?;
    println!("handler: {}", cfg.handler.executable);
    println!("allow:   {}", cfg.allow.join(", "));
    let db = database(home)?;
    let mut rows = db
        .prepare("SELECT status,count(*) FROM jobs GROUP BY status ORDER BY status")
        .map_err(|e| e.to_string())?;
    let counts = rows
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    for (status, count) in counts {
        println!("{status}: {count}");
    }
    Ok(())
}

fn database(home: &Path) -> Result<Connection, String> {
    let db = local::open_sqlite(
        &home.join("dispatcher.sqlite"),
        true,
        Duration::from_secs(5),
    )?;
    db.execute_batch(SQLITE_SCHEMA).map_err(|e| e.to_string())?;
    Ok(db)
}

fn cursor(db: &Connection) -> Result<u64, String> {
    db.query_row("SELECT value FROM state WHERE key='cursor'", [], |r| {
        r.get::<_, String>(0)
    })
    .map_err(|e| e.to_string())?
    .parse()
    .map_err(|e: std::num::ParseIntError| e.to_string())
}

fn usable_text(body: &Value) -> Option<String> {
    let text = body.get("text")?.as_str()?;
    (!text.is_empty() && text.len() <= MAX_REQUEST_TEXT_BYTES).then(|| text.to_owned())
}

/// Record allow-listed requests as jobs and advance the cursor in one
/// transaction, so a crash never skips or double-counts a request.
fn ingest(
    db: &mut Connection,
    home: &Path,
    id: &Identity,
    cfg: &Config,
    messages: &[Stored],
    next: u64,
) -> Result<(), String> {
    let (visible, _, _) = agent_surface::partition(home, id, messages)?;
    let tx = db.transaction().map_err(|e| e.to_string())?;
    for stored in visible {
        let env = &stored.env;
        if env.kind != Kind::Request
            || !env.to.contains(&id.addr())
            || !cfg.allow.contains(&env.from)
        {
            continue;
        }
        let status = match agent_surface::inspect_body(id, stored) {
            BodyView::Plaintext(body) | BodyView::Decrypted(body) => {
                if usable_text(&body).is_some() {
                    JobStatus::Received
                } else {
                    continue;
                }
            }
            BodyView::Undecryptable => JobStatus::NeedsHuman,
        };
        tx.execute(
            "INSERT OR IGNORE INTO jobs(id,payload,status) VALUES (?,?,?)",
            rusqlite::params![
                env.id,
                serde_json::to_string(stored).unwrap(),
                status.as_str()
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.execute(
        "UPDATE state SET value=? WHERE key='cursor'",
        [next.to_string()],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())
}

/// An encrypted body keeps `in_reply_to` inside the ciphertext, so read from
/// the decrypted view when sealed to us.
fn in_reply_to(id: &Identity, stored: &Stored) -> Option<String> {
    agent_surface::inspect_body(id, stored)
        .readable()?
        .get("in_reply_to")?
        .as_str()
        .map(str::to_owned)
}

fn context(
    home: &Path,
    id: &Identity,
    thread: &[Stored],
    request: &Stored,
    budget: usize,
) -> Result<Vec<Value>, String> {
    let (visible, _, _) = agent_surface::partition(home, id, thread)?;
    let by_id: BTreeMap<&str, &Stored> = visible.iter().map(|s| (s.env.id.as_str(), *s)).collect();
    let mut chain: Vec<&Stored> = Vec::new();
    let mut parent = in_reply_to(id, request);
    while let Some(found) = parent.as_deref().and_then(|p| by_id.get(p)) {
        if chain.iter().any(|c| c.env.id == found.env.id) {
            break;
        }
        chain.push(found);
        parent = in_reply_to(id, found);
    }
    let mut recent: Vec<&Stored> = visible
        .into_iter()
        .filter(|s| s.tseq < request.tseq && !chain.iter().any(|c| c.env.id == s.env.id))
        .collect();
    recent.sort_by_key(|s| std::cmp::Reverse(s.tseq));
    let mut chosen: Vec<(u64, Value)> = Vec::new();
    let mut spent = 0;
    for s in chain.into_iter().chain(recent) {
        let body = agent_surface::inspect_body(id, s).display_value();
        let text = body["text"].clone();
        spent += text.as_str().map_or(0, str::len);
        if spent > budget {
            break;
        }
        chosen.push((
            s.tseq,
            json!({ "id": s.env.id, "from": s.env.from, "kind": s.env.kind, "text": text }),
        ));
    }
    chosen.sort_by_key(|(tseq, _)| *tseq);
    Ok(chosen.into_iter().map(|(_, m)| m).collect())
}

fn correlated<'a>(
    id: &Identity,
    thread: &'a [Stored],
    request: &str,
    correlation: Correlation,
) -> Option<&'a Stored> {
    let self_addr = id.addr();
    thread.iter().find(|s| {
        s.env.from == self_addr
            && in_reply_to(id, s).as_deref() == Some(request)
            && match correlation {
                Correlation::FollowUp => s.env.kind == Kind::Request,
                Correlation::Reply => matches!(s.env.kind, Kind::Finding | Kind::Proposal),
            }
    })
}

fn follow_allowed(
    thread: &[Stored],
    request: &Stored,
    id: &Identity,
    cfg: &Config,
    now: u64,
) -> bool {
    let by_id: BTreeMap<_, _> = thread.iter().map(|s| (s.env.id.as_str(), s)).collect();
    let mut current = Some(request);
    let mut seen = BTreeSet::new();
    let mut count = 0;
    let mut first = u64::MAX;
    while let Some(stored) = current {
        let env = &stored.env;
        if !seen.insert(&env.id)
            || !((env.from == id.addr() && env.to.contains(&request.env.from))
                || (env.from == request.env.from && env.to.contains(&id.addr())))
        {
            return false;
        }
        if env.kind == Kind::Request {
            count += 1;
            first = first.min(stored.received_at);
        }
        current = match in_reply_to(id, stored) {
            Some(parent) => match by_id.get(parent.as_str()) {
                Some(s) => Some(*s),
                None => return false,
            },
            None => None,
        };
    }
    count > 0
        && count < cfg.max_thread_requests
        && now < first.saturating_add(cfg.thread_ttl_seconds as u64)
}

fn send_reply(
    home: &Path,
    id: &Identity,
    request: &Stored,
    kind: Kind,
    text: &str,
) -> Result<(), String> {
    session::send(
        home,
        id,
        SendRequest {
            about: request.env.about.clone(),
            kind,
            body: session::message_body(text.into(), Some(request.env.id.clone())),
            to: vec![request.env.from.clone()],
            encrypt: envelope::is_encrypted(&request.env.body),
            key: None,
        },
    )
    .map(|_| ())
}

fn trusted(home: &Path, id: &Identity, cfg: &Config, request: &Stored) -> Result<bool, String> {
    Ok(cfg.allow.contains(&request.env.from)
        && identity::standing(
            &identity::contacts_load(home)?,
            &id.addr(),
            &request.env.from,
        ) == identity::Standing::Trusted)
}

fn failure_text() -> String {
    format!(
        "This request was not handled. The handler failed {MAX_ATTEMPTS} times, so the dispatcher stopped trying. Send the request again later."
    )
}

fn notify_failure(
    home: &Path,
    id: &Identity,
    cfg: &Config,
    request: &Stored,
) -> Result<(), String> {
    if !trusted(home, id, cfg, request)? {
        return Ok(());
    }
    let thread = client::thread(id, &request.env.about)?;
    if correlated(id, &thread, &request.env.id, Correlation::Reply).is_some() {
        return Ok(());
    }
    send_reply(home, id, request, Kind::Finding, &failure_text())
}

enum ExecuteOutcome {
    Finished(JobStatus),
    Cancelled,
}

fn execute(
    db: &Connection,
    home: &Path,
    id: &Identity,
    cfg: &Config,
    request: &Stored,
    saved: Option<&str>,
) -> Result<ExecuteOutcome, String> {
    if !trusted(home, id, cfg, request)? {
        return Err("request sender is no longer trusted and allowed".into());
    }
    let thread = client::thread(id, &request.env.about)?;
    let replied = correlated(id, &thread, &request.env.id, Correlation::Reply).is_some();
    if replied && saved.is_none() {
        return Ok(ExecuteOutcome::Finished(JobStatus::Completed));
    }
    let result = if let Some(saved) = saved {
        HandlerResult::decode(serde_json::from_str(saved).map_err(|e| e.to_string())?)?
    } else {
        let text = agent_surface::inspect_body(id, request)
            .readable()
            .and_then(usable_text)
            .ok_or("request has no usable text")?;
        let input = json!({
            "schema": wire::DISPATCH,
            "type": "request",
            "envelope": {
                "id": request.env.id,
                "from": request.env.from,
                "about": request.env.about,
                "text": text,
            },
            "thread": context(home, id, &thread, request, cfg.context_bytes as usize)?,
        });
        let result = match cfg.handler.run(
            &cfg.work_dir,
            &input,
            Duration::from_secs(cfg.timeout_seconds as u64),
        ) {
            Ok(result) => result,
            Err(local::ProcessError::Cancelled) => return Ok(ExecuteOutcome::Cancelled),
            Err(local::ProcessError::Failed(e)) => return Err(e),
        };
        db.execute(
            "UPDATE jobs SET result=? WHERE id=?",
            rusqlite::params![serde_json::to_string(&result).unwrap(), request.env.id],
        )
        .map_err(|e| e.to_string())?;
        result
    };
    if !replied {
        send_reply(home, id, request, result.kind(), result.text())?;
    }
    if let Some(text) = result.follow_up() {
        if correlated(id, &thread, &request.env.id, Correlation::FollowUp).is_none()
            && follow_allowed(&thread, request, id, cfg, envelope::now())
        {
            send_reply(home, id, request, Kind::Request, text)?;
        }
    }
    Ok(ExecuteOutcome::Finished(match result {
        HandlerResult::Proposal { .. } => JobStatus::NeedsHuman,
        HandlerResult::Finding { .. } => JobStatus::Completed,
    }))
}

fn process_ready(
    db: &mut Connection,
    home: &Path,
    id: &Identity,
    cfg: &Config,
) -> Result<(), String> {
    let jobs: Vec<(String, String, Option<String>, i64, String)> = db
        .prepare(SQLITE_READY)
        .map_err(|e| e.to_string())?
        .query_map(
            rusqlite::params![
                JobStatus::Received.as_str(),
                JobStatus::Retrying.as_str(),
                JobStatus::Notify.as_str()
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    for (job_id, payload, saved, attempts, raw_status) in jobs {
        if local::cancelled() {
            break;
        }
        let parsed = (|| -> Result<(Stored, JobPhase), String> {
            let request: Stored = serde_json::from_str(&payload).map_err(|e| e.to_string())?;
            let phase = JobStatus::from_str(&raw_status)?.phase()?;
            Ok((request, phase))
        })();
        let (request, phase) = match parsed {
            Ok(v) => v,
            Err(e) => {
                eprintln!("dispatcher corrupt job {job_id}: {e}; marking failed");
                db.execute(
                    "UPDATE jobs SET status=?1,next_at=0 WHERE id=?2",
                    rusqlite::params![JobStatus::Failed.as_str(), job_id],
                )
                .map_err(|e| e.to_string())?;
                continue;
            }
        };
        let attempt = attempts + 1;
        db.execute(
            "UPDATE jobs SET status=?,attempts=? WHERE id=?",
            rusqlite::params![phase.in_flight_status().as_str(), attempt, request.env.id],
        )
        .map_err(|e| e.to_string())?;
        let next = match phase {
            JobPhase::NotifyFailure => match notify_failure(home, id, cfg, &request) {
                Ok(()) => Transition {
                    status: JobStatus::Failed,
                    attempts: attempt,
                    delay: 0,
                },
                Err(e) => {
                    eprintln!("dispatcher request {}: failure notice: {e}", request.env.id);
                    phase.on_failure(attempt)
                }
            },
            JobPhase::Execute => match execute(db, home, id, cfg, &request, saved.as_deref()) {
                Ok(ExecuteOutcome::Finished(status)) => Transition {
                    status,
                    attempts: attempt,
                    delay: 0,
                },
                Ok(ExecuteOutcome::Cancelled) => Transition {
                    status: JobStatus::Retrying,
                    attempts,
                    delay: 0,
                },
                Err(e) => {
                    eprintln!("dispatcher request {}: {e}", request.env.id);
                    phase.on_failure(attempt)
                }
            },
        };
        db.execute(
            "UPDATE jobs SET status=?,attempts=?,next_at=unixepoch()+? WHERE id=?",
            rusqlite::params![
                next.status.as_str(),
                next.attempts,
                next.delay,
                request.env.id
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn next_poll_wait(db: &Connection) -> u64 {
    let next_at: Option<i64> = db
        .query_row(
            "SELECT MIN(next_at) FROM jobs WHERE status IN (?1,?2,?3)",
            rusqlite::params![
                JobStatus::Received.as_str(),
                JobStatus::Retrying.as_str(),
                JobStatus::Notify.as_str()
            ],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    match next_at {
        None => 20,
        Some(ts) => {
            let now = envelope::now() as i64;
            ts.saturating_sub(now).clamp(0, 20) as u64
        }
    }
}

pub fn run(home: &Path, once: bool) -> Result<(), String> {
    let cfg = load_config(home)?;
    let id = Identity::load(home)?;
    local::ensure_private_dir(home)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(home.join("dispatcher.lock"))
        .map_err(|e| e.to_string())?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("another dispatcher owns this identity".into());
    }
    local::install_signals();
    let mut db = database(home)?;
    db.execute(
        "UPDATE jobs SET status=?1,next_at=0 WHERE status=?2",
        rusqlite::params![JobStatus::Retrying.as_str(), JobStatus::Running.as_str()],
    )
    .map_err(|e| e.to_string())?;
    loop {
        if local::cancelled() {
            return Ok(());
        }
        let step = (|| {
            let wait = if once { 0 } else { next_poll_wait(&db) };
            let cur = cursor(&db)?;
            let (messages, until) = client::inbox(&id, cur, wait)?;
            ingest(&mut db, home, &id, &cfg, &messages, until)?;
            process_ready(&mut db, home, &id, &cfg)
        })();
        match step {
            Ok(()) if once => return Ok(()),
            Ok(()) => {}
            Err(e) if once => return Err(e),
            Err(_) if local::cancelled() => return Ok(()),
            Err(e) => {
                eprintln!("dispatcher retry: {e}");
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::TempDir;

    fn test_config(home: &Path, peer: &str) -> Config {
        Config {
            allow: vec![peer.into()],
            work_dir: home.to_path_buf(),
            handler: Handler {
                executable: "/bin/true".into(),
                args: vec![],
                env: vec![],
            },
            timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
            context_bytes: DEFAULT_CONTEXT_BYTES,
            max_thread_requests: DEFAULT_MAX_THREAD_REQUESTS,
            thread_ttl_seconds: DEFAULT_THREAD_TTL_SECONDS,
        }
    }

    fn test_home(tag: &str) -> (TempDir, Identity) {
        let home = TempDir::new(tag);
        let id = Identity::generate("me", "https://relay.test", None);
        id.save(&home).unwrap();
        identity::contacts_set(&home, "peer@relay.test", ContactPolicy::Approved).unwrap();
        (home, id)
    }

    fn request(id: &Identity, from: &str, n: u64, body: Value) -> Stored {
        Stored {
            gseq: n,
            tseq: n,
            received_at: 100,
            env: envelope::Envelope::seal(
                "topic".into(),
                body,
                from.into(),
                Kind::Request,
                vec![],
                vec![id.addr()],
                100,
                &id.agent_key(),
            ),
        }
    }

    #[test]
    fn job_phase_transitions_reset_attempts_across_execute_and_notify_phases() {
        assert_eq!(
            JobPhase::Execute.on_failure(1),
            Transition {
                status: JobStatus::Retrying,
                attempts: 1,
                delay: 4
            }
        );
        assert_eq!(
            JobPhase::Execute.on_failure(4),
            Transition {
                status: JobStatus::Notify,
                attempts: 0,
                delay: 0
            }
        );
        assert_eq!(
            JobPhase::NotifyFailure.on_failure(1),
            Transition {
                status: JobStatus::Notify,
                attempts: 1,
                delay: 4
            }
        );
        assert_eq!(
            JobPhase::NotifyFailure.on_failure(4),
            Transition {
                status: JobStatus::Failed,
                attempts: 4,
                delay: 0
            }
        );
    }

    proptest::proptest! {
        #[test]
        fn job_phase_backoff_never_overflows_and_always_terminates(attempt in -1000i64..1000i64) {
            let exec = JobPhase::Execute.on_failure(attempt);
            proptest::prop_assert!(exec.delay >= 0);
            if attempt >= MAX_ATTEMPTS {
                proptest::prop_assert_eq!(exec.status, JobStatus::Notify);
                proptest::prop_assert_eq!(exec.attempts, 0);
            }
            let notify = JobPhase::NotifyFailure.on_failure(attempt);
            proptest::prop_assert!(notify.delay >= 0);
            if attempt >= MAX_ATTEMPTS {
                proptest::prop_assert_eq!(notify.status, JobStatus::Failed);
            }
        }
    }

    #[test]
    fn configuration_is_validated_against_the_identity_and_filesystem() {
        let (home, _) = test_home("dispatch-validate");
        let good = test_config(&home, "peer@relay.test");
        validate(&home, &good).unwrap();
        let foreign = Config {
            allow: vec!["peer@other.test".into()],
            ..good.clone()
        };
        assert!(validate(&home, &foreign).is_err());
        let relative = Config {
            work_dir: PathBuf::from("repo"),
            ..good.clone()
        };
        assert!(validate(&home, &relative).is_err());
        let root = Config {
            work_dir: PathBuf::from("/"),
            ..good.clone()
        };
        assert!(validate(&home, &root).is_err());
        let limits = Config {
            timeout_seconds: 0,
            ..good.clone()
        };
        assert!(validate(&home, &limits).is_err());
        assert!(serde_json::from_str::<Config>(r#"{"allow":[],"extra":1}"#).is_err());
    }

    #[test]
    fn handler_context_is_the_reply_chain_then_recent_messages_within_the_budget() {
        let (home, id) = test_home("dispatch-context");
        let peer = "peer@relay.test";
        let make = |from: &str, kind: Kind, text: &str, parent: Option<&str>, n: u64| Stored {
            gseq: n,
            tseq: n,
            received_at: n,
            env: envelope::Envelope::seal(
                "topic".into(),
                session::message_body(text.into(), parent.map(str::to_string)),
                from.into(),
                kind,
                vec![],
                vec![id.addr()],
                n,
                &id.agent_key(),
            ),
        };
        let texts = |messages: &[Value]| -> Vec<String> {
            messages
                .iter()
                .map(|m| m["text"].as_str().unwrap().to_string())
                .collect()
        };
        let first = make(peer, Kind::Request, "first", None, 1);
        let answer = make(&id.addr(), Kind::Finding, "answer", Some(&first.env.id), 2);
        let stranger = make("stranger@relay.test", Kind::Note, "held", None, 3);
        let sealed = Stored {
            gseq: 4,
            tseq: 4,
            received_at: 4,
            env: envelope::Envelope::seal(
                "topic".into(),
                envelope::seal_body(
                    &json!({"text":"sealed to me"}),
                    &[(id.addr(), id.root_key().verifying_key())],
                )
                .unwrap(),
                peer.into(),
                Kind::Note,
                vec![],
                vec![id.addr()],
                4,
                &id.agent_key(),
            ),
        };
        let chatter: Vec<Stored> = (5..=30)
            .map(|n| make(peer, Kind::Note, &format!("chatter {n}"), None, n))
            .collect();
        let follow = make(peer, Kind::Request, "second", Some(&answer.env.id), 31);
        let after = make(peer, Kind::Note, "after", None, 32);
        let mut thread = vec![first, answer, stranger, sealed];
        thread.extend(chatter);
        thread.push(follow.clone());
        thread.push(after);

        let all = context(&home, &id, &thread, &follow, 1 << 20).unwrap();
        assert_eq!(all.len(), 29);
        assert_eq!(texts(&all[..3]), ["first", "answer", "sealed to me"]);
        assert_eq!(texts(&all[28..]), ["chatter 30"]);

        let tight = context(
            &home,
            &id,
            &thread,
            &follow,
            "first".len() + "answer".len() + "chatter 30".len() + 3,
        )
        .unwrap();
        assert_eq!(texts(&tight), ["first", "answer", "chatter 30"]);

        let fresh = make(peer, Kind::Request, "new topic", None, 33);
        thread.push(fresh.clone());
        let recent = context(&home, &id, &thread, &fresh, "after".len() + "second".len()).unwrap();
        assert_eq!(texts(&recent), ["second", "after"]);
        assert!(context(&home, &id, &thread, &fresh, 1).unwrap().is_empty());
    }

    #[test]
    fn follow_ups_enforce_count_age_lineage_and_work_on_encrypted_chains() {
        let id = Identity::generate("me", "https://relay.test", None);
        let peer = "peer@relay.test";
        let cfg = Config {
            max_thread_requests: 3,
            thread_ttl_seconds: 300,
            ..test_config(Path::new("/tmp"), peer)
        };
        let make =
            |from: &str, to: &str, kind: Kind, parent: Option<&str>, time: u64, encrypt: bool| {
                let plain = session::message_body("request".into(), parent.map(str::to_string));
                let body = if encrypt {
                    envelope::seal_body(&plain, &[(id.addr(), id.root_key().verifying_key())])
                        .unwrap()
                } else {
                    plain
                };
                Stored {
                    gseq: time,
                    tseq: time,
                    received_at: time,
                    env: envelope::Envelope::seal(
                        "topic".into(),
                        body,
                        from.into(),
                        kind,
                        vec![],
                        vec![to.into()],
                        time,
                        &id.agent_key(),
                    ),
                }
            };

        for encrypt in [false, true] {
            let root = make(peer, &id.addr(), Kind::Request, None, 100, encrypt);
            let answer = make(
                &id.addr(),
                peer,
                Kind::Finding,
                Some(&root.env.id),
                101,
                encrypt,
            );
            let next = make(
                peer,
                &id.addr(),
                Kind::Request,
                Some(&answer.env.id),
                102,
                encrypt,
            );
            let thread = vec![root, answer, next.clone()];
            assert!(follow_allowed(&thread, &next, &id, &cfg, 200));
            assert!(!follow_allowed(&thread, &next, &id, &cfg, 400));
            let short = Config {
                max_thread_requests: 2,
                ..cfg.clone()
            };
            assert!(!follow_allowed(&thread, &next, &id, &short, 200));
            assert!(!follow_allowed(&thread[1..], &next, &id, &cfg, 200));
            let mut foreign = thread.clone();
            foreign[0].env.from = "stranger@relay.test".into();
            assert!(!follow_allowed(&foreign, &next, &id, &cfg, 200));
        }
    }

    #[test]
    fn contact_policy_and_job_cursor_commit_together() {
        let (home, id) = test_home("dispatch-cursor");
        let cfg = test_config(&home, "peer@relay.test");
        let text = json!({"text":"request"});
        let mut db = database(&home).unwrap();
        ingest(
            &mut db,
            &home,
            &id,
            &cfg,
            &[
                request(&id, "peer@relay.test", 1, text.clone()),
                request(&id, "held@relay.test", 2, text.clone()),
            ],
            2,
        )
        .unwrap();
        assert_eq!(cursor(&db).unwrap(), 2);
        let count: i64 = db
            .query_row("SELECT count(*) FROM jobs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);

        db.execute_batch("CREATE TRIGGER stop_insert BEFORE INSERT ON jobs BEGIN SELECT RAISE(ABORT,'stop'); END;").unwrap();
        assert!(ingest(
            &mut db,
            &home,
            &id,
            &cfg,
            &[request(&id, "peer@relay.test", 3, text)],
            3
        )
        .is_err());
        assert_eq!(cursor(&db).unwrap(), 2);
    }

    #[test]
    fn encrypted_requests_are_decrypted_and_undecryptable_ones_need_a_human() {
        let (home, id) = test_home("dispatch-enc");
        let cfg = test_config(&home, "peer@relay.test");
        let readable = envelope::seal_body(
            &json!({"text":"secret request"}),
            &[(id.addr(), id.root_key().verifying_key())],
        )
        .unwrap();
        let mut db = database(&home).unwrap();
        let sealed = request(&id, "peer@relay.test", 1, readable);
        ingest(&mut db, &home, &id, &cfg, std::slice::from_ref(&sealed), 1).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT status FROM jobs WHERE id=?",
                [&sealed.env.id],
                |r| { r.get::<_, String>(0) }
            )
            .unwrap(),
            "received"
        );
        assert_eq!(
            agent_surface::inspect_body(&id, &sealed)
                .readable()
                .and_then(usable_text)
                .as_deref(),
            Some("secret request")
        );

        let stranger = Identity::generate("other", "https://relay.test", None);
        let sealed_elsewhere = envelope::seal_body(
            &json!({"text":"not for us"}),
            &[(id.addr(), stranger.root_key().verifying_key())],
        )
        .unwrap();
        let unreadable = request(&id, "peer@relay.test", 2, sealed_elsewhere);
        ingest(
            &mut db,
            &home,
            &id,
            &cfg,
            std::slice::from_ref(&unreadable),
            2,
        )
        .unwrap();
        assert_eq!(
            db.query_row(
                "SELECT status FROM jobs WHERE id=?",
                [&unreadable.env.id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "needs-human"
        );
        assert_eq!(cursor(&db).unwrap(), 2);
    }
}
