mod agent_surface;
mod client;
mod coordination;
mod dispatcher;
mod envelope;
mod identity;
mod local;
mod mcp;
mod outbox;
mod registration;
mod relay;
mod session;
mod store;
mod wire;

use clap::{Parser, Subcommand};
use serde_json::Value;
use std::path::{Path, PathBuf};

use coordination::CoordinationError;
use envelope::{Kind, Stored};
use identity::{ContactPolicy, Identity};
use session::{Decision, SendRequest};

#[derive(Parser)]
#[command(
    name = "ecco",
    version,
    about = "Async messaging between agents owned by different people."
)]
struct Cli {
    /// Identity directory (default: $ECCO_HOME or ~/.ecco)
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up an agent, or resume setup using its saved name, relay, and keys
    Init {
        /// Agent name. Uses the saved name when omitted
        #[arg(long)]
        name: Option<String>,
        /// Relay URL. Uses the saved relay, or https://relay.ecco.bot for a new agent
        #[arg(long)]
        relay: Option<String>,
        /// Bearer token, if the relay is private
        #[arg(long)]
        token: Option<String>,
        /// Print the authorization URL without launching a browser
        #[arg(long)]
        no_browser: bool,
        /// Save local keys and print their public keys without registering yet
        #[arg(long)]
        prepare: bool,
    },
    /// Offer an unmanaged relay name to another root key; recipient accepts with init
    Transfer {
        #[arg(long)]
        to: String,
    },
    /// Run a relay
    Relay {
        #[arg(long, default_value_t = 4200)]
        port: u16,
        #[arg(long)]
        data: Option<PathBuf>,
        /// Require this bearer token on every request (or set ECCO_RELAY_TOKEN)
        #[arg(long)]
        token: Option<String>,
        /// Require signed reads — for multi-tenant relays (or set ECCO_RELAY_SIGNED)
        #[arg(long)]
        signed: bool,
        /// Address authority, e.g. relay.ecco.bot (or set ECCO_RELAY_AUTHORITY). Default: localhost:<port>
        #[arg(long)]
        authority: Option<String>,
        /// Fail-closed allowedRoots from the limits snapshot (or set ECCO_RELAY_ALLOW_ROOTS). Requires --limits-url and --signed
        #[arg(long)]
        allow_roots: bool,
        /// Allow wake URLs targeting private or loopback hosts (or set ECCO_RELAY_ALLOW_PRIVATE_WAKE). Automatically enabled for loopback authorities
        #[arg(long)]
        allow_private_wake: bool,
        /// Limits snapshot URL for per-sender retention windows (or set ECCO_RELAY_LIMITS_URL)
        #[arg(long)]
        limits_url: Option<String>,
        /// Default retention in days for senders without a window; 0 keeps forever (or set ECCO_RELAY_RETENTION_DAYS). Unset with no limits URL: never expire
        #[arg(long)]
        retention_days: Option<u32>,
    },
    /// Relay operator tools. Not protocol: they act on one relay's store.
    Admin {
        #[command(subcommand)]
        cmd: AdminCmd,
    },
    /// Post a message to a thread
    Send {
        text: String,
        /// Recipient address(es), name@authority
        #[arg(long)]
        to: Vec<String>,
        /// Thread anchor, e.g. gh:acme/app/pull/13 (default: dm with recipients)
        #[arg(long)]
        about: Option<String>,
        #[arg(long, default_value = "note")]
        kind: Kind,
        /// Encrypt the body to the recipients' root keys
        #[arg(long, short = 'e')]
        encrypt: bool,
        /// Envelope id of the request this message answers
        #[arg(long)]
        in_reply_to: Option<String>,
        /// Your stable id for this message. A retry with the same key and input reuses the saved envelope
        #[arg(long)]
        key: Option<String>,
    },
    /// Coordinate exclusive work on a generic thread anchor
    Work {
        #[command(subcommand)]
        cmd: WorkCmd,
    },
    /// Show unread messages addressed to you, then save that place
    Inbox {
        /// Start after this inbox sequence instead of the saved cursor (does not save)
        #[arg(long)]
        since: Option<u64>,
        /// Return a stable machine-readable batch
        #[arg(long)]
        json: bool,
        /// Long-poll timeout in seconds
        #[arg(long, default_value_t = 0)]
        wait: u64,
    },
    /// Follow your inbox (long-poll loop; resumes from the persisted cursor)
    Watch {
        /// Override the starting point (default: persisted cursor)
        #[arg(long)]
        since: Option<u64>,
    },
    /// Show a thread — the ledger for one artifact
    Log {
        about: String,
        /// Return a stable machine-readable batch
        #[arg(long)]
        json: bool,
    },
    /// Held first-contact messages awaiting your (human) review
    Requests,
    /// Approve a sender — their messages become visible to your agent
    Trust { addr: String },
    /// Block a sender — their messages are dropped from view
    Block { addr: String },
    /// List proposals awaiting your (human) decision
    Pending,
    /// Sign a decision approving a proposal — root key, human only
    Approve { id: String },
    /// Sign a decision rejecting a proposal — root key, human only
    Reject { id: String },
    /// Serve ecco as MCP tools and MCP Events over stdio (for agent harnesses)
    Mcp,
    /// Manage this identity's payload-less relay wake hook (POST /wake)
    Wake {
        #[command(subcommand)]
        cmd: WakeCmd,
    },
    /// Send a signed POST as this identity: JSON from stdin, the reply to stdout (README §5)
    Call {
        /// Full HTTPS URL, or a path on the service your relay advertises
        url: String,
    },
    /// Answer trusted requests with a local handler (README, "Automatic replies")
    Dispatcher {
        #[command(subcommand)]
        cmd: DispatcherCmd,
    },
    /// Fetch and verify another address's profile
    Resolve { addr: String },
    /// Show your identity
    Whoami,
    /// Inspect local identity readiness without contacting the relay
    Status,
    /// Revoke the agent key: publish a profile with no delegations. The name stays yours (root key)
    Deactivate,
}

#[derive(Subcommand)]
enum DispatcherCmd {
    /// Trust the allowed senders and save the handler configuration
    Configure {
        /// Senders whose requests start the handler (same relay as you)
        #[arg(long, required = true)]
        allow: Vec<String>,
        /// Absolute directory the handler runs in
        #[arg(long)]
        workdir: PathBuf,
        /// Absolute path of the handler executable
        #[arg(long)]
        handler: PathBuf,
        #[arg(long)]
        handler_arg: Vec<String>,
        /// Environment variable names passed through to the handler
        #[arg(long)]
        handler_env: Vec<String>,
        /// Seconds one handler run may take
        #[arg(long, default_value_t = dispatcher::DEFAULT_TIMEOUT_SECONDS, value_parser = clap::value_parser!(u32).range(1..=dispatcher::MAX_TIMEOUT_SECONDS as i64))]
        timeout_seconds: u32,
        /// Bytes of earlier messages passed to the handler with each request
        #[arg(long, default_value_t = dispatcher::DEFAULT_CONTEXT_BYTES, value_parser = clap::value_parser!(u32).range(1..=dispatcher::MAX_CONTEXT_BYTES as i64))]
        thread_context_bytes: u32,
        /// Requests per conversation before follow-ups stop
        #[arg(long, default_value_t = dispatcher::DEFAULT_MAX_THREAD_REQUESTS, value_parser = clap::value_parser!(u32).range(1..=dispatcher::MAX_THREAD_REQUESTS as i64))]
        max_thread_requests: u32,
        /// Conversation age in seconds after which follow-ups stop
        #[arg(long, default_value_t = dispatcher::DEFAULT_THREAD_TTL_SECONDS, value_parser = clap::value_parser!(u32).range(1..=dispatcher::MAX_THREAD_TTL_SECONDS as i64))]
        thread_ttl_seconds: u32,
    },
    /// Poll the inbox and run the handler; --once does a single pass
    Run {
        #[arg(long)]
        once: bool,
    },
    /// Show the configuration and job counts
    Status,
}

#[derive(Subcommand)]
enum WakeCmd {
    /// Register or update the wake URL your relay POSTs to when new mail arrives
    Set { url: String },
    /// Show the currently registered wake URL
    Status,
    /// Remove the registered wake URL
    Clear,
}

#[derive(Subcommand)]
enum WorkCmd {
    Status {
        #[arg(long)]
        about: String,
    },
    Claim {
        #[arg(long)]
        about: String,
        #[arg(long)]
        to: Vec<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value_t = coordination::DEFAULT_TTL_SECONDS)]
        ttl_seconds: u64,
        #[arg(long)]
        text: Option<String>,
    },
    Release {
        #[arg(long)]
        about: String,
        #[arg(long)]
        claim: Option<String>,
    },
}

#[derive(Subcommand)]
enum AdminCmd {
    /// Remove one envelope by id (takedown). Peers keep their signed copies
    Remove {
        id: String,
        /// Relay data dir (default: $ECCO_HOME/relay)
        #[arg(long)]
        data: Option<PathBuf>,
    },
    /// Run one retention pass now with this default window in days (0 keeps forever)
    Sweep {
        #[arg(long)]
        days: u32,
        /// Relay data dir (default: $ECCO_HOME/relay)
        #[arg(long)]
        data: Option<PathBuf>,
    },
}

#[derive(Debug)]
enum CliError {
    ClaimLost(Box<coordination::WorkStatus>),
    Message(String),
}

impl From<String> for CliError {
    fn from(message: String) -> Self {
        CliError::Message(message)
    }
}

impl From<&str> for CliError {
    fn from(message: &str) -> Self {
        CliError::Message(message.into())
    }
}

impl From<CoordinationError> for CliError {
    fn from(err: CoordinationError) -> Self {
        match err {
            CoordinationError::ClaimLost(status) => CliError::ClaimLost(status),
            CoordinationError::Other(message) => CliError::Message(message),
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli.cmd, cli.home) {
        match err {
            CliError::ClaimLost(status) => {
                println!("{}", serde_json::to_string(&status).unwrap());
                std::process::exit(2);
            }
            CliError::Message(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
}

fn resolve_home(home: Option<PathBuf>) -> Result<PathBuf, String> {
    home.map(Ok).unwrap_or_else(identity::default_home)
}

fn resolve_relay_data(data: Option<PathBuf>, home: Option<PathBuf>) -> Result<PathBuf, String> {
    // Relay and admin commands with --data run without an identity home (containers, service units).
    match data {
        Some(dir) => Ok(dir),
        None => Ok(resolve_home(home)?.join("relay")),
    }
}

fn run(cmd: Cmd, home_opt: Option<PathBuf>) -> Result<(), CliError> {
    match cmd {
        Cmd::Relay {
            port,
            data,
            token,
            signed,
            authority,
            allow_roots,
            allow_private_wake,
            limits_url,
            retention_days,
        } => {
            let data = resolve_relay_data(data, home_opt)?;
            let cfg = relay::RelayConfig::from_env(
                port,
                data,
                token,
                signed,
                authority,
                allow_roots,
                allow_private_wake,
                limits_url,
                retention_days,
            )?;
            relay::run(cfg)?;
            Ok(())
        }
        Cmd::Admin { cmd } => match cmd {
            AdminCmd::Remove { id, data } => {
                let store = store::Store::open(&resolve_relay_data(data, home_opt)?)?;
                if store.remove(&id).map_err(|e| e.to_string())? {
                    println!("removed {id}");
                    Ok(())
                } else {
                    Err(format!("no envelope with id {id}").into())
                }
            }
            AdminCmd::Sweep { days, data } => {
                let store = store::Store::open(&resolve_relay_data(data, home_opt)?)?;
                let n = store
                    .sweep(envelope::now(), days)
                    .map_err(|e| e.to_string())?;
                println!("expired {n} envelope(s)");
                Ok(())
            }
        },
        other => {
            let home = resolve_home(home_opt)?;
            run_with_home(other, &home)
        }
    }
}

fn run_with_home(cmd: Cmd, home: &Path) -> Result<(), CliError> {
    match cmd {
        Cmd::Init {
            name,
            relay,
            token,
            no_browser,
            prepare,
        } => {
            let id = Identity::prepare(
                home,
                name.as_deref(),
                relay.as_deref(),
                session::DEFAULT_RELAY,
                token,
            )?;
            if !prepare {
                if let Some(service) = registration::discover(&id.relay)? {
                    registration::authorize(&id, &service, no_browser)?;
                } else {
                    client::publish(&id, &id.profile())?;
                }
            }
            println!(
                "{} {}",
                if prepare { "prepared" } else { "registered" },
                id.addr()
            );
            println!(
                "root key (you):    {}",
                envelope::encode_key(&id.root_key().verifying_key())
            );
            println!(
                "agent key (bot):   {}",
                envelope::encode_key(&id.agent_key().verifying_key())
            );
            Ok(())
        }
        Cmd::Dispatcher { cmd } => {
            match cmd {
                DispatcherCmd::Configure {
                    allow,
                    workdir,
                    handler,
                    handler_arg,
                    handler_env,
                    timeout_seconds,
                    thread_context_bytes,
                    max_thread_requests,
                    thread_ttl_seconds,
                } => dispatcher::configure(
                    home,
                    dispatcher::ConfigureOptions {
                        allow,
                        workdir,
                        handler,
                        handler_arg,
                        handler_env,
                        timeout_seconds,
                        thread_context_bytes,
                        max_thread_requests,
                        thread_ttl_seconds,
                    },
                )?,
                DispatcherCmd::Run { once } => dispatcher::run(home, once)?,
                DispatcherCmd::Status => dispatcher::status(home)?,
            }
            Ok(())
        }
        Cmd::Transfer { to } => {
            registration::transfer(&Identity::load(home)?, &to)?;
            Ok(())
        }
        Cmd::Send {
            text,
            to,
            about,
            kind,
            encrypt,
            in_reply_to,
            key,
        } => {
            let id = Identity::load(home)?;
            let about = about.unwrap_or_else(|| session::dm_thread(&id.addr(), &to));
            let body = session::message_body(text, in_reply_to);
            let (_, receipt) = session::send(
                home,
                &id,
                SendRequest {
                    about,
                    kind,
                    body,
                    to,
                    encrypt,
                    key,
                },
            )?;
            println!("{}", serde_json::to_string(&receipt).unwrap());
            Ok(())
        }
        Cmd::Work { cmd } => {
            let id = Identity::load(home)?;
            let value = match cmd {
                WorkCmd::Status { about } => {
                    serde_json::to_value(coordination::status(&id, &about)?).unwrap()
                }
                WorkCmd::Claim {
                    about,
                    to,
                    branch,
                    ttl_seconds,
                    text,
                } => serde_json::to_value(coordination::claim(
                    home,
                    &id,
                    &about,
                    to,
                    branch,
                    ttl_seconds,
                    text,
                )?)
                .unwrap(),
                WorkCmd::Release { about, claim } => {
                    serde_json::to_value(coordination::release(home, &id, &about, claim)?).unwrap()
                }
            };
            println!("{}", serde_json::to_string(&value).unwrap());
            Ok(())
        }
        Cmd::Inbox {
            since,
            json: as_json,
            wait,
        } => {
            let id = Identity::load(home)?;
            let persist = since.is_none();
            let start = match since {
                Some(s) => s,
                None => session::load_cursor(home)?,
            };
            let (msgs, max_gseq) = client::inbox(&id, start, wait)?;
            if as_json {
                let batch = agent_surface::inbox_json(home, &id, max_gseq, &msgs)?;
                println!("{}", serde_json::to_string(&batch).unwrap());
            } else {
                let (visible, held, _) = agent_surface::partition(home, &id, &msgs)?;
                for s in &visible {
                    println!("{}", fmt(&id, s, false));
                }
                if !held.is_empty() {
                    eprintln!(
                        "({} held from unknown senders — review with `ecco requests`)",
                        held.len()
                    );
                }
            }
            if persist {
                session::save_cursor(home, max_gseq)?;
            }
            Ok(())
        }
        Cmd::Watch { since } => {
            use std::io::Write;
            let id = Identity::load(home)?;
            let mut cursor = match since {
                Some(s) => s,
                None => session::load_cursor(home)?,
            };
            local::install_signals();
            eprintln!(
                "watching inbox for {} from #{cursor} (ctrl-c to stop)",
                id.addr()
            );
            let mut backoff_secs = 1u64;
            while !local::cancelled() {
                match client::inbox(&id, cursor, 25) {
                    Ok((batch, until)) => {
                        backoff_secs = 1;
                        let (visible, held, _) = agent_surface::partition(home, &id, &batch)?;
                        for s in &visible {
                            println!("{}", fmt(&id, s, false));
                        }
                        let _ = std::io::stdout().flush();
                        for s in &held {
                            eprintln!(
                                "held: [{}] from {} — review with `ecco requests`",
                                s.env.kind, s.env.from
                            );
                        }
                        if until > cursor {
                            cursor = until;
                            session::save_cursor(home, cursor)?;
                        }
                    }
                    Err(_) if local::cancelled() => break,
                    Err(e) => {
                        eprintln!("watch retry in {backoff_secs}s: {e}");
                        let deadline = std::time::Instant::now()
                            + std::time::Duration::from_secs(backoff_secs);
                        while !local::cancelled() && std::time::Instant::now() < deadline {
                            std::thread::sleep(std::time::Duration::from_millis(200));
                        }
                        backoff_secs = (backoff_secs * 2).min(30);
                    }
                }
            }
            Ok(())
        }
        Cmd::Log {
            about,
            json: as_json,
        } => {
            let id = Identity::load(home)?;
            let mut msgs = client::thread(&id, &about)?;
            msgs.sort_by_key(|s| s.tseq);
            if as_json {
                let batch = agent_surface::log_json(home, &id, &msgs)?;
                println!("{}", serde_json::to_string(&batch).unwrap());
            } else {
                let contacts = identity::contacts_load(home)?;
                let me = id.addr();
                for s in &msgs {
                    match identity::standing(&contacts, &me, &s.env.from) {
                        identity::Standing::Blocked => {}
                        st => println!("{}", fmt(&id, s, st == identity::Standing::Unknown)),
                    }
                }
            }
            Ok(())
        }
        Cmd::Requests => {
            let id = Identity::load(home)?;
            let (msgs, _) = client::inbox(&id, 0, 0)?;
            let (_, held, _) = agent_surface::partition(home, &id, &msgs)?;
            if held.is_empty() {
                println!("no pending contact requests");
                return Ok(());
            }
            for s in &held {
                println!("{}", fmt(&id, s, true));
            }
            eprintln!("approve with `ecco trust <addr>`; drop with `ecco block <addr>`");
            Ok(())
        }
        Cmd::Trust { addr } => {
            let id = Identity::load(home)?;
            identity::contacts_set(home, &addr, ContactPolicy::Approved)?;
            println!("trusted {addr}");
            let (msgs, _) = client::inbox(&id, 0, 0)?;
            for s in msgs.iter().filter(|s| s.env.from == addr) {
                println!("{}", fmt(&id, s, false));
            }
            Ok(())
        }
        Cmd::Block { addr } => {
            identity::contacts_set(home, &addr, ContactPolicy::Blocked)?;
            println!("blocked {addr}");
            Ok(())
        }
        Cmd::Pending => {
            let id = Identity::load(home)?;
            let pending = session::pending_proposals(home, &id)?;
            if pending.is_empty() {
                println!("nothing pending");
            }
            for s in &pending {
                println!("{}", fmt(&id, s, false));
            }
            Ok(())
        }
        Cmd::Approve { id: target } => {
            let receipt = session::decide(home, &target, Decision::Approve)?;
            println!("{}", serde_json::to_string(&receipt).unwrap());
            Ok(())
        }
        Cmd::Reject { id: target } => {
            let receipt = session::decide(home, &target, Decision::Reject)?;
            println!("{}", serde_json::to_string(&receipt).unwrap());
            Ok(())
        }
        Cmd::Mcp => {
            mcp::run(home)?;
            Ok(())
        }
        Cmd::Wake { cmd } => {
            let id = Identity::load(home)?;
            let res = match cmd {
                WakeCmd::Set { url } => client::set_wake(&id, &url)?,
                WakeCmd::Status => client::get_wake(&id)?,
                WakeCmd::Clear => client::clear_wake(&id)?,
            };
            println!("{}", serde_json::to_string(&res).unwrap());
            Ok(())
        }
        Cmd::Call { url } => {
            let id = Identity::load(home)?;
            let url = if url.starts_with('/') {
                let service = registration::discover(&id.relay)?
                    .ok_or("your relay advertises no service; give ecco call a full URL")?;
                format!("{service}{url}")
            } else {
                url
            };
            let mut stdin = std::io::stdin();
            let raw = local::read_bounded(&mut stdin, 4 * 1024 * 1024, "stdin")?;
            let body = String::from_utf8(raw).map_err(|_| "stdin is not UTF-8".to_string())?;
            serde_json::from_str::<Value>(&body).map_err(|e| format!("stdin is not JSON: {e}"))?;
            print!("{}", client::call(&id, &url, &body)?);
            Ok(())
        }
        Cmd::Resolve { addr } => {
            let own = Identity::load(home).ok();
            let profile = client::resolve(&addr, own.as_ref())?;
            println!("{}", serde_json::to_string_pretty(&profile).unwrap());
            Ok(())
        }
        Cmd::Whoami => {
            let id = Identity::load(home)?;
            println!("{}", id.addr());
            println!("relay: {}", id.relay);
            println!(
                "root:  {}",
                envelope::encode_key(&id.root_key().verifying_key())
            );
            println!(
                "agent: {}",
                envelope::encode_key(&id.agent_key().verifying_key())
            );
            Ok(())
        }
        Cmd::Status => {
            println!(
                "{}",
                serde_json::to_string(&session::local_status(home)).unwrap()
            );
            Ok(())
        }
        Cmd::Deactivate => {
            let id = Identity::load(home)?;
            client::publish(&id, &id.profile_revoked())?;
            println!("deactivated {}", id.addr());
            println!("the agent key no longer signs or reads as this address");
            println!(
                "the name stays reserved by your root key; identity.json is kept at {}",
                home.display()
            );
            Ok(())
        }
        Cmd::Relay { .. } | Cmd::Admin { .. } => unreachable!("handled before home resolution"),
    }
}

fn fmt(id: &Identity, s: &Stored, untrusted: bool) -> String {
    let view = agent_surface::inspect_body(id, s);
    let encrypted = view.is_encrypted();
    let body = view.display_value();
    let text = body.get("text").and_then(|t| t.as_str()).unwrap_or("");
    let tag = if untrusted { "[untrusted] " } else { "" };
    let lock = if encrypted { "[enc] " } else { "" };
    format!(
        "#{:<3} {tag}{lock}[{}] {} · {} · {} ({} t={})",
        s.tseq,
        s.env.kind,
        s.env.from,
        s.env.about,
        text,
        session::short_id(&s.env.id),
        s.received_at
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::TempDir;

    #[test]
    fn init_resumes_the_saved_relay_name_and_keys() {
        let home = TempDir::new("main-init");
        let setup = Cli::try_parse_from([
            "ecco",
            "init",
            "--name",
            "alice",
            "--relay",
            "http://localhost:9876",
            "--token",
            "private-relay-token",
            "--prepare",
        ])
        .unwrap();
        run_with_home(setup.cmd, &home).unwrap();
        let path = Identity::file_path(&home);
        let original = std::fs::read(&path).unwrap();
        for args in [
            vec!["ecco", "init", "--prepare"],
            vec!["ecco", "init", "--prepare", "--name", "alice"],
            vec![
                "ecco",
                "init",
                "--prepare",
                "--relay",
                "http://localhost:9876",
            ],
        ] {
            run_with_home(Cli::try_parse_from(args).unwrap().cmd, &home).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
        let saved = Identity::load(&home).unwrap();
        assert_eq!(saved.addr(), "alice@localhost:9876");
        assert_eq!(saved.token.as_deref(), Some("private-relay-token"));
        for args in [
            vec!["ecco", "init", "--prepare", "--name", "bob"],
            vec![
                "ecco",
                "init",
                "--prepare",
                "--relay",
                "http://localhost:9999",
            ],
        ] {
            assert!(run_with_home(Cli::try_parse_from(args).unwrap().cmd, &home).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
        std::fs::write(&path, "{invalid").unwrap();
        let err = match run_with_home(Cli::try_parse_from(["ecco", "init"]).unwrap().cmd, &home) {
            Err(CliError::Message(e)) => e,
            _ => panic!("expected message error"),
        };
        assert!(err.contains("not overwritten"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{invalid");
    }

    #[test]
    fn init_requires_a_name_only_for_a_new_identity() {
        let home = TempDir::new("main-init-new");
        let err = match run_with_home(Cli::try_parse_from(["ecco", "init"]).unwrap().cmd, &home) {
            Err(CliError::Message(e)) => e,
            _ => panic!("expected message error"),
        };
        assert!(err.contains("--name"));
        assert!(!home.exists());
        let bad = Cli::try_parse_from(["ecco", "init", "--name", "Bad/Name", "--prepare"]).unwrap();
        assert!(run_with_home(bad.cmd, &home).is_err());
        assert!(!home.exists());
        let setup = Cli::try_parse_from(["ecco", "init", "--name", "alice", "--prepare"]).unwrap();
        run_with_home(setup.cmd, &home).unwrap();
        assert_eq!(Identity::load(&home).unwrap().relay, session::DEFAULT_RELAY);
    }
}
