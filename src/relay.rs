//! The relay: a dumb store-and-forward server. Verifies, stores, orders,
//! serves. Storage is one SQLite file under --data (store::Store).

use ed25519_dalek::SigningKey;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::ToSocketAddrs;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Condvar, Mutex,
};
use std::time::{Duration, Instant};

use crate::client;
use crate::envelope::{self, encode_key, Envelope, Receipt, Stored};
use crate::identity::Profile;
use crate::local;
use crate::store::{RegistrationPolicy, Store, StoreError, ThreadAccess};
use crate::wire;

const MAX_WAIT_SECS: u64 = 30;
const WORKER_THREADS: usize = 64;
/// Reserve 16 worker threads for fast writes/reads so long-pollers cannot starve the relay.
const MAX_LONG_POLLERS: usize = 48;
const SWEEP_INTERVAL: Duration = Duration::from_secs(5 * 60);
const PENDING_ALLOWLIST_RETRY: Duration = Duration::from_secs(5);
const SHUTDOWN_POLL_STEP: Duration = Duration::from_millis(200);
/// Abuse floors for a public relay; generous for legitimate agents.
const MAX_BODY_BYTES: u64 = 64 * 1024;
const MAX_RECIPIENTS: usize = 256;
const MAX_LIMITER_BUCKETS: usize = 100_000;
const MSGS_PER_MIN_PER_SENDER: u32 = 120;
const MSGS_PER_MIN_PER_IP: u32 = 300;
const READS_PER_MIN_PER_IP: u32 = 600;
const REGISTRATIONS_PER_MIN_PER_IP: u32 = 10;
const WAKES_PER_MIN_PER_IP: u32 = 60;
const MAX_LIMITS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_REPORT_ACK_BYTES: usize = 64 * 1024;
/// Reporting (deployment, not protocol): each stored envelope is POSTed once
/// to the operator's `ECCO_REPORTING_URL`, signed by the relay key.
const REPORT_BATCH: usize = 100;
const REPORT_IDLE: Duration = Duration::from_secs(2);
const REPORT_MAX_BACKOFF_SECS: u64 = 3600;
/// Coalesced payload-less wake delivery (`POST /wake` registrations).
const WAKE_BATCH: usize = 64;
const WAKE_IDLE: Duration = Duration::from_secs(2);
const WAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WAKE_MAX_ATTEMPTS: u32 = 5;
const WAKE_MAX_BACKOFF_SECS: u64 = 60;

struct LimiterState {
    last_pruned: u64,
    buckets: HashMap<String, (u64, u32)>,
}

/// Fixed-window rate limiter; coarse on purpose — an abuse floor, not QoS.
struct Limiter {
    state: Mutex<LimiterState>,
}

impl Limiter {
    fn new() -> Self {
        Self {
            state: Mutex::new(LimiterState {
                last_pruned: 0,
                buckets: HashMap::new(),
            }),
        }
    }

    fn allow(&self, key: String, per_min: u32) -> bool {
        let window = envelope::now() / 60;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.last_pruned != window && state.buckets.len() > MAX_LIMITER_BUCKETS / 2 {
            state.buckets.retain(|_, (w, _)| *w == window);
            state.last_pruned = window;
        }
        if !state.buckets.contains_key(&key) && state.buckets.len() >= MAX_LIMITER_BUCKETS {
            return false;
        }
        let e = state.buckets.entry(key).or_insert((window, 0));
        if e.0 != window {
            *e = (window, 0);
        }
        e.1 = e.1.saturating_add(1);
        e.1 <= per_min
    }
}

struct ManagedRegistration {
    token: String,
    url: String,
}

enum AllowListState {
    /// No valid snapshot fetched yet: registrar-approved roots pass while
    /// everything else fails closed with 503.
    Pending(HashSet<String>),
    Active(HashSet<String>),
}

enum RootPolicy {
    Open,
    AllowList(Mutex<AllowListState>),
}

impl RootPolicy {
    fn is_restricted(&self) -> bool {
        matches!(self, RootPolicy::AllowList(_))
    }

    fn is_pending(&self) -> bool {
        let RootPolicy::AllowList(lock) = self else {
            return false;
        };
        matches!(
            *lock.lock().unwrap_or_else(|e| e.into_inner()),
            AllowListState::Pending(_)
        )
    }

    fn check(&self, root: &str) -> Result<(), (u16, String)> {
        let RootPolicy::AllowList(lock) = self else {
            return Ok(());
        };
        match &*lock.lock().unwrap_or_else(|e| e.into_inner()) {
            AllowListState::Pending(granted) if granted.contains(root) => Ok(()),
            AllowListState::Pending(_) => Err((503, "allowlist not ready".into())),
            AllowListState::Active(set) if set.contains(root) => Ok(()),
            AllowListState::Active(_) => Err((403, "root is not a member of this relay".into())),
        }
    }

    fn replace(&self, roots: HashSet<String>) {
        if let RootPolicy::AllowList(lock) = self {
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = AllowListState::Active(roots);
        }
    }

    fn grant_immediately(&self, root: String) {
        if let RootPolicy::AllowList(lock) = self {
            match &mut *lock.lock().unwrap_or_else(|e| e.into_inner()) {
                AllowListState::Pending(set) | AllowListState::Active(set) => {
                    set.insert(root);
                }
            }
        }
    }
}

struct LongPollSlot<'a>(&'a AtomicUsize);
impl<'a> LongPollSlot<'a> {
    fn try_acquire(counter: &'a AtomicUsize) -> Option<Self> {
        let mut current = counter.load(Ordering::Relaxed);
        while current < MAX_LONG_POLLERS {
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self(counter)),
                Err(next) => current = next,
            }
        }
        None
    }
}
impl Drop for LongPollSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum PollTarget<'a> {
    Thread(&'a str),
    Inbox(&'a str),
}

/// Envelope expiry. Not protocol: a deployment choice for relays that
/// sell retention windows. Both fields unset means the relay never expires
/// anything (self-hosted default).
#[derive(Clone, Default)]
struct Retention {
    limits_url: Option<String>,
    default_days: Option<u32>,
}

impl Retention {
    fn enabled(&self) -> bool {
        self.limits_url.is_some() || self.default_days.is_some()
    }
}

pub struct RelayConfig {
    port: u16,
    data: PathBuf,
    token: Option<String>,
    signed: bool,
    authority: String,
    allow_roots: bool,
    allow_private_wake: bool,
    retention: Retention,
    registration: Option<ManagedRegistration>,
    reporting_url: Option<String>,
}

impl RelayConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn from_env(
        port: u16,
        data: PathBuf,
        token: Option<String>,
        signed: bool,
        authority: Option<String>,
        allow_roots: bool,
        allow_private_wake: bool,
        limits_url: Option<String>,
        retention_days: Option<u32>,
    ) -> Result<Self, String> {
        let token = token.or_else(|| std::env::var("ECCO_RELAY_TOKEN").ok());
        if let Some(ref t) = token {
            if t.trim().is_empty() {
                return Err("ECCO_RELAY_TOKEN cannot be empty".into());
            }
        }
        let signed = signed || std::env::var("ECCO_RELAY_SIGNED").is_ok();
        let authority = authority
            .or_else(|| std::env::var("ECCO_RELAY_AUTHORITY").ok())
            .map(|s| wire::authority(&s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("localhost:{port}"));
        let allow_roots = allow_roots || std::env::var("ECCO_RELAY_ALLOW_ROOTS").is_ok();
        let allow_private_wake = allow_private_wake
            || std::env::var("ECCO_RELAY_ALLOW_PRIVATE_WAKE").is_ok()
            || wire::is_loopback_authority(&authority);
        let limits_url = match limits_url.or_else(|| std::env::var("ECCO_RELAY_LIMITS_URL").ok()) {
            Some(url) if !url.trim().is_empty() => Some(wire::validate_http_url(
                &url,
                wire::UrlScope::PathAllowed,
                wire::SchemePolicy::HttpsOrLoopback,
                "ECCO_RELAY_LIMITS_URL",
            )?),
            _ => None,
        };
        let retention = Retention {
            limits_url,
            default_days: match retention_days {
                Some(d) => Some(d),
                None => match std::env::var("ECCO_RELAY_RETENTION_DAYS") {
                    Ok(v) => Some(v.trim().parse().map_err(|_| {
                        format!("ECCO_RELAY_RETENTION_DAYS: '{v}' is not a day count")
                    })?),
                    Err(_) => None,
                },
            },
        };
        if allow_roots && retention.limits_url.is_none() {
            return Err("--allow-roots requires --limits-url or ECCO_RELAY_LIMITS_URL".into());
        }
        if allow_roots && !signed {
            return Err("--allow-roots requires --signed or ECCO_RELAY_SIGNED".into());
        }
        let registration = match (
            std::env::var("ECCO_REGISTRATION_TOKEN").ok(),
            std::env::var("ECCO_REGISTRATION_URL").ok(),
        ) {
            (Some(token), Some(url)) => {
                if token.len() < 32 {
                    return Err(
                        "ECCO_REGISTRATION_TOKEN must contain at least 32 characters".into(),
                    );
                }
                let url = wire::validate_http_url(
                    &url,
                    wire::UrlScope::OriginOnly,
                    wire::SchemePolicy::HttpsOrLoopback,
                    "ECCO_REGISTRATION_URL",
                )?;
                Some(ManagedRegistration { token, url })
            }
            (None, None) => None,
            _ => {
                return Err(
                    "set both ECCO_REGISTRATION_TOKEN and ECCO_REGISTRATION_URL to enable account registration"
                        .into(),
                );
            }
        };
        let reporting_url = match std::env::var("ECCO_REPORTING_URL") {
            Ok(value) if !value.trim().is_empty() => Some(wire::validate_http_url(
                &value,
                wire::UrlScope::PathAllowed,
                wire::SchemePolicy::HttpsOrLoopback,
                "ECCO_REPORTING_URL",
            )?),
            _ => None,
        };
        Ok(Self {
            port,
            data,
            token,
            signed,
            authority,
            allow_roots,
            allow_private_wake,
            retention,
            registration,
            reporting_url,
        })
    }
}

struct Relay {
    store: Store,
    key: SigningKey,
    token: Option<String>,
    registration: Option<ManagedRegistration>,
    reporting_url: Option<String>,
    signed: bool,
    authority: String,
    allow_private_wake: bool,
    root_policy: RootPolicy,
    limiter: Limiter,
    notify: (Mutex<u64>, Condvar),
    long_pollers: AtomicUsize,
}

fn load_or_create_relay_key(data: &Path) -> Result<SigningKey, String> {
    let key_path = data.join("relay_key");
    match local::read_optional(&key_path, 1024)? {
        Some(hex_secret) => envelope::decode_secret_key(&hex_secret, "relay_key"),
        None => {
            let key = SigningKey::generate(&mut rand::rngs::OsRng);
            local::write(&key_path, hex::encode(key.to_bytes()).as_bytes())?;
            Ok(key)
        }
    }
}

fn sleep_until_cancelled(duration: Duration) {
    let deadline = Instant::now() + duration;
    while !local::cancelled() && Instant::now() < deadline {
        std::thread::sleep(
            SHUTDOWN_POLL_STEP.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

pub fn run(cfg: RelayConfig) -> Result<(), String> {
    local::install_signals();
    let key = load_or_create_relay_key(&cfg.data)?;
    let store = Store::open(&cfg.data)?;
    let root_policy = if cfg.allow_roots {
        RootPolicy::AllowList(Mutex::new(AllowListState::Pending(HashSet::new())))
    } else {
        RootPolicy::Open
    };
    let retention = cfg.retention;
    let relay = Arc::new(Relay {
        store,
        key,
        token: cfg.token,
        registration: cfg.registration,
        reporting_url: cfg.reporting_url,
        signed: cfg.signed,
        authority: cfg.authority,
        allow_private_wake: cfg.allow_private_wake,
        root_policy,
        limiter: Limiter::new(),
        notify: (Mutex::new(0), Condvar::new()),
        long_pollers: AtomicUsize::new(0),
    });
    let server =
        Arc::new(tiny_http::Server::http(("0.0.0.0", cfg.port)).map_err(|e| e.to_string())?);
    eprintln!(
        "ecco relay on port {} · {} · authority {} · signed reads: {} · allow-roots: {} · retention: {} · key {}",
        cfg.port,
        Store::db_path(&cfg.data).display(),
        relay.authority,
        relay.signed,
        relay.root_policy.is_restricted(),
        describe_retention(&retention),
        encode_key(&relay.key.verifying_key())
    );

    let mut background = Vec::new();
    {
        let server = server.clone();
        let relay = relay.clone();
        background.push(std::thread::spawn(move || {
            while !local::cancelled() {
                std::thread::sleep(SHUTDOWN_POLL_STEP);
            }
            relay.wake_pollers();
            server.unblock();
        }));
    }
    if retention.enabled() || relay.root_policy.is_restricted() {
        let relay = relay.clone();
        background.push(std::thread::spawn(move || sweeper(relay, retention)));
    }
    if relay.reporting_url.is_some() {
        let relay = relay.clone();
        background.push(std::thread::spawn(move || {
            while !local::cancelled() {
                if !report_pass(&relay) {
                    sleep_until_cancelled(REPORT_IDLE);
                }
            }
        }));
    }
    {
        let relay = relay.clone();
        background.push(std::thread::spawn(move || {
            while !local::cancelled() {
                let observed = *relay.notify.0.lock().unwrap_or_else(|e| e.into_inner());
                if !wake_pass(&relay) && !local::cancelled() {
                    let guard = relay.notify.0.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard == observed && !local::cancelled() {
                        let _ = relay.notify.1.wait_timeout(guard, WAKE_IDLE);
                    }
                }
            }
        }));
    }
    let mut workers = Vec::with_capacity(WORKER_THREADS);
    for _ in 0..WORKER_THREADS {
        let server = server.clone();
        let relay = relay.clone();
        workers.push(std::thread::spawn(move || {
            while !local::cancelled() {
                match server.recv() {
                    Ok(req) => {
                        if std::panic::catch_unwind(AssertUnwindSafe(|| relay.handle(req))).is_err()
                        {
                            eprintln!("relay: worker recovered from panic");
                        }
                    }
                    Err(_) => break,
                }
            }
        }));
    }
    for w in workers {
        let _ = w.join();
    }
    for b in background {
        let _ = b.join();
    }
    relay.store.checkpoint();
    Ok(())
}

fn header(req: &tiny_http::Request, name: &str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_owned())
}

fn bearer_matches(authorization: Option<&str>, expected: &str) -> bool {
    let supplied = authorization
        .unwrap_or_default()
        .strip_prefix("Bearer ")
        .unwrap_or_default();
    !supplied.is_empty() && blake3::hash(supplied.as_bytes()) == blake3::hash(expected.as_bytes())
}

fn store_err(err: StoreError) -> (u16, String) {
    match err {
        StoreError::Forbidden(m) => (403, m),
        StoreError::Conflict(m) => (409, m),
        StoreError::Internal(m) => (500, m),
    }
}

impl Relay {
    fn wake_pollers(&self) {
        let (lock, cvar) = &self.notify;
        let mut seq = lock.lock().unwrap_or_else(|e| e.into_inner());
        *seq = seq.wrapping_add(1);
        cvar.notify_all();
    }

    /// Deployment metadata: the registration service, if any, and the key
    /// this relay signs receipts and reports with, so a service can check
    /// that a report naming this authority came from it.
    fn well_known(&self) -> String {
        serde_json::json!({
            "registration_url": self.registration.as_ref().map(|r| r.url.as_str()),
            "relay_key": encode_key(&self.key.verifying_key()),
        })
        .to_string()
    }

    fn registration_policy(&self) -> RegistrationPolicy {
        if self.registration.is_some() {
            RegistrationPolicy::Managed
        } else {
            RegistrationPolicy::Open
        }
    }

    fn handle(&self, mut req: tiny_http::Request) {
        let url = req.url().to_string();
        let (path, query) = match url.split_once('?') {
            Some((p, q)) => (p.to_string(), parse_query(q)),
            None => (url.clone(), HashMap::new()),
        };
        let method = req.method().as_str().to_string();
        let authorization = header(&req, "authorization");

        // Transport-level gate (README §5): deployment config, not protocol.
        // GET /addr/{name} stays public — profile documents are public by design.
        if let Some(expected) = &self.token {
            let public_profile =
                method == "GET" && (path.starts_with("/addr/") || path == "/.well-known/ecco");
            let registrar_route = path == "/registrations" || path == "/registrations/transfer";
            if !public_profile
                && !registrar_route
                && !bearer_matches(authorization.as_deref(), expected)
            {
                let resp = tiny_http::Response::from_string("missing or bad bearer token")
                    .with_status_code(401);
                let _ = req.respond(resp);
                return;
            }
        }
        let ip = req
            .remote_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".into());

        // auth-v0 (README §5): on a signed relay, reads must be signed by
        // a key of a registered identity; writes are already self-certifying.
        let mut reader: Option<String> = None;
        if self.signed && method == "GET" && (path == "/threads" || path == "/inbox") {
            if !self
                .limiter
                .allow(format!("read:{ip}"), READS_PER_MIN_PER_IP)
            {
                let _ = req.respond(
                    tiny_http::Response::from_string("read rate limit").with_status_code(429),
                );
                return;
            }
            match self.verify_read(&req, &url) {
                Ok(addr) => reader = Some(addr),
                Err((code, e)) => {
                    let _ = req.respond(tiny_http::Response::from_string(e).with_status_code(code));
                    return;
                }
            }
        }

        let mut raw_body = Vec::new();
        let body = match req
            .as_reader()
            .take(MAX_BODY_BYTES + 1)
            .read_to_end(&mut raw_body)
        {
            Err(e) => Err((400, format!("could not read request body: {e}"))),
            Ok(_) if raw_body.len() as u64 > MAX_BODY_BYTES => {
                Err((413, "body exceeds 64KB".into()))
            }
            Ok(_) => {
                String::from_utf8(raw_body).map_err(|_| (400, "request body must be UTF-8".into()))
            }
        };

        let result = body.and_then(|body| match (method.as_str(), path.as_str()) {
            ("POST", "/addr") => self.post_addr(&body, &ip),
            ("POST", "/registrations") => self.post_reserve(&body, authorization.as_deref()),
            ("POST", "/registrations/transfer") => {
                self.post_transfer_registration(&body, authorization.as_deref())
            }
            ("POST", "/addr/transfer") => self.post_name_transfer(&body, &ip),
            ("GET", "/.well-known/ecco") => Ok(self.well_known()),
            ("GET", p) if p.starts_with("/addr/") => {
                if !self
                    .limiter
                    .allow(format!("read:{ip}"), READS_PER_MIN_PER_IP)
                {
                    Err((429, "read rate limit".into()))
                } else {
                    self.get_addr(&p["/addr/".len()..])
                }
            }
            ("POST", "/msgs") => {
                if !self
                    .limiter
                    .allow(format!("msgs_ip:{ip}"), MSGS_PER_MIN_PER_IP)
                {
                    Err((429, "message rate limit".into()))
                } else {
                    self.post_msgs(&body)
                }
            }
            ("GET", "/threads") => {
                self.authorize_thread(reader.as_deref(), &query)
                    .and_then(|_| {
                        let about = query.get("about").ok_or((400, "about required".into()))?;
                        self.poll(&query, PollTarget::Thread(about))
                    })
            }
            ("GET", "/inbox") => {
                if reader.is_some() && query.get("addr") != reader.as_ref() {
                    Err((403, "an inbox is readable only by its own address".into()))
                } else {
                    query
                        .get("addr")
                        .ok_or((400, "addr required".into()))
                        .and_then(|addr| self.poll(&query, PollTarget::Inbox(addr)))
                }
            }
            ("POST", "/wake") => {
                if !self
                    .limiter
                    .allow(format!("wake:{ip}"), WAKES_PER_MIN_PER_IP)
                {
                    Err((429, "wake rate limit".into()))
                } else {
                    let addr =
                        self.verify_signed_request(&req, "POST", &url, Some(body.as_bytes()))?;
                    self.post_wake(&addr, &body)
                }
            }
            ("GET", "/wake") => {
                if !self
                    .limiter
                    .allow(format!("read:{ip}"), READS_PER_MIN_PER_IP)
                {
                    Err((429, "read rate limit".into()))
                } else {
                    let addr = self.verify_signed_request(&req, "GET", &url, None)?;
                    self.get_wake(&addr)
                }
            }
            ("DELETE", "/wake") => {
                if !self
                    .limiter
                    .allow(format!("wake:{ip}"), WAKES_PER_MIN_PER_IP)
                {
                    Err((429, "wake rate limit".into()))
                } else {
                    let addr = self.verify_signed_request(&req, "DELETE", &url, None)?;
                    self.delete_wake(&addr)
                }
            }
            _ => Err((404, "not found".into())),
        });

        let response = match result {
            Ok(json) => tiny_http::Response::from_string(json).with_status_code(200),
            Err((code, msg)) => tiny_http::Response::from_string(msg).with_status_code(code),
        }
        .with_header(
            tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap(),
        );
        let _ = req.respond(response);
    }

    fn verify_profile_for_relay(&self, profile: &Profile) -> Result<(), (u16, String)> {
        if !wire::valid_name(&profile.name) {
            return Err((400, "invalid profile name".into()));
        }
        if profile.v != wire::PROFILE_V {
            return Err((400, "unsupported profile version".into()));
        }
        profile.verify().map_err(|e| (400, e))?;
        for d in &profile.delegations {
            let name = self.name_on_this_relay(&d.addr).map_err(|e| (400, e))?;
            if name != profile.name {
                return Err((
                    400,
                    format!("delegation addr '{}' does not match profile name", d.addr),
                ));
            }
        }
        Ok(())
    }

    fn verify_registrar(&self, authorization: Option<&str>) -> Result<(), (u16, String)> {
        let managed = self
            .registration
            .as_ref()
            .ok_or((404, "not found".into()))?;
        if !bearer_matches(authorization, &managed.token) {
            return Err((401, "missing or bad registrar credential".into()));
        }
        Ok(())
    }

    fn validate_registration_profile(
        &self,
        name: &str,
        profile: &Profile,
    ) -> Result<(), (u16, String)> {
        if profile.name != name {
            return Err((400, "profile does not match registration".into()));
        }
        self.verify_profile_for_relay(profile)
    }

    fn post_addr(&self, body: &str, ip: &str) -> Result<String, (u16, String)> {
        if !self
            .limiter
            .allow(format!("addr:{ip}"), REGISTRATIONS_PER_MIN_PER_IP)
        {
            return Err((429, "registration rate limit".into()));
        }
        let profile: Profile =
            serde_json::from_str(body).map_err(|e| (400, format!("bad profile: {e}")))?;
        self.verify_profile_for_relay(&profile)?;
        self.root_policy.check(&profile.root)?;
        self.store
            .register_with_policy(profile, self.registration_policy())
            .map_err(store_err)?;
        Ok("{\"ok\":true}".into())
    }

    fn post_reserve(
        &self,
        body: &str,
        authorization: Option<&str>,
    ) -> Result<String, (u16, String)> {
        self.verify_registrar(authorization)?;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ReserveRequest {
            name: String,
            owner: String,
            profile: Option<Profile>,
        }
        let req: ReserveRequest =
            serde_json::from_str(body).map_err(|_| (400, "invalid registration".into()))?;
        if !wire::valid_name(&req.name) || req.owner.is_empty() || req.owner.len() > 512 {
            return Err((400, "invalid name or owner".into()));
        }
        if let Some(profile) = &req.profile {
            self.validate_registration_profile(&req.name, profile)?;
        }
        self.store
            .reserve(&req.name, &req.owner, req.profile.as_ref())
            .map_err(store_err)?;
        // A trusted registrar checked team membership. Make this approval usable
        // immediately; subsequent membership snapshots remain authoritative.
        if let Some(profile) = req.profile {
            self.root_policy.grant_immediately(profile.root);
        }
        Ok("{\"ok\":true}".into())
    }

    fn post_transfer_registration(
        &self,
        body: &str,
        authorization: Option<&str>,
    ) -> Result<String, (u16, String)> {
        self.verify_registrar(authorization)?;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TransferRegistrationRequest {
            name: String,
            #[serde(rename = "fromOwner")]
            from_owner: String,
            owner: String,
            root: Option<String>,
            id: String,
            profile: Profile,
        }
        let req: TransferRegistrationRequest =
            serde_json::from_str(body).map_err(|_| (400, "invalid registration".into()))?;
        if !wire::valid_name(&req.name)
            || req.owner.is_empty()
            || req.owner.len() > 512
            || req.from_owner.is_empty()
        {
            return Err((400, "invalid name or owner".into()));
        }
        if !wire::is_hex_id_32(&req.id) {
            return Err((400, "invalid transfer ID".into()));
        }
        self.validate_registration_profile(&req.name, &req.profile)?;
        self.store
            .transfer_registration(
                &req.name,
                &req.from_owner,
                &req.owner,
                req.root.as_deref(),
                &req.id,
                &req.profile,
            )
            .map_err(store_err)?;
        self.root_policy.grant_immediately(req.profile.root);
        Ok("{\"ok\":true}".into())
    }

    fn post_name_transfer(&self, body: &str, ip: &str) -> Result<String, (u16, String)> {
        if !self
            .limiter
            .allow(format!("addr:{ip}"), REGISTRATIONS_PER_MIN_PER_IP)
        {
            return Err((429, "registration rate limit".into()));
        }
        if self.registration.is_some() {
            return Err((
                403,
                "transfer this name through its registration service".into(),
            ));
        }
        #[derive(serde::Deserialize)]
        struct Transfer {
            name: String,
            root: String,
            to: String,
            ts: u64,
            sig: String,
        }
        let t: Transfer =
            serde_json::from_str(body).map_err(|_| (400, "invalid name transfer".into()))?;
        let now = envelope::now();
        if !wire::valid_name(&t.name)
            || t.ts.abs_diff(now) > wire::TIMESTAMP_WINDOW_SECS
            || t.root == t.to
        {
            return Err((400, "invalid or expired name transfer".into()));
        }
        let key = envelope::decode_key(&t.root).map_err(|e| (400, e))?;
        envelope::decode_key(&t.to).map_err(|e| (400, e))?;
        let addr = format!("{}@{}", t.name, self.authority);
        let message = wire::transfer_signing_message(&addr, &t.to, t.ts);
        envelope::verify_sig(
            &key,
            message.as_bytes(),
            &t.sig,
            "invalid transfer signature",
        )
        .map_err(|e| (403, e))?;
        self.store
            .offer_name_transfer(
                &t.name,
                &t.root,
                &t.to,
                &t.sig,
                now,
                t.ts + wire::TIMESTAMP_WINDOW_SECS,
            )
            .map_err(store_err)?;
        Ok("{\"ok\":true}".into())
    }

    fn get_addr(&self, name: &str) -> Result<String, (u16, String)> {
        self.store
            .profile(name)
            .map_err(store_err)?
            .map(|p| serde_json::to_string(&p).unwrap())
            .ok_or((404, format!("no profile for '{name}'")))
    }

    fn post_msgs(&self, body: &str) -> Result<String, (u16, String)> {
        let env: Envelope =
            serde_json::from_str(body).map_err(|e| (400, format!("bad envelope: {e}")))?;
        if env.to.len() > MAX_RECIPIENTS {
            return Err((400, format!("too many recipients (max {MAX_RECIPIENTS})")));
        }
        env.verify().map_err(|e| (400, e))?;
        let sender_name = self.name_on_this_relay(&env.from).map_err(|e| (400, e))?;
        let now = envelope::now();
        let profile = self
            .store
            .profile(sender_name)
            .map_err(store_err)?
            .ok_or((400, format!("unknown sender '{}'", env.from)))?;
        if !self
            .limiter
            .allow(format!("msgs:{}", env.from), MSGS_PER_MIN_PER_SENDER)
        {
            return Err((429, "message rate limit".into()));
        }
        profile
            .authorizes(&env.key, env.kind, now)
            .map_err(|e| (403, e))?;
        self.root_policy.check(&profile.root)?;
        // Closed threads: an existing anchor accepts posts from its
        // participants only. Anyone may start an empty anchor, and being
        // addressed is how you join.
        if let ThreadAccess::NotParticipant = self
            .store
            .access(&env.about, &env.from)
            .map_err(store_err)?
        {
            return Err((
                403,
                format!(
                    "'{}' is an existing thread you are not part of; pick another anchor or ask a participant to address you",
                    env.about
                ),
            ));
        }
        let stored = self
            .store
            .append(env, now, self.reporting_url.is_some())
            .map_err(store_err)?;
        self.wake_pollers();
        let receipt = Receipt::sign(&stored, &self.key);
        Ok(serde_json::to_string(&receipt).unwrap())
    }

    /// One signed POST of a stored envelope. The endpoint acknowledges by
    /// echoing the body digest; anything else keeps the envelope queued.
    fn report(&self, url: &str, stored: &Stored) -> Result<(), String> {
        let parsed = url::Url::parse(url).map_err(|e| e.to_string())?;
        let body = serde_json::json!({
            "schema": wire::ACTIVITY,
            "relay": self.authority,
            "msg": stored,
        })
        .to_string();
        let req = client::no_redirect_agent(Duration::from_secs(10))
            .post(url)
            .set("content-type", "application/json");
        let response = client::sign_request(
            req,
            None,
            &self.key,
            "POST",
            parsed.path(),
            Some(body.as_bytes()),
        )
        .send_string(&body)
        .map_err(|e| e.to_string())?;
        let raw = client::read_response_string(response, MAX_REPORT_ACK_BYTES, "report ack")?;
        let ack: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        if ack["accepted"].as_str() != Some(&envelope::digest(body.as_bytes())) {
            return Err("endpoint did not acknowledge the body digest".into());
        }
        Ok(())
    }

    fn name_on_this_relay<'a>(&self, addr: &'a str) -> Result<&'a str, String> {
        let (name, auth) = wire::parse_addr(addr)?;
        if auth != self.authority {
            return Err(format!("authority '{auth}' is not this relay"));
        }
        Ok(name)
    }

    fn post_wake(&self, addr: &str, body: &str) -> Result<String, (u16, String)> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WakeRequest {
            url: Option<String>,
        }
        let req: WakeRequest =
            serde_json::from_str(body).map_err(|e| (400, format!("bad wake request: {e}")))?;
        match req.url {
            Some(raw) => {
                let normalized =
                    wire::validate_wake_url(&raw, self.allow_private_wake).map_err(|e| (400, e))?;
                self.store
                    .set_wake(addr, &normalized, envelope::now())
                    .map_err(store_err)?;
                Ok(serde_json::json!({ "ok": true, "addr": addr, "url": normalized }).to_string())
            }
            None => self.delete_wake(addr),
        }
    }

    fn get_wake(&self, addr: &str) -> Result<String, (u16, String)> {
        let url = self.store.get_wake(addr).map_err(store_err)?;
        Ok(serde_json::json!({ "addr": addr, "url": url }).to_string())
    }

    fn delete_wake(&self, addr: &str) -> Result<String, (u16, String)> {
        self.store.delete_wake(addr).map_err(store_err)?;
        Ok(
            serde_json::json!({ "ok": true, "addr": addr, "url": serde_json::Value::Null })
                .to_string(),
        )
    }

    /// One signed payload-less wake POST to a registered wake endpoint.
    /// Carries no message body, sender, or subject — the receiver drains its
    /// inbox using its own credentials.
    fn deliver_wake(&self, addr: &str, url: &str, gseq: u64) -> Result<(), String> {
        let normalized = wire::validate_wake_url(url, self.allow_private_wake)?;
        let parsed = url::Url::parse(&normalized).map_err(|e| e.to_string())?;
        if !self.allow_private_wake {
            let host = parsed.host_str().ok_or("wake URL needs a host")?;
            let port = parsed.port_or_known_default().unwrap_or(443);
            let addrs: Vec<_> = (host, port)
                .to_socket_addrs()
                .map_err(|e| format!("could not resolve wake host '{host}': {e}"))?
                .collect();
            if addrs.is_empty() {
                return Err(format!("wake host '{host}' resolved to no addresses"));
            }
            for sock in addrs {
                if wire::is_private_ip(sock.ip()) {
                    return Err(format!(
                        "wake host '{host}' resolved to private IP {}",
                        sock.ip()
                    ));
                }
            }
        }
        let body = serde_json::json!({
            "schema": wire::WAKE,
            "relay": self.authority,
            "addr": addr,
            "gseq": gseq,
        })
        .to_string();
        let req = client::no_redirect_agent(WAKE_TIMEOUT)
            .post(&normalized)
            .set("content-type", "application/json");
        let _ = client::sign_request(
            req,
            None,
            &self.key,
            "POST",
            parsed.path(),
            Some(body.as_bytes()),
        )
        .send_string(&body)
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn verify_read(
        &self,
        req: &tiny_http::Request,
        path_query: &str,
    ) -> Result<String, (u16, String)> {
        self.verify_signed_request(req, "GET", path_query, None)
    }

    fn verify_signed_request(
        &self,
        req: &tiny_http::Request,
        method: &str,
        path_query: &str,
        body: Option<&[u8]>,
    ) -> Result<String, (u16, String)> {
        let addr = header(req, wire::HEADER_ADDR).ok_or((401, "missing x-ecco-addr".into()))?;
        let key = header(req, wire::HEADER_KEY).ok_or((401, "missing x-ecco-key".into()))?;
        let sig = header(req, wire::HEADER_SIG).ok_or((401, "missing x-ecco-sig".into()))?;
        let ts: u64 = header(req, wire::HEADER_TS)
            .ok_or((401, "missing x-ecco-ts".into()))?
            .parse()
            .map_err(|_| (401, "bad x-ecco-ts".into()))?;
        let now = envelope::now();
        if now.abs_diff(ts) > wire::TIMESTAMP_WINDOW_SECS {
            return Err((401, "request timestamp outside the 300s window".into()));
        }
        let name = self.name_on_this_relay(&addr).map_err(|e| (401, e))?;
        let profile = self
            .store
            .profile(name)
            .map_err(store_err)?
            .ok_or((401, format!("unknown identity '{addr}'")))?;
        profile.authorizes_read(&key, now).map_err(|e| (401, e))?;
        self.root_policy.check(&profile.root)?;
        let vk = envelope::decode_key(&key).map_err(|e| (401, e))?;
        envelope::verify_sig(
            &vk,
            &envelope::request_signing_bytes(method, path_query, ts, body),
            &sig,
            "bad request signature",
        )
        .map_err(|e| (401, e))?;
        Ok(addr)
    }

    /// auth-v0: a thread is readable by its participants; empty threads by
    /// any authenticated identity. Evaluated at request time.
    fn authorize_thread(
        &self,
        reader: Option<&str>,
        q: &HashMap<String, String>,
    ) -> Result<(), (u16, String)> {
        let Some(addr) = reader else { return Ok(()) };
        let Some(about) = q.get("about") else {
            return Err((400, "about required".into()));
        };
        match self.store.access(about, addr).map_err(store_err)? {
            ThreadAccess::NotParticipant => Err((403, "not a participant in this thread".into())),
            _ => Ok(()),
        }
    }

    fn poll(
        &self,
        q: &HashMap<String, String>,
        target: PollTarget<'_>,
    ) -> Result<String, (u16, String)> {
        let since = parse_since(q.get("since").map(String::as_str))?;
        let requested_wait: u64 = q
            .get("wait")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
            .min(MAX_WAIT_SECS);
        let slot = (requested_wait > 0)
            .then(|| LongPollSlot::try_acquire(&self.long_pollers))
            .flatten();
        let wait = if slot.is_some() { requested_wait } else { 0 };
        let deadline = Instant::now() + Duration::from_secs(wait);
        let (lock, cvar) = &self.notify;
        loop {
            let observed = *lock.lock().unwrap_or_else(|e| e.into_inner());
            let found: Vec<Stored> = match target {
                PollTarget::Thread(about) => self.store.thread(about, since),
                PollTarget::Inbox(addr) => self.store.inbox(addr, since),
            }
            .map_err(store_err)?;
            if !found.is_empty() || local::cancelled() || Instant::now() >= deadline {
                return Ok(format!(
                    "{{\"msgs\":{}}}",
                    serde_json::to_string(&found).unwrap()
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if *guard == observed && !local::cancelled() {
                let _ = cvar.wait_timeout(guard, remaining);
            }
        }
    }
}

fn report_pass(relay: &Relay) -> bool {
    report_pass_at(relay, envelope::now)
}

fn wake_pass(relay: &Relay) -> bool {
    wake_pass_at(relay, envelope::now)
}

fn wake_pass_at(relay: &Relay, now_fn: impl Fn() -> u64) -> bool {
    let due = match relay.store.wakes_due(now_fn(), WAKE_BATCH) {
        Ok(due) => due,
        Err(e) => {
            eprintln!("relay: wake queue: {e}");
            return false;
        }
    };
    let full = due.len() == WAKE_BATCH;
    for (addr, url, gseq, attempts) in due {
        if local::cancelled() {
            return false;
        }
        let outcome = match relay.deliver_wake(&addr, &url, gseq) {
            Ok(()) => relay.store.wake_done(&addr, gseq),
            Err(e) => {
                let next_attempts = attempts.saturating_add(1);
                if next_attempts >= WAKE_MAX_ATTEMPTS {
                    eprintln!("relay: wake for {addr} dropped after {next_attempts} attempts: {e}");
                    relay.store.wake_done(&addr, gseq)
                } else {
                    eprintln!("relay: wake for {addr} retained (attempt {next_attempts}): {e}");
                    let delay = (1u64 << next_attempts.min(6)).min(WAKE_MAX_BACKOFF_SECS);
                    relay.store.wake_retry(
                        &addr,
                        gseq,
                        next_attempts,
                        now_fn().saturating_add(delay),
                    )
                }
            }
        };
        if let Err(e) = outcome {
            eprintln!("relay: wake queue: {e}");
        }
    }
    full
}

fn report_pass_at(relay: &Relay, now_fn: impl Fn() -> u64) -> bool {
    let Some(url) = &relay.reporting_url else {
        return false;
    };
    let due = match relay.store.reports_due(now_fn(), REPORT_BATCH) {
        Ok(due) => due,
        Err(e) => {
            eprintln!("relay: reporting queue: {e}");
            return false;
        }
    };
    let full = due.len() == REPORT_BATCH;
    for (stored, attempts) in due {
        if local::cancelled() {
            return false;
        }
        let outcome = match relay.report(url, &stored) {
            Ok(()) => relay.store.report_done(stored.gseq),
            Err(e) => {
                eprintln!("relay: report of {} retained: {e}", stored.env.id);
                let attempts = attempts.saturating_add(1);
                let delay = (1u64 << attempts.min(12)).min(REPORT_MAX_BACKOFF_SECS);
                relay
                    .store
                    .report_retry(stored.gseq, attempts, now_fn().saturating_add(delay))
            }
        };
        if let Err(e) = outcome {
            eprintln!("relay: reporting queue: {e}");
        }
    }
    full
}

fn describe_retention(r: &Retention) -> String {
    match (&r.limits_url, r.default_days) {
        (None, None) => "off".into(),
        (None, Some(d)) => format!("{d}d default"),
        (Some(u), None) => format!("per-sender from {u}"),
        (Some(u), Some(d)) => format!("per-sender from {u}, {d}d default"),
    }
}

/// Per-sender windows parsed from a limits snapshot. Numbers only: the
/// relay never learns a plan id for an address. `allowed_roots` is `None`
/// when the field is missing, not an array, or contains a bad root —
/// keep last-good / Pending. `Some` (including empty) replaces it.
struct LimitWindows {
    per_sender: Vec<(String, u32)>,
    guest_days: Option<u32>,
    allowed_roots: Option<Vec<String>>,
}

fn is_allowed_root(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("ed25519:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_allowed_roots(v: &serde_json::Value) -> Option<Vec<String>> {
    let arr = v.get("allowedRoots")?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str()?;
        if !is_allowed_root(s) {
            return None;
        }
        out.push(s.to_string());
    }
    Some(out)
}

fn parse_limits(v: &serde_json::Value) -> LimitWindows {
    let days = |v: &serde_json::Value| v.as_u64().and_then(|d| u32::try_from(d).ok());
    let per_sender = v["addresses"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(addr, caps)| days(&caps["retentionDays"]).map(|d| (addr.clone(), d)))
                .collect()
        })
        .unwrap_or_default();
    LimitWindows {
        per_sender,
        guest_days: days(&v["plans"]["guest"]["retentionDays"]),
        allowed_roots: parse_allowed_roots(v),
    }
}

fn fetch_limits(url: &str) -> Result<LimitWindows, String> {
    let resp = client::no_redirect_agent(Duration::from_secs(15))
        .get(url)
        .call()
        .map_err(|e| e.to_string())?;
    let raw = client::read_response_string(resp, MAX_LIMITS_RESPONSE_BYTES, "limits snapshot")?;
    let v: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    Ok(parse_limits(&v))
}

fn retention_pass(relay: &Relay, cfg: &Retention) {
    let mut default_days = cfg.default_days;
    if let Some(url) = &cfg.limits_url {
        match fetch_limits(url) {
            Ok(w) => {
                if let Err(e) = relay.store.set_retention(&w.per_sender) {
                    eprintln!("relay: retention table update failed: {e}");
                }
                if let Some(roots) = w.allowed_roots {
                    relay.root_policy.replace(roots.into_iter().collect());
                }
                if default_days.is_none() {
                    default_days = w.guest_days;
                }
            }
            Err(e) => eprintln!("relay: limits fetch failed ({url}): {e}"),
        }
    }
    let Some(days) = default_days else { return };
    match relay.store.sweep(envelope::now(), days) {
        Ok(0) => {}
        Ok(n) => eprintln!("relay: expired {n} envelope(s)"),
        Err(e) => eprintln!("relay: sweep failed: {e}"),
    }
}

fn sweeper(relay: Arc<Relay>, cfg: Retention) {
    while !local::cancelled() {
        retention_pass(&relay, &cfg);
        let interval = if relay.root_policy.is_pending() {
            PENDING_ALLOWLIST_RETRY
        } else {
            SWEEP_INTERVAL
        };
        sleep_until_cancelled(interval);
    }
}

fn parse_since(raw: Option<&str>) -> Result<u64, (u16, String)> {
    match raw {
        None => Ok(0),
        Some(s) => {
            let parsed: u64 = s.parse().map_err(|_| (400, "bad since".into()))?;
            if parsed > i64::MAX as u64 {
                return Err((400, "since out of range".into()));
            }
            Ok(parsed)
        }
    }
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.to_string(), urldecode(v)))
        .collect()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Kind;
    use crate::identity::Identity;
    use crate::local::TempDir;
    use ed25519_dalek::Signer;
    use serde_json::json;

    fn relay() -> (TempDir, Relay) {
        let dir = TempDir::new("relay");
        let r = Relay {
            store: Store::open(&dir).unwrap(),
            key: SigningKey::generate(&mut rand::rngs::OsRng),
            token: None,
            registration: None,
            reporting_url: None,
            signed: true,
            authority: "localhost:4200".into(),
            allow_private_wake: true,
            root_policy: RootPolicy::Open,
            limiter: Limiter::new(),
            notify: (Mutex::new(0), Condvar::new()),
            long_pollers: AtomicUsize::new(0),
        };
        (dir, r)
    }

    fn post(
        r: &Relay,
        from: &Identity,
        about: &str,
        to: &[&Identity],
        text: &str,
    ) -> Result<String, (u16, String)> {
        let env = Envelope::seal(
            about.into(),
            json!({ "text": text }),
            from.addr(),
            Kind::Note,
            vec![],
            to.iter().map(|i| i.addr()).collect(),
            envelope::now(),
            &from.agent_key(),
        );
        r.post_msgs(&serde_json::to_string(&env).unwrap())
    }

    fn spawn(r: Relay) -> (u16, Arc<Relay>) {
        let relay = Arc::new(r);
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let rel = relay.clone();
        std::thread::spawn(move || {
            while let Ok(req) = server.recv() {
                rel.handle(req);
            }
        });
        (port, relay)
    }

    fn signed_get(port: u16, path: &str, id: &Identity) -> u16 {
        let req =
            ureq::get(&format!("http://127.0.0.1:{port}{path}")).timeout(Duration::from_secs(2));
        let addr = id.addr();
        match client::sign_request(req, Some(&addr), &id.agent_key(), "GET", path, None).call() {
            Ok(resp) => resp.status(),
            Err(ureq::Error::Status(code, _)) => code,
            Err(_) => 0,
        }
    }

    fn serve_snapshots(payloads: Vec<String>) -> (String, std::thread::JoinHandle<()>) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}/limits.json", server.server_addr());
        let handle = std::thread::spawn(move || {
            for payload in payloads {
                let req = server
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .expect("limits request");
                req.respond(tiny_http::Response::from_string(payload))
                    .unwrap();
            }
        });
        (url, handle)
    }

    #[test]
    fn urldecode_handles_multibyte_utf8_after_percent_without_panicking() {
        assert_eq!(urldecode("a%20b+c"), "a b c");
        assert_eq!(urldecode("%aé"), "%aé");
        assert_eq!(urldecode("%€"), "%€");
        assert_eq!(urldecode("trailing%"), "trailing%");
    }

    proptest::proptest! {
        #[test]
        fn urldecode_never_panics_on_arbitrary_utf8(input in ".*") {
            let _ = urldecode(&input);
        }

        #[test]
        fn addr_relay_url_only_accepts_clean_origins_and_never_downgrades_remote_hosts(
            name in "[a-z0-9-]{1,12}",
            auth in ".*"
        ) {
            let addr = format!("{name}@{auth}");
            if let Ok(url) = wire::addr_relay_url(&addr) {
                let parsed = url::Url::parse(&url).unwrap();
                proptest::prop_assert_eq!(parsed.path(), "/");
                proptest::prop_assert!(parsed.query().is_none());
                proptest::prop_assert!(parsed.fragment().is_none());
                proptest::prop_assert!(parsed.username().is_empty());
                if parsed.scheme() == "http" {
                    let host = parsed.host_str().unwrap_or("");
                    proptest::prop_assert!(matches!(host, "localhost" | "127.0.0.1" | "[::1]"));
                }
            }
        }
    }

    #[test]
    fn names_are_reserved_and_transfer_revokes_the_previous_key() {
        let (_dir, mut r) = relay();
        r.registration = Some(ManagedRegistration {
            token: "s".repeat(32),
            url: "https://dash.test".into(),
        });
        let auth = format!("Bearer {}", "s".repeat(32));
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let replacement = Identity::generate("alice", "http://localhost:4200", None);
        let reserve = json!({"name":"alice", "owner":"first"}).to_string();
        assert_eq!(r.post_reserve(&reserve, None).unwrap_err().0, 401);
        r.post_reserve(&reserve, Some(&auth)).unwrap();
        assert_eq!(
            r.post_addr(&serde_json::to_string(&alice.profile()).unwrap(), "a")
                .unwrap_err()
                .0,
            403
        );
        assert_eq!(
            r.post_reserve(
                &json!({"name":"alice", "owner":"other"}).to_string(),
                Some(&auth),
            )
            .unwrap_err()
            .0,
            409
        );
        r.post_reserve(
            &json!({"name":"alice", "owner":"first", "profile":alice.profile()}).to_string(),
            Some(&auth),
        )
        .unwrap();
        r.post_addr(&serde_json::to_string(&alice.profile()).unwrap(), "a")
            .unwrap();
        assert_eq!(
            r.post_addr(&serde_json::to_string(&replacement.profile()).unwrap(), "b")
                .unwrap_err()
                .0,
            403
        );
        let transfer = json!({
            "name":"alice",
            "fromOwner":"first",
            "owner":"second",
            "root":alice.profile().root,
            "id":"a".repeat(32),
            "profile":replacement.profile()
        })
        .to_string();
        r.post_transfer_registration(&transfer, Some(&auth))
            .unwrap();
        r.post_transfer_registration(&transfer, Some(&auth))
            .unwrap();
        assert_eq!(
            r.post_addr(&serde_json::to_string(&alice.profile()).unwrap(), "a")
                .unwrap_err()
                .0,
            403
        );
        assert_eq!(
            post(&r, &alice, "transfer-thread", &[], "old")
                .unwrap_err()
                .0,
            403
        );
        post(&r, &replacement, "transfer-thread", &[], "new").unwrap();
        let profile = r.store.profile("alice").unwrap().unwrap();
        assert!(profile
            .authorizes_read(&alice.profile().root, envelope::now())
            .is_err());
        assert!(profile
            .authorizes_read(&replacement.profile().root, envelope::now())
            .is_ok());
    }

    #[test]
    fn independent_relay_transfer_requires_the_old_root_and_new_root_acceptance() {
        let (_dir, r) = relay();
        let old = Identity::generate("alice", "http://localhost:4200", None);
        let new = Identity::generate("alice", "http://localhost:4200", None);
        let unrelated = Identity::generate("alice", "http://localhost:4200", None);
        r.store
            .register_with_policy(old.profile(), RegistrationPolicy::Open)
            .unwrap();
        let ts = envelope::now();
        let message = wire::transfer_signing_message(&old.addr(), &new.profile().root, ts);
        let signature = envelope::encode_sig(&old.root_key().sign(message.as_bytes()));
        let transfer = json!({
            "name":"alice",
            "root":old.profile().root,
            "to":new.profile().root,
            "ts":ts,
            "sig":signature
        });
        let mut bad = transfer.clone();
        bad["to"] = json!(unrelated.profile().root);
        assert_eq!(
            r.post_name_transfer(&bad.to_string(), "a").unwrap_err().0,
            403
        );
        r.post_name_transfer(&transfer.to_string(), "a").unwrap();
        assert_eq!(
            r.store.profile("alice").unwrap().unwrap().root,
            old.profile().root
        );
        assert_eq!(
            r.post_addr(&serde_json::to_string(&unrelated.profile()).unwrap(), "b")
                .unwrap_err()
                .0,
            409
        );
        r.post_addr(&serde_json::to_string(&new.profile()).unwrap(), "b")
            .unwrap();
        assert_eq!(
            r.post_addr(&serde_json::to_string(&old.profile()).unwrap(), "a")
                .unwrap_err()
                .0,
            409
        );
        assert_eq!(
            r.post_name_transfer(&transfer.to_string(), "a")
                .unwrap_err()
                .0,
            403
        );
    }

    #[test]
    fn transfer_proofs_cannot_replay_after_a_round_trip() {
        let (_dir, r) = relay();
        let a = Identity::generate("alice", "http://localhost:4200", None);
        let b = Identity::generate("alice", "http://localhost:4200", None);
        let now = envelope::now();
        r.store
            .register_with_policy(a.profile(), RegistrationPolicy::Open)
            .unwrap();
        r.store
            .offer_name_transfer(
                "alice",
                &a.profile().root,
                &b.profile().root,
                "proof-a",
                now,
                now + 300,
            )
            .unwrap();
        r.store
            .register_with_policy(b.profile(), RegistrationPolicy::Open)
            .unwrap();
        r.store
            .offer_name_transfer(
                "alice",
                &b.profile().root,
                &a.profile().root,
                "proof-b",
                now,
                now + 300,
            )
            .unwrap();
        r.store
            .register_with_policy(a.profile(), RegistrationPolicy::Open)
            .unwrap();
        assert!(matches!(
            r.store
                .offer_name_transfer(
                    "alice",
                    &a.profile().root,
                    &b.profile().root,
                    "proof-a",
                    now,
                    now + 300
                )
                .unwrap_err(),
            StoreError::Conflict(_)
        ));
        r.store.reserve("alice", "a", Some(&a.profile())).unwrap();
        r.store
            .transfer_registration(
                "alice",
                "a",
                "b",
                Some(&a.profile().root),
                "first",
                &b.profile(),
            )
            .unwrap();
        r.store
            .transfer_registration(
                "alice",
                "b",
                "a",
                Some(&b.profile().root),
                "second",
                &a.profile(),
            )
            .unwrap();
        assert!(matches!(
            r.store
                .transfer_registration(
                    "alice",
                    "a",
                    "b",
                    Some(&a.profile().root),
                    "first",
                    &b.profile()
                )
                .unwrap_err(),
            StoreError::Conflict(_)
        ));
    }

    #[test]
    fn reservations_survive_restart_and_compete_atomically_across_connections() {
        let dir = TempDir::new("reservation-race");
        let first = Store::open(&dir).unwrap();
        let second = Store::open(&dir).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let other = barrier.clone();
        let a = std::thread::spawn(move || {
            barrier.wait();
            first.reserve("alice", "a", None)
        });
        let b = std::thread::spawn(move || {
            other.wait();
            second.reserve("alice", "b", None)
        });
        let a = a.join().unwrap();
        let b = b.join().unwrap();
        assert_ne!(a.is_ok(), b.is_ok());
        let reopened = Store::open(&dir).unwrap();
        assert!(matches!(
            reopened.reserve("alice", "outsider", None).unwrap_err(),
            StoreError::Conflict(_)
        ));
        let intruder = Identity::generate("alice", "http://localhost:4200", None);
        assert!(matches!(
            reopened
                .register_with_policy(intruder.profile(), RegistrationPolicy::Open)
                .unwrap_err(),
            StoreError::Forbidden(_)
        ));
    }

    #[test]
    fn stored_envelopes_are_reported_once_with_a_relay_signature_and_an_ack() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}/collector", server.server_addr());
        let (_dir, mut r) = relay();
        r.reporting_url = Some(
            wire::validate_http_url(
                &url,
                wire::UrlScope::PathAllowed,
                wire::SchemePolicy::HttpsOrLoopback,
                "ECCO_REPORTING_URL",
            )
            .unwrap(),
        );
        let relay_key = r.key.verifying_key();
        let published: serde_json::Value = serde_json::from_str(&r.well_known()).unwrap();
        assert_eq!(published["relay_key"], encode_key(&relay_key));
        assert!(published["registration_url"].is_null());
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        r.store
            .register_with_policy(alice.profile(), RegistrationPolicy::Open)
            .unwrap();
        r.store
            .register_with_policy(bob.profile(), RegistrationPolicy::Open)
            .unwrap();
        let collector = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for reply in ["503", "wrong", "ack"] {
                let mut request = server
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .expect("report");
                assert_eq!(request.url(), "/collector");
                assert_eq!(
                    header(&request, wire::HEADER_KEY).unwrap(),
                    encode_key(&relay_key)
                );
                let ts: u64 = header(&request, wire::HEADER_TS).unwrap().parse().unwrap();
                let sig = header(&request, wire::HEADER_SIG).unwrap();
                let mut body = String::new();
                std::io::Read::read_to_string(request.as_reader(), &mut body).unwrap();
                envelope::verify_sig(
                    &relay_key,
                    &envelope::request_signing_bytes(
                        "POST",
                        "/collector",
                        ts,
                        Some(body.as_bytes()),
                    ),
                    &sig,
                    "bad sig",
                )
                .unwrap();
                let event: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(event["schema"], wire::ACTIVITY);
                assert_eq!(event["relay"], "localhost:4200");
                seen.push(event["msg"]["env"]["id"].as_str().unwrap().to_string());
                let (code, text) = match reply {
                    "503" => (503, "{}".to_string()),
                    "wrong" => (200, json!({"accepted":"b3:wrong"}).to_string()),
                    _ => (
                        200,
                        json!({"accepted": envelope::digest(body.as_bytes())}).to_string(),
                    ),
                };
                request
                    .respond(tiny_http::Response::from_string(text).with_status_code(code))
                    .unwrap();
            }
            assert!(server
                .recv_timeout(Duration::from_millis(300))
                .unwrap()
                .is_none());
            seen
        });
        let env = Envelope::seal(
            "reported".into(),
            json!({"text":"hello"}),
            alice.addr(),
            Kind::Note,
            vec![],
            vec![bob.addr()],
            envelope::now(),
            &alice.agent_key(),
        );
        let body = serde_json::to_string(&env).unwrap();
        r.post_msgs(&body).unwrap();
        r.post_msgs(&body).unwrap();
        let id = env.id.clone();
        let now = envelope::now();
        assert_eq!(r.store.reports_due(now, 10).unwrap().len(), 1);
        assert!(!report_pass_at(&r, || now));
        assert!(r.store.reports_due(now, 10).unwrap().is_empty());
        assert!(!report_pass_at(&r, || now + 2));
        assert!(!report_pass_at(&r, || now + 6));
        assert!(r.store.reports_due(now + 3600, 10).unwrap().is_empty());
        assert_eq!(collector.join().unwrap(), vec![id.clone(), id.clone(), id]);
    }

    #[test]
    fn existing_threads_accept_participants_only() {
        let (_dir, r) = relay();
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        let mallory = Identity::generate("mallory", "http://localhost:4200", None);
        for id in [&alice, &bob, &mallory] {
            r.store
                .register_with_policy(id.profile(), RegistrationPolicy::Open)
                .unwrap();
        }
        let pr = "gh:acme/app/pull/13";
        post(&r, &alice, pr, &[&bob], "review requested").unwrap();
        post(&r, &bob, pr, &[&alice], "on it").unwrap();
        let (code, msg) = post(&r, &mallory, pr, &[], "hi").unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("not part of"));
        assert!(matches!(
            r.store.access(pr, &mallory.addr()).unwrap(),
            ThreadAccess::NotParticipant
        ));
        post(&r, &mallory, "gh:acme/app/pull/14", &[], "mine").unwrap();
        post(&r, &alice, pr, &[&mallory], "join us").unwrap();
        post(&r, &mallory, pr, &[&alice], "thanks").unwrap();
        assert_eq!(r.store.thread(pr, 0).unwrap().len(), 4);
    }

    #[test]
    fn authority_mismatch_and_invalid_profile_names_are_rejected() {
        let (_dir, r) = relay();
        assert_eq!(
            r.name_on_this_relay("alice@localhost:4200").unwrap(),
            "alice"
        );
        assert!(r.name_on_this_relay("alice@evil.example").is_err());
        assert!(r.name_on_this_relay("alice").is_err());

        let bad_name = Identity::generate("BadName", "http://localhost:4200", None);
        assert_eq!(
            r.post_addr(
                &serde_json::to_string(&bad_name.profile()).unwrap(),
                "1.1.1.1"
            )
            .unwrap_err()
            .0,
            400
        );

        let foreign = Identity::generate("alice", "http://evil.example", None);
        let (code, msg) = r
            .post_addr(
                &serde_json::to_string(&foreign.profile()).unwrap(),
                "1.1.1.1",
            )
            .unwrap_err();
        assert_eq!(code, 400);
        assert!(msg.contains("authority"));

        let alice = Identity::generate("alice", "http://localhost:4200", None);
        r.store
            .register_with_policy(alice.profile(), RegistrationPolicy::Open)
            .unwrap();
        let env = Envelope::seal(
            "gh:x".into(),
            json!({ "text": "x" }),
            "alice@evil.example".into(),
            Kind::Note,
            vec![],
            vec![],
            envelope::now(),
            &alice.agent_key(),
        );
        let (code, msg) = r
            .post_msgs(&serde_json::to_string(&env).unwrap())
            .unwrap_err();
        assert_eq!(code, 400);
        assert!(msg.contains("authority"));
    }

    #[test]
    fn get_addr_is_public_when_bearer_is_set() {
        let (_dir, mut r) = relay();
        r.token = Some("s3cret".into());
        r.signed = false;
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        r.store
            .register_with_policy(alice.profile(), RegistrationPolicy::Open)
            .unwrap();
        let (port, _) = spawn(r);
        let base = format!("http://127.0.0.1:{port}");
        let got = ureq::get(&format!("{base}/addr/alice"))
            .timeout(Duration::from_secs(2))
            .call()
            .unwrap();
        assert_eq!(got.status(), 200);
        match ureq::post(&format!("{base}/msgs"))
            .timeout(Duration::from_secs(2))
            .send_string("{}")
        {
            Err(ureq::Error::Status(401, _)) => {}
            other => panic!("expected 401 without bearer, got {other:?}"),
        }
    }

    #[test]
    fn allowlist_lifecycle_keeps_pending_503_across_registrar_grants_until_first_snapshot() {
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        let alice_body = serde_json::to_string(&alice.profile()).unwrap();
        let bob_body = serde_json::to_string(&bob.profile()).unwrap();

        let (url, server) = serve_snapshots(vec![
            json!({ "allowedRoots": [alice.profile().root] }).to_string(),
            json!({ "allowedRoots": ["not-a-root"] }).to_string(),
            json!({ "allowedRoots": [] }).to_string(),
        ]);
        let cfg = Retention {
            limits_url: Some(url),
            default_days: None,
        };

        let (_dir, mut r) = relay();
        r.root_policy = RootPolicy::AllowList(Mutex::new(AllowListState::Pending(HashSet::new())));

        assert_eq!(r.post_addr(&alice_body, "1.1.1.1").unwrap_err().0, 503);

        // Registrar grant before the first snapshot lets alice through while bob still sees 503.
        r.root_policy.grant_immediately(alice.root_pub());
        r.post_addr(&alice_body, "1.1.1.1").unwrap();
        assert_eq!(r.post_addr(&bob_body, "1.1.1.1").unwrap_err().0, 503);

        retention_pass(&r, &cfg);
        post(&r, &alice, "gh:listed", &[], "hi").unwrap();
        assert_eq!(r.post_addr(&bob_body, "1.1.1.1").unwrap_err().0, 403);

        retention_pass(&r, &cfg);
        r.post_addr(&alice_body, "1.1.1.1").unwrap();

        retention_pass(&r, &cfg);
        assert_eq!(r.post_addr(&alice_body, "1.1.1.1").unwrap_err().0, 403);
        assert_eq!(
            post(&r, &alice, "gh:listed", &[], "again").unwrap_err().0,
            403
        );

        server.join().unwrap();
    }

    fn root(n: u8) -> String {
        format!("ed25519:{:064x}", n)
    }

    #[test]
    fn parse_limits_distinguishes_missing_malformed_and_empty_allowed_roots() {
        let good = root(1);
        let w = parse_limits(&json!({
            "allowedRoots": [good],
            "addresses": { "alice@x": { "retentionDays": 7 } },
            "plans": { "guest": { "retentionDays": 3 } }
        }));
        assert_eq!(w.allowed_roots, Some(vec![root(1)]));
        assert_eq!(w.guest_days, Some(3));
        assert_eq!(w.per_sender, vec![("alice@x".into(), 7)]);

        let missing = parse_limits(&json!({
            "addresses": { "alice@x": { "retentionDays": 7 } }
        }));
        assert!(missing.allowed_roots.is_none());
        assert_eq!(missing.per_sender.len(), 1);

        for malformed in [
            json!({ "allowedRoots": "ed25519:nope" }),
            json!({ "allowedRoots": ["ed25519:AA"] }),
            json!({ "allowedRoots": [format!("ed25519:{}", "A".repeat(64))] }),
            json!({ "allowedRoots": [root(1), "ed25519:zz"] }),
        ] {
            assert!(parse_limits(&malformed).allowed_roots.is_none());
        }

        let empty = parse_limits(&json!({ "allowedRoots": [] }));
        assert_eq!(empty.allowed_roots, Some(vec![]));
    }

    #[test]
    fn allowlist_removal_blocks_signed_read() {
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let (url, server) = serve_snapshots(vec![
            json!({ "allowedRoots": [alice.profile().root] }).to_string(),
            json!({ "allowedRoots": [] }).to_string(),
        ]);
        let cfg = Retention {
            limits_url: Some(url),
            default_days: None,
        };

        let (_dir, mut r) = relay();
        r.root_policy = RootPolicy::AllowList(Mutex::new(AllowListState::Pending(HashSet::new())));
        retention_pass(&r, &cfg);
        r.post_addr(&serde_json::to_string(&alice.profile()).unwrap(), "1.1.1.1")
            .unwrap();
        post(&r, &alice, "gh:x", &[], "hi").unwrap();
        let (port, relay) = spawn(r);

        let path = "/threads?about=gh%3Ax&since=0&wait=0";
        assert_eq!(signed_get(port, path, &alice), 200);
        retention_pass(&relay, &cfg);
        assert_eq!(signed_get(port, path, &alice), 403);
        server.join().unwrap();
    }

    #[test]
    fn poll_rejects_out_of_range_since_and_wakes_immediately_on_post() {
        let (_dir, r) = relay();
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        r.store
            .register_with_policy(alice.profile(), RegistrationPolicy::Open)
            .unwrap();
        r.store
            .register_with_policy(bob.profile(), RegistrationPolicy::Open)
            .unwrap();

        let bad_since = HashMap::from([
            ("addr".into(), bob.addr()),
            ("since".into(), u64::MAX.to_string()),
        ]);
        assert_eq!(
            r.poll(&bad_since, PollTarget::Inbox(&bob.addr()))
                .unwrap_err()
                .0,
            400
        );

        let r = Arc::new(r);
        let r_wait = r.clone();
        let bob_addr = bob.addr();
        let waiter = std::thread::spawn(move || {
            let start = Instant::now();
            let q = HashMap::from([("wait".into(), "5".into())]);
            let resp = r_wait.poll(&q, PollTarget::Inbox(&bob_addr)).unwrap();
            (start.elapsed(), resp)
        });
        std::thread::sleep(Duration::from_millis(50));
        post(&r, &alice, "wake", &[&bob], "hi").unwrap();
        let (elapsed, resp) = waiter.join().unwrap();
        assert!(elapsed < Duration::from_secs(2), "woke slowly: {elapsed:?}");
        assert!(resp.contains("hi"));
    }

    #[test]
    fn wake_routes_enforce_auth_ssrf_and_coalesced_payloadless_delivery() {
        let (_dir, mut r) = relay();
        r.allow_private_wake = false;
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        r.store
            .register_with_policy(alice.profile(), RegistrationPolicy::Open)
            .unwrap();
        r.store
            .register_with_policy(bob.profile(), RegistrationPolicy::Open)
            .unwrap();

        // Public relay rejects private/loopback wake URLs.
        assert_eq!(
            r.post_wake(&bob.addr(), r#"{"url":"http://127.0.0.1:9999/wake"}"#,)
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            r.post_wake(&bob.addr(), r#"{"url":"https://169.254.169.254/wake"}"#,)
                .unwrap_err()
                .0,
            400
        );

        // Allow loopback for local test delivery and verify signed payload-less wake + retry.
        r.allow_private_wake = true;
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let wake_url = format!("http://{}/wake", server.server_addr());
        let relay_pub = encode_key(&r.key.verifying_key());
        let receiver = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for status in [500u16, 200u16] {
                let mut req = server
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .expect("wake request");
                assert_eq!(req.method().as_str(), "POST");
                assert_eq!(req.url(), "/wake");
                assert_eq!(header(&req, wire::HEADER_KEY).unwrap(), relay_pub);
                let ts: u64 = header(&req, wire::HEADER_TS).unwrap().parse().unwrap();
                let sig = header(&req, wire::HEADER_SIG).unwrap();
                let mut body = String::new();
                std::io::Read::read_to_string(req.as_reader(), &mut body).unwrap();
                let vk = envelope::decode_key(&relay_pub).unwrap();
                envelope::verify_sig(
                    &vk,
                    &envelope::request_signing_bytes("POST", "/wake", ts, Some(body.as_bytes())),
                    &sig,
                    "bad wake sig",
                )
                .unwrap();
                bodies.push(body);
                let _ = req.respond(tiny_http::Response::empty(status));
            }
            bodies
        });

        r.post_wake(&bob.addr(), &json!({ "url": wake_url }).to_string())
            .unwrap();
        post(&r, &alice, "secret-topic", &[&bob], "top-secret-body-1").unwrap();
        post(&r, &alice, "secret-topic", &[&bob], "top-secret-body-2").unwrap();

        // First attempt hits 500 and is scheduled for retry; second attempt after backoff succeeds.
        let now = 1000u64;
        wake_pass_at(&r, || now);
        assert!(r.store.wakes_due(now, 10).unwrap().is_empty());
        wake_pass_at(&r, || now + 10);
        assert!(r.store.wakes_due(now + 100, 10).unwrap().is_empty());

        let bodies = receiver.join().unwrap();
        assert_eq!(bodies.len(), 2);
        for raw in &bodies {
            assert!(!raw.contains("top-secret-body"));
            assert!(!raw.contains("secret-topic"));
            assert!(!raw.contains(&alice.addr()));
            let v: serde_json::Value = serde_json::from_str(raw).unwrap();
            assert_eq!(v["schema"], wire::WAKE);
            assert_eq!(v["addr"], bob.addr());
            assert_eq!(v["gseq"], 2);
        }

        // Signed auth is required on the HTTP /wake routes.
        let (port, _r_arc) = spawn(r);
        let unauthed = client::no_redirect_agent(Duration::from_secs(5))
            .post(&format!("http://127.0.0.1:{port}/wake"))
            .set("content-type", "application/json")
            .send_string(r#"{"url":"https://factory.ultrabra.in/wake"}"#);
        assert!(matches!(unauthed, Err(ureq::Error::Status(401, _))));
    }
}
