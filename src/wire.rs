// Every versioned identifier that crosses a process boundary, in one place.
// Bump a version here; nothing else in the tree spells one out. The service
// side mirrors this list in ecco-ops packages/trace/src/versions.ts.

/// Envelope `v` (README §2).
pub const ENVELOPE_V: u8 = 0;
/// Profile `v` (README §1).
pub const PROFILE_V: u8 = 0;
/// Message a root key signs to connect an identity to a registration service.
pub const CONNECT: &str = "ecco-connect-v1";
/// Message a root key signs to offer an unmanaged relay name to another root.
pub const TRANSFER: &str = "ecco-transfer-v1";
/// What a relay POSTs to its operator's reporting endpoint.
pub const ACTIVITY: &str = "ecco-activity-v1";
/// What a relay POSTs to a registered wake endpoint when new inbox mail arrives.
pub const WAKE: &str = "ecco-wake-v1";
/// MCP Events extension identifier (SEP-3415).
pub const MCP_EVENTS_EXTENSION: &str = "io.modelcontextprotocol/events";
/// MCP Events push-stream subscription ID metadata key.
pub const MCP_SUBSCRIPTION_ID_META: &str = "io.modelcontextprotocol/subscriptionId";
/// What the dispatcher writes to a handler's stdin.
pub const DISPATCH: &str = "ecco-dispatch-v1";
/// `ecco status`.
pub const STATUS: &str = "ecco-status-v1";
/// Capability advertised by `ecco status`: correlated sends are idempotent.
pub const DURABLE_CORRELATED_SEND: &str = "durable-correlated-send-v1";
/// Capability advertised by `ecco status`: `send --key` makes a send idempotent.
pub const DURABLE_KEYED_SEND: &str = "durable-keyed-send-v1";

pub const HEADER_ADDR: &str = "x-ecco-addr";
pub const HEADER_KEY: &str = "x-ecco-key";
pub const HEADER_TS: &str = "x-ecco-ts";
pub const HEADER_SIG: &str = "x-ecco-sig";
pub const TIMESTAMP_WINDOW_SECS: u64 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UrlScope {
    OriginOnly,
    PathAllowed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SchemePolicy {
    HttpsOnly,
    HttpsOrLoopback,
    HttpOrHttps,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 31
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && name.as_bytes()[0] != b'-'
}

pub fn is_hex_id_32(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn transfer_signing_message(addr: &str, to: &str, ts: u64) -> String {
    format!("{TRANSFER}\n{addr}\n{to}\n{ts}")
}

pub fn parse_addr(addr: &str) -> Result<(&str, &str), String> {
    let (name, auth) = addr
        .split_once('@')
        .filter(|(n, a)| !n.is_empty() && !a.is_empty() && !a.contains('@'))
        .ok_or_else(|| format!("'{addr}' is not name@authority"))?;
    Ok((name, auth))
}

pub fn authority(url: &str) -> String {
    url.trim_end_matches('/')
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string()
}

pub fn addr_relay_url(addr: &str) -> Result<String, String> {
    let (_, auth) = parse_addr(addr)?;
    let parsed = url::Url::parse(&format!("https://{auth}"))
        .map_err(|_| format!("invalid authority in '{addr}'"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("invalid authority in '{addr}'"))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || auth.contains('/')
        || auth.contains('?')
        || auth.contains('#')
    {
        return Err(format!("invalid authority in '{addr}'"));
    }
    let scheme = if is_loopback_host(host) {
        "http"
    } else {
        "https"
    };
    Ok(format!("{scheme}://{auth}"))
}

pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

pub fn is_loopback_authority(auth: &str) -> bool {
    url::Url::parse(&format!("https://{auth}"))
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false)
}

pub fn is_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] & 0xffc0) == 0xfec0
        }
    }
}

pub fn validate_wake_url(raw: &str, allow_private: bool) -> Result<String, String> {
    let policy = if allow_private {
        SchemePolicy::HttpsOrLoopback
    } else {
        SchemePolicy::HttpsOnly
    };
    let normalized = validate_http_url(raw, UrlScope::PathAllowed, policy, "wake URL")?;
    if !allow_private {
        let parsed = url::Url::parse(&normalized).map_err(|e| e.to_string())?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "wake URL needs a host".to_string())?;
        let bare = host.trim_matches(|c| c == '[' || c == ']').to_lowercase();
        if bare == "localhost"
            || bare.ends_with(".localhost")
            || bare.ends_with(".local")
            || bare.ends_with(".internal")
        {
            return Err("wake URL cannot target a local or private host".into());
        }
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            if is_private_ip(ip) {
                return Err("wake URL cannot target a private or loopback IP".into());
            }
        }
    }
    Ok(normalized)
}

pub fn validate_http_url(
    raw: &str,
    scope: UrlScope,
    scheme_policy: SchemePolicy,
    label: &str,
) -> Result<String, String> {
    let url = url::Url::parse(raw).map_err(|_| format!("invalid {label}: {raw}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| format!("{label} needs a host"))?;
    match scheme_policy {
        SchemePolicy::HttpsOnly => {
            if url.scheme() != "https" {
                return Err(format!("{label} must use HTTPS"));
            }
        }
        SchemePolicy::HttpOrHttps => {
            if !matches!(url.scheme(), "http" | "https") {
                return Err(format!("{label} must use HTTP or HTTPS"));
            }
        }
        SchemePolicy::HttpsOrLoopback => {
            if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback_host(host)) {
                return Err(format!(
                    "{label} must use HTTPS (HTTP is allowed on loopback for development)"
                ));
            }
        }
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || (scope == UrlScope::OriginOnly && url.path() != "/")
    {
        return Err(match scope {
            UrlScope::OriginOnly => {
                format!("{label} must be an origin without credentials, path, or query")
            }
            UrlScope::PathAllowed => {
                format!("{label} cannot contain credentials, query, or fragment")
            }
        });
    }
    Ok(match scope {
        UrlScope::OriginOnly => raw.trim_end_matches('/').to_string(),
        UrlScope::PathAllowed => url.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_names_addresses_and_http_urls() {
        for name in ["alice", "agent-1", &"a".repeat(31)] {
            assert!(valid_name(name));
        }
        for name in ["", "Alice", "-flag", "a/b", &"a".repeat(32)] {
            assert!(!valid_name(name));
        }
        for url in [
            "https://dashboard.example",
            "http://localhost:3000",
            "http://[::1]:3000",
            "https://app.example/",
        ] {
            assert!(
                validate_http_url(
                    url,
                    UrlScope::OriginOnly,
                    SchemePolicy::HttpsOrLoopback,
                    "URL"
                )
                .is_ok(),
                "{url}"
            );
        }
        for url in [
            "http://app.example",
            "https://a@b",
            "https://app.example/path",
            "https://app.example/?secret=x",
        ] {
            assert!(
                validate_http_url(
                    url,
                    UrlScope::OriginOnly,
                    SchemePolicy::HttpsOrLoopback,
                    "URL"
                )
                .is_err(),
                "{url}"
            );
        }
        assert!(validate_http_url(
            "ftp://app.example",
            UrlScope::OriginOnly,
            SchemePolicy::HttpOrHttps,
            "relay URL",
        )
        .unwrap_err()
        .contains("HTTP or HTTPS"));

        assert_eq!(
            addr_relay_url("alice@localhost:4200").unwrap(),
            "http://localhost:4200"
        );
        assert_eq!(
            addr_relay_url("alice@127.0.0.1:4200").unwrap(),
            "http://127.0.0.1:4200"
        );
        assert_eq!(
            addr_relay_url("alice@[::1]:4200").unwrap(),
            "http://[::1]:4200"
        );
        assert_eq!(
            addr_relay_url("alice@localhost.evil.com").unwrap(),
            "https://localhost.evil.com"
        );
        assert_eq!(
            addr_relay_url("alice@127.evil.com").unwrap(),
            "https://127.evil.com"
        );
        for injected in [
            "alice@127.0.0.1:8080/internal",
            "alice@127.0.0.1:8080?x=1",
            "alice@127.0.0.1:8080#frag",
            "alice@user:pass@relay.example",
        ] {
            assert!(addr_relay_url(injected).is_err(), "{injected}");
        }
        assert!(parse_addr("alice").is_err());
        assert!(parse_addr("@relay.example").is_err());
        assert!(parse_addr("a@b@c").is_err());

        // Public wake URL validation blocks HTTP, loopback, and private/metadata hosts.
        assert_eq!(
            validate_wake_url("https://factory.ultrabra.in/api/open/ecco/wake", false).unwrap(),
            "https://factory.ultrabra.in/api/open/ecco/wake"
        );
        for blocked in [
            "http://factory.ultrabra.in/wake",
            "http://127.0.0.1:4800/wake",
            "https://localhost/wake",
            "https://127.0.0.1/wake",
            "https://10.0.0.1/wake",
            "https://169.254.169.254/latest/meta-data",
            "https://192.168.1.1/wake",
            "https://100.64.0.1/wake",
            "https://[::1]/wake",
            "https://[fd00::1]/wake",
            "https://factory.ultrabra.in/wake?secret=1",
        ] {
            assert!(validate_wake_url(blocked, false).is_err(), "{blocked}");
        }
        assert!(validate_wake_url("http://127.0.0.1:4800/wake", true).is_ok());
        assert!(validate_wake_url("https://100.64.0.1/wake", true).is_ok());
        assert!(is_loopback_authority("localhost:4200"));
        assert!(is_loopback_authority("127.0.0.1:4200"));
        assert!(!is_loopback_authority("relay.ecco.bot"));
    }
}
