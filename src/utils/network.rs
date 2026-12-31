//! Network classification and URL parsing utilities mirroring `src/utils/network.cpp`.
//!
//! Replaces C++ per-call PCRE2 IP regexes with zero-allocation `std::net`
//! parsing and eliminates the uninitialized `freeaddrinfo()` UB.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Returns `true` when `addr` is a valid dotted-quad IPv4 address.
///
/// # Example
///
/// ```
/// use subconverter_rs::utils::network::{is_ipv4, is_ipv6};
///
/// assert!(is_ipv4("1.2.3.4"));
/// assert!(!is_ipv4("999.0.0.1"));
/// assert!(is_ipv6("::ffff:192.0.2.1"));
/// ```
pub fn is_ipv4(addr: &str) -> bool {
    addr.parse::<Ipv4Addr>().is_ok()
}

/// Returns `true` when `addr` is a valid IPv6 address (with or without brackets).
pub fn is_ipv6(addr: &str) -> bool {
    let stripped = addr
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(addr);
    stripped.parse::<Ipv6Addr>().is_ok()
}

/// Returns `true` when `s` starts with an HTTP(S) or `data:` link scheme.
pub fn is_link(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("data:")
}

/// Returns `true` when `s` looks like a remote HTTP(S) URL.
pub fn is_http_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Parsed URL components matching `urlParse()` without stale out-parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// Whether the scheme is `https`.
    pub is_tls: bool,
    /// Host portion (IPv6 brackets preserved if present).
    pub host: String,
    /// Path and query starting at `/` (defaults to `"/"`).
    pub path: String,
    /// Port number (defaults to `443` for HTTPS, `80` for HTTP).
    pub port: u16,
}

/// Parses an HTTP or HTTPS URL into [`ParsedUrl`].
pub fn parse_url(raw: &str) -> Option<ParsedUrl> {
    let lower = raw.to_ascii_lowercase();
    let (is_tls, default_port, rest) = if lower.starts_with("https://") {
        (true, 443u16, &raw[8..])
    } else if lower.starts_with("http://") {
        (false, 80u16, &raw[7..])
    } else {
        return None;
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };

    let (host, port) = split_host_port(authority, default_port);
    if host.is_empty() {
        return None;
    }
    Some(ParsedUrl {
        is_tls,
        host,
        path,
        port,
    })
}

/// Splits `host:port` or `[ipv6]:port` safely without `npos + 1` wraparound.
pub fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((v6, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (format!("[{v6}]"), port);
        }
        return (authority.to_string(), default_port);
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (authority.to_string(), default_port)
}

/// Strips surrounding IPv6 brackets from a hostname.
pub fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Wraps bare IPv6 literals in `[...]` for URL/endpoint formatting.
pub fn wrap_ipv6_brackets(host: &str) -> String {
    if is_ipv6(host) && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Extracts `host` portion from an HTTP(S) URL for proxy/SSRF checks.
pub fn extract_host(url: &str) -> Option<String> {
    parse_url(url).map(|p| strip_ipv6_brackets(&p.host).to_string())
}

/// Returns `true` if `ip_str` parses as a private, loopback, or link-local IP.
pub fn is_private_ip(ip_str: &str) -> bool {
    let bare = strip_ipv6_brackets(ip_str);
    if let Ok(v4) = bare.parse::<Ipv4Addr>() {
        return v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]);
    }
    if let Ok(v6) = bare.parse::<Ipv6Addr>() {
        return v6.is_loopback()
            || v6.is_unspecified()
            || (v6.segments()[0] & 0xfe00) == 0xfc00
            || (v6.segments()[0] & 0xffc0) == 0xfe80;
    }
    false
}
