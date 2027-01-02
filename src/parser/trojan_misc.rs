//! Trojan, Snell, SOCKS5, HTTP, Netch, Hysteria2, and AnyTLS URI parsers.
//!
//! Fixes legacy C++ bugs: `strFind` scheme matching, dropped `alpn`, and leaked
//! `port -> ports` in Hysteria2, plus `npos + 3` wraparound on `data:` URIs
//! without `"://"` in [`explode_http_sub`].

use crate::model::proxy::{
    parse_snell_version, ANYTLS_DEFAULT_GROUP, HTTP_DEFAULT_GROUP, HYSTERIA2_DEFAULT_GROUP,
    INVALID_SNELL_VERSION, SNELL_DEFAULT_GROUP, SOCKS_DEFAULT_GROUP, TROJAN_DEFAULT_GROUP,
};
use crate::model::{Proxy, ProxyType};
use crate::parser::uri_common::{
    init_common, init_http, init_snell, init_socks, init_trojan, non_empty_or, parse_host_port,
    parse_leading_u32, split_fragment_query, NodeFlags, SnellSpec,
};
use crate::utils::base64::url_safe_base64_decode;
use crate::utils::network::strip_ipv6_brackets;
use crate::utils::string::to_u16;
use crate::utils::urlencode::{get_url_arg, percent_decode, url_decode};
use crate::utils::TriBool;

pub use crate::parser::uri_netch::{explode_netch, explode_netch_conf};

/// Parses a `trojan://` URI into `node`.
pub fn explode_trojan(link: &str, node: &mut Proxy) {
    let Some(raw) = link.strip_prefix("trojan://") else {
        return;
    };
    let (base, query, raw_remark) = split_fragment_query(raw, false);
    let Some((psk, addr_port)) = base.rsplit_once('@') else {
        return;
    };
    let Some((server, port)) = parse_host_port(addr_port) else {
        return;
    };

    let host = non_empty_or(get_url_arg(query, "sni"), &get_url_arg(query, "peer"));
    let flags = NodeFlags {
        udp: TriBool::Undef,
        tfo: TriBool::parse(&get_url_arg(query, "tfo")),
        scv: TriBool::parse(&get_url_arg(query, "allowInsecure")),
    };
    let group = non_empty_or(url_decode(&get_url_arg(query, "group")), TROJAN_DEFAULT_GROUP);
    let remark = non_empty_or(url_decode(raw_remark), &format!("{server}:{port}"));

    let (network, path) = if get_url_arg(query, "ws") == "1" {
        ("ws", get_url_arg(query, "wspath"))
    } else if get_url_arg(query, "type") == "ws" {
        let p = get_url_arg(query, "path");
        let decoded = if p
            .as_bytes()
            .get(..3)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"%2f"))
        {
            url_decode(&p)
        } else {
            p
        };
        ("ws", decoded)
    } else {
        ("", String::new())
    };
    init_trojan(node, (&group, &remark, &server, port), psk, (network, &host, &path), true, flags);
}

/// Parses `socks://`, `https://t.me/socks`, or `tg://socks` URIs into `node`.
pub fn explode_socks(link: &str, node: &mut Proxy) {
    let parsed = if let Some(raw) = link.strip_prefix("socks://") {
        parse_v2rayn_socks(raw)
    } else if link.starts_with("https://t.me/socks") || link.starts_with("tg://socks") {
        parse_tg_socks_or_http(link, SOCKS_DEFAULT_GROUP)
    } else {
        None
    };
    let Some((group, remarks, server, port, username, password)) = parsed else {
        return;
    };
    init_socks(node, (&group, &remarks, &server, port), (&username, &password), NodeFlags::default());
}

fn parse_v2rayn_socks(raw: &str) -> Option<(String, String, String, u16, String, String)> {
    let (b64, raw_remark) = raw.split_once('#').unwrap_or((raw, ""));
    let decoded = url_safe_base64_decode(b64);
    let (username, password, host_port) = if let Some((cred, hp)) = decoded.rsplit_once('@') {
        let (u, p) = cred.split_once(':')?;
        (u.to_string(), p.to_string(), hp)
    } else {
        (String::new(), String::new(), decoded.as_str())
    };
    let (server, port) = parse_host_port(host_port)?;
    let remarks = non_empty_or(url_decode(raw_remark), &format!("{server}:{port}"));
    Some((SOCKS_DEFAULT_GROUP.to_string(), remarks, server, port, username, password))
}

fn parse_tg_socks_or_http(
    link: &str,
    default_group: &str,
) -> Option<(String, String, String, u16, String, String)> {
    let query = link.split_once('?').map(|(_, q)| q).unwrap_or(link);
    let server = get_url_arg(query, "server");
    let port = to_u16(&get_url_arg(query, "port"), 0);
    if server.is_empty() || port == 0 {
        return None;
    }
    let username = url_decode(&get_url_arg(query, "user"));
    let password = url_decode(&get_url_arg(query, "pass"));
    let remarks = non_empty_or(url_decode(&get_url_arg(query, "remarks")), &format!("{server}:{port}"));
    let group = non_empty_or(url_decode(&get_url_arg(query, "group")), default_group);
    Some((group, remarks, server, port, username, password))
}

/// Parses Telegram-style `https://t.me/http(s)` or `tg://http(s)` links into `node`.
pub fn explode_http(link: &str, node: &mut Proxy) {
    let Some((group, remarks, server, port, username, password)) =
        parse_tg_socks_or_http(link, HTTP_DEFAULT_GROUP)
    else {
        return;
    };
    let tls = link.contains("/https");
    init_http(node, (&group, &remarks, &server, port), (&username, &password), tls, NodeFlags::default());
}

/// Parses Base64-encoded `http://` or `https://` proxy links, rejecting schemes without `"://"`.
pub fn explode_http_sub(link: &str, node: &mut Proxy) {
    let tls = link
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"));
    let (base, addition) = link.split_once('?').unwrap_or((link, ""));
    let raw_remarks = url_decode(&get_url_arg(addition, "remarks"));
    let group = non_empty_or(url_decode(&get_url_arg(addition, "group")), HTTP_DEFAULT_GROUP);

    // Safe split_once prevents C++ npos + 3 wraparound on data: URIs lacking "://".
    let Some((_, after_scheme)) = base.split_once("://") else {
        return;
    };
    let decoded = url_safe_base64_decode(after_scheme);
    let (username, password, host_port) = if let Some((cred, hp)) = decoded.rsplit_once('@') {
        let Some((u, p)) = cred.split_once(':') else {
            return;
        };
        (u.to_string(), p.to_string(), hp)
    } else {
        (String::new(), String::new(), decoded.as_str())
    };
    let Some((server, port)) = parse_host_port(host_port) else {
        return;
    };
    let remarks = non_empty_or(raw_remarks, &format!("{server}:{port}"));
    init_http(node, (&group, &remarks, &server, port), (&username, &password), tls, NodeFlags::default());
}

/// Parses a `hysteria2://` or `hy2://` URI into `node`.
///
/// Requires the scheme at position 0 (fixing C++ `strFind`), forwards decoded
/// `alpn` values (fixing C++ empty-string drop), and leaves `ports` empty
/// unless `mport` is explicitly provided (fixing C++ `port -> ports` leak).
pub fn explode_hysteria2(link: &str, node: &mut Proxy) {
    let raw = if let Some(r) = link.strip_prefix("hy2://") {
        r
    } else if let Some(r) = link.strip_prefix("hysteria2://") {
        r
    } else {
        return;
    };
    let (before_hash, raw_remark) = raw.rsplit_once('#').unwrap_or((raw, ""));
    let cleaned = before_hash.replace("/?", "?");
    let (base, addition) = cleaned.rsplit_once('?').unwrap_or((&cleaned, ""));
    let (password, addr_port) = if let Some((pw, ap)) = base.rsplit_once('@') {
        (pw.to_string(), ap)
    } else {
        let pw = get_url_arg(addition, "password");
        if pw.is_empty() {
            return;
        }
        (pw, base)
    };
    let Some((add, port)) = parse_host_port(addr_port) else {
        return;
    };

    let remarks = non_empty_or(url_decode(raw_remark), &format!("{add}:{port}"));
    let alpn_raw = url_decode(&get_url_arg(addition, "alpn"));
    let alpn: Vec<String> = alpn_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let flags = NodeFlags {
        scv: TriBool::parse(&get_url_arg(addition, "insecure")),
        ..NodeFlags::default()
    };
    init_common(node, ProxyType::Hysteria2, HYSTERIA2_DEFAULT_GROUP, &remarks, &add, port, flags);
    node.tls_secure = true;
    node.up_speed = parse_leading_u32(&get_url_arg(addition, "up"));
    node.down_speed = parse_leading_u32(&get_url_arg(addition, "down"));
    node.ports = get_url_arg(addition, "mport");
    node.password = password;
    node.obfs = get_url_arg(addition, "obfs");
    node.obfs_param = get_url_arg(addition, "obfs-password");
    node.sni = get_url_arg(addition, "sni");
    node.fingerprint = get_url_arg(addition, "pinSHA256");
    node.alpn = alpn;
}

/// Parses an `anytls://password@host:port?sni=...&udp=...&insecure=...#remark` URI.
pub fn explode_anytls(link: &str, node: &mut Proxy) {
    let Some(raw) = link.strip_prefix("anytls://") else {
        return;
    };
    let (base, addition, raw_remark) = split_fragment_query(raw, true);
    let Some((password, addr_port)) = base.rsplit_once('@') else {
        return;
    };
    let Some((add, port)) = parse_host_port(addr_port) else {
        return;
    };
    let remarks = non_empty_or(url_decode(raw_remark), &format!("{add}:{port}"));
    let flags = NodeFlags {
        udp: TriBool::parse(&get_url_arg(addition, "udp")),
        tfo: TriBool::Undef,
        scv: TriBool::parse(&get_url_arg(addition, "insecure")),
    };
    init_common(node, ProxyType::AnyTLS, ANYTLS_DEFAULT_GROUP, &remarks, &add, port, flags);
    node.tls_secure = true;
    node.password = password.to_string();
    node.sni = get_url_arg(addition, "sni");
}

/// Parses a `snell://psk@host:port?version=6&mode=...&reuse=...&userkey=...#remark` URI.
///
/// Defaults `version` to `4` when omitted (matching Potatso's `snell://` convention)
/// and rejects explicitly malformed version values.
pub fn explode_snell(link: &str, node: &mut Proxy) {
    let Some(raw) = link.strip_prefix("snell://") else {
        return;
    };
    let (base, query, raw_remark) = split_fragment_query(raw, false);
    let Some((raw_psk, addr_port)) = base.trim_end_matches('/').rsplit_once('@') else {
        return;
    };
    let psk = percent_decode(raw_psk);
    if psk.is_empty() {
        return;
    }
    let Some((raw_host, port)) = parse_host_port(addr_port) else {
        return;
    };
    let host = strip_ipv6_brackets(&raw_host);
    let version = parse_snell_version(&get_url_arg(query, "version"), 4);
    if version == INVALID_SNELL_VERSION {
        return;
    }
    let mode = url_decode(&get_url_arg(query, "mode"));
    let reuse = TriBool::parse_icase(&get_url_arg(query, "reuse"));
    // Credentials and URI paths use RFC 3986 decoding so a literal `+` is kept
    // (form-style `url_decode` would corrupt e.g. base64 user keys into spaces).
    let userkey = percent_decode(&get_url_arg(query, "userkey"));
    let obfs = url_decode(&get_url_arg(query, "obfs"));
    let obfs_host = non_empty_or(
        percent_decode(&get_url_arg(query, "obfs-host")),
        &percent_decode(&get_url_arg(query, "obfs_host")),
    );
    let obfs_uri = non_empty_or(
        percent_decode(&get_url_arg(query, "obfs-uri")),
        &percent_decode(&get_url_arg(query, "obfs_uri")),
    );
    let flags = NodeFlags {
        udp: TriBool::parse_icase(&non_empty_or(
            get_url_arg(query, "udp"),
            &get_url_arg(query, "udp-relay"),
        )),
        tfo: TriBool::parse_icase(&get_url_arg(query, "tfo")),
        scv: TriBool::parse_icase(&non_empty_or(
            get_url_arg(query, "allowInsecure"),
            &get_url_arg(query, "insecure"),
        )),
    };
    let group = non_empty_or(url_decode(&get_url_arg(query, "group")), SNELL_DEFAULT_GROUP);
    let remark = non_empty_or(percent_decode(raw_remark), &format!("{host}:{port}"));
    init_snell(
        node,
        SnellSpec {
            group: &group,
            remark: &remark,
            add: host,
            port,
            psk: &psk,
            obfs: &obfs,
            obfs_host: &obfs_host,
            obfs_uri: &obfs_uri,
            version,
            reuse,
            mode: mode.trim(),
            userkey: &userkey,
            flags,
        },
    );
}
