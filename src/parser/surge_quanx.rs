//! Surge, Surfboard, Loon, and Quantumult X proxy parser mirroring `explodeSurge()`.
//!
//! Parses `[Proxy]` lines (plus `[WireGuard <name>]` sections) and raw
//! Quantumult X `type = server:port, ...` lines using [`IniReader`]. Fixes C++
//! bugs including 2-field Surge WireGuard entries being skipped, missing QuanX
//! `anytls` construction and `break;`, and `rfind(':') + 1` wraparound.

mod quanx;
mod surge;
mod vless;

use crate::model::proxy::V2RAY_DEFAULT_GROUP;
use crate::model::{Proxy, ProxyType};
use crate::utils::ini_reader::IniReader;
use crate::utils::network::{is_ipv4, is_ipv6, split_host_port};
use crate::utils::string::trim_of;

/// Parses Surge/Surfboard/Loon INI or Quantumult X proxy list text and appends
/// recognized nodes to `nodes`.
///
/// # Example
///
/// ```
/// use subconverter_rs::model::{Proxy, ProxyType};
/// use subconverter_rs::parser::surge_quanx::explode_surge;
///
/// let conf = "[Proxy]\nHK = ss, hk.example.com, 8388, encrypt-method=aes-256-gcm, password=pw\n";
/// let mut nodes: Vec<Proxy> = Vec::new();
/// explode_surge(conf, &mut nodes);
/// assert_eq!(nodes.len(), 1);
/// assert_eq!(nodes[0].proxy_type, ProxyType::Shadowsocks);
/// assert_eq!(nodes[0].remark, "HK");
/// ```
pub fn explode_surge(content: &str, nodes: &mut Vec<Proxy>) {
    let trimmed = content.strip_prefix('\u{feff}').unwrap_or(content);
    let prepared = if trimmed.contains("[Proxy]") {
        trimmed.find('[').map_or(trimmed, |idx| &trimmed[idx..])
    } else {
        trimmed
    };

    let mut ini = IniReader::new();
    ini.store_isolated_line = true;
    ini.store_any_line = true;
    ini.keep_empty_section = false;
    ini.allow_dup_section_titles = true;
    ini.isolated_items_section = "Proxy".to_string();
    ini.direct_save_section = "Proxy".to_string();
    ini.add_direct_save_section("Proxy");

    if ini.parse(prepared).is_err() || !ini.section_exist("Proxy") {
        return;
    }

    for (_, line) in ini.get_items("Proxy") {
        if let Some(mut node) = parse_proxy_line(&ini, &line) {
            node.id = nodes.len() as u32;
            nodes.push(node);
        }
    }
}

fn parse_proxy_line(ini: &IniReader, raw_line: &str) -> Option<Proxy> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with(';') || line.starts_with('#') || line.starts_with("//") {
        return None;
    }

    let (raw_left, raw_right) = line.split_once('=')?;
    let left = raw_left.trim();
    let configs: Vec<&str> = split_respecting_quotes(raw_right, ',')
        .into_iter()
        .map(str::trim)
        .collect();
    if configs.len() < 2 {
        return None;
    }

    let mut node = Proxy::default();
    if let Some(ok) = dispatch_surge(ini, left, &configs, &mut node) {
        return ok.then_some(node);
    }
    if dispatch_quanx(left, &configs, &mut node) {
        return Some(node);
    }
    None
}

fn dispatch_surge(
    ini: &IniReader,
    remark: &str,
    configs: &[&str],
    node: &mut Proxy,
) -> Option<bool> {
    match configs[0] {
        "direct" | "reject" | "reject-tinygif" => Some(false),
        "wireguard" => Some(surge::parse_wireguard(ini, remark, configs, node)),
        "custom" => Some(surge::parse_custom(remark, configs, node)),
        "ss" => Some(surge::parse_ss(remark, configs, node)),
        "socks5" => Some(surge::parse_socks5(remark, configs, node)),
        "vmess" => Some(surge::parse_vmess(remark, configs, node)),
        "vless" => Some(vless::parse_vless(remark, configs, node)),
        "http" => Some(surge::parse_http(remark, configs, node)),
        "trojan" => Some(surge::parse_trojan(remark, configs, node)),
        "snell" => Some(surge::parse_snell(remark, configs, node)),
        "anytls" => Some(surge::parse_anytls(remark, configs, node)),
        _ => None,
    }
}

fn dispatch_quanx(kind: &str, configs: &[&str], node: &mut Proxy) -> bool {
    match kind {
        "shadowsocks" => quanx::parse_ss(configs, node),
        "vmess" => quanx::parse_vmess(configs, node),
        "trojan" => quanx::parse_trojan(configs, node),
        "http" => quanx::parse_http(configs, node),
        "anytls" => quanx::parse_anytls(configs, node),
        _ => false,
    }
}

/// Parses the first `(...)` peer entry from a Surge `[WireGuard ...]` `peer = ...` line.
pub(super) fn parse_peers(node: &mut Proxy, data: &str) {
    let Some(start) = data.find('(') else {
        return;
    };
    let rest = &data[start + 1..];
    let Some(end) = rest.find(')') else {
        return;
    };
    let peer = &rest[..end];

    for pair in split_respecting_quotes(peer, ',') {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v.trim();
        match key {
            "public-key" => node.public_key = val.to_string(),
            "endpoint" => {
                let (host, port) = split_host_port(val, 0);
                node.hostname = host;
                node.port = port;
            }
            "client-id" => node.client_id = val.to_string(),
            "allowed-ips" => node.allowed_ips = trim_of(val, '"', true, true),
            _ => {}
        }
    }
}

fn can_open_quote(token_prefix: &str) -> bool {
    if token_prefix.trim().is_empty() {
        return true;
    }
    token_prefix
        .split_once('=')
        .is_some_and(|(_, after_eq)| after_eq.trim().is_empty())
}

fn split_respecting_quotes(input: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            if in_quotes {
                in_quotes = false;
            } else if can_open_quote(&input[start..idx]) {
                in_quotes = true;
            }
        } else if ch == delim && !in_quotes {
            parts.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    if start <= input.len() {
        parts.push(&input[start..]);
    }
    parts
}

/// Strips surrounding double quotes and decodes `\"` and `\\` escapes.
pub(super) fn unquote_surge_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        raw.to_string()
    }
}

pub(super) fn format_simple_obfs(mode: &str, host: &str) -> String {
    let mut out = format!("obfs={mode}");
    if !host.is_empty() {
        out.push_str(";obfs-host=");
        out.push_str(host);
    }
    out
}

pub(super) fn parse_kv_items<'a>(items: &'a [&'a str]) -> impl Iterator<Item = (&'a str, &'a str)> {
    items.iter().filter_map(|item| {
        let (k, v) = item.split_once('=')?;
        Some((k.trim(), v.trim()))
    })
}

pub(super) fn set_common(
    node: &mut Proxy,
    proxy_type: ProxyType,
    group: &str,
    remark: &str,
    server: &str,
    port: u16,
) {
    node.proxy_type = proxy_type;
    node.group = group.to_string();
    node.remark = remark.to_string();
    node.hostname = server.to_string();
    node.port = port;
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finish_vmess(
    node: &mut Proxy,
    remark: &str,
    server: &str,
    port: u16,
    id: &str,
    aid: u16,
    net: &str,
    cipher: &str,
    path: &str,
    host: &str,
    edge: &str,
    tls: bool,
) {
    set_common(node, ProxyType::VMess, V2RAY_DEFAULT_GROUP, remark, server, port);
    node.user_id = if id.is_empty() {
        "00000000-0000-0000-0000-000000000000".to_string()
    } else {
        id.to_string()
    };
    node.alter_id = aid;
    node.encrypt_method = cipher.to_string();
    node.transfer_protocol = if net.is_empty() {
        "tcp".to_string()
    } else {
        net.to_string()
    };
    node.edge = edge.to_string();
    node.host = if host.is_empty() && !is_ipv4(server) && !is_ipv6(server) {
        server.to_string()
    } else {
        host.trim().to_string()
    };
    node.path = if path.is_empty() {
        "/".to_string()
    } else {
        path.trim().to_string()
    };
    node.tls_secure = tls;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_surge_fixture_including_two_field_wireguard() {
        let conf = include_str!("../../tests/fixtures/sub_surge.conf");
        let mut nodes = Vec::new();
        explode_surge(conf, &mut nodes);
        assert_eq!(nodes.len(), 8);
        assert_eq!(nodes[0].proxy_type, ProxyType::Shadowsocks);
        assert_eq!(nodes[1].proxy_type, ProxyType::VMess);
        assert_eq!(nodes[1].alter_id, 0);
        assert_eq!(nodes[1].host, "cdn.example.com");
        assert_eq!(nodes[1].path, "/ws");
        assert_eq!(nodes[2].proxy_type, ProxyType::Trojan);
        assert_eq!(nodes[3].snell_version, 3);
        assert_eq!(nodes[4].proxy_type, ProxyType::HTTP);
        assert_eq!(nodes[5].proxy_type, ProxyType::SOCKS5);
        assert_eq!(nodes[5].username, "su");
        assert_eq!(nodes[6].proxy_type, ProxyType::WireGuard);
        assert_eq!(nodes[6].hostname, "wg1.example.com");
        assert_eq!(nodes[6].port, 51820);
        assert_eq!(nodes[6].public_key, "pubkey==");
        assert_eq!(nodes[6].private_key, "privkey==");
        assert_eq!(nodes[6].allowed_ips, "0.0.0.0/0, ::/0");
        assert_eq!(nodes[7].proxy_type, ProxyType::AnyTLS);
    }

    #[test]
    fn parses_quanx_fixture_and_anytls_and_none_auth() {
        let mut text = include_str!("../../tests/fixtures/sub_quanx.txt").to_string();
        text.push_str(
            "anytls=any1.example.com:443, password=apw, sni=any1.example.com, \
             tls-verification=false, udp-relay=true, tag=KR AnyTLS QX\n\
             http=hp2.example.com:8443, username=none, password=none, over-tls=true, tag=TLS HTTP\n\
             shadowsocks=badhost, method=aes-256-gcm, password=pw, tag=Bad\n",
        );
        let mut nodes = Vec::new();
        explode_surge(&text, &mut nodes);
        assert_eq!(nodes.len(), 7);
        assert_eq!(nodes[0].proxy_type, ProxyType::Shadowsocks);
        assert_eq!(nodes[1].proxy_type, ProxyType::ShadowsocksR);
        assert_eq!(nodes[1].protocol, "auth_aes128_md5");
        assert_eq!(nodes[2].proxy_type, ProxyType::VMess);
        assert!(nodes[2].tls_secure);
        assert!(nodes[2].allow_insecure.is_true());
        assert_eq!(nodes[2].alter_id, 0);
        assert_eq!(nodes[3].proxy_type, ProxyType::Trojan);
        assert!(nodes[3].allow_insecure.is_false());
        assert_eq!(nodes[4].proxy_type, ProxyType::HTTP);
        assert_eq!(nodes[5].proxy_type, ProxyType::AnyTLS);
        assert_eq!(nodes[5].sni, "any1.example.com");
        assert!(nodes[5].allow_insecure.is_true());
        assert_eq!(nodes[6].proxy_type, ProxyType::HTTPS);
        assert!(nodes[6].username.is_empty());
        assert!(nodes[6].password.is_empty());
    }

    #[test]
    fn parses_positional_socks5_with_base64_password() {
        let conf = "[Proxy]\nSK = socks5, 1.2.3.4, 1080, myuser, b64pass=, udp-relay=true\n";
        let mut nodes = Vec::new();
        explode_surge(conf, &mut nodes);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].username, "myuser");
        assert_eq!(nodes[0].password, "b64pass=");
        assert!(nodes[0].udp.is_true());
    }
}
