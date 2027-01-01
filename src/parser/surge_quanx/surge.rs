//! Surge, Surfboard, and Loon `[Proxy]` line builders.

use crate::model::proxy::{
    parse_snell_version, ANYTLS_DEFAULT_GROUP, HTTP_DEFAULT_GROUP, SNELL_DEFAULT_GROUP,
    SOCKS_DEFAULT_GROUP, SS_DEFAULT_GROUP, TROJAN_DEFAULT_GROUP, WG_DEFAULT_GROUP,
};
use crate::model::{Proxy, ProxyType};
use crate::utils::ini_reader::IniReader;
use crate::utils::string::{to_u16, trim_of};
use crate::utils::TriBool;

use super::{
    finish_vmess, format_simple_obfs, parse_kv_items, parse_peers, set_common, unquote_surge_value,
};

pub(super) fn parse_custom(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 5 {
        return false;
    }
    let port = to_u16(configs[2], 0);
    if port == 0 {
        return false;
    }
    let mut plugin = String::new();
    let mut obfs_mode = String::new();
    let mut obfs_host = String::new();
    for (k, v) in parse_kv_items(&configs[6.min(configs.len())..]) {
        match k {
            "obfs" => {
                plugin = "simple-obfs".to_string();
                obfs_mode = v.to_string();
            }
            "obfs-host" => obfs_host = v.to_string(),
            "udp-relay" => node.udp = TriBool::parse(v),
            "tfo" => node.tcp_fast_open = TriBool::parse(v),
            _ => {}
        }
    }
    set_common(node, ProxyType::Shadowsocks, SS_DEFAULT_GROUP, remark, configs[1], port);
    node.encrypt_method = configs[3].to_string();
    node.password = configs[4].to_string();
    if !plugin.is_empty() {
        node.plugin = plugin;
        node.plugin_option = format_simple_obfs(&obfs_mode, &obfs_host);
    }
    true
}

pub(super) fn parse_ss(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 3 {
        return false;
    }
    let port = to_u16(configs[2], 0);
    if port == 0 {
        return false;
    }
    let mut plugin = String::new();
    let mut obfs_mode = String::new();
    let mut obfs_host = String::new();
    for (k, v) in parse_kv_items(&configs[3..]) {
        match k {
            "encrypt-method" => node.encrypt_method = v.to_string(),
            "password" => node.password = v.to_string(),
            "obfs" => {
                plugin = "simple-obfs".to_string();
                obfs_mode = v.to_string();
            }
            "obfs-host" => obfs_host = v.to_string(),
            "udp-relay" => node.udp = TriBool::parse(v),
            "tfo" => node.tcp_fast_open = TriBool::parse(v),
            _ => {}
        }
    }
    set_common(node, ProxyType::Shadowsocks, SS_DEFAULT_GROUP, remark, configs[1], port);
    if !plugin.is_empty() {
        node.plugin = plugin;
        node.plugin_option = format_simple_obfs(&obfs_mode, &obfs_host);
    }
    true
}

fn is_socks_kv(item: &str) -> bool {
    item.split_once('=').is_some_and(|(k, _)| {
        matches!(
            k.trim(),
            "username" | "password" | "udp-relay" | "tfo" | "skip-cert-verify"
        )
    })
}

pub(super) fn parse_socks5(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 3 {
        return false;
    }
    let port = to_u16(configs[2], 0);
    if port == 0 {
        return false;
    }
    let opts_start = if configs.len() >= 5 && !is_socks_kv(configs[3]) {
        node.username = configs[3].to_string();
        node.password = configs[4].to_string();
        5
    } else {
        3
    };
    for (k, v) in parse_kv_items(&configs[opts_start..]) {
        match k {
            "username" => node.username = v.to_string(),
            "password" => node.password = v.to_string(),
            "udp-relay" => node.udp = TriBool::parse(v),
            "tfo" => node.tcp_fast_open = TriBool::parse(v),
            "skip-cert-verify" => node.allow_insecure = TriBool::parse(v),
            _ => {}
        }
    }
    set_common(node, ProxyType::SOCKS5, SOCKS_DEFAULT_GROUP, remark, configs[1], port);
    true
}

pub(super) fn parse_vmess(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 3 {
        return false;
    }
    let port = to_u16(configs[2], 0);
    if port == 0 {
        return false;
    }
    let (mut id, mut net, mut host, mut edge, mut path) = (
        String::new(),
        "tcp".to_string(),
        String::new(),
        String::new(),
        String::new(),
    );
    let (mut tls, mut aid) = (false, 1u16);
    for (k, v) in parse_kv_items(&configs[3..]) {
        match k {
            "username" => id = v.to_string(),
            "ws" => net = if v == "true" { "ws" } else { "tcp" }.to_string(),
            "tls" => tls = v == "true",
            "ws-path" => path = v.to_string(),
            "obfs-host" => host = v.to_string(),
            "ws-headers" => apply_ws_headers(v, &mut host, &mut edge),
            "udp-relay" => node.udp = TriBool::parse(v),
            "tfo" => node.tcp_fast_open = TriBool::parse(v),
            "skip-cert-verify" => node.allow_insecure = TriBool::parse(v),
            "tls13" => node.tls13 = TriBool::parse(v),
            "vmess-aead" => aid = if v == "true" { 0 } else { 1 },
            _ => {}
        }
    }
    finish_vmess(
        node, remark, configs[1], port, &id, aid, &net, "auto", &path, &host, &edge, tls,
    );
    true
}

fn apply_ws_headers(raw: &str, host: &mut String, edge: &mut String) {
    for entry in raw.split('|') {
        let Some((hk, hv)) = entry.trim().split_once(':') else {
            continue;
        };
        let key = hk.trim();
        let val = trim_of(hv.trim(), '"', true, true);
        if key.eq_ignore_ascii_case("host") {
            *host = val;
        } else if key.eq_ignore_ascii_case("edge") {
            *edge = val;
        }
    }
}

pub(super) fn parse_http(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 3 {
        return false;
    }
    let port = to_u16(configs[2], 0);
    if port == 0 {
        return false;
    }
    for (k, v) in parse_kv_items(&configs[3..]) {
        match k {
            "username" => node.username = v.to_string(),
            "password" => node.password = v.to_string(),
            "skip-cert-verify" => node.allow_insecure = TriBool::parse(v),
            _ => {}
        }
    }
    set_common(node, ProxyType::HTTP, HTTP_DEFAULT_GROUP, remark, configs[1], port);
    node.tls_secure = false;
    true
}

pub(super) fn parse_trojan(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 3 {
        return false;
    }
    let port = to_u16(configs[2], 0);
    if port == 0 {
        return false;
    }
    for (k, v) in parse_kv_items(&configs[3..]) {
        match k {
            "password" => node.password = v.to_string(),
            "sni" => node.host = v.to_string(),
            "udp-relay" => node.udp = TriBool::parse(v),
            "tfo" => node.tcp_fast_open = TriBool::parse(v),
            "skip-cert-verify" => node.allow_insecure = TriBool::parse(v),
            _ => {}
        }
    }
    set_common(node, ProxyType::Trojan, TROJAN_DEFAULT_GROUP, remark, configs[1], port);
    node.transfer_protocol = "tcp".to_string();
    node.tls_secure = true;
    true
}

pub(super) fn parse_snell(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 3 {
        return false;
    }
    let port = to_u16(configs[2], 0);
    if port == 0 {
        return false;
    }
    for (k, v) in parse_kv_items(&configs[3..]) {
        match k {
            "psk" => node.password = unquote_surge_value(v),
            "obfs" => node.obfs = unquote_surge_value(v),
            "obfs-host" => node.host = unquote_surge_value(v),
            "obfs-uri" => node.obfs_uri = unquote_surge_value(v),
            "reuse" => node.snell_reuse = TriBool::parse(v),
            "mode" => node.snell_mode = unquote_surge_value(v).trim().to_string(),
            "userkey" => node.snell_userkey = unquote_surge_value(v),
            "underlying-proxy" => node.underlying_proxy = unquote_surge_value(v),
            "udp-relay" => node.udp = TriBool::parse(v),
            "tfo" => node.tcp_fast_open = TriBool::parse(v),
            "skip-cert-verify" => node.allow_insecure = TriBool::parse(v),
            "version" => node.snell_version = parse_snell_version(&unquote_surge_value(v), 0),
            _ => {}
        }
    }
    set_common(node, ProxyType::Snell, SNELL_DEFAULT_GROUP, remark, configs[1], port);
    true
}

pub(super) fn parse_wireguard(
    ini: &IniReader,
    remark: &str,
    configs: &[&str],
    node: &mut Proxy,
) -> bool {
    let mut section = String::new();
    let mut test_url = String::new();
    for (k, v) in parse_kv_items(&configs[1..]) {
        match k {
            "section-name" => section = v.to_string(),
            "test-url" => test_url = v.to_string(),
            _ => {}
        }
    }
    if section.is_empty() {
        return false;
    }
    let wg_items = ini.get_items(&format!("WireGuard {section}"));
    if wg_items.is_empty() {
        return false;
    }

    let mut peer = String::new();
    for (k, v) in wg_items {
        let val = v.trim();
        match k.trim() {
            "self-ip" => node.self_ip = val.to_string(),
            "self-ip-v6" => node.self_ipv6 = val.to_string(),
            "private-key" => node.private_key = val.to_string(),
            "dns-server" => {
                node.dns_servers = val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            "mtu" => node.mtu = to_u16(val, 0),
            "peer" => peer = val.to_string(),
            "keepalive" => node.keep_alive = to_u16(val, 0),
            _ => {}
        }
    }
    set_common(node, ProxyType::WireGuard, WG_DEFAULT_GROUP, remark, "", 0);
    node.test_url = test_url;
    parse_peers(node, &peer);
    true
}

pub(super) fn parse_anytls(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 3 {
        return false;
    }
    let port = to_u16(configs[2], 0);
    if port == 0 {
        return false;
    }
    for (k, v) in parse_kv_items(&configs[3..]) {
        match k {
            "password" => node.password = v.to_string(),
            "sni" => node.sni = v.to_string(),
            "udp-relay" => node.udp = TriBool::parse(v),
            "tfo" => node.tcp_fast_open = TriBool::parse(v),
            "skip-cert-verify" => node.allow_insecure = TriBool::parse(v),
            _ => {}
        }
    }
    set_common(node, ProxyType::AnyTLS, ANYTLS_DEFAULT_GROUP, remark, configs[1], port);
    node.tls_secure = true;
    true
}
