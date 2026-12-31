//! Quantumult X `type = server:port, ...` proxy line builders.

use crate::model::proxy::{
    ANYTLS_DEFAULT_GROUP, HTTP_DEFAULT_GROUP, SSR_DEFAULT_GROUP, SS_DEFAULT_GROUP,
    TROJAN_DEFAULT_GROUP,
};
use crate::model::{Proxy, ProxyType};
use crate::utils::network::{is_ipv4, is_ipv6, split_host_port};
use crate::utils::TriBool;

use super::{finish_vmess, format_simple_obfs, parse_kv_items, set_common};

pub(super) fn parse_ss(configs: &[&str], node: &mut Proxy) -> bool {
    let Some((server, port)) = parse_endpoint(configs[0]) else {
        return false;
    };
    let (mut tag, mut protocol, mut proto_param) = (String::new(), String::new(), String::new());
    let (mut plugin, mut mode, mut obfs_host, mut path, mut tls) = (
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        false,
    );

    for (k, v) in parse_kv_items(&configs[1..]) {
        match k {
            "method" => node.encrypt_method = v.to_string(),
            "password" => node.password = v.to_string(),
            "tag" => tag = v.to_string(),
            "ssr-protocol" => protocol = v.to_string(),
            "ssr-protocol-param" => proto_param = v.to_string(),
            "obfs" => apply_ss_obfs(v, &mut plugin, &mut mode, &mut tls),
            "obfs-host" => obfs_host = v.to_string(),
            "obfs-uri" => path = v.to_string(),
            "udp-relay" => node.udp = TriBool::parse(v),
            "fast-open" => node.tcp_fast_open = TriBool::parse(v),
            "tls13" => node.tls13 = TriBool::parse(v),
            _ => {}
        }
    }
    let remark = fallback_tag(tag, &server, port);
    if !protocol.is_empty() {
        set_common(node, ProxyType::ShadowsocksR, SSR_DEFAULT_GROUP, &remark, &server, port);
        node.protocol = protocol;
        node.protocol_param = proto_param;
        node.obfs = mode;
        node.obfs_param = obfs_host;
        return true;
    }

    let plugin_opts = match plugin.as_str() {
        "simple-obfs" => format_simple_obfs(&mode, &obfs_host),
        "v2ray-plugin" => format_v2ray(&server, &mode, &obfs_host, &path, tls),
        _ => String::new(),
    };
    set_common(node, ProxyType::Shadowsocks, SS_DEFAULT_GROUP, &remark, &server, port);
    node.plugin = plugin;
    node.plugin_option = plugin_opts;
    true
}

fn apply_ss_obfs(val: &str, plugin: &mut String, mode: &mut String, tls: &mut bool) {
    match val {
        "http" | "tls" => {
            *plugin = "simple-obfs".to_string();
            *mode = val.to_string();
        }
        "wss" => {
            *tls = true;
            *plugin = "v2ray-plugin".to_string();
            *mode = "websocket".to_string();
        }
        "ws" => {
            *plugin = "v2ray-plugin".to_string();
            *mode = "websocket".to_string();
        }
        other => *mode = other.to_string(),
    }
}

fn format_v2ray(server: &str, mode: &str, host: &str, path: &str, tls: bool) -> String {
    let eff_host = if host.is_empty() && !is_ipv4(server) && !is_ipv6(server) {
        server
    } else {
        host
    };
    let mut out = format!("mode={mode}");
    if !eff_host.is_empty() {
        out.push_str(";host=");
        out.push_str(eff_host);
    }
    if !path.is_empty() {
        out.push_str(";path=");
        out.push_str(path);
    }
    if tls {
        out.push_str(";tls");
    }
    out
}

pub(super) fn parse_vmess(configs: &[&str], node: &mut Proxy) -> bool {
    let Some((server, port)) = parse_endpoint(configs[0]) else {
        return false;
    };
    let (mut tag, mut method, mut id, mut net, mut host, mut path) = (
        String::new(),
        String::new(),
        String::new(),
        "tcp",
        String::new(),
        String::new(),
    );
    let (mut tls, mut aid) = (false, 1u16);
    for (k, v) in parse_kv_items(&configs[1..]) {
        match k {
            "method" => method = v.to_string(),
            "password" => id = v.to_string(),
            "tag" => tag = v.to_string(),
            "obfs" => match v {
                "ws" => net = "ws",
                "over-tls" => tls = true,
                "wss" => {
                    net = "ws";
                    tls = true;
                }
                _ => {}
            },
            "obfs-host" => host = v.to_string(),
            "obfs-uri" => path = v.to_string(),
            "over-tls" => tls = v == "true",
            "tls-verification" => node.allow_insecure = TriBool::from_bool(v == "false"),
            "udp-relay" => node.udp = TriBool::parse(v),
            "fast-open" => node.tcp_fast_open = TriBool::parse(v),
            "tls13" => node.tls13 = TriBool::parse(v),
            "aead" => aid = if v == "true" { 0 } else { 1 },
            _ => {}
        }
    }
    let remark = fallback_tag(tag, &server, port);
    finish_vmess(
        node, &remark, &server, port, &id, aid, net, &method, &path, &host, "", tls,
    );
    true
}

pub(super) fn parse_trojan(configs: &[&str], node: &mut Proxy) -> bool {
    let Some((server, port)) = parse_endpoint(configs[0]) else {
        return false;
    };
    let mut tag = String::new();
    let mut tls = false;
    for (k, v) in parse_kv_items(&configs[1..]) {
        match k {
            "password" => node.password = v.to_string(),
            "tag" => tag = v.to_string(),
            "over-tls" => tls = v == "true",
            "tls-host" => node.host = v.to_string(),
            "udp-relay" => node.udp = TriBool::parse(v),
            "fast-open" => node.tcp_fast_open = TriBool::parse(v),
            "tls-verification" => node.allow_insecure = TriBool::from_bool(v == "false"),
            "tls13" => node.tls13 = TriBool::parse(v),
            _ => {}
        }
    }
    let remark = fallback_tag(tag, &server, port);
    set_common(node, ProxyType::Trojan, TROJAN_DEFAULT_GROUP, &remark, &server, port);
    node.transfer_protocol = "tcp".to_string();
    node.tls_secure = tls;
    true
}

pub(super) fn parse_http(configs: &[&str], node: &mut Proxy) -> bool {
    let Some((server, port)) = parse_endpoint(configs[0]) else {
        return false;
    };
    let mut tag = String::new();
    let mut tls = false;
    for (k, v) in parse_kv_items(&configs[1..]) {
        match k {
            "username" => node.username = v.to_string(),
            "password" => node.password = v.to_string(),
            "tag" => tag = v.to_string(),
            "over-tls" => tls = v == "true",
            "tls-verification" => node.allow_insecure = TriBool::from_bool(v == "false"),
            "tls13" => node.tls13 = TriBool::parse(v),
            "fast-open" => node.tcp_fast_open = TriBool::parse(v),
            _ => {}
        }
    }
    if node.username == "none" {
        node.username.clear();
    }
    if node.password == "none" {
        node.password.clear();
    }
    let remark = fallback_tag(tag, &server, port);
    let kind = if tls {
        ProxyType::HTTPS
    } else {
        ProxyType::HTTP
    };
    set_common(node, kind, HTTP_DEFAULT_GROUP, &remark, &server, port);
    node.tls_secure = tls;
    true
}

pub(super) fn parse_anytls(configs: &[&str], node: &mut Proxy) -> bool {
    let Some((server, port)) = parse_endpoint(configs[0]) else {
        return false;
    };
    let mut tag = String::new();
    for (k, v) in parse_kv_items(&configs[1..]) {
        match k {
            "password" => node.password = v.to_string(),
            "tag" => tag = v.to_string(),
            "sni" => node.sni = v.to_string(),
            "udp-relay" => node.udp = TriBool::parse(v),
            "fast-open" => node.tcp_fast_open = TriBool::parse(v),
            "tls-verification" => node.allow_insecure = TriBool::from_bool(v == "false"),
            "tls13" => node.tls13 = TriBool::parse(v),
            _ => {}
        }
    }
    let remark = fallback_tag(tag, &server, port);
    set_common(node, ProxyType::AnyTLS, ANYTLS_DEFAULT_GROUP, &remark, &server, port);
    node.tls_secure = true;
    true
}

fn parse_endpoint(raw: &str) -> Option<(String, u16)> {
    let (host, port) = split_host_port(raw.trim(), 0);
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port))
}

fn fallback_tag(tag: String, server: &str, port: u16) -> String {
    if tag.is_empty() {
        format!("{server}:{port}")
    } else {
        tag
    }
}
