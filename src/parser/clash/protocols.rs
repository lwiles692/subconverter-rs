//! Per-protocol builders for classic Clash / ClashR YAML proxy entries.

use yaml_rust2::Yaml;

use crate::model::proxy::{
    parse_snell_version, HTTP_DEFAULT_GROUP, SNELL_DEFAULT_GROUP,
    SOCKS_DEFAULT_GROUP, SSR_DEFAULT_GROUP, SS_DEFAULT_GROUP, TROJAN_DEFAULT_GROUP,
    V2RAY_DEFAULT_GROUP,
};
use crate::model::{Proxy, ProxyType};
use crate::utils::network::{is_ipv4, is_ipv6};
use crate::utils::TriBool;

use super::{yaml_bool, yaml_defined, yaml_first_str, yaml_get, yaml_str, yaml_u16};

pub(super) fn apply_ss(entry: &Yaml, node: &mut Proxy, udp: TriBool, tfo: TriBool, scv: TriBool) {
    let mut cipher = yaml_str(yaml_get(entry, "cipher"));
    if cipher == "AEAD_CHACHA20_POLY1305" {
        cipher = "chacha20-ietf-poly1305".to_string();
    } else if cipher.contains("AEAD") {
        cipher = cipher
            .replace("AEAD_", "")
            .replace('_', "-")
            .to_ascii_lowercase();
    }

    let (plugin, plugin_option) = parse_ss_plugin(entry);
    node.proxy_type = ProxyType::Shadowsocks;
    node.group = SS_DEFAULT_GROUP.to_string();
    node.encrypt_method = cipher;
    node.password = yaml_str(yaml_get(entry, "password"));
    node.plugin = plugin;
    node.plugin_option = plugin_option;
    node.udp = udp;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}

fn parse_ss_plugin(entry: &Yaml) -> (String, String) {
    let opts = yaml_get(entry, "plugin-opts");
    let plugin_node = yaml_get(entry, "plugin");
    if yaml_defined(plugin_node) {
        return match yaml_str(plugin_node).as_str() {
            "obfs" => {
                let mode = yaml_str(yaml_get(opts, "mode"));
                let host = yaml_str(yaml_get(opts, "host"));
                ("obfs-local".to_string(), format_obfs_opts(&mode, &host))
            }
            "v2ray-plugin" => {
                let mode = yaml_str(yaml_get(opts, "mode"));
                let host = yaml_str(yaml_get(opts, "host"));
                let path = yaml_str(yaml_get(opts, "path"));
                let tls = yaml_bool(yaml_get(opts, "tls"));
                let mux = yaml_bool(yaml_get(opts, "mux"));
                (
                    "v2ray-plugin".to_string(),
                    format_v2ray_opts(&mode, &host, &path, tls, mux),
                )
            }
            _ => (String::new(), String::new()),
        };
    }

    let obfs_node = yaml_get(entry, "obfs");
    if yaml_defined(obfs_node) {
        let mode = yaml_str(obfs_node);
        let host = yaml_str(yaml_get(entry, "obfs-host"));
        return ("obfs-local".to_string(), format_obfs_opts(&mode, &host));
    }

    (String::new(), String::new())
}

fn format_obfs_opts(mode: &str, host: &str) -> String {
    let mut out = format!("obfs={mode}");
    if !host.is_empty() {
        out.push_str(";obfs-host=");
        out.push_str(host);
    }
    out
}

fn format_v2ray_opts(mode: &str, host: &str, path: &str, tls: bool, mux: bool) -> String {
    let mut out = format!("mode={mode};");
    if tls {
        out.push_str("tls;");
    }
    if !host.is_empty() {
        out.push_str("host=");
        out.push_str(host);
        out.push(';');
    }
    if !path.is_empty() {
        out.push_str("path=");
        out.push_str(path);
        out.push(';');
    }
    if mux {
        out.push_str("mux=4;");
    }
    out
}

pub(super) fn apply_ssr(entry: &Yaml, node: &mut Proxy, udp: TriBool, tfo: TriBool, scv: TriBool) {
    let mut cipher = yaml_str(yaml_get(entry, "cipher"));
    if cipher == "dummy" {
        cipher = "none".to_string();
    }
    let proto_node = yaml_get(entry, "protocol-param");
    let proto_param = if yaml_defined(proto_node) {
        yaml_str(proto_node)
    } else {
        yaml_str(yaml_get(entry, "protocolparam"))
    };
    let obfs_node = yaml_get(entry, "obfs-param");
    let obfs_param = if yaml_defined(obfs_node) {
        yaml_str(obfs_node)
    } else {
        yaml_str(yaml_get(entry, "obfsparam"))
    };

    node.proxy_type = ProxyType::ShadowsocksR;
    node.group = SSR_DEFAULT_GROUP.to_string();
    node.encrypt_method = cipher;
    node.password = yaml_str(yaml_get(entry, "password"));
    node.protocol = yaml_str(yaml_get(entry, "protocol"));
    node.protocol_param = proto_param;
    node.obfs = yaml_str(yaml_get(entry, "obfs"));
    node.obfs_param = obfs_param;
    node.udp = udp;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}

pub(super) fn apply_vmess(entry: &Yaml, node: &mut Proxy, udp: TriBool, tfo: TriBool, scv: TriBool) {
    let id = yaml_str(yaml_get(entry, "uuid"));
    let net_node = yaml_get(entry, "network");
    let raw_net = if yaml_defined(net_node) {
        yaml_str(net_node)
    } else {
        "tcp".to_string()
    };
    let net = if raw_net.is_empty() {
        "tcp".to_string()
    } else {
        raw_net
    };
    let sni = yaml_str(yaml_get(entry, "servername"));
    let (path, host, edge) = parse_vmess_transport(entry, &net, &sni);

    node.proxy_type = ProxyType::VMess;
    node.group = V2RAY_DEFAULT_GROUP.to_string();
    node.user_id = if id.is_empty() {
        "00000000-0000-0000-0000-000000000000".to_string()
    } else {
        id
    };
    node.alter_id = yaml_u16(yaml_get(entry, "alterId"));
    node.encrypt_method = yaml_str(yaml_get(entry, "cipher"));
    node.transfer_protocol = net.clone();
    node.server_name = sni;
    node.edge = edge;
    node.tls_secure = yaml_bool(yaml_get(entry, "tls"));
    node.udp = udp;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;

    if net == "quic" {
        node.quic_secure = host;
        node.quic_secret = path;
    } else {
        node.host = if host.is_empty() && !is_ipv4(&node.hostname) && !is_ipv6(&node.hostname) {
            node.hostname.clone()
        } else {
            host.trim().to_string()
        };
        node.path = if path.is_empty() {
            "/".to_string()
        } else {
            path.trim().to_string()
        };
    }
}

fn parse_vmess_transport(entry: &Yaml, net: &str, sni: &str) -> (String, String, String) {
    match net {
        "http" => {
            let opts = yaml_get(entry, "http-opts");
            (
                yaml_first_str(yaml_get(opts, "path")),
                yaml_first_str(yaml_get(yaml_get(opts, "headers"), "Host")),
                String::new(),
            )
        }
        "ws" => {
            let ws_opts = yaml_get(entry, "ws-opts");
            if yaml_defined(ws_opts) {
                let path_node = yaml_get(ws_opts, "path");
                let path = if yaml_defined(path_node) {
                    yaml_str(path_node)
                } else {
                    "/".to_string()
                };
                let headers = yaml_get(ws_opts, "headers");
                (
                    path,
                    yaml_str(yaml_get(headers, "Host")),
                    yaml_str(yaml_get(headers, "Edge")),
                )
            } else {
                let path_node = yaml_get(entry, "ws-path");
                let path = if yaml_defined(path_node) {
                    yaml_str(path_node)
                } else {
                    "/".to_string()
                };
                let headers = yaml_get(entry, "ws-headers");
                (
                    path,
                    yaml_str(yaml_get(headers, "Host")),
                    yaml_str(yaml_get(headers, "Edge")),
                )
            }
        }
        "h2" => {
            let opts = yaml_get(entry, "h2-opts");
            (
                yaml_str(yaml_get(opts, "path")),
                yaml_first_str(yaml_get(opts, "host")),
                String::new(),
            )
        }
        "grpc" => (
            yaml_str(yaml_get(yaml_get(entry, "grpc-opts"), "grpc-service-name")),
            sni.to_string(),
            String::new(),
        ),
        _ => (String::new(), String::new(), String::new()),
    }
}

pub(super) fn apply_trojan(
    entry: &Yaml,
    node: &mut Proxy,
    udp: TriBool,
    tfo: TriBool,
    scv: TriBool,
) {
    let (net, path) = match yaml_str(yaml_get(entry, "network")).as_str() {
        "grpc" => (
            "grpc".to_string(),
            yaml_str(yaml_get(yaml_get(entry, "grpc-opts"), "grpc-service-name")),
        ),
        "ws" => (
            "ws".to_string(),
            yaml_str(yaml_get(yaml_get(entry, "ws-opts"), "path")),
        ),
        _ => ("tcp".to_string(), String::new()),
    };

    node.proxy_type = ProxyType::Trojan;
    node.group = TROJAN_DEFAULT_GROUP.to_string();
    node.password = yaml_str(yaml_get(entry, "password"));
    node.host = yaml_str(yaml_get(entry, "sni"));
    node.transfer_protocol = net;
    node.path = path;
    node.tls_secure = true;
    node.udp = udp;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}

/// `None` means a malformed `version` (non-positive, overflowing, non-numeric);
/// an absent / null key yields `Some(0)` (client default).
fn parse_yaml_snell_version(node: &Yaml) -> Option<u16> {
    match node {
        Yaml::BadValue | Yaml::Null => Some(0),
        Yaml::Integer(i) => u16::try_from(*i).ok().filter(|&v| v > 0),
        Yaml::String(s) => parse_snell_version(s, 0),
        _ => None,
    }
}

/// Fills a Snell node; returns `false` (entry must be dropped) on a malformed `version`.
pub(super) fn apply_snell(
    entry: &Yaml,
    node: &mut Proxy,
    udp: TriBool,
    tfo: TriBool,
    scv: TriBool,
) -> bool {
    let Some(version) = parse_yaml_snell_version(yaml_get(entry, "version")) else {
        return false;
    };
    let obfs_opts = yaml_get(entry, "obfs-opts");
    node.proxy_type = ProxyType::Snell;
    node.group = SNELL_DEFAULT_GROUP.to_string();
    node.password = yaml_str(yaml_get(entry, "psk"));
    node.obfs = yaml_str(yaml_get(obfs_opts, "mode"));
    node.host = yaml_str(yaml_get(obfs_opts, "host"));
    node.obfs_uri = yaml_str(yaml_get(obfs_opts, "uri"));
    node.snell_version = version;
    node.snell_reuse = super::yaml_tribool(yaml_get(entry, "reuse"));
    node.snell_mode = yaml_str(yaml_get(entry, "mode")).trim().to_string();
    node.snell_userkey = yaml_str(yaml_get(entry, "userkey"));
    node.udp = udp;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
    true
}

pub(super) fn apply_http(entry: &Yaml, node: &mut Proxy, tfo: TriBool, scv: TriBool) {
    let tls = yaml_bool(yaml_get(entry, "tls"));
    node.proxy_type = if tls {
        ProxyType::HTTPS
    } else {
        ProxyType::HTTP
    };
    node.group = HTTP_DEFAULT_GROUP.to_string();
    node.username = yaml_str(yaml_get(entry, "username"));
    node.password = yaml_str(yaml_get(entry, "password"));
    node.tls_secure = tls;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}

pub(super) fn apply_socks5(
    entry: &Yaml,
    node: &mut Proxy,
    udp: TriBool,
    tfo: TriBool,
    scv: TriBool,
) {
    node.proxy_type = ProxyType::SOCKS5;
    node.group = SOCKS_DEFAULT_GROUP.to_string();
    node.username = yaml_str(yaml_get(entry, "username"));
    node.password = yaml_str(yaml_get(entry, "password"));
    node.udp = udp;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}
