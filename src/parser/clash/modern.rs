//! Modern protocol builders (WireGuard, Hysteria, Hysteria2, AnyTLS, VLESS) for Clash YAML.

use yaml_rust2::Yaml;

use crate::model::proxy::{
    ANYTLS_DEFAULT_GROUP, HYSTERIA2_DEFAULT_GROUP, HYSTERIA_DEFAULT_GROUP, V2RAY_DEFAULT_GROUP,
    WG_DEFAULT_GROUP,
};
use crate::model::{Proxy, ProxyType};
use crate::parser::uri_common::ZERO_UUID;
use crate::utils::base64::base64_decode;
use crate::utils::network::{is_ipv4, is_ipv6};
use crate::utils::TriBool;

use super::{
    apply_hy_bandwidth, yaml_alpn, yaml_bool, yaml_defined, yaml_get, yaml_str, yaml_str_or_first,
    yaml_str_vec, yaml_tribool, yaml_u16, yaml_u32,
};

pub(super) fn apply_wireguard(entry: &Yaml, node: &mut Proxy, udp: TriBool) {
    node.proxy_type = ProxyType::WireGuard;
    node.group = WG_DEFAULT_GROUP.to_string();
    node.public_key = yaml_str(yaml_get(entry, "public-key"));
    node.private_key = yaml_str(yaml_get(entry, "private-key"));
    node.pre_shared_key = yaml_str(yaml_get(entry, "preshared-key"));
    node.self_ip = yaml_str(yaml_get(entry, "ip"));
    node.self_ipv6 = yaml_str(yaml_get(entry, "ipv6"));
    node.dns_servers = yaml_str_vec(yaml_get(entry, "dns"));
    node.mtu = yaml_u16(yaml_get(entry, "mtu"));
    node.udp = udp;
}

pub(super) fn apply_hysteria(entry: &Yaml, node: &mut Proxy, tfo: TriBool, scv: TriBool) {
    let auth = yaml_str(yaml_get(entry, "auth"));
    let mut auth_str = yaml_str(yaml_get(entry, "auth-str"));
    if auth_str.is_empty() {
        auth_str = yaml_str(yaml_get(entry, "auth_str"));
    }
    if !auth.is_empty() {
        auth_str = base64_decode(&auth, false);
    }
    let dmtu_node = yaml_get(entry, "disable-mtu-discovery");
    let disable_mtu = if yaml_defined(dmtu_node) {
        yaml_tribool(dmtu_node)
    } else {
        yaml_tribool(yaml_get(entry, "disable_mtu_discovery"))
    };

    node.proxy_type = ProxyType::Hysteria;
    node.group = HYSTERIA_DEFAULT_GROUP.to_string();
    node.tls_secure = true;
    node.ports = yaml_str(yaml_get(entry, "ports"));
    node.protocol = yaml_str(yaml_get(entry, "protocol"));
    node.obfs_param = yaml_str(yaml_get(entry, "obfs-protocol"));
    apply_hy_bandwidth(
        &mut node.up,
        &mut node.up_speed,
        yaml_get(entry, "up"),
        yaml_get(entry, "up-speed"),
        false,
    );
    apply_hy_bandwidth(
        &mut node.down,
        &mut node.down_speed,
        yaml_get(entry, "down"),
        yaml_get(entry, "down-speed"),
        false,
    );
    node.auth_str = auth_str;
    node.obfs = yaml_str(yaml_get(entry, "obfs"));
    node.sni = yaml_str(yaml_get(entry, "sni"));
    node.fingerprint = yaml_str(yaml_get(entry, "fingerprint"));
    node.alpn = yaml_alpn(yaml_get(entry, "alpn"));
    node.ca = yaml_str(yaml_get(entry, "ca"));
    node.ca_str = yaml_str(yaml_get(entry, "ca-str"));
    node.recv_window_conn = yaml_u32(yaml_get(entry, "recv-window-conn"));
    node.recv_window = yaml_u32(yaml_get(entry, "recv-window"));
    node.disable_mtu_discovery = disable_mtu;
    node.hop_interval = yaml_u32(yaml_get(entry, "hop-interval"));
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}

pub(super) fn apply_hysteria2(entry: &Yaml, node: &mut Proxy, tfo: TriBool, scv: TriBool) {
    let mut password = yaml_str(yaml_get(entry, "password"));
    if password.is_empty() {
        password = yaml_str(yaml_get(entry, "auth"));
    }

    node.proxy_type = ProxyType::Hysteria2;
    node.group = HYSTERIA2_DEFAULT_GROUP.to_string();
    node.tls_secure = true;
    node.ports = yaml_str(yaml_get(entry, "ports"));
    apply_hy_bandwidth(
        &mut node.up,
        &mut node.up_speed,
        yaml_get(entry, "up"),
        &Yaml::BadValue,
        true,
    );
    apply_hy_bandwidth(
        &mut node.down,
        &mut node.down_speed,
        yaml_get(entry, "down"),
        &Yaml::BadValue,
        true,
    );
    node.password = password;
    node.obfs = yaml_str(yaml_get(entry, "obfs"));
    node.obfs_param = yaml_str(yaml_get(entry, "obfs-password"));
    node.sni = yaml_str(yaml_get(entry, "sni"));
    node.fingerprint = yaml_str(yaml_get(entry, "fingerprint"));
    node.alpn = yaml_alpn(yaml_get(entry, "alpn"));
    node.ca = yaml_str(yaml_get(entry, "ca"));
    node.ca_str = yaml_str(yaml_get(entry, "ca-str"));
    node.cwnd = yaml_u32(yaml_get(entry, "cwnd"));
    node.hop_interval = yaml_u32(yaml_get(entry, "hop-interval"));
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}

pub(super) fn apply_anytls(
    entry: &Yaml,
    node: &mut Proxy,
    udp: TriBool,
    tfo: TriBool,
    scv: TriBool,
) {
    node.proxy_type = ProxyType::AnyTLS;
    node.group = ANYTLS_DEFAULT_GROUP.to_string();
    node.tls_secure = true;
    node.password = yaml_str(yaml_get(entry, "password"));
    node.sni = yaml_str(yaml_get(entry, "sni"));
    node.udp = udp;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}

pub(super) fn apply_vless(
    entry: &Yaml,
    node: &mut Proxy,
    udp: TriBool,
    tfo: TriBool,
    scv: TriBool,
) {
    let id = yaml_str(yaml_get(entry, "uuid"));
    let flow = yaml_str(yaml_get(entry, "flow"));
    let sni = yaml_str(yaml_get(entry, "servername"));
    let fp = yaml_str(yaml_get(entry, "client-fingerprint"));
    let net_node = yaml_get(entry, "network");
    let raw_net = if yaml_defined(net_node) {
        yaml_str(net_node)
    } else {
        "tcp".to_string()
    };

    let (net, path, host) = match raw_net.as_str() {
        "ws" => {
            let ws_opts = yaml_get(entry, "ws-opts");
            if yaml_defined(ws_opts) {
                let p_node = yaml_get(ws_opts, "path");
                let p = if yaml_defined(p_node) {
                    yaml_str(p_node)
                } else {
                    "/".to_string()
                };
                let h = yaml_str(yaml_get(yaml_get(ws_opts, "headers"), "Host"));
                let net = if yaml_bool(yaml_get(ws_opts, "v2ray-http-upgrade")) {
                    "httpupgrade"
                } else {
                    "ws"
                };
                (net, p, h)
            } else {
                ("ws", String::new(), String::new())
            }
        }
        "httpupgrade" => {
            let hu_opts = yaml_get(entry, "httpupgrade-opts");
            let opts = if yaml_defined(hu_opts) {
                hu_opts
            } else {
                yaml_get(entry, "ws-opts")
            };
            if yaml_defined(opts) {
                let p_node = yaml_get(opts, "path");
                let p = if yaml_defined(p_node) {
                    yaml_str(p_node)
                } else {
                    "/".to_string()
                };
                let hdr_host = yaml_str(yaml_get(yaml_get(opts, "headers"), "Host"));
                let h = if hdr_host.is_empty() {
                    yaml_str(yaml_get(opts, "host"))
                } else {
                    hdr_host
                };
                ("httpupgrade", p, h)
            } else {
                ("httpupgrade", String::new(), String::new())
            }
        }
        "grpc" => (
            "grpc",
            yaml_str(yaml_get(yaml_get(entry, "grpc-opts"), "grpc-service-name")),
            String::new(),
        ),
        "h2" => {
            let h2 = yaml_get(entry, "h2-opts");
            (
                "h2",
                yaml_str(yaml_get(h2, "path")),
                yaml_str_or_first(yaml_get(h2, "host")),
            )
        }
        "http" => {
            let http = yaml_get(entry, "http-opts");
            (
                "http",
                yaml_str_or_first(yaml_get(http, "path")),
                yaml_str_or_first(yaml_get(yaml_get(http, "headers"), "Host")),
            )
        }
        _ => ("tcp", String::new(), String::new()),
    };

    let reality_opts = yaml_get(entry, "reality-opts");
    let (security, pbk, sid) = if matches!(reality_opts, Yaml::Hash(_)) {
        (
            "reality",
            yaml_str(yaml_get(reality_opts, "public-key")),
            yaml_str(yaml_get(reality_opts, "short-id")),
        )
    } else if yaml_bool(yaml_get(entry, "tls")) {
        ("tls", String::new(), String::new())
    } else {
        ("none", String::new(), String::new())
    };

    node.proxy_type = ProxyType::VLESS;
    node.group = V2RAY_DEFAULT_GROUP.to_string();
    node.user_id = if id.is_empty() { ZERO_UUID.to_string() } else { id };
    node.encrypt_method = "none".to_string();
    node.transfer_protocol = net.to_string();
    node.flow = flow;
    node.tls_secure = matches!(security, "tls" | "xtls" | "reality");
    node.server_name = if sni.is_empty() && node.tls_secure {
        host.trim()
    } else {
        sni.trim()
    }
    .to_string();
    node.fingerprint = fp;
    node.public_key = pbk;
    node.short_id = sid;
    node.host = if host.is_empty() && !is_ipv4(&node.hostname) && !is_ipv6(&node.hostname) {
        node.hostname.clone()
    } else {
        host.trim().to_string()
    };
    node.path = if path.is_empty() && net != "grpc" {
        "/".to_string()
    } else {
        path.trim().to_string()
    };
    node.udp = udp;
    node.tcp_fast_open = tfo;
    node.allow_insecure = scv;
}
