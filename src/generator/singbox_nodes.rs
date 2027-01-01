//! Per-protocol Sing-Box JSON outbound serializer helpers.
//!
//! Covers `shadowsocks`, `shadowsocksr`, `vmess`, `trojan`, `snell` (v4/v5→4 and v6),
//! `wireguard`, `hysteria`, `hysteria2`, `http`, `socks`, and `anytls`. Fixes the legacy
//! C++ AnyTLS bug where inbound `users` was emitted instead of outbound
//! `password`, avoids mutating `Proxy.plugin` in place, and preserves
//! `up_speed`/`down_speed` even when `up`/`down` strings are empty.

use serde_json::{Map, Value};

use crate::generator::ExtraSettings;
use crate::model::proxy::{
    has_snell_obfs, is_valid_snell_userkey, is_valid_snell_v6_psk, normalize_snell_v6_mode,
};
use crate::model::{Proxy, ProxyType};
use crate::utils::base64::base64_encode;
use crate::utils::network::strip_ipv6_brackets;

/// Builds a sing-box outbound JSON object for `node`, returning `None` if unsupported.
pub(crate) fn build_singbox_node(node: &Proxy, ext: &ExtraSettings) -> Option<Value> {
    let mut map = Map::new();
    let ok = match node.proxy_type {
        ProxyType::Shadowsocks => fill_ss(&mut map, node),
        ProxyType::ShadowsocksR => fill_ssr(&mut map, node),
        ProxyType::VMess => fill_vmess(&mut map, node),
        ProxyType::Trojan => fill_trojan(&mut map, node),
        ProxyType::Snell => fill_snell(&mut map, node),
        ProxyType::WireGuard => fill_wireguard(&mut map, node),
        ProxyType::Hysteria => fill_hysteria(&mut map, node),
        ProxyType::Hysteria2 => fill_hysteria2(&mut map, node),
        ProxyType::HTTP | ProxyType::HTTPS => fill_http(&mut map, node),
        ProxyType::SOCKS5 => fill_socks(&mut map, node),
        ProxyType::AnyTLS => fill_anytls(&mut map, node),
        ProxyType::VLESS | ProxyType::Unknown => false,
    };
    if !ok {
        return None;
    }

    let mut udp = ext.udp;
    let mut tfo = ext.tfo;
    let mut scv = ext.skip_cert_verify;
    udp.define(node.udp);
    tfo.define(node.tcp_fast_open);
    scv.define(node.allow_insecure);

    if node.tls_secure {
        map.insert("tls".to_string(), build_tls(node, scv.get(false)));
    }
    if !udp.is_undef() && !udp.get(true) {
        map.insert("network".to_string(), Value::String("tcp".to_string()));
    }
    if let Some(val) = tfo.as_option() {
        map.insert("tcp_fast_open".to_string(), Value::Bool(val));
    }
    Some(Value::Object(map))
}

/// Formats a duration in seconds as sing-box shorthand (e.g., `300` -> `"5m"`).
pub(crate) fn format_singbox_interval(mut interval: i32) -> String {
    if interval <= 0 {
        return String::new();
    }
    let mut out = String::new();
    if interval >= 3600 {
        out.push_str(&format!("{}h", interval / 3600));
        interval %= 3600;
    }
    if interval >= 60 {
        out.push_str(&format!("{}m", interval / 60));
        interval %= 60;
    }
    if interval > 0 {
        out.push_str(&format!("{interval}s"));
    }
    out
}

fn add_common(map: &mut Map<String, Value>, kind: &str, x: &Proxy) {
    map.insert("type".to_string(), Value::String(kind.to_string()));
    map.insert("tag".to_string(), Value::String(x.remark.clone()));
    map.insert(
        "server".to_string(),
        Value::String(strip_ipv6_brackets(&x.hostname).to_string()),
    );
    map.insert("server_port".to_string(), Value::from(x.port));
}

fn fill_ss(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "shadowsocks", x);
    insert_str(map, "method", &x.encrypt_method);
    insert_str(map, "password", &x.password);
    if !x.plugin.is_empty() && !x.plugin_option.is_empty() {
        let plugin = if x.plugin == "simple-obfs" {
            "obfs-local"
        } else {
            &x.plugin
        };
        insert_str(map, "plugin", plugin);
        insert_str(map, "plugin_opts", &x.plugin_option);
    }
    true
}

fn fill_ssr(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "shadowsocksr", x);
    insert_str(map, "method", &x.encrypt_method);
    insert_str(map, "password", &x.password);
    insert_str(map, "protocol", &x.protocol);
    insert_str(map, "protocol_param", &x.protocol_param);
    insert_str(map, "obfs", &x.obfs);
    insert_str(map, "obfs_param", &x.obfs_param);
    true
}

fn fill_vmess(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "vmess", x);
    insert_str(map, "uuid", &x.user_id);
    map.insert("alter_id".to_string(), Value::from(x.alter_id));
    insert_str(map, "security", &x.encrypt_method);
    if let Some(transport) = build_transport(x) {
        map.insert("transport".to_string(), transport);
    }
    true
}

fn fill_trojan(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "trojan", x);
    insert_str(map, "password", &x.password);
    if let Some(transport) = build_transport(x) {
        map.insert("transport".to_string(), transport);
    }
    true
}

fn fill_snell(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    let out_ver = match x.snell_version {
        4 | 5 => 4,
        6 => 6,
        _ => return false,
    };
    if x.password.is_empty() || !is_valid_snell_userkey(&x.snell_userkey) {
        return false;
    }
    let (v6_mode, use_http_obfs) = if out_ver == 6 {
        if !is_valid_snell_v6_psk(&x.password) || has_snell_obfs(x) {
            return false;
        }
        let Ok(mode) = normalize_snell_v6_mode(&x.snell_mode) else {
            return false;
        };
        (mode, false)
    } else {
        let obfs = x.obfs.trim();
        let http = if obfs.is_empty()
            || obfs.eq_ignore_ascii_case("none")
            || obfs.eq_ignore_ascii_case("off")
        {
            false
        } else if obfs.eq_ignore_ascii_case("http") {
            true
        } else {
            return false;
        };
        (None, http)
    };
    add_common(map, "snell", x);
    map.insert("version".to_string(), Value::from(out_ver));
    insert_str(map, "psk", &x.password);
    if !x.snell_userkey.is_empty() {
        insert_str(map, "userkey", &x.snell_userkey);
    }
    if let Some(reuse) = x.snell_reuse.as_option() {
        map.insert("reuse".to_string(), Value::Bool(reuse));
    }
    if let Some(mode) = v6_mode {
        insert_str(map, "mode", mode);
    } else if use_http_obfs {
        insert_str(map, "obfs_mode", "http");
        if !x.host.is_empty() {
            insert_str(map, "obfs_host", &x.host);
        }
    }
    true
}

fn fill_wireguard(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    insert_str(map, "type", "wireguard");
    insert_str(map, "tag", &x.remark);
    let mut addrs = vec![Value::String(x.self_ip.clone())];
    if !x.self_ipv6.is_empty() {
        addrs.push(Value::String(x.self_ipv6.clone()));
    }
    map.insert("local_address".to_string(), Value::Array(addrs));
    insert_str(map, "private_key", &x.private_key);

    let mut peer = Map::new();
    insert_str(&mut peer, "server", strip_ipv6_brackets(&x.hostname));
    peer.insert("server_port".to_string(), Value::from(x.port));
    insert_str(&mut peer, "public_key", &x.public_key);
    if !x.pre_shared_key.is_empty() {
        insert_str(&mut peer, "pre_shared_key", &x.pre_shared_key);
    }
    if !x.allowed_ips.is_empty() {
        peer.insert("allowed_ips".to_string(), csv_to_json_array(&x.allowed_ips));
    }
    if !x.client_id.is_empty() {
        peer.insert("reserved".to_string(), csv_to_json_array(&x.client_id));
    }
    map.insert("peers".to_string(), Value::Array(vec![Value::Object(peer)]));
    map.insert("mtu".to_string(), Value::from(x.mtu));
    true
}

fn fill_hysteria(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "hysteria", x);
    if !x.up.is_empty() || x.up_speed > 0 {
        map.insert("up_mbps".to_string(), Value::from(x.up_speed));
    }
    if !x.down.is_empty() || x.down_speed > 0 {
        map.insert("down_mbps".to_string(), Value::from(x.down_speed));
    }
    if !x.obfs.is_empty() {
        insert_str(map, "obfs", &x.obfs);
    }
    if !x.auth_str.is_empty() {
        insert_str(map, "auth_str", &x.auth_str);
        insert_str(map, "auth", &base64_encode(&x.auth_str));
    }
    if x.recv_window_conn > 0 {
        map.insert("recv_window_conn".to_string(), Value::from(x.recv_window_conn));
    }
    if x.recv_window > 0 {
        map.insert("recv_window".to_string(), Value::from(x.recv_window));
    }
    if let Some(val) = x.disable_mtu_discovery.as_option() {
        map.insert("disable_mtu_discovery".to_string(), Value::Bool(val));
    }
    true
}

fn fill_hysteria2(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "hysteria2", x);
    if !x.ports.is_empty() {
        map.insert("server_ports".to_string(), build_hy2_ports(&x.ports));
    }
    if !x.up.is_empty() || x.up_speed > 0 {
        map.insert("up_mbps".to_string(), Value::from(x.up_speed));
    }
    if !x.down.is_empty() || x.down_speed > 0 {
        map.insert("down_mbps".to_string(), Value::from(x.down_speed));
    }
    if !x.obfs.is_empty() {
        let mut obfs = Map::new();
        insert_str(&mut obfs, "type", &x.obfs);
        if !x.obfs_param.is_empty() {
            insert_str(&mut obfs, "password", &x.obfs_param);
        }
        map.insert("obfs".to_string(), Value::Object(obfs));
    }
    if !x.password.is_empty() {
        insert_str(map, "password", &x.password);
    }
    if x.hop_interval > 0 {
        let iv = format_singbox_interval(x.hop_interval as i32);
        insert_str(map, "hop_interval", &iv);
    }
    true
}

fn fill_http(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "http", x);
    insert_str(map, "username", &x.username);
    insert_str(map, "password", &x.password);
    true
}

fn fill_socks(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "socks", x);
    insert_str(map, "version", "5");
    insert_str(map, "username", &x.username);
    insert_str(map, "password", &x.password);
    true
}

fn fill_anytls(map: &mut Map<String, Value>, x: &Proxy) -> bool {
    add_common(map, "anytls", x);
    insert_str(map, "password", &x.password);
    true
}

fn build_transport(x: &Proxy) -> Option<Value> {
    let mut t = Map::new();
    match x.transfer_protocol.as_str() {
        "http" | "ws" => {
            if x.transfer_protocol == "http" && !x.host.is_empty() {
                insert_str(&mut t, "host", &x.host);
            }
            insert_str(&mut t, "type", &x.transfer_protocol);
            let path = if x.path.is_empty() { "/" } else { &x.path };
            insert_str(&mut t, "path", path);
            let mut headers = Map::new();
            if !x.host.is_empty() {
                insert_str(&mut headers, "Host", &x.host);
            }
            if !x.edge.is_empty() {
                insert_str(&mut headers, "Edge", &x.edge);
            }
            t.insert("headers".to_string(), Value::Object(headers));
            Some(Value::Object(t))
        }
        "grpc" => {
            insert_str(&mut t, "type", "grpc");
            if !x.path.is_empty() {
                insert_str(&mut t, "service_name", &x.path);
            }
            Some(Value::Object(t))
        }
        _ => None,
    }
}

fn build_tls(x: &Proxy, insecure: bool) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    let sni = if !x.server_name.is_empty() {
        &x.server_name
    } else if !x.host.is_empty() {
        &x.host
    } else {
        &x.sni
    };
    if !sni.is_empty() {
        insert_str(&mut tls, "server_name", sni);
    }
    tls.insert("insecure".to_string(), Value::Bool(insecure));
    if !x.alpn.is_empty() {
        let alpn = x.alpn.iter().map(|s| Value::String(s.trim().to_string())).collect();
        tls.insert("alpn".to_string(), Value::Array(alpn));
    }
    if !x.ca_str.is_empty() {
        insert_str(&mut tls, "certificate", &x.ca_str);
    } else if !x.ca.is_empty() {
        insert_str(&mut tls, "certificate", &x.ca);
    }
    Value::Object(tls)
}

fn build_hy2_ports(ports: &str) -> Value {
    let arr = ports
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|entry| {
            if entry.bytes().all(|b| b.is_ascii_digit()) {
                Value::String(format!("{entry}:{entry}"))
            } else {
                Value::String(entry.to_string())
            }
        })
        .collect();
    Value::Array(arr)
}

fn csv_to_json_array(raw: &str) -> Value {
    let arr = raw
        .split(',')
        .map(|s| Value::String(s.trim().to_string()))
        .collect();
    Value::Array(arr)
}

fn insert_str(map: &mut Map<String, Value>, k: &str, v: &str) {
    map.insert(k.to_string(), Value::String(v.to_string()));
}
