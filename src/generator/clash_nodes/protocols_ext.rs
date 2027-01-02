//! Extended Clash protocol serializers: Snell (v1-v6), VLESS, WireGuard, Hysteria, Hysteria2, and AnyTLS.

use super::yaml_val::YamlVal;
use super::{push_secret, push_str, push_str_seq};
use crate::model::proxy::{
    has_snell_obfs, is_valid_snell_userkey, is_valid_snell_v6_psk, normalize_snell_v6_mode,
};
use crate::model::Proxy;
use crate::utils::base64::base64_encode;

/// Serializes Snell (v1–v6), quoting all-digit `psk`/`userkey` and enforcing v6 rules.
pub(super) fn fill_snell(m: &mut Vec<(String, YamlVal)>, x: &Proxy) -> bool {
    if x.snell_version > 6 {
        return false;
    }
    if x.snell_version == 6 {
        if !is_valid_snell_v6_psk(&x.password)
            || has_snell_obfs(x)
            || !is_valid_snell_userkey(&x.snell_userkey)
        {
            return false;
        }
        let Ok(v6_mode) = normalize_snell_v6_mode(&x.snell_mode) else {
            return false;
        };
        push_str(m, "type", "snell");
        push_secret(m, "psk", &x.password);
        if !x.snell_userkey.is_empty() {
            push_secret(m, "userkey", &x.snell_userkey);
        }
        m.push(("version".to_string(), YamlVal::Uint(6)));
        if let Some(reuse) = x.snell_reuse.as_option() {
            m.push(("reuse".to_string(), YamlVal::Bool(reuse)));
        }
        if let Some(mode) = v6_mode {
            push_str(m, "mode", mode);
        }
        return true;
    }
    push_str(m, "type", "snell");
    push_secret(m, "psk", &x.password);
    if x.snell_version != 0 {
        m.push(("version".to_string(), YamlVal::Uint(u64::from(x.snell_version))));
    }
    if let Some(reuse) = x.snell_reuse.as_option() {
        m.push(("reuse".to_string(), YamlVal::Bool(reuse)));
    }
    let obfs = x.obfs.trim();
    if !obfs.is_empty()
        && !obfs.eq_ignore_ascii_case("none")
        && !obfs.eq_ignore_ascii_case("off")
    {
        let mut o = Vec::new();
        push_str(&mut o, "mode", obfs);
        if !x.host.is_empty() {
            push_str(&mut o, "host", &x.host);
        }
        if !x.obfs_uri.is_empty() {
            push_str(&mut o, "uri", &x.obfs_uri);
        }
        m.push(("obfs-opts".to_string(), YamlVal::Map(o)));
    }
    true
}

/// Maps Surge 6 `client-fingerprint` identifiers (`chromium-155`, `apple-26`,
/// `auto`, `none`) to Clash/Mihomo uTLS names while passing standard uTLS names through.
fn map_clash_client_fingerprint(raw: &str, has_reality: bool) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("chromium-155") || trimmed.eq_ignore_ascii_case("auto") {
        Some("chrome")
    } else if trimmed.eq_ignore_ascii_case("apple-26") {
        Some("safari")
    } else if trimmed.eq_ignore_ascii_case("none") {
        has_reality.then_some("chrome")
    } else {
        Some(trimmed)
    }
}

/// Serializes VLESS node fields for Clash/Mihomo (`tcp`, `ws`, `httpupgrade`, `grpc`, `http`, `h2`).
pub(super) fn fill_vless(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>) -> bool {
    push_str(m, "type", "vless");
    push_str(m, "uuid", &x.user_id);
    m.push(("tls".to_string(), YamlVal::Bool(x.tls_secure)));
    if !x.flow.is_empty() {
        push_str(m, "flow", &x.flow);
    }
    if let Some(v) = scv {
        m.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
    }
    if !x.server_name.is_empty() {
        push_str(m, "servername", &x.server_name);
    }
    if let Some(fp) = map_clash_client_fingerprint(&x.fingerprint, !x.public_key.is_empty()) {
        push_str(m, "client-fingerprint", fp);
    }
    if !x.public_key.is_empty() {
        let mut reality = Vec::new();
        push_str(&mut reality, "public-key", &x.public_key);
        if !x.short_id.is_empty() {
            push_str(&mut reality, "short-id", &x.short_id);
        }
        m.push(("reality-opts".to_string(), YamlVal::Map(reality)));
    }

    match x.transfer_protocol.as_str() {
        "tcp" => true,
        "ws" | "httpupgrade" => {
            push_str(m, "network", "ws");
            let mut ws = Vec::new();
            push_str(&mut ws, "path", &x.path);
            if !x.host.is_empty() {
                ws.push((
                    "headers".to_string(),
                    YamlVal::Map(vec![("Host".to_string(), YamlVal::Str(x.host.clone()))]),
                ));
            }
            if x.transfer_protocol == "httpupgrade" {
                ws.push(("v2ray-http-upgrade".to_string(), YamlVal::Bool(true)));
            }
            m.push(("ws-opts".to_string(), YamlVal::Map(ws)));
            true
        }
        "grpc" => {
            push_str(m, "network", "grpc");
            if !x.path.is_empty() {
                let mut g = Vec::new();
                push_str(&mut g, "grpc-service-name", &x.path);
                m.push(("grpc-opts".to_string(), YamlVal::Map(g)));
            }
            true
        }
        "http" => {
            push_str(m, "network", "http");
            let mut ho = Vec::new();
            push_str(&mut ho, "method", "GET");
            ho.push(("path".to_string(), YamlVal::Seq(vec![YamlVal::Str(x.path.clone())])));
            if !x.host.is_empty() {
                let headers = vec![(
                    "Host".to_string(),
                    YamlVal::Seq(vec![YamlVal::Str(x.host.clone())]),
                )];
                ho.push(("headers".to_string(), YamlVal::Map(headers)));
            }
            m.push(("http-opts".to_string(), YamlVal::Map(ho)));
            true
        }
        "h2" => {
            push_str(m, "network", "h2");
            let mut h2 = Vec::new();
            push_str(&mut h2, "path", &x.path);
            if !x.host.is_empty() {
                h2.push(("host".to_string(), YamlVal::Seq(vec![YamlVal::Str(x.host.clone())])));
            }
            m.push(("h2-opts".to_string(), YamlVal::Map(h2)));
            true
        }
        _ => false,
    }
}

/// Serializes WireGuard node fields.
pub(super) fn fill_wireguard(m: &mut Vec<(String, YamlVal)>, x: &Proxy) -> bool {
    push_str(m, "type", "wireguard");
    push_str(m, "public-key", &x.public_key);
    push_str(m, "private-key", &x.private_key);
    push_str(m, "ip", &x.self_ip);
    if !x.self_ipv6.is_empty() {
        push_str(m, "ipv6", &x.self_ipv6);
    }
    if !x.pre_shared_key.is_empty() {
        push_str(m, "preshared-key", &x.pre_shared_key);
    }
    if !x.dns_servers.is_empty() {
        push_str_seq(m, "dns", &x.dns_servers);
    }
    if x.mtu > 0 {
        m.push(("mtu".to_string(), YamlVal::Uint(u64::from(x.mtu))));
    }
    true
}

/// Serializes Hysteria v1 node fields.
pub(super) fn fill_hysteria(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>) -> bool {
    push_str(m, "type", "hysteria");
    for (k, v) in [
        ("ports", &x.ports),
        ("protocol", &x.protocol),
        ("obfs-protocol", &x.obfs_param),
        ("up", &x.up),
    ] {
        if !v.is_empty() {
            push_str(m, k, v);
        }
    }
    if x.up_speed > 0 {
        m.push(("up-speed".to_string(), YamlVal::Uint(u64::from(x.up_speed))));
    }
    if !x.down.is_empty() {
        push_str(m, "down", &x.down);
    }
    if x.down_speed > 0 {
        m.push(("down-speed".to_string(), YamlVal::Uint(u64::from(x.down_speed))));
    }
    if !x.auth_str.is_empty() {
        push_str(m, "auth-str", &x.auth_str);
        push_str(m, "auth", &base64_encode(&x.auth_str));
    }
    for (k, v) in [("obfs", &x.obfs), ("sni", &x.sni)] {
        if !v.is_empty() {
            push_str(m, k, v);
        }
    }
    if let Some(v) = scv {
        m.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
    }
    if !x.fingerprint.is_empty() {
        push_str(m, "fingerprint", &x.fingerprint);
    }
    if !x.alpn.is_empty() {
        push_str_seq(m, "alpn", &x.alpn);
    }
    for (k, v) in [("ca", &x.ca), ("ca-str", &x.ca_str)] {
        if !v.is_empty() {
            push_str(m, k, v);
        }
    }
    if x.recv_window_conn > 0 {
        m.push(("recv-window-conn".to_string(), YamlVal::Uint(u64::from(x.recv_window_conn))));
    }
    if x.recv_window > 0 {
        m.push(("recv-window".to_string(), YamlVal::Uint(u64::from(x.recv_window))));
    }
    if let Some(v) = x.disable_mtu_discovery.as_option() {
        m.push(("disable-mtu-discovery".to_string(), YamlVal::Bool(v)));
    }
    if let Some(v) = x.tcp_fast_open.as_option() {
        m.push(("fast-open".to_string(), YamlVal::Bool(v)));
    }
    if x.hop_interval > 0 {
        m.push(("hop-interval".to_string(), YamlVal::Uint(u64::from(x.hop_interval))));
    }
    true
}

/// Serializes Hysteria2 node fields, exporting `up_speed`/`down_speed` even when `up`/`down` are empty.
pub(super) fn fill_hysteria2(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>) -> bool {
    push_str(m, "type", "hysteria2");
    if !x.ports.is_empty() {
        push_str(m, "ports", &x.ports);
    }
    if x.up_speed > 0 {
        m.push(("up".to_string(), YamlVal::Uint(u64::from(x.up_speed))));
    } else if !x.up.is_empty() {
        push_str(m, "up", &x.up);
    }
    if x.down_speed > 0 {
        m.push(("down".to_string(), YamlVal::Uint(u64::from(x.down_speed))));
    } else if !x.down.is_empty() {
        push_str(m, "down", &x.down);
    }
    if !x.password.is_empty() {
        push_secret(m, "password", &x.password);
    }
    for (k, v) in [("obfs", &x.obfs), ("obfs-password", &x.obfs_param), ("sni", &x.sni)] {
        if !v.is_empty() {
            push_str(m, k, v);
        }
    }
    if let Some(v) = scv {
        m.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
    }
    if !x.alpn.is_empty() {
        push_str_seq(m, "alpn", &x.alpn);
    }
    for (k, v) in [("ca", &x.ca), ("ca-str", &x.ca_str)] {
        if !v.is_empty() {
            push_str(m, k, v);
        }
    }
    if x.cwnd > 0 {
        m.push(("cwnd".to_string(), YamlVal::Uint(u64::from(x.cwnd))));
    }
    if x.hop_interval > 0 {
        m.push(("hop-interval".to_string(), YamlVal::Uint(u64::from(x.hop_interval))));
    }
    true
}

/// Serializes AnyTLS node fields.
pub(super) fn fill_anytls(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>) -> bool {
    push_str(m, "type", "anytls");
    push_secret(m, "password", &x.password);
    if !x.sni.is_empty() {
        push_str(m, "sni", &x.sni);
    }
    if let Some(v) = scv {
        m.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
    }
    true
}
