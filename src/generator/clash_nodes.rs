//! Per-protocol Clash / ClashR YAML node serializer helpers.
//!
//! Covers all 12 proxy types (`Shadowsocks`, `VMess`, `ShadowsocksR`, `SOCKS5`,
//! `HTTP`/`HTTPS`, `Trojan`, `Snell`, `WireGuard`, `Hysteria`, `Hysteria2`, `AnyTLS`),
//! strips IPv6 brackets from hostnames, quotes all-digit passwords/PSKs as strings
//! (fixing the C++ Snell `password` tag bug -> `psk`), and exports Hysteria2
//! `up_speed`/`down_speed` even when `up`/`down` strings are empty.

mod protocols_ext;
mod yaml_val;

pub(crate) use yaml_val::{yaml_key, yaml_quote_always, YamlVal};

use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyType};
use crate::utils::network::strip_ipv6_brackets;
use crate::utils::urlencode::{get_url_arg, url_decode};

const CLASHR_PROTOCOLS: &[&str] = &[
    "origin",
    "auth_sha1_v4",
    "auth_aes128_md5",
    "auth_aes128_sha1",
    "auth_chain_a",
    "auth_chain_b",
];
const CLASHR_OBFS: &[&str] = &[
    "plain",
    "http_simple",
    "http_post",
    "random_head",
    "tls1.2_ticket_auth",
    "tls1.2_ticket_fastauth",
];
const CLASH_SSR_CIPHERS: &[&str] = &[
    "rc4-md5",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "chacha20-ietf",
    "xchacha20",
    "none",
];

/// Builds a Clash proxy mapping for `node`, returning `None` when unsupported or filtered.
pub(crate) fn build_clash_node(
    node: &Proxy,
    clash_r: bool,
    ext: &ExtraSettings,
) -> Option<Vec<(String, YamlVal)>> {
    let mut udp = ext.udp;
    let mut tfo = ext.tfo;
    let mut scv = ext.skip_cert_verify;
    udp.define(node.udp);
    tfo.define(node.tcp_fast_open);
    scv.define(node.allow_insecure);

    let mut m = Vec::with_capacity(14);
    push_str(&mut m, "name", &node.remark);
    push_str(&mut m, "server", strip_ipv6_brackets(&node.hostname));
    m.push(("port".to_string(), YamlVal::Uint(u64::from(node.port))));

    let ok = match node.proxy_type {
        ProxyType::Shadowsocks => fill_ss(&mut m, node, scv.as_option(), ext),
        ProxyType::VMess => fill_vmess(&mut m, node, scv.as_option(), ext.clash_new_field_name),
        ProxyType::VLESS => protocols_ext::fill_vless(&mut m, node, scv.as_option()),
        ProxyType::ShadowsocksR => fill_ssr(&mut m, node, clash_r, ext),
        ProxyType::SOCKS5 => fill_socks5(&mut m, node, scv.as_option()),
        ProxyType::HTTP | ProxyType::HTTPS => fill_http(&mut m, node, scv.as_option()),
        ProxyType::Trojan => fill_trojan(&mut m, node, scv.as_option()),
        ProxyType::Snell => protocols_ext::fill_snell(&mut m, node),
        ProxyType::WireGuard => protocols_ext::fill_wireguard(&mut m, node),
        ProxyType::Hysteria => protocols_ext::fill_hysteria(&mut m, node, scv.as_option()),
        ProxyType::Hysteria2 => protocols_ext::fill_hysteria2(&mut m, node, scv.as_option()),
        ProxyType::AnyTLS => protocols_ext::fill_anytls(&mut m, node, scv.as_option()),
        ProxyType::Unknown => false,
    };
    if !ok {
        return None;
    }

    if udp.get(false) && (node.proxy_type != ProxyType::Snell || node.snell_version >= 3) {
        m.push(("udp".to_string(), YamlVal::Bool(true)));
    }
    if let Some(val) = tfo.as_option() {
        m.push(("tfo".to_string(), YamlVal::Bool(val)));
    }
    Some(m)
}

pub(super) fn push_str(m: &mut Vec<(String, YamlVal)>, k: &str, v: &str) {
    m.push((k.to_string(), YamlVal::Str(v.to_string())));
}

fn set_str(m: &mut Vec<(String, YamlVal)>, k: &str, v: &str) {
    if let Some((_, existing)) = m.iter_mut().find(|(key, _)| key == k) {
        *existing = YamlVal::Str(v.to_string());
    } else {
        push_str(m, k, v);
    }
}

pub(super) fn push_secret(m: &mut Vec<(String, YamlVal)>, k: &str, v: &str) {
    let val = if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        YamlVal::QuotedStr(v.to_string())
    } else {
        YamlVal::Str(v.to_string())
    };
    m.push((k.to_string(), val));
}

pub(super) fn push_str_seq(m: &mut Vec<(String, YamlVal)>, k: &str, items: &[String]) {
    let seq = items.iter().map(|s| YamlVal::Str(s.clone())).collect();
    m.push((k.to_string(), YamlVal::Seq(seq)));
}

fn plugin_flag(opts: &str, name: &str) -> bool {
    opts.split('&').any(|part| {
        let p = part.trim();
        p == name || p == format!("{name}=1") || p == format!("{name}=true")
    })
}

fn fill_ss(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>, ext: &ExtraSettings) -> bool {
    if ext.filter_deprecated && x.encrypt_method == "chacha20" {
        return false;
    }
    push_str(m, "type", "ss");
    push_str(m, "cipher", &x.encrypt_method);
    push_secret(m, "password", &x.password);
    let opts = x.plugin_option.replace(';', "&");
    match x.plugin.as_str() {
        "simple-obfs" | "obfs-local" => {
            push_str(m, "plugin", "obfs");
            let mut po = Vec::new();
            push_str(&mut po, "mode", &url_decode(&get_url_arg(&opts, "obfs")));
            push_str(&mut po, "host", &url_decode(&get_url_arg(&opts, "obfs-host")));
            m.push(("plugin-opts".to_string(), YamlVal::Map(po)));
        }
        "v2ray-plugin" => {
            push_str(m, "plugin", "v2ray-plugin");
            let mut po = Vec::new();
            push_str(&mut po, "mode", &get_url_arg(&opts, "mode"));
            push_str(&mut po, "host", &get_url_arg(&opts, "host"));
            push_str(&mut po, "path", &get_url_arg(&opts, "path"));
            po.push(("tls".to_string(), YamlVal::Bool(plugin_flag(&opts, "tls"))));
            po.push(("mux".to_string(), YamlVal::Bool(plugin_flag(&opts, "mux"))));
            if let Some(v) = scv {
                po.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
            }
            m.push(("plugin-opts".to_string(), YamlVal::Map(po)));
        }
        _ => {}
    }
    true
}

fn fill_vmess(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>, new_field: bool) -> bool {
    push_str(m, "type", "vmess");
    push_str(m, "uuid", &x.user_id);
    m.push(("alterId".to_string(), YamlVal::Uint(u64::from(x.alter_id))));
    push_str(m, "cipher", &x.encrypt_method);
    m.push(("tls".to_string(), YamlVal::Bool(x.tls_secure)));
    if let Some(v) = scv {
        m.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
    }
    if !x.server_name.is_empty() {
        push_str(m, "servername", &x.server_name);
    }
    match x.transfer_protocol.as_str() {
        "tcp" => true,
        "ws" => fill_vmess_ws(m, x, new_field),
        "http" => fill_vmess_http(m, x),
        "h2" => fill_vmess_h2(m, x),
        "grpc" => {
            push_str(m, "network", "grpc");
            if !x.host.is_empty() {
                set_str(m, "servername", &x.host);
            }
            let mut grpc = Vec::new();
            push_str(&mut grpc, "grpc-service-name", &x.path);
            m.push(("grpc-opts".to_string(), YamlVal::Map(grpc)));
            true
        }
        _ => false,
    }
}

fn fill_vmess_ws(m: &mut Vec<(String, YamlVal)>, x: &Proxy, new_field: bool) -> bool {
    push_str(m, "network", "ws");
    let mut headers = Vec::new();
    if !x.host.is_empty() {
        push_str(&mut headers, "Host", &x.host);
    }
    if !x.edge.is_empty() {
        push_str(&mut headers, "Edge", &x.edge);
    }
    if new_field {
        let mut ws = Vec::new();
        push_str(&mut ws, "path", &x.path);
        if !headers.is_empty() {
            ws.push(("headers".to_string(), YamlVal::Map(headers)));
        }
        m.push(("ws-opts".to_string(), YamlVal::Map(ws)));
    } else {
        push_str(m, "ws-path", &x.path);
        if !headers.is_empty() {
            m.push(("ws-headers".to_string(), YamlVal::Map(headers)));
        }
    }
    true
}

fn fill_vmess_http(m: &mut Vec<(String, YamlVal)>, x: &Proxy) -> bool {
    push_str(m, "network", "http");
    let mut ho = Vec::new();
    push_str(&mut ho, "method", "GET");
    ho.push(("path".to_string(), YamlVal::Seq(vec![YamlVal::Str(x.path.clone())])));
    let mut headers = Vec::new();
    if !x.host.is_empty() {
        headers.push(("Host".to_string(), YamlVal::Seq(vec![YamlVal::Str(x.host.clone())])));
    }
    if !x.edge.is_empty() {
        headers.push(("Edge".to_string(), YamlVal::Seq(vec![YamlVal::Str(x.edge.clone())])));
    }
    if !headers.is_empty() {
        ho.push(("headers".to_string(), YamlVal::Map(headers)));
    }
    m.push(("http-opts".to_string(), YamlVal::Map(ho)));
    true
}

fn fill_vmess_h2(m: &mut Vec<(String, YamlVal)>, x: &Proxy) -> bool {
    push_str(m, "network", "h2");
    let mut h2 = Vec::new();
    push_str(&mut h2, "path", &x.path);
    if !x.host.is_empty() {
        h2.push(("host".to_string(), YamlVal::Seq(vec![YamlVal::Str(x.host.clone())])));
    }
    m.push(("h2-opts".to_string(), YamlVal::Map(h2)));
    true
}

fn fill_ssr(m: &mut Vec<(String, YamlVal)>, x: &Proxy, clash_r: bool, ext: &ExtraSettings) -> bool {
    if ext.filter_deprecated {
        if !clash_r && !CLASH_SSR_CIPHERS.contains(&x.encrypt_method.as_str()) {
            return false;
        }
        if !CLASHR_PROTOCOLS.contains(&x.protocol.as_str()) || !CLASHR_OBFS.contains(&x.obfs.as_str()) {
            return false;
        }
    }
    push_str(m, "type", "ssr");
    let cipher = if x.encrypt_method == "none" { "dummy" } else { &x.encrypt_method };
    push_str(m, "cipher", cipher);
    push_secret(m, "password", &x.password);
    push_str(m, "protocol", &x.protocol);
    push_str(m, "obfs", &x.obfs);
    if clash_r {
        push_str(m, "protocolparam", &x.protocol_param);
        push_str(m, "obfsparam", &x.obfs_param);
    } else {
        push_str(m, "protocol-param", &x.protocol_param);
        push_str(m, "obfs-param", &x.obfs_param);
    }
    true
}

fn fill_socks5(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>) -> bool {
    push_str(m, "type", "socks5");
    if !x.username.is_empty() {
        push_str(m, "username", &x.username);
    }
    if !x.password.is_empty() {
        push_secret(m, "password", &x.password);
    }
    if let Some(v) = scv {
        m.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
    }
    true
}

fn fill_http(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>) -> bool {
    push_str(m, "type", "http");
    if !x.username.is_empty() {
        push_str(m, "username", &x.username);
    }
    if !x.password.is_empty() {
        push_secret(m, "password", &x.password);
    }
    m.push(("tls".to_string(), YamlVal::Bool(x.tls_secure)));
    if let Some(v) = scv {
        m.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
    }
    true
}

fn fill_trojan(m: &mut Vec<(String, YamlVal)>, x: &Proxy, scv: Option<bool>) -> bool {
    push_str(m, "type", "trojan");
    push_secret(m, "password", &x.password);
    if !x.host.is_empty() {
        push_str(m, "sni", &x.host);
    }
    if let Some(v) = scv {
        m.push(("skip-cert-verify".to_string(), YamlVal::Bool(v)));
    }
    match x.transfer_protocol.as_str() {
        "grpc" => {
            push_str(m, "network", "grpc");
            if !x.path.is_empty() {
                let mut g = Vec::new();
                push_str(&mut g, "grpc-service-name", &x.path);
                m.push(("grpc-opts".to_string(), YamlVal::Map(g)));
            }
        }
        "ws" => {
            push_str(m, "network", "ws");
            let mut ws = Vec::new();
            push_str(&mut ws, "path", &x.path);
            if !x.host.is_empty() {
                ws.push((
                    "headers".to_string(),
                    YamlVal::Map(vec![("Host".to_string(), YamlVal::Str(x.host.clone()))]),
                ));
            }
            m.push(("ws-opts".to_string(), YamlVal::Map(ws)));
        }
        _ => {}
    }
    true
}
