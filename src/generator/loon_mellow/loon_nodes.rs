//! Per-protocol Loon node formatters with per-node `udp`/`tfo` fallback.

use crate::generator::surge_nodes::{generate_peer, tribool_str};
use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyType};
use crate::utils::network::{is_ipv4, is_ipv6};
use crate::utils::string::replace_all_distinct;
use crate::utils::TriBool;

/// Formats a single [`Proxy`] into its Loon `[Proxy]` value string.
pub(super) fn format_loon_node(node: &Proxy, ext: &ExtraSettings) -> Option<String> {
    let mut scv = ext.skip_cert_verify;
    let mut udp = ext.udp;
    let mut tfo = ext.tfo;
    scv.define(node.allow_insecure);
    udp.define(node.udp);
    tfo.define(node.tcp_fast_open);

    let mut out = match node.proxy_type {
        ProxyType::Shadowsocks => format_loon_ss(node)?,
        ProxyType::VMess => format_loon_vmess(node, scv)?,
        ProxyType::ShadowsocksR => format!(
            "ShadowsocksR,{},{},{},\"{}\",protocol={},protocol-param={},obfs={},obfs-param={}",
            node.hostname,
            node.port,
            node.encrypt_method,
            node.password,
            node.protocol,
            node.protocol_param,
            node.obfs,
            node.obfs_param
        ),
        ProxyType::HTTP => format!(
            "http,{},{},{},\"{}\"",
            node.hostname, node.port, node.username, node.password
        ),
        ProxyType::HTTPS => format_loon_https(node, scv),
        ProxyType::Trojan => format_loon_trojan(node, scv),
        ProxyType::SOCKS5 => format_loon_socks5(node, scv),
        ProxyType::WireGuard => format_loon_wireguard(node),
        ProxyType::Hysteria2 => format_loon_hysteria2(node, scv),
        ProxyType::AnyTLS => format_loon_anytls(node, scv),
        _ => return None,
    };

    if tfo.get(false) {
        out.push_str(",fast-open=true");
    }
    if udp.get(false) {
        out.push_str(",udp=true");
    }
    Some(out)
}

fn format_loon_ss(node: &Proxy) -> Option<String> {
    let mut out = format!(
        "Shadowsocks,{},{},{},\"{}\"",
        node.hostname, node.port, node.encrypt_method, node.password
    );
    if matches!(node.plugin.as_str(), "simple-obfs" | "obfs-local") {
        if !node.plugin_option.is_empty() {
            let mapped = replace_all_distinct(&node.plugin_option, ";obfs-host=", ",");
            out.push(',');
            out.push_str(&replace_all_distinct(&mapped, "obfs=", ""));
        }
    } else if !node.plugin.is_empty() {
        return None;
    }
    Some(out)
}

fn format_loon_vmess(node: &Proxy, scv: TriBool) -> Option<String> {
    let method = if node.encrypt_method == "auto" {
        "chacha20-ietf-poly1305"
    } else {
        &node.encrypt_method
    };
    let mut out = format!(
        "vmess,{},{},{method},\"{}\",over-tls={}",
        node.hostname, node.port, node.user_id, node.tls_secure
    );
    if node.tls_secure {
        out.push_str(",tls-name=");
        out.push_str(&node.host);
    }
    match node.transfer_protocol.as_str() {
        "tcp" => out.push_str(",transport=tcp"),
        "ws" => out.push_str(&format!(
            ",transport=ws,path={},host={}",
            node.path, node.host
        )),
        _ => return None,
    }
    append_loon_scv(&mut out, scv);
    Some(out)
}

fn format_loon_https(node: &Proxy, scv: TriBool) -> String {
    let mut out = format!(
        "https,{},{},{},\"{}\"",
        node.hostname, node.port, node.username, node.password
    );
    if !node.host.is_empty() {
        out.push_str(",tls-name=");
        out.push_str(&node.host);
    }
    append_loon_scv(&mut out, scv);
    out
}

fn format_loon_trojan(node: &Proxy, scv: TriBool) -> String {
    let mut out = format!("trojan,{},{},\"{}\"", node.hostname, node.port, node.password);
    if !node.host.is_empty() {
        out.push_str(",tls-name=");
        out.push_str(&node.host);
    }
    append_loon_scv(&mut out, scv);
    out
}

fn format_loon_socks5(node: &Proxy, scv: TriBool) -> String {
    let mut out = format!("socks5,{},{}", node.hostname, node.port);
    if !node.username.is_empty() && !node.password.is_empty() {
        out.push_str(&format!(",{},\"{}\"", node.username, node.password));
    }
    out.push_str(if node.tls_secure {
        ",over-tls=true"
    } else {
        ",over-tls=false"
    });
    if node.tls_secure {
        if !node.host.is_empty() {
            out.push_str(",tls-name=");
            out.push_str(&node.host);
        }
        append_loon_scv(&mut out, scv);
    }
    out
}

fn format_loon_wireguard(node: &Proxy) -> String {
    let mut out = format!("wireguard, interface-ip={}", node.self_ip);
    if !node.self_ipv6.is_empty() {
        out.push_str(", interface-ipv6=");
        out.push_str(&node.self_ipv6);
    }
    out.push_str(", private-key=");
    out.push_str(&node.private_key);
    for dns in &node.dns_servers {
        if is_ipv4(dns) {
            out.push_str(", dns=");
            out.push_str(dns);
        } else if is_ipv6(dns) {
            out.push_str(", dnsv6=");
            out.push_str(dns);
        }
    }
    if node.mtu > 0 {
        out.push_str(&format!(", mtu={}", node.mtu));
    }
    if node.keep_alive > 0 {
        out.push_str(&format!(", keepalive={}", node.keep_alive));
    }
    out.push_str(&format!(", peers=[{{{}}}]", generate_peer(node, true)));
    out
}

fn format_loon_hysteria2(node: &Proxy, scv: TriBool) -> String {
    let mut out = format!(
        "hysteria2,{},{},\"{}\"",
        node.hostname, node.port, node.password
    );
    append_loon_scv(&mut out, scv);
    if !node.fingerprint.is_empty() {
        out.push_str(",tls-cert-sha256=");
        out.push_str(&node.fingerprint);
    }
    if !node.sni.is_empty() {
        out.push_str(",sni=");
        out.push_str(&node.sni);
    }
    out
}

fn format_loon_anytls(node: &Proxy, scv: TriBool) -> String {
    let mut out = format!("anytls,{},{},\"{}\"", node.hostname, node.port, node.password);
    if !node.sni.is_empty() {
        out.push_str(",sni=");
        out.push_str(&node.sni);
    }
    append_loon_scv(&mut out, scv);
    out
}

fn append_loon_scv(out: &mut String, scv: TriBool) {
    if !scv.is_undef() {
        out.push_str(",skip-cert-verify=");
        out.push_str(tribool_str(scv));
    }
}
