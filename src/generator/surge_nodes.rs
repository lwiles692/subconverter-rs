//! Per-protocol Surge (v2/v3/v4) and Surfboard (`surge_ver = -3`) node formatter helpers.
//!
//! Keeps protocol-specific serialization logic isolated from [`crate::generator::surge`]
//! and exposes [`generate_peer`] for reuse by the Loon exporter. Extended protocols
//! (SOCKS5, HTTP/HTTPS, Trojan, Snell, WireGuard, Hysteria2, AnyTLS) live in
//! `surge_nodes/extra.rs`.

mod extra;

use std::net::ToSocketAddrs;

use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyType};
use crate::utils::ini_reader::IniReader;
use crate::utils::network::{is_ipv4, is_ipv6, wrap_ipv6_brackets};
use crate::utils::string::{join, replace_all_distinct};
use crate::utils::TriBool;

const SURGE_V2_SS_MODULE: &str =
    "https://github.com/pobizhe/SSEncrypt/raw/master/SSEncrypt.module";

/// Resolved per-node tri-state flags combining global overrides with node defaults.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NodeFlags {
    pub udp: TriBool,
    pub tfo: TriBool,
    pub scv: TriBool,
    pub tls13: TriBool,
}

impl NodeFlags {
    /// Applies `ext` overrides first, falling back to `node` fields when undefined.
    pub(crate) fn resolve(node: &Proxy, ext: &ExtraSettings) -> Self {
        let mut udp = ext.udp;
        let mut tfo = ext.tfo;
        let mut scv = ext.skip_cert_verify;
        let mut tls13 = ext.tls13;
        udp.define(node.udp);
        tfo.define(node.tcp_fast_open);
        scv.define(node.allow_insecure);
        tls13.define(node.tls13);
        Self { udp, tfo, scv, tls13 }
    }
}

/// Formats a defined [`TriBool`] as `"true"` or `"false"`.
pub(crate) fn tribool_str(val: TriBool) -> &'static str {
    if val.get(false) {
        "true"
    } else {
        "false"
    }
}

/// Formats a Surge/Surfboard parameter value, double-quoting and escaping `\`/`"`
/// when it contains commas, quotes, comment markers, or whitespace.
pub(super) fn format_surge_value(val: &str, quote_inner_spaces: bool) -> String {
    let has_ws = if quote_inner_spaces {
        val.chars().any(char::is_whitespace)
    } else {
        val.starts_with(char::is_whitespace) || val.ends_with(char::is_whitespace)
    };
    let needs_quotes = val.contains([',', '"', ';', '#']) || val.contains("//") || has_ws;
    if !needs_quotes {
        return val.to_string();
    }
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Formats a WireGuard peer tuple shared by Surge and Loon exporters.
///
/// When `client_id_as_reserved` is `true` (Loon), `client_id` is emitted as
/// `reserved = [...]`; otherwise (Surge/Surfboard) it is emitted as `client-id = ...`.
pub(crate) fn generate_peer(node: &Proxy, client_id_as_reserved: bool) -> String {
    let endpoint_host = wrap_ipv6_brackets(&node.hostname);
    let mut out = format!(
        "public-key = {}, endpoint = {endpoint_host}:{}",
        node.public_key, node.port
    );
    if !node.pre_shared_key.is_empty() {
        out.push_str(", preshared-key = ");
        out.push_str(&node.pre_shared_key);
    }
    if !node.allowed_ips.is_empty() {
        out.push_str(", allowed-ips = \"");
        out.push_str(&node.allowed_ips);
        out.push('"');
    }
    if node.keep_alive > 0 {
        out.push_str(", keepalive = ");
        out.push_str(&node.keep_alive.to_string());
    }
    if !node.client_id.is_empty() {
        if client_id_as_reserved {
            out.push_str(", reserved = [");
            out.push_str(&node.client_id);
            out.push(']');
        } else {
            out.push_str(", client-id = ");
            out.push_str(&node.client_id);
        }
    }
    out
}

/// Formats a single [`Proxy`] into its Surge or Surfboard proxy value string.
///
/// Returns `None` when the protocol (or plugin/transport) is unsupported for
/// the requested `surge_ver`. When exporting a WireGuard node in full config
/// mode (`!ext.nodelist`), writes the companion `[WireGuard <5-hex-md5>]` section
/// into `ini`.
pub(crate) fn format_surge_node(
    node: &Proxy,
    surge_ver: i32,
    ext: &ExtraSettings,
    ini: &mut IniReader,
    local_port: &mut u16,
) -> Option<String> {
    let flags = NodeFlags::resolve(node, ext);
    let mut proxy = match node.proxy_type {
        ProxyType::Shadowsocks => format_ss(node, surge_ver)?,
        ProxyType::VMess => format_vmess(node, surge_ver, flags)?,
        ProxyType::VLESS => extra::format_vless(node, surge_ver, flags)?,
        ProxyType::ShadowsocksR => format_ssr(node, surge_ver, ext, local_port)?,
        ProxyType::SOCKS5 => extra::format_socks5(node, flags),
        ProxyType::HTTPS if surge_ver == -3 => extra::format_surfboard_https(node, flags),
        ProxyType::HTTP | ProxyType::HTTPS => extra::format_http(node, flags),
        ProxyType::Trojan => extra::format_trojan(node, surge_ver, flags)?,
        ProxyType::Snell => extra::format_snell(node, surge_ver)?,
        ProxyType::WireGuard => extra::format_wireguard(node, surge_ver, ext, ini)?,
        ProxyType::Hysteria2 => extra::format_hysteria2(node, surge_ver, flags)?,
        ProxyType::AnyTLS => extra::format_anytls(node, surge_ver)?,
        ProxyType::Hysteria | ProxyType::Unknown => return None,
    };

    if !flags.tfo.is_undef() {
        proxy.push_str(", tfo=");
        proxy.push_str(tribool_str(flags.tfo));
    }
    if !flags.udp.is_undef() {
        proxy.push_str(", udp-relay=");
        proxy.push_str(tribool_str(flags.udp));
    }
    if !node.underlying_proxy.is_empty() {
        proxy.push_str(", underlying-proxy=");
        proxy.push_str(&format_surge_value(&node.underlying_proxy, false));
    }
    Some(proxy)
}

fn format_ss(node: &Proxy, surge_ver: i32) -> Option<String> {
    let mut out = if surge_ver >= 3 || surge_ver == -3 {
        format!(
            "ss, {}, {}, encrypt-method={}, password={}",
            node.hostname, node.port, node.encrypt_method, node.password
        )
    } else {
        format!(
            "custom, {}, {}, {}, {}, {SURGE_V2_SS_MODULE}",
            node.hostname, node.port, node.encrypt_method, node.password
        )
    };
    if node.plugin.is_empty() {
        return Some(out);
    }
    match node.plugin.as_str() {
        "simple-obfs" | "obfs-local" if !node.plugin_option.is_empty() => {
            out.push(',');
            out.push_str(&replace_all_distinct(&node.plugin_option, ";", ","));
        }
        "simple-obfs" | "obfs-local" => {}
        _ => return None,
    }
    Some(out)
}

fn format_vmess(node: &Proxy, surge_ver: i32, flags: NodeFlags) -> Option<String> {
    if surge_ver < 4 && surge_ver != -3 {
        return None;
    }
    let aead = if node.alter_id == 0 { "true" } else { "false" };
    let mut out = format!(
        "vmess, {}, {}, username={}, tls={}, vmess-aead={aead}",
        node.hostname, node.port, node.user_id, node.tls_secure
    );
    if node.tls_secure && !flags.tls13.is_undef() {
        out.push_str(", tls13=");
        out.push_str(tribool_str(flags.tls13));
    }
    match node.transfer_protocol.as_str() {
        "tcp" => {}
        "ws" => {
            let sni = if node.host.is_empty() {
                &node.hostname
            } else {
                &node.host
            };
            out.push_str(&format!(", ws=true, ws-path={}, sni={sni}", node.path));
            let mut headers = Vec::new();
            if !node.host.is_empty() {
                headers.push(format!("Host:{}", node.host));
            }
            if !node.edge.is_empty() {
                headers.push(format!("Edge:{}", node.edge));
            }
            if !headers.is_empty() {
                out.push_str(", ws-headers=");
                out.push_str(&join(&headers, "|"));
            }
        }
        _ => return None,
    }
    if !flags.scv.is_undef() {
        out.push_str(", skip-cert-verify=");
        out.push_str(tribool_str(flags.scv));
    }
    Some(out)
}

fn format_ssr(
    node: &Proxy,
    surge_ver: i32,
    ext: &ExtraSettings,
    local_port: &mut u16,
) -> Option<String> {
    if ext.surge_ssr_path.is_empty() || surge_ver < 2 {
        return None;
    }
    let lp = local_port.to_string();
    let port_str = node.port.to_string();
    let mut args = vec![
        "-l",
        lp.as_str(),
        "-s",
        node.hostname.as_str(),
        "-p",
        port_str.as_str(),
        "-m",
        node.encrypt_method.as_str(),
        "-k",
        node.password.as_str(),
        "-o",
        node.obfs.as_str(),
        "-O",
        node.protocol.as_str(),
    ];
    if !node.obfs_param.is_empty() {
        args.push("-g");
        args.push(&node.obfs_param);
    }
    if !node.protocol_param.is_empty() {
        args.push("-G");
        args.push(&node.protocol_param);
    }
    let mut out = format!(
        "external, exec=\"{}\", args=\"{}\", local-port={lp}",
        ext.surge_ssr_path,
        join(&args, "\", args=\"")
    );
    if is_ipv4(&node.hostname) || is_ipv6(&node.hostname) {
        out.push_str(", addresses=");
        out.push_str(&node.hostname);
    } else if ext.surge_resolve_hostname {
        out.push_str(", addresses=");
        out.push_str(&resolve_hostname(&node.hostname));
    }
    *local_port = local_port.saturating_add(1);
    Some(out)
}

fn resolve_hostname(host: &str) -> String {
    if host.is_empty() {
        return String::new();
    }
    (host, 0u16)
        .to_socket_addrs()
        .ok()
        .and_then(|mut iter| iter.next())
        .map(|addr| addr.ip().to_string())
        .unwrap_or_default()
}
