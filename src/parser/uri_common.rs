//! Shared `pub(crate)` constructors and JSON/endpoint helpers for URI parsers.
//!
//! Always resets the target [`Proxy`] via [`Proxy::default`] inside
//! [`init_common`] so reused buffers never leak stale fields.

use serde_json::{Map, Value};

use crate::model::{Proxy, ProxyType};
use crate::utils::network::{is_ipv4, is_ipv6};
use crate::utils::TriBool;

/// Zero UUID fallback used when VMess/VLESS links omit a user ID.
pub(crate) const ZERO_UUID: &str = "00000000-0000-0000-0000-000000000000";

/// Optional transport boolean flags `(udp, tcp_fast_open, allow_insecure)`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NodeFlags {
    pub udp: TriBool,
    pub tfo: TriBool,
    pub scv: TriBool,
}

/// VMess-specific fields passed to [`init_vmess`].
pub(crate) struct VmessSpec<'a> {
    pub group: &'a str,
    pub remark: &'a str,
    pub add: &'a str,
    pub port: u16,
    pub fake_type: &'a str,
    pub id: &'a str,
    pub aid: u16,
    pub net: &'a str,
    pub cipher: &'a str,
    pub path: &'a str,
    pub host: &'a str,
    pub edge: &'a str,
    pub tls: &'a str,
    pub sni: &'a str,
    pub flags: NodeFlags,
}

/// VLESS-specific fields passed to [`init_vless`].
pub(crate) struct VlessSpec<'a> {
    pub group: &'a str,
    pub remark: &'a str,
    pub add: &'a str,
    pub port: u16,
    pub id: &'a str,
    pub flow: &'a str,
    pub net: &'a str,
    pub fake_type: &'a str,
    pub path: &'a str,
    pub host: &'a str,
    pub security: &'a str,
    pub sni: &'a str,
    pub fp: &'a str,
    pub pbk: &'a str,
    pub sid: &'a str,
    pub flags: NodeFlags,
}

/// Returns `val` coerced to a string matching legacy RapidJSON `>> std::string`.
pub(crate) fn json_val_str(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        _ => String::new(),
    }
}

/// Reads `key` from a JSON object as a coerced string, or `""` when missing.
pub(crate) fn json_str(val: &Value, key: &str) -> String {
    val.as_object()
        .and_then(|obj| obj.get(key))
        .map(json_val_str)
        .unwrap_or_default()
}

/// Reads `key` from a JSON object map as a coerced string, or `""` when missing.
pub(crate) fn json_map_str(map: &Map<String, Value>, key: &str) -> String {
    map.get(key).map(json_val_str).unwrap_or_default()
}

/// Looks up `key` case-insensitively inside a JSON object map.
pub(crate) fn json_map_icase<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.get(key).or_else(|| {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

/// Returns `value` if non-empty, otherwise clones `fallback`.
pub(crate) fn non_empty_or(value: String, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_string()
    } else {
        value
    }
}

/// Splits `host:port` or `[ipv6]:port`, requiring a valid non-zero `u16` port.
pub(crate) fn parse_host_port(authority: &str) -> Option<(String, u16)> {
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        (format!("[{v6}]"), after.strip_prefix(':')?)
    } else {
        let (h, p) = authority.rsplit_once(':')?;
        (h.to_string(), p)
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return None;
    }
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port != 0).then_some((host, port))
}

/// Strips all Unicode whitespace characters from `input`.
pub(crate) fn strip_whitespace(input: &str) -> String {
    input.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Parses a leading unsigned integer from a bandwidth string such as `"100 Mbps"`.
pub(crate) fn parse_leading_u32(input: &str) -> u32 {
    let digits: String = input
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse::<u32>().unwrap_or(0)
}

/// Splits a URI into `(base, query, fragment)`.
pub(crate) fn split_fragment_query(input: &str, rfind_hash: bool) -> (&str, &str, &str) {
    let hash_pos = if rfind_hash { input.rfind('#') } else { input.find('#') };
    let (before_hash, fragment) = hash_pos
        .map(|i| (&input[..i], &input[i + 1..]))
        .unwrap_or((input, ""));
    let q_pos = if rfind_hash { before_hash.rfind('?') } else { before_hash.find('?') };
    let (base, query) = q_pos
        .map(|i| (&before_hash[..i], &before_hash[i + 1..]))
        .unwrap_or((before_hash, ""));
    (base, query, fragment)
}

/// Resets `node` to [`Proxy::default`] and populates common proxy fields.
pub(crate) fn init_common(
    node: &mut Proxy,
    proxy_type: ProxyType,
    group: &str,
    remark: &str,
    server: &str,
    port: u16,
    flags: NodeFlags,
) {
    *node = Proxy::default();
    node.proxy_type = proxy_type;
    node.group = group.to_string();
    node.remark = remark.to_string();
    node.hostname = server.to_string();
    node.port = port;
    node.udp = flags.udp;
    node.tcp_fast_open = flags.tfo;
    node.allow_insecure = flags.scv;
}

/// Populates a [`ProxyType::Shadowsocks`] node.
pub(crate) fn init_ss(
    node: &mut Proxy,
    endpoint: (&str, &str, &str, u16),
    auth: (&str, &str),
    plugin: (&str, &str),
    flags: NodeFlags,
) {
    init_common(node, ProxyType::Shadowsocks, endpoint.0, endpoint.1, endpoint.2, endpoint.3, flags);
    node.password = auth.0.to_string();
    node.encrypt_method = auth.1.to_string();
    node.plugin = plugin.0.to_string();
    node.plugin_option = plugin.1.to_string();
}

/// Populates a [`ProxyType::ShadowsocksR`] node.
pub(crate) fn init_ssr(
    node: &mut Proxy,
    endpoint: (&str, &str, &str, u16),
    auth: (&str, &str),
    proto: (&str, &str),
    obfs: (&str, &str),
    flags: NodeFlags,
) {
    init_common(node, ProxyType::ShadowsocksR, endpoint.0, endpoint.1, endpoint.2, endpoint.3, flags);
    node.password = auth.0.to_string();
    node.encrypt_method = auth.1.to_string();
    node.protocol = proto.0.to_string();
    node.protocol_param = proto.1.to_string();
    node.obfs = obfs.0.to_string();
    node.obfs_param = obfs.1.to_string();
}

/// Populates a [`ProxyType::VMess`] node with QUIC/Host/Path normalization.
pub(crate) fn init_vmess(node: &mut Proxy, spec: VmessSpec<'_>) {
    init_common(node, ProxyType::VMess, spec.group, spec.remark, spec.add, spec.port, spec.flags);
    node.user_id = if spec.id.is_empty() { ZERO_UUID } else { spec.id }.to_string();
    node.alter_id = spec.aid;
    node.encrypt_method = spec.cipher.to_string();
    node.transfer_protocol = if spec.net.is_empty() { "tcp" } else { spec.net }.to_string();
    node.edge = spec.edge.to_string();
    node.server_name = spec.sni.to_string();
    if spec.net == "quic" {
        node.quic_secure = spec.host.to_string();
        node.quic_secret = spec.path.to_string();
    } else {
        node.host = if spec.host.is_empty() && !is_ipv4(spec.add) && !is_ipv6(spec.add) {
            spec.add.to_string()
        } else {
            spec.host.trim().to_string()
        };
        node.path = if spec.path.is_empty() { "/" } else { spec.path.trim() }.to_string();
    }
    node.fake_type = spec.fake_type.to_string();
    node.tls_secure = spec.tls == "tls";
}

/// Populates a [`ProxyType::VLESS`] node with TLS/Reality/QUIC/Host/Path normalization.
pub(crate) fn init_vless(node: &mut Proxy, spec: VlessSpec<'_>) {
    init_common(node, ProxyType::VLESS, spec.group, spec.remark, spec.add, spec.port, spec.flags);
    node.user_id = if spec.id.is_empty() { ZERO_UUID } else { spec.id }.to_string();
    node.encrypt_method = "none".to_string();
    let net = if spec.net.is_empty() { "tcp" } else { spec.net };
    node.transfer_protocol = net.to_string();
    node.flow = spec.flow.to_string();
    node.tls_secure = matches!(spec.security, "tls" | "xtls" | "reality");
    node.server_name = if spec.sni.is_empty() && node.tls_secure && spec.net != "quic" {
        spec.host.trim()
    } else {
        spec.sni.trim()
    }
    .to_string();
    node.fingerprint = spec.fp.to_string();
    node.public_key = spec.pbk.to_string();
    node.short_id = spec.sid.to_string();
    if spec.net == "quic" {
        node.quic_secure = spec.host.to_string();
        node.quic_secret = spec.path.to_string();
    } else {
        node.host = if spec.host.is_empty() && !is_ipv4(spec.add) && !is_ipv6(spec.add) {
            spec.add.to_string()
        } else {
            spec.host.trim().to_string()
        };
        node.path = if spec.path.is_empty() && spec.net != "grpc" {
            "/"
        } else {
            spec.path.trim()
        }
        .to_string();
    }
    node.fake_type = spec.fake_type.to_string();
}

/// Populates a [`ProxyType::SOCKS5`] node.
pub(crate) fn init_socks(
    node: &mut Proxy,
    endpoint: (&str, &str, &str, u16),
    auth: (&str, &str),
    flags: NodeFlags,
) {
    init_common(node, ProxyType::SOCKS5, endpoint.0, endpoint.1, endpoint.2, endpoint.3, flags);
    node.username = auth.0.to_string();
    node.password = auth.1.to_string();
}

/// Populates an [`ProxyType::HTTP`] or [`ProxyType::HTTPS`] node.
pub(crate) fn init_http(
    node: &mut Proxy,
    endpoint: (&str, &str, &str, u16),
    auth: (&str, &str),
    tls: bool,
    flags: NodeFlags,
) {
    let ptype = if tls { ProxyType::HTTPS } else { ProxyType::HTTP };
    init_common(node, ptype, endpoint.0, endpoint.1, endpoint.2, endpoint.3, flags);
    node.username = auth.0.to_string();
    node.password = auth.1.to_string();
    node.tls_secure = tls;
}

/// Populates a [`ProxyType::Trojan`] node.
pub(crate) fn init_trojan(
    node: &mut Proxy,
    endpoint: (&str, &str, &str, u16),
    password: &str,
    transport: (&str, &str, &str),
    tls_secure: bool,
    flags: NodeFlags,
) {
    init_common(node, ProxyType::Trojan, endpoint.0, endpoint.1, endpoint.2, endpoint.3, flags);
    node.password = password.to_string();
    node.transfer_protocol = if transport.0.is_empty() { "tcp" } else { transport.0 }.to_string();
    node.host = transport.1.to_string();
    node.path = transport.2.to_string();
    node.tls_secure = tls_secure;
}

/// Snell-specific fields passed to [`init_snell`].
pub(crate) struct SnellSpec<'a> {
    pub group: &'a str,
    pub remark: &'a str,
    pub add: &'a str,
    pub port: u16,
    pub psk: &'a str,
    pub obfs: &'a str,
    pub obfs_host: &'a str,
    pub obfs_uri: &'a str,
    pub version: u16,
    pub reuse: TriBool,
    pub mode: &'a str,
    pub userkey: &'a str,
    pub flags: NodeFlags,
}

/// Populates a [`ProxyType::Snell`] node including v4–v6 `reuse`, `obfs_uri`, `mode`, and `userkey`.
pub(crate) fn init_snell(node: &mut Proxy, spec: SnellSpec<'_>) {
    init_common(node, ProxyType::Snell, spec.group, spec.remark, spec.add, spec.port, spec.flags);
    node.password = spec.psk.to_string();
    node.obfs = spec.obfs.to_string();
    node.host = spec.obfs_host.to_string();
    node.obfs_uri = spec.obfs_uri.to_string();
    node.snell_version = spec.version;
    node.snell_reuse = spec.reuse;
    node.snell_mode = spec.mode.to_string();
    node.snell_userkey = spec.userkey.to_string();
}
