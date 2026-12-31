//! Single-URI (`ss`/`ssr`/`v2ray`/`trojan`/`mixed`), SIP008/SSSub, and SSD exporters.
//!
//! Fixes C++ bugs:
//! - `proxy_to_single`: uses a fresh per-node `Option<String>` instead of reusing
//!   stale `proxyStr` when converting mismatched SS/SSR ciphers.
//! - `proxy_to_sssub`: falls back gracefully to an empty JSON object if `base_conf`
//!   is invalid or non-object instead of asserting/crashing.
//! - `proxy_to_ssd`: uses 64-bit `chrono` timestamps (avoiding `localtime` / Y2038
//!   truncation) and strips trailing `;` delimiters before `f64` parsing.

use chrono::{DateTime, Local};
use serde_json::{json, Map, Value};

use crate::generator::quan_quanx::format_ssr_uri;
use crate::generator::ExtraSettings;
use crate::model::proxy::is_ss_cipher;
use crate::model::{Proxy, ProxyType};
use crate::utils::base64::{base64_encode, url_safe_base64_encode};
use crate::utils::network::wrap_ipv6_brackets;
use crate::utils::string::{replace_all_distinct, to_f64};
use crate::utils::urlencode::{get_url_arg, url_encode};
use crate::utils::TriBool;

/// Bitmask enabling `ss://` output in [`proxy_to_single`].
pub const SINGLE_SS: i32 = 1;
/// Bitmask enabling `ssr://` output in [`proxy_to_single`].
pub const SINGLE_SSR: i32 = 2;
/// Bitmask enabling `vmess://` output in [`proxy_to_single`].
pub const SINGLE_VMESS: i32 = 4;
/// Bitmask enabling `trojan://` output in [`proxy_to_single`].
pub const SINGLE_TROJAN: i32 = 8;

const GIB_BYTES: f64 = 1024.0 * 1024.0 * 1024.0;

const SSR_CIPHERS: &[&str] = &[
    "none",
    "table",
    "rc4",
    "rc4-md5",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "bf-cfb",
    "camellia-128-cfb",
    "camellia-192-cfb",
    "camellia-256-cfb",
    "cast5-cfb",
    "des-cfb",
    "idea-cfb",
    "rc2-cfb",
    "seed-cfb",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
];

/// Exports selected protocols as newline-delimited URIs (Base64-encoded unless
/// `ext.nodelist` is `true`).
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::single_ssd::{proxy_to_single, SINGLE_SS};
/// use subconverter_rs::generator::ExtraSettings;
/// use subconverter_rs::model::{Proxy, ProxyType};
///
/// let mut nodes = vec![Proxy {
///     proxy_type: ProxyType::Shadowsocks,
///     remark: "Test".into(),
///     hostname: "ss.example.com".into(),
///     port: 8388,
///     encrypt_method: "aes-256-gcm".into(),
///     password: "pw".into(),
///     ..Proxy::default()
/// }];
/// let mut ext = ExtraSettings::default();
/// ext.nodelist = true;
/// let uri = proxy_to_single(&mut nodes, SINGLE_SS, &ext);
/// assert!(uri.starts_with("ss://"));
/// assert!(uri.trim_end().ends_with("#Test"));
/// ```
pub fn proxy_to_single(nodes: &mut [Proxy], types: i32, ext: &ExtraSettings) -> String {
    let allow_ss = (types & SINGLE_SS) != 0;
    let allow_ssr = (types & SINGLE_SSR) != 0;
    let allow_vmess = (types & SINGLE_VMESS) != 0;
    let allow_trojan = (types & SINGLE_TROJAN) != 0;

    let mut all_links = String::new();
    for node in nodes.iter() {
        if let Some(uri) = format_single_uri(
            node,
            allow_ss,
            allow_ssr,
            allow_vmess,
            allow_trojan,
            ext.skip_cert_verify,
        ) {
            all_links.push_str(&uri);
            all_links.push('\n');
        }
    }

    if ext.nodelist {
        all_links
    } else {
        base64_encode(&all_links)
    }
}

/// Exports Shadowsocks (and SS-compatible origin/plain SSR) nodes as a SIP008 /
/// Shadowsocks-Android JSON array merged over `base_conf`.
///
/// Invalid or non-object `base_conf` safely falls back to an empty JSON object.
pub fn proxy_to_sssub(base_conf: &str, nodes: &mut [Proxy], _ext: &ExtraSettings) -> String {
    let trimmed = base_conf.trim();
    let base_map = if trimmed.is_empty() {
        Map::new()
    } else {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        }
    };

    let mut proxies = Vec::new();
    for node in nodes.iter() {
        let Some(plugin) = sssub_plugin(node) else {
            continue;
        };

        let mut obj = base_map.clone();
        obj.insert("remarks".into(), Value::String(node.remark.clone()));
        obj.insert("server".into(), Value::String(node.hostname.clone()));
        obj.insert("server_port".into(), json!(node.port));
        obj.insert("method".into(), Value::String(node.encrypt_method.clone()));
        obj.insert("password".into(), Value::String(node.password.clone()));
        obj.insert("plugin".into(), Value::String(plugin.to_string()));
        obj.insert(
            "plugin_opts".into(),
            Value::String(node.plugin_option.clone()),
        );
        proxies.push(Value::Object(obj));
    }

    serde_json::to_string(&Value::Array(proxies)).unwrap_or_else(|_| "[]".to_string())
}

/// Exports Shadowsocks (and SS-compatible origin/plain SSR) nodes in `ssd://`
/// Base64 JSON format, optionally embedding parsed `Subscription-UserInfo` metrics.
pub fn proxy_to_ssd(
    nodes: &mut [Proxy],
    group: &str,
    userinfo: &str,
    _ext: &ExtraSettings,
) -> String {
    let airport = if group.is_empty() { "SSD" } else { group };
    let mut root = Map::new();
    root.insert("airport".into(), Value::String(airport.to_string()));
    root.insert("port".into(), json!(1));
    root.insert("encryption".into(), Value::String("aes-128-gcm".into()));
    root.insert("password".into(), Value::String("password".into()));

    if !userinfo.is_empty() {
        insert_ssd_userinfo(&mut root, userinfo);
    }

    let mut servers = Vec::new();
    let mut index = 0usize;
    for node in nodes.iter() {
        let Some(entry) = ssd_server_entry(node, index) else {
            continue;
        };
        servers.push(entry);
        index += 1;
    }

    root.insert("servers".into(), Value::Array(servers));
    let payload = serde_json::to_string(&Value::Object(root)).unwrap_or_default();
    format!("ssd://{}", base64_encode(&payload))
}

fn ssd_server_entry(node: &Proxy, index: usize) -> Option<Value> {
    match node.proxy_type {
        ProxyType::Shadowsocks => {
            let plugin = if node.plugin == "obfs-local" {
                "simple-obfs"
            } else {
                node.plugin.as_str()
            };
            Some(json!({
                "server": node.hostname,
                "port": node.port,
                "encryption": node.encrypt_method,
                "password": node.password,
                "plugin": plugin,
                "plugin_options": node.plugin_option,
                "remarks": node.remark,
                "id": index,
            }))
        }
        ProxyType::ShadowsocksR if is_ss_compatible_ssr(node) => Some(json!({
            "server": node.hostname,
            "port": node.port,
            "encryption": node.encrypt_method,
            "password": node.password,
            "remarks": node.remark,
            "id": index,
        })),
        _ => None,
    }
}

fn format_single_uri(
    node: &Proxy,
    allow_ss: bool,
    allow_ssr: bool,
    allow_vmess: bool,
    allow_trojan: bool,
    ext_scv: TriBool,
) -> Option<String> {
    let host = wrap_ipv6_brackets(&node.hostname);
    match node.proxy_type {
        ProxyType::Shadowsocks => format_single_ss(node, &host, allow_ss, allow_ssr),
        ProxyType::ShadowsocksR => format_single_ssr(node, &host, allow_ss, allow_ssr),
        ProxyType::VMess if allow_vmess => {
            Some(format!("vmess://{}", base64_encode(&vmess_link_json(node))))
        }
        ProxyType::VLESS if allow_vmess => {
            Some(crate::generator::single_vless::format_single_vless(node, ext_scv))
        }
        ProxyType::Trojan if allow_trojan => Some(format_single_trojan(node, &host)),
        _ => None,
    }
}

fn format_single_ss(node: &Proxy, host: &str, allow_ss: bool, allow_ssr: bool) -> Option<String> {
    if allow_ss {
        let userinfo = url_safe_base64_encode(&format!("{}:{}", node.encrypt_method, node.password));
        let mut uri = format!("ss://{userinfo}@{host}:{}", node.port);
        if !node.plugin.is_empty() && !node.plugin_option.is_empty() {
            let plugin = url_encode(&format!("{};{}", node.plugin, node.plugin_option));
            uri.push_str("/?plugin=");
            uri.push_str(&plugin);
        }
        uri.push('#');
        uri.push_str(&url_encode(&node.remark));
        return Some(uri);
    }
    if allow_ssr && SSR_CIPHERS.contains(&node.encrypt_method.as_str()) && node.plugin.is_empty() {
        let payload = format!(
            "{}:{}:origin:{}:plain:{}/?group={}&remarks={}",
            node.hostname,
            node.port,
            node.encrypt_method,
            url_safe_base64_encode(&node.password),
            url_safe_base64_encode(&node.group),
            url_safe_base64_encode(&node.remark),
        );
        return Some(format!("ssr://{}", url_safe_base64_encode(&payload)));
    }
    None
}

fn format_single_ssr(node: &Proxy, host: &str, allow_ss: bool, allow_ssr: bool) -> Option<String> {
    if allow_ssr {
        return Some(format_ssr_uri(node));
    }
    if allow_ss && is_ss_compatible_ssr(node) {
        let userinfo = url_safe_base64_encode(&format!("{}:{}", node.encrypt_method, node.password));
        return Some(format!(
            "ss://{userinfo}@{host}:{}#{}",
            node.port,
            url_encode(&node.remark)
        ));
    }
    None
}

fn format_single_trojan(node: &Proxy, host: &str) -> String {
    let allow_insecure = if node.allow_insecure.get(false) {
        "1"
    } else {
        "0"
    };
    let mut uri = format!(
        "trojan://{}@{host}:{}?allowInsecure={allow_insecure}",
        node.password, node.port
    );
    if !node.host.is_empty() {
        uri.push_str("&sni=");
        uri.push_str(&node.host);
    }
    if node.transfer_protocol == "ws" {
        uri.push_str("&ws=1");
        if !node.path.is_empty() {
            uri.push_str("&wspath=");
            uri.push_str(&url_encode(&node.path));
        }
    }
    uri.push('#');
    uri.push_str(&url_encode(&node.remark));
    uri
}

fn vmess_link_json(node: &Proxy) -> String {
    let fake_type = if node.fake_type.is_empty() {
        "none"
    } else {
        &node.fake_type
    };
    let net = if node.transfer_protocol.is_empty() {
        "tcp"
    } else {
        &node.transfer_protocol
    };
    let tls = if node.tls_secure { "tls" } else { "" };
    json!({
        "v": "2",
        "ps": node.remark,
        "add": node.hostname,
        "port": node.port.to_string(),
        "type": fake_type,
        "id": node.user_id,
        "aid": node.alter_id.to_string(),
        "net": net,
        "path": node.path,
        "host": node.host,
        "tls": tls,
    })
    .to_string()
}

fn sssub_plugin(node: &Proxy) -> Option<&str> {
    match node.proxy_type {
        ProxyType::Shadowsocks if node.plugin == "simple-obfs" => Some("obfs-local"),
        ProxyType::Shadowsocks => Some(node.plugin.as_str()),
        ProxyType::ShadowsocksR if is_ss_compatible_ssr(node) => Some(node.plugin.as_str()),
        _ => None,
    }
}

fn is_ss_compatible_ssr(node: &Proxy) -> bool {
    is_ss_cipher(&node.encrypt_method) && node.protocol == "origin" && node.obfs == "plain"
}

fn insert_ssd_userinfo(root: &mut Map<String, Value>, userinfo: &str) {
    let data = replace_all_distinct(&replace_all_distinct(userinfo, "; ", "&"), ";", "&");
    let clean_arg = |key: &str| -> String {
        get_url_arg(&data, key)
            .trim()
            .trim_end_matches(';')
            .to_string()
    };
    let upload = to_f64(&clean_arg("upload"), 0.0);
    let download = to_f64(&clean_arg("download"), 0.0);
    let total = to_f64(&clean_arg("total"), 0.0);
    root.insert("traffic_used".into(), json!((upload + download) / GIB_BYTES));
    root.insert("traffic_total".into(), json!(total / GIB_BYTES));

    let expiry = clean_arg("expire");
    if let Ok(ts) = expiry.parse::<i64>() {
        if let Some(dt) = DateTime::from_timestamp(ts, 0) {
            let formatted = dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string();
            root.insert("expiry".into(), Value::String(formatted));
        }
    }
}
