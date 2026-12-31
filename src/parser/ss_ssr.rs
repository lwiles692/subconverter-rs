//! Shadowsocks, ShadowsocksR, SSD, SIP008, SS-Android, and SSTap parsers.
//!
//! Fixes legacy C++ bugs: `npos + 1` plugin-option wraparound in [`explode_ss`],
//! stale `remarks` leakage in [`explode_ssd`], reading `server` after the empty
//! `remarks` fallback in [`explode_ss_conf`], and omitted `password` loading in the
//! libev branch of [`explode_ssr_conf`].

use serde_json::Value;

use crate::model::proxy::{is_ss_cipher, SSR_DEFAULT_GROUP, SS_DEFAULT_GROUP};
use crate::model::Proxy;
use crate::parser::uri_common::{
    init_ss, init_ssr, json_map_str, json_str, non_empty_or, parse_host_port, strip_whitespace,
    split_fragment_query, NodeFlags,
};
use crate::utils::base64::url_safe_base64_decode;
use crate::utils::string::{replace_all_distinct, to_u16};
use crate::utils::urlencode::{get_url_arg, url_decode};

pub use crate::parser::uri_ss_conf::{
    explode_ss_android, explode_ss_conf, explode_ssr_conf, explode_sstap,
};

/// Returns `true` when SSR parameters describe a plain Shadowsocks node.
pub(crate) fn is_plain_ss(method: &str, protocol: &str, obfs: &str) -> bool {
    is_ss_cipher(method)
        && (obfs.is_empty() || obfs == "plain")
        && (protocol.is_empty() || protocol == "origin")
}

/// Parses a Shadowsocks URI (SIP002 or legacy Base64 format) into `node`.
pub fn explode_ss(link: &str, node: &mut Proxy) {
    let Some(raw) = link.strip_prefix("ss://") else {
        return;
    };
    let normalized = replace_all_distinct(raw, "/?", "?");
    let (main_part, query, fragment) = split_fragment_query(&normalized, false);
    let mut ps = url_decode(fragment);

    let (plugin, plugin_opts, group) = parse_ss_query(query);
    let Some((server, port, method, password)) = parse_ss_authority(main_part) else {
        return;
    };
    if ps.is_empty() {
        ps = format!("{server}:{port}");
    }
    init_ss(
        node,
        (&group, &ps, &server, port),
        (&password, &method),
        (&plugin, &plugin_opts),
        NodeFlags::default(),
    );
}

fn parse_ss_query(query: &str) -> (String, String, String) {
    if query.is_empty() {
        return (String::new(), String::new(), SS_DEFAULT_GROUP.to_string());
    }
    let plugins = url_decode(&get_url_arg(query, "plugin"));
    // Split safely so missing ';' yields empty plugin_opts instead of npos+1 wraparound.
    let (plugin, plugin_opts) = match plugins.split_once(';') {
        Some((p, opts)) => (p.to_string(), opts.to_string()),
        None => (plugins, String::new()),
    };
    let group_raw = get_url_arg(query, "group");
    let group = if group_raw.is_empty() {
        SS_DEFAULT_GROUP.to_string()
    } else {
        url_safe_base64_decode(&group_raw)
    };
    (plugin, plugin_opts, group)
}

fn parse_ss_authority(main_part: &str) -> Option<(String, u16, String, String)> {
    let (cred_str, addr_port) = if let Some((secret, addr)) = main_part.rsplit_once('@') {
        let cred = if secret.contains(':') {
            url_decode(secret)
        } else {
            url_safe_base64_decode(&url_decode(secret))
        };
        (cred, addr.to_string())
    } else {
        let decoded = url_safe_base64_decode(main_part);
        let (cred, addr) = decoded.rsplit_once('@')?;
        (cred.to_string(), addr.to_string())
    };
    let (method, password) = cred_str.split_once(':')?;
    if method.is_empty() || password.is_empty() || method.chars().any(char::is_whitespace) {
        return None;
    }
    let (server, port) = parse_host_port(&addr_port)?;
    Some((server, port, method.to_string(), password.to_string()))
}

/// Parses a ShadowsocksR URI (`ssr://...`) into `node`, upgrading plain SS ciphers.
pub fn explode_ssr(link: &str, node: &mut Proxy) {
    let Some(raw) = link.strip_prefix("ssr://") else {
        return;
    };
    let decoded = url_safe_base64_decode(&replace_all_distinct(raw, "\r", ""));
    let (main_part, query) = decoded.split_once("/?").unwrap_or((&decoded, ""));

    let mut group = if query.is_empty() {
        String::new()
    } else {
        url_safe_base64_decode(&get_url_arg(query, "group"))
    };
    let mut remarks = if query.is_empty() {
        String::new()
    } else {
        url_safe_base64_decode(&get_url_arg(query, "remarks"))
    };
    let obfs_param = strip_whitespace(&url_safe_base64_decode(&get_url_arg(query, "obfsparam")));
    let proto_param = strip_whitespace(&url_safe_base64_decode(&get_url_arg(query, "protoparam")));

    // rsplitn(6, ':') keeps bare IPv6 colons intact inside the server field.
    let parts: Vec<&str> = main_part.rsplitn(6, ':').collect();
    if parts.len() != 6 {
        return;
    }
    let (password_b64, obfs, method, protocol, port_str, server) =
        (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
    if server.is_empty() || protocol.is_empty() || method.is_empty() || obfs.is_empty() {
        return;
    }
    let port = to_u16(port_str, 0);
    if port == 0 {
        return;
    }
    let password = url_safe_base64_decode(password_b64);
    if group.is_empty() {
        group = SSR_DEFAULT_GROUP.to_string();
    }
    if remarks.is_empty() {
        remarks = format!("{server}:{port}");
    }

    let endpoint = (group.as_str(), remarks.as_str(), server, port);
    if is_plain_ss(method, protocol, obfs) {
        init_ss(node, endpoint, (&password, method), ("", ""), NodeFlags::default());
    } else {
        init_ssr(
            node,
            endpoint,
            (&password, method),
            (protocol, &proto_param),
            (obfs, &obfs_param),
            NodeFlags::default(),
        );
    }
}

/// Parses an SSD subscription URI (`ssd://...`) supporting array or object `servers`.
pub fn explode_ssd(link: &str, nodes: &mut Vec<Proxy>) {
    let Some(raw) = link.strip_prefix("ssd://") else {
        return;
    };
    let decoded = url_safe_base64_decode(raw);
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&decoded) else {
        return;
    };
    let Some(servers_val) = root.get("servers") else {
        return;
    };
    let entries: Vec<&Value> = match servers_val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(map) => map.values().collect(),
        _ => return,
    };

    let group = json_map_str(&root, "airport");
    let def_port = json_map_str(&root, "port");
    let def_method = json_map_str(&root, "encryption");
    let def_pass = json_map_str(&root, "password");
    let def_plugin = json_map_str(&root, "plugin");
    let def_plugin_opts = json_map_str(&root, "plugin_options");

    for entry in entries {
        let server = json_str(entry, "server");
        let remarks = json_str(entry, "remarks");
        let port = to_u16(&non_empty_or(json_str(entry, "port"), &def_port), 0);
        if port == 0 {
            continue;
        }
        let method = non_empty_or(json_str(entry, "encryption"), &def_method);
        let password = non_empty_or(json_str(entry, "password"), &def_pass);
        let plugin = non_empty_or(json_str(entry, "plugin"), &def_plugin);
        let plugin_opts = non_empty_or(json_str(entry, "plugin_options"), &def_plugin_opts);

        let mut node = Proxy::default();
        init_ss(
            &mut node,
            (&group, &remarks, &server, port),
            (&password, &method),
            (&plugin, &plugin_opts),
            NodeFlags::default(),
        );
        node.id = nodes.len() as u32;
        nodes.push(node);
    }
}
