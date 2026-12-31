//! JSON configuration parsers for SIP008, SSR Windows/libev, SS-Android, and SSTap.

use serde_json::{Map, Value};

use crate::model::proxy::{is_ss_cipher, SSR_DEFAULT_GROUP, SS_DEFAULT_GROUP};
use crate::model::Proxy;
use crate::parser::ss_ssr::is_plain_ss;
use crate::parser::uri_common::{
    init_socks, init_ss, init_ssr, json_map_str, json_str, non_empty_or, NodeFlags,
};
use crate::utils::string::{to_i32, to_u16};

/// Parses SIP008 JSON (`version` + `servers`) or legacy SS-Windows (`configs`).
pub fn explode_ss_conf(content: &str, nodes: &mut Vec<Proxy>) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    let section = if root.contains_key("version") && root.contains_key("servers") {
        "servers"
    } else {
        "configs"
    };
    let Some(Value::Array(items)) = root.get(section) else {
        return;
    };
    let group = non_empty_or(json_map_str(&root, "remarks"), SS_DEFAULT_GROUP);

    for item in items {
        let server = json_str(item, "server");
        let port = to_u16(&json_str(item, "server_port"), 0);
        if port == 0 {
            continue;
        }
        // Read server before applying remarks fallback (fixes C++ read order bug).
        let ps = non_empty_or(json_str(item, "remarks"), &format!("{server}:{port}"));
        let mut node = Proxy::default();
        init_ss(
            &mut node,
            (&group, &ps, &server, port),
            (&json_str(item, "password"), &json_str(item, "method")),
            (&json_str(item, "plugin"), &json_str(item, "plugin_opts")),
            NodeFlags::default(),
        );
        node.id = nodes.len() as u32;
        nodes.push(node);
    }
}

/// Parses SSR-Windows (`configs`) or single SS/SSR libev (`local_address` + `local_port`) JSON.
pub fn explode_ssr_conf(content: &str, nodes: &mut Vec<Proxy>) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    if root.contains_key("local_port") && root.contains_key("local_address") {
        explode_libev_conf(&root, nodes);
        return;
    }
    let Some(Value::Array(items)) = root.get("configs") else {
        return;
    };
    for item in items {
        let server = json_str(item, "server");
        let port = to_u16(&json_str(item, "server_port"), 0);
        if port == 0 {
            continue;
        }
        let group = non_empty_or(json_str(item, "group"), SSR_DEFAULT_GROUP);
        let remarks = non_empty_or(json_str(item, "remarks"), &format!("{server}:{port}"));
        let mut node = Proxy::default();
        init_ssr(
            &mut node,
            (&group, &remarks, &server, port),
            (&json_str(item, "password"), &json_str(item, "method")),
            (&json_str(item, "protocol"), &json_str(item, "protocolparam")),
            (&json_str(item, "obfs"), &json_str(item, "obfsparam")),
            NodeFlags::default(),
        );
        node.id = nodes.len() as u32;
        nodes.push(node);
    }
}

fn explode_libev_conf(root: &Map<String, Value>, nodes: &mut Vec<Proxy>) {
    let server = json_map_str(root, "server");
    let port = to_u16(&json_map_str(root, "server_port"), 0);
    if port == 0 {
        return;
    }
    let remarks = non_empty_or(json_map_str(root, "remarks"), &format!("{server}:{port}"));
    // Fixes C++ bug where libev password was never loaded from JSON.
    let password = json_map_str(root, "password");
    let method = json_map_str(root, "method");
    let obfs = json_map_str(root, "obfs");
    let protocol = json_map_str(root, "protocol");

    let mut node = Proxy::default();
    if is_plain_ss(&method, &protocol, &obfs) {
        init_ss(
            &mut node,
            (SS_DEFAULT_GROUP, &remarks, &server, port),
            (&password, &method),
            (&json_map_str(root, "plugin"), &json_map_str(root, "plugin_opts")),
            NodeFlags::default(),
        );
    } else {
        init_ssr(
            &mut node,
            (SSR_DEFAULT_GROUP, &remarks, &server, port),
            (&password, &method),
            (&protocol, &json_map_str(root, "protocol_param")),
            (&obfs, &json_map_str(root, "obfs_param")),
            NodeFlags::default(),
        );
    }
    node.id = nodes.len() as u32;
    nodes.push(node);
}

/// Parses Shadowsocks-Android exported JSON array configs.
pub fn explode_ss_android(content: &str, nodes: &mut Vec<Proxy>) {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    for item in items {
        let server = json_str(&item, "server");
        let port = to_u16(&json_str(&item, "server_port"), 0);
        if server.is_empty() || port == 0 {
            continue;
        }
        let ps = non_empty_or(json_str(&item, "remarks"), &format!("{server}:{port}"));
        let mut node = Proxy::default();
        init_ss(
            &mut node,
            (SS_DEFAULT_GROUP, &ps, &server, port),
            (&json_str(&item, "password"), &json_str(&item, "method")),
            (&json_str(&item, "plugin"), &json_str(&item, "plugin_opts")),
            NodeFlags::default(),
        );
        node.id = nodes.len() as u32;
        nodes.push(node);
    }
}

/// Parses SSTap JSON configs (SOCKS5 type `5`, SS/SSR type `6`).
pub fn explode_sstap(content: &str, nodes: &mut Vec<Proxy>) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    let Some(Value::Array(items)) = root.get("configs") else {
        return;
    };
    for item in items {
        let server = json_str(item, "server");
        let port = to_u16(&json_str(item, "server_port"), 0);
        if port == 0 {
            continue;
        }
        let group = json_str(item, "group");
        let remarks = non_empty_or(json_str(item, "remarks"), &format!("{server}:{port}"));
        let pass = json_str(item, "password");
        let mut node = Proxy::default();
        match to_i32(&json_str(item, "type"), 0) {
            5 => init_socks(
                &mut node,
                (&group, &remarks, &server, port),
                (&json_str(item, "username"), &pass),
                NodeFlags::default(),
            ),
            6 => build_sstap_ss_ssr(item, (&group, &remarks, &server, port), &pass, &mut node),
            _ => continue,
        }
        node.id = nodes.len() as u32;
        nodes.push(node);
    }
}

fn build_sstap_ss_ssr(item: &Value, ep: (&str, &str, &str, u16), pass: &str, node: &mut Proxy) {
    let protocol = json_str(item, "protocol");
    let obfs = json_str(item, "obfs");
    let cipher = json_str(item, "method");
    if is_ss_cipher(&cipher) && protocol == "origin" && obfs == "plain" {
        init_ss(node, ep, (pass, &cipher), ("", ""), NodeFlags::default());
    } else {
        init_ssr(
            node,
            ep,
            (pass, &cipher),
            (&protocol, &json_str(item, "protocolparam")),
            (&obfs, &json_str(item, "obfsparam")),
            NodeFlags::default(),
        );
    }
}
