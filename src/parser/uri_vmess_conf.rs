//! V2Ray/Xray single-outbound JSON and V2RayN `guiNConfig.json` parsers.

use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::model::proxy::{SOCKS_DEFAULT_GROUP, SS_DEFAULT_GROUP, V2RAY_DEFAULT_GROUP};
use crate::model::Proxy;
use crate::parser::uri_common::{
    init_socks, init_ss, init_vmess, json_map_icase, json_map_str, json_str, non_empty_or,
    NodeFlags, VmessSpec,
};
use crate::utils::string::{to_i32, to_u16};
use crate::utils::TriBool;

/// Parses single V2Ray/Xray `outbounds` JSON or V2RayN `guiNConfig.json`.
pub fn explode_vmess_conf(content: &str, nodes: &mut Vec<Proxy>) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    if root.contains_key("outbounds") {
        explode_single_outbound(&root, nodes);
        return;
    }

    let mut sub_map = HashMap::new();
    if let Some(Value::Array(subs)) = root.get("subItem") {
        for sub in subs {
            let id = json_str(sub, "id");
            if !id.is_empty() {
                sub_map.insert(id, json_str(sub, "remarks"));
            }
        }
    }

    let Some(Value::Array(items)) = root.get("vmess") else {
        return;
    };
    for item in items {
        if item.get("address").is_none_or(Value::is_null)
            || item.get("port").is_none_or(Value::is_null)
            || item.get("id").is_none_or(Value::is_null)
        {
            continue;
        }
        if let Some(node) = parse_v2rayn_item(item, &sub_map, nodes.len() as u32) {
            nodes.push(node);
        }
    }
}

#[derive(Default)]
struct StreamFields {
    net: String,
    tls: String,
    fake_type: String,
    path: String,
    host: String,
    edge: String,
}

fn read_stream_settings(first_ob: &Value) -> StreamFields {
    let mut fields = StreamFields {
        net: "tcp".to_string(),
        ..StreamFields::default()
    };
    let Some(Value::Object(stream)) = first_ob
        .as_object()
        .and_then(|o| json_map_icase(o, "streamSettings"))
    else {
        return fields;
    };
    let raw_net = json_map_str(stream, "network");
    if !raw_net.is_empty() {
        fields.net = raw_net;
    }
    fields.tls = json_map_str(stream, "security");
    if fields.net == "ws" {
        if let Some(ws) = json_map_icase(stream, "wsSettings").and_then(Value::as_object) {
            fields.path = json_map_str(ws, "path");
            if let Some(hdr) = ws.get("headers").and_then(Value::as_object) {
                fields.host = json_map_str(hdr, "Host");
                fields.edge = json_map_str(hdr, "Edge");
            }
        }
    } else if fields.net == "tcp" {
        let (fake_type, path, host) = get_tcp_header_value(stream);
        fields.fake_type = fake_type;
        fields.path = path;
        fields.host = host;
    }
    fields
}

/// Extracts `(header_type, path, host)` from `tcpSettings.header.request` (scalar or array).
pub(crate) fn get_tcp_header_value(stream: &Map<String, Value>) -> (String, String, String) {
    let Some(header) = json_map_icase(stream, "tcpSettings")
        .and_then(Value::as_object)
        .and_then(|t| t.get("header"))
        .and_then(Value::as_object)
    else {
        return (String::new(), String::new(), String::new());
    };
    let fake_type = json_map_str(header, "type");
    if fake_type != "http" {
        return (fake_type, String::new(), String::new());
    }
    let Some(req) = header.get("request").and_then(Value::as_object) else {
        return (fake_type, String::new(), String::new());
    };
    let path = req
        .get("path")
        .map(first_or_scalar_str)
        .unwrap_or_default();
    let host = req
        .get("headers")
        .and_then(Value::as_object)
        .and_then(|h| h.get("Host"))
        .map(first_or_scalar_str)
        .unwrap_or_default();
    (fake_type, path, host)
}

fn first_or_scalar_str(val: &Value) -> String {
    match val {
        Value::Array(arr) => arr
            .first()
            .map(crate::parser::uri_common::json_val_str)
            .unwrap_or_default(),
        other => crate::parser::uri_common::json_val_str(other),
    }
}

fn explode_single_outbound(root: &Map<String, Value>, nodes: &mut Vec<Proxy>) {
    let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) else {
        return;
    };
    for ob in outbounds {
        if json_str(ob, "protocol") != "vmess" {
            continue;
        }
        let Some(vnext) = ob
            .get("settings")
            .and_then(Value::as_object)
            .and_then(|s| s.get("vnext"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .filter(|v| v.is_object())
        else {
            continue;
        };
        let add = json_str(vnext, "address")
            .trim_matches(&['[', ']'][..])
            .to_string();
        let port = to_u16(&json_str(vnext, "port"), 0);
        if add.is_empty() || port == 0 {
            continue;
        }
        let user = vnext
            .get("users")
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        let id = user.map(|u| json_str(u, "id")).unwrap_or_default();
        let aid = user.map(|u| to_u16(&json_str(u, "alterId"), 0)).unwrap_or(0);
        let cipher = user.map(|u| json_str(u, "security")).unwrap_or_default();
        let st = read_stream_settings(ob);

        let mut node = Proxy::default();
        init_vmess(
            &mut node,
            VmessSpec {
                group: V2RAY_DEFAULT_GROUP,
                remark: &format!("{add}:{port}"),
                add: &add,
                port,
                fake_type: &st.fake_type,
                id: &id,
                aid,
                net: &st.net,
                cipher: &cipher,
                path: &st.path,
                host: &st.host,
                edge: &st.edge,
                tls: &st.tls,
                sni: "",
                flags: NodeFlags::default(),
            },
        );
        node.id = nodes.len() as u32;
        nodes.push(node);
    }
}

fn parse_v2rayn_item(item: &Value, sub_map: &HashMap<String, String>, id_num: u32) -> Option<Proxy> {
    let add = json_str(item, "address");
    let port = to_u16(&json_str(item, "port"), 0);
    if port == 0 {
        return None;
    }
    let ps = non_empty_or(json_str(item, "remarks"), &format!("{add}:{port}"));
    let sub_group = sub_map
        .get(&json_str(item, "subid"))
        .map(String::as_str)
        .unwrap_or("");
    let flags = NodeFlags {
        scv: TriBool::parse(&json_str(item, "allowInsecure")),
        ..NodeFlags::default()
    };
    let mut node = Proxy::default();
    match to_i32(&json_str(item, "configType"), 0) {
        1 => init_vmess(
            &mut node,
            VmessSpec {
                group: if sub_group.is_empty() { V2RAY_DEFAULT_GROUP } else { sub_group },
                remark: &ps,
                add: &add,
                port,
                fake_type: &json_str(item, "headerType"),
                id: &json_str(item, "id"),
                aid: to_u16(&json_str(item, "alterId"), 0),
                net: &json_str(item, "network"),
                cipher: &json_str(item, "security"),
                path: &json_str(item, "path"),
                host: &json_str(item, "requestHost"),
                edge: "",
                tls: &json_str(item, "streamSecurity"),
                sni: &json_str(item, "sni"),
                flags,
            },
        ),
        3 => init_ss(
            &mut node,
            (SS_DEFAULT_GROUP, &ps, &add, port),
            (&json_str(item, "id"), &json_str(item, "security")),
            ("", ""),
            flags,
        ),
        4 => init_socks(&mut node, (SOCKS_DEFAULT_GROUP, &ps, &add, port), ("", ""), flags),
        _ => return None,
    }
    node.id = id_num;
    Some(node)
}
