//! Sing-Box JSON exporter mirroring `proxyToSingBox()`.
//!
//! Uses `serde_json` (with `preserve_order`) so base configuration keys and
//! generated outbound/route fields keep deterministic insertion order.
//!
//! # Example
//!
//! ```
//! use subconverter_rs::generator::singbox::proxy_to_singbox;
//! use subconverter_rs::generator::ExtraSettings;
//! use subconverter_rs::model::{Proxy, ProxyType};
//!
//! let mut nodes = vec![Proxy {
//!     proxy_type: ProxyType::AnyTLS,
//!     remark: "AT-01".into(),
//!     hostname: "example.com".into(),
//!     port: 443,
//!     password: "secret".into(),
//!     tls_secure: true,
//!     ..Proxy::default()
//! }];
//! let mut ext = ExtraSettings::default();
//! ext.nodelist = true;
//! let out = proxy_to_singbox(&mut nodes, "{}", &[], &[], &ext);
//! assert!(out.contains("\"type\":\"anytls\""));
//! assert!(out.contains("\"password\":\"secret\""));
//! ```

use std::collections::HashSet;

use serde_json::{json, Map, Value};

use crate::generator::matcher::{process_remark, resolve_group_members};
use crate::generator::ruleconvert::ruleset_to_singbox;
use crate::generator::singbox_nodes::{build_singbox_node, format_singbox_interval};
use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyGroupConfig, ProxyGroupType, RulesetContent};

/// Exports `nodes`, `extra_proxy_group`, and `ruleset_content` as Sing-Box JSON.
///
/// Returns `""` when `!ext.nodelist` and `base_conf` fails to parse as a JSON object.
pub fn proxy_to_singbox(
    nodes: &mut [Proxy],
    base_conf: &str,
    ruleset_content: &[RulesetContent],
    extra_proxy_group: &[ProxyGroupConfig],
    ext: &ExtraSettings,
) -> String {
    let mut root = if ext.nodelist {
        Value::Object(Map::new())
    } else {
        match serde_json::from_str::<Value>(base_conf) {
            Ok(v) if v.is_object() => v,
            _ => return String::new(),
        }
    };

    let mut outbounds = Vec::with_capacity(nodes.len() + extra_proxy_group.len() + 4);
    if !ext.nodelist {
        outbounds.push(json!({"type": "direct", "tag": "DIRECT"}));
        outbounds.push(json!({"type": "block", "tag": "REJECT"}));
        outbounds.push(json!({"type": "dns", "tag": "dns-out"}));
    }

    let (accepted_nodes, remarks_list) = append_nodes(nodes, ext, &mut outbounds);

    if !ext.nodelist {
        append_groups(extra_proxy_group, &accepted_nodes, &mut outbounds);
        if ext.singbox_add_clash_modes {
            let mut global_members = Vec::with_capacity(remarks_list.len() + 1);
            global_members.push(Value::String("DIRECT".to_string()));
            for remark in remarks_list {
                global_members.push(Value::String(remark));
            }
            outbounds.push(json!({
                "type": "selector",
                "tag": "GLOBAL",
                "outbounds": global_members
            }));
        }
    }

    if let Some(obj) = root.as_object_mut() {
        obj.insert("outbounds".to_string(), Value::Array(outbounds));
    }

    if !ext.nodelist && ext.enable_rule_generator {
        ruleset_to_singbox(
            &mut root,
            ruleset_content,
            ext.overwrite_original_rules,
            ext.singbox_add_clash_modes,
            ext.max_allowed_rules,
        );
    }

    serde_json::to_string(&root).unwrap_or_default()
}

fn append_nodes(
    nodes: &mut [Proxy],
    ext: &ExtraSettings,
    outbounds: &mut Vec<Value>,
) -> (Vec<Proxy>, Vec<String>) {
    let mut remarks_seen = HashSet::with_capacity(nodes.len());
    let mut accepted = Vec::with_capacity(nodes.len());
    let mut remarks_list = Vec::with_capacity(nodes.len());

    for node in nodes.iter_mut() {
        let mut obj = match build_singbox_node(node, ext) {
            Some(v) => v,
            None => continue,
        };
        if ext.append_proxy_type {
            let prefix = node.proxy_type.as_name();
            node.remark = format!("[{prefix}] {}", node.remark);
        }
        process_remark(&mut node.remark, &mut remarks_seen, false);
        if let Some(map) = obj.as_object_mut() {
            map.insert("tag".to_string(), Value::String(node.remark.clone()));
        }
        remarks_list.push(node.remark.clone());
        accepted.push(node.clone());
        outbounds.push(obj);
    }
    (accepted, remarks_list)
}

fn append_groups(
    extra_proxy_group: &[ProxyGroupConfig],
    accepted: &[Proxy],
    outbounds: &mut Vec<Value>,
) {
    for group in extra_proxy_group {
        let kind = match group.group_type {
            ProxyGroupType::Select => "selector",
            ProxyGroupType::URLTest
            | ProxyGroupType::Fallback
            | ProxyGroupType::LoadBalance
            | ProxyGroupType::Smart => "urltest",
            _ => continue,
        };
        let mut members = resolve_group_members(group, accepted, true);
        if members.is_empty() {
            members.push("DIRECT".to_string());
        }
        let mut map = Map::new();
        map.insert("type".to_string(), Value::String(kind.to_string()));
        map.insert("tag".to_string(), Value::String(group.name.clone()));
        map.insert(
            "outbounds".to_string(),
            Value::Array(members.into_iter().map(Value::String).collect()),
        );
        if matches!(group.group_type, ProxyGroupType::URLTest | ProxyGroupType::Smart) {
            map.insert("url".to_string(), Value::String(group.url.clone()));
            let iv = format_singbox_interval(group.interval);
            if !iv.is_empty() {
                map.insert("interval".to_string(), Value::String(iv));
            }
            if group.tolerance > 0 {
                map.insert("tolerance".to_string(), Value::from(group.tolerance));
            }
        }
        outbounds.push(Value::Object(map));
    }
}
