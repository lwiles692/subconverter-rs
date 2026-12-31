//! Clash / ClashR YAML exporter mirroring `proxyToClash()`.
//!
//! Renders valid YAML in a single `String::with_capacity` pass without C++'s
//! front `insert(0, ...)` memmove, supporting `flow`, `block`, and `compact`
//! emitter styles for both proxies and proxy groups, legacy and modern field
//! names, `rule-providers`, Python script mode, and inline rules.
//!
//! # Example
//!
//! ```
//! use subconverter_rs::generator::clash::proxy_to_clash;
//! use subconverter_rs::generator::ExtraSettings;
//! use subconverter_rs::model::{Proxy, ProxyType};
//!
//! let mut nodes = vec![Proxy {
//!     proxy_type: ProxyType::Shadowsocks,
//!     remark: "HK 01".into(),
//!     hostname: "1.2.3.4".into(),
//!     port: 8388,
//!     encrypt_method: "aes-256-gcm".into(),
//!     password: "12345".into(),
//!     ..Proxy::default()
//! }];
//! let mut ext = ExtraSettings::default();
//! ext.clash_new_field_name = true;
//! ext.nodelist = true;
//! let yaml = proxy_to_clash(&mut nodes, "", &[], &[], false, &ext);
//! assert!(yaml.contains("proxies:"));
//! assert!(yaml.contains("password: \"12345\""));
//! ```

use std::collections::HashSet;

use yaml_rust2::{Yaml, YamlLoader};

use crate::generator::clash_nodes::{build_clash_node, yaml_key, YamlVal};
use crate::generator::clash_script::emit_providers_section;
use crate::generator::matcher::{process_remark, resolve_group_members};
use crate::generator::ruleconvert::ruleset_to_clash_str;
use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyGroupConfig, ProxyGroupType, RulesetContent};

/// Exports `nodes`, `extra_proxy_group`, and `ruleset_content` into a Clash YAML document.
///
/// Returns `""` when `!ext.nodelist` and `base_conf` is invalid YAML.
pub fn proxy_to_clash(
    nodes: &mut [Proxy],
    base_conf: &str,
    ruleset_content: &[RulesetContent],
    extra_proxy_group: &[ProxyGroupConfig],
    clash_r: bool,
    ext: &ExtraSettings,
) -> String {
    let base_entries = if ext.nodelist {
        Vec::new()
    } else {
        match parse_base_yaml(base_conf) {
            Some(entries) => entries,
            None => return String::new(),
        }
    };

    let (proxies, accepted_nodes) = serialize_proxies(nodes, clash_r, ext);
    let mut out = String::with_capacity(base_conf.len() + proxies.len().saturating_mul(160) + 512);

    if ext.nodelist {
        emit_seq_section("proxies", &proxies, &ext.clash_proxies_style, &mut out);
        return out;
    }

    let rules_key = if ext.clash_new_field_name { "rules" } else { "Rule" };
    let proxies_key = if ext.clash_new_field_name { "proxies" } else { "Proxy" };
    let groups_key = if ext.clash_new_field_name {
        "proxy-groups"
    } else {
        "Proxy Group"
    };
    let use_providers =
        ext.enable_rule_generator && (!ext.managed_config_prefix.is_empty() || ext.clash_script);
    let existing_rules = extract_existing_rules(&base_entries, rules_key);

    emit_base_entries(&base_entries, ext, use_providers, &mut out);
    emit_seq_section(proxies_key, &proxies, &ext.clash_proxies_style, &mut out);

    let groups = build_groups(extra_proxy_group, &accepted_nodes);
    if !groups.is_empty() {
        emit_seq_section(groups_key, &groups, &ext.clash_proxy_groups_style, &mut out);
    }

    if !ext.enable_rule_generator {
        if let Some((rk, rv)) = base_entries.iter().find(|(k, _)| matches!(k.as_str(), "rules" | "Rule")) {
            emit_single_base_entry(rk, rv, ext, use_providers, &mut out);
        }
        return out;
    }
    if use_providers {
        emit_providers_section(ruleset_content, &existing_rules, ext, &mut out);
    } else {
        let rules_str = ruleset_to_clash_str(
            ruleset_content,
            ext.overwrite_original_rules,
            ext.clash_new_field_name,
            &existing_rules,
            ext.max_allowed_rules,
        );
        out.push_str(&rules_str);
    }
    out
}

fn parse_base_yaml(base_conf: &str) -> Option<Vec<(String, YamlVal)>> {
    if base_conf.trim().is_empty() {
        return Some(Vec::new());
    }
    let docs = YamlLoader::load_from_str(base_conf).ok()?;
    let Some(doc) = docs.into_iter().next() else {
        return Some(Vec::new());
    };
    match convert_yaml(doc) {
        YamlVal::Map(entries) => Some(entries),
        YamlVal::Null => Some(Vec::new()),
        _ => None,
    }
}

fn convert_yaml(node: Yaml) -> YamlVal {
    match node {
        Yaml::Real(s) => YamlVal::Raw(s),
        Yaml::Integer(i) => YamlVal::Int(i),
        Yaml::String(s) => YamlVal::Str(s),
        Yaml::Boolean(b) => YamlVal::Bool(b),
        Yaml::Array(arr) => YamlVal::Seq(arr.into_iter().map(convert_yaml).collect()),
        Yaml::Hash(map) => {
            let mut entries = Vec::with_capacity(map.len());
            for (k, v) in map {
                if let Some(key) = yaml_map_key(k) {
                    entries.push((key, convert_yaml(v)));
                }
            }
            YamlVal::Map(entries)
        }
        Yaml::Null | Yaml::BadValue | Yaml::Alias(_) => YamlVal::Null,
    }
}

fn yaml_map_key(k: Yaml) -> Option<String> {
    match k {
        Yaml::String(s) | Yaml::Real(s) => Some(s),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn extract_existing_rules(entries: &[(String, YamlVal)], rules_key: &str) -> Vec<String> {
    let Some((_, YamlVal::Seq(items))) = entries.iter().find(|(k, _)| k == rules_key) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| match v {
            YamlVal::Str(s) | YamlVal::QuotedStr(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

fn emit_base_entries(
    entries: &[(String, YamlVal)],
    ext: &ExtraSettings,
    use_providers: bool,
    out: &mut String,
) {
    for (k, v) in entries {
        if matches!(
            k.as_str(),
            "proxies" | "Proxy" | "proxy-groups" | "Proxy Group" | "rules" | "Rule"
        ) {
            continue;
        }
        emit_single_base_entry(k, v, ext, use_providers, out);
    }
}

fn emit_single_base_entry(
    k: &str,
    v: &YamlVal,
    ext: &ExtraSettings,
    use_providers: bool,
    out: &mut String,
) {
    if use_providers && matches!(k, "rule-providers" | "script") {
        return;
    }
    if k == "mode" && use_providers {
        let mode_val = match (ext.clash_new_field_name, ext.clash_script) {
            (true, true) => "script",
            (true, false) => "rule",
            (false, true) => "Script",
            (false, false) => "Rule",
        };
        out.push_str("mode: ");
        out.push_str(mode_val);
        out.push('\n');
        return;
    }
    out.push_str(&yaml_key(k));
    match v {
        YamlVal::Map(sub) if !sub.is_empty() => {
            out.push_str(":\n");
            v.emit_block(2, out);
        }
        YamlVal::Seq(sub) if !sub.is_empty() => {
            out.push_str(":\n");
            v.emit_block(2, out);
        }
        other => {
            out.push_str(": ");
            other.emit_flow(out);
            out.push('\n');
        }
    }
}

fn serialize_proxies(
    nodes: &mut [Proxy],
    clash_r: bool,
    ext: &ExtraSettings,
) -> (Vec<YamlVal>, Vec<Proxy>) {
    let mut remarks_seen = HashSet::with_capacity(nodes.len());
    let mut proxies = Vec::with_capacity(nodes.len());
    let mut accepted = Vec::with_capacity(nodes.len());

    for node in nodes.iter_mut() {
        let mut map = match build_clash_node(node, clash_r, ext) {
            Some(m) => m,
            None => continue,
        };
        if ext.append_proxy_type {
            let prefix = node.proxy_type.as_name();
            node.remark = format!("[{prefix}] {}", node.remark);
        }
        process_remark(&mut node.remark, &mut remarks_seen, false);
        if let Some((_, name_val)) = map.iter_mut().find(|(k, _)| k == "name") {
            *name_val = YamlVal::Str(node.remark.clone());
        }
        proxies.push(YamlVal::Map(map));
        accepted.push(node.clone());
    }
    (proxies, accepted)
}

fn build_groups(extra_proxy_group: &[ProxyGroupConfig], accepted: &[Proxy]) -> Vec<YamlVal> {
    let mut groups: Vec<(String, YamlVal)> = Vec::with_capacity(extra_proxy_group.len());
    for g in extra_proxy_group {
        let Some(val) = build_single_group(g, accepted) else {
            continue;
        };
        if let Some((_, existing)) = groups.iter_mut().find(|(name, _)| name == &g.name) {
            *existing = val;
        } else {
            groups.push((g.name.clone(), val));
        }
    }
    groups.into_iter().map(|(_, v)| v).collect()
}

fn build_single_group(g: &ProxyGroupConfig, accepted: &[Proxy]) -> Option<YamlVal> {
    let type_str = match g.group_type {
        ProxyGroupType::Smart => "url-test",
        ProxyGroupType::Select
        | ProxyGroupType::Relay
        | ProxyGroupType::LoadBalance
        | ProxyGroupType::URLTest
        | ProxyGroupType::Fallback => g.group_type.as_str(),
        ProxyGroupType::SSID => return None,
    };

    let mut m = vec![
        ("name".to_string(), YamlVal::Str(g.name.clone())),
        ("type".to_string(), YamlVal::Str(type_str.to_string())),
    ];
    if matches!(g.group_type, ProxyGroupType::LoadBalance) {
        m.push((
            "strategy".to_string(),
            YamlVal::Str(g.strategy.as_str().to_string()),
        ));
    }
    if matches!(
        g.group_type,
        ProxyGroupType::LoadBalance | ProxyGroupType::Smart | ProxyGroupType::URLTest
    ) {
        if let Some(lazy) = g.lazy.as_option() {
            m.push(("lazy".to_string(), YamlVal::Bool(lazy)));
        }
    }
    if matches!(
        g.group_type,
        ProxyGroupType::LoadBalance
            | ProxyGroupType::Smart
            | ProxyGroupType::URLTest
            | ProxyGroupType::Fallback
    ) {
        m.push(("url".to_string(), YamlVal::Str(g.url.clone())));
        if g.interval > 0 {
            m.push(("interval".to_string(), YamlVal::Int(i64::from(g.interval))));
        }
        if g.tolerance > 0 {
            m.push(("tolerance".to_string(), YamlVal::Int(i64::from(g.tolerance))));
        }
    }
    if let Some(disable_udp) = g.disable_udp.as_option() {
        m.push(("disable-udp".to_string(), YamlVal::Bool(disable_udp)));
    }

    let add_direct = g.using_provider.is_empty();
    let mut members = resolve_group_members(g, accepted, add_direct);
    if !g.using_provider.is_empty() {
        let uses = g.using_provider.iter().map(|s| YamlVal::Str(s.clone())).collect();
        m.push(("use".to_string(), YamlVal::Seq(uses)));
    } else if members.is_empty() {
        members.push("DIRECT".to_string());
    }
    if !members.is_empty() {
        let seq = members.into_iter().map(YamlVal::Str).collect();
        m.push(("proxies".to_string(), YamlVal::Seq(seq)));
    }
    Some(YamlVal::Map(m))
}

fn emit_seq_section(key: &str, items: &[YamlVal], style: &str, out: &mut String) {
    out.push_str(&yaml_key(key));
    if items.is_empty() {
        out.push_str(": []\n");
        return;
    }
    match style {
        "compact" => {
            out.push_str(": ");
            YamlVal::Seq(items.to_vec()).emit_flow(out);
            out.push('\n');
        }
        "block" => {
            out.push_str(":\n");
            YamlVal::Seq(items.to_vec()).emit_block(2, out);
        }
        _ => {
            out.push_str(":\n");
            for item in items {
                out.push_str("  - ");
                item.emit_flow(out);
                out.push('\n');
            }
        }
    }
}
