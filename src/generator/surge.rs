//! Surge (v2/v3/v4) and Surfboard (`surge_ver = -3`) exporter mirroring `proxyToSurge()`.
//!
//! Direct-saves standard Surge configuration sections, seeds `[Proxy]` with
//! `DIRECT = direct`, emits protocol-specific lines via [`crate::generator::surge_nodes`],
//! builds `[Proxy Group]` entries while preserving trailing `icon-url` metadata,
//! and delegates rule generation to [`ruleset_to_surge`].

use std::collections::HashSet;

use crate::generator::matcher::{process_remark, resolve_group_members};
use crate::generator::ruleconvert::ruleset_to_surge;
use crate::generator::surge_nodes::{format_surge_node, tribool_str};
use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyGroupConfig, ProxyGroupType, RulesetContent};
use crate::utils::ini_reader::{IniReader, NONAME_KEY};
use crate::utils::string::join;

const DIRECT_SAVE_SECTIONS: &[&str] = &[
    "General",
    "Replica",
    "Rule",
    "MITM",
    "Script",
    "Host",
    "URL Rewrite",
    "Header Rewrite",
];

/// Exports `nodes`, `extra_proxy_group`, and `ruleset_content` into a Surge or
/// Surfboard configuration document (or raw node list when `ext.nodelist` is set).
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::{surge::proxy_to_surge, ExtraSettings};
/// use subconverter_rs::model::{Proxy, ProxyType};
///
/// let mut nodes = vec![Proxy {
///     proxy_type: ProxyType::Shadowsocks,
///     remark: "HK-01".into(),
///     hostname: "example.com".into(),
///     port: 8388,
///     encrypt_method: "aes-256-gcm".into(),
///     password: "secret".into(),
///     ..Proxy::default()
/// }];
/// let mut ext = ExtraSettings::default();
/// ext.nodelist = true;
/// let out = proxy_to_surge(&mut nodes, "", &[], &[], 4, &ext);
/// assert!(out.contains("HK-01 = ss, example.com, 8388"));
/// ```
pub fn proxy_to_surge(
    nodes: &mut [Proxy],
    base_conf: &str,
    ruleset_content: &[RulesetContent],
    extra_proxy_group: &[ProxyGroupConfig],
    surge_ver: i32,
    ext: &ExtraSettings,
) -> String {
    let mut ini = IniReader::new();
    ini.store_any_line = true;
    for sec in DIRECT_SAVE_SECTIONS {
        ini.add_direct_save_section(sec);
    }
    if ini.parse(base_conf).is_err() && !ext.nodelist {
        return String::new();
    }

    ini.clear_section("Proxy");
    ini.set("Proxy", NONAME_KEY, "DIRECT = direct");

    let mut remarks_seen = HashSet::new();
    let mut nodelist = Vec::with_capacity(nodes.len());
    let mut output_nodelist = String::new();
    let mut local_port: u16 = 1080;

    for node in nodes.iter_mut() {
        if ext.append_proxy_type {
            node.remark = format!("[{}] {}", node.proxy_type.as_name(), node.remark);
        }
        process_remark(&mut node.remark, &mut remarks_seen, true);

        let Some(proxy) = format_surge_node(node, surge_ver, ext, &mut ini, &mut local_port) else {
            continue;
        };

        let line = format!("{} = {proxy}", node.remark);
        if ext.nodelist {
            output_nodelist.push_str(&line);
            output_nodelist.push('\n');
        } else {
            ini.set("Proxy", NONAME_KEY, &line);
            nodelist.push(node.clone());
        }
    }

    if ext.nodelist {
        return output_nodelist;
    }

    let original_groups = ini.get_items("Proxy Group");
    ini.clear_section("Proxy Group");
    emit_surge_groups(
        &mut ini,
        extra_proxy_group,
        &nodelist,
        &original_groups,
        surge_ver,
    );

    if ext.enable_rule_generator {
        ruleset_to_surge(
            &mut ini,
            ruleset_content,
            surge_ver,
            ext.overwrite_original_rules,
            &ext.managed_config_prefix,
            ext.max_allowed_rules,
        );
    }
    ini.to_ini_string()
}

fn emit_surge_groups(
    ini: &mut IniReader,
    groups: &[ProxyGroupConfig],
    nodelist: &[Proxy],
    original_groups: &[(String, String)],
    surge_ver: i32,
) {
    for group in groups {
        match group.group_type {
            ProxyGroupType::Select
            | ProxyGroupType::Smart
            | ProxyGroupType::URLTest
            | ProxyGroupType::Fallback => {}
            ProxyGroupType::LoadBalance if surge_ver >= 1 || surge_ver == -3 => {}
            ProxyGroupType::SSID => {
                emit_ssid_group(ini, group);
                continue;
            }
            _ => continue,
        }

        let mut filtered = resolve_group_members(group, nodelist, true);
        if filtered.is_empty() {
            filtered.push("DIRECT".to_string());
        }
        if filtered.len() == 1 && is_builtin_single_policy(&filtered[0]) {
            let lower = filtered[0].to_ascii_lowercase();
            ini.set("Proxy", NONAME_KEY, &format!("{} = {lower}", group.name));
            continue;
        }

        let mut line = format!("{},{}", group.group_type.as_str(), join(&filtered, ","));
        if matches!(
            group.group_type,
            ProxyGroupType::URLTest
                | ProxyGroupType::Fallback
                | ProxyGroupType::LoadBalance
                | ProxyGroupType::Smart
        ) {
            append_group_probe_opts(&mut line, group);
        }
        if let Some(icon) = find_trailing_icon(original_groups, &group.name) {
            line.push(',');
            line.push_str(&icon);
        }
        ini.set("Proxy Group", NONAME_KEY, &format!("{} = {line}", group.name));
    }
}

fn emit_ssid_group(ini: &mut IniReader, group: &ProxyGroupConfig) {
    let Some((first, rest)) = group.proxies.split_first() else {
        return;
    };
    let mut line = format!("{},default={first}", group.group_type.as_str());
    if !rest.is_empty() {
        line.push(',');
        line.push_str(&join(rest, ","));
    }
    ini.set("Proxy Group", NONAME_KEY, &format!("{} = {line}", group.name));
}

fn is_builtin_single_policy(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "direct" | "reject" | "reject-tinygif"
    )
}

fn append_group_probe_opts(out: &mut String, group: &ProxyGroupConfig) {
    out.push_str(&format!(",url={},interval={}", group.url, group.interval));
    if group.tolerance > 0 {
        out.push_str(&format!(",tolerance={}", group.tolerance));
    }
    if group.timeout > 0 {
        out.push_str(&format!(",timeout={}", group.timeout));
    }
    if !group.persistent.is_undef() {
        out.push_str(",persistent=");
        out.push_str(tribool_str(group.persistent));
    }
    if !group.evaluate_before_use.is_undef() {
        out.push_str(",evaluate-before-use=");
        out.push_str(tribool_str(group.evaluate_before_use));
    }
}

fn find_trailing_icon(original_groups: &[(String, String)], name: &str) -> Option<String> {
    let (_, val) = original_groups.iter().find(|(k, _)| k.trim() == name)?;
    let mut parts = val.split(',');
    let _first = parts.next()?;
    let last = parts.next_back()?.trim();
    last.starts_with("icon-url").then(|| last.to_string())
}
