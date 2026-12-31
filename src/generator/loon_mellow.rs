//! Loon and Mellow exporters mirroring `proxyToLoon()` and `proxyToMellow()`.
//!
//! Fixes C++ issues:
//! - Loon: deduplicates remarks even when `ext.nodelist` is `true`, and falls
//!   back to per-node `udp`/`tcp_fast_open` flags when global overrides are unset.
//! - Mellow: reads node fields directly from `&Proxy` instead of uninitialized
//!   empty local variables (`username`, `password`, `method`, `id`, etc.).

mod loon_nodes;
mod mellow;

use std::collections::HashSet;

use crate::generator::matcher::{process_remark, resolve_group_members};
use crate::generator::quan_quanx::extract_trailing_option;
use crate::generator::ruleconvert::ruleset_to_surge;
use crate::generator::ExtraSettings;
use crate::model::{BalanceStrategy, Proxy, ProxyGroupConfig, ProxyGroupType, RulesetContent};
use crate::utils::ini_reader::{IniReader, NONAME_KEY};
use crate::utils::string::join;

/// Exports `nodes`, `extra_proxy_group`, and `ruleset_content` into Loon INI
/// format (or raw `remark = proxy` lines when `ext.nodelist` is `true`).
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::{loon_mellow::proxy_to_loon, ExtraSettings};
/// use subconverter_rs::model::{Proxy, ProxyType};
/// use subconverter_rs::utils::TriBool;
///
/// let mut nodes = vec![Proxy {
///     proxy_type: ProxyType::Shadowsocks,
///     remark: "HK".into(),
///     hostname: "hk.example.com".into(),
///     port: 443,
///     encrypt_method: "aes-128-gcm".into(),
///     password: "pass".into(),
///     udp: TriBool::True,
///     ..Proxy::default()
/// }];
/// let mut ext = ExtraSettings::default();
/// ext.nodelist = true;
/// let out = proxy_to_loon(&mut nodes, "", &[], &[], &ext);
/// assert!(out.contains("HK = Shadowsocks,hk.example.com,443,aes-128-gcm,\"pass\",udp=true"));
/// ```
pub fn proxy_to_loon(
    nodes: &mut [Proxy],
    base_conf: &str,
    ruleset_content: &[RulesetContent],
    extra_proxy_group: &[ProxyGroupConfig],
    ext: &ExtraSettings,
) -> String {
    let mut ini = IniReader::new();
    ini.store_any_line = true;
    ini.add_direct_save_section("Plugin");
    if ini.parse(base_conf).is_err() && !ext.nodelist {
        return String::new();
    }

    ini.clear_section("Proxy");
    let mut remarks_seen = HashSet::new();
    let mut nodelist = Vec::with_capacity(nodes.len());
    let mut output_nodelist = String::new();

    for node in nodes.iter_mut() {
        if ext.append_proxy_type {
            node.remark = format!("[{}] {}", node.proxy_type.as_name(), node.remark);
        }
        // Dedup remarks in both full and nodelist modes.
        process_remark(&mut node.remark, &mut remarks_seen, true);

        let Some(proxy) = loon_nodes::format_loon_node(node, ext) else {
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
    emit_loon_groups(&mut ini, extra_proxy_group, &nodelist, &original_groups);

    if ext.enable_rule_generator {
        ruleset_to_surge(
            &mut ini,
            ruleset_content,
            -4,
            ext.overwrite_original_rules,
            &ext.managed_config_prefix,
            ext.max_allowed_rules,
        );
    }
    ini.to_ini_string()
}

/// Exports `nodes`, `extra_proxy_group`, and `ruleset_content` into Mellow INI format.
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::{loon_mellow::proxy_to_mellow, ExtraSettings};
/// use subconverter_rs::model::{Proxy, ProxyType};
///
/// let mut nodes = vec![Proxy {
///     proxy_type: ProxyType::SOCKS5,
///     remark: "SocksNode".into(),
///     hostname: "127.0.0.1".into(),
///     port: 1080,
///     username: "u".into(),
///     password: "p".into(),
///     ..Proxy::default()
/// }];
/// let out = proxy_to_mellow(&mut nodes, "[Endpoint]\n", &[], &[], &ExtraSettings::default());
/// assert!(out.contains("address=127.0.0.1, port=1080, user=u, pass=p"));
/// ```
pub fn proxy_to_mellow(
    nodes: &mut [Proxy],
    base_conf: &str,
    ruleset_content: &[RulesetContent],
    extra_proxy_group: &[ProxyGroupConfig],
    ext: &ExtraSettings,
) -> String {
    mellow::proxy_to_mellow_impl(nodes, base_conf, ruleset_content, extra_proxy_group, ext)
}

fn emit_loon_groups(
    ini: &mut IniReader,
    groups: &[ProxyGroupConfig],
    nodelist: &[Proxy],
    original_groups: &[(String, String)],
) {
    for group in groups {
        match group.group_type {
            ProxyGroupType::Select
            | ProxyGroupType::LoadBalance
            | ProxyGroupType::URLTest
            | ProxyGroupType::Fallback => {}
            ProxyGroupType::SSID if group.proxies.len() >= 2 => {
                let line = format!(
                    "{},default={},{}",
                    group.group_type.as_str(),
                    group.proxies[0],
                    join(&group.proxies[1..], ",")
                );
                ini.set("Proxy Group", NONAME_KEY, &format!("{} = {line}", group.name));
                continue;
            }
            _ => continue,
        }

        let mut filtered = resolve_group_members(group, nodelist, true);
        if filtered.is_empty() {
            filtered.push("DIRECT".to_string());
        }
        if let Some((_, val)) = original_groups.iter().find(|(k, _)| k.trim() == group.name) {
            if let Some(img) = extract_trailing_option(val, "img-url") {
                filtered.push(img);
            }
        }

        let mut line = format!("{},{}", group.group_type.as_str(), join(&filtered, ","));
        if group.group_type != ProxyGroupType::Select {
            append_loon_probe_opts(&mut line, group);
        }
        ini.set("Proxy Group", NONAME_KEY, &format!("{} = {line}", group.name));
    }
}

fn append_loon_probe_opts(line: &mut String, group: &ProxyGroupConfig) {
    line.push_str(&format!(",url={},interval={}", group.url, group.interval));
    match group.group_type {
        ProxyGroupType::LoadBalance => {
            let algo = if group.strategy == BalanceStrategy::RoundRobin {
                "round-robin"
            } else {
                "pcc"
            };
            line.push_str(",algorithm=");
            line.push_str(algo);
            if group.timeout > 0 {
                line.push_str(&format!(",max-timeout={}", group.timeout));
            }
        }
        ProxyGroupType::URLTest if group.tolerance > 0 => {
            line.push_str(&format!(",tolerance={}", group.tolerance));
        }
        ProxyGroupType::Fallback => {
            line.push_str(&format!(",max-timeout={}", group.timeout));
        }
        _ => {}
    }
}
