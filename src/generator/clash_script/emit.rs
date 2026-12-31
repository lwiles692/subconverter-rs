//! Provider map assembly, YAML emission, and Python script rendering for `clash_script`.

use std::collections::HashMap;
use std::fmt::Write;

use super::{build_clash_providers, escape_python_str, ClashProviderEntry, GroupMeta};
use crate::generator::clash_nodes::{yaml_key, yaml_quote_always, YamlVal};
use crate::generator::ExtraSettings;
use crate::model::{RulesetContent, RulesetType};
use crate::utils::base64::url_safe_base64_encode;

/// Appends `rule-providers:` and either `script.code` or `rules:`/`Rule:` into `out`.
pub(crate) fn emit_providers_section(
    ruleset_content: &[RulesetContent],
    existing_rules: &[String],
    ext: &ExtraSettings,
    out: &mut String,
) {
    let built = build_clash_providers(
        ruleset_content,
        &ext.managed_config_prefix,
        ext.clash_script,
        ext.overwrite_original_rules,
        ext.clash_classical_ruleset,
        existing_rules,
    );
    if !built.providers.is_empty() {
        out.push_str("rule-providers:\n");
        for (name, entry) in &built.providers {
            let mut fields = vec![
                ("type".to_string(), YamlVal::Str("http".to_string())),
                ("behavior".to_string(), YamlVal::Str(entry.behavior.to_string())),
                ("url".to_string(), YamlVal::Str(entry.url.clone())),
                ("path".to_string(), YamlVal::Str(entry.path.clone())),
            ];
            if entry.interval != 0 {
                fields.push(("interval".to_string(), YamlVal::Int(i64::from(entry.interval))));
            }
            out.push_str("  ");
            out.push_str(&yaml_key(name));
            out.push_str(":\n");
            YamlVal::Map(fields).emit_block(4, out);
        }
    }
    if let Some(code) = built.script_code {
        out.push_str("script:\n  code: ");
        out.push_str(&yaml_quote_always(&code));
        out.push('\n');
        return;
    }
    let rules_key = if ext.clash_new_field_name { "rules" } else { "Rule" };
    out.push_str(rules_key);
    out.push_str(":\n");
    for rule in built.rules {
        out.push_str("  - ");
        out.push_str(&rule);
        out.push('\n');
    }
}

pub(super) fn build_provider_entries(
    groups: &[GroupMeta],
    remote_path_prefix: &str,
) -> Vec<(String, ClashProviderEntry)> {
    let mut entries = Vec::new();
    let mut seen_keys = HashMap::<String, usize>::new();
    for meta in groups {
        let hash = fnv1a_64(&meta.url);
        let direct_url = meta.url.strip_prefix('*');
        if meta.has_domain {
            let mut key = meta.name.clone();
            if meta.rule_type != RulesetType::ClashDomain {
                key.push_str(" (Domain)");
            }
            let url = resolve_provider_url(direct_url, remote_path_prefix, 3, &meta.url);
            push_provider(
                &mut entries,
                &mut seen_keys,
                key,
                "domain",
                url,
                format!("./providers/{hash}_domain.yaml"),
                meta.interval,
            );
        }
        if meta.has_ipcidr {
            let mut key = meta.name.clone();
            if meta.rule_type != RulesetType::ClashIpCidr {
                key.push_str(" (IP-CIDR)");
            }
            let url = resolve_provider_url(direct_url, remote_path_prefix, 4, &meta.url);
            push_provider(
                &mut entries,
                &mut seen_keys,
                key,
                "ipcidr",
                url,
                format!("./providers/{hash}_ipcidr.yaml"),
                meta.interval,
            );
        }
        if !meta.has_domain && !meta.has_ipcidr {
            let url = resolve_provider_url(direct_url, remote_path_prefix, 6, &meta.url);
            push_provider(
                &mut entries,
                &mut seen_keys,
                meta.name.clone(),
                "classical",
                url,
                format!("./providers/{hash}.yaml"),
                meta.interval,
            );
        }
    }
    entries
}

fn resolve_provider_url(direct: Option<&str>, prefix: &str, kind: u8, raw_url: &str) -> String {
    match direct {
        Some(url) => url.to_string(),
        None => format!("{prefix}/getruleset?type={kind}&url={}", url_safe_base64_encode(raw_url)),
    }
}

fn push_provider(
    entries: &mut Vec<(String, ClashProviderEntry)>,
    seen: &mut HashMap<String, usize>,
    key: String,
    behavior: &'static str,
    url: String,
    path: String,
    interval: i32,
) {
    let count = seen.entry(key.clone()).or_insert(0);
    let final_key = if *count == 0 {
        key
    } else {
        format!("{key} {}", *count + 1)
    };
    *count += 1;
    entries.push((
        final_key,
        ClashProviderEntry {
            behavior,
            url,
            path,
            interval,
        },
    ));
}

pub(super) fn emit_python_script(
    groups: &[GroupMeta],
    geoips: &[(String, String)],
    match_group: &str,
) -> String {
    let mut out = String::with_capacity(256 + groups.len() * 160);
    out.push_str("def main(ctx, md):\n  host = md[\"host\"]\n");
    for meta in groups {
        emit_group_python(meta, &mut out);
    }
    let esc_match = escape_python_str(match_group);
    if !geoips.is_empty() {
        let pairs: Vec<String> = geoips
            .iter()
            .map(|(code, grp)| {
                format!(
                    "\"{}\": \"{}\"",
                    escape_python_str(code),
                    escape_python_str(grp)
                )
            })
            .collect();
        let _ = write!(
            &mut out,
            "\n  geoips = {{ {} }}\n  ip = md[\"dst_ip\"]\n  if ip == \"\":\n    ip = ctx.resolve_ip(host)\n    if ip == \"\":\n      ctx.log('[Script] dns lookup error use {esc_match}')\n      return \"{esc_match}\"\n  for key in geoips:\n    if ctx.geoip(ip) == key:\n      return geoips[key]\n",
            pairs.join(",")
        );
    } else {
        out.push('\n');
    }
    let _ = write!(&mut out, "  return \"{esc_match}\"");
    out
}

fn emit_group_python(meta: &GroupMeta, out: &mut String) {
    let esc_group = escape_python_str(&meta.group);
    let esc_name = escape_python_str(&meta.name);
    let is_original = matches!(
        meta.rule_type,
        RulesetType::ClashDomain | RulesetType::ClashIpCidr
    );
    if (!meta.has_domain && !meta.has_ipcidr) || is_original {
        let _ = write!(
            out,
            "  if ctx.rule_providers[\"{esc_name}\"].match(md):\n    ctx.log('[Script] matched {esc_group} rule')\n    return \"{esc_group}\"\n"
        );
        return;
    }
    if meta.has_domain {
        let _ = write!(
            out,
            "  if ctx.rule_providers[\"{esc_name}_domain\"].match(md):\n    ctx.log('[Script] matched {esc_group} DOMAIN rule')\n    return \"{esc_group}\"\n"
        );
    }
    if !meta.keywords.is_empty() {
        let kws: Vec<String> = meta
            .keywords
            .iter()
            .map(|k| format!("\"{}\"", escape_python_str(k)))
            .collect();
        let _ = write!(
            out,
            "  keywords = [{}]\n  for keyword in keywords:\n    if keyword in host:\n      ctx.log('[Script] matched {esc_group} DOMAIN-KEYWORD rule')\n      return \"{esc_group}\"\n",
            kws.join(",")
        );
    }
    if meta.has_ipcidr {
        let _ = write!(
            out,
            "  if ctx.rule_providers[\"{esc_name}_ipcidr\"].match(md):\n    ctx.log('[Script] matched {esc_group} IP rule')\n    return \"{esc_group}\"\n"
        );
    }
}

fn fnv1a_64(input: &str) -> u64 {
    let mut hash = 14_695_981_039_346_656_037u64;
    for &byte in input.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}
