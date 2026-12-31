//! YAML scalar extraction and list/group/ruleset parsing helpers.

use yaml_rust2::Yaml;

use crate::config::import::{import_items, parse_regmatch_ini};
use crate::model::{ProxyGroupConfig, RegexMatchConfig};
use crate::utils::TriBool;

pub(crate) fn get<'a>(node: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    match node.as_hash()?.get(&Yaml::String(key.to_string())) {
        Some(v) if !v.is_badvalue() && !v.is_null() => Some(v),
        _ => None,
    }
}

pub(crate) fn yaml_to_string(v: &Yaml) -> Option<String> {
    match v {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(n) => Some(n.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(crate) fn set_str(node: &Yaml, key: &str, target: &mut String) {
    if let Some(v) = get(node, key).and_then(yaml_to_string) {
        *target = v;
    }
}

pub(crate) fn set_bool(node: &Yaml, key: &str, target: &mut bool) {
    if let Some(b) = get(node, key).and_then(Yaml::as_bool) {
        *target = b;
    }
}

pub(crate) fn set_tribool(node: &Yaml, key: &str, target: &mut TriBool) {
    if let Some(s) = get(node, key).and_then(yaml_to_string) {
        *target = TriBool::parse(&s);
    }
}

pub(crate) fn set_num<T: std::str::FromStr>(node: &Yaml, key: &str, target: &mut T) {
    if let Some(s) = get(node, key).and_then(yaml_to_string) {
        if let Ok(v) = s.trim().parse::<T>() {
            *target = v;
        }
    }
}

pub(crate) fn get_str_vec(node: &Yaml, key: &str) -> Option<Vec<String>> {
    let seq = get(node, key)?.as_vec()?;
    Some(seq.iter().filter_map(yaml_to_string).collect())
}

pub(crate) fn read_regex_list(node: &Yaml, delim: char, scope: bool) -> Vec<RegexMatchConfig> {
    let Some(seq) = node.as_vec() else {
        return Vec::new();
    };
    let mut lines = Vec::with_capacity(seq.len());
    for item in seq {
        if let Some(script) = get(item, "script").and_then(yaml_to_string) {
            lines.push(format!("!!script:{script}"));
        } else if let Some(url) = get(item, "import").and_then(yaml_to_string) {
            lines.push(format!("!!import:{url}"));
        } else if let (Some(m), Some(r)) = (
            get(item, "match").and_then(yaml_to_string),
            get(item, "replace")
                .or_else(|| get(item, "emoji"))
                .and_then(yaml_to_string),
        ) {
            lines.push(format!("{m}{delim}{r}"));
        }
    }
    import_items(&mut lines, scope);
    lines.iter().map(|l| parse_regmatch_ini(l, delim)).collect()
}

pub(crate) fn read_groups(node: &Yaml, scope: bool) -> Vec<ProxyGroupConfig> {
    let Some(seq) = node.as_vec() else {
        return Vec::new();
    };
    let mut lines = Vec::with_capacity(seq.len());
    for item in seq {
        if let Some(url) = get(item, "import").and_then(yaml_to_string) {
            lines.push(format!("!!import:{url}"));
            continue;
        }
        let (Some(name), Some(gtype)) = (
            get(item, "name").and_then(yaml_to_string),
            get(item, "type").and_then(yaml_to_string),
        ) else {
            continue;
        };
        let mut parts = vec![name, gtype.clone()];
        if let Some(rules) = get_str_vec(item, "rule") {
            parts.extend(rules);
        }
        let needs_min = if gtype == "ssid" { 4 } else { 3 };
        if parts.len() < needs_min {
            continue;
        }
        if !matches!(gtype.as_str(), "select" | "ssid" | "relay") {
            let url = get(item, "url")
                .and_then(yaml_to_string)
                .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
            let interval = get(item, "interval")
                .and_then(yaml_to_string)
                .unwrap_or_else(|| "300".into());
            let timeout = get(item, "timeout")
                .and_then(yaml_to_string)
                .unwrap_or_default();
            let tolerance = get(item, "tolerance")
                .and_then(yaml_to_string)
                .unwrap_or_default();
            parts.push(url);
            parts.push(format!("{interval},{timeout},{tolerance}"));
        }
        lines.push(parts.join("`"));
    }
    import_items(&mut lines, scope);
    lines
        .iter()
        .filter_map(|l| ProxyGroupConfig::from_ini(l))
        .collect()
}

pub(crate) fn read_rulesets(node: &Yaml, scope: bool) -> Vec<String> {
    let Some(seq) = node.as_vec() else {
        return Vec::new();
    };
    let mut lines = Vec::with_capacity(seq.len());
    for item in seq {
        if let Some(url) = get(item, "import").and_then(yaml_to_string) {
            lines.push(format!("!!import:{url}"));
            continue;
        }
        let group = get(item, "group")
            .and_then(yaml_to_string)
            .unwrap_or_default();
        if let Some(rs) = get(item, "ruleset").and_then(yaml_to_string) {
            let mut line = format!("{group},{rs}");
            if let Some(iv) = get(item, "interval").and_then(yaml_to_string) {
                line.push(',');
                line.push_str(&iv);
            }
            lines.push(line);
        } else if let Some(rule) = get(item, "rule").and_then(yaml_to_string) {
            lines.push(format!("{group},[]{rule}"));
        }
    }
    import_items(&mut lines, scope);
    lines
}

pub(crate) fn load_kv_seq(node: &Yaml, key_name: &str, val_name: &str) -> Vec<(String, String)> {
    let Some(seq) = node.as_vec() else {
        return Vec::new();
    };
    seq.iter()
        .filter_map(|item| {
            let k = get(item, key_name).and_then(yaml_to_string)?;
            let v = get(item, val_name).and_then(yaml_to_string)?;
            Some((k, v))
        })
        .collect()
}
