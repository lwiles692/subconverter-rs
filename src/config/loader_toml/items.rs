//! TOML value conversion and structured entry parsing helpers.

use toml::{Table, Value};

use crate::config::import::import_toml_items;
use crate::model::{
    BalanceStrategy, ProxyGroupConfig, ProxyGroupType, RegexMatchConfig, RulesetConfig,
};
use crate::utils::TriBool;

pub(crate) fn val_to_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Integer(n) => Some(n.to_string()),
        Value::Float(f) => Some(f.to_string()),
        Value::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(crate) fn set_str(t: &Table, key: &str, target: &mut String) {
    if let Some(s) = t.get(key).and_then(val_to_str) {
        *target = s;
    }
}

pub(crate) fn set_bool(t: &Table, key: &str, target: &mut bool) {
    if let Some(b) = t.get(key).and_then(Value::as_bool) {
        *target = b;
    }
}

pub(crate) fn set_tribool(t: &Table, key: &str, target: &mut TriBool) {
    if let Some(v) = t.get(key) {
        *target = match v.as_bool() {
            Some(b) => TriBool::from_bool(b),
            None => v.as_str().map(TriBool::parse).unwrap_or(TriBool::Undef),
        };
    }
}

pub(crate) fn set_num<T: std::str::FromStr>(t: &Table, key: &str, target: &mut T) {
    if let Some(s) = t.get(key).and_then(val_to_str) {
        if let Ok(v) = s.trim().parse::<T>() {
            *target = v;
        }
    }
}

pub(crate) fn get_str_vec(t: &Table, key: &str) -> Option<Vec<String>> {
    let arr = t.get(key)?.as_array()?;
    Some(arr.iter().filter_map(val_to_str).collect())
}

pub(crate) fn parse_regmatch(v: &Value) -> Option<RegexMatchConfig> {
    let t = v.as_table()?;
    if let Some(script) = t.get("script").and_then(Value::as_str) {
        return Some(RegexMatchConfig {
            script: script.to_string(),
            ..RegexMatchConfig::default()
        });
    }
    let m = t.get("match").and_then(Value::as_str)?;
    let r = t
        .get("emoji")
        .or_else(|| t.get("replace"))
        .and_then(Value::as_str)?;
    Some(RegexMatchConfig {
        match_pattern: m.to_string(),
        replace: r.to_string(),
        script: String::new(),
    })
}

pub(crate) fn parse_group(v: &Value) -> Option<ProxyGroupConfig> {
    let t = v.as_table()?;
    let name = t.get("name").and_then(Value::as_str)?.to_string();
    let group_type = ProxyGroupType::parse(t.get("type").and_then(Value::as_str)?);
    let mut cfg = ProxyGroupConfig {
        name,
        group_type,
        timeout: t.get("timeout").and_then(Value::as_integer).unwrap_or(5) as i32,
        proxies: get_str_vec(t, "rule").unwrap_or_default(),
        using_provider: get_str_vec(t, "use").unwrap_or_default(),
        ..ProxyGroupConfig::default()
    };
    if let Some(url) = t.get("url").and_then(Value::as_str) {
        cfg.url = url.to_string();
    }
    if let Some(iv) = t.get("interval").and_then(Value::as_integer) {
        cfg.interval = iv as i32;
    }
    if let Some(tol) = t.get("tolerance").and_then(Value::as_integer) {
        cfg.tolerance = tol as i32;
    }
    if let Some(strat) = t.get("strategy").and_then(Value::as_str) {
        cfg.strategy = BalanceStrategy::parse(strat);
    }
    set_tribool(t, "lazy", &mut cfg.lazy);
    set_tribool(t, "persistent", &mut cfg.persistent);
    set_tribool(t, "evaluate-before-use", &mut cfg.evaluate_before_use);
    if t.contains_key("disable-udp") {
        set_tribool(t, "disable-udp", &mut cfg.disable_udp);
    } else if t.contains_key("disable_udp") {
        set_tribool(t, "disable_udp", &mut cfg.disable_udp);
    }
    if cfg.proxies.is_empty() && cfg.using_provider.is_empty() {
        return None;
    }
    Some(cfg)
}

pub(crate) fn parse_ruleset(v: &Value) -> Option<RulesetConfig> {
    let t = v.as_table()?;
    let group = t.get("group").and_then(Value::as_str)?.to_string();
    let raw = t.get("ruleset").and_then(Value::as_str)?;
    let url = if raw.starts_with("[]") {
        raw.to_string()
    } else {
        let prefix = match t
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("surge-ruleset")
        {
            "quantumultx" => "quanx:",
            "clash-domain" => "clash-domain:",
            "clash-ipcidr" => "clash-ipcidr:",
            "clash-classic" => "clash-classic:",
            _ => "surge:",
        };
        format!("{prefix}{raw}")
    };
    let interval = t.get("interval").and_then(Value::as_integer).unwrap_or(86400) as i32;
    Some(RulesetConfig {
        group,
        url,
        interval,
    })
}

pub(crate) fn read_imported_array(root: &Table, key: &str, scope: bool) -> Vec<Value> {
    let mut arr = root
        .get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    import_toml_items(&mut arr, key, scope);
    arr
}

pub(crate) fn read_kv_entries(
    arr: Option<&Vec<Value>>,
    k_name: &str,
    v_name: &str,
) -> Vec<(String, String)> {
    let Some(items) = arr else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| {
            let t = v.as_table()?;
            let k = t.get(k_name).and_then(val_to_str)?;
            let val = t.get(v_name).and_then(val_to_str)?;
            Some((k, val))
        })
        .collect()
}
