//! Subscription traffic and expiry info parser mirroring `src/parser/infoparser.cpp`.
//!
//! Uses `chrono` instead of thread-unsafe `localtime()` (also avoiding Y2038
//! truncation), guards percentage division against `0%`/`100%` and NaN/inf
//! float-to-integer casts, and slices `ssd://` prefixes safely.

use chrono::{Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde_json::Value;

use crate::model::{Proxy, RegexMatchConfig};
use crate::parser::uri_common::json_str;
use crate::utils::base64::url_safe_base64_decode;
use crate::utils::regexp::{reg_match, reg_replace};
use crate::utils::string::{to_f64, to_u32};
use crate::utils::urlencode::get_url_arg;

const STREAM_UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB", "PB", "EB"];

/// Converts a finite non-negative float to `u64`, saturating on overflow.
fn finite_to_u64(val: f64) -> u64 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    if val >= u64::MAX as f64 {
        return u64::MAX;
    }
    val as u64
}

fn stream_to_u64(stream: &str) -> u64 {
    let trimmed = stream.trim();
    if trimmed.is_empty() {
        return 0;
    }
    for (idx, unit) in STREAM_UNITS.iter().enumerate().rev() {
        if let Some(num) = trimmed.strip_suffix(unit) {
            let scaled = to_f64(num, 0.0) * 1024_f64.powi(idx as i32);
            return finite_to_u64(scaled);
        }
    }
    finite_to_u64(to_f64(trimmed, 0.0))
}

fn percent_to_ratio(percent: &str) -> Option<f64> {
    let num = percent.trim().strip_suffix('%')?;
    let val = num.trim().parse::<f64>().ok()?;
    if val.is_finite() {
        Some(val / 100.0)
    } else {
        None
    }
}

fn date_string_to_timestamp(date: &str) -> i64 {
    let trimmed = date.trim();
    if trimmed.is_empty() {
        return 0;
    }
    if let Some(rem) = trimmed.strip_prefix("left=") {
        let secs = rem
            .strip_suffix('d')
            .map(|days| finite_to_u64(to_f64(days, 0.0) * 86_400.0) as i64)
            .unwrap_or(0);
        return Utc::now().timestamp().saturating_add(secs);
    }

    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6 {
        return 0;
    }
    let year = parts[0].trim().parse::<i32>().unwrap_or(1900);
    let month = to_u32(parts[1], 1);
    let day = to_u32(parts[2], 1);
    let hour = to_u32(parts[3], 0);
    let min = to_u32(parts[4], 0);
    let sec = to_u32(parts[5], 0);

    let (Some(nd), Some(nt)) = (
        NaiveDate::from_ymd_opt(year, month, day),
        NaiveTime::from_hms_opt(hour, min, sec),
    ) else {
        return 0;
    };
    let ndt = NaiveDateTime::new(nd, nt);
    Local
        .from_local_datetime(&ndt)
        .earliest()
        .map(|dt| dt.timestamp())
        .unwrap_or_else(|| ndt.and_utc().timestamp())
}

fn first_rule_match(remark: &str, rules: &[RegexMatchConfig]) -> Option<String> {
    for rule in rules {
        if !reg_match(remark, &rule.match_pattern) {
            continue;
        }
        let replaced = reg_replace(remark, &rule.match_pattern, &rule.replace, true, true);
        if replaced != remark {
            return Some(replaced);
        }
    }
    None
}

fn int_to_stream(stream: u64) -> String {
    const UNITS: [char; 6] = [' ', 'K', 'M', 'G', 'T', 'P'];
    let mut val = stream as f64;
    let mut level = 0usize;
    while val > 1024.0 && level < UNITS.len() - 1 {
        level += 1;
        val /= 1024.0;
    }
    format!("{val:.2} {}B", UNITS[level])
}

/// Extracts the `Subscription-UserInfo` header value case-insensitively.
///
/// # Example
///
/// ```
/// use subconverter_rs::parser::info::get_sub_info_from_header;
///
/// let hdr = "Content-Type: text/plain\r\nsubscription-userinfo: upload=1; download=2; total=10;\r\n";
/// assert_eq!(
///     get_sub_info_from_header(hdr),
///     "upload=1; download=2; total=10;"
/// );
/// ```
pub fn get_sub_info_from_header(header: &str) -> String {
    for line in header.lines() {
        let trimmed = line.trim_end_matches('\r');
        let Some((name, value)) = trimmed.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("subscription-userinfo") {
            let val = value.trim();
            if !val.is_empty() {
                return val.to_string();
            }
        }
    }
    String::new()
}

/// Extracts traffic usage and expiry info from proxy remarks using regex rules.
pub fn get_sub_info_from_nodes(
    nodes: &[Proxy],
    stream_rules: &[RegexMatchConfig],
    time_rules: &[RegexMatchConfig],
) -> String {
    let mut stream_info = String::new();
    let mut time_info = String::new();

    for node in nodes {
        if stream_info.is_empty() {
            if let Some(m) = first_rule_match(&node.remark, stream_rules) {
                stream_info = m;
            }
        }
        if time_info.is_empty() {
            if let Some(m) = first_rule_match(&node.remark, time_rules) {
                time_info = m;
            }
        }
        if !stream_info.is_empty() && !time_info.is_empty() {
            break;
        }
    }

    if stream_info.is_empty() && time_info.is_empty() {
        return String::new();
    }

    let total_str = get_url_arg(&stream_info, "total");
    let left_str = get_url_arg(&stream_info, "left");
    let used_str = get_url_arg(&stream_info, "used");
    let (used, total) = compute_usage(&total_str, &left_str, &used_str);

    let mut result = format!("upload=0; download={used}; total={total};");
    let expire = date_string_to_timestamp(&time_info);
    if expire != 0 {
        result.push_str(&format!(" expire={expire};"));
    }
    result
}

fn compute_usage(total_str: &str, left_str: &str, used_str: &str) -> (u64, u64) {
    if total_str.contains('%') {
        let Some(ratio) = percent_to_ratio(total_str) else {
            return (0, 0);
        };
        if !used_str.is_empty() {
            let used = stream_to_u64(used_str);
            let denom = 1.0 - ratio;
            let total = if denom > 1e-12 {
                finite_to_u64((used as f64) / denom)
            } else {
                0
            };
            return (used, total);
        }
        if !left_str.is_empty() {
            let left = stream_to_u64(left_str);
            let total = if ratio > 1e-12 {
                finite_to_u64((left as f64) / ratio)
            } else {
                0
            };
            let clamped_left = if left > total { 0 } else { left };
            return (total.saturating_sub(clamped_left), total);
        }
        return (0, 0);
    }

    let total = stream_to_u64(total_str);
    if !used_str.is_empty() {
        (stream_to_u64(used_str), total)
    } else if !left_str.is_empty() {
        let left = stream_to_u64(left_str);
        let clamped_left = if left > total { 0 } else { left };
        (total.saturating_sub(clamped_left), total)
    } else {
        (0, total)
    }
}

/// Extracts traffic usage and expiry info from an `ssd://` subscription payload.
pub fn get_sub_info_from_ssd(sub: &str) -> String {
    let Some(raw) = sub.strip_prefix("ssd://") else {
        return String::new();
    };
    let decoded = url_safe_base64_decode(raw);
    let Ok(val @ Value::Object(_)) = serde_json::from_str::<Value>(&decoded) else {
        return String::new();
    };
    let used_str = json_str(&val, "traffic_used");
    let total_str = json_str(&val, "traffic_total");
    if used_str.is_empty() || total_str.is_empty() {
        return String::new();
    }
    let gib = 1024_f64.powi(3);
    let used = finite_to_u64(to_f64(&used_str, 0.0) * gib);
    let total = finite_to_u64(to_f64(&total_str, 0.0) * gib);
    let mut result = format!("upload=0; download={used}; total={total};");

    let expire_str = json_str(&val, "expiry");
    let normalized = reg_replace(&expire_str, r"(\d+)-(\d+)-(\d+) (.*)", "$1:$2:$3:$4", true, true);
    let expire = date_string_to_timestamp(&normalized);
    if expire != 0 {
        result.push_str(&format!(" expire={expire};"));
    }
    result
}

/// Formats a `Subscription-UserInfo` header string into a human-readable log message.
pub fn sub_info_to_message(sub_info: &str) -> String {
    let normalized = sub_info.replace("; ", "&").replace(';', "&");
    let upload = get_url_arg(&normalized, "upload").trim().parse::<u64>().unwrap_or(0);
    let download = get_url_arg(&normalized, "download").trim().parse::<u64>().unwrap_or(0);
    let tot = get_url_arg(&normalized, "total").trim().parse::<u64>().unwrap_or(0);
    let expiry = get_url_arg(&normalized, "expire").trim().parse::<i64>().unwrap_or(0);

    let used = upload.saturating_add(download);
    let used_str = if used != 0 {
        int_to_stream(used)
    } else {
        "N/A".to_string()
    };
    let total_str = if tot != 0 {
        int_to_stream(tot)
    } else {
        "N/A".to_string()
    };
    let expiry_str = if expiry != 0 {
        Local
            .timestamp_opt(expiry, 0)
            .single()
            .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| "N/A".to_string())
    } else {
        "N/A".to_string()
    };

    if used_str == "N/A" && total_str == "N/A" && expiry_str == "N/A" {
        "Not Available".to_string()
    } else {
        format!("Stream Used: {used_str} Stream Total: {total_str} Expiry Time: {expiry_str}")
    }
}
