//! User-Agent detection, target validation, query helpers, and header sanitization.

use std::collections::BTreeMap;

use crate::utils::regexp::{is_blacklisted_regex, reg_get_captures, reg_valid};
use crate::utils::urlencode::{parse_query_pairs, url_encode};
use crate::utils::TriBool;

/// Single User-Agent detection rule matching C++ `UAMatchList`.
struct UaProfile {
    head: &'static str,
    version_match: &'static str,
    version_target: &'static str,
    target: &'static str,
    clash_new_name: TriBool,
    surge_ver: i32,
}

const UA_MATCH_LIST: &[UaProfile] = &[
    UaProfile { head: "ClashForAndroid", version_match: r"/([0-9.]+)", version_target: "2.0", target: "clash", clash_new_name: TriBool::True, surge_ver: -1 },
    UaProfile { head: "ClashForAndroid", version_match: r"/([0-9.]+)R", version_target: "", target: "clashr", clash_new_name: TriBool::False, surge_ver: -1 },
    UaProfile { head: "ClashForAndroid", version_match: "", version_target: "", target: "clash", clash_new_name: TriBool::False, surge_ver: -1 },
    UaProfile { head: "ClashforWindows", version_match: r"/([0-9.]+)", version_target: "0.11", target: "clash", clash_new_name: TriBool::True, surge_ver: -1 },
    UaProfile { head: "ClashforWindows", version_match: "", version_target: "", target: "clash", clash_new_name: TriBool::False, surge_ver: -1 },
    UaProfile { head: "clash-verge", version_match: "", version_target: "", target: "clash", clash_new_name: TriBool::True, surge_ver: -1 },
    UaProfile { head: "ClashX Pro", version_match: "", version_target: "", target: "clash", clash_new_name: TriBool::True, surge_ver: -1 },
    UaProfile { head: "ClashX", version_match: r"/([0-9.]+)", version_target: "0.13", target: "clash", clash_new_name: TriBool::True, surge_ver: -1 },
    UaProfile { head: "Clash", version_match: "", version_target: "", target: "clash", clash_new_name: TriBool::True, surge_ver: -1 },
    UaProfile { head: "Kitsunebi", version_match: "", version_target: "", target: "v2ray", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Loon", version_match: "", version_target: "", target: "loon", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Pharos", version_match: "", version_target: "", target: "mixed", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Potatso", version_match: "", version_target: "", target: "mixed", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Quantumult%20X", version_match: "", version_target: "", target: "quanx", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Quantumult", version_match: "", version_target: "", target: "quan", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Qv2ray", version_match: "", version_target: "", target: "v2ray", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Shadowrocket", version_match: "", version_target: "", target: "mixed", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Surfboard", version_match: "", version_target: "", target: "surfboard", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "Surge", version_match: r"/([0-9.]+).*x86", version_target: "906", target: "surge", clash_new_name: TriBool::False, surge_ver: 4 },
    UaProfile { head: "Surge", version_match: r"/([0-9.]+).*x86", version_target: "368", target: "surge", clash_new_name: TriBool::False, surge_ver: 3 },
    UaProfile { head: "Surge", version_match: r"/([0-9.]+)", version_target: "1419", target: "surge", clash_new_name: TriBool::False, surge_ver: 4 },
    UaProfile { head: "Surge", version_match: r"/([0-9.]+)", version_target: "900", target: "surge", clash_new_name: TriBool::False, surge_ver: 3 },
    UaProfile { head: "Surge", version_match: "", version_target: "", target: "surge", clash_new_name: TriBool::False, surge_ver: 2 },
    UaProfile { head: "Trojan-Qt5", version_match: "", version_target: "", target: "trojan", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "V2rayU", version_match: "", version_target: "", target: "v2ray", clash_new_name: TriBool::Undef, surge_ver: -1 },
    UaProfile { head: "V2RayX", version_match: "", version_target: "", target: "v2ray", clash_new_name: TriBool::Undef, surge_ver: -1 },
];

/// Compares dotted numeric version strings (`src_ver >= target_ver`).
pub fn ver_greater_equal(src_ver: &str, target_ver: &str) -> bool {
    let mut src_it = src_ver.split('.').filter_map(|s| s.parse::<u64>().ok());
    let mut tgt_it = target_ver.split('.').filter_map(|s| s.parse::<u64>().ok());
    loop {
        match (src_it.next(), tgt_it.next()) {
            (Some(s), Some(t)) if s < t => return false,
            (Some(s), Some(t)) if s > t => return true,
            (Some(_), Some(_)) => continue,
            (Some(_), None) => return true,
            (None, Some(_)) => return false,
            (None, None) => return true,
        }
    }
}

/// Detects conversion `target`, Clash field naming, and Surge version from `User-Agent`.
pub fn match_user_agent(
    user_agent: &str,
    target: &mut String,
    clash_new_name: &mut TriBool,
    surge_ver: &mut i32,
) {
    if user_agent.is_empty() {
        return;
    }
    for profile in UA_MATCH_LIST {
        if !user_agent.starts_with(profile.head) {
            continue;
        }
        if !profile.version_match.is_empty() {
            let Some(caps) = reg_get_captures(user_agent, profile.version_match) else {
                continue;
            };
            let Some(version) = caps.get(1) else {
                continue;
            };
            if !profile.version_target.is_empty()
                && !ver_greater_equal(version, profile.version_target)
            {
                continue;
            }
        }
        *target = profile.target.to_string();
        *clash_new_name = profile.clash_new_name;
        if profile.surge_ver != -1 {
            *surge_ver = profile.surge_ver;
        }
        return;
    }
}

/// Returns `(is_supported, is_simple_subscription)` for a conversion target name.
pub fn classify_target(target: &str) -> (bool, bool) {
    match target {
        "ss" | "ssd" | "ssr" | "sssub" | "v2ray" | "trojan" | "mixed" => (true, true),
        "clash" | "clashr" | "surge" | "quan" | "quanx" | "loon" | "surfboard" | "mellow"
        | "singbox" => (true, false),
        _ => (false, false),
    }
}

/// Returns the first value matching `key` in a query pair list.
pub fn get_arg<'a>(args: &'a [(String, String)], key: &str) -> &'a str {
    args.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

/// Parses an HTTP raw query string once (preserving unencoded `=` in values).
pub fn query_pairs(raw_query: Option<&str>) -> Vec<(String, String)> {
    raw_query.map(parse_query_pairs).unwrap_or_default()
}

/// Returns `true` if `pattern` or any backtick-delimited segment hits the ReDoS blacklist.
pub fn has_blacklisted_regex(pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if is_blacklisted_regex(pattern) {
        return true;
    }
    pattern.split('`').any(is_blacklisted_regex)
}

/// Splits and validates backtick-delimited `include`/`exclude` remark patterns.
pub fn parse_remark_filters(arg: &str, fallback: Vec<String>) -> Vec<String> {
    if arg.is_empty() {
        return fallback;
    }
    if arg.contains('`') {
        let valid: Vec<String> = arg
            .split('`')
            .filter(|s| !s.is_empty() && reg_valid(s))
            .map(str::to_string)
            .collect();
        if valid.is_empty() {
            fallback
        } else {
            valid
        }
    } else if reg_valid(arg) {
        vec![arg.to_string()]
    } else {
        fallback
    }
}

/// Formats a CRLF- and quote-sanitized `Content-Disposition` attachment header value.
///
/// Strips CR, LF, NUL, double quotes, backslashes, and control characters from
/// the ASCII fallback name to eliminate HTTP response splitting and header injection.
pub fn format_content_disposition(filename: &str) -> String {
    let clean: String = filename
        .chars()
        .filter(|&c| !c.is_control() && c != '"' && c != '\\')
        .collect();
    format!(
        "attachment; filename=\"{clean}\"; filename*=utf-8''{}",
        url_encode(&clean)
    )
}

/// Converts request headers into a filtered `BTreeMap`, skipping hop/internal headers.
pub fn extract_request_headers(headers: &axum::http::HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let key = k.as_str();
        let lower = key.to_ascii_lowercase();
        if matches!(lower.as_str(), "host" | "accept" | "accept-encoding")
            || lower.starts_with("local_")
            || lower.starts_with("remote_")
        {
            continue;
        }
        if let Ok(val) = v.to_str() {
            out.insert(key.to_string(), val.to_string());
        }
    }
    out
}

/// Looks up a header value case-insensitively inside a `BTreeMap`.
pub fn get_header_icase<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> &'a str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}
