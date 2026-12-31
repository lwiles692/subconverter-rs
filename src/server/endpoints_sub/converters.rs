//! Profile loader (`/getprofile`) and constant-time token helper.

use axum::http::{HeaderMap, StatusCode};

use crate::server::endpoints_sub::ua_and_params::get_arg;
use crate::server::endpoints_sub::{subconverter_inner, SubOutput};
use crate::server::SharedState;
use crate::utils::base64::base64_encode;
use crate::utils::file::{file_exist, file_get};
use crate::utils::ini_reader::IniReader;
use crate::utils::urlencode::join_arguments;

/// Constant-time string equality check for API and profile tokens.
pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn merge_key_values(items: &[(String, String)], key: &str, delim: char) -> String {
    let mut merged = String::new();
    for (k, v) in items {
        if k == key && !v.is_empty() {
            if !merged.is_empty() {
                merged.push(delim);
            }
            merged.push_str(v);
        }
    }
    merged
}

fn upsert_arg(args: &mut Vec<(String, String)>, key: &str, value: String) {
    if value.is_empty() {
        return;
    }
    args.retain(|(k, _)| k != key);
    args.push((key.to_string(), value));
}

fn append_secondary_urls(profiles: &[&str], all_urls: &mut String) {
    for secondary in profiles {
        if !file_exist(secondary, true) {
            tracing::warn!(profile = *secondary, "ignoring missing or out-of-scope secondary profile");
            continue;
        }
        let sec_content = file_get(secondary, true);
        let mut sec_ini = IniReader::new();
        if sec_ini.parse(&sec_content).is_err() || !sec_ini.section_exist("Profile") {
            continue;
        }
        let sec_url = merge_key_values(&sec_ini.get_items("Profile"), "url", '|');
        if sec_url.is_empty() {
            continue;
        }
        if !all_urls.is_empty() {
            all_urls.push('|');
        }
        all_urls.push_str(&sec_url);
    }
}

/// Evaluates `/getprofile` with pre-auth oracle protection and secondary-profile scoping.
pub async fn getprofile_internal(
    state: SharedState,
    args: &[(String, String)],
    req_headers: &HeaderMap,
) -> SubOutput {
    let settings = state.read().await.settings.clone();
    let name = get_arg(args, "name");
    let token = get_arg(args, "token");
    let profiles: Vec<&str> = name.split('|').filter(|s| !s.is_empty()).collect();
    if token.is_empty() || profiles.is_empty() {
        return SubOutput::text(StatusCode::FORBIDDEN, "Forbidden");
    }
    let has_master = !settings.access_token.is_empty() && ct_eq(token, &settings.access_token);
    if !has_master && profiles.len() > 1 {
        return SubOutput::text(StatusCode::FORBIDDEN, "Forbidden");
    }
    let first = profiles[0];
    if !file_exist(first, true) {
        return if has_master {
            SubOutput::text(StatusCode::NOT_FOUND, "Profile not found")
        } else {
            // Never leak file existence before token authorization succeeds.
            SubOutput::text(StatusCode::FORBIDDEN, "Forbidden")
        };
    }
    let profile_content = file_get(first, true);
    let mut ini = IniReader::new();
    if ini.parse(&profile_content).is_err() || !ini.section_exist("Profile") {
        return if has_master {
            SubOutput::text(StatusCode::INTERNAL_SERVER_ERROR, "Broken profile!")
        } else {
            SubOutput::text(StatusCode::FORBIDDEN, "Forbidden")
        };
    }
    let mut contents = ini.get_items("Profile");
    if contents.is_empty() {
        return if has_master {
            SubOutput::text(StatusCode::INTERNAL_SERVER_ERROR, "Broken profile!")
        } else {
            SubOutput::text(StatusCode::FORBIDDEN, "Forbidden")
        };
    }
    if !has_master {
        let profile_tok = get_arg(&contents, "profile_token");
        if profile_tok.is_empty() || !ct_eq(token, profile_tok) {
            return SubOutput::text(StatusCode::FORBIDDEN, "Forbidden");
        }
    }

    let mut all_urls = merge_key_values(&contents, "url", '|');
    append_secondary_urls(&profiles[1..], &mut all_urls);
    upsert_arg(&mut contents, "url", all_urls);
    let all_renames = merge_key_values(&contents, "rename", '`');
    upsert_arg(&mut contents, "rename", all_renames);
    let all_excludes = merge_key_values(&contents, "exclude", '`');
    upsert_arg(&mut contents, "exclude", all_excludes);
    let all_includes = merge_key_values(&contents, "include", '`');
    upsert_arg(&mut contents, "include", all_includes);

    let profile_data = base64_encode(&format!(
        "{}/getprofile?{}",
        settings.managed_config_prefix,
        join_arguments(args)
    ));
    contents.retain(|(k, _)| k != "token" && k != "profile_token");
    contents.push(("token".to_string(), settings.access_token.clone()));
    contents.push(("profile_data".to_string(), profile_data));
    for (k, v) in args {
        if k != "token" {
            contents.push((k.clone(), v.clone()));
        }
    }
    subconverter_inner(state, &contents, req_headers, false).await
}
