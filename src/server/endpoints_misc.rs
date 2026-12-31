//! Utility and admin endpoints (`/version`, `/refreshrules`, `/readconf`, `/updateconf`,
//! `/flushcache`, `/getruleset`, `/render`, `/get`, `/getlocal`).

mod ruleset;

pub use ruleset::getruleset;
pub(crate) use ruleset::{has_rule_type, CLASH_RULE_TYPES};

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::config::read_conf;
use crate::generator::templates::render_template;
use crate::generator::TemplateArgs;
use crate::server::endpoints_sub::converters::ct_eq;
use crate::server::endpoints_sub::ua_and_params::{get_arg, query_pairs};
use crate::server::webget::{fetch_with_headers, refresh_rulesets, FetchOptions};
use crate::server::SharedState;
use crate::utils::file::{file_get, file_write, is_path_within_dir};
use crate::utils::network::is_link;
use crate::utils::urlencode::url_decode;

fn plain_resp(status: StatusCode, body: impl Into<String>, content_type: &'static str) -> Response {
    let mut resp = (status, body.into()).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

fn check_admin_token(access_token: &str, provided: &str) -> bool {
    access_token.is_empty() || ct_eq(provided, access_token)
}

/// `GET /version` handler.
pub async fn version() -> Response {
    plain_resp(
        StatusCode::OK,
        format!("subconverter {} backend\n", crate::VERSION),
        "text/plain",
    )
}

/// `GET /refreshrules` handler.
pub async fn refreshrules(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    let (settings, cache) = {
        let guard = state.read().await;
        if !check_admin_token(&guard.settings.access_token, get_arg(&args, "token")) {
            return plain_resp(StatusCode::FORBIDDEN, "Forbidden\n", "text/plain");
        }
        (guard.settings.clone(), guard.cache.clone())
    };
    let refreshed = refresh_rulesets(&settings, &cache).await;
    Arc::make_mut(&mut state.write().await.settings).rulesets_content = refreshed;
    plain_resp(StatusCode::OK, "done\n", "text/plain")
}

/// `GET /readconf` handler.
pub async fn readconf(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    let (pref_path, cache) = {
        let guard = state.read().await;
        if !check_admin_token(&guard.settings.access_token, get_arg(&args, "token")) {
            return plain_resp(StatusCode::FORBIDDEN, "Forbidden\n", "text/plain");
        }
        (guard.settings.pref_path.clone(), guard.cache.clone())
    };
    let mut new_settings = match read_conf(&pref_path) {
        Ok(s) => s,
        Err(e) => return plain_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}\n"), "text/plain"),
    };
    if !new_settings.update_ruleset_on_request {
        new_settings.rulesets_content = refresh_rulesets(&new_settings, &cache).await;
    }
    state.write().await.settings = Arc::new(new_settings);
    plain_resp(StatusCode::OK, "done\n", "text/plain")
}

fn extract_multipart_part(raw: &str, ctype: &str) -> Option<String> {
    let boundary_part = ctype.split("boundary=").nth(1)?;
    let boundary = boundary_part.split(';').next()?.trim().trim_matches('"');
    if boundary.is_empty() {
        return None;
    }
    let marker = format!("--{boundary}");
    let after = &raw[raw.find(&marker)? + marker.len()..];
    let payload = &after[after.find("\r\n\r\n")? + 4..];
    let end_marker = format!("\r\n--{boundary}");
    Some(payload.split(&end_marker).next().unwrap_or(payload).to_string())
}

fn extract_post_payload(headers: &HeaderMap, body: &Bytes) -> String {
    let raw = String::from_utf8_lossy(body);
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ctype.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded") {
        return url_decode(&raw);
    }
    extract_multipart_part(&raw, ctype).unwrap_or_else(|| raw.into_owned())
}

/// `POST /updateconf` handler (`type=form|direct`).
pub async fn updateconf(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    let (pref_path, cache) = {
        let guard = state.read().await;
        if !check_admin_token(&guard.settings.access_token, get_arg(&args, "token")) {
            return plain_resp(StatusCode::FORBIDDEN, "Forbidden\n", "text/plain");
        }
        (guard.settings.pref_path.clone(), guard.cache.clone())
    };
    let req_type = get_arg(&args, "type");
    if req_type != "form" && req_type != "direct" {
        return plain_resp(StatusCode::NOT_IMPLEMENTED, "Not Implemented\n", "text/plain");
    }
    let payload = extract_post_payload(&headers, &body);
    if let Err(e) = file_write(&pref_path, &payload, true) {
        return plain_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}\n"), "text/plain");
    }
    let mut new_settings = match read_conf(&pref_path) {
        Ok(s) => s,
        Err(e) => return plain_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}\n"), "text/plain"),
    };
    if !new_settings.update_ruleset_on_request {
        new_settings.rulesets_content = refresh_rulesets(&new_settings, &cache).await;
    }
    state.write().await.settings = Arc::new(new_settings);
    plain_resp(StatusCode::OK, "done\n", "text/plain")
}

/// `GET /flushcache` handler (token check matches C++ `token != access_token`).
pub async fn flushcache(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    let cache = {
        let guard = state.read().await;
        if !ct_eq(get_arg(&args, "token"), &guard.settings.access_token) {
            return plain_resp(StatusCode::FORBIDDEN, "Forbidden", "text/plain");
        }
        guard.cache.clone()
    };
    cache.flush().await;
    plain_resp(StatusCode::OK, "done", "text/plain")
}

/// `GET /render` handler enforcing canonicalized containment within `template_path`.
pub async fn render(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    let path = get_arg(&args, "path");
    let (template_path, global_vars) = {
        let guard = state.read().await;
        (guard.settings.template_path.clone(), guard.settings.template_vars.clone())
    };
    if template_path.is_empty() || !is_path_within_dir(path, &template_path) {
        return plain_resp(StatusCode::NOT_FOUND, "Not found", "text/plain;charset=utf-8");
    }
    let Ok(bytes) = fs::read(path) else {
        return plain_resp(StatusCode::NOT_FOUND, "Not found", "text/plain;charset=utf-8");
    };
    let template_content = String::from_utf8_lossy(&bytes).into_owned();
    if template_content.is_empty() {
        return plain_resp(
            StatusCode::BAD_REQUEST,
            "File empty or out of scope",
            "text/plain;charset=utf-8",
        );
    }
    let mut req_params = BTreeMap::new();
    for (k, v) in &args {
        if k != "token" {
            req_params.insert(k.clone(), v.clone());
        }
    }
    let tpl_args = TemplateArgs {
        global_vars,
        request_params: req_params,
        ..TemplateArgs::default()
    };
    match render_template(&template_content, &tpl_args, &template_path) {
        Ok(out) => plain_resp(StatusCode::OK, out, "text/plain;charset=utf-8"),
        Err(e) => plain_resp(StatusCode::BAD_REQUEST, e.to_string(), "text/plain;charset=utf-8"),
    }
}

/// `GET /get` handler (registered only when `!api_mode`; no double URL-decoding).
pub async fn get_url(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    let url = get_arg(&args, "url");
    if !is_link(url) {
        return plain_resp(StatusCode::BAD_REQUEST, "Invalid URL", "text/plain;charset=utf-8");
    }
    let (max_size, cache) = {
        let guard = state.read().await;
        (guard.settings.max_allowed_download_size, guard.cache.clone())
    };
    let opts = FetchOptions {
        proxy: "",
        cache_ttl: 0,
        scope_limit: true,
        max_size,
        serve_cache_on_fail: false,
        request_headers: None,
        cache: Some(&cache),
    };
    let body = fetch_with_headers(url, &opts).await.0;
    plain_resp(StatusCode::OK, body, "text/plain;charset=utf-8")
}

/// `GET /getlocal` handler (registered only when `!api_mode`; enforces `scope_limit`).
pub async fn get_local(RawQuery(raw_query): RawQuery) -> Response {
    let args = query_pairs(raw_query.as_deref());
    let path = get_arg(&args, "path");
    let body = file_get(path, true);
    plain_resp(StatusCode::OK, body, "text/plain;charset=utf-8")
}
