//! Primary conversion endpoints (`/sub`, `/sub2clashr`, `/surge2clash`, `/getprofile`).

pub mod add_nodes;
pub mod converters;
pub mod export;
mod pipeline;
pub mod surge2clash;
pub mod ua_and_params;

use std::collections::HashMap;

use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::config::read_conf;
use crate::generator::nodemanip::preprocess_nodes;
use crate::generator::{ParseSettings, TemplateArgs};
use crate::model::RegexMatchConfig;
use crate::server::endpoints_sub::add_nodes::NodeFetchEnv;
use crate::server::endpoints_sub::export::{export_target, RenderEnv};
use crate::server::endpoints_sub::pipeline::{
    build_extra_settings, build_request_params, load_url_batch, resolve_rulesets,
    resolve_sub_config,
};
use crate::server::endpoints_sub::ua_and_params::{
    classify_target, extract_request_headers, format_content_disposition, get_arg,
    get_header_icase, has_blacklisted_regex, match_user_agent, parse_remark_filters, query_pairs,
};
use crate::server::webget::parse_proxy;
use crate::server::SharedState;
use crate::utils::base64::base64_decode;
use crate::utils::string::to_i32;
use crate::utils::urlencode::join_arguments;
use crate::utils::TriBool;

/// Structured conversion response shared between HTTP handlers and CLI generator.
#[derive(Debug, Clone)]
pub struct SubOutput {
    pub status: StatusCode,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl SubOutput {
    /// Builds a plain error/text response with no extra headers.
    pub fn text(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: HashMap::new(),
            body: body.into(),
        }
    }

    /// Converts this result into an `axum::response::Response`.
    pub fn into_response(self) -> Response {
        let mut resp = (self.status, self.body).into_response();
        let hdrs = resp.headers_mut();
        hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain;charset=utf-8"),
        );
        for (k, v) in self.headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                hdrs.insert(name, val);
            }
        }
        resp
    }
}

/// `GET /sub` handler.
pub async fn sub_get(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    subconverter_inner(state, &args, &headers, false)
        .await
        .into_response()
}

/// `HEAD /sub` handler (returns exact headers with empty body).
pub async fn sub_head(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    subconverter_inner(state, &args, &headers, true)
        .await
        .into_response()
}

/// `GET /sub2clashr` handler (reads decoded `sublink` directly to avoid double-encoding).
pub async fn sub2clashr(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut args = query_pairs(raw_query.as_deref());
    let sublink = get_arg(&args, "sublink").to_string();
    if sublink.is_empty() {
        return SubOutput::text(StatusCode::BAD_REQUEST, "Invalid request!").into_response();
    }
    if sublink == "sublink" {
        return SubOutput::text(
            StatusCode::BAD_REQUEST,
            "Please insert your subscription link instead of clicking the default link.",
        )
        .into_response();
    }
    args.retain(|(k, _)| k != "target" && k != "url");
    args.push(("target".to_string(), "clashr".to_string()));
    args.push(("url".to_string(), sublink));
    subconverter_inner(state, &args, &headers, false)
        .await
        .into_response()
}

/// `GET /surge2clash` handler.
pub async fn surge2clash(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    surge2clash::surge2clash_inner(state, &args, &headers)
        .await
        .into_response()
}

/// `GET /getprofile` handler.
pub async fn getprofile(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    converters::getprofile_internal(state, &args, &headers)
        .await
        .into_response()
}

/// Executes the full `/sub` conversion pipeline cleanly without holding locks across `.await`.
pub async fn subconverter_inner(
    state: SharedState,
    args: &[(String, String)],
    req_headers: &HeaderMap,
    is_head: bool,
) -> SubOutput {
    let filtered_hdrs = extract_request_headers(req_headers);
    let mut target = get_arg(args, "target").to_string();
    let surge_ver_arg = get_arg(args, "ver");
    let mut clash_new_field = TriBool::parse(get_arg(args, "new_name"));
    let mut surge_ver = if surge_ver_arg.is_empty() { 3 } else { to_i32(surge_ver_arg, 3) };
    if target == "auto" {
        let ua = get_header_icase(&filtered_hdrs, "User-Agent");
        match_user_agent(ua, &mut target, &mut clash_new_field, &mut surge_ver);
    }
    let (supported, simple_sub) = classify_target(&target);
    if !supported {
        return SubOutput::text(StatusCode::BAD_REQUEST, "Invalid target!");
    }

    let (settings, cache) = {
        let guard = state.read().await;
        let need_reload = guard.settings.reload_conf_on_request
            && (!guard.settings.api_mode || guard.settings.cfw_child_process)
            && !guard.settings.generator_mode;
        if need_reload {
            drop(guard);
            let mut wguard = state.write().await;
            if let Ok(reloaded) = read_conf(&wguard.settings.pref_path) {
                wguard.settings = std::sync::Arc::new(reloaded);
            }
            (std::sync::Arc::clone(&wguard.settings), wguard.cache.clone())
        } else {
            (std::sync::Arc::clone(&guard.settings), guard.cache.clone())
        }
    };

    let arg_include = get_arg(args, "include");
    let arg_exclude = get_arg(args, "exclude");
    if has_blacklisted_regex(arg_include) || has_blacklisted_regex(arg_exclude) {
        return SubOutput::text(StatusCode::BAD_REQUEST, "Invalid request!");
    }

    let authorized = !settings.api_mode || get_arg(args, "token") == settings.access_token;
    let mut enable_insert = TriBool::parse(get_arg(args, "insert"));
    enable_insert.define(settings.enable_insert);

    let mut arg_url = get_arg(args, "url").to_string();
    if arg_url.is_empty() && (!settings.api_mode || authorized) {
        arg_url = settings.default_urls.clone();
    }
    if arg_url.is_empty() && !(!settings.insert_urls.is_empty() && enable_insert.get(false)) {
        return SubOutput::text(StatusCode::BAD_REQUEST, "Invalid request!");
    }

    let mut tpl_args = TemplateArgs {
        global_vars: settings.template_vars.clone(),
        request_params: build_request_params(args, &target, surge_ver),
        ..TemplateArgs::default()
    };
    let mut ext = build_extra_settings(args, &settings, &target, clash_new_field, authorized);
    let mut sub_cfg = resolve_sub_config(args, &settings, &cache, simple_sub, &mut ext, &mut tpl_args).await;
    let rulesets = resolve_rulesets(
        &state,
        &settings,
        &cache,
        &sub_cfg.ruleset_cfgs,
        ext.enable_rule_generator && !ext.nodelist && !simple_sub,
    )
    .await;

    let arg_emoji = TriBool::parse(get_arg(args, "emoji"));
    if !arg_emoji.is_undef() {
        sub_cfg.add_emoji = arg_emoji;
        sub_cfg.remove_emoji = TriBool::True;
    }
    ext.add_emoji = sub_cfg.add_emoji.get(settings.add_emoji);
    ext.remove_emoji = sub_cfg.remove_emoji.get(settings.remove_emoji);
    if ext.add_emoji && ext.emoji_array.is_empty() {
        ext.emoji_array = settings.emojis.clone();
    }
    let arg_renames = get_arg(args, "rename");
    if !arg_renames.is_empty() {
        ext.rename_array = arg_renames
            .split('`')
            .filter(|s| !s.is_empty())
            .map(|s| RegexMatchConfig::from_ini(s, '@'))
            .collect();
    } else if ext.rename_array.is_empty() {
        ext.rename_array = settings.renames.clone();
    }

    let mut parse_set = ParseSettings {
        proxy: parse_proxy(&settings.proxy_subscription),
        exclude_remarks: parse_remark_filters(arg_exclude, sub_cfg.excludes),
        include_remarks: parse_remark_filters(arg_include, sub_cfg.includes),
        stream_rules: settings.stream_node_rules.clone(),
        time_rules: settings.time_node_rules.clone(),
        sub_info: String::new(),
        authorized,
        request_headers: filtered_hdrs,
    };
    let fetch_env = NodeFetchEnv {
        cache_subscription: settings.cache_subscription,
        max_download_size: settings.max_allowed_download_size,
        serve_cache_on_fail: settings.serve_cache_on_fetch_fail,
        cache: cache.clone(),
    };
    let mut insert_nodes = Vec::new();
    if !settings.insert_urls.is_empty() && enable_insert.get(false) {
        if let Err(resp) = load_url_batch(&settings.insert_urls, -1, -1, settings.skip_failed_links, &mut insert_nodes, &mut parse_set, &fetch_env).await {
            return resp;
        }
    }
    let mut nodes = Vec::new();
    if let Err(resp) = load_url_batch(&arg_url, 0, 1, settings.skip_failed_links, &mut nodes, &mut parse_set, &fetch_env).await {
        return resp;
    }
    if nodes.is_empty() && insert_nodes.is_empty() {
        return SubOutput::text(StatusCode::BAD_REQUEST, "No nodes were found!");
    }

    let mut out_headers = HashMap::new();
    if !parse_set.sub_info.is_empty() && TriBool::parse(get_arg(args, "append_info")).get(settings.append_userinfo) {
        out_headers.insert("Subscription-UserInfo".to_string(), parse_set.sub_info.clone());
    }
    if is_head {
        return SubOutput { status: StatusCode::OK, headers: out_headers, body: String::new() };
    }

    if TriBool::parse(get_arg(args, "prepend")).get(settings.prepend_insert) {
        insert_nodes.append(&mut nodes);
        nodes = insert_nodes;
    } else {
        nodes.append(&mut insert_nodes);
    }
    let arg_group = get_arg(args, "group");
    if !arg_group.is_empty() {
        for n in &mut nodes {
            n.group = arg_group.to_string();
        }
    }
    preprocess_nodes(&mut nodes, &ext);

    let interval = if get_arg(args, "interval").is_empty() {
        settings.update_interval
    } else {
        to_i32(get_arg(args, "interval"), settings.update_interval)
    };
    let strict = if get_arg(args, "strict").is_empty() {
        settings.update_strict
    } else {
        get_arg(args, "strict") == "true"
    };
    let profile_data = base64_decode(get_arg(args, "profile_data"), false);
    let managed_url = if profile_data.is_empty() {
        let mut sorted_args = args.to_vec();
        sorted_args.sort_by(|a, b| a.0.cmp(&b.0));
        format!("{}/sub?{}", settings.managed_config_prefix, join_arguments(&sorted_args))
    } else {
        profile_data
    };
    let cfg_proxy = parse_proxy(&settings.proxy_config);
    let render_env = RenderEnv {
        proxy_config: &cfg_proxy,
        cache_config: settings.cache_config,
        max_download_size: settings.max_allowed_download_size,
        serve_cache_on_fail: settings.serve_cache_on_fetch_fail,
        template_path: &settings.template_path,
        write_managed_config: settings.write_managed_config,
        managed_config_prefix: &settings.managed_config_prefix,
        cache: &cache,
    };
    let exported = match export_target(
        &target, surge_ver, arg_group, &parse_set.sub_info, interval, strict, &managed_url,
        &mut nodes, &rulesets, &sub_cfg.groups, &sub_cfg.bases, &ext, &mut tpl_args, &render_env,
    )
    .await
    {
        Ok(res) => res,
        Err((status, msg)) => return SubOutput::text(status, msg),
    };
    if let Some(hours) = exported.profile_interval_hours {
        out_headers.insert("profile-update-interval".to_string(), hours.to_string());
    }
    let filename = get_arg(args, "filename");
    if !filename.is_empty() {
        out_headers.insert("Content-Disposition".to_string(), format_content_disposition(filename));
    }
    SubOutput { status: StatusCode::OK, headers: out_headers, body: exported.body }
}
