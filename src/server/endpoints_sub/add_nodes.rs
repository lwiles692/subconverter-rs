//! Subscription link resolution and node loading mirroring C++ `addNodes()`.

use std::collections::HashMap;

use crate::generator::nodemanip::filter_nodes;
use crate::generator::ParseSettings;
use crate::model::Proxy;
use crate::parser::info::{get_sub_info_from_header, get_sub_info_from_nodes, get_sub_info_from_ssd};
use crate::parser::{explode, explode_conf_content};
use crate::server::webget::{fetch_with_headers, FetchCache, FetchOptions};
use crate::utils::file::{file_exist, file_get};
use crate::utils::network::is_link;
use crate::utils::urlencode::{get_url_arg, url_decode};

/// Fetch runtime configuration cloned out of `AppState` before async I/O.
#[derive(Debug, Clone)]
pub struct NodeFetchEnv {
    pub cache_subscription: i32,
    pub max_download_size: usize,
    pub serve_cache_on_fail: bool,
    pub cache: FetchCache,
}

enum LinkKind {
    Sub,
    Socks,
    Http,
    Netch,
    Local,
    Single,
}

fn classify_link(link: &str) -> LinkKind {
    if link.starts_with("https://t.me/socks") || link.starts_with("tg://socks") {
        LinkKind::Socks
    } else if link.starts_with("https://t.me/http") || link.starts_with("tg://http") {
        LinkKind::Http
    } else if is_link(link) || link.starts_with("surge:///install-config") {
        LinkKind::Sub
    } else if link.starts_with("Netch://") {
        LinkKind::Netch
    } else if file_exist(link, true) {
        LinkKind::Local
    } else {
        LinkKind::Single
    }
}

fn format_header_lines(headers: &HashMap<String, String>) -> String {
    let mut out = String::new();
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push('\n');
    }
    out
}

fn apply_group_and_filter(
    nodes: &mut Vec<Proxy>,
    custom_group: &str,
    group_id: i32,
    parse_set: &ParseSettings,
) {
    for node in nodes.iter_mut() {
        node.group_id = group_id;
        if !custom_group.is_empty() {
            node.group = custom_group.to_string();
        }
    }
    filter_nodes(
        nodes,
        &parse_set.exclude_remarks,
        &parse_set.include_remarks,
        group_id,
    );
}

/// Loads proxy nodes from a single link (`tag:`, `nullnode`, `data:`, HTTP(S), URI, or local).
///
/// Returns `true` on success (including `nullnode`) or `false` when no valid
/// node data could be extracted.
pub async fn add_nodes(
    raw_link: &str,
    all_nodes: &mut Vec<Proxy>,
    group_id: i32,
    parse_set: &mut ParseSettings,
    env: &NodeFetchEnv,
) -> bool {
    let mut link = raw_link.replace('"', "");
    let mut custom_group = String::new();
    if let Some(rest) = link.strip_prefix("tag:") {
        if let Some((grp, tail)) = rest.split_once(',') {
            custom_group = grp.to_string();
            link = tail.to_string();
        }
    }
    if link == "nullnode" {
        all_nodes.push(Proxy::default());
        return true;
    }

    let mut nodes = Vec::new();
    match classify_link(&link) {
        LinkKind::Sub => {
            if link.starts_with("surge:///install-config") {
                link = url_decode(&get_url_arg(&link, "url"));
            }
            let opts = FetchOptions {
                proxy: &parse_set.proxy,
                cache_ttl: env.cache_subscription,
                scope_limit: true,
                max_size: env.max_download_size,
                serve_cache_on_fail: env.serve_cache_on_fail,
                request_headers: Some(&parse_set.request_headers),
                cache: Some(&env.cache),
            };
            let (body, headers) = fetch_with_headers(&link, &opts).await;
            if body.is_empty() {
                return false;
            }
            explode_conf_content(&body, &mut nodes);
            if nodes.is_empty() {
                return false;
            }
            update_sub_info(&body, &headers, &nodes, parse_set);
        }
        LinkKind::Local => {
            if !parse_set.authorized {
                return false;
            }
            // Enforce scope limit even for authorized local files unless explicitly safe.
            let body = file_get(&link, true);
            if body.is_empty() {
                return false;
            }
            explode_conf_content(&body, &mut nodes);
            if nodes.is_empty() {
                return false;
            }
            if body.starts_with("ssd://") {
                let info = get_sub_info_from_ssd(&body);
                if !info.is_empty() {
                    parse_set.sub_info = info;
                }
            }
        }
        LinkKind::Socks | LinkKind::Http | LinkKind::Netch | LinkKind::Single => {
            let mut node = Proxy::default();
            if !explode(&link, &mut node) {
                return false;
            }
            nodes.push(node);
        }
    }

    apply_group_and_filter(&mut nodes, &custom_group, group_id, parse_set);
    all_nodes.extend(nodes);
    true
}

fn update_sub_info(
    body: &str,
    headers: &HashMap<String, String>,
    nodes: &[Proxy],
    parse_set: &mut ParseSettings,
) {
    if body.starts_with("ssd://") {
        let info = get_sub_info_from_ssd(body);
        if !info.is_empty() {
            parse_set.sub_info = info;
        }
        return;
    }
    let header_text = format_header_lines(headers);
    let from_hdr = get_sub_info_from_header(&header_text);
    if !from_hdr.is_empty() {
        parse_set.sub_info = from_hdr;
        return;
    }
    let from_nodes = get_sub_info_from_nodes(nodes, &parse_set.stream_rules, &parse_set.time_rules);
    if !from_nodes.is_empty() {
        parse_set.sub_info = from_nodes;
    }
}
