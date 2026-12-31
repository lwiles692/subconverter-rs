//! Ruleset fetching helpers built on top of [`crate::server::webget`].

use crate::config::Settings;
use crate::model::{RulesetConfig, RulesetContent, RulesetType};
use crate::server::webget::{fetch_with_headers, FetchCache, FetchOptions};

/// Refreshes `settings.custom_rulesets` into materialized [`RulesetContent`] entries.
///
/// Inline `[]...` rules are resolved immediately without spawning OS threads or
/// async tasks.
pub async fn refresh_rulesets(settings: &Settings, cache: &FetchCache) -> Vec<RulesetContent> {
    refresh_ruleset_list(
        &settings.custom_rulesets,
        &settings.proxy_ruleset,
        settings.cache_ruleset,
        settings.max_allowed_download_size,
        settings.serve_cache_on_fetch_fail,
        settings.max_allowed_rulesets,
        cache,
    )
    .await
}

/// Fetches an arbitrary slice of [`RulesetConfig`] entries into [`RulesetContent`].
///
/// Inline `[]...` rules resolve synchronously with zero thread spawning.
pub async fn refresh_ruleset_list(
    rulesets: &[RulesetConfig],
    proxy_ruleset: &str,
    cache_ttl: i32,
    max_size: usize,
    serve_cache_on_fail: bool,
    max_rulesets: usize,
    cache: &FetchCache,
) -> Vec<RulesetContent> {
    let limit = if max_rulesets > 0 {
        rulesets.len().min(max_rulesets)
    } else {
        rulesets.len()
    };
    let mut out = Vec::with_capacity(limit);
    let opts = FetchOptions {
        proxy: proxy_ruleset,
        cache_ttl,
        scope_limit: true,
        max_size,
        serve_cache_on_fail,
        request_headers: None,
        cache: Some(cache),
    };
    for cfg in rulesets.iter().take(limit) {
        if let Some(pos) = cfg.url.find("[]") {
            out.push(RulesetContent {
                rule_group: cfg.group.clone(),
                rule_path: String::new(),
                rule_path_typed: String::new(),
                rule_type: RulesetType::Surge,
                rule_content: cfg.url[pos..].to_string(),
                update_interval: 0,
            });
            continue;
        }
        let (rule_type, bare_url) = RulesetType::split_prefix(&cfg.url);
        let rule_content = fetch_with_headers(bare_url, &opts).await.0;
        out.push(RulesetContent {
            rule_group: cfg.group.clone(),
            rule_path: bare_url.to_string(),
            rule_path_typed: cfg.url.clone(),
            rule_type,
            rule_content,
            update_interval: cfg.interval,
        });
    }
    out
}
