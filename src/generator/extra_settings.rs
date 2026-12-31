//! Shared option structs mirroring C++ `extra_settings`, `parse_settings`, and `template_args`.
//!
//! All fields are explicitly initialized via [`Default`] so Rust callers can
//! never inherit uninitialized booleans or counters from stack memory.

use std::collections::BTreeMap;

use crate::model::RegexMatchConfig;
use crate::utils::TriBool;

/// Parameters controlling export rendering across all client formats.
#[derive(Debug, Clone)]
pub struct ExtraSettings {
    /// Whether to generate rules from configured rulesets.
    pub enable_rule_generator: bool,
    /// Whether generated rules replace existing rules in the base template.
    pub overwrite_original_rules: bool,
    /// Ordered rename rules applied sequentially during preprocessing.
    pub rename_array: Vec<RegexMatchConfig>,
    /// Ordered emoji tagging rules (first match wins) during preprocessing.
    pub emoji_array: Vec<RegexMatchConfig>,
    /// Prepend matching emojis to node remarks.
    pub add_emoji: bool,
    /// Strip leading 4-byte emoji sequences before renaming.
    pub remove_emoji: bool,
    /// Append `[SS]`/`[VMess]`/etc. type prefixes in exporters.
    pub append_proxy_type: bool,
    /// Export only node definitions without rules or base scaffolding.
    pub nodelist: bool,
    /// Sort nodes lexicographically by remark during preprocessing.
    pub sort_flag: bool,
    /// Skip legacy/deprecated proxy protocol variants on export.
    pub filter_deprecated: bool,
    /// Emit modern Clash field names (`proxies`, `proxy-groups`, `rules`, `ws-opts`).
    pub clash_new_field_name: bool,
    /// Render Clash Python script rules instead of declarative rules.
    pub clash_script: bool,
    /// Local path to Surge external SSR binary (empty disables SSR export for Surge).
    pub surge_ssr_path: String,
    /// Base URL prefix used for managed configs and template `getLink()`.
    pub managed_config_prefix: String,
    /// Quantumult X device identifier appended to remote rewrite/script lines.
    pub quanx_dev_id: String,
    /// Global UDP relay override (`Undef` preserves per-node setting).
    pub udp: TriBool,
    /// Global TCP Fast Open override (`Undef` preserves per-node setting).
    pub tfo: TriBool,
    /// Global TLS certificate verification skip override.
    pub skip_cert_verify: TriBool,
    /// Global TLS 1.3 override.
    pub tls13: TriBool,
    /// Emit Clash classical rule-provider format instead of domain/ipcidr.
    pub clash_classical_ruleset: bool,
    /// Legacy JS sort script (ignored when QuickJS runtime is disabled).
    pub sort_script: String,
    /// Clash `proxies` rendering style (`flow`, `block`, or `compact`).
    pub clash_proxies_style: String,
    /// Clash `proxy-groups` rendering style (`flow`, `block`, or `compact`).
    pub clash_proxy_groups_style: String,
    /// Whether the caller is authorized to access privileged features.
    pub authorized: bool,
    /// Append Clash mode selectors and `GLOBAL` group in sing-box output.
    pub singbox_add_clash_modes: bool,
    /// Maximum number of rules emitted per ruleset conversion pass.
    pub max_allowed_rules: usize,
    /// Whether Surge exports resolve hostnames for external proxies.
    pub surge_resolve_hostname: bool,
}

impl Default for ExtraSettings {
    fn default() -> Self {
        Self {
            enable_rule_generator: true,
            overwrite_original_rules: true,
            rename_array: Vec::new(),
            emoji_array: Vec::new(),
            add_emoji: false,
            remove_emoji: false,
            append_proxy_type: false,
            nodelist: false,
            sort_flag: false,
            filter_deprecated: false,
            clash_new_field_name: false,
            clash_script: false,
            surge_ssr_path: String::new(),
            managed_config_prefix: String::new(),
            quanx_dev_id: String::new(),
            udp: TriBool::Undef,
            tfo: TriBool::Undef,
            skip_cert_verify: TriBool::Undef,
            tls13: TriBool::Undef,
            clash_classical_ruleset: false,
            sort_script: String::new(),
            clash_proxies_style: "flow".to_string(),
            clash_proxy_groups_style: "flow".to_string(),
            authorized: false,
            singbox_add_clash_modes: true,
            max_allowed_rules: 32768,
            surge_resolve_hostname: true,
        }
    }
}

/// Parameters controlling input node parsing and filtering.
#[derive(Debug, Clone, Default)]
pub struct ParseSettings {
    /// Outbound HTTP proxy specification for fetching subscriptions.
    pub proxy: String,
    /// Matcher/regex patterns excluding matching nodes.
    pub exclude_remarks: Vec<String>,
    /// Matcher/regex patterns restricting kept nodes when non-empty.
    pub include_remarks: Vec<String>,
    /// Stream traffic extraction regex rules for userinfo parsing.
    pub stream_rules: Vec<RegexMatchConfig>,
    /// Expiry timestamp extraction regex rules for userinfo parsing.
    pub time_rules: Vec<RegexMatchConfig>,
    /// Accumulated `Subscription-UserInfo` header value.
    pub sub_info: String,
    /// Whether local file subscriptions are allowed.
    pub authorized: bool,
    /// Forwarded HTTP request headers for subscription fetches.
    pub request_headers: BTreeMap<String, String>,
}

/// Template rendering variable scopes (`global`, `request`, `local`).
#[derive(Debug, Clone, Default)]
pub struct TemplateArgs {
    /// Dot-separated keys exposed under `global.*`.
    pub global_vars: BTreeMap<String, String>,
    /// Query parameters exposed under `request.*` (plus serialized `request._args`).
    pub request_params: BTreeMap<String, String>,
    /// External-config variables exposed under `local.*`.
    pub local_vars: BTreeMap<String, String>,
    /// Base URL prefix used by the `getLink()` template function.
    pub managed_config_prefix: String,
}
