//! Target export dispatch and template base fetching for `/sub`.

use axum::http::StatusCode;

use crate::config::Settings;
use crate::generator::clash::proxy_to_clash;
use crate::generator::loon_mellow::{proxy_to_loon, proxy_to_mellow};
use crate::generator::quan::proxy_to_quan;
use crate::generator::quanx::proxy_to_quanx;
use crate::generator::singbox::proxy_to_singbox;
use crate::generator::single_ssd::{
    proxy_to_single, proxy_to_ssd, proxy_to_sssub, SINGLE_SS, SINGLE_SSR, SINGLE_TROJAN,
    SINGLE_VMESS,
};
use crate::generator::surge::proxy_to_surge;
use crate::generator::templates::render_template;
use crate::generator::{ExtraSettings, TemplateArgs};
use crate::model::{Proxy, ProxyGroupConfig, RulesetContent};
use crate::server::webget::{fetch_with_headers, FetchCache, FetchOptions};

/// Selected base configuration paths (possibly overridden by external config).
#[derive(Debug, Clone)]
pub struct BasePaths {
    pub clash: String,
    pub surge: String,
    pub surfboard: String,
    pub mellow: String,
    pub quan: String,
    pub quanx: String,
    pub loon: String,
    pub sssub: String,
    pub singbox: String,
}

impl BasePaths {
    /// Initializes base template paths from server [`Settings`].
    pub fn from_settings(s: &Settings) -> Self {
        Self {
            clash: s.clash_base.clone(),
            surge: s.surge_base.clone(),
            surfboard: s.surfboard_base.clone(),
            mellow: s.mellow_base.clone(),
            quan: s.quan_base.clone(),
            quanx: s.quanx_base.clone(),
            loon: s.loon_base.clone(),
            sssub: s.sssub_base.clone(),
            singbox: s.singbox_base.clone(),
        }
    }
}

/// Output produced by [`export_target`].
pub struct ExportOutput {
    pub body: String,
    pub profile_interval_hours: Option<i32>,
}

/// Runtime fields needed to fetch and render base config templates.
pub struct RenderEnv<'a> {
    pub proxy_config: &'a str,
    pub cache_config: i32,
    pub max_download_size: usize,
    pub serve_cache_on_fail: bool,
    pub template_path: &'a str,
    pub write_managed_config: bool,
    pub managed_config_prefix: &'a str,
    pub cache: &'a FetchCache,
}

async fn load_and_render_base(
    base_path: &str,
    tpl_args: &TemplateArgs,
    env: &RenderEnv<'_>,
) -> Result<String, (StatusCode, String)> {
    let opts = FetchOptions {
        proxy: env.proxy_config,
        cache_ttl: env.cache_config,
        scope_limit: true,
        max_size: env.max_download_size,
        serve_cache_on_fail: env.serve_cache_on_fail,
        request_headers: None,
        cache: Some(env.cache),
    };
    let raw = fetch_with_headers(base_path, &opts).await.0;
    render_template(&raw, tpl_args, env.template_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

fn prepend_managed_header(
    body: String,
    managed_url: &str,
    interval: i32,
    strict: bool,
    env: &RenderEnv<'_>,
) -> String {
    if !env.write_managed_config || env.managed_config_prefix.is_empty() {
        return body;
    }
    let interval_part = if interval != 0 {
        format!(" interval={interval}")
    } else {
        String::new()
    };
    let strict_str = if strict { "true" } else { "false" };
    format!("#!MANAGED-CONFIG {managed_url}{interval_part} strict={strict_str}\n\n{body}")
}

/// Dispatches conversion to the target format exporter.
#[allow(clippy::too_many_arguments)]
pub async fn export_target(
    target: &str,
    surge_ver: i32,
    group_name: &str,
    sub_info: &str,
    interval: i32,
    strict: bool,
    managed_url: &str,
    nodes: &mut [Proxy],
    rulesets: &[RulesetContent],
    groups: &[ProxyGroupConfig],
    bases: &BasePaths,
    ext: &ExtraSettings,
    tpl_args: &mut TemplateArgs,
    env: &RenderEnv<'_>,
) -> Result<ExportOutput, (StatusCode, String)> {
    match target {
        "clash" | "clashr" => {
            let clash_r = target == "clashr";
            tpl_args.local_vars.insert(
                "clash.new_field_name".to_string(),
                if ext.clash_new_field_name { "true" } else { "false" }.to_string(),
            );
            let body = if ext.nodelist {
                proxy_to_clash(nodes, "", &[], &[], clash_r, ext)
            } else {
                let base = load_and_render_base(&bases.clash, tpl_args, env).await?;
                proxy_to_clash(nodes, &base, rulesets, groups, clash_r, ext)
            };
            Ok(ExportOutput {
                body,
                profile_interval_hours: Some(interval / 3600),
            })
        }
        "surge" => {
            let body = if ext.nodelist {
                proxy_to_surge(nodes, "", &[], &[], surge_ver, ext)
            } else {
                let base = load_and_render_base(&bases.surge, tpl_args, env).await?;
                let rendered = proxy_to_surge(nodes, &base, rulesets, groups, surge_ver, ext);
                prepend_managed_header(rendered, managed_url, interval, strict, env)
            };
            Ok(ExportOutput { body, profile_interval_hours: None })
        }
        "surfboard" => {
            let base = load_and_render_base(&bases.surfboard, tpl_args, env).await?;
            let rendered = proxy_to_surge(nodes, &base, rulesets, groups, -3, ext);
            Ok(ExportOutput {
                body: prepend_managed_header(rendered, managed_url, interval, strict, env),
                profile_interval_hours: None,
            })
        }
        "mellow" => {
            let base = load_and_render_base(&bases.mellow, tpl_args, env).await?;
            Ok(ExportOutput {
                body: proxy_to_mellow(nodes, &base, rulesets, groups, ext),
                profile_interval_hours: None,
            })
        }
        "sssub" => {
            let base = load_and_render_base(&bases.sssub, tpl_args, env).await?;
            Ok(ExportOutput {
                body: proxy_to_sssub(&base, nodes, ext),
                profile_interval_hours: None,
            })
        }
        "ss" => Ok(ExportOutput { body: proxy_to_single(nodes, SINGLE_SS, ext), profile_interval_hours: None }),
        "ssr" => Ok(ExportOutput { body: proxy_to_single(nodes, SINGLE_SSR, ext), profile_interval_hours: None }),
        "v2ray" => Ok(ExportOutput { body: proxy_to_single(nodes, SINGLE_VMESS, ext), profile_interval_hours: None }),
        "trojan" => Ok(ExportOutput { body: proxy_to_single(nodes, SINGLE_TROJAN, ext), profile_interval_hours: None }),
        "mixed" => Ok(ExportOutput {
            body: proxy_to_single(nodes, SINGLE_SS | SINGLE_SSR | SINGLE_VMESS | SINGLE_TROJAN, ext),
            profile_interval_hours: None,
        }),
        "quan" => {
            let base = if ext.nodelist {
                String::new()
            } else {
                load_and_render_base(&bases.quan, tpl_args, env).await?
            };
            Ok(ExportOutput {
                body: proxy_to_quan(nodes, &base, rulesets, groups, ext),
                profile_interval_hours: None,
            })
        }
        "quanx" => {
            let base = if ext.nodelist {
                String::new()
            } else {
                load_and_render_base(&bases.quanx, tpl_args, env).await?
            };
            Ok(ExportOutput {
                body: proxy_to_quanx(nodes, &base, rulesets, groups, ext),
                profile_interval_hours: None,
            })
        }
        "loon" => {
            let base = if ext.nodelist {
                String::new()
            } else {
                load_and_render_base(&bases.loon, tpl_args, env).await?
            };
            Ok(ExportOutput {
                body: proxy_to_loon(nodes, &base, rulesets, groups, ext),
                profile_interval_hours: None,
            })
        }
        "ssd" => Ok(ExportOutput {
            body: proxy_to_ssd(nodes, group_name, sub_info, ext),
            profile_interval_hours: None,
        }),
        "singbox" => {
            let base = if ext.nodelist {
                String::new()
            } else {
                load_and_render_base(&bases.singbox, tpl_args, env).await?
            };
            Ok(ExportOutput {
                body: proxy_to_singbox(nodes, &base, rulesets, groups, ext),
                profile_interval_hours: None,
            })
        }
        _ => Err((StatusCode::INTERNAL_SERVER_ERROR, "Unrecognized target".to_string())),
    }
}
