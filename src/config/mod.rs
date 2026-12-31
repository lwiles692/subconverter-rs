//! Configuration schemas and INI/YAML/TOML loaders mirroring `src/handler/settings.*`.
//!
//! Format detection tries TOML, YAML, and INI independently so a TOML file
//! containing comments or strings like `common:` never fails out via a YAML
//! parse exception.

pub mod import;
pub mod loader_ini;
pub mod loader_toml;
pub mod loader_yaml;
pub mod settings;

pub use settings::{ExternalConfig, Settings};

use crate::error::{SubError, SubResult};
use crate::generator::TemplateArgs;

/// Loads `pref_path` using independent TOML/YAML/INI detection.
///
/// Honors `.toml` and `.yaml`/`.yml` extensions as the preferred first probe,
/// then independently falls through to the other formats without letting a
/// failure in one format block the others.
pub fn read_conf(pref_path: &str) -> SubResult<Settings> {
    let content = crate::utils::file::file_get(pref_path, false);
    if content.is_empty() {
        return Err(SubError::Config(format!(
            "empty or missing config: {pref_path}"
        )));
    }
    read_conf_str(&content, pref_path)
}

/// Parses preference configuration text using independent format detection.
///
/// # Example
///
/// ```
/// use subconverter_rs::config::read_conf_str;
///
/// let toml_src = "# common: misleading comment\nversion = 1\n[common]\napi_mode = true\n";
/// let settings = read_conf_str(toml_src, "pref.toml").unwrap();
/// assert!(settings.api_mode);
/// ```
pub fn read_conf_str(content: &str, pref_path: &str) -> SubResult<Settings> {
    let try_toml = || loader_toml::read_toml_conf(content, pref_path);
    let try_yaml = || loader_yaml::read_yaml_conf(content, pref_path);

    let lower = pref_path.to_ascii_lowercase();
    if lower.ends_with(".toml") {
        if let Ok(s) = try_toml() {
            return Ok(s);
        }
        if let Ok(s) = try_yaml() {
            return Ok(s);
        }
        return loader_ini::read_ini_conf(content, pref_path);
    }
    if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        if let Ok(s) = try_yaml() {
            return Ok(s);
        }
        if let Ok(s) = try_toml() {
            return Ok(s);
        }
        return loader_ini::read_ini_conf(content, pref_path);
    }
    if has_toml_version(content) {
        if let Ok(s) = try_toml() {
            return Ok(s);
        }
    }
    if let Ok(s) = try_yaml() {
        return Ok(s);
    }
    if let Ok(s) = try_toml() {
        return Ok(s);
    }
    loader_ini::read_ini_conf(content, pref_path)
}

/// Loads an external configuration file (`INI`, `YAML`, or `TOML`) with template pre-rendering.
///
/// Each format parser runs independently so comments or strings resembling
/// another format cannot prevent valid TOML/YAML/INI configs from loading.
pub fn load_external_config(
    raw_content: &str,
    settings: &Settings,
    tpl_args: &TemplateArgs,
) -> SubResult<ExternalConfig> {
    let rendered = crate::generator::templates::render_template(
        raw_content,
        tpl_args,
        &settings.template_path,
    )
    .unwrap_or_else(|_| raw_content.to_string());

    if let Ok(ext) = loader_toml::load_external_toml(&rendered, settings) {
        return Ok(ext);
    }
    if let Ok(ext) = loader_yaml::load_external_yaml(&rendered, settings) {
        return Ok(ext);
    }
    loader_ini::load_external_ini(&rendered, settings)
}

fn has_toml_version(content: &str) -> bool {
    toml::from_str::<toml::Table>(content)
        .ok()
        .and_then(|t| t.get("version").and_then(toml::Value::as_integer))
        .is_some_and(|v| v > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_with_yaml_like_comment_loads_independently() {
        let toml_src = "# common: this looks like YAML\nversion = 1\n[common]\napi_mode = true\n";
        let s = read_conf_str(toml_src, "pref.conf").unwrap();
        assert!(s.api_mode);
    }

    #[test]
    fn external_config_detects_all_formats() {
        let s = Settings::default();
        let tpl = TemplateArgs::default();
        let toml_ext = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/config/example_external_config.toml")).unwrap();
        let yaml_ext = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/config/example_external_config.yml")).unwrap();
        let ini_ext = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/config/example_external_config.ini")).unwrap();

        assert_eq!(load_external_config(&toml_ext, &s, &tpl).unwrap().clash_rule_base, "base/forcerule.yml");
        assert_eq!(load_external_config(&yaml_ext, &s, &tpl).unwrap().clash_rule_base, "base/forcerule.yml");
        assert_eq!(load_external_config(&ini_ext, &s, &tpl).unwrap().clash_rule_base, "base/forcerule.yml");
    }
}
