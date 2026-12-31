//! Template rendering engine mirroring `src/generator/template/templates.cpp`.
//!
//! Powered by `minijinja` with dot-path variable trees (`global`, `request`
//! including `_args`, and `local`), legacy `inja` callbacks including
//! function-style `default(val, fallback)`, and canonicalized path-component
//! confinement for `{% include %}` (fixing C++ prefix-confusion escapes and
//! disabling SSRF-prone `fetch()`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use minijinja::{value::ValueKind, Environment, Error as MjError, ErrorKind, UndefinedBehavior, Value};
use serde_json::{Map, Value as JsonValue};

use crate::error::{SubError, SubResult};
use crate::generator::TemplateArgs;
use crate::utils::file::file_get;
use crate::utils::regexp::{reg_find, reg_replace};
use crate::utils::string::{trim, trim_of};
use crate::utils::urlencode::{url_decode, url_encode};

const MAX_LOADED_TEMPLATES: usize = 64;

fn insert_dot_path(root: &mut Map<String, JsonValue>, path: &str, value: &str) {
    let parts: Vec<&str> = path.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return;
    }
    let mut current = root;
    for segment in &parts[..parts.len() - 1] {
        let entry = current
            .entry((*segment).to_string())
            .or_insert_with(|| JsonValue::Object(Map::new()));
        if !entry.is_object() {
            *entry = JsonValue::Object(Map::new());
        }
        let Some(next) = entry.as_object_mut() else {
            return;
        };
        current = next;
    }
    if let Some(leaf) = parts.last() {
        current.insert((*leaf).to_string(), JsonValue::String(value.to_string()));
    }
}

fn build_context(args: &TemplateArgs) -> JsonValue {
    let mut global = Map::new();
    for (k, v) in &args.global_vars {
        insert_dot_path(&mut global, k, v);
    }

    let mut request = Map::new();
    let mut arg_pairs = Vec::with_capacity(args.request_params.len());
    for (k, v) in &args.request_params {
        if v.is_empty() {
            arg_pairs.push(k.clone());
        } else {
            insert_dot_path(&mut request, k, v);
            arg_pairs.push(format!("{k}={v}"));
        }
    }
    request.insert("_args".to_string(), JsonValue::String(arg_pairs.join("&")));

    let mut local = Map::new();
    for (k, v) in &args.local_vars {
        insert_dot_path(&mut local, k, v);
    }

    let mut root = Map::new();
    root.insert("global".to_string(), JsonValue::Object(global));
    root.insert("request".to_string(), JsonValue::Object(request));
    root.insert("local".to_string(), JsonValue::Object(local));
    JsonValue::Object(root)
}

fn val_to_str(val: &Value) -> String {
    if val.is_undefined() || val.is_none() {
        String::new()
    } else if let Some(s) = val.as_str() {
        s.to_string()
    } else {
        val.to_string()
    }
}

fn val_to_bool(val: &Value) -> bool {
    if val.is_undefined() || val.is_none() {
        return false;
    }
    if val.kind() == ValueKind::Bool {
        return val.is_true();
    }
    if let Some(n) = val.as_i64() {
        return n != 0;
    }
    matches!(val_to_str(val).trim().to_ascii_lowercase().as_str(), "true" | "1")
}

fn register_callbacks(env: &mut Environment<'_>, managed_prefix: String) {
    env.add_function("default", |val: Value, fallback: Value| -> Value {
        if val.is_undefined() || val.is_none() {
            fallback
        } else {
            val
        }
    });
    env.add_function("UrlEncode", |v: Value| url_encode(&val_to_str(&v)));
    env.add_function("UrlDecode", |v: Value| url_decode(&val_to_str(&v)));
    env.add_function("trim", |v: Value| trim(&val_to_str(&v)));
    env.add_function("trim_of", |v: Value, target: Value| -> String {
        let data = val_to_str(&v);
        let t = val_to_str(&target);
        match t.chars().next() {
            Some(ch) => trim_of(&data, ch, true, true),
            None => data,
        }
    });
    env.add_function("find", |src: Value, pattern: Value| {
        reg_find(&val_to_str(&src), &val_to_str(&pattern))
    });
    env.add_function("replace", |src: Value, target: Value, rep: Value| {
        let (s, t, r) = (val_to_str(&src), val_to_str(&target), val_to_str(&rep));
        if s.is_empty() || t.is_empty() {
            s
        } else {
            reg_replace(&s, &t, &r, true, true)
        }
    });
    env.add_function("startsWith", |src: Value, prefix: Value| {
        val_to_str(&src).starts_with(&val_to_str(&prefix))
    });
    env.add_function("endsWith", |src: Value, suffix: Value| {
        val_to_str(&src).ends_with(&val_to_str(&suffix))
    });
    env.add_function("getLink", move |suffix: Value| {
        format!("{managed_prefix}{}", val_to_str(&suffix))
    });
    env.add_function("bool", |v: Value| val_to_bool(&v));
    env.add_function("string", |v: Value| val_to_str(&v));
    env.add_function("or", |args: &[Value]| args.iter().any(val_to_bool));
    env.add_function("and", |args: &[Value]| args.iter().all(val_to_bool));
    env.add_function("fetch", |_url: Value| String::new());
}

fn configure_scoped_loader(env: &mut Environment<'_>, include_scope: &str) {
    let canon_scope: Option<PathBuf> = if include_scope.is_empty() {
        None
    } else {
        fs::canonicalize(include_scope).ok().filter(|p| p.is_dir())
    };
    let loaded = AtomicUsize::new(0);
    env.set_loader(move |name| {
        let Some(ref scope) = canon_scope else {
            return Err(MjError::new(
                ErrorKind::TemplateNotFound,
                "include rejected: empty or invalid template scope",
            ));
        };
        if name.is_empty() || name.contains('\0') {
            return Err(MjError::new(ErrorKind::TemplateNotFound, "invalid include path"));
        }
        let count = loaded.fetch_add(1, Ordering::Relaxed) + 1;
        if count > MAX_LOADED_TEMPLATES {
            return Err(MjError::new(
                ErrorKind::InvalidOperation,
                "include limit exceeded",
            ));
        }

        let candidate = if Path::new(name).is_absolute() {
            PathBuf::from(name)
        } else {
            scope.join(name)
        };
        let canon_target = fs::canonicalize(&candidate).map_err(|_| {
            MjError::new(ErrorKind::TemplateNotFound, format!("template not found: {name}"))
        })?;
        if !canon_target.starts_with(scope) || !canon_target.is_file() {
            return Err(MjError::new(
                ErrorKind::TemplateNotFound,
                format!("access denied outside scope: {name}"),
            ));
        }
        let text = file_get(&canon_target.to_string_lossy(), false);
        Ok(Some(text))
    });
}

/// Renders a template string with dot-scoped `global`, `request`, and `local` variables.
///
/// Rejects empty or escaping `{% include %}` paths via component-wise canonical
/// path checking (`Path::starts_with`), preventing sibling-directory prefix
/// confusion and symlink escapes. Cyclic includes are rejected by `minijinja`'s
/// recursion guard. Outbound `fetch()` safely returns an empty string.
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::templates::render_template;
/// use subconverter_rs::generator::TemplateArgs;
///
/// let mut args = TemplateArgs::default();
/// args.request_params.insert("target".into(), "clash".into());
/// let out = render_template(
///     "t={{ request.target }} p={{ default(global.clash.http_port, \"7890\") }}",
///     &args,
///     "",
/// )
/// .unwrap();
/// assert_eq!(out, "t=clash p=7890");
/// ```
pub fn render_template(
    content: &str,
    args: &TemplateArgs,
    include_scope: &str,
) -> SubResult<String> {
    let mut env = Environment::new();
    env.set_trim_blocks(true);
    env.set_lstrip_blocks(true);
    env.set_undefined_behavior(UndefinedBehavior::Chainable);
    env.set_recursion_limit(32);

    register_callbacks(&mut env, args.managed_config_prefix.clone());
    configure_scoped_loader(&mut env, include_scope);

    let ctx = build_context(args);
    env.render_str(content, ctx)
        .map_err(|e| SubError::Template(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_base_tpl_for_all_9_targets() {
        let tpl = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/base/all_base.tpl")).unwrap();
        let targets = [
            "clash", "surge", "loon", "quan", "quanx", "mellow", "surfboard", "sssub", "singbox",
        ];
        for target in targets {
            let mut args = TemplateArgs::default();
            args.request_params.insert("target".into(), target.into());
            let out = render_template(&tpl, &args, "").expect(target);
            assert!(!out.trim().is_empty(), "empty output for target {target}");
        }
    }

    #[test]
    fn custom_callbacks_and_scoped_includes() {
        let mut args = TemplateArgs {
            managed_config_prefix: "https://sub.example".into(),
            ..TemplateArgs::default()
        };
        args.global_vars.insert("singbox.allow_lan".into(), "true".into());
        let src = "{{ UrlEncode('a b') }}|{{ UrlDecode('a+b') }}|{{ trim(' x ') }}|{{ trim_of('/a/', '/') }}|{{ find('HK-1', 'HK') }}|{{ replace('ab', 'a', 'c') }}|{{ startsWith('abc', 'a') }}|{{ endsWith('abc', 'c') }}|{{ getLink('/sub') }}|{{ bool(global.singbox.allow_lan) }}|{{ string(42) }}|{{ fetch('http://127.0.0.1') }}";
        let out = render_template(src, &args, "").unwrap();
        assert_eq!(out, "a%20b|a b|x|a|True|cb|True|True|https://sub.example/sub|True|42|");
        assert_eq!(
            render_template("{{ default(global.missing.key, 'fallback') }}|{{ request._args }}", &args, "").unwrap(),
            "fallback|"
        );

        let err = render_template("{% include 'a.tpl' %}", &args, "");
        assert!(err.is_err());

        let dir = tempfile::tempdir().unwrap();
        let scope = dir.path().join("tpl");
        let sibling = dir.path().join("tpl_evil");
        fs::create_dir_all(&scope).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::write(scope.join("ok.tpl"), "hello").unwrap();
        fs::write(sibling.join("secret.tpl"), "leak").unwrap();
        fs::write(scope.join("cyc.tpl"), "{% include 'cyc.tpl' %}").unwrap();

        assert_eq!(
            render_template("{% include 'ok.tpl' %}", &args, scope.to_str().unwrap()).unwrap(),
            "hello"
        );
        let escape_tpl = format!("{{% include '{}' %}}", sibling.join("secret.tpl").display());
        assert!(render_template(&escape_tpl, &args, scope.to_str().unwrap()).is_err());
        assert!(render_template("{% include 'cyc.tpl' %}", &args, scope.to_str().unwrap()).is_err());
    }
}
