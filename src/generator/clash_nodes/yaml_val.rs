//! Ordered YAML value tree and single-pass flow/block emitter for Clash exports.

use std::fmt::Write;

/// Ordered YAML value tree enabling single-pass flow, compact, or block emission.
#[derive(Debug, Clone)]
pub(crate) enum YamlVal {
    Null,
    Raw(String),
    Str(String),
    QuotedStr(String),
    Int(i64),
    Uint(u64),
    Bool(bool),
    Seq(Vec<YamlVal>),
    Map(Vec<(String, YamlVal)>),
}

impl YamlVal {
    /// Appends this value in compact YAML flow notation (`{k: v}` / `[a, b]`).
    pub(crate) fn emit_flow(&self, out: &mut String) {
        match self {
            Self::Null => out.push('~'),
            Self::Raw(s) => out.push_str(s),
            Self::Str(s) => out.push_str(&yaml_scalar(s)),
            Self::QuotedStr(s) => out.push_str(&yaml_quote_always(s)),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Uint(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Seq(items) => emit_flow_seq(items, out),
            Self::Map(entries) => emit_flow_map(entries, out),
        }
    }

    /// Appends this value in block YAML notation starting at `indent` spaces.
    pub(crate) fn emit_block(&self, indent: usize, out: &mut String) {
        match self {
            Self::Seq(items) if !items.is_empty() => emit_block_seq(items, indent, out),
            Self::Map(entries) if !entries.is_empty() => {
                emit_block_map_entries(entries, indent, false, out);
            }
            other => {
                other.emit_flow(out);
                out.push('\n');
            }
        }
    }
}

fn emit_block_seq(items: &[YamlVal], indent: usize, out: &mut String) {
    for item in items {
        push_spaces(out, indent);
        out.push_str("- ");
        match item {
            YamlVal::Map(entries) if !entries.is_empty() => {
                emit_block_map_entries(entries, indent + 2, true, out);
            }
            other => {
                other.emit_flow(out);
                out.push('\n');
            }
        }
    }
}

/// Formats a YAML scalar safely, double-quoting ambiguous, numeric, or special strings.
pub(crate) fn yaml_scalar(s: &str) -> String {
    if needs_yaml_quotes(s) {
        yaml_quote_always(s)
    } else {
        s.to_string()
    }
}

/// Always wraps `s` in double quotes with YAML 1.2 escape sequences.
pub(crate) fn yaml_quote_always(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Formats a YAML key name, quoting only when necessary.
pub(crate) fn yaml_key(k: &str) -> String {
    if k.is_empty() || k.contains([':', '#', '{', '}', '[', ']', ',', '"', '\'', '\n', '\r']) {
        yaml_quote_always(k)
    } else {
        k.to_string()
    }
}

/// Returns `true` if `s` must be quoted to round-trip safely through YAML 1.1/1.2 parsers.
fn needs_yaml_quotes(s: &str) -> bool {
    if s.is_empty() || s.starts_with(char::is_whitespace) || s.ends_with(char::is_whitespace) {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off" | "y" | "n"
            | ".inf" | "-.inf" | "+.inf" | ".nan"
    ) {
        return true;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) || s.parse::<f64>().is_ok() {
        return true;
    }
    if lower.starts_with("0x") || lower.starts_with("0o") || lower.starts_with("0b") {
        return true;
    }
    if s.starts_with(['-', '?', '!', '&', '*', '@', '`', '%', '|', '>', '\'', '"', '#']) {
        return true;
    }
    if s.ends_with(':') || s.contains(": ") || s.contains(" #") {
        return true;
    }
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '#' | '?' | '{' | '}' | '[' | ']' | ',' | '&' | '*' | '!' | '%' | '|' | '>' | '<' | '"' | '\'' | '\\'
            )
    })
}

fn emit_flow_seq(items: &[YamlVal], out: &mut String) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        item.emit_flow(out);
    }
    out.push(']');
}

fn emit_flow_map(entries: &[(String, YamlVal)], out: &mut String) {
    out.push('{');
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&yaml_key(k));
        out.push_str(": ");
        v.emit_flow(out);
    }
    out.push('}');
}

fn emit_block_map_entries(
    entries: &[(String, YamlVal)],
    indent: usize,
    skip_first_indent: bool,
    out: &mut String,
) {
    for (idx, (k, v)) in entries.iter().enumerate() {
        if !(idx == 0 && skip_first_indent) {
            push_spaces(out, indent);
        }
        out.push_str(&yaml_key(k));
        match v {
            YamlVal::Map(sub) if !sub.is_empty() => {
                out.push_str(":\n");
                emit_block_map_entries(sub, indent + 2, false, out);
            }
            YamlVal::Seq(sub) if !sub.is_empty() => {
                out.push_str(":\n");
                v.emit_block(indent + 2, out);
                let _ = sub;
            }
            other => {
                out.push_str(": ");
                other.emit_flow(out);
                out.push('\n');
            }
        }
    }
}

fn push_spaces(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}
