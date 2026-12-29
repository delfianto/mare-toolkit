//! YAML 1.2 authoring format parser and literal-block emitter for `*.mare.yaml`.
//!
//! Wire/container serialization inside `.avif` and integrity hashing remain
//! canonical RFC 8785 (JCS) JSON; YAML is purely a human-friendly authoring view
//! with real newlines (`|-` / `|` block scalars) and `# yaml-language-server`
//! schema validation.

use saphyr::{LoadableYamlNode as _, Scalar, Yaml};
use serde_json::{Map, Number, Value};

use crate::error::MareError;

/// Top-level field order for readable MARE card YAML files.
const TOP_LEVEL_ORDER: &[&str] = &[
    "$schema",
    "spec",
    "spec_version",
    "id",
    "actor_kind",
    "revision",
    "created_at",
    "updated_at",
    "identity",
    "attributes",
    "appearance",
    "profile",
    "voice",
    "scene",
    "dialogue_examples",
    "prompt",
    "lore",
    "assets",
    "taxonomy",
    "content_rating",
    "provenance",
    "i18n",
    "extensions",
    "integrity",
];

/// Parse a single-document YAML 1.2 string into a `serde_json::Value`.
pub fn parse_yaml_to_value(input: &str) -> Result<Value, MareError> {
    let docs = Yaml::load_from_str(input).map_err(|e| MareError::Yaml(e.to_string()))?;
    if docs.len() != 1 {
        return Err(MareError::Yaml(format!(
            "expected exactly 1 YAML document, found {}",
            docs.len()
        )));
    }
    yaml_to_json(&docs[0])
}

fn scalar_to_json(scalar: &Scalar<'_>) -> Result<Value, MareError> {
    match scalar {
        Scalar::Null => Ok(Value::Null),
        Scalar::Boolean(b) => Ok(Value::Bool(*b)),
        Scalar::Integer(i) => Ok(Value::Number((*i).into())),
        Scalar::FloatingPoint(f) => Number::from_f64(f.into_inner())
            .map(Value::Number)
            .ok_or_else(|| MareError::Yaml("non-finite float is not valid in MARE".into())),
        Scalar::String(s) => Ok(Value::String(s.clone().into_owned())),
    }
}

fn yaml_to_json(node: &Yaml<'_>) -> Result<Value, MareError> {
    match node {
        Yaml::Value(scalar) => scalar_to_json(scalar),
        Yaml::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(yaml_to_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Yaml::Mapping(map) => {
            let mut obj = Map::with_capacity(map.len());
            for (k, v) in map {
                let key = match k {
                    Yaml::Value(Scalar::String(s)) => s.clone().into_owned(),
                    Yaml::Representation(s, _, _) => s.clone().into_owned(),
                    other => {
                        return Err(MareError::Yaml(format!(
                            "YAML mapping key must be a string, got {other:?}"
                        )));
                    }
                };
                obj.insert(key, yaml_to_json(v)?);
            }
            Ok(Value::Object(obj))
        }
        Yaml::Tagged(_, inner) => yaml_to_json(inner),
        Yaml::Representation(s, _, _) => Ok(Value::String(s.clone().into_owned())),
        Yaml::Alias(_) => Err(MareError::Yaml("YAML aliases are not supported".into())),
        Yaml::BadValue => Err(MareError::Yaml("invalid YAML value".into())),
    }
}

/// Emit a JSON value as clean, deterministic YAML 1.2 with literal block scalars
/// for multiline strings and a `# yaml-language-server` directive when `$schema`
/// is present.
pub fn to_mare_yaml(value: &Value) -> String {
    let mut out = String::new();
    if let Some(schema_url) = value.get("$schema").and_then(Value::as_str) {
        out.push_str("# yaml-language-server: $schema=");
        out.push_str(schema_url);
        out.push('\n');
    }
    write_value(&mut out, value, 0, true);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn ordered_keys(map: &Map<String, Value>, top_level: bool) -> Vec<&String> {
    if !top_level {
        return map.keys().collect();
    }
    let mut keys: Vec<&String> = Vec::with_capacity(map.len());
    for wanted in TOP_LEVEL_ORDER {
        if let Some((k, _)) = map.get_key_value(*wanted) {
            keys.push(k);
        }
    }
    for k in map.keys() {
        if !TOP_LEVEL_ORDER.contains(&k.as_str()) {
            keys.push(k);
        }
    }
    keys
}

fn write_value(out: &mut String, value: &Value, indent: usize, top_level: bool) {
    match value {
        Value::Null => out.push_str("null\n"),
        Value::Bool(b) => {
            out.push_str(if *b { "true" } else { "false" });
            out.push('\n');
        }
        Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push('\n');
        }
        Value::String(s) => write_string(out, s, indent),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in items {
                write_indent(out, indent);
                out.push('-');
                match item {
                    Value::Object(m) if !m.is_empty() => {
                        out.push(' ');
                        write_mapping_inline_first(out, m, indent + 2);
                    }
                    Value::Array(a) if !a.is_empty() => {
                        out.push('\n');
                        write_value(out, item, indent + 2, false);
                    }
                    _ => {
                        out.push(' ');
                        write_value(out, item, indent + 2, false);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            for key in ordered_keys(map, top_level) {
                let val = &map[key];
                write_indent(out, indent);
                write_key(out, key);
                out.push(':');
                write_map_entry_value(out, val, indent + 2);
            }
        }
    }
}

fn write_mapping_inline_first(out: &mut String, map: &Map<String, Value>, indent: usize) {
    let keys = ordered_keys(map, false);
    for (idx, key) in keys.iter().enumerate() {
        if idx > 0 {
            write_indent(out, indent);
        }
        write_key(out, key);
        out.push(':');
        write_map_entry_value(out, &map[*key], indent + 2);
    }
}

fn write_map_entry_value(out: &mut String, val: &Value, next_indent: usize) {
    match val {
        Value::Object(m) if !m.is_empty() => {
            out.push('\n');
            write_value(out, val, next_indent, false);
        }
        Value::Array(a) if !a.is_empty() => {
            out.push('\n');
            write_value(out, val, next_indent, false);
        }
        _ => {
            out.push(' ');
            write_value(out, val, next_indent, false);
        }
    }
}

fn write_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn write_key(out: &mut String, key: &str) {
    if needs_quoting(key) {
        out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\"")));
    } else {
        out.push_str(key);
    }
}

fn can_use_block_scalar(s: &str) -> bool {
    if !s.contains('\n') {
        return false;
    }
    if s.chars()
        .any(|c| c == '\r' || (c.is_control() && c != '\n' && c != '\t'))
    {
        return false;
    }
    // Avoid block scalars on whitespace-only strings where chomping is subtle.
    !s.trim().is_empty()
}

fn write_string(out: &mut String, s: &str, indent: usize) {
    if can_use_block_scalar(s) {
        let chomp = if s.ends_with("\n\n") {
            "+"
        } else if s.ends_with('\n') {
            ""
        } else {
            "-"
        };
        let body = s.strip_suffix('\n').unwrap_or(s);
        let first_non_empty = body.split('\n').find(|line| !line.is_empty());
        let needs_indent_indicator = first_non_empty.is_some_and(|l| l.starts_with(' '));
        out.push('|');
        if needs_indent_indicator {
            out.push('2');
        }
        out.push_str(chomp);
        out.push('\n');

        let content_indent = if needs_indent_indicator {
            // `|2` means content indent is relative to parent (indent - 2 + 2 = indent).
            indent
        } else {
            indent
        };
        for line in body.split('\n') {
            if !line.is_empty() {
                write_indent(out, content_indent);
                out.push_str(line);
            }
            out.push('\n');
        }
        return;
    }

    if needs_quoting(s) {
        out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")));
    } else {
        out.push_str(s);
    }
    out.push('\n');
}

fn needs_quoting(s: &str) -> bool {
    if s.is_empty() || s.starts_with(char::is_whitespace) || s.ends_with(char::is_whitespace) {
        return true;
    }
    if s.chars().any(char::is_control) {
        return true;
    }
    if matches!(
        s.to_ascii_lowercase().as_str(),
        "null" | "~" | "true" | "false" | ".inf" | "+.inf" | "-.inf" | ".nan"
    ) {
        return true;
    }
    // Quote numbers and YAML 1.1 bool-ish strings so editors and parsers stay strict.
    if matches!(s.to_ascii_lowercase().as_str(), "yes" | "no" | "on" | "off") {
        return true;
    }
    if s.parse::<f64>().is_ok() || s.starts_with("0x") || s.starts_with("0o") {
        return true;
    }
    let first = s.chars().next().unwrap_or('\0');
    if matches!(
        first,
        '-' | '?'
            | ':'
            | ','
            | '['
            | ']'
            | '{'
            | '}'
            | '#'
            | '&'
            | '*'
            | '!'
            | '|'
            | '>'
            | '\''
            | '"'
            | '%'
            | '@'
            | '`'
    ) {
        return true;
    }
    s.contains(": ") || s.contains(" #") || s.ends_with(':')
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn round_trips_block_scalars_and_tricky_strings() {
        let input = json!({
            "$schema": "https://mare.spec/schema/1.0/character.schema.json",
            "spec": "mare",
            "spec_version": "1.0.0",
            "identity": {
                "display_name": "Elara: Voss",
                "reference_token": "Elara"
            },
            "profile": {
                "description": "Line one\n  Indented line two\n\nLine four with \"quotes\" and {char}.",
                "notes": "Trailing newline\n",
                "double_nl": "Two newlines\n\n"
            },
            "edge_cases": [
                "",
                "true",
                "false",
                "null",
                "yes",
                "no",
                "19",
                "1.0",
                " leading",
                "trailing ",
                "{char} smiles",
                "key: value",
                "hash # comment",
                "with\rcrlf"
            ],
            "count": 42,
            "flag": true,
            "empty": null,
            "list": []
        });

        let yaml = to_mare_yaml(&input);
        assert!(yaml.starts_with(
            "# yaml-language-server: $schema=https://mare.spec/schema/1.0/character.schema.json\n"
        ));
        assert!(yaml.contains("description: |-\n"));
        assert!(yaml.contains("notes: |\n"));
        assert!(yaml.contains("double_nl: |+\n"));

        let parsed = parse_yaml_to_value(&yaml).unwrap();
        assert_eq!(parsed, input);
    }
}
