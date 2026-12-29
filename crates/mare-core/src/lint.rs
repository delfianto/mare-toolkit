//! Two-layer validation: JSON Schema (structural) + semantic linting.

use std::collections::HashSet;

use chrono::DateTime;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::integrity::{verify_hash, verify_signature};
use crate::schema::build_validator;

/// Diagnostic severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

/// Single validation or lint finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    pub path: String,
    pub message: String,
}

/// Combined result from schema validation and semantic checks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LintReport {
    pub diagnostics: Vec<Diagnostic>,
}

impl LintReport {
    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
    }

    pub fn has_errors(&self) -> bool {
        self.errors().next().is_some()
    }

    pub fn has_warnings(&self) -> bool {
        self.warnings().next().is_some()
    }

    pub fn push_error(&mut self, code: &str, path: impl Into<String>, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            code: code.into(),
            path: path.into(),
            message: message.into(),
        });
    }

    pub fn push_warning(
        &mut self,
        code: &str,
        path: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Warning,
            code: code.into(),
            path: path.into(),
            message: message.into(),
        });
    }
}

/// Validate a JSON card document against the MARE 1.0 schema and semantic rules.
pub fn lint_value(value: &Value) -> LintReport {
    let mut report = LintReport::default();

    match build_validator() {
        Ok(validator) => {
            for err in validator.iter_errors(value) {
                let path = err.instance_path().to_string();
                report.push_error(
                    "schema",
                    if path.is_empty() { "/" } else { &path },
                    err.to_string(),
                );
            }
        }
        Err(err) => {
            report.push_error("schema-init", "/", err.to_string());
            return report;
        }
    }

    check_schema_version_agreement(value, &mut report);
    check_timestamps(value, &mut report);
    check_reference_token(value, &mut report);
    check_personality(value, &mut report);
    check_default_greeting(value, &mut report);
    check_legacy_macros(value, &mut report);
    check_content_rating(value, &mut report);
    check_extensions(value, &mut report);
    check_integrity(value, &mut report);

    report
}

fn check_schema_version_agreement(value: &Value, report: &mut LintReport) {
    let Some(schema_url) = value.get("$schema").and_then(Value::as_str) else {
        return;
    };
    let Some(spec_version) = value.get("spec_version").and_then(Value::as_str) else {
        return;
    };
    let mut parts = spec_version.split('.');
    let (Some(major), Some(minor)) = (parts.next(), parts.next()) else {
        return;
    };
    let expected_segment = format!("/{major}.{minor}/");
    if !schema_url.contains(&expected_segment) {
        report.push_warning(
            "schema-version-mismatch",
            "/$schema",
            format!(
                "$schema '{schema_url}' does not match spec_version '{spec_version}' (expected '{expected_segment}')"
            ),
        );
    }
}

fn check_timestamps(value: &Value, report: &mut LintReport) {
    let (Some(created), Some(updated)) = (
        value.get("created_at").and_then(Value::as_str),
        value.get("updated_at").and_then(Value::as_str),
    ) else {
        return;
    };
    let (Ok(c), Ok(u)) = (
        DateTime::parse_from_rfc3339(created),
        DateTime::parse_from_rfc3339(updated),
    ) else {
        return;
    };
    if u < c {
        report.push_error(
            "timestamp-order",
            "/updated_at",
            format!("updated_at ({updated}) is earlier than created_at ({created})"),
        );
    }
}

fn check_reference_token(value: &Value, report: &mut LintReport) {
    if let Some(token) = value
        .pointer("/identity/reference_token")
        .and_then(Value::as_str)
        && token.chars().count() > 40
    {
        report.push_warning(
            "long-reference-token",
            "/identity/reference_token",
            format!(
                "reference_token is {} chars; keep it short so {{char}} stays token-like",
                token.chars().count()
            ),
        );
    }
}

fn check_personality(value: &Value, report: &mut LintReport) {
    let has_facets = value
        .pointer("/profile/personality")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_text = value
        .pointer("/profile/personality_text")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if has_text && !has_facets {
        report.push_warning(
            "personality-text-fallback",
            "/profile/personality_text",
            "uses unstructured personality_text instead of profile.personality[] facets",
        );
    }
}

fn check_default_greeting(value: &Value, report: &mut LintReport) {
    let Some(default_id) = value
        .pointer("/scene/default_greeting")
        .and_then(Value::as_str)
    else {
        return;
    };
    let ids: HashSet<&str> = value
        .pointer("/scene/greetings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|g| g.get("id").and_then(Value::as_str))
        .collect();
    if !ids.contains(default_id) {
        report.push_error(
            "missing-default-greeting",
            "/scene/default_greeting",
            format!("default_greeting '{default_id}' does not match any entry in scene.greetings"),
        );
    }
}

fn check_legacy_macros(value: &Value, report: &mut LintReport) {
    let Ok(re) = Regex::new(r"\{\{[a-zA-Z_][a-zA-Z0-9_.:-]*\}\}") else {
        return;
    };
    let mut scan_string = |path: &str, text: &str| {
        if let Some(m) = re.find(text) {
            report.push_warning(
                "legacy-macro",
                path,
                format!("found legacy double-brace macro '{}'", m.as_str()),
            );
        }
    };

    for ptr in [
        "/profile/description",
        "/profile/personality_text",
        "/profile/backstory",
        "/scene/scenario",
        "/prompt/system",
        "/prompt/post_history",
        "/prompt/depth_prompt/text",
    ] {
        if let Some(text) = value.pointer(ptr).and_then(Value::as_str) {
            scan_string(ptr, text);
        }
    }
    if let Some(rules) = value
        .pointer("/profile/behavior_rules")
        .and_then(Value::as_array)
    {
        for (i, r) in rules.iter().enumerate() {
            if let Some(text) = r.get("rule").and_then(Value::as_str) {
                scan_string(&format!("/profile/behavior_rules/{i}/rule"), text);
            }
        }
    }
    if let Some(cast) = value.pointer("/cast").and_then(Value::as_array) {
        for (i, c) in cast.iter().enumerate() {
            for field in ["appearance", "personality", "backstory", "voice", "notes"] {
                if let Some(text) = c.get(field).and_then(Value::as_str) {
                    scan_string(&format!("/cast/{i}/{field}"), text);
                }
            }
        }
    }
    if let Some(greetings) = value.pointer("/scene/greetings").and_then(Value::as_array) {
        for (i, g) in greetings.iter().enumerate() {
            if let Some(text) = g.get("content").and_then(Value::as_str) {
                scan_string(&format!("/scene/greetings/{i}/content"), text);
            }
        }
    }
    if let Some(entries) = value.pointer("/lore/entries").and_then(Value::as_array) {
        for (i, e) in entries.iter().enumerate() {
            if let Some(text) = e.get("content").and_then(Value::as_str) {
                scan_string(&format!("/lore/entries/{i}/content"), text);
            }
        }
    }
}

fn check_content_rating(value: &Value, report: &mut LintReport) {
    if value.get("content_rating").is_some() {
        return;
    }
    let adult_terms = [
        "nsfw", "explicit", "smut", "erotica", "sexy", "mature", "noncon",
    ];
    let has_adult_tag = value
        .pointer("/taxonomy/tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|t| adult_terms.contains(&t));
    if has_adult_tag {
        report.push_warning(
            "missing-content-rating",
            "/content_rating",
            "card carries adult-oriented tags without a content_rating object",
        );
    }
}

fn check_extensions(value: &Value, report: &mut LintReport) {
    let Some(exts) = value.get("extensions").and_then(Value::as_object) else {
        return;
    };
    for (key, ext_val) in exts {
        if !key.contains('.') {
            report.push_warning(
                "extension-namespace",
                format!("/extensions/{key}"),
                "extension key should use reverse-DNS namespacing",
            );
        }
        let has_schema = ext_val
            .as_object()
            .and_then(|o| o.get("schema"))
            .and_then(Value::as_str)
            .is_some();
        if !has_schema {
            report.push_warning(
                "extension-missing-schema",
                format!("/extensions/{key}"),
                "extension namespace has no declared 'schema' URL",
            );
        }
    }
}

fn check_integrity(value: &Value, report: &mut LintReport) {
    if let Err(err) = verify_hash(value) {
        report.push_error(
            "integrity-hash-mismatch",
            "/integrity/hash",
            err.to_string(),
        );
    }
    if let Some(key_id) = value
        .pointer("/integrity/signature/key_id")
        .and_then(Value::as_str)
        && key_id.starts_with("ed25519:")
        && let Err(err) = verify_signature(value, None)
    {
        report.push_error(
            "integrity-signature-invalid",
            "/integrity/signature",
            err.to_string(),
        );
    }
}
