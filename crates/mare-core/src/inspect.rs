//! Read-only deep analysis and inspection for MARE containers, raw card folders,
//! YAML/JSON sources, TavernCard V1/V2/V3 PNG/JSON files, and `.aicc` ZIP bundles.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::aicc::import_aicc_bundle;
use crate::bundle::{CORE_FILE, SPLIT_PARTS, load_card_dir, unformatted_files_in_dir};
use crate::compat::{import_tavern_json, import_tavern_png, read_png_text_chunks};
use crate::compat_parse::is_html_blob;
use crate::container::{UnpackedAvif, item_dimensions_map, unpack_avif, verify_asset_hashes};
use crate::error::MareError;
use crate::integrity::{canonical_bytes, sha256_prefixed, verify_hash, verify_signature};
use crate::lint::{Diagnostic, lint_value};
use crate::yaml::parse_yaml_to_value;

static MARE_MACRO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{[a-zA-Z_][a-zA-Z0-9_.:-]*\}").expect("valid macro regex"));
static LEGACY_MACRO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{[a-zA-Z_][a-zA-Z0-9_.:-]*\}\}").expect("valid legacy regex"));

/// Structured read-only inspection report for any supported card format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionReport {
    pub source_kind: String,
    pub source_label: Option<String>,
    pub detected_spec: String,
    pub raw_bytes: usize,
    pub container: Option<ContainerSummary>,
    pub integrity: IntegritySummary,
    pub lint: LintSummary,
    pub conversion_warnings: Vec<String>,
    pub fields: FieldCoverage,
    pub macros: MacroSummary,
    pub tokens: TokenEstimate,
    pub card: Value,
    pub raw_source: Option<Value>,
}

/// Container/package details (AVIF items, folder files, PNG chunks, or AICC files).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContainerSummary {
    pub primary_item_id: Option<u32>,
    pub card_item_id: Option<u32>,
    pub card_json_bytes: Option<usize>,
    pub card_compressed_bytes: Option<usize>,
    pub compression_ratio: Option<f64>,
    pub image_count: usize,
    pub items: Vec<InspectedItem>,
    pub files: Vec<InspectedFile>,
    pub png_chunks: Vec<PngChunkSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectedItem {
    pub id: u32,
    pub item_type: String,
    pub name: String,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub bytes: usize,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub is_primary: bool,
    pub is_image: bool,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectedFile {
    pub path: String,
    pub role: String,
    pub bytes: usize,
    pub formatted: Option<bool>,
    pub hash_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PngChunkSummary {
    pub keyword: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntegritySummary {
    pub hash_present: bool,
    pub hash_valid: Option<bool>,
    pub hash_value: Option<String>,
    pub hash_error: Option<String>,
    pub signature_present: bool,
    pub signature_valid: Option<bool>,
    pub key_id: Option<String>,
    pub signature_error: Option<String>,
    pub assets_valid: Option<bool>,
    pub asset_errors: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LintSummary {
    pub error_count: usize,
    pub warning_count: usize,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FieldCoverage {
    pub display_name: String,
    pub reference_token: String,
    pub aliases: Vec<String>,
    pub actor_kind: String,
    pub species: Option<String>,
    pub gender: Option<String>,
    pub age: Option<String>,
    pub pronouns: Option<String>,
    pub has_appearance: bool,
    pub personality_facet_count: usize,
    pub used_personality_text_fallback: bool,
    pub behavior_rule_count: usize,
    pub cast_count: usize,
    pub greeting_count: usize,
    pub dialogue_example_count: usize,
    pub dialogue_turn_count: usize,
    pub lore_entry_count: usize,
    pub has_system_prompt: bool,
    pub has_post_history: bool,
    pub has_depth_prompt: bool,
    pub has_voice: bool,
    pub has_content_rating: bool,
    pub tag_count: usize,
    pub extension_keys: Vec<String>,
    pub asset_count: usize,
    pub unparsed_html_detected: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MacroSummary {
    pub mare_macros: BTreeMap<String, usize>,
    pub legacy_macros: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenEstimate {
    pub description: usize,
    pub personality: usize,
    pub backstory: usize,
    pub behavior_rules: usize,
    pub cast: usize,
    pub scenario: usize,
    pub greetings: usize,
    pub dialogue_examples: usize,
    pub prompt: usize,
    pub lore: usize,
    pub total_permanent: usize,
    pub total_all: usize,
}

fn approx_tokens(text: &str) -> usize {
    text.chars().count().div_ceil(4)
}

fn str_field<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn build_integrity_summary(value: &Value, public_key: Option<&str>) -> IntegritySummary {
    let hash_value = value
        .pointer("/integrity/hash")
        .and_then(Value::as_str)
        .map(String::from);
    let hash_present = hash_value.is_some();
    let (hash_valid, hash_error) = if hash_present {
        match verify_hash(value) {
            Ok(valid) => (Some(valid), None),
            Err(e) => (Some(false), Some(e.to_string())),
        }
    } else {
        (None, None)
    };

    let key_id = value
        .pointer("/integrity/signature/key_id")
        .and_then(Value::as_str)
        .map(String::from);
    let signature_present = key_id.is_some();
    let (signature_valid, signature_error) = if signature_present {
        match verify_signature(value, public_key) {
            Ok(valid) => (Some(valid), None),
            Err(e) => (Some(false), Some(e.to_string())),
        }
    } else {
        (None, None)
    };

    IntegritySummary {
        hash_present,
        hash_valid,
        hash_value,
        hash_error,
        signature_present,
        signature_valid,
        key_id,
        signature_error,
        assets_valid: None,
        asset_errors: Vec::new(),
    }
}

fn build_lint_summary(value: &Value, extra_errors: &[(&str, &str, String)]) -> LintSummary {
    let mut report = lint_value(value);
    for (code, path, msg) in extra_errors {
        report.push_error(code, *path, msg.clone());
    }
    let error_count = report.errors().count();
    let warning_count = report.warnings().count();
    LintSummary {
        error_count,
        warning_count,
        diagnostics: report.diagnostics,
    }
}

fn collect_macros_from_text(text: &str, macros: &mut MacroSummary) {
    for m in LEGACY_MACRO_RE.find_iter(text) {
        *macros
            .legacy_macros
            .entry(m.as_str().to_string())
            .or_insert(0) += 1;
    }
    // Strip double-brace runs before counting single-brace MARE macros so {{char}} isn't double-counted.
    let stripped = LEGACY_MACRO_RE.replace_all(text, "");
    for m in MARE_MACRO_RE.find_iter(&stripped) {
        *macros
            .mare_macros
            .entry(m.as_str().to_string())
            .or_insert(0) += 1;
    }
}

fn collect_macros_from_value(value: &Value, macros: &mut MacroSummary) {
    match value {
        Value::String(s) => collect_macros_from_text(s, macros),
        Value::Array(items) => {
            for item in items {
                collect_macros_from_value(item, macros);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_macros_from_value(v, macros);
            }
        }
        _ => {}
    }
}

fn build_field_coverage(card_val: &Value, raw_source: Option<&Value>) -> FieldCoverage {
    let identity = card_val.get("identity");
    let display_name = identity
        .and_then(|i| i.get("display_name"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let reference_token = identity
        .and_then(|i| i.get("reference_token"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let aliases = identity
        .and_then(|i| i.get("aliases"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let pronouns = identity
        .and_then(|i| i.get("pronouns"))
        .and_then(Value::as_object)
        .and_then(|p| {
            let sub = p.get("subject").and_then(Value::as_str)?;
            let obj = p.get("object").and_then(Value::as_str).unwrap_or("");
            Some(if obj.is_empty() {
                sub.to_string()
            } else {
                format!("{sub}/{obj}")
            })
        });

    let species = str_field(card_val, "/attributes/species/value").map(String::from);
    let gender = str_field(card_val, "/attributes/gender/custom")
        .or_else(|| str_field(card_val, "/attributes/gender/value"))
        .map(String::from);
    let age = card_val
        .pointer("/attributes/age/value")
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
        .or_else(|| str_field(card_val, "/attributes/age/descriptor").map(String::from));

    let personality_facet_count = card_val
        .pointer("/profile/personality")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let used_personality_text_fallback =
        personality_facet_count == 0 && str_field(card_val, "/profile/personality_text").is_some();

    let dialogue_examples = card_val
        .get("dialogue_examples")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let dialogue_turn_count: usize = dialogue_examples
        .iter()
        .filter_map(|ex| ex.get("turns").and_then(Value::as_array))
        .map(Vec::len)
        .sum();

    let extension_keys = card_val
        .get("extensions")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    let unparsed_html_detected = raw_source
        .and_then(|r| {
            r.pointer("/data/personality")
                .or_else(|| r.get("personality"))
                .or_else(|| r.pointer("/data/description"))
                .or_else(|| r.get("description"))
        })
        .and_then(Value::as_str)
        .is_some_and(is_html_blob)
        || str_field(card_val, "/profile/personality_text").is_some_and(is_html_blob);

    FieldCoverage {
        display_name,
        reference_token,
        aliases,
        actor_kind: str_field(card_val, "/actor_kind")
            .unwrap_or("character")
            .to_string(),
        species,
        gender,
        age,
        pronouns,
        has_appearance: card_val.get("appearance").is_some_and(|v| !v.is_null()),
        personality_facet_count,
        used_personality_text_fallback,
        behavior_rule_count: card_val
            .pointer("/profile/behavior_rules")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        cast_count: card_val
            .get("cast")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        greeting_count: card_val
            .pointer("/scene/greetings")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        dialogue_example_count: dialogue_examples.len(),
        dialogue_turn_count,
        lore_entry_count: card_val
            .pointer("/lore/entries")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        has_system_prompt: str_field(card_val, "/prompt/system").is_some(),
        has_post_history: str_field(card_val, "/prompt/post_history").is_some(),
        has_depth_prompt: str_field(card_val, "/prompt/depth_prompt/text").is_some(),
        has_voice: card_val.get("voice").is_some_and(|v| !v.is_null()),
        has_content_rating: card_val.get("content_rating").is_some_and(|v| !v.is_null()),
        tag_count: card_val
            .pointer("/taxonomy/tags")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        extension_keys,
        asset_count: card_val
            .get("assets")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        unparsed_html_detected,
    }
}

fn json_text_tokens(value: Option<&Value>) -> usize {
    match value {
        Some(Value::String(s)) => approx_tokens(s),
        Some(other) if !other.is_null() => approx_tokens(&other.to_string()),
        _ => 0,
    }
}

fn estimate_tokens(card_val: &Value) -> TokenEstimate {
    let description = json_text_tokens(card_val.pointer("/profile/description"));
    let personality = json_text_tokens(card_val.pointer("/profile/personality"))
        + json_text_tokens(card_val.pointer("/profile/personality_text"));
    let backstory = json_text_tokens(card_val.pointer("/profile/backstory"));
    let behavior_rules = json_text_tokens(card_val.pointer("/profile/behavior_rules"));
    let cast = json_text_tokens(card_val.get("cast"));
    let scenario = json_text_tokens(card_val.pointer("/scene/scenario"));
    let greetings = json_text_tokens(card_val.pointer("/scene/greetings"));
    let dialogue_examples = json_text_tokens(card_val.get("dialogue_examples"));
    let prompt = json_text_tokens(card_val.pointer("/prompt/system"))
        + json_text_tokens(card_val.pointer("/prompt/post_history"))
        + json_text_tokens(card_val.pointer("/prompt/depth_prompt/text"));
    let lore = json_text_tokens(card_val.pointer("/lore/entries"));
    let total_permanent =
        description + personality + backstory + behavior_rules + cast + scenario + prompt;
    let total_all = total_permanent + greetings + dialogue_examples + lore;
    TokenEstimate {
        description,
        personality,
        backstory,
        behavior_rules,
        cast,
        scenario,
        greetings,
        dialogue_examples,
        prompt,
        lore,
        total_permanent,
        total_all,
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

struct ReportMeta<'a> {
    source_kind: &'a str,
    source_label: Option<&'a str>,
    detected_spec: String,
    raw_bytes: usize,
    container: Option<ContainerSummary>,
    integrity: IntegritySummary,
    conversion_warnings: Vec<String>,
}

fn finalize_report(
    mut meta: ReportMeta<'_>,
    extra_errors: &[(&str, &str, String)],
    card: Value,
    raw_source: Option<Value>,
) -> InspectionReport {
    let lint = build_lint_summary(&card, extra_errors);
    if meta.integrity.assets_valid.is_none() && !extra_errors.is_empty() {
        meta.integrity.assets_valid = Some(false);
    }
    let fields = build_field_coverage(&card, raw_source.as_ref());
    let mut macros = MacroSummary::default();
    collect_macros_from_value(&card, &mut macros);
    if let Some(raw) = &raw_source {
        let mut raw_macros = MacroSummary::default();
        collect_macros_from_value(raw, &mut raw_macros);
        for (k, v) in raw_macros.legacy_macros {
            macros.legacy_macros.entry(k).or_insert(v);
        }
    }
    let tokens = estimate_tokens(&card);
    InspectionReport {
        source_kind: meta.source_kind.into(),
        source_label: meta.source_label.map(String::from),
        detected_spec: meta.detected_spec,
        raw_bytes: meta.raw_bytes,
        container: meta.container,
        integrity: meta.integrity,
        lint,
        conversion_warnings: meta.conversion_warnings,
        fields,
        macros,
        tokens,
        card,
        raw_source,
    }
}

fn detect_mare_spec(card: &Value) -> String {
    let spec = card.get("spec").and_then(Value::as_str).unwrap_or("mare");
    let ver = card
        .get("spec_version")
        .and_then(Value::as_str)
        .unwrap_or("1.0.0");
    format!("{spec} {ver}")
}

fn detect_tavern_spec(raw: &Value) -> String {
    if let Some(spec) = raw.get("spec").and_then(Value::as_str) {
        let ver = raw
            .get("spec_version")
            .and_then(Value::as_str)
            .unwrap_or("");
        return if ver.is_empty() {
            spec.to_string()
        } else {
            format!("{spec} {ver}")
        };
    }
    if raw.get("data").is_some_and(Value::is_object) {
        "chara_card_v2 (implicit)".into()
    } else {
        "chara_card_v1".into()
    }
}

fn build_avif_container_summary(raw_bytes: &[u8], unpacked: &UnpackedAvif) -> ContainerSummary {
    let dims_map = item_dimensions_map(raw_bytes).unwrap_or_default();
    let img_set: BTreeSet<u32> = unpacked.image_item_ids.iter().copied().collect();
    let mut card_compressed_bytes = None;
    let items = unpacked
        .items
        .iter()
        .map(|item| {
            if item.id == unpacked.card_item_id {
                card_compressed_bytes = Some(item.data.len());
            }
            let (width, height) = dims_map.get(&item.id).copied().unwrap_or((None, None));
            InspectedItem {
                id: item.id,
                item_type: String::from_utf8_lossy(&item.item_type).into_owned(),
                name: item.name.clone(),
                content_type: item.content_type.clone(),
                content_encoding: item.content_encoding.clone(),
                bytes: item.data.len(),
                width,
                height,
                is_primary: item.id == unpacked.primary_item_id,
                is_image: img_set.contains(&item.id),
                hash: sha256_prefixed(&item.data),
            }
        })
        .collect();
    let card_json_bytes = Some(unpacked.card_json.len());
    let compression_ratio = match (card_compressed_bytes, card_json_bytes) {
        (Some(comp), Some(raw)) if raw > 0 => Some(round3(comp as f64 / raw as f64)),
        _ => None,
    };
    ContainerSummary {
        primary_item_id: Some(unpacked.primary_item_id),
        card_item_id: Some(unpacked.card_item_id),
        card_json_bytes,
        card_compressed_bytes,
        compression_ratio,
        image_count: unpacked.image_item_ids.len(),
        items,
        files: Vec::new(),
        png_chunks: Vec::new(),
    }
}

fn inspect_mare_avif(
    bytes: &[u8],
    source_label: Option<&str>,
    public_key: Option<&str>,
) -> Result<InspectionReport, MareError> {
    let unpacked = unpack_avif(bytes)?;
    let card: Value = serde_json::from_slice(&unpacked.card_json)?;
    let container = build_avif_container_summary(bytes, &unpacked);
    let mut integrity = build_integrity_summary(&card, public_key);
    let mut extra_errors = Vec::new();
    match verify_asset_hashes(&unpacked, &card) {
        Ok(()) => integrity.assets_valid = Some(true),
        Err(e) => {
            integrity.assets_valid = Some(false);
            integrity.asset_errors.push(e.to_string());
            extra_errors.push(("asset-hash-mismatch", "/assets", e.to_string()));
        }
    }
    Ok(finalize_report(
        ReportMeta {
            source_kind: "mare-avif",
            source_label,
            detected_spec: detect_mare_spec(&card),
            raw_bytes: bytes.len(),
            container: Some(container),
            integrity,
            conversion_warnings: Vec::new(),
        },
        &extra_errors,
        card,
        None,
    ))
}

fn inspect_mare_value(
    source_kind: &str,
    raw_bytes: usize,
    card: Value,
    source_label: Option<&str>,
    public_key: Option<&str>,
) -> InspectionReport {
    let integrity = build_integrity_summary(&card, public_key);
    let card_json_bytes = canonical_bytes(&card).ok().map(|b| b.len());
    let container = card_json_bytes.map(|sz| ContainerSummary {
        card_json_bytes: Some(sz),
        ..ContainerSummary::default()
    });
    finalize_report(
        ReportMeta {
            source_kind,
            source_label,
            detected_spec: detect_mare_spec(&card),
            raw_bytes,
            container,
            integrity,
            conversion_warnings: Vec::new(),
        },
        &[],
        card,
        None,
    )
}

fn inspect_tavern_png_bytes(
    bytes: &[u8],
    source_label: Option<&str>,
) -> Result<InspectionReport, MareError> {
    let chunks = read_png_text_chunks(bytes)?;
    let png_chunks: Vec<PngChunkSummary> = chunks
        .iter()
        .map(|(k, v)| PngChunkSummary {
            keyword: k.clone(),
            bytes: v.len(),
        })
        .collect();
    let encoded = chunks
        .get("ccv3")
        .or_else(|| chunks.get("chara"))
        .ok_or_else(|| MareError::TavernCard("PNG has no 'chara' or 'ccv3' tEXt chunk".into()))?;
    let decoded = BASE64_STD
        .decode(encoded.trim())
        .map_err(|e| MareError::TavernCard(format!("invalid base64 payload: {e}")))?;
    let raw_source: Value = serde_json::from_slice(&decoded)?;
    let detected_spec = detect_tavern_spec(&raw_source);
    let imported = import_tavern_png(bytes, source_label)?;
    let card = serde_json::to_value(&imported.card)?;
    let integrity = build_integrity_summary(&card, None);
    let container = ContainerSummary {
        image_count: 1,
        png_chunks,
        ..ContainerSummary::default()
    };
    Ok(finalize_report(
        ReportMeta {
            source_kind: "tavern-png",
            source_label,
            detected_spec,
            raw_bytes: bytes.len(),
            container: Some(container),
            integrity,
            conversion_warnings: imported.warnings,
        },
        &[],
        card,
        Some(raw_source),
    ))
}

fn inspect_tavern_json_value(
    raw_bytes: usize,
    raw_source: Value,
    source_label: Option<&str>,
) -> Result<InspectionReport, MareError> {
    let detected_spec = detect_tavern_spec(&raw_source);
    let imported = import_tavern_json(&raw_source, source_label)?;
    let card = serde_json::to_value(&imported.card)?;
    let integrity = build_integrity_summary(&card, None);
    Ok(finalize_report(
        ReportMeta {
            source_kind: "tavern-json",
            source_label,
            detected_spec,
            raw_bytes,
            container: None,
            integrity,
            conversion_warnings: imported.warnings,
        },
        &[],
        card,
        Some(raw_source),
    ))
}

fn inspect_aicc_bytes(
    bytes: &[u8],
    source_label: Option<&str>,
) -> Result<InspectionReport, MareError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| MareError::Aicc(format!("invalid ZIP container: {e}")))?;
    let mut manifest_bytes = Vec::new();
    archive
        .by_name("manifest.json")
        .map_err(|e| MareError::Aicc(format!("missing manifest.json: {e}")))?
        .read_to_end(&mut manifest_bytes)?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)?;

    let mut files = Vec::new();
    let expected_hashes: BTreeMap<String, String> = manifest
        .pointer("/integrity/files")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default();

    let names: Vec<String> = archive
        .file_names()
        .filter_map(|r| r.ok().map(|c| c.into_owned()))
        .collect();
    let mut asset_errors = Vec::new();
    let mut raw_source = None;
    for name in names {
        if name.ends_with('/') {
            continue;
        }
        let mut buf = Vec::new();
        archive
            .by_name(&name)
            .map_err(|e| MareError::Aicc(format!("failed reading '{name}': {e}")))?
            .read_to_end(&mut buf)?;
        let hash_status = expected_hashes.get(&name).map(|exp| {
            let mut h = Sha256::new();
            h.update(&buf);
            let actual = hex::encode(h.finalize());
            if actual.eq_ignore_ascii_case(exp) {
                "valid".to_string()
            } else {
                asset_errors.push(format!("hash mismatch for '{name}'"));
                "mismatch".to_string()
            }
        });
        if name.ends_with("/aicc.json") && raw_source.is_none() {
            raw_source = serde_json::from_slice(&buf).ok();
        }
        let role = if name == "manifest.json" {
            "manifest"
        } else if name.ends_with("/aicc.json") {
            "card"
        } else if name.starts_with("assets/") {
            "asset"
        } else {
            "other"
        };
        files.push(InspectedFile {
            path: name,
            role: role.into(),
            bytes: buf.len(),
            formatted: None,
            hash_status,
        });
    }

    let imported = import_aicc_bundle(bytes, source_label, true)?;
    let card = serde_json::to_value(&imported.card)?;
    let mut integrity = build_integrity_summary(&card, None);
    integrity.assets_valid = Some(asset_errors.is_empty());
    integrity.asset_errors = asset_errors;
    let container = ContainerSummary {
        image_count: imported
            .assets
            .iter()
            .filter(|a| a.mime.starts_with("image/"))
            .count(),
        files,
        ..ContainerSummary::default()
    };
    Ok(finalize_report(
        ReportMeta {
            source_kind: "aicc-bundle",
            source_label,
            detected_spec: "aicc_card 1.0".into(),
            raw_bytes: bytes.len(),
            container: Some(container),
            integrity,
            conversion_warnings: imported.warnings,
        },
        &[],
        card,
        raw_source,
    ))
}

/// Inspect raw bytes of any supported card format without modifying or importing it.
pub fn inspect_bytes(
    bytes: &[u8],
    source_label: Option<&str>,
    public_key: Option<&str>,
) -> Result<InspectionReport, MareError> {
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return inspect_mare_avif(bytes, source_label, public_key);
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return inspect_tavern_png_bytes(bytes, source_label);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return inspect_aicc_bytes(bytes, source_label);
    }

    let text = std::str::from_utf8(bytes)
        .map_err(|_| MareError::Schema("input is neither AVIF, PNG, ZIP, nor UTF-8 text".into()))?;
    let ext = source_label
        .and_then(|s| s.rsplit('.').next())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if ext == "yaml" || ext == "yml" {
        let val = parse_yaml_to_value(text)?;
        return Ok(inspect_mare_value(
            "mare-yaml",
            bytes.len(),
            val,
            source_label,
            public_key,
        ));
    }

    if let Ok(val) = serde_json::from_str::<Value>(text) {
        if val.get("spec").and_then(Value::as_str) == Some(crate::SPEC_NAME) {
            return Ok(inspect_mare_value(
                "mare-json",
                bytes.len(),
                val,
                source_label,
                public_key,
            ));
        }
        return inspect_tavern_json_value(bytes.len(), val, source_label);
    }

    let val = parse_yaml_to_value(text)?;
    Ok(inspect_mare_value(
        "mare-yaml",
        bytes.len(),
        val,
        source_label,
        public_key,
    ))
}

fn dir_file_role(name: &str) -> &'static str {
    if name == CORE_FILE {
        "manifest"
    } else if SPLIT_PARTS.iter().any(|(_, f)| *f == name) {
        "part"
    } else if name == "avatar.avif" {
        "avatar"
    } else if name.ends_with(".avif") {
        "image"
    } else if name.eq_ignore_ascii_case("README.md") {
        "readme"
    } else {
        "asset"
    }
}

/// Inspect a folderized raw MARE card directory without modifying or compiling it.
pub fn inspect_dir(dir: &Path, public_key: Option<&str>) -> Result<InspectionReport, MareError> {
    let card = load_card_dir(dir)?;
    let dirty_files: BTreeSet<String> = unformatted_files_in_dir(dir)?.into_iter().collect();
    let asset_hashes: BTreeMap<String, String> = card
        .get("assets")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|a| {
                    let path = a.get("path").and_then(Value::as_str)?;
                    let hash = a.get("hash").and_then(Value::as_str)?;
                    Some((path.to_string(), hash.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();

    let mut files = Vec::new();
    let mut raw_bytes = 0usize;
    let mut image_count = 0usize;
    let mut asset_errors = Vec::new();
    let mut extra_errors = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let data = fs::read(entry.path())?;
        raw_bytes += data.len();
        let role = dir_file_role(&name);
        if matches!(role, "avatar" | "image") {
            image_count += 1;
        }
        let formatted = matches!(role, "manifest" | "part").then(|| !dirty_files.contains(&name));
        let hash_status = asset_hashes.get(&name).map(|expected| {
            let actual = sha256_prefixed(&data);
            if actual.eq_ignore_ascii_case(expected) {
                "valid".to_string()
            } else {
                let msg =
                    format!("asset hash mismatch for '{name}': expected {expected}, got {actual}");
                asset_errors.push(msg.clone());
                extra_errors.push(("asset-hash-mismatch", "/assets", msg));
                "mismatch".to_string()
            }
        });
        files.push(InspectedFile {
            path: name,
            role: role.into(),
            bytes: data.len(),
            formatted,
            hash_status,
        });
    }

    for rel_path in asset_hashes.keys() {
        if !rel_path.starts_with("#item=") && !dir.join(rel_path).is_file() {
            let msg = format!("missing referenced asset file '{rel_path}'");
            asset_errors.push(msg.clone());
            extra_errors.push(("asset-missing", "/assets", msg));
        }
    }

    let mut integrity = build_integrity_summary(&card, public_key);
    integrity.assets_valid = Some(asset_errors.is_empty());
    integrity.asset_errors = asset_errors;
    let card_json_bytes = canonical_bytes(&card).ok().map(|b| b.len());
    let container = ContainerSummary {
        card_json_bytes,
        image_count,
        files,
        ..ContainerSummary::default()
    };
    let label = dir.file_name().map(|s| s.to_string_lossy().into_owned());
    Ok(finalize_report(
        ReportMeta {
            source_kind: "mare-dir",
            source_label: label.as_deref(),
            detected_spec: detect_mare_spec(&card),
            raw_bytes,
            container: Some(container),
            integrity,
            conversion_warnings: Vec::new(),
        },
        &extra_errors,
        card,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::bundle::write_card_dir;
    use crate::compat::write_png_text_chunk;
    use crate::compile::{CompileOptions, compile_card_dir};
    use crate::container::build_synthetic_avif_with_dims;

    fn minimal_png() -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        out
    }

    #[test]
    fn inspects_tavern_png_raw_dir_and_compiled_avif() {
        let v2 = json!({
            "spec": "chara_card_v2",
            "spec_version": "2.0",
            "data": {
                "name": "Nora Finch",
                "description": "Age: 26\nGender: Female\nA calm archivist.",
                "personality": "- Careful: Checks every ledger.",
                "first_mes": "Welcome, {{user}}.",
                "tags": ["slice of life"]
            }
        });
        let encoded = BASE64_STD.encode(serde_json::to_vec(&v2).unwrap());
        let png = write_png_text_chunk(&minimal_png(), "chara", &encoded).unwrap();

        let st_report = inspect_bytes(&png, Some("nora.png"), None).unwrap();
        assert_eq!(st_report.source_kind, "tavern-png");
        assert_eq!(st_report.fields.display_name, "Nora Finch");
        assert_eq!(st_report.fields.age.as_deref(), Some("26"));
        assert_eq!(st_report.fields.personality_facet_count, 1);
        assert!(st_report.macros.mare_macros.contains_key("{user}"));
        assert!(st_report.macros.legacy_macros.contains_key("{{user}}"));
        assert!(st_report.raw_source.is_some());
        assert_eq!(st_report.lint.error_count, 0);

        let dir = std::env::temp_dir().join(format!("mare-inspect-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        write_card_dir(&dir, &st_report.card).unwrap();
        fs::write(
            dir.join("avatar.avif"),
            build_synthetic_avif_with_dims(b"av1-avatar", 128, 96),
        )
        .unwrap();

        let dir_report = inspect_dir(&dir, None).unwrap();
        assert_eq!(dir_report.source_kind, "mare-dir");
        assert_eq!(dir_report.integrity.hash_valid, Some(true));
        assert_eq!(dir_report.integrity.assets_valid, Some(true));
        assert_eq!(dir_report.container.as_ref().unwrap().image_count, 1);

        let compiled = compile_card_dir(&dir, &CompileOptions::default()).unwrap();
        let avif_report = inspect_bytes(&compiled.avif_bytes, Some("nora.avif"), None).unwrap();
        assert_eq!(avif_report.source_kind, "mare-avif");
        assert_eq!(avif_report.integrity.hash_valid, Some(true));
        assert_eq!(avif_report.integrity.assets_valid, Some(true));
        let container = avif_report.container.unwrap();
        assert_eq!(container.image_count, 1);
        assert!(container.compression_ratio.is_some());
        assert_eq!(container.items[0].width, Some(128));
        assert_eq!(container.items[0].height, Some(96));

        let _ = fs::remove_dir_all(&dir);
    }
}
