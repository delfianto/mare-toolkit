//! Multi-file authoring directory loader/writer for folderized MARE cards.
//!
//! Layout:
//! - `card.yaml` — core metadata, identity, attributes, appearance, voice,
//!   assets, taxonomy, content_rating, provenance, extensions, integrity
//! - `profile.yaml`  — `profile` object (description, personality, backstory, lists, behavior_rules)
//! - `cast.yaml`     — `cast` array (optional; written when non-empty)
//! - `scene.yaml`    — `scene` object (optional; written when present)
//! - `dialogue.yaml` — `dialogue_examples` array (optional; written when non-empty)
//! - `prompt.yaml`   — `prompt` object (optional; written when present)
//! - `lore.yaml`     — `lore` object (optional; written when present)
//! - `avatar.avif` — main portrait image loose in the card directory
//! - `01.avif`, `02.avif`, ... — additional numbered images in the set (optional)
//! - `README.md` — human-readable attribution (ignored during canonical assembly)

use std::fs;
use std::path::Path;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::MareError;
use crate::schema::CHARACTER_SCHEMA_URI;
use crate::yaml::{parse_yaml_to_value, to_mare_yaml};

/// Entry file inside a folderized MARE card directory.
pub const CORE_FILE: &str = "card.yaml";

/// Mapping from top-level MARE JSON field to its split YAML filename.
pub const SPLIT_PARTS: &[(&str, &str)] = &[
    ("profile", "profile.yaml"),
    ("cast", "cast.yaml"),
    ("scene", "scene.yaml"),
    ("dialogue_examples", "dialogue.yaml"),
    ("prompt", "prompt.yaml"),
    ("lore", "lore.yaml"),
];

/// Return true if `path` looks like a folderized MARE card directory.
pub fn is_card_dir(path: &Path) -> bool {
    path.is_dir() && path.join(CORE_FILE).is_file()
}

/// Assemble a folderized MARE card directory into one complete JSON value.
pub fn load_card_dir(dir: &Path) -> Result<Value, MareError> {
    let core_path = dir.join(CORE_FILE);
    let core_text = fs::read_to_string(&core_path)?;
    let mut root = match parse_yaml_to_value(&core_text)? {
        Value::Object(map) => map,
        _ => {
            return Err(MareError::Yaml(format!(
                "{} must be a YAML mapping",
                core_path.display()
            )));
        }
    };

    // Inject the canonical root schema URI when omitted in folderized card.yaml
    // (card.yaml omits $schema so editors validate it via card-manifest.schema.json).
    root.entry("$schema")
        .or_insert_with(|| Value::String(CHARACTER_SCHEMA_URI.to_string()));

    for (field, file_name) in SPLIT_PARTS {
        let part_path = dir.join(file_name);
        if !part_path.is_file() {
            continue;
        }
        if root.contains_key(*field) {
            return Err(MareError::Yaml(format!(
                "field '{field}' appears in both {CORE_FILE} and {file_name}"
            )));
        }
        let text = fs::read_to_string(&part_path)?;
        let val = parse_yaml_to_value(&text)?;
        root.insert((*field).to_string(), val);
    }

    Ok(Value::Object(root))
}

fn should_write_part(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        _ => true,
    }
}

/// Split a complete MARE JSON value into `card.yaml` plus part YAML files.
/// Returns the list of written filenames.
pub fn write_card_dir(dir: &Path, value: &Value) -> Result<Vec<String>, MareError> {
    let obj = value
        .as_object()
        .ok_or_else(|| MareError::Yaml("MARE card root must be an object".into()))?;
    fs::create_dir_all(dir)?;

    let mut core = Map::new();
    let mut written = Vec::new();

    for (k, v) in obj {
        if k == "$schema" || SPLIT_PARTS.iter().any(|(field, _)| field == k) {
            continue;
        }
        core.insert(k.clone(), v.clone());
    }

    // Write part files first (and remove stale ones for absent/empty fields).
    for (field, file_name) in SPLIT_PARTS {
        let path = dir.join(file_name);
        match obj.get(*field) {
            Some(val) if should_write_part(val) => {
                fs::write(&path, to_mare_yaml(val))?;
                written.push((*file_name).to_string());
            }
            _ => {
                if path.is_file() {
                    fs::remove_file(&path)?;
                }
            }
        }
    }

    fs::write(dir.join(CORE_FILE), to_mare_yaml(&Value::Object(core)))?;
    written.insert(0, CORE_FILE.to_string());
    Ok(written)
}

/// Return filenames inside `dir` that are not canonically formatted.
pub fn unformatted_files_in_dir(dir: &Path) -> Result<Vec<String>, MareError> {
    let mut dirty = Vec::new();
    let mut candidates = vec![CORE_FILE];
    for (_, file_name) in SPLIT_PARTS {
        if dir.join(file_name).is_file() {
            candidates.push(file_name);
        }
    }
    for file_name in candidates {
        let path = dir.join(file_name);
        let raw = fs::read_to_string(&path)?;
        let val = parse_yaml_to_value(&raw)?;
        let formatted = to_mare_yaml(&val);
        if raw != formatted {
            dirty.push(file_name.to_string());
        }
    }
    Ok(dirty)
}

/// Format all YAML files in a card directory in place.
pub fn format_card_dir(dir: &Path) -> Result<Vec<String>, MareError> {
    let value = load_card_dir(dir)?;
    write_card_dir(dir, &value)
}

/// Verify on-disk SHA-256 digests for all entries in `assets[]` of a folderized card.
pub fn verify_dir_asset_hashes(dir: &Path, value: &Value) -> Result<(), MareError> {
    let Some(assets) = value.get("assets").and_then(Value::as_array) else {
        return Ok(());
    };
    for asset in assets {
        let Some(rel_path) = asset.get("path").and_then(Value::as_str) else {
            continue;
        };
        let path = dir.join(rel_path);
        if !path.is_file() {
            return Err(MareError::Integrity(format!(
                "missing referenced asset file '{}'",
                path.display()
            )));
        }
        if let Some(expected) = asset.get("hash").and_then(Value::as_str)
            && let Some(expected_hex) = expected.strip_prefix("sha256:")
        {
            let bytes = fs::read(&path)?;
            let mut h = Sha256::new();
            h.update(&bytes);
            let actual_hex = hex::encode(h.finalize());
            if !actual_hex.eq_ignore_ascii_case(expected_hex) {
                return Err(MareError::Integrity(format!(
                    "asset hash mismatch for '{rel_path}': expected {expected_hex}, got {actual_hex}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::compat::import_tavern_json;
    use crate::integrity::verify_hash;
    use crate::lint::lint_value;

    #[test]
    fn splits_reloads_and_verifies_folderized_card() {
        let imported = import_tavern_json(
            &json!({
                "spec": "chara_card_v2",
                "data": {
                    "name": "Aria Vale",
                    "description": "Age: 24\nGender: Female\nA quiet cartographer.",
                    "first_mes": "Welcome, {{user}}.",
                    "mes_example": "<START>\n{{user}}: Hi\n{{char}}: Hello.",
                    "character_book": {
                        "entries": [{ "keys": ["map"], "content": "Old sea chart.", "enabled": true }]
                    }
                }
            }),
            Some("aria.png"),
        )
        .unwrap();
        let val = serde_json::to_value(&imported.card).unwrap();
        let dir = std::env::temp_dir().join(format!("mare-bundle-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let written = write_card_dir(&dir, &val).unwrap();
        assert!(written.contains(&"card.yaml".into()));
        assert!(written.contains(&"profile.yaml".into()));
        assert!(written.contains(&"scene.yaml".into()));
        assert!(written.contains(&"dialogue.yaml".into()));
        assert!(written.contains(&"lore.yaml".into()));
        assert!(!dir.join("cast.yaml").exists());
        assert!(is_card_dir(&dir));
        assert!(
            !fs::read_to_string(dir.join("card.yaml"))
                .unwrap()
                .contains("$schema:")
        );
        assert!(unformatted_files_in_dir(&dir).unwrap().is_empty());

        let reloaded = load_card_dir(&dir).unwrap();
        assert_eq!(reloaded, val);
        assert!(verify_hash(&reloaded).unwrap());
        assert!(!lint_value(&reloaded).has_errors());

        let _ = fs::remove_dir_all(&dir);
    }
}
