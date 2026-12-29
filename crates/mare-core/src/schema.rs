//! Vendored MARE 1.0 JSON Schemas and offline draft 2020-12 validator.

use jsonschema::{Draft, Resource, Validator};
use serde_json::Value;

use crate::error::MareError;

/// Canonical base URI for the 1.0 schema set.
pub const SCHEMA_BASE_URI: &str =
    "https://raw.githubusercontent.com/delfianto/mare-toolkit/main/spec/schema/1.0/";

/// Canonical URI of the root character schema.
pub const CHARACTER_SCHEMA_URI: &str = "https://raw.githubusercontent.com/delfianto/mare-toolkit/main/spec/schema/1.0/character.schema.json";

const SCHEMAS: &[(&str, &str)] = &[
    (
        "character.schema.json",
        include_str!("../../../spec/schema/1.0/character.schema.json"),
    ),
    (
        "card-manifest.schema.json",
        include_str!("../../../spec/schema/1.0/card-manifest.schema.json"),
    ),
    (
        "common.schema.json",
        include_str!("../../../spec/schema/1.0/common.schema.json"),
    ),
    (
        "identity.schema.json",
        include_str!("../../../spec/schema/1.0/identity.schema.json"),
    ),
    (
        "attributes.schema.json",
        include_str!("../../../spec/schema/1.0/attributes.schema.json"),
    ),
    (
        "lore.schema.json",
        include_str!("../../../spec/schema/1.0/lore.schema.json"),
    ),
    (
        "asset.schema.json",
        include_str!("../../../spec/schema/1.0/asset.schema.json"),
    ),
    (
        "provenance.schema.json",
        include_str!("../../../spec/schema/1.0/provenance.schema.json"),
    ),
    (
        "integrity.schema.json",
        include_str!("../../../spec/schema/1.0/integrity.schema.json"),
    ),
];

/// List the embedded schema filenames in the 1.0 set.
pub fn list_schemas() -> Vec<&'static str> {
    SCHEMAS.iter().map(|(name, _)| *name).collect()
}

/// Return the raw JSON text of a vendored 1.0 schema file.
pub fn get_schema(name: &str) -> Option<&'static str> {
    let normalized = name.strip_suffix(".schema.json").unwrap_or(name);
    let target = format!("{normalized}.schema.json");
    SCHEMAS
        .iter()
        .find(|(file, _)| *file == target)
        .map(|(_, content)| *content)
}

/// Build an offline draft 2020-12 validator for MARE 1.0 cards.
pub fn build_validator() -> Result<Validator, MareError> {
    let mut resources = Vec::with_capacity(SCHEMAS.len());
    let mut root = None;

    for (name, raw) in SCHEMAS {
        let value: Value =
            serde_json::from_str(raw).map_err(|e| MareError::Schema(format!("{name}: {e}")))?;
        let uri = format!("{SCHEMA_BASE_URI}{name}");
        if *name == "character.schema.json" {
            root = Some(value.clone());
        }
        let resource = Resource::from_contents(value);
        resources.push((uri, resource));
    }

    let root = root.ok_or_else(|| MareError::Schema("missing character.schema.json".into()))?;
    let registry = jsonschema::Registry::new()
        .extend(resources)
        .map_err(|e| MareError::Schema(e.to_string()))?
        .prepare()
        .map_err(|e| MareError::Schema(e.to_string()))?;
    jsonschema::options()
        .with_draft(Draft::Draft202012)
        .with_registry(&registry)
        .build(&root)
        .map_err(|e| MareError::Schema(e.to_string()))
}
