//! Thin PyO3 bindings exposing `mare-core` to Python consumers (e.g. The Bannered Mare).

use std::path::Path;

use mare_core::MareCard;
use mare_core::aicc::import_aicc_bundle as core_import_aicc_bundle;
use mare_core::compat::{
    export_tavern_json as core_export_tavern_json,
    export_tavern_png as core_export_tavern_png,
    export_tavern_v3_json as core_export_tavern_v3_json,
    import_tavern_json as core_import_tavern_json,
    import_tavern_png as core_import_tavern_png,
};
use mare_core::compile::{CompileOptions, compile_card_dir};
use mare_core::container::{
    extract_image_avif as core_extract_image_avif,
    unpack_avif as core_unpack_avif,
    verify_asset_hashes,
};
use mare_core::inspect::{
    inspect_bytes as core_inspect_bytes,
    inspect_dir as core_inspect_dir,
};
use mare_core::integrity::{verify_hash, verify_signature};
use mare_core::lint::lint_value;
use mare_core::template::{RenderContext, render};
use mare_core::yaml::to_mare_yaml;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::{Value, json};

fn to_py_err(e: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(e.to_string())
}

fn json_to_py<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    let raw = serde_json::to_string(value).map_err(to_py_err)?;
    let json_mod = py.import("json")?;
    json_mod.call_method1("loads", (raw,))
}

fn parse_bytes_or_str(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = obj.extract::<Vec<u8>>() {
        Ok(b)
    } else if let Ok(s) = obj.extract::<String>() {
        Ok(s.into_bytes())
    } else {
        Err(PyValueError::new_err("expected bytes or str"))
    }
}

fn load_card_from_bytes_or_str(obj: &Bound<'_, PyAny>) -> PyResult<(Value, MareCard)> {
    let bytes = parse_bytes_or_str(obj)?;
    let value: Value = if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        let unpacked = core_unpack_avif(&bytes).map_err(to_py_err)?;
        serde_json::from_slice(&unpacked.card_json).map_err(to_py_err)?
    } else {
        serde_json::from_slice(&bytes).map_err(to_py_err)?
    };
    let card: MareCard = serde_json::from_value(value.clone()).map_err(to_py_err)?;
    Ok((value, card))
}

#[pyfunction]
fn unpack_avif<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyAny>> {
    let unpacked = core_unpack_avif(data).map_err(to_py_err)?;
    let card: Value = serde_json::from_slice(&unpacked.card_json).map_err(to_py_err)?;
    let items: Vec<Value> = unpacked
        .items
        .iter()
        .map(|i| {
            json!({
                "id": i.id,
                "item_type": String::from_utf8_lossy(&i.item_type),
                "name": i.name,
                "content_type": i.content_type,
                "content_encoding": i.content_encoding,
                "bytes": i.data.len(),
            })
        })
        .collect();
    let payload = json!({
        "primary_item_id": unpacked.primary_item_id,
        "card_item_id": unpacked.card_item_id,
        "image_item_ids": unpacked.image_item_ids,
        "card": card,
        "items": items,
    });
    json_to_py(py, &payload)
}

#[pyfunction]
fn extract_item_bytes<'py>(py: Python<'py>, data: &[u8], item_id: u32) -> PyResult<Bound<'py, PyBytes>> {
    let unpacked = core_unpack_avif(data).map_err(to_py_err)?;
    let item = unpacked
        .items
        .iter()
        .find(|i| i.id == item_id)
        .ok_or_else(|| PyValueError::new_err(format!("item {item_id} not found")))?;
    Ok(PyBytes::new(py, &item.data))
}

#[pyfunction]
fn extract_image_avif<'py>(py: Python<'py>, data: &[u8], item_id: u32) -> PyResult<Bound<'py, PyBytes>> {
    let avif = core_extract_image_avif(data, item_id).map_err(to_py_err)?;
    Ok(PyBytes::new(py, &avif))
}

#[pyfunction]
#[pyo3(signature = (data, *, public_key = None))]
fn verify_avif<'py>(
    py: Python<'py>,
    data: &[u8],
    public_key: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    let unpacked = core_unpack_avif(data).map_err(to_py_err)?;
    let value: Value = serde_json::from_slice(&unpacked.card_json).map_err(to_py_err)?;
    let hash_valid = verify_hash(&value).map_err(to_py_err)?;
    let signature_valid = verify_signature(&value, public_key).map_err(to_py_err)?;
    verify_asset_hashes(&unpacked, &value).map_err(to_py_err)?;
    json_to_py(
        py,
        &json!({
            "hash_valid": hash_valid,
            "signature_valid": signature_valid,
            "assets_valid": true,
        }),
    )
}

#[pyfunction]
fn lint_card<'py>(py: Python<'py>, payload: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let (value, _) = load_card_from_bytes_or_str(payload)?;
    let report = lint_value(&value);
    let list = serde_json::to_value(&report.diagnostics).map_err(to_py_err)?;
    json_to_py(py, &list)
}

#[pyfunction]
#[pyo3(signature = (path, *, key = None, slim = false, allow_errors = false))]
fn compile_dir<'py>(
    py: Python<'py>,
    path: &str,
    key: Option<&str>,
    slim: bool,
    allow_errors: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let compiled = compile_card_dir(
        Path::new(path),
        &CompileOptions {
            signing_key: key.map(String::from),
            slim,
            allow_errors,
        },
    )
    .map_err(to_py_err)?;
    Ok(PyBytes::new(py, &compiled.avif_bytes))
}

#[pyfunction]
#[pyo3(signature = (card_json, text, *, user = "User", seed = 0))]
fn render_template(
    card_json: &Bound<'_, PyAny>,
    text: &str,
    user: &str,
    seed: u64,
) -> PyResult<String> {
    let (_, card) = load_card_from_bytes_or_str(card_json)?;
    let ctx = RenderContext::new(&card).with_user_name(user).with_seed(seed);
    render(text, &ctx).map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (data, *, source_label = None))]
fn import_tavern_png<'py>(
    py: Python<'py>,
    data: &[u8],
    source_label: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    let res = core_import_tavern_png(data, source_label).map_err(to_py_err)?;
    let payload = json!({
        "card": res.card,
        "warnings": res.warnings,
    });
    json_to_py(py, &payload)
}

#[pyfunction]
#[pyo3(signature = (payload, *, source_label = None))]
fn import_tavern_json<'py>(
    py: Python<'py>,
    payload: &Bound<'_, PyAny>,
    source_label: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    let bytes = parse_bytes_or_str(payload)?;
    let raw: Value = serde_json::from_slice(&bytes).map_err(to_py_err)?;
    let res = core_import_tavern_json(&raw, source_label).map_err(to_py_err)?;
    let out = json!({
        "card": res.card,
        "warnings": res.warnings,
    });
    json_to_py(py, &out)
}

#[pyfunction]
#[pyo3(signature = (data, *, source_label = None))]
fn import_aicc_bundle<'py>(
    py: Python<'py>,
    data: &[u8],
    source_label: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    let res = core_import_aicc_bundle(data, source_label, false).map_err(to_py_err)?;
    let assets: Vec<Value> = res
        .assets
        .iter()
        .map(|a| {
            json!({
                "file_name": a.file_name,
                "mime": a.mime,
                "bytes": a.bytes.len(),
            })
        })
        .collect();
    let out = json!({
        "card": res.card,
        "warnings": res.warnings,
        "assets": assets,
    });
    json_to_py(py, &out)
}

#[pyfunction]
#[pyo3(signature = (card_json, *, v3 = false))]
fn export_tavern_json(card_json: &Bound<'_, PyAny>, v3: bool) -> PyResult<String> {
    let (_, card) = load_card_from_bytes_or_str(card_json)?;
    let val = if v3 {
        core_export_tavern_v3_json(&card)
    } else {
        core_export_tavern_json(&card)
    };
    serde_json::to_string_pretty(&val).map_err(to_py_err)
}

#[pyfunction]
fn export_tavern_png<'py>(
    py: Python<'py>,
    card_json: &Bound<'_, PyAny>,
    png_bytes: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let (_, card) = load_card_from_bytes_or_str(card_json)?;
    let out = core_export_tavern_png(&card, png_bytes).map_err(to_py_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (avif_bytes, *, v3 = false))]
fn export_avif_to_tavern_json(avif_bytes: &[u8], v3: bool) -> PyResult<String> {
    let unpacked = core_unpack_avif(avif_bytes).map_err(to_py_err)?;
    let card: MareCard = serde_json::from_slice(&unpacked.card_json).map_err(to_py_err)?;
    let val = if v3 {
        core_export_tavern_v3_json(&card)
    } else {
        core_export_tavern_json(&card)
    };
    serde_json::to_string_pretty(&val).map_err(to_py_err)
}

#[pyfunction]
fn export_avif_to_tavern_png<'py>(
    py: Python<'py>,
    avif_bytes: &[u8],
    png_bytes: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let unpacked = core_unpack_avif(avif_bytes).map_err(to_py_err)?;
    let card: MareCard = serde_json::from_slice(&unpacked.card_json).map_err(to_py_err)?;
    let out = core_export_tavern_png(&card, png_bytes).map_err(to_py_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (data, *, source_label = None, public_key = None))]
fn inspect_bytes<'py>(
    py: Python<'py>,
    data: &[u8],
    source_label: Option<&str>,
    public_key: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    let report = core_inspect_bytes(data, source_label, public_key).map_err(to_py_err)?;
    let val = serde_json::to_value(&report).map_err(to_py_err)?;
    json_to_py(py, &val)
}

#[pyfunction]
#[pyo3(signature = (path, *, public_key = None))]
fn inspect_dir<'py>(
    py: Python<'py>,
    path: &str,
    public_key: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    let report = core_inspect_dir(Path::new(path), public_key).map_err(to_py_err)?;
    let val = serde_json::to_value(&report).map_err(to_py_err)?;
    json_to_py(py, &val)
}

#[pyfunction]
fn format_card_yaml(card_json: &Bound<'_, PyAny>) -> PyResult<String> {
    let bytes = parse_bytes_or_str(card_json)?;
    let val: Value = serde_json::from_slice(&bytes).map_err(to_py_err)?;
    Ok(to_mare_yaml(&val))
}

#[pymodule(name = "mare_core")]
fn mare_core_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(unpack_avif, m)?)?;
    m.add_function(wrap_pyfunction!(extract_item_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(extract_image_avif, m)?)?;
    m.add_function(wrap_pyfunction!(verify_avif, m)?)?;
    m.add_function(wrap_pyfunction!(lint_card, m)?)?;
    m.add_function(wrap_pyfunction!(compile_dir, m)?)?;
    m.add_function(wrap_pyfunction!(render_template, m)?)?;
    m.add_function(wrap_pyfunction!(import_tavern_png, m)?)?;
    m.add_function(wrap_pyfunction!(import_tavern_json, m)?)?;
    m.add_function(wrap_pyfunction!(import_aicc_bundle, m)?)?;
    m.add_function(wrap_pyfunction!(export_tavern_json, m)?)?;
    m.add_function(wrap_pyfunction!(export_tavern_png, m)?)?;
    m.add_function(wrap_pyfunction!(export_avif_to_tavern_json, m)?)?;
    m.add_function(wrap_pyfunction!(export_avif_to_tavern_png, m)?)?;
    m.add_function(wrap_pyfunction!(inspect_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(inspect_dir, m)?)?;
    m.add_function(wrap_pyfunction!(format_card_yaml, m)?)?;
    Ok(())
}
