//! Folderized MARE card compiler: merges YAML parts + loose AVIF images + optional
//! extra assets into one self-contained, verified, zstd-compressed `.avif` container.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::bundle::load_card_dir;
use crate::container::{AvifImageInput, ExtraItemInput, pack_multi_avif};
use crate::error::MareError;
use crate::integrity::{sign_card, stamp_hash};
use crate::lint::{LintReport, lint_value};
use crate::model::{Asset, MareCard};

/// Options controlling [`compile_card_dir`].
#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
    /// Optional Ed25519 secret key (base64url) to sign the compiled artifact.
    pub signing_key: Option<String>,
    /// Drop `provenance.notes` and non-MARE `extensions` from the compiled payload.
    /// Defaults to `false` (lossless).
    pub slim: bool,
    /// Allow compilation even if the assembled card has lint errors.
    pub allow_errors: bool,
}

/// Output produced by [`compile_card_dir`].
#[derive(Debug, Clone)]
pub struct CompiledCard {
    pub avif_bytes: Vec<u8>,
    pub image_count: usize,
    pub extra_item_count: usize,
    pub report: LintReport,
}

fn is_avatar_asset(asset: &Asset) -> bool {
    asset.id == "avatar" || asset.role == "portrait" || asset.path == "avatar.avif"
}

fn is_numbered_avif(file_name: &str) -> bool {
    let Some(stem) = file_name.strip_suffix(".avif") else {
        return false;
    };
    !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit())
}

fn infer_mime(path: &str) -> &'static str {
    match path
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "avif" => "image/avif",
        "opus" => "audio/opus",
        "ogg" => "audio/ogg",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "webp" => "image/webp",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        _ => "application/octet-stream",
    }
}

fn build_item_name(asset: &Asset, is_primary: bool, gallery_idx: usize) -> String {
    if is_primary {
        return "avatar".into();
    }
    if let Some(expr) = &asset.expression {
        return format!("expr:{expr}");
    }
    if asset.mime == "image/avif" {
        return format!("img:{gallery_idx:02}");
    }
    format!("{}:{}", asset.role, asset.id)
}

/// Compile a folderized MARE card directory (`card.yaml` + split parts + `avatar.avif` +
/// optional numbered `01.avif`, `02.avif`, ... and media files) into one self-contained `.avif`.
pub fn compile_card_dir(dir: &Path, options: &CompileOptions) -> Result<CompiledCard, MareError> {
    let raw_value = load_card_dir(dir)?;
    let mut card: MareCard = serde_json::from_value(raw_value)?;

    if options.slim {
        card.provenance.notes = None;
        card.extensions.clear();
    }

    // Collect declared assets (putting avatar first so it always becomes pitm = 1).
    let mut ordered_assets: Vec<Asset> = card.assets.clone();
    if let Some(pos) = ordered_assets.iter().position(is_avatar_asset) {
        let avatar = ordered_assets.remove(pos);
        ordered_assets.insert(0, avatar);
    }

    let mut seen_paths: HashSet<String> = ordered_assets.iter().map(|a| a.path.clone()).collect();

    // Auto-discover loose avatar.avif and numbered NN.avif files not yet declared in card.yaml.
    let avatar_path = dir.join("avatar.avif");
    if avatar_path.is_file() && seen_paths.insert("avatar.avif".into()) {
        ordered_assets.insert(
            0,
            Asset {
                id: "avatar".into(),
                role: "portrait".into(),
                path: "avatar.avif".into(),
                mime: "image/avif".into(),
                width: None,
                height: None,
                bytes: None,
                hash: None,
                derived_from: None,
                expression: None,
                set: None,
            },
        );
    }

    let mut extra_avifs: Vec<String> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_numbered_avif(&name) && !seen_paths.contains(&name) {
            extra_avifs.push(name);
        }
    }
    extra_avifs.sort();
    for name in extra_avifs {
        seen_paths.insert(name.clone());
        let stem = name.strip_suffix(".avif").unwrap_or(&name);
        ordered_assets.push(Asset {
            id: format!("img_{stem}"),
            role: "gallery".into(),
            path: name,
            mime: "image/avif".into(),
            width: None,
            height: None,
            bytes: None,
            hash: None,
            derived_from: None,
            expression: None,
            set: None,
        });
    }

    let mut avif_inputs = Vec::new();
    let mut avif_asset_indices = Vec::new();
    let mut extra_inputs = Vec::new();
    let mut extra_asset_indices = Vec::new();
    let mut gallery_idx = 1usize;

    for (idx, asset) in ordered_assets.iter().enumerate() {
        if asset.path.starts_with("#item=") {
            return Err(MareError::Container(format!(
                "asset '{}' already uses fragment path '{}'; compile requires on-disk files",
                asset.id, asset.path
            )));
        }
        let file_path = dir.join(&asset.path);
        let bytes = fs::read(&file_path).map_err(|e| {
            MareError::Container(format!(
                "failed to read asset '{}' at {}: {e}",
                asset.id,
                file_path.display()
            ))
        })?;
        let mime = if asset.mime.is_empty() {
            infer_mime(&asset.path).to_string()
        } else {
            asset.mime.clone()
        };
        if mime == "image/avif" {
            let is_primary = avif_inputs.is_empty();
            let name = build_item_name(asset, is_primary, gallery_idx);
            if !is_primary {
                gallery_idx += 1;
            }
            avif_inputs.push(AvifImageInput { name, bytes });
            avif_asset_indices.push(idx);
        } else {
            extra_inputs.push(ExtraItemInput {
                name: build_item_name(asset, false, gallery_idx),
                content_type: mime,
                content_encoding: None,
                bytes,
            });
            extra_asset_indices.push(idx);
        }
    }

    if avif_inputs.is_empty() {
        return Err(MareError::Container(format!(
            "no AVIF images found in {} (add avatar.avif)",
            dir.display()
        )));
    }

    let image_count = avif_inputs.len();
    let extra_item_count = extra_inputs.len();
    let mut report_out = LintReport::default();

    let avif_bytes = pack_multi_avif(&avif_inputs, &extra_inputs, |img_metas, extra_metas| {
        for (slot, meta) in avif_asset_indices.iter().zip(img_metas.iter()) {
            let asset = &mut ordered_assets[*slot];
            asset.path = format!("#item={}", meta.id);
            asset.bytes = Some(meta.bytes);
            asset.hash = Some(meta.hash.clone());
            if asset.width.is_none() {
                asset.width = meta.width;
            }
            if asset.height.is_none() {
                asset.height = meta.height;
            }
        }
        for (slot, meta) in extra_asset_indices.iter().zip(extra_metas.iter()) {
            let asset = &mut ordered_assets[*slot];
            asset.path = format!("#item={}", meta.id);
            asset.bytes = Some(meta.bytes);
            asset.hash = Some(meta.hash.clone());
        }
        card.assets = ordered_assets;

        if let Some(sk) = &options.signing_key {
            sign_card(&mut card, sk)?;
        } else {
            stamp_hash(&mut card)?;
        }

        let val = serde_json::to_value(&card)?;
        let report = lint_value(&val);
        if report.has_errors() && !options.allow_errors {
            let first_errs = report
                .errors()
                .take(5)
                .map(|d| format!("[{}] {}: {}", d.code, d.path, d.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(MareError::Schema(format!(
                "refusing to compile card with {} lint error(s): {first_errs}",
                report.errors().count()
            )));
        }
        report_out = report;
        Ok(val)
    })?;

    Ok(CompiledCard {
        avif_bytes,
        image_count,
        extra_item_count,
        report: report_out,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::bundle::write_card_dir;
    use crate::compat::import_tavern_json;
    use crate::container::{
        build_synthetic_avif_with_dims, extract_image_avif, unpack_avif, verify_asset_hashes,
    };
    use crate::integrity::{generate_keypair, verify_hash, verify_signature};

    #[test]
    fn compiles_folder_with_auto_discovered_images_and_signs() {
        let dir = std::env::temp_dir().join(format!("mare-compile-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let imported = import_tavern_json(
            &json!({
                "spec": "chara_card_v2",
                "data": {
                    "name": "Aria Vale",
                    "description": "Age: 24\nGender: Female\nA quiet cartographer.",
                    "first_mes": "Welcome, {{user}}.",
                    "creator_notes": "Keep this by default."
                }
            }),
            Some("aria.png"),
        )
        .unwrap();
        let val = serde_json::to_value(&imported.card).unwrap();
        write_card_dir(&dir, &val).unwrap();
        fs::write(
            dir.join("avatar.avif"),
            build_synthetic_avif_with_dims(b"av1-avatar", 128, 128),
        )
        .unwrap();
        fs::write(
            dir.join("01.avif"),
            build_synthetic_avif_with_dims(b"av1-extra-1", 256, 128),
        )
        .unwrap();

        let (sk, pk) = generate_keypair().unwrap();
        let compiled = compile_card_dir(
            &dir,
            &CompileOptions {
                signing_key: Some(sk),
                slim: false,
                allow_errors: false,
            },
        )
        .unwrap();
        assert_eq!(compiled.image_count, 2);
        assert!(!compiled.report.has_errors());

        let unpacked = unpack_avif(&compiled.avif_bytes).unwrap();
        assert_eq!(unpacked.image_item_ids.len(), 2);
        let card_val: Value = serde_json::from_slice(&unpacked.card_json).unwrap();
        assert!(verify_hash(&card_val).unwrap());
        assert!(verify_signature(&card_val, Some(&pk)).unwrap());
        verify_asset_hashes(&unpacked, &card_val).unwrap();
        assert_eq!(
            card_val
                .pointer("/provenance/notes")
                .and_then(Value::as_str),
            Some("Keep this by default.")
        );

        // Standalone extraction recovers item #2 bytes verbatim.
        let standalone =
            extract_image_avif(&compiled.avif_bytes, unpacked.image_item_ids[1]).unwrap();
        assert!(standalone.starts_with(&[0, 0, 0, 28, b'f', b't', b'y', b'p']));

        // --slim strips provenance.notes cleanly.
        let slimmed = compile_card_dir(
            &dir,
            &CompileOptions {
                signing_key: None,
                slim: true,
                allow_errors: false,
            },
        )
        .unwrap();
        let slim_val: Value =
            serde_json::from_slice(&unpack_avif(&slimmed.avif_bytes).unwrap().card_json).unwrap();
        assert!(slim_val.pointer("/provenance/notes").is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
