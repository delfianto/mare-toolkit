use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use mare_core::MareCard;
use mare_core::aicc::import_aicc_bundle;
use mare_core::bundle::{
    format_card_dir, is_card_dir, load_card_dir, unformatted_files_in_dir, verify_dir_asset_hashes,
    write_card_dir,
};
use mare_core::compat::{
    export_tavern_json, export_tavern_png, import_tavern_json, import_tavern_png,
};
use mare_core::compile::{CompileOptions, compile_card_dir};
use mare_core::container::{
    extract_image_avif, pack_card_into_avif, unpack_avif, verify_asset_hashes,
};
use mare_core::inspect::{inspect_bytes, inspect_dir};
use mare_core::integrity::{
    canonical_bytes, compute_card_hash, generate_keypair, sign_card, stamp_hash, verify_hash,
    verify_signature,
};
use mare_core::lint::{Severity, lint_value};
use mare_core::schema::{get_schema, list_schemas};
use mare_core::template::{RenderContext, render};
use mare_core::yaml::{parse_yaml_to_value, to_mare_yaml};
use serde_json::Value;

#[derive(Parser)]
#[command(
    name = "mare",
    version = concat!(env!("CARGO_PKG_VERSION"), " (spec mare 1.0.0)"),
    about = "CLI for linting, converting, signing, and packing MARE character cards"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate a .mare.yaml, .mare.json, .json, or .avif card against MARE 1.0 schema and lint rules.
    Lint {
        path: PathBuf,
        /// Treat warnings as a failing exit status.
        #[arg(long)]
        strict: bool,
        /// Emit diagnostics as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Deep read-only analysis of a MARE .avif, raw card folder, YAML/JSON, ST PNG/JSON, or .aicc bundle.
    Inspect {
        path: PathBuf,
        /// Optional Ed25519 public key file or base64url string for signature verification.
        #[arg(long)]
        key: Option<String>,
        /// Emit the full inspection report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Format a card authoring file (.mare.yaml uses |- block scalars; .json uses JCS or --pretty).
    Fmt {
        path: PathBuf,
        /// Format JSON with 2-space indentation instead of compact JCS bytes.
        #[arg(long)]
        pretty: bool,
        /// Exit non-zero if the file is not already formatted.
        #[arg(long)]
        check: bool,
    },
    /// Compute the JCS SHA-256 integrity hash of a card.
    Hash {
        path: PathBuf,
        /// Update integrity.hash in place (YAML/JSON authoring files only).
        #[arg(long)]
        write: bool,
    },
    /// Generate a new Ed25519 signing keypair (base64url).
    Keygen {
        /// Write the secret key to a file instead of printing it to stdout.
        #[arg(long)]
        secret_out: Option<PathBuf>,
    },
    /// Sign a YAML or JSON card with an Ed25519 secret key (path or base64url string).
    Sign {
        path: PathBuf,
        #[arg(long)]
        key: String,
    },
    /// Verify a card's integrity hash and optional Ed25519 signature.
    Verify {
        path: PathBuf,
        /// Public key file or base64url string (required for non-inline key_id).
        #[arg(long)]
        key: Option<String>,
    },
    /// Compile a folderized card directory (YAML + avatar.avif + 01.avif...) into one self-contained .avif.
    Compile {
        dir: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Optional Ed25519 secret key (path or base64url) to sign the compiled artifact.
        #[arg(long)]
        key: Option<String>,
        /// Strip provenance.notes and third-party extensions from the compiled payload (default: lossless).
        #[arg(long)]
        slim: bool,
        /// Skip refusing cards with lint errors.
        #[arg(long)]
        allow_errors: bool,
    },
    /// Embed canonical zstd-compressed MARE JSON into an existing .avif container.
    Pack {
        card: PathBuf,
        /// Input AVIF image carrying the avatar pixels (defaults to <card>/avatar.avif for card folders).
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
        /// Skip refusing cards with lint errors.
        #[arg(long)]
        allow_errors: bool,
    },
    /// Extract card source and standalone images/items from a compiled .avif card.
    Unpack {
        avif: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Write extracted card as JSON instead of YAML.
        #[arg(long)]
        json: bool,
        /// Split extracted card into folderized YAML files (card.yaml + profile.yaml + ...).
        #[arg(long)]
        dir: bool,
    },
    /// Convert between TavernCard V1/V2/V3 (.png/.json), .aicc bundles, and MARE (.mare.yaml/.mare.json/.avif/dir).
    Convert {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, value_enum)]
        to: Option<ConvertTarget>,
        /// Base PNG image used when exporting a TavernCard .png.
        #[arg(long)]
        image: Option<PathBuf>,
        /// Extract embedded assets (e.g. from .aicc bundles) next to the output file.
        #[arg(long)]
        extract_assets: bool,
        /// Write a folderized multi-YAML card directory (card.yaml + profile.yaml + ...).
        #[arg(long)]
        dir: bool,
    },
    /// Render a mare-tmpl@1 template string against a card.
    Render {
        card: PathBuf,
        #[arg(long)]
        text: String,
        #[arg(long, default_value = "User")]
        user: String,
        #[arg(long, default_value_t = 0)]
        seed: u64,
    },
    /// Print or list the vendored MARE 1.0 JSON Schemas.
    Schema {
        /// Schema name (e.g. character, common, lore). Omit to list all schemas.
        #[arg(long)]
        part: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ConvertTarget {
    Mare,
    Tavern,
}

fn is_avif(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("avif"))
}

fn is_png(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("png"))
}

fn is_aicc(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("aicc"))
}

fn is_yaml(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
}

fn load_card_value(path: &Path) -> Result<(Value, Option<mare_core::container::UnpackedAvif>)> {
    if is_card_dir(path) {
        let value = load_card_dir(path)?;
        return Ok((value, None));
    }
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    if is_avif(path) {
        let unpacked = unpack_avif(&raw)?;
        let value: Value = serde_json::from_slice(&unpacked.card_json)
            .context("invalid JSON inside AVIF card item")?;
        Ok((value, Some(unpacked)))
    } else if is_yaml(path) {
        let text = std::str::from_utf8(&raw)
            .with_context(|| format!("invalid UTF-8 in {}", path.display()))?;
        let value = parse_yaml_to_value(text)
            .with_context(|| format!("invalid YAML in {}", path.display()))?;
        Ok((value, None))
    } else {
        let value: Value = serde_json::from_slice(&raw)
            .with_context(|| format!("invalid JSON in {}", path.display()))?;
        Ok((value, None))
    }
}

fn write_card_value(path: &Path, value: &Value) -> Result<()> {
    if is_card_dir(path) {
        write_card_dir(path, value)?;
        return Ok(());
    }
    let text = if is_yaml(path) {
        to_mare_yaml(value)
    } else {
        let mut s = serde_json::to_string_pretty(value)?;
        s.push('\n');
        s
    };
    fs::write(path, text)?;
    Ok(())
}

fn read_key_arg(key: &str) -> Result<String> {
    let candidate = Path::new(key);
    if candidate.exists() {
        Ok(fs::read_to_string(candidate)
            .with_context(|| format!("failed to read key file {}", candidate.display()))?
            .trim()
            .to_string())
    } else {
        Ok(key.trim().to_string())
    }
}

fn cmd_inspect(path: &Path, key: Option<&str>, as_json: bool) -> Result<ExitCode> {
    let key_str = match key {
        Some(k) => Some(read_key_arg(k)?),
        None => None,
    };
    let report = if is_card_dir(path) {
        inspect_dir(path, key_str.as_deref())?
    } else {
        let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        let label = path.file_name().and_then(|s| s.to_str());
        inspect_bytes(&raw, label, key_str.as_deref())?
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("source: {} ({})", report.source_kind, report.detected_spec);
        if let Some(label) = &report.source_label {
            println!("label:  {label}");
        }
        println!(
            "name:   {} (token: {})",
            report.fields.display_name, report.fields.reference_token
        );
        println!("bytes:  {}", report.raw_bytes);
        if let Some(c) = &report.container {
            if let (Some(raw_sz), Some(comp_sz)) = (c.card_json_bytes, c.card_compressed_bytes) {
                let ratio = c.compression_ratio.unwrap_or(0.0) * 100.0;
                println!("payload: {raw_sz} B -> {comp_sz} B ({ratio:.1}%)");
            }
            println!(
                "assets: {} image(s), {} item(s), {} file(s), {} PNG chunk(s)",
                c.image_count,
                c.items.len(),
                c.files.len(),
                c.png_chunks.len()
            );
        }
        println!(
            "integrity: hash={:?}, sig={:?}, assets={:?}",
            report.integrity.hash_valid,
            report.integrity.signature_valid,
            report.integrity.assets_valid
        );
        println!(
            "lint:   {} error(s), {} warning(s)",
            report.lint.error_count, report.lint.warning_count
        );
        println!(
            "fields: facets={}, rules={}, cast={}, greetings={}, examples={} ({} turns), lore={}, tags={}",
            report.fields.personality_facet_count,
            report.fields.behavior_rule_count,
            report.fields.cast_count,
            report.fields.greeting_count,
            report.fields.dialogue_example_count,
            report.fields.dialogue_turn_count,
            report.fields.lore_entry_count,
            report.fields.tag_count
        );
        println!(
            "tokens: ~{} permanent / ~{} total",
            report.tokens.total_permanent, report.tokens.total_all
        );
        if !report.conversion_warnings.is_empty() {
            for w in &report.conversion_warnings {
                println!("conv-warning: {w}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_lint(path: &Path, strict: bool, as_json: bool) -> Result<ExitCode> {
    let (value, unpacked) = load_card_value(path)?;
    let mut report = lint_value(&value);
    if let Some(u) = &unpacked
        && let Err(err) = verify_asset_hashes(u, &value)
    {
        report.push_error("asset-hash-mismatch", "/assets", err.to_string());
    } else if is_card_dir(path)
        && let Err(err) = verify_dir_asset_hashes(path, &value)
    {
        report.push_error("asset-hash-mismatch", "/assets", err.to_string());
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for d in &report.diagnostics {
            let level = match d.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            println!("{level} [{}] {}: {}", d.code, d.path, d.message);
        }
        println!(
            "{}: {} error(s), {} warning(s)",
            path.display(),
            report.errors().count(),
            report.warnings().count()
        );
    }

    if report.has_errors() || (strict && report.has_warnings()) {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_fmt(path: &Path, pretty: bool, check: bool) -> Result<ExitCode> {
    if is_card_dir(path) {
        if check {
            let dirty = unformatted_files_in_dir(path)?;
            if dirty.is_empty() {
                return Ok(ExitCode::SUCCESS);
            }
            for f in dirty {
                eprintln!("{}/{f}: not formatted", path.display());
            }
            return Ok(ExitCode::FAILURE);
        }
        format_card_dir(path)?;
        return Ok(ExitCode::SUCCESS);
    }
    if is_avif(path) {
        bail!("fmt operates on YAML/JSON authoring files, not packed .avif");
    }
    let raw = fs::read(path)?;
    let formatted = if is_yaml(path) {
        let text = std::str::from_utf8(&raw)?;
        let value = parse_yaml_to_value(text)?;
        to_mare_yaml(&value).into_bytes()
    } else {
        let value: Value = serde_json::from_slice(&raw)?;
        if pretty {
            let mut s = serde_json::to_string_pretty(&value)?;
            s.push('\n');
            s.into_bytes()
        } else {
            canonical_bytes(&value)?
        }
    };
    if check {
        if raw == formatted {
            return Ok(ExitCode::SUCCESS);
        }
        eprintln!("{}: not formatted", path.display());
        return Ok(ExitCode::FAILURE);
    }
    fs::write(path, formatted)?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_hash(path: &Path, write: bool) -> Result<ExitCode> {
    let (value, _) = load_card_value(path)?;
    if write {
        if is_avif(path) {
            bail!("--write is only supported for YAML/JSON files; repack .avif with `mare pack`");
        }
        let mut card: MareCard = serde_json::from_value(value)?;
        let hash = stamp_hash(&mut card)?;
        write_card_value(path, &serde_json::to_value(&card)?)?;
        println!("{hash}");
    } else {
        println!("{}", compute_card_hash(&value)?);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_keygen(secret_out: Option<&Path>) -> Result<ExitCode> {
    let (sk, pk) = generate_keypair()?;
    if let Some(out) = secret_out {
        fs::write(out, format!("{sk}\n"))?;
        println!("public_key: ed25519:{pk}");
        println!("secret_key written to {}", out.display());
    } else {
        println!("public_key: ed25519:{pk}");
        println!("secret_key: {sk}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_sign(path: &Path, key: &str) -> Result<ExitCode> {
    if is_avif(path) {
        bail!("sign operates on YAML/JSON files; repack .avif with `mare pack`");
    }
    let secret = read_key_arg(key)?;
    let (value, _) = load_card_value(path)?;
    let mut card: MareCard = serde_json::from_value(value)?;
    let sig = sign_card(&mut card, &secret)?;
    write_card_value(path, &serde_json::to_value(&card)?)?;
    println!("signed with {}", sig.key_id);
    Ok(ExitCode::SUCCESS)
}

fn cmd_verify(path: &Path, key: Option<&str>) -> Result<ExitCode> {
    let (value, unpacked) = load_card_value(path)?;
    let hash_ok = verify_hash(&value)?;
    let key_str = match key {
        Some(k) => Some(read_key_arg(k)?),
        None => None,
    };
    let sig_ok = verify_signature(&value, key_str.as_deref())?;
    if let Some(u) = &unpacked {
        verify_asset_hashes(u, &value)?;
    } else if is_card_dir(path) {
        verify_dir_asset_hashes(path, &value)?;
    }
    println!(
        "hash: {}, signature: {}",
        if hash_ok { "valid" } else { "absent" },
        if sig_ok { "valid" } else { "absent" }
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_compile(
    dir: &Path,
    output: &Path,
    key: Option<&str>,
    slim: bool,
    allow_errors: bool,
) -> Result<ExitCode> {
    let signing_key = match key {
        Some(k) => Some(read_key_arg(k)?),
        None => None,
    };
    let compiled = compile_card_dir(
        dir,
        &CompileOptions {
            signing_key,
            slim,
            allow_errors,
        },
    )?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(output, &compiled.avif_bytes)?;
    println!(
        "compiled {} ({} image(s), {} extra item(s), {} bytes, {} warning(s))",
        output.display(),
        compiled.image_count,
        compiled.extra_item_count,
        compiled.avif_bytes.len(),
        compiled.report.warnings().count()
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_pack(
    card_path: &Path,
    image_path: Option<&Path>,
    output: &Path,
    allow_errors: bool,
) -> Result<ExitCode> {
    let resolved_image = match image_path {
        Some(p) => p.to_path_buf(),
        None if is_card_dir(card_path) && card_path.join("avatar.avif").is_file() => {
            card_path.join("avatar.avif")
        }
        None => bail!("--image <avatar.avif> is required unless <card>/avatar.avif exists"),
    };
    let (value, _) = load_card_value(card_path)?;
    let mut card: MareCard = serde_json::from_value(value)?;
    stamp_hash(&mut card)?;
    let stamped_value = serde_json::to_value(&card)?;

    if !allow_errors {
        let report = lint_value(&stamped_value);
        if report.has_errors() {
            for err in report.errors() {
                eprintln!("error [{}] {}: {}", err.code, err.path, err.message);
            }
            bail!(
                "refusing to pack card with {} lint error(s) (pass --allow-errors to override)",
                report.errors().count()
            );
        }
    }

    let avif_bytes = fs::read(&resolved_image)?;
    let packed = pack_card_into_avif(&avif_bytes, &stamped_value)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(output, packed)?;
    println!("packed {}", output.display());
    Ok(ExitCode::SUCCESS)
}

fn cmd_unpack(
    avif_path: &Path,
    output_dir: &Path,
    as_json: bool,
    as_dir: bool,
) -> Result<ExitCode> {
    let raw = fs::read(avif_path)?;
    let unpacked = unpack_avif(&raw)?;
    fs::create_dir_all(output_dir)?;

    let value: Value = serde_json::from_slice(&unpacked.card_json)?;
    if as_dir {
        write_card_dir(output_dir, &value)?;
    } else {
        let card_out = output_dir.join(if as_json {
            "card.mare.json"
        } else {
            "card.mare.yaml"
        });
        write_card_value(&card_out, &value)?;
    }

    // Reconstruct every standalone displayable image as its own valid .avif.
    let mut extracted_imgs = 0usize;
    let mut emitted_ids = std::collections::HashSet::new();
    for (idx, &img_id) in unpacked.image_item_ids.iter().enumerate() {
        let standalone = extract_image_avif(&raw, img_id)?;
        let fname = if idx == 0 {
            "avatar.avif".to_string()
        } else {
            format!("{idx:02}.avif")
        };
        fs::write(output_dir.join(fname), standalone)?;
        emitted_ids.insert(img_id);
        extracted_imgs += 1;
    }

    // Also emit non-image mime items (excluding mare:card).
    let mut extracted_other = 0usize;
    for item in &unpacked.items {
        if item.id == unpacked.card_item_id
            || emitted_ids.contains(&item.id)
            || !matches!(&item.item_type, b"mime")
        {
            continue;
        }
        let ext = match item.content_type.as_deref() {
            Some("audio/opus") => "opus",
            Some("audio/ogg") => "ogg",
            Some("audio/mpeg") => "mp3",
            Some("audio/wav") => "wav",
            _ => "bin",
        };
        fs::write(
            output_dir.join(format!("item_{}.{ext}", item.id)),
            &item.data,
        )?;
        extracted_other += 1;
    }

    println!(
        "extracted {} image(s) and {} extra item(s) to {}",
        extracted_imgs,
        extracted_other,
        output_dir.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_convert(
    input: &Path,
    output: &Path,
    to: Option<ConvertTarget>,
    image: Option<&Path>,
    extract_assets: bool,
    as_dir: bool,
) -> Result<ExitCode> {
    let target = to.unwrap_or_else(|| {
        if is_png(output) {
            ConvertTarget::Tavern
        } else {
            ConvertTarget::Mare
        }
    });

    match target {
        ConvertTarget::Mare => {
            let label = input.file_name().and_then(|s| s.to_str());
            let raw = fs::read(input)?;
            let (card, warnings, assets) = if is_aicc(input) {
                let res = import_aicc_bundle(&raw, label, extract_assets)?;
                (res.card, res.warnings, res.assets)
            } else if is_png(input) {
                let res = import_tavern_png(&raw, label)?;
                (res.card, res.warnings, Vec::new())
            } else {
                let json: Value = serde_json::from_slice(&raw)?;
                let res = import_tavern_json(&json, label)?;
                (res.card, res.warnings, Vec::new())
            };
            for w in &warnings {
                eprintln!("warning: {w}");
            }
            let write_dir = as_dir || output.is_dir() || output.extension().is_none();
            let mut renamed_assets: Vec<(String, String)> = Vec::new();
            if extract_assets && !assets.is_empty() {
                let asset_dir = if write_dir {
                    output.to_path_buf()
                } else {
                    output
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf()
                };
                fs::create_dir_all(&asset_dir)?;
                let mut extra_idx = 1usize;
                for (idx, a) in assets.iter().enumerate() {
                    let ext = a.file_name.rsplit('.').next().unwrap_or("bin");
                    let dest_name = if write_dir {
                        if idx == 0 {
                            format!("avatar.{ext}")
                        } else {
                            let n = format!("{extra_idx:02}.{ext}");
                            extra_idx += 1;
                            n
                        }
                    } else {
                        a.file_name.clone()
                    };
                    renamed_assets.push((a.file_name.clone(), dest_name.clone()));
                    fs::write(asset_dir.join(&dest_name), &a.bytes)?;
                }
            }
            if is_avif(output) {
                let avif_in =
                    image.context("converting directly to .avif requires --image <avatar.avif>")?;
                let avif_bytes = fs::read(avif_in)?;
                let packed = pack_card_into_avif(&avif_bytes, &serde_json::to_value(&card)?)?;
                fs::write(output, packed)?;
            } else if write_dir {
                let mut val = serde_json::to_value(&card)?;
                if extract_assets
                    && !renamed_assets.is_empty()
                    && let Some(arr) = val.get_mut("assets").and_then(Value::as_array_mut)
                {
                    for item in arr {
                        if let Some(p) = item.get("path").and_then(Value::as_str)
                            && let Some((_, new_name)) =
                                renamed_assets.iter().find(|(old, _)| old == p)
                        {
                            item["path"] = Value::String(new_name.clone());
                        }
                    }
                    let mut updated: MareCard = serde_json::from_value(val)?;
                    stamp_hash(&mut updated)?;
                    val = serde_json::to_value(&updated)?;
                }
                write_card_dir(output, &val)?;
            } else {
                write_card_value(output, &serde_json::to_value(&card)?)?;
            }
            println!("converted {} -> {}", input.display(), output.display());
        }
        ConvertTarget::Tavern => {
            let (value, _) = load_card_value(input)?;
            let card: MareCard = serde_json::from_value(value)?;
            if is_png(output) {
                let base_png = image.context("exporting to .png requires --image <avatar.png>")?;
                let png_bytes = fs::read(base_png)?;
                let out_bytes = export_tavern_png(&card, &png_bytes)?;
                fs::write(output, out_bytes)?;
            } else {
                let mut text = serde_json::to_string_pretty(&export_tavern_json(&card))?;
                text.push('\n');
                fs::write(output, text)?;
            }
            println!("converted {} -> {}", input.display(), output.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_render(card_path: &Path, text: &str, user: &str, seed: u64) -> Result<ExitCode> {
    let (value, _) = load_card_value(card_path)?;
    let card: MareCard = serde_json::from_value(value)?;
    let ctx = RenderContext::new(&card)
        .with_user_name(user)
        .with_seed(seed);
    println!("{}", render(text, &ctx)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_schema(part: Option<&str>) -> Result<ExitCode> {
    match part {
        None => {
            for name in list_schemas() {
                println!("{name}");
            }
        }
        Some(name) => {
            let schema =
                get_schema(name).with_context(|| format!("unknown schema part '{name}'"))?;
            print!("{schema}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Lint { path, strict, json } => cmd_lint(&path, strict, json),
        Command::Inspect { path, key, json } => cmd_inspect(&path, key.as_deref(), json),
        Command::Fmt {
            path,
            pretty,
            check,
        } => cmd_fmt(&path, pretty, check),
        Command::Hash { path, write } => cmd_hash(&path, write),
        Command::Keygen { secret_out } => cmd_keygen(secret_out.as_deref()),
        Command::Sign { path, key } => cmd_sign(&path, &key),
        Command::Verify { path, key } => cmd_verify(&path, key.as_deref()),
        Command::Compile {
            dir,
            output,
            key,
            slim,
            allow_errors,
        } => cmd_compile(&dir, &output, key.as_deref(), slim, allow_errors),
        Command::Pack {
            card,
            image,
            output,
            allow_errors,
        } => cmd_pack(&card, image.as_deref(), &output, allow_errors),
        Command::Unpack {
            avif,
            output,
            json,
            dir,
        } => cmd_unpack(&avif, &output, json, dir),
        Command::Convert {
            input,
            output,
            to,
            image,
            extract_assets,
            dir,
        } => cmd_convert(&input, &output, to, image.as_deref(), extract_assets, dir),
        Command::Render {
            card,
            text,
            user,
            seed,
        } => cmd_render(&card, &text, &user, seed),
        Command::Schema { part } => cmd_schema(part.as_deref()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
