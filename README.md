# mare-toolkit

Standalone Rust toolkit for **MARE** (*Modular Actor & Roleplay Entity*), a draft character-card format and container spec. Design notes live in [docs/README.md](docs/README.md).

## Workspace layout

- `spec/schema/1.0/` — modular draft 2020-12 JSON Schemas (vendored offline into `mare-core`).
- `crates/mare-core` — core library (`model`, `schema`, `lint`, `taxonomy`, `integrity`, `yaml`, `container`, `bundle`, `compile`, `template`, `compat`, `aicc`).
- `crates/mare-cli` — `mare` command-line executable.
- `crates/mare-py` — PyO3 (`abi3-py310`) Python wheel exposing `mare_core` with `.pyi` type stubs.
- `docs/` — working draft design dossier (moved from `the-bannered-mare/notes/`).

Planned bindings once `mare-core` stabilizes: `crates/mare-wasm` (browser/JS consumers).

## Install

The release profile builds a stripped binary with no debug symbols (`opt-level = 3`, `debug = false`, `lto = "thin"`, `panic = "abort"`, `strip = true`).

```bash
just install                 # builds release and installs to ~/.local/bin/mare
just install prefix=/usr     # override install prefix (e.g. for Arch packaging)
just uninstall               # removes ~/.local/bin/mare
```

Or directly with Cargo:

```bash
cargo install --path crates/mare-cli --root ~/.local --locked --force
```

## Python bindings (`mare-core`)

`crates/mare-py` builds an `abi3` Python wheel (Python 3.10+) exposing `unpack_avif`, `extract_item_bytes`, `extract_image_avif`, `verify_avif`, `lint_card`, `compile_dir`, `render_template`, `import_tavern_png`, `import_tavern_json`, `import_aicc_bundle`, and SillyTavern V2/V3 export helpers (`export_tavern_json`, `export_tavern_png`, `export_avif_to_tavern_json`, `export_avif_to_tavern_png`).

```bash
# Build locally
uvx maturin build --release --manifest-path crates/mare-py/Cargo.toml --out dist
# On Python 3.15+ until PyO3 bumps its abi3 ceiling:
PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 uvx maturin build --release --manifest-path crates/mare-py/Cargo.toml --out dist
```

Pushing a `v*` tag triggers `.github/workflows/release.yml` to publish stripped `mare` CLI binaries (`mare-linux-x86_64`, `mare-linux-arm64`, `mare-macos-arm64`, `mare-macos-x86_64`, `mare-windows-x86_64.exe`) and matching `mare_core` `abi3` wheels for all five targets to GitHub Releases.

## CLI commands

Authoring sources default to YAML 1.2 (`*.mare.yaml`) or folderized card directories (`card.yaml` + split part YAMLs + loose `avatar.avif` / `01.avif`, ...), while hashing, signing, and `.avif` container payloads remain canonical RFC 8785 (JCS) JSON. All commands accept `.mare.yaml`, `.mare.json`, `.avif`, and card folders transparently.

```bash
mare schema [--part character]                       # list or print vendored 1.0 schemas
mare convert card.png -o card.mare.yaml              # TavernCard V1/V2/V3 -> MARE 1.0 YAML
mare convert card.png -o card_dir/ --dir             # TavernCard -> folderized MARE directory
mare convert bundle.aicc -o card_dir/ --dir --extract-assets # AICC ZIP bundle -> MARE directory
mare convert card.mare.yaml -o card.png --image a.png # MARE -> clean TavernCard V2 PNG
mare lint <path-or-dir> [--strict] [--json]          # JSON Schema + semantic lint (also .json/.avif/dir)
mare fmt <path-or-dir> [--check]                     # format YAML with |- block scalars (JSON: JCS/--pretty)
mare hash <path-or-dir> [--write]                    # compute/stamp integrity.hash
mare keygen [--secret-out key.b64]                   # generate Ed25519 keypair (base64url)
mare sign <path-or-dir> --key key.b64                # stamp hash + Ed25519 signature
mare verify <path-or-dir> [--key pub.b64]            # verify hash, signature, and asset hashes
mare compile card_dir/ -o out.avif [--key k.b64] [--slim] # compile folder + multi-AVIF images into one self-contained .avif (default: lossless)
mare pack <path-or-dir> [--image a.avif] -o out.avif # embed zstd(JCS(card)) without re-encoding pixels (defaults to <dir>/avatar.avif)
mare unpack out.avif -o out_dir/ [--json] [--dir]    # extract card source + standalone avatar.avif / 01.avif / ... items
mare render <path-or-dir> --text "Hi {char}"         # render mare-tmpl@1 templates
```

Note: `mare pack` intentionally leaves AV1 pixel encoding decoupled — encode portraits to `.avif` first (e.g., with `avifenc` or `ffmpeg`), and metadata edits/repacks never touch image bytes.

## Development

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all -- --check
cargo run -p mare-cli -- --help
```

### Fast iteration settings

- Pinned to Rust `1.101.0` (`edition = "2024"`, `resolver = "3"`) via [rust-toolchain.toml](rust-toolchain.toml).
- `[profile.dev]` and `[profile.test]` in [Cargo.toml](Cargo.toml) use `debug = "line-tables-only"` and `incremental = true` (aligned with the parent `/srv/project/github/.cargo/config.toml`).
- `[profile.dev.package."*"]` compiles dependencies once at `opt-level = 2` with `debug = 0`, while workspace crates and `[profile.dev.build-override]` stay at `opt-level = 0`.
- `.cargo/config.toml` configures `clang` + `lld` on `x86_64-unknown-linux-gnu`. Install `clang` and `lld` locally (or override `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER` if unavailable).
- Optional compiler cache: `RUSTC_WRAPPER=sccache cargo test --workspace` (already enabled automatically under `/srv/project/github/`).

## License

[MIT](LICENSE)
