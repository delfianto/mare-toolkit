# mare-toolkit

Standalone Rust toolkit for **MARE** (*Modular Actor & Roleplay Entity*), a draft character-card format and container spec. Design notes live in [docs/README.md](docs/README.md).

## Workspace layout

- `spec/schema/1.0/` — modular draft 2020-12 JSON Schemas (vendored offline into `mare-core`).
- `crates/mare-core` — core library (`model`, `schema`, `lint`, `taxonomy`, `integrity`, `yaml`, `container`, `template`, `compat`).
- `crates/mare-cli` — `mare` command-line executable.
- `docs/` — working draft design dossier (moved from `the-bannered-mare/notes/`).

Planned bindings once `mare-core` stabilizes: `crates/mare-py` (PyO3 wheel for Python consumers such as The Bannered Mare) and `crates/mare-wasm` (browser/JS consumers).

## CLI commands

Authoring sources default to YAML 1.2 (`*.mare.yaml`) with `|-` literal block scalars and a `# yaml-language-server` schema header, while hashing, signing, and `.avif` container payloads remain canonical RFC 8785 (JCS) JSON. All commands accept `.mare.yaml`, `.mare.json`, and `.avif` transparently.

```bash
mare schema [--part character]                       # list or print vendored 1.0 schemas
mare convert card.png -o card.mare.yaml              # TavernCard V1/V2/V3 -> MARE 1.0 YAML
mare convert card.mare.yaml -o card.png --image a.png # MARE -> clean TavernCard V2 PNG
mare lint card.mare.yaml [--strict] [--json]         # JSON Schema + semantic lint (also .json/.avif)
mare fmt card.mare.yaml [--check]                    # format YAML with |- block scalars (JSON: JCS/--pretty)
mare hash card.mare.yaml [--write]                   # compute/stamp integrity.hash
mare keygen [--secret-out key.b64]                   # generate Ed25519 keypair (base64url)
mare sign card.mare.yaml --key key.b64               # stamp hash + Ed25519 signature
mare verify card.mare.yaml [--key pub.b64]           # verify hash, signature, and AVIF asset hashes
mare pack card.mare.yaml --image a.avif -o out.avif  # embed zstd(JCS(card)) without re-encoding pixels
mare unpack out.avif -o out_dir/ [--json]            # extract card.mare.yaml (or .json) + container items
mare render card.mare.yaml --text "Hi {char}"        # render mare-tmpl@1 templates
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
