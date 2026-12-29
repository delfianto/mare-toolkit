# mare-toolkit

Standalone Rust toolkit for **MARE** (*Modular Actor & Roleplay Entity*), a draft character-card format and container spec. Design notes live in [docs/README.md](docs/README.md).

## Workspace layout

- `crates/mare-core` — core library (model, validation/linting, AVIF/HEIF item container, canonicalization/hashing, templating, TavernCard conversion).
- `crates/mare-cli` — `mare` command-line executable.
- `docs/` — working draft design dossier (moved from `the-bannered-mare/notes/`).

Planned bindings once `mare-core` stabilizes: `crates/mare-py` (PyO3 wheel for Python consumers such as The Bannered Mare) and `crates/mare-wasm` (browser/JS consumers).

## Development

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all -- --check
cargo run -p mare-cli -- --help
```

### Fast iteration settings

- `[profile.dev]` in `Cargo.toml` sets `debug = "line-tables-only"`, `split-debuginfo = "unpacked"`, and `incremental = true` so rebuilds stay quick while preserving file/line backtraces.
- `[profile.dev.package."*"]` builds dependencies once at `opt-level = 2` while workspace crates compile at `opt-level = 0`.
- `.cargo/config.toml` configures `clang` + `lld` on `x86_64-unknown-linux-gnu`. Install `clang` and `lld` locally (or override `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER` if unavailable).
- Optional compiler cache: `RUSTC_WRAPPER=sccache cargo test --workspace`.

## License

[MIT](LICENSE)
