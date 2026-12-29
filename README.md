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

- Pinned to Rust `1.101.0` (`edition = "2024"`, `resolver = "3"`) via [rust-toolchain.toml](rust-toolchain.toml).
- `[profile.dev]` and `[profile.test]` in [Cargo.toml](Cargo.toml) use `debug = "line-tables-only"` and `incremental = true` (aligned with the parent `/srv/project/github/.cargo/config.toml`).
- `[profile.dev.package."*"]` compiles dependencies once at `opt-level = 2` with `debug = 0`, while workspace crates and `[profile.dev.build-override]` stay at `opt-level = 0`.
- `.cargo/config.toml` configures `clang` + `lld` on `x86_64-unknown-linux-gnu`. Install `clang` and `lld` locally (or override `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER` if unavailable).
- Optional compiler cache: `RUSTC_WRAPPER=sccache cargo test --workspace` (already enabled automatically under `/srv/project/github/`).

## License

[MIT](LICENSE)
