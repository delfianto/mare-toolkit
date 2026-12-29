prefix := env("PREFIX", env("HOME") / ".local")
bindir := prefix / "bin"

default: install

# Build stripped release binary (no debug symbols) and install to ~/.local/bin/mare
install: release
    install -Dm755 target/release/mare "{{bindir}}/mare"

# Remove installed mare binary from ~/.local/bin
uninstall:
    rm -f "{{bindir}}/mare"

# Build stripped release binary
release:
    cargo build --release --locked -p mare-cli

# Build debug binary
build:
    cargo build -p mare-cli

# Format check, clippy, and tests
check:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace

test:
    cargo test --workspace
