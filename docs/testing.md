---
title: Testing
weight: 5
---

Run these checks from the package directory:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
cargo doc --locked --no-deps --all-features
bash scripts/check-package
```

Set `RUSTDOCFLAGS` to `-D warnings` when running the documentation commands. In POSIX shells, prefix each command with `RUSTDOCFLAGS='-D warnings'`. In PowerShell, first run `$env:RUSTDOCFLAGS = '-D warnings'`.

README.md and all Markdown pages in docs/ participate in rustdoc tests. Setup lines prefixed with `# ` compile and execute but are hidden in rendered rustdoc. Assertions check the examples' results.

Check the minimum supported Rust version:

```sh
rustup toolchain install 1.99.0 --profile minimal
cargo +1.99.0 test --locked --all-targets --all-features
cargo +1.99.0 test --locked --doc --all-features
```

Check security advisories:

```sh
cargo install cargo-audit --locked
cargo audit
```

CI runs stable checks on Linux, macOS and Windows, and the MSRV and audit checks on Linux. An audit requires access to the RustSec advisory database.

Integration tests use an isolated SQLite database, real framework model-backed users and HTTP session guards, framework event listeners, and mail fakes. They do not use production data, deliver mail, or query external IP/account APIs. Compilation with every driver enabled does not prove MySQL/PostgreSQL runtime behavior. Check individual feature selections too:

```sh
cargo check --locked --lib --no-default-features --features sqlite
cargo check --locked --lib --no-default-features --features mysql
cargo check --locked --lib --no-default-features --features postgres
```

`scripts/check-package` builds an archive from Cargo's selected source files and runs its tests and doctests. Normal registry packaging rewrites Git dependencies to crates.io, where package tools is not published; this check retains its pinned Git source. It publishes nothing. Keep the README rustdoc inclusion and recursive guide discovery in `build.rs` when adding guides.
