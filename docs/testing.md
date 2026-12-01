---
title: Testing
weight: 5
---

## Fake geolocation

- Use the framework HTTP fake and prevent stray requests. Keep its guard alive until assertions finish.
- Run the lookup inside your application's test context. This example creates an isolated application:

```rust
use laravel::{Application, http::client};
use spatie_suspicious_login::drivers::Geolocation;

# #[tokio::main]
# async fn main() -> laravel::Result<()> {
let app = Application::configure()
    .for_testing(env!("CARGO_MANIFEST_DIR"))
    .create();
app.scope(async || -> laravel::Result<()> {
    let http = client::fake()
        .with("ipinfo.io/*", serde_json::json!({"country": "BE", "city": "Antwerp"}))
        .prevent_stray_requests();

    let location = Geolocation::default()
        .locate("81.82.83.84".parse()?, None).await?
        .expect("the fake provides a location");

    assert_eq!(location.country, "BE");
    http.assert_sent_count(1);
    Ok(())
}).await?;
# Ok(())
# }
```

## Package checks

Run these checks from the package directory:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
cargo doc --locked --no-deps --all-features
bash scripts/check-package
```

Run `python3 scripts/check-features.py` to inspect a driver-neutral dependency graph and
compile isolated PostgreSQL-only and MySQL-only consumers. It rejects transitive SQLite and UI features without including
this package's test-only SQLite dependency. These checks do not execute a database server.
Laravel 0.1.0 requires at least one database driver to compile database support.
docs.rs explicitly selects SQLite for its documentation build, without enabling a
driver for consuming applications.

- Set `RUSTDOCFLAGS` to `-D warnings` for documentation checks. In POSIX shells, prefix commands with `RUSTDOCFLAGS='-D warnings'`. In PowerShell, first run `$env:RUSTDOCFLAGS = '-D warnings'`.
- Clippy enables `all` and `pedantic`. CI rejects warnings; the native async test-hook signature has one documented lint exception.

- README.md and every Markdown guide participate in rustdoc tests. Setup lines prefixed with `# ` execute but are hidden in rustdoc. Assertions check example results.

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

- CI runs stable checks on Linux, macOS and Windows, and MSRV and audit checks on Linux.
- The audit requires access to the RustSec advisory database.

- Integration tests use isolated SQLite databases, model-backed users, real session guards, event listeners and mail fakes.
- Geolocation and reputation use local fixtures or HTTP fakes with stray requests blocked. Tests do not query external IP/account APIs or send real mail.
- All-feature compilation does not prove MySQL/PostgreSQL runtime behavior. Check individual feature selections too:

```sh
cargo check --locked --lib --no-default-features --features sqlite
cargo check --locked --lib --no-default-features --features mysql
cargo check --locked --lib --no-default-features --features postgres
```

- `scripts/check-package` builds an archive from Cargo's selected source files and runs its tests and doctests. It publishes nothing.
- The current package line is 0.1.1 and uses the published package-tools 0.1 API; `cargo package --locked --features sqlite` can verify a registry archive too.
- Keep README rustdoc inclusion and recursive guide discovery in `build.rs` when adding guides.
