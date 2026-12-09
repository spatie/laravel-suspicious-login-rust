---
title: Installation
weight: 3
---

- Requires Rust 1.99 or newer and `laravel-rust >=0.3.0, <1.0`.
- Install version 0.1.4 from crates.io. Applications on Laravel Rust 0.1 or 0.2 can keep using 0.1.3.

```toml
[dependencies]
spatie-laravel-suspicious-login = { version = "0.1.4", features = ["mysql"] }
```

- No database driver is enabled by default. Select `sqlite`, `mysql` or `postgres` to match the application, or select the matching `database-*` feature directly on its Laravel dependency.
- When upgrading from 0.1.0 to 0.1.1 with SQLite, add `features = ["sqlite"]`. This patch release changes default features. The existing feature names, authentication entry points, model, fingerprint and queued-mail overrides are unchanged.
- Native model connections determine storage; the default model uses the application's default database.
- History queries use the write connection to avoid replica lag changing assessments.

## Provider and migration

```rust
use spatie_suspicious_login::{DeviceCookie, service_provider};

let app = laravel::Application::configure()
    .with_providers(|providers| { providers.add(service_provider()); })
    .with_middleware(|middleware, _| {
        middleware.web(|web| { web.append(DeviceCookie); });
    });
# let _ = app;
```

- The provider sets typed environment defaults, registers a lazy singleton and validates configuration during boot.
- Application config overrides run after package defaults.
- The provider never creates tables or chooses account providers or routes.

Add an application-owned migration:

```rust
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    spatie_suspicious_login::migrate(tx).await
}
```

- Register this with normal application migration discovery. It creates `suspicious_login_attempts` with account identifiers, success/blocked flags, indexed `observed_at` Unix seconds and the serialized observation in `data`.
- A custom model can use `migrate_table(tx, "custom_table")` on its selected connection. No migration executes on provider boot.

- `DeviceCookie` must run inside `EncryptCookies`. Never exempt `suspicious_login_device` from encryption. Configure an application key.
- The cookie is HttpOnly, SameSite=Lax, secure for HTTPS requests, and lasts 365 days. A stolen cookie is not proof of identity; a cleared cookie looks like a new device.
- The stateless `UserAgentFingerprinter` does not need this middleware.

- Restrict framework trusted proxies to known networks. The package uses `Request::ip()` and never parses forwarded addresses itself.
- Enable Cloudflare location headers only when your edge removes untrusted incoming headers and supplies its own.

## Updating an earlier checkout

- Replace matches on `Error::InvalidDriver(String)` with `UnknownLocationDriver`, `UnknownReputationSource`, `MissingAbuseIpDbKey` or `MaxMindDatabase { path, source }`.
- Change the Cargo dependency name from `spatie-suspicious-login` to `spatie-laravel-suspicious-login` and regenerate the lockfile. Imports remain `spatie_suspicious_login`.
- Replace provider instances such as `SuspiciousLogin::default()` with `service_provider()`. Put configuration in the application's `with_config` callback.
- Replace the old table before using the new schema, or write an application data migration. The old `created_at`/`trusted` layout and serialized reason enum are not read by the new model. Back up history before migrating; the package never drops or converts it automatically.
- The explicit `trust` API is removed. Successful, unblocked observations establish familiarity. Blocked and failed attempts never do.
- Warning actions now queue native mail. Configure a queue connection and worker for durable asynchronous delivery. A sync connection runs immediately.
- Defaults now include location lookups. Set `SUSPICIOUS_LOGIN_GEOLOCATION=null` if sending IPs to ipinfo is not appropriate for your application.
