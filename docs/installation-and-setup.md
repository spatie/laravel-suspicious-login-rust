---
title: Installation
weight: 3
---

Requires Rust 1.99 or newer and the real `laravel-rust =0.1.0`. This crate is private and has `publish = false`.

```toml
[dependencies]
spatie-suspicious-login = { path = "../laravel-suspicious-login-rust", default-features = false, features = ["mysql"] }
```

Use `sqlite` for SQLite (the default) or `postgres` for PostgreSQL. The database is the application's default connection. Read history from its write connection to avoid replica lag changing familiarity decisions. Runtime tests use SQLite; other drivers must be tested in the application's environment.

Add an application migration that forwards to the package's schema function:

```rust
use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    spatie_suspicious_login::migrate(tx).await
}
```

Register that migration using the application's usual migration discovery. It creates `suspicious_login_attempts`, with indexed user, identifier and timestamp columns and a JSON-text record. No existing history is imported or modified automatically. User IDs are JSON-encoded and scoped by Rust user type; renaming that type requires an explicit history migration.

Register `SuspiciousLogin` as a provider once and append `DeviceCookie` to the web middleware group. It must run inside `EncryptCookies`, not outside it. Do not exempt `suspicious_login_device` from encryption. Set the application key and configure secure cookies in production. The cookie is HttpOnly, SameSite=Lax, scoped using framework cookie settings, and lasts up to 400 days. Browser updates retain familiarity; clearing the cookie does not.

Configure trusted proxies on the framework, restricted to known proxy IPs/networks. The package uses `Request::ip()` and does not parse forwarded headers itself. Do not trust every proxy merely to accept a client-supplied IP. Neither IP nor browser context proves a user's identity.
