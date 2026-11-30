# Detect unusual logins and warn your users

Private application package. Requires Rust 1.99+ and `laravel-rust =0.1.0`. Publication is disabled.

Records successful and rejected credentials, compares browser/IP context with trusted history, and sends configurable warning mail through the framework. It never blocks authentication or contacts geolocation, reputation or account APIs.

## Installation

Use a private Git revision or local path dependency. SQLite is the default driver; select `mysql` or `postgres` with `default-features = false` for those applications.

```toml
[dependencies]
spatie-suspicious-login = { path = "../laravel-suspicious-login-rust" }
```

## Usage

Register the provider and browser-cookie middleware once:

```rust
use spatie_suspicious_login::{DeviceCookie, SuspiciousLogin};

let app = laravel::Application::configure()
    .with_providers(|providers| {
        providers.add(SuspiciousLogin::default());
    })
    .with_middleware(|middleware, _| {
        middleware.web(|web| { web.append(DeviceCookie); });
    });
# let _ = app;
```

Implement `LoginUser` on your authenticated user, add the [database migration](docs/installation-and-setup.md), then call `SuspiciousLogin::attempt` or `SuspiciousLogin::login` from your login handlers. See the [usage guide](docs/usage.md) for handlers, warning configuration, trust and daily pruning.

**Integration boundary:** framework 0.1.0 does not emit login/failed-login events or expose an after-login hook. These methods call the real session guard and dispatch package events through the framework. Direct `Auth` calls, remember-cookie restoration and API guards are not observed automatically. Every login entry point that needs monitoring must opt in.

First successful context is familiar. A new browser scores 40, a new IP 30, and five rejected credentials within 15 minutes add 30. Medium starts at 40, high at 70. Medium/high logins warn without blocking and do not automatically become trusted. A cookie identifies a returning browser, not a physical device or its owner. There are no country or impossible-travel claims.

## Testing

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

Tests exercise real framework HTTP requests, session auth, event listeners, SQLite persistence and mail fakes. No production data or real mail is needed. See [quality checks](docs/testing.md).

## Support us

You can support Spatie's work by [buying one of our products](https://spatie.be/open-source/support-us).

## Changelog and contributing

See [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Keep this repository private; publishing or deployment requires separate approval.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [Spatie and contributors](https://github.com/spatie/laravel-suspicious-login)

## License

The MIT License. See [LICENSE.md](LICENSE.md).
