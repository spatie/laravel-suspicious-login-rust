# Detect suspicious logins in your Laravel app

Assess successful logins using device, IP, location and recent login history. Queue warning mail, block a login, or run application actions according to its risk score.

Port of [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login). Requires Rust 1.99+ and the published `laravel-rust =0.1.0`. This package is not published to crates.io.

## Installation

```toml
[dependencies]
spatie-laravel-suspicious-login = { git = "https://github.com/spatie/laravel-suspicious-login-rust" }
```

Pin a reviewed Git revision in applications. SQLite is the default; `mysql` and `postgres` are available with `default-features = false`.

Register the native package provider and encrypted browser-cookie middleware:

```rust
use spatie_suspicious_login::{DeviceCookie, service_provider};

let app = laravel::Application::configure()
    .with_providers(|providers| { providers.add(service_provider()); })
    .with_middleware(|middleware, _| {
        middleware.web(|web| { web.append(DeviceCookie); });
    });
# let _ = app;
```

Implement `LoginUser` on your account type, add the [application migration](docs/installation-and-setup.md), and use `SuspiciousLogin::attempt` or `SuspiciousLogin::login` in login handlers. The provider uses `spatie-laravel-package-tools`, typed config and the native container.

**Authentication integration:** framework 0.1.0 does not emit login/failed-login events or expose an auth lifecycle hook. The helpers call its real session guard; they do not replace authentication. Direct `Auth` calls and session/remember-cookie restoration are not observed. Each login entry point must opt in. Recording and assessment are separate entry points for a future native listener.

## Detection and actions

- Default checks cover new devices, IPs and countries, impossible travel, recent failures, credential stuffing and suspicious user agents.
- Optional checks cover country allow/block lists, multiple countries, unusual local hours and IP reputation.
- Scores are capped at 100. Medium starts at 40 and high at 70. Default actions queue mail without blocking. Every successful, unblocked login becomes familiar context, including warning-only logins.
- `Policy::monitor_only()` assesses without actions; `Policy::none()` records without assessment or lookups. Select policies per attempt and add custom checks or actions.
- Geolocation supports ipinfo, trusted Cloudflare headers, MaxMind, null and custom backends. Reputation supports Tor, AbuseIPDB, null and custom backends. HTTP and caches use framework services.
- Replace the native attempt model, fingerprint strategy and native mailable at provider registration. Queue names/connections and mailers are configurable.

See [usage](docs/usage.md), [detection](docs/detection.md) and [customization](docs/customization.md). Default geolocation sends public client IPs to ipinfo; select the null driver to disable that traffic.

## Testing

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

Tests use `#[laravel::test]`, real session guards and SQLite models, and native HTTP, event and queued-mail fakes. See [quality checks](docs/testing.md).

## Support us

You can support Spatie's work by [buying one of our products](https://spatie.be/open-source/support-us).

## Changelog and contributing

See [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [Spatie and contributors](https://github.com/spatie/laravel-suspicious-login)

## License

The MIT License. See [LICENSE.md](LICENSE.md).
