# Detect suspicious logins in your Laravel app

Assess successful logins using device, IP, location and recent login history. Queue warning mail, block a login, or run application actions according to its risk score.

- Requires Rust 1.99+ and the published `laravel-rust =0.1.0`.
- Uses `spatie-laravel-package-tools` for provider registration and typed configuration.
- Based on [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login). This crate is not published to crates.io.

## Installation

```toml
[dependencies]
spatie-laravel-suspicious-login = { git = "https://github.com/spatie/laravel-suspicious-login-rust" }
```

- Pin a reviewed Git revision in applications.
- SQLite is the default; select `mysql` or `postgres` with `default-features = false` for those databases.

Register the provider and encrypted browser-cookie middleware:

```rust
use spatie_suspicious_login::{DeviceCookie, service_provider};

let app = laravel::Application::configure()
    .with_providers(|providers| { providers.add(service_provider()); })
    .with_middleware(|middleware, _| {
        middleware.web(|web| { web.append(DeviceCookie); });
    });
# let _ = app;
```

- Implement `LoginUser` on your account type and add the [application migration](docs/installation-and-setup.md).
- Use `SuspiciousLogin::attempt` for credentials or `SuspiciousLogin::login` for verified social/passwordless accounts.
- Framework 0.1.0 has no login events or auth lifecycle hook. Each login entry point must call a helper explicitly. Direct guard calls and session/remember-cookie restoration are not observed.

## Configure a policy

```rust
use spatie_suspicious_login::{Config, drivers::Geolocation, policy::{Action, Policy}};

let config = Config {
    geolocation: Geolocation::disabled(),
    policy: Policy {
        on_high: vec![Action::Notify, Action::Block],
        ..Policy::default()
    },
    ..Config::default()
};
config.validate()?;
# assert_eq!(config.policy.on_high.len(), 2);
# Ok::<(), spatie_suspicious_login::Error>(())
```

- Set the final `Config` in the application's `with_config` callback after registering the provider.
- The default policy queues warnings without blocking. The example blocks high-risk logins after queuing a warning.
- Default geolocation sends public client IPs to ipinfo. `Geolocation::disabled()` disables location lookups and ignores cached locations.

## Detection and actions

- Default checks cover new devices, IPs and countries, impossible travel, recent failures, credential stuffing and suspicious user agents.
- Optional checks cover country allow/block lists, multiple countries, unusual local hours and IP reputation.
- Scores are capped at 100. Medium starts at 40 and high at 70. Default actions queue mail without blocking. Every successful, unblocked login becomes familiar context, including warning-only logins.
- `Policy::monitor_only()` assesses without actions; `Policy::none()` records without assessment or lookups. Select policies per attempt and add custom checks or actions.
- Geolocation supports ipinfo, trusted Cloudflare headers, `MaxMind`, null and custom backends. Reputation supports Tor, `AbuseIPDB`, null and custom backends. HTTP and caches use framework services.
- Replace the native attempt model, fingerprint strategy and native mailable at provider registration. Queue names/connections and mailers are configurable.

See [usage](docs/usage.md), [detection](docs/detection.md) and [customization](docs/customization.md).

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
