---
title: Customization
weight: 6
---

## Typed config and environment

- Override the typed section after provider defaults:

```rust
use spatie_suspicious_login::{Config, drivers::Geolocation, policy::Policy, service_provider};

let app = laravel::Application::configure()
    .with_providers(|providers| { providers.add(service_provider()); })
    .with_config(|config, _| {
        config.set(Config {
            policy: Policy::monitor_only(),
            geolocation: Geolocation::disabled(),
            queue: Some("security".into()),
            ..Config::default()
        });
    });
# let _ = app;
```

Environment defaults use the framework's validated `Env` reader:

- `SUSPICIOUS_LOGIN_ENABLED`, default `true`.
- `SUSPICIOUS_LOGIN_MEDIUM_THRESHOLD` / `SUSPICIOUS_LOGIN_HIGH_THRESHOLD`, defaults `40` / `70`.
- `SUSPICIOUS_LOGIN_RETENTION_DAYS`, default `365`, must be positive and fit the stored time range.
- `SUSPICIOUS_LOGIN_MAILER`, `SUSPICIOUS_LOGIN_QUEUE_CONNECTION`, `SUSPICIOUS_LOGIN_QUEUE`, unset for application defaults.
- `SUSPICIOUS_LOGIN_GEOLOCATION`, one of `ipinfo`, `cloudflare`, `maxmind`, `null`; default `ipinfo`.
- `IPINFO_TOKEN`, optional; `MAXMIND_DATABASE_PATH`, default `storage/app/geoip/GeoLite2-City.mmdb`.
- `SUSPICIOUS_LOGIN_LOCATION_CACHE_TTL`, default `604800` seconds.
- `SUSPICIOUS_LOGIN_IP_REPUTATION`, one of `null`, `tor`, `abuseipdb`; default `null`.
- `ABUSEIPDB_KEY`, required for AbuseIPDB; `SUSPICIOUS_LOGIN_TOR_URL`, default `https://check.torproject.org/torbulkexitlist`.
- `SUSPICIOUS_LOGIN_REPUTATION_CACHE_TTL`, default `86400` seconds.

- Invalid typed environment values fail framework validation rather than silently accepting defaults.
- Tokens are redacted from driver debug output. Keep secrets in environment configuration, not source control.
- Invalid setup returns `Error::UnknownLocationDriver`, `Error::UnknownReputationSource`, `Error::MissingAbuseIpDbKey` or `Error::MaxMindDatabase`. The database variant includes its path and original error source.

- `Config::properties` receives the request and optional encoded account ID. It returns JSON metadata before policy selection. Explicit `LoginOptions::properties` take precedence.
- Read nested keys with `attempt.property("tenant.region")`. Never include passwords or access tokens.

## Selected types

- `service_provider_with::<M, F, W>(fingerprinter)` binds `SuspiciousLogin<M, F, W>`. Inject that exact monitor type in your handlers.
- Default type parameters are `AttemptRecord`, `CookieFingerprinter` and `SuspiciousLoginMail`.

- `M` implements `AttemptModel` on a native `#[model]` with a string primary key. Implement `insert_attempt`, `mark_blocked`, `attempts_query` and `attempt`. Use native create/update/query APIs so normal model defaults, table/connection settings and hooks remain available. Pruning is a native bulk delete and does not run per-record delete hooks.
- The query must expose `id`, `user_type`, `user_id`, `successful`, `blocked` and `observed_at`; the supplied migration also stores `identifier` and JSON `data`. Decode persisted blocked status in `attempt`. All recording, history, failures, assessment updates and pruning use this selected model.
- `F` implements `Fingerprinter`. `UserAgentFingerprinter` strips dotted versions before hashing, so browser updates remain familiar without cookies. Equal user agents on different devices are indistinguishable. Cookie fingerprints are random identities protected by native encryption.
- `W` implements the native `Mailable` trait plus `WarningMail::for_attempt`. Build any native plain-text or view-backed message. Escape untrusted data when rendering HTML. Its optional `queue_connection()` and `queue()` overrides take precedence over package settings. `Config::mailer` chooses a native mailer.

- The integration suite contains a complete custom model on a separate connection, stateless fingerprinter and native mailable. It exercises them through real login requests, queued-mail assertions and pruning.

- For a custom block response, replace `Policy::blocked_response` with a function returning `laravel::Error`. Helpers still persist blocked status and log out before returning it.
- To avoid blocking, omit `Action::Block`.
