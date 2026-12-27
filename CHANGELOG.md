# Changelog

All notable changes to `spatie-laravel-suspicious-login` will be documented in this file.

## 0.1.9 - 2026-12-27

- Verify Laravel Rust 0.6 and 0.7 while retaining 0.3 support.
- Preserve framework throttle responses without recording them as rejected passwords.
- Document how to use the framework's two-factor challenge with explicit risk recording.
- Keep failed-login detection tests inside the history window and outside the framework's new one-minute login throttle.

## 0.1.8 - 2026-12-24

- Reuse MaxMind database readers across uncached IP lookups without changing public configuration fields.
- Load and reload databases on a blocking worker during lookups, and detect updates by modification time or file size.

## 0.1.7 - 2026-12-18

- Require Package Tools 0.1.10 and identify this package by its `Config` type so Laravel Rust 0.4 retains it when nested alongside other packages.
- Keep the existing `service_provider()` and `service_provider_with()` signatures.

## 0.1.6 - 2026-12-16

- Update maxminddb to 0.34 with stricter database decoding and verification.
- Test Laravel Rust 0.4 explicitly while retaining 0.3 support.

## 0.1.5 - 2026-12-14

- Update sha2 to 0.11.3 and preserve existing lowercase SHA-256 device fingerprints.
- Update maxminddb to 0.33.0 and check IPv4 and IPv6 lookups against the bundled GeoIP2 fixture.

## 0.1.4 - 2026-12-09

- Support Laravel Rust 0.3 and require its unified database transaction type in application migrations.
- Update yanked lockfile dependencies.

## 0.1.3 - 2026-12-07

- Require serde_json 1.0.157 or later to address RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

## 0.1.2 - Unreleased

- Allow Laravel Rust and package-tools releases below 1.0 while retaining the existing minimum versions.
- Add lowest/latest Laravel Rust compatibility checks and refresh the yanked pin-project-lite lockfile dependency.
- Keep the login test input compatible with Laravel Rust's validated request parsing.

## 0.1.1

- Make database drivers opt-in. Applications upgrading from 0.1.0 with SQLite must enable the existing `sqlite` feature or Laravel's `database-sqlite` feature, despite the patch version.
- Check driver-neutral, PostgreSQL-only and MySQL-only consumers in CI, without changing authentication, model, fingerprint or queued-mail customization.
- Link Cargo documentation to the guides on spatie.be.

## Unreleased

- Split detection rules and network drivers by topic without changing their import paths.
- Replace string-only driver errors with typed variants and preserve MaxMind error sources.
- Make disabled drivers ignore previously cached location and reputation evidence.
- Enable pedantic Clippy checks and document public error contracts.
- Rewrite usage guides as task lists with tested examples.
- Rename the Cargo package while keeping the `spatie_suspicious_login` import.
- Register native typed config and the monitor with package tools.
- Add country, travel, stuffing, user-agent, unusual-time and reputation checks with configurable policies and actions.
- Add recorded/detected/blocked events, explicit recording and standalone assessment.
- Support cached location/reputation drivers, custom native models and fingerprint strategies.
- Queue replaceable native mailables with configurable queues, connections and mailers.
- Add blocking and successful-unblocked familiarity. Remove explicit trust; replace the earlier history schema as described in the installation guide.
- Exercise native auth/session entry points, fakes and PHP-derived boundary cases with framework tests.
