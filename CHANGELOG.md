# Changelog

All notable changes to `spatie-laravel-suspicious-login` will be documented in this file.

## Unreleased

- Rename the Cargo package while keeping the `spatie_suspicious_login` import.
- Register native typed config and the monitor with package tools.
- Add country, travel, stuffing, user-agent, unusual-time and reputation checks with configurable policies and actions.
- Add recorded/detected/blocked events, explicit recording and standalone assessment.
- Support cached location/reputation drivers, custom native models and fingerprint strategies.
- Queue replaceable native mailables with configurable queues, connections and mailers.
- Add blocking and successful-unblocked familiarity. Remove explicit trust; replace the earlier history schema as described in the installation guide.
- Exercise native auth/session entry points, fakes and PHP-derived boundary cases with framework tests.
