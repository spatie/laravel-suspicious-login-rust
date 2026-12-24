---
title: Detection
weight: 5
---

## Default policy

`Policy::default()` evaluates these rules in order:

- New device, 25 points. Requires successful, unblocked history and an unfamiliar fingerprint.
- New IP, 10 points. Requires successful, unblocked history and an unfamiliar client IP.
- New country, 30 points. Requires earlier known countries.
- Impossible travel, 60 points. Compares the latest known coordinates; ignores distances below 300 km and flags speed above 900 km/h.
- Failed attempts, 30 points. At least five failures for the account or its login identifier within 15 minutes.
- Credential stuffing, 40 points. At least five distinct rejected identifiers from this IP within 60 minutes.
- Suspicious user agent, 20 points. Missing user agents and known automation clients are flagged.

- Scores are capped at 100. Medium is 40 through 69; high is 70 and above. Both levels queue warnings by default, without blocking.
- Every unblocked success becomes familiar context. Failed, blocked, future and other-account observations do not establish familiarity.
- Failure windows and count thresholds are inclusive.

## Policies and extra checks

```rust
use spatie_suspicious_login::{checks::Rule, policy::{Action, Policy}};

let mut policy = Policy::default();
policy.checks.push(Rule::Country {
    score: 80,
    allowed: vec![],
    blocked: vec!["KP".into()],
}.shared());
policy.on_high = vec![Action::Notify, Action::Block];
# assert_eq!(policy.checks.len(), 8);
# assert_eq!(policy.on_high.len(), 2);
```

Additional rules support:

- `MultipleCountries`, with a configurable recent-history window.
- `UnusualTime`, with minimum history, circular hour tolerance across midnight and an IANA timezone. It examines at most 100 prior successful, unblocked observations. Pass the application's timezone explicitly.
- `IpReputation`, with a Tor toggle and an inclusive abuse-confidence threshold.
- `Country`, with case-insensitive allow/block lists; blocking takes precedence. Unknown location does not trigger country checks.

- `Policy::monitor_only()` retains checks without actions. `Policy::none()` records without assessment, geolocation or reputation.
- Customize scores, thresholds and rule options directly. Medium may be zero; it must remain below high.

- Implement `checks::Check` for custom async checks and `policy::LoginAction` for application actions. Checks return `Option<Reason>` with a name, score and explanation. Use native services inside extensions.
- `Config::policy_resolver` selects a policy after properties are attached; failed logins never call it. Each selected policy is validated before use.

## Location and reputation

- `Geolocation::default()` uses ipinfo without a token, caching public IP locations for seven days. A token is optional. HTTPS lookup timeout is two seconds.
- Cloudflare reads `CF-IPCountry`, city and coordinate headers. `XX` means unknown. Request-specific headers are not cached. Enable only behind a proxy that supplies trusted headers.
- MaxMind shares one in-memory reader per database path across configurations in the process. Startup validation loads the reader and fails with its path when the database is missing or invalid.
- Null drivers skip lookups and cached evidence. Application implementations of `Locator` and `ReputationLookup` can supply custom backends.
- Tor downloads and caches an exit list for an hour. AbuseIPDB uses the configured API key. Per-IP reputation defaults to a one-day cache.
- Private/reserved addresses never reach external backends. Connection failures and non-success HTTP statuses yield unknown evidence; malformed successful JSON and configuration errors propagate.

Without validation, the first uncached MaxMind lookup loads the reader. Uncached lookups check the file's modification time and size and reload changed databases on a blocking worker. Existing per-IP cache entries keep their configured lifetime.

Replace MaxMind database files atomically to avoid reading a partial update, and change the modification time or size when updating them.

- IP location is approximate. VPNs, shared networks and mobile address changes create false positives.
- Unknown evidence is not a clean reputation result; low scores are not authentication guarantees.
- Concurrent first logins are not serialized.
