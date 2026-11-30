---
title: Introduction
weight: 1
---

Record login history and warn users when a successful login has unfamiliar browser or IP context. History, events and mail use the application's framework services.

The first successful login establishes a baseline. Later low-risk logins are trusted automatically. Medium/high logins remain untrusted until the application explicitly approves them with `trust`. Failed credentials never establish familiar context and never send warnings.

Framework 0.1.0 has no login event hook. Monitoring applies only when handlers call this package's auth methods; direct guard calls are not captured. No geolocation, country, impossible-travel or IP-reputation lookup is provided.

Continue with [installation](installation-and-setup.md) and [usage](usage.md).
