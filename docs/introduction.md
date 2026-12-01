---
title: Introduction
weight: 1
---

- Record successful and rejected logins, score successful attempts and decide how to respond.
- Database models, the service provider, events, cached HTTP lookups and queued mail use framework services.

- The first successful login establishes device/IP context. Later successful, unblocked logins remain familiar even when they trigger warnings.
- Failed or blocked observations never establish familiarity. A low score does not prove that a login is safe.

- Framework 0.1.0 has no authentication lifecycle hook. Call the package's helper in every login handler; it delegates to the framework guard. Direct guard calls are not captured.
- Applications that own authentication can record separately, but must end any session whose returned attempt is blocked.

Continue with [installation](installation-and-setup.md), [usage](usage.md), [detection](detection.md) and [customization](customization.md).
