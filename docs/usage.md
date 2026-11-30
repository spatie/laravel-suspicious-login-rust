---
title: Usage
weight: 4
---

## Monitor authentication

Implement `LoginUser::suspicious_login_email` on your native `Authenticatable` account type. Return an application-approved warning address or `None` to skip email.

In each login handler, inject the monitor and pass validated credentials:

```rust
use laravel::{auth::Auth, container::Inject, hash::Password, http::Request};
use spatie_suspicious_login::{LoginUser, SuspiciousLogin};

async fn authenticate<U: LoginUser>(
    monitor: Inject<SuspiciousLogin>,
    auth: Auth<U>,
    request: Request,
    identifier: &str,
    password: &Password,
) -> laravel::Result<U> {
    monitor.attempt(&auth, &request, identifier, password, false).await
}
```

The last argument enables remember-me. This uses the framework guard's credential validation, session rotation and remember-cookie behavior. Rejected credentials retain the framework validation response. The guard does not reveal the rejected account, so helper failures contain the identifier but no user ID. Passwords are never stored in observation/event payloads. Validate and bound identifiers, and keep application rate limiting enabled.

For a verified social or passwordless identity, call `monitor.login(&auth, &request, &user, remember).await?`. Never accept the user identity directly from an unverified form. Direct `Auth` calls, API/request guards and session/remember restoration are not observed automatically.

## Recording and events

`record_success(&user, &request, LoginOptions::default()).await?` records, assesses, persists and runs actions. `record_failed::<User>(known_user, &request, options).await?` records without checks, lookups, policy resolution or warnings. Supply a known account and non-secret identifier when your own auth provider exposes them. `LoginOptions` also accepts guard labels and JSON properties.

These explicit operations remain available when `Config::enabled` is false. That flag bypasses only the login helpers. Standalone `assess(&mut attempt)` fills scores/reasons without persistence, events, location lookups or actions; a reputation rule can still use its configured backend.

Native events run in this order:

- `LoginAttemptRecorded`, after persistence, for successes and failures.
- `SuspiciousLoginDetected`, for medium/high successes, before actions.
- `SuspiciousLoginBlocked`, after a block action saves blocked status, before helper logout.

Register normal `Event<T>` listeners with the application's `with_events` callback. Listeners can use injected native services. Event payloads own a snapshot; recorded/detected snapshots precede later blocking.

The helper always logs out a blocked session, even if a blocked-event listener fails. **Manual recording does not own authentication:** check the returned `blocked` flag and terminate the session yourself. Keep `Action::Block` last because it stops later actions.

`monitor.attempts_for::<User>(&user_id).await?` returns the selected model's observations for that account. Identifiers/types isolate accounts; unknown-user failures cannot be returned by account ID. Timestamp ties use attempt ID ordering, not insertion ordering.

## Delivery and errors

Default warning actions queue `SuspiciousLoginMail` through native mail. Configure a framework queue connection/worker. Mail fakes inspect queued messages, queue names and connections. The default plain-text body includes application name, time, IP, location, browser and scored reasons.

Database, event and queue errors propagate. Persistence happens before events and delivery, and an error does not undo the successful guard login unless a block action has completed. Earlier actions are not rolled back. Put blocking first if it must precede potentially failing custom work; actions after it will not run. Do not retry the whole login after delivery failure. There is no built-in outbox or exactly-once guarantee.

## Daily cleanup

Retention defaults to 365 days. Schedule the monitor's inclusive cutoff using the real scheduler:

```rust
use laravel::container::Inject;
use spatie_suspicious_login::SuspiciousLogin;

laravel::Application::configure().with_schedule(|schedule, _| {
    schedule.call(|monitor: Inject<SuspiciousLogin>| async move {
        monitor.prune().await?;
        Ok::<_, laravel::Error>(())
    }).name("suspicious-login:prune").daily();
});
```

Run `schedule:run` through the application's normal scheduler process. Pruning deletes only selected-model history, not users or sessions, and removes context from future assessments.
