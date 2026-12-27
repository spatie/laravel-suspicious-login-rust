use std::{any::type_name, marker::PhantomData};

use laravel::{
    auth::{Auth, Authenticatable},
    db::col,
    event,
    hash::Password,
    http::Request,
    mail,
    validation::InvalidInput,
};

use crate::{
    AttemptModel, AttemptRecord, Config, CookieFingerprinter, Error, Fingerprinter, LoginAttempt,
    LoginAttemptRecorded, LoginContext, LoginOptions, LoginUser, SuspiciousLoginBlocked,
    SuspiciousLoginDetected, SuspiciousLoginMail, WarningMail,
    checks::Evidence,
    drivers::Reputation,
    policy::{Action, Policy},
    storage,
};

/// Monitor explicit authentication entry points using the published framework guard.
/// Recording and assessment are separate so future native auth listeners can call them unchanged.
#[derive(Debug)]
pub struct SuspiciousLogin<M = AttemptRecord, F = CookieFingerprinter, W = SuspiciousLoginMail> {
    config: Config,
    fingerprinter: F,
    marker: PhantomData<fn() -> (M, W)>,
}

impl<M: AttemptModel, F: Fingerprinter, W: WarningMail> SuspiciousLogin<M, F, W> {
    /// Construct with the final native config section and selected fingerprint strategy.
    ///
    /// # Errors
    /// Returns a configuration error for invalid thresholds, retention or driver setup.
    pub fn new(config: Config, fingerprinter: F) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            config,
            fingerprinter,
            marker: PhantomData,
        })
    }

    /// Authenticate credentials, including remember-me, then record the outcome.
    /// Only validation rejection is recorded as failed credentials. Store/mail failures propagate
    /// without being retried or mislabeled. Blocking policies log out before returning an error.
    ///
    /// # Errors
    /// Propagates guard, fingerprint, recording and action failures, or the policy's block response.
    pub async fn attempt<U: LoginUser>(
        &self,
        auth: &Auth<U>,
        request: &Request,
        identifier: &str,
        password: &Password,
        remember: bool,
    ) -> laravel::Result<U> {
        if !self.config.enabled {
            return auth.attempt(identifier, password).remember(remember).await;
        }
        LoginContext::from_request(request, &self.fingerprinter)?;
        let options = LoginOptions {
            identifier: Some(identifier.into()),
            ..Default::default()
        };
        match auth.attempt(identifier, password).remember(remember).await {
            Ok(user) => {
                self.after_login(auth, request, &user, options).await?;
                Ok(user)
            }
            Err(error) => {
                if error.is::<InvalidInput>() && error.status() == 422 {
                    self.record_failed::<U>(None, request, options).await?;
                }
                Err(error)
            }
        }
    }

    /// Explicit verified social/passwordless login. Never accept an unverified input identity.
    ///
    /// # Errors
    /// Propagates guard, fingerprint, recording and action failures, or the policy's block response.
    pub async fn login<U: LoginUser>(
        &self,
        auth: &Auth<U>,
        request: &Request,
        user: &U,
        remember: bool,
    ) -> laravel::Result<()> {
        if !self.config.enabled {
            return auth.login(user).remember(remember).await;
        }
        LoginContext::from_request(request, &self.fingerprinter)?;
        auth.login(user).remember(remember).await?;
        self.after_login(auth, request, user, LoginOptions::default())
            .await
    }

    async fn after_login<U: LoginUser>(
        &self,
        auth: &Auth<U>,
        request: &Request,
        user: &U,
        options: LoginOptions,
    ) -> laravel::Result<()> {
        let (attempt, policy) = self
            .record_success_with_policy(user, request, options)
            .await?;
        // Always terminate a blocked session, even if its event listener failed.
        if attempt.blocked {
            let dispatched = event::dispatch(SuspiciousLoginBlocked(attempt.clone())).await;
            auth.logout().await?;
            dispatched?;
            return Err((policy.blocked_response)(&attempt));
        }
        Ok(())
    }

    /// Explicit recording independent of the automatic-helper enabled flag.
    /// This returns blocked status; outside a helper the caller must terminate a blocked session.
    ///
    /// # Errors
    /// Propagates fingerprint, policy, lookup, storage, event and action failures.
    pub async fn record_success<U: LoginUser>(
        &self,
        user: &U,
        request: &Request,
        options: LoginOptions,
    ) -> laravel::Result<LoginAttempt> {
        let (attempt, _) = self
            .record_success_with_policy(user, request, options)
            .await?;
        if attempt.blocked {
            event::dispatch(SuspiciousLoginBlocked(attempt.clone())).await?;
        }
        Ok(attempt)
    }

    async fn record_success_with_policy<U: LoginUser>(
        &self,
        user: &U,
        request: &Request,
        options: LoginOptions,
    ) -> laravel::Result<(LoginAttempt, Policy)> {
        let mut attempt = self.make_attempt(Some(user), true, request, options)?;
        let policy = self.policy(&attempt)?;
        if policy.assess {
            attempt.location = self
                .config
                .geolocation
                .locate(attempt.context.ip, Some(request))
                .await?;
        }
        self.assess_using(&mut attempt, &policy).await?;
        let mut record = M::insert_attempt(&attempt).await?;
        event::dispatch(LoginAttemptRecorded(attempt.clone())).await?;
        if let Some(level) = attempt.risk_level.filter(|_| attempt.is_suspicious()) {
            event::dispatch(SuspiciousLoginDetected(attempt.clone())).await?;
            for action in policy.actions(level) {
                match action {
                    Action::Notify => {
                        if let Some(recipient) = user.suspicious_login_email() {
                            self.notify(&attempt, recipient).await?;
                        }
                    }
                    Action::Custom(action) => action.execute(&attempt).await?,
                    Action::Block => {
                        record.mark_blocked().await?;
                        attempt.blocked = true;
                        break;
                    }
                }
            }
        }
        Ok((attempt, policy))
    }

    /// Record rejected credentials without assessment, policy resolution, lookups or mail.
    /// Supply the known account when your authentication provider exposes it; never pass secrets.
    ///
    /// # Errors
    /// Propagates fingerprint, serialization, storage and recorded-event failures.
    pub async fn record_failed<U: LoginUser>(
        &self,
        user: Option<&U>,
        request: &Request,
        options: LoginOptions,
    ) -> laravel::Result<LoginAttempt> {
        let attempt = self.make_attempt(user, false, request, options)?;
        M::insert_attempt(&attempt).await?;
        event::dispatch(LoginAttemptRecorded(attempt.clone())).await?;
        Ok(attempt)
    }

    fn make_attempt<U: LoginUser>(
        &self,
        user: Option<&U>,
        successful: bool,
        request: &Request,
        options: LoginOptions,
    ) -> laravel::Result<LoginAttempt> {
        let mut attempt = LoginAttempt::new(
            user,
            successful,
            LoginContext::from_request(request, &self.fingerprinter)?,
        )?;
        attempt.identifier = options.identifier;
        attempt.guard = options.guard;
        attempt.properties = (self.config.properties)(request, attempt.user_id.as_deref());
        attempt.properties.extend(options.properties);
        Ok(attempt)
    }

    fn policy(&self, attempt: &LoginAttempt) -> laravel::Result<Policy> {
        let policy = self
            .config
            .policy_resolver
            .map_or_else(|| self.config.policy.clone(), |resolve| resolve(attempt));
        policy.validate()?;
        Ok(policy)
    }

    /// Assess without saving, events, actions or location lookups. Existing location is honored.
    /// A selected reputation check may perform its configured cached reputation lookup.
    ///
    /// # Errors
    /// Propagates policy validation, history, reputation and check failures.
    pub async fn assess(&self, attempt: &mut LoginAttempt) -> laravel::Result<()> {
        let policy = self.policy(attempt)?;
        self.assess_using(attempt, &policy).await
    }

    async fn assess_using(
        &self,
        attempt: &mut LoginAttempt,
        policy: &Policy,
    ) -> laravel::Result<()> {
        attempt.risk_score = None;
        attempt.risk_level = None;
        attempt.reasons.clear();
        if !policy.assess {
            return Ok(());
        }
        let history = storage::history::<M>(attempt).await?;
        let window = policy
            .checks
            .iter()
            .filter_map(|check| check.failure_window())
            .max();
        let failures = if let Some(window) = window {
            storage::failures::<M>(attempt, window).await?
        } else {
            vec![]
        };
        let reputation = if policy.checks.iter().any(|c| c.needs_reputation()) {
            self.config.reputation.check(attempt.context.ip).await?
        } else {
            Reputation::default()
        };
        let evidence = Evidence {
            history: &history,
            failures: &failures,
            reputation: &reputation,
        };
        let mut score = 0u32;
        for check in &policy.checks {
            if let Some(reason) = check.evaluate(attempt, &evidence).await? {
                score = score.saturating_add(reason.score);
                attempt.reasons.push(reason);
            }
        }
        score = score.min(100);
        attempt.risk_score = Some(score);
        attempt.risk_level = Some(policy.risk_level(score));
        Ok(())
    }

    /// Queue a warning using the selected native mailable and its queue overrides.
    ///
    /// # Errors
    /// Propagates native mail and queue failures.
    pub async fn notify(&self, attempt: &LoginAttempt, recipient: &str) -> laravel::Result<()> {
        let mailable = W::for_attempt(attempt.clone());
        let connection = mailable
            .queue_connection()
            .map(str::to_owned)
            .or_else(|| self.config.queue_connection.clone());
        let queue = mailable
            .queue()
            .map(str::to_owned)
            .or_else(|| self.config.queue.clone());
        let mut pending = mail::to(recipient);
        if let Some(mailer) = &self.config.mailer {
            pending = pending.mailer(mailer);
        }
        let mut pending = pending.queue(mailable);
        if let Some(connection) = connection {
            pending = pending.on_connection(connection);
        }
        if let Some(queue) = queue {
            pending = pending.on_queue(queue);
        }
        pending.await
    }

    /// Read the selected native model's history for this account, oldest first.
    ///
    /// # Errors
    /// Propagates account-key serialization, database and record-decoding failures.
    pub async fn attempts_for<U: Authenticatable>(
        &self,
        id: &U::Id,
    ) -> laravel::Result<Vec<LoginAttempt>> {
        M::attempts_query()
            .use_write_connection()
            .filter(col("user_type").eq(type_name::<U>()))
            .filter(col("user_id").eq(serde_json::to_string(id)?))
            .order_by(col("observed_at").asc())
            .order_by(col("id").asc())
            .get()
            .await?
            .iter()
            .map(M::attempt)
            .collect()
    }

    /// Prune the selected model with an inclusive retention cutoff. Schedule daily in the app.
    ///
    /// # Errors
    /// Propagates database failures.
    pub async fn prune(&self) -> laravel::Result<u64> {
        M::attempts_query()
            .filter(
                col("observed_at").le(laravel::now()
                    .timestamp()
                    .as_second()
                    .saturating_sub(i64::try_from(self.config.retention.as_secs())?)),
            )
            .delete()
            .await
    }
}
