use laravel::foundation::ServiceProvider;
use spatie_package_tools::Package;

use crate::{
    AttemptModel, AttemptRecord, Config, CookieFingerprinter, Fingerprinter, SuspiciousLogin,
    SuspiciousLoginMail, WarningMail,
};

/// Native package provider with environment-backed typed config and a lazy monitor singleton.
/// The application owns account providers, routes, middleware and migration execution.
#[must_use]
pub fn service_provider() -> impl ServiceProvider {
    service_provider_with::<AttemptRecord, CookieFingerprinter, SuspiciousLoginMail>(
        CookieFingerprinter,
    )
}

/// Select native model, fingerprint and mailable types. Native application container bindings
/// can override the monitor; all package config defaults run before application overrides.
#[must_use]
pub fn service_provider_with<M: AttemptModel, F: Fingerprinter, W: WarningMail>(
    fingerprinter: F,
) -> impl ServiceProvider {
    Package::<Config>::new("suspicious-login")
        .config(|config, env| {
            config.set(Config::from_env(env));
        })
        .register(move |app| {
            let fingerprinter = fingerprinter.clone();
            app.singleton::<SuspiciousLogin<M, F, W>, _, _>(move |app| {
                let fingerprinter = fingerprinter.clone();
                async move {
                    Ok(SuspiciousLogin::new(
                        app.config().section::<Config>().clone(),
                        fingerprinter,
                    )?)
                }
            });
        })
        .boot(|app| async move {
            app.config().section::<Config>().validate()?;
            Ok(())
        })
}
