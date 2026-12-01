#![doc = include_str!("../README.md")]

mod config;
mod device;
mod error;
mod mail;
mod provider;
mod service;
mod storage;
mod types;

pub mod checks;
pub mod drivers;
pub mod policy;

pub use config::Config;
pub use device::{
    CookieFingerprinter, DeviceCookie, Fingerprinter, LoginContext, UserAgentFingerprinter,
};
pub use error::Error;
pub use mail::{SuspiciousLoginMail, WarningMail};
pub use provider::{service_provider, service_provider_with};
pub use service::SuspiciousLogin;
pub use storage::{AttemptModel, AttemptRecord, migrate, migrate_table};
pub use types::{
    LoginAttempt, LoginAttemptRecorded, LoginOptions, LoginUser, Reason, RiskLevel,
    SuspiciousLoginBlocked, SuspiciousLoginDetected,
};

#[cfg(doctest)]
mod guide {
    include!(concat!(env!("OUT_DIR"), "/documentation.rs"));
}
