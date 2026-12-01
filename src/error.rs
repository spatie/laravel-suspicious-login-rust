use std::path::PathBuf;

/// Configuration and integration failures. Framework failures retain their original types.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Thresholds must be ordered; a zero medium threshold is supported.
    #[error("risk thresholds must satisfy medium < high")]
    InvalidThresholds,
    /// Retention must fit the stored second range.
    #[error("retention must be between one second and i64::MAX seconds")]
    InvalidRetention,
    /// Missing browser-cookie middleware on a monitored route.
    #[error("add DeviceCookie inside the web middleware group, or select UserAgentFingerprinter")]
    MissingDeviceMiddleware,
    /// An unrecognized geolocation backend was selected.
    #[error("unknown geolocation driver: {0}")]
    UnknownLocationDriver(String),
    /// An unrecognized reputation backend was selected.
    #[error("unknown reputation driver: {0}")]
    UnknownReputationSource(String),
    /// The selected reputation backend requires an API key.
    #[error("set ABUSEIPDB_KEY when selecting abuseipdb")]
    MissingAbuseIpDbKey,
    /// The selected `MaxMind` database could not be opened or decoded.
    #[error("MaxMind database {}: {source}", path.display())]
    MaxMindDatabase {
        /// Configured database path.
        path: PathBuf,
        /// Original database error.
        #[source]
        source: maxminddb::MaxMindDbError,
    },
}
