//! Structured logging configuration shared across compiler, runtime, and emitted services.

#[cfg(feature = "logging-env")]
use env_logger::{Builder, Env};

/// Timestamp precision used when initializing the built-in logger.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize)]
pub enum LogTimestampPrecision {
    /// Omit timestamps from log lines.
    None,
    /// Whole-second timestamps.
    #[default]
    Seconds,
    /// Millisecond timestamps.
    Millis,
    /// Microsecond timestamps.
    Micros,
    /// Nanosecond timestamps.
    Nanos,
}

/// Service logging configuration lowered from `.eon`.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
pub struct LoggingConfig {
    /// Environment variable read for the log filter directive (default: `RUST_LOG`).
    #[serde(default = "default_log_filter_env")]
    pub filter_env: String,
    /// Default filter directive when `filter_env` is unset (default: `"info"`).
    #[serde(default = "default_log_default_filter")]
    pub default_filter: String,
    /// Timestamp precision emitted by the logger.
    #[serde(default)]
    pub timestamp: LogTimestampPrecision,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            filter_env: default_log_filter_env(),
            default_filter: default_log_default_filter(),
            timestamp: LogTimestampPrecision::default(),
        }
    }
}

fn default_log_filter_env() -> String {
    "RUST_LOG".to_owned()
}

fn default_log_default_filter() -> String {
    "info".to_owned()
}

#[cfg(feature = "logging-env")]
impl LoggingConfig {
    /// Build an `env_logger::Builder` configured from these settings.
    pub fn build_env_logger(&self) -> Builder {
        let env = Env::default().filter_or(self.filter_env.as_str(), self.default_filter.as_str());
        let mut builder = Builder::from_env(env);

        match self.timestamp {
            LogTimestampPrecision::None => {
                builder.format_timestamp(None);
            }
            LogTimestampPrecision::Seconds => {
                builder.format_timestamp_secs();
            }
            LogTimestampPrecision::Millis => {
                builder.format_timestamp_millis();
            }
            LogTimestampPrecision::Micros => {
                builder.format_timestamp_micros();
            }
            LogTimestampPrecision::Nanos => {
                builder.format_timestamp_nanos();
            }
        }

        builder
    }

    /// Initialize the global `env_logger` from these settings.
    pub fn init_env_logger(&self) {
        self.build_env_logger().init();
    }
}
