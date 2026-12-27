//! Connection health of a [`RecordStream`](crate::RecordStream), and the rate limit of its
//! connection warnings.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use crust_slink_proto::AuthCredentials;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::error::RecordStreamError;

const WARN_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// The last connection error of a stream. The text never contains the configured password or token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionError {
    pub message: String,
    pub at: SystemTime,
}

#[derive(Debug, Default)]
struct Tracker {
    ever_connected: bool,
    reconnects: u64,
    failed_attempts: u32,
    last_error: Option<ConnectionError>,
    last_warn: Option<Instant>,
    outage_warned: bool,
}

impl Tracker {
    fn record(&mut self, error: &str) {
        self.last_error = Some(ConnectionError {
            message: error.to_string(),
            at: SystemTime::now(),
        });
    }

    /// Count a failed attempt. `true` when it is to be logged as a warning: at most one per
    /// [`WARN_INTERVAL`], across outages, so a flapping server cannot flood the log.
    fn failed(&mut self, now: Instant, error: &str) -> bool {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        self.record(error);
        let due = self
            .last_warn
            .is_none_or(|at| now.saturating_duration_since(at) >= WARN_INTERVAL);
        if due {
            self.last_warn = Some(now);
            self.outage_warned = true;
        }
        due
    }

    /// End an outage, if there is one: its failed attempts, and whether it was warned about.
    fn recovered(&mut self) -> Option<(u32, bool)> {
        let attempts = std::mem::take(&mut self.failed_attempts);
        let warned = std::mem::take(&mut self.outage_warned);
        (attempts > 0).then_some((attempts, warned))
    }

    /// The stream's own SeedLink connection is up.
    fn connected(&mut self) -> Option<(u32, bool)> {
        if std::mem::replace(&mut self.ever_connected, true) {
            self.reconnects = self.reconnects.saturating_add(1);
        }
        self.recovered()
    }
}

/// Cloneable view of a stream's connection health, readable from another task while
/// [`RecordStream::next_record`](crate::RecordStream::next_record) is waiting.
#[derive(Debug, Clone, Default)]
pub struct ConnectionStatus(Arc<Mutex<Tracker>>);

impl ConnectionStatus {
    /// Successful SeedLink connections after the first. Stays 0 for `shm://`.
    pub fn reconnects(&self) -> u64 {
        self.tracker().reconnects
    }

    /// Consecutive failures of the current outage, 0 when nothing is being retried.
    pub fn failed_attempts(&self) -> u32 {
        self.tracker().failed_attempts
    }

    /// The latest connection error, kept after recovery.
    pub fn last_error(&self) -> Option<ConnectionError> {
        self.tracker().last_error.clone()
    }

    fn tracker(&self) -> MutexGuard<'_, Tracker> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn connected(&self) {
        let recovery = self.tracker().connected();
        log_recovery(recovery);
    }

    /// The `shm://` backfill connection is up: ends an outage without counting a reconnect.
    pub(crate) fn backfill_recovered(&self) {
        let recovery = self.tracker().recovered();
        log_recovery(recovery);
    }

    /// Record and log one failed attempt that will be retried. `backfill` holds the recovered
    /// record count and the last Sequence of an `shm://` backfill.
    pub(crate) fn failed(
        &self,
        what: &str,
        error: &RecordStreamError,
        auth: Option<&AuthCredentials>,
        delay: Duration,
        attempt: u32,
        backfill: Option<(u64, Option<u64>)>,
    ) {
        let error = redact(error.to_string(), auth);
        let warn_now = self.tracker().failed(Instant::now(), &error);
        macro_rules! log {
            ($level:ident) => {
                $level!(
                    error = %error,
                    delay_ms = delay.as_millis(),
                    attempt,
                    recovered = backfill.map(|b| b.0),
                    last_seq = backfill.and_then(|b| b.1),
                    "{what}"
                )
            };
        }
        log!(debug);
        if warn_now {
            log!(warn);
        }
    }

    /// Record an error that is returned to the caller instead of retried.
    pub(crate) fn fatal(&self, error: &RecordStreamError, auth: Option<&AuthCredentials>) {
        let error = redact(error.to_string(), auth);
        self.tracker().record(&error);
    }
}

fn log_recovery(recovery: Option<(u32, bool)>) {
    match recovery {
        Some((failed_attempts, true)) => info!(failed_attempts, "SeedLink connection recovered"),
        Some((failed_attempts, false)) => debug!(failed_attempts, "SeedLink connection recovered"),
        None => {}
    }
}

/// A server may echo the password or token in its error text.
pub(crate) fn redact(text: String, auth: Option<&AuthCredentials>) -> String {
    let secret = match auth {
        Some(AuthCredentials::UserPass { password, .. }) => password,
        Some(AuthCredentials::Jwt(token)) => token,
        None => return text,
    };
    if secret.is_empty() {
        return text;
    }
    text.replace(secret.as_str(), "<redacted>")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn a_long_outage_warns_at_start_then_every_interval_and_recovers_once() {
        let mut t = Tracker::default();
        let start = Instant::now();
        assert_eq!(t.connected(), None);
        let warned: Vec<u32> = (0..=25)
            .filter(|&m| t.failed(start + m * MINUTE, "refused"))
            .collect();
        assert_eq!(warned, [0, 10, 20]);
        assert_eq!(t.connected(), Some((26, true)));
        assert_eq!(t.connected(), None);
        assert_eq!((t.reconnects, t.failed_attempts), (2, 0));
        assert_eq!(t.last_error.map(|e| e.message).as_deref(), Some("refused"));
    }

    #[test]
    fn a_flapping_server_stays_quiet_until_the_interval_has_passed() {
        let mut t = Tracker::default();
        let start = Instant::now();
        assert!(t.failed(start, "dropped"));
        assert_eq!(t.recovered(), Some((1, true)));
        for minute in 1..10 {
            assert!(!t.failed(start + minute * MINUTE, "dropped"));
            assert_eq!(t.recovered(), Some((1, false)));
        }
        assert!(t.failed(start + 10 * MINUTE, "dropped"));
        assert_eq!(t.recovered(), Some((1, true)));
        assert_eq!(t.reconnects, 0);
    }

    #[test]
    fn redact_removes_the_password_and_the_token() {
        let userpass = |password: &str| AuthCredentials::UserPass {
            username: "u".into(),
            password: password.into(),
        };
        let echo = || "bad pw-1 pw-1".to_string();
        assert_eq!(
            redact(echo(), Some(&userpass("pw-1"))),
            "bad <redacted> <redacted>"
        );
        assert_eq!(
            redact("bad tok".into(), Some(&AuthCredentials::Jwt("tok".into()))),
            "bad <redacted>"
        );
        assert_eq!(redact(echo(), Some(&userpass(""))), echo());
        assert_eq!(redact(echo(), None), echo());
    }
}
