//! Total `SubmitHeaders` rate limit across calls.
//!
//! `server/mod.rs` gates this module on `rgb-validation`.

use std::sync::Mutex;
use std::time::SystemTime;

use crate::error::{EnclaveError, Result};

/// Fixed-window rate limit for `SubmitHeaders`. It admits at most
/// `max_headers_per_minute` headers ([`crate::limits`]), valid or not, in each
/// [`RATE_LIMIT_WINDOW`]. This is enough for a cold-start sync, and it stops
/// a flood of bad headers from keeping the enclave busy.
#[derive(Default)]
pub struct SubmitRateLimiter {
    window: Mutex<Window>,
}

#[derive(Default)]
struct Window {
    start: Option<SystemTime>,
    headers: u64,
}

/// Test copy of the runtime limit `max_headers_per_minute`.
#[cfg(test)]
const MAX_HEADERS_PER_RATE_WINDOW: u64 = crate::limits::Limits::DEFAULTS.max_headers_per_minute;
/// Length of the rate-limit window.
const RATE_LIMIT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

impl SubmitRateLimiter {
    /// Add `count` headers now and return the time it read. Returns `Err`
    /// above the window budget.
    pub(crate) fn admit(&self, count: u64) -> Result<SystemTime> {
        self.admit_at(count, SystemTime::now)
    }

    /// The clock is read under the lock, so concurrent requests reach the
    /// window in time order and none of them looks like a clock going back.
    fn admit_at(&self, count: u64, clock: impl FnOnce() -> SystemTime) -> Result<SystemTime> {
        // A poisoned lock is recovered: the window is two plain values.
        let mut window = self.window.lock().unwrap_or_else(|p| p.into_inner());
        let now = clock();
        window.check(count, now)?;
        Ok(now)
    }
}

impl Window {
    /// The window resets after `RATE_LIMIT_WINDOW`, or if the clock goes back.
    fn check(&mut self, count: u64, now: SystemTime) -> Result<()> {
        let reset = match self.start {
            None => true,
            Some(start) => now
                .duration_since(start)
                .map(|elapsed| elapsed >= RATE_LIMIT_WINDOW)
                .unwrap_or(true),
        };
        if reset {
            self.start = Some(now);
            self.headers = 0;
        }
        self.headers = self.headers.saturating_add(count);
        let max = crate::limits::get().max_headers_per_minute;
        if self.headers > max {
            return Err(EnclaveError::Spv(format!(
                "SubmitHeaders rate limit exceeded: {} headers within {}s (max {max})",
                self.headers,
                RATE_LIMIT_WINDOW.as_secs(),
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    #[test]
    fn rate_limiter_allows_up_to_budget_then_rejects() {
        let limiter = SubmitRateLimiter::default();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);

        // The full budget across several calls in one window is accepted.
        limiter
            .admit_at(MAX_HEADERS_PER_RATE_WINDOW - 1, || t0)
            .expect("under budget");
        limiter
            .admit_at(1, || t0 + Duration::from_secs(1))
            .expect("exactly at budget");

        // One more header in the same window is refused.
        let err = limiter
            .admit_at(1, || t0 + Duration::from_secs(2))
            .unwrap_err();
        assert!(matches!(err, EnclaveError::Spv(_)));
    }

    #[test]
    fn rate_limiter_resets_after_window() {
        let limiter = SubmitRateLimiter::default();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);

        limiter
            .admit_at(MAX_HEADERS_PER_RATE_WINDOW, || t0)
            .expect("fills the budget");
        // Refused inside the window.
        assert!(limiter
            .admit_at(1, || t0 + RATE_LIMIT_WINDOW - Duration::from_secs(1))
            .is_err());
        // The budget resets after the window.
        limiter
            .admit_at(MAX_HEADERS_PER_RATE_WINDOW, || t0 + RATE_LIMIT_WINDOW)
            .expect("window reset");
    }

    /// Concurrent requests must reach the window in time order, or one that
    /// read an earlier time resets it. So the clock is read under the lock.
    #[test]
    fn reads_the_clock_while_holding_the_lock() {
        let limiter = SubmitRateLimiter::default();
        limiter
            .admit_at(1, || {
                assert!(
                    limiter.window.try_lock().is_err(),
                    "clock read before the lock"
                );
                SystemTime::now()
            })
            .unwrap();
    }
}
