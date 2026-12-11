//! Sliding-hour limits on the mint signer's requests that no deposit backs:
//! rights refills (RR15) and plain-BTC signing. Each such request can spend
//! the enclave's sats on fees, so the limit bounds how fast a flood can do
//! that. In memory, per enclave; a restart resets it.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::{EnclaveError, Result};

/// Rights refills admitted past the cheap gate in any sliding `WINDOW`.
pub const MAX_REFILLS_PER_HOUR: usize = 12;

/// Signed plain-BTC PSBT requests in any sliding `WINDOW`. One request can
/// sign several inputs; it counts once.
pub(crate) const MAX_BTC_SIGNS_PER_HOUR: usize = 12;

const WINDOW: Duration = Duration::from_secs(60 * 60);

/// Sliding window of admitted requests of one kind. `WINDOW` sets its length.
pub struct HourlyLimit {
    what: &'static str,
    max: usize,
    admitted: Mutex<VecDeque<Instant>>,
}

impl HourlyLimit {
    /// A limit of `max` requests per `WINDOW`; `what` names them in a refusal.
    pub const fn new(what: &'static str, max: usize) -> Self {
        Self {
            what,
            max,
            admitted: Mutex::new(VecDeque::new()),
        }
    }

    /// Admits one request now, or refuses it once the last `WINDOW` holds
    /// `max`. A refused request does not count.
    pub(crate) fn admit(&self) -> Result<()> {
        self.admit_at(Instant::now)
    }

    fn admit_at(&self, clock: impl FnOnce() -> Instant) -> Result<()> {
        let mut admitted = self.admitted.lock().map_err(|e| {
            EnclaveError::Internal(format!("{} rate limit poisoned: {e}", self.what))
        })?;
        let now = clock();
        while admitted
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= WINDOW)
        {
            admitted.pop_front();
        }
        if admitted.len() >= self.max {
            return Err(EnclaveError::CrossCheck(format!(
                "{} rate limit: {} in the last hour - retry later",
                self.what, self.max
            )));
        }
        admitted.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 12;

    fn limit() -> HourlyLimit {
        HourlyLimit::new("test", MAX)
    }

    /// Concurrent requests must enqueue in time order, or an expired entry
    /// behind a newer one keeps its slot. So the clock is read under the lock.
    #[test]
    fn reads_the_clock_while_holding_the_lock() {
        let limit = limit();
        limit
            .admit_at(|| {
                assert!(
                    limit.admitted.try_lock().is_err(),
                    "clock read before the lock"
                );
                Instant::now()
            })
            .unwrap();
    }

    #[test]
    fn admits_max_in_an_hour_then_refuses_the_next() {
        let limit = limit();
        let t0 = Instant::now();
        for i in 0..MAX as u64 {
            limit.admit_at(|| t0 + Duration::from_secs(i)).unwrap();
        }
        let err = limit.admit_at(|| t0 + Duration::from_secs(60)).unwrap_err();
        assert!(err.to_string().contains("test rate limit"), "{err}");
    }

    #[test]
    fn a_refusal_does_not_use_a_slot() {
        let limit = limit();
        let t0 = Instant::now();
        for _ in 0..MAX {
            limit.admit_at(|| t0).unwrap();
        }
        for _ in 0..3 {
            assert!(limit.admit_at(|| t0 + Duration::from_secs(1)).is_err());
        }
        // Only the admitted ones age out, so the next window is full again.
        for _ in 0..MAX {
            limit.admit_at(|| t0 + WINDOW).unwrap();
        }
    }

    #[test]
    fn the_window_slides_one_admission_at_a_time() {
        let limit = limit();
        let t0 = Instant::now();
        limit.admit_at(|| t0).unwrap();
        for _ in 1..MAX {
            limit.admit_at(|| t0 + Duration::from_secs(600)).unwrap();
        }
        assert!(limit
            .admit_at(|| t0 + WINDOW - Duration::from_secs(1))
            .is_err());
        limit.admit_at(|| t0 + WINDOW).unwrap();
        assert!(limit.admit_at(|| t0 + WINDOW).is_err());
    }
}
