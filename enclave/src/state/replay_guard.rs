//! Replay guards for attestation nonces and bridge operations.
//!
//! Both guards have a time limit and a count limit, so a flooding parent
//! cannot block cloning permanently. Both are in-memory and per instance.
//! They are defense in depth, not the durable record.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::{EnclaveError, Result};

/// Default TTL for a recorded nonce. It is far above the handshake time.
pub(super) const DEFAULT_NONCE_TTL: Duration = Duration::from_secs(60 * 60);

/// Default maximum count of recorded nonces.
pub(super) const DEFAULT_NONCE_MAX: usize = 10_000;

/// In-memory nonce set for one enclave.
/// It refuses duplicate nonces. A restart clears the set.
/// Entries expire after the TTL. When the set is full, the entry closest to
/// expiry goes.
/// A replay still needs valid attestation, PCRs, key binding, and HMAC.
/// The HMAC binds the request to the same recipient key and donor.
/// Persistent or shared replay protection needs a separate policy decision.
pub struct NonceReplayGuard {
    inner: Mutex<GuardState>,
    bounds: Bounds,
}

/// The count limit and the time limit of a guard.
pub(super) enum Bounds {
    Fixed {
        max: usize,
        ttl: Duration,
    },
    /// `mint_replay_max_entries` and `mint_replay_ttl_secs`, as they are at
    /// each record. An entry keeps the TTL it was recorded with. See
    /// [`super::EnclaveState::op_replay_guard`].
    MintReplay,
}

impl Bounds {
    pub(super) fn get(&self) -> (usize, Duration) {
        let (max, ttl) = match *self {
            Self::Fixed { max, ttl } => return (max, ttl),
            Self::MintReplay => {
                let limits = crate::limits::get();
                (limits.mint_replay_max_entries, limits.mint_replay_ttl_secs)
            }
        };
        (max as usize, Duration::from_secs(ttl))
    }
}

/// Membership map plus the same entries by expiry, for TTL and capacity
/// eviction. A generation identifies the owner of each entry. Thus a stale
/// rollback cannot remove a replacement reservation.
struct GuardState {
    seen: HashMap<[u8; 32], Entry>,
    next_generation: u64,
    by_expiry: BTreeMap<(Instant, u64), [u8; 32]>,
}

/// One recorded key: its owner, and its expiry by the TTL in force when it was
/// recorded.
#[derive(Clone, Copy)]
struct Entry {
    generation: u64,
    expires: Instant,
}

impl GuardState {
    /// Remove the entry closest to expiry. False when the guard is empty.
    fn evict_first(&mut self) -> bool {
        let Some((_, key)) = self.by_expiry.pop_first() else {
            return false;
        };
        self.seen.remove(&key);
        true
    }

    fn first_expired_at(&self, now: Instant) -> bool {
        self.by_expiry
            .first_key_value()
            .is_some_and(|(&(expires, _), _)| expires <= now)
    }
}

impl Default for NonceReplayGuard {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_NONCE_MAX, DEFAULT_NONCE_TTL)
    }
}

impl NonceReplayGuard {
    pub fn with_capacity(max: usize, ttl: Duration) -> Self {
        Self::with_bounds(Bounds::Fixed { max, ttl })
    }

    /// The guard of the mint signer. The operator sets its limits.
    pub(crate) fn for_mint_operations() -> Self {
        Self::with_bounds(Bounds::MintReplay)
    }

    fn with_bounds(bounds: Bounds) -> Self {
        Self {
            inner: Mutex::new(GuardState {
                seen: HashMap::new(),
                next_generation: 0,
                by_expiry: BTreeMap::new(),
            }),
            bounds,
        }
    }

    /// Refuse a live replay. Does not record or evict.
    /// The caller must still reserve before signing to close the concurrent race.
    pub fn check(&self, nonce: &[u8; 32]) -> Result<()> {
        self.check_at(nonce, Instant::now())
    }

    pub(super) fn check_at(&self, nonce: &[u8; 32], now: Instant) -> Result<()> {
        let g = self
            .inner
            .lock()
            .map_err(|e| EnclaveError::Internal(format!("replay guard poisoned: {e}")))?;
        if g.seen.get(nonce).is_some_and(|e| now < e.expires) {
            return Err(EnclaveError::NonceReplay);
        }
        Ok(())
    }

    /// Core of [`Self::reserve`] with an explicit `now` for TTL eviction.
    /// Tests use it to check eviction without a sleep.
    pub(super) fn check_and_record_at(&self, nonce: [u8; 32], now: Instant) -> Result<u64> {
        let (max, ttl) = self.bounds.get();
        let mut g = self
            .inner
            .lock()
            .map_err(|e| EnclaveError::Internal(format!("replay guard poisoned: {}", e)))?;

        // Evict every expired entry, whatever TTL it was recorded with.
        while g.first_expired_at(now) {
            g.evict_first();
        }

        if g.seen.contains_key(&nonce) {
            return Err(EnclaveError::NonceReplay);
        }

        let expires = now.checked_add(ttl).ok_or_else(|| {
            EnclaveError::Internal("replay guard expiry is past the clock range".into())
        })?;
        let generation = g.next_generation;
        g.next_generation = generation.checked_add(1).ok_or_else(|| {
            EnclaveError::Internal("replay reservation generation exhausted".into())
        })?;

        // Capacity limit: evict the entries closest to expiry, so a burst
        // cannot block cloning.
        while g.seen.len() >= max && g.evict_first() {}

        g.seen.insert(
            nonce,
            Entry {
                generation,
                expires,
            },
        );
        g.by_expiry.insert((expires, generation), nonce);
        Ok(generation)
    }

    /// Record `nonce` and return a [`ReplayReservation`]. The reservation removes
    /// the record on drop, unless [`ReplayReservation::commit`] is called first.
    ///
    /// Reserve before the fallible work. Commit after it succeeds.
    /// A failure between them releases the key, so a legitimate retry can run.
    /// A concurrent duplicate is still refused at reserve time.
    pub(crate) fn reserve(&self, nonce: [u8; 32]) -> Result<ReplayReservation<'_>> {
        self.reserve_at(nonce, Instant::now())
    }

    pub(super) fn reserve_at(
        &self,
        nonce: [u8; 32],
        now: Instant,
    ) -> Result<ReplayReservation<'_>> {
        let generation = self.check_and_record_at(nonce, now)?;
        Ok(ReplayReservation {
            guard: self,
            nonce,
            generation,
            committed: false,
        })
    }

    /// Remove only the entry that this reservation owns.
    /// Rollback must not fail, so it recovers a poisoned lock.
    fn remove(&self, nonce: &[u8; 32], generation: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.seen.get(nonce).copied() {
            if entry.generation == generation {
                g.seen.remove(nonce);
                g.by_expiry.remove(&(entry.expires, generation));
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn seen_count(&self) -> usize {
        self.inner.lock().map(|g| g.seen.len()).unwrap_or(0)
    }
}

/// Reservation from [`NonceReplayGuard::reserve`]. On drop it removes the
/// nonce, unless [`Self::commit`] was called. A failed operation does not
/// consume the key.
#[must_use = "an un-committed reservation rolls back on drop"]
pub(crate) struct ReplayReservation<'a> {
    guard: &'a NonceReplayGuard,
    nonce: [u8; 32],
    generation: u64,
    committed: bool,
}

impl ReplayReservation<'_> {
    /// Keep the record after the guarded operation succeeds.
    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ReplayReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.guard.remove(&self.nonce, self.generation);
        }
    }
}
