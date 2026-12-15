//! The enclave phase state machine and the keys it guards.
//!
//! All signing entry points go through [`EnclaveState`]. It keeps the [`Phase`]
//! behind a `Mutex` and refuses each request that the current phase does not allow.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use bip39::Mnemonic;
use bitcoin::Network;
use secrecy::{ExposeSecret, SecretBox};

use crate::cloning::validate_cloning_secret;
use crate::error::{EnclaveError, Result};
use crate::keys::{KeyInfo, KeyManager};

use super::cloning_session::CloningSession;
use super::replay_guard::NonceReplayGuard;

/// Environment variable for the export warning threshold.
/// Unset or zero disables it. A set value that is not an unsigned integer stops the boot.
/// This threshold does not block exports.
const CLONE_EXPORT_SOFT_CAP_ENV: &str = "CLONE_EXPORT_SOFT_CAP";

/// Environment variable for the export limit per enclave process.
/// Unset or zero disables it. A set value that is not an unsigned integer stops the boot.
/// The check occurs after authentication and before encryption.
/// Each enclave has a separate count. A restart resets it.
const CLONE_EXPORT_HARD_CAP_ENV: &str = "CLONE_EXPORT_HARD_CAP";

/// Enclave lifecycle phase.
///
/// Valid transitions (see `EnclaveState`):
///   Initial  -> Active   (local InitializeKey: entropy or import)
///   Initial  -> Initializing -> Active (KMS seed recovery)
///   Initializing -> Initial (failed or expired seed recovery)
///   Initial  -> Cloning  (InitiateCloning)
///   Cloning  -> Cloning  (replace an expired session)
///   Cloning  -> Active   (SetClone)
///   Active   -> Active   (donor serves GetClone, no state change)
/// The state refuses all other transitions.
///
/// Boxing `KeyManager` keeps its key material out of the enum storage.
/// The enum size also depends on `CloningSession` and the target platform.
pub enum Phase {
    /// No keys, waiting for an initialize request.
    Initial,
    /// KMS seed recovery holds the initialization reservation.
    /// No lock is held while it waits for the host broker or KMS.
    #[cfg(feature = "kms-persistence")]
    Initializing,
    /// Cloning handshake in progress, waiting for SetClone.
    Cloning(CloningSession),
    /// Keys loaded, ready to sign.
    Active(Box<KeyManager>),
}

impl Phase {
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Initial => "initial",
            #[cfg(feature = "kms-persistence")]
            Phase::Initializing => "initializing",
            Phase::Cloning(_) => "cloning",
            Phase::Active(_) => "active",
        }
    }
}

/// Thread-safe enclave state backed by a phase state machine.
pub struct EnclaveState {
    pub(super) inner: Mutex<Phase>,
    network: Network,
    /// Set once, at launch or by a test.
    #[cfg(feature = "kms-persistence")]
    seed_source: std::sync::OnceLock<Box<dyn crate::seed_persistence::SeedSource>>,
    /// Operator cloning secret for the donor role. `GetClone` requires it.
    /// A requester retains its `InitiateCloningRequest` secret in the pending
    /// session and installs it together with the keys on verified completion.
    /// When both mutexes are needed, always lock `inner` before this mutex.
    donor_cloning_secret: Mutex<Option<SecretBox<String>>>,
    /// Replay guard for nonces in peer attestations.
    pub replay_guard: NonceReplayGuard,
    /// Soft dedup guard for EVM->RGB bridge PSBT operations.
    /// The key is a hash of `(chain_id, bridge_contract, evm_tx_hash,
    /// funds_in_operation_id, rgb_asset_id)`
    /// (see `networks::rgb::psbt_validation::psbt_operation_key`).
    /// It refuses a repeated operation inside the TTL window before signing.
    ///
    /// This cache does not provide durable deposit uniqueness. A restart
    /// clears it, and replicas do not share it. Entries expire or are evicted
    /// when the cache reaches its capacity. Each key field is also checked
    /// by the request validators. A different cache key alone does not
    /// authorize a request. Durable uniqueness needs a separate control.
    /// Safety rests on M6, not on it (mint-flow.md section 6), so the operator
    /// sets its limits (`mint_replay_ttl_secs`, `mint_replay_max_entries`).
    pub op_replay_guard: NonceReplayGuard,

    /// RR15: the rate limit on rights refills admitted past the cheap gate.
    #[cfg(all(feature = "rgb-validation", evm_to_rgb))]
    pub refill_rate: super::HourlyLimit,

    /// The rate limit on plain-BTC requests admitted past their checks.
    #[cfg(evm_to_rgb)]
    pub btc_rate: super::HourlyLimit,

    /// Successful exports from this enclave process.
    /// A restart resets the count. The slot counter enforces the hard quota.
    pub(super) seed_export_count: AtomicU64,

    /// Successful exports plus exports in progress. An atomic slot reservation
    /// stops concurrent GetClone calls from going above the per-instance cap.
    pub(super) seed_export_slots: AtomicU64,

    /// Warning threshold for [`Self::seed_export_count`], from
    /// [`CLONE_EXPORT_SOFT_CAP_ENV`]. Zero disables it. It does not block exports.
    seed_export_soft_cap: u64,

    /// Maximum successful exports for this enclave process, from
    /// [`CLONE_EXPORT_HARD_CAP_ENV`]. Zero disables it.
    /// See [`Self::reserve_export_quota`].
    pub(super) seed_export_hard_cap: u64,
}

/// Holds one export slot until sealing and donor attestation both succeed.
/// Any error before commit releases the slot. This includes a nonce replay error.
#[must_use = "hold the reservation until the export succeeds, then commit it"]
pub struct ExportQuotaReservation<'a> {
    state: &'a EnclaveState,
    reserved: bool,
}

impl ExportQuotaReservation<'_> {
    pub fn commit(mut self, requester_pk: &[u8; 32]) -> u64 {
        // A successful export permanently consumes its slot for this process.
        self.reserved = false;
        self.state.record_seed_export(requester_pk)
    }
}

impl Drop for ExportQuotaReservation<'_> {
    fn drop(&mut self) {
        if self.reserved {
            self.state.seed_export_slots.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Test support: a mainnet state.
#[cfg(any(test, feature = "test-utils"))]
impl Default for EnclaveState {
    fn default() -> Self {
        Self::new(Network::Bitcoin)
    }
}

/// Reads an export cap from the image environment. Unset means zero, which
/// disables the cap. A set value that is not a number stops the boot: a typo
/// must not turn a custody limit off.
fn export_cap_from_env(name: &str) -> u64 {
    export_cap(name, std::env::var_os(name)).unwrap_or_else(|e| panic!("{e}"))
}

/// The cap that the env value sets. A value that is not Unicode is refused,
/// not read as unset.
pub(super) fn export_cap(
    name: &str,
    value: Option<std::ffi::OsString>,
) -> std::result::Result<u64, String> {
    let value = value
        .map(|v| {
            v.into_string()
                .map_err(|_| format!("{name} is not valid Unicode"))
        })
        .transpose()?;
    parse_export_cap(name, value.as_deref())
}

pub(super) fn parse_export_cap(name: &str, raw: Option<&str>) -> std::result::Result<u64, String> {
    match raw {
        None => Ok(0),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{name} must be an unsigned integer, got {v:?}")),
    }
}

impl EnclaveState {
    pub fn new(network: Network) -> Self {
        Self {
            inner: Mutex::new(Phase::Initial),
            network,
            #[cfg(feature = "kms-persistence")]
            seed_source: std::sync::OnceLock::new(),
            donor_cloning_secret: Mutex::new(None),
            replay_guard: NonceReplayGuard::default(),
            op_replay_guard: NonceReplayGuard::for_mint_operations(),
            #[cfg(all(feature = "rgb-validation", evm_to_rgb))]
            refill_rate: super::HourlyLimit::new("rights refill", super::MAX_REFILLS_PER_HOUR),
            #[cfg(evm_to_rgb)]
            btc_rate: super::HourlyLimit::new("plain-BTC signing", super::MAX_BTC_SIGNS_PER_HOUR),
            seed_export_count: AtomicU64::new(0),
            seed_export_slots: AtomicU64::new(0),
            seed_export_soft_cap: export_cap_from_env(CLONE_EXPORT_SOFT_CAP_ENV),
            seed_export_hard_cap: export_cap_from_env(CLONE_EXPORT_HARD_CAP_ENV),
        }
    }

    /// Reserve an export slot before the seed is encrypted.
    /// The limit counts successful exports and exports in progress.
    /// Returns an error when no slot is available. Zero disables the limit.
    pub fn reserve_export_quota(&self) -> Result<ExportQuotaReservation<'_>> {
        let cap = self.seed_export_hard_cap;
        if cap > 0 {
            if let Err(used) =
                self.seed_export_slots
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                        if used < cap {
                            Some(used + 1)
                        } else {
                            None
                        }
                    })
            {
                tracing::warn!(
                    seed_export_count = self.seed_export_count.load(Ordering::Relaxed),
                    reserved_or_completed = used,
                    hard_cap = cap,
                    "GetClone: seed-export HARD cap reached - export refused \
                     (fail-closed). Rotate/re-provision to lift."
                );
                return Err(EnclaveError::ExportCapReached { used, cap });
            }
        }
        Ok(ExportQuotaReservation {
            state: self,
            reserved: cap > 0,
        })
    }

    /// Record and log a successful export, and return the count.
    /// Logs a warning above the soft cap. It does not enforce the hard quota.
    pub fn record_seed_export(&self, requester_pk: &[u8; 32]) -> u64 {
        let count = self.seed_export_count.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(
            seed_export_count = count,
            requester_pk = %hex::encode(requester_pk),
            "GetClone: donor exported its seed"
        );
        if self.seed_export_soft_cap > 0 && count > self.seed_export_soft_cap {
            tracing::warn!(
                seed_export_count = count,
                soft_cap = self.seed_export_soft_cap,
                "GetClone: seed-export soft cap exceeded - review donor custody \
                 (alert only, export not blocked)"
            );
        }
        count
    }

    /// Current lifetime seed-export count for this instance.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn seed_export_count(&self) -> u64 {
        self.seed_export_count.load(Ordering::Relaxed)
    }

    pub fn network(&self) -> Network {
        self.network
    }

    /// Test support: this state with `source` as its persistent seed source.
    #[cfg(all(feature = "kms-persistence", any(test, feature = "test-utils")))]
    pub fn with_seed_source(
        mut self,
        source: Box<dyn crate::seed_persistence::SeedSource>,
    ) -> Self {
        self.seed_source = std::sync::OnceLock::from(source);
        self
    }

    /// Install the seed source once. A second call is refused.
    #[cfg(feature = "kms-persistence")]
    pub(crate) fn set_seed_source(
        &self,
        source: Box<dyn crate::seed_persistence::SeedSource>,
    ) -> Result<()> {
        self.seed_source
            .set(source)
            .map_err(|_| EnclaveError::Internal("the seed source is already set".into()))
    }

    /// Test support: [`Self::initialize_from_persistence_until`] with the
    /// recovery timeout as the deadline.
    #[cfg(all(feature = "kms-persistence", any(test, feature = "test-utils")))]
    pub fn initialize_from_persistence(&self) -> Result<()> {
        self.initialize_from_persistence_until(
            Instant::now() + crate::seed_persistence::RECOVERY_TIMEOUT,
        )
    }

    /// Activates the seed only after durable persistence and attested
    /// recovery succeed.
    /// `deadline` is the absolute request deadline minus response time.
    /// The phase lock is not held during external I/O, so other workers can
    /// refuse initialization or signing immediately.
    /// A failed, expired or panicking recovery sets the phase back to Initial.
    #[cfg(feature = "kms-persistence")]
    pub fn initialize_from_persistence_until(&self, deadline: Instant) -> Result<()> {
        let deadline = deadline.min(Instant::now() + crate::seed_persistence::RECOVERY_TIMEOUT);
        crate::conn::remaining_until(deadline)?;
        let source = self.seed_source.get().ok_or_else(|| {
            EnclaveError::InvalidRequest("KMS persistence requires a configured seed source".into())
        })?;
        {
            let mut guard = self.lock_phase()?;
            ensure_initial(&guard)?;
            *guard = Phase::Initializing;
        }
        let _reservation = SeedInitialization { state: self };
        let manager = Box::new(source.load_keys(self.network, deadline)?);
        let mut guard = self.lock_phase()?;
        crate::conn::remaining_until(deadline)?;
        // Explicit check: a later lifecycle change must not overwrite an
        // unrelated identity.
        if !matches!(*guard, Phase::Initializing) {
            return Err(EnclaveError::NotReady {
                state: guard.name().into(),
            });
        }
        *guard = Phase::Active(manager);
        Ok(())
    }

    /// Set the donor cloning secret after a strength check.
    /// Replaces any previous secret. SecretBox clears the bytes on drop.
    pub fn set_donor_cloning_secret(&self, secret: String) -> Result<()> {
        validate_cloning_secret(&secret)?;
        let mut guard = self
            .donor_cloning_secret
            .lock()
            .map_err(|e| EnclaveError::Internal(format!("lock poisoned: {}", e)))?;
        *guard = Some(SecretBox::new(Box::new(secret)));
        Ok(())
    }

    /// Apply `f` to the donor cloning secret while the lock is held.
    /// The plaintext does not leave the closure.
    /// The closure must not acquire the phase lock: completion locks phase
    /// before donor secret, so reversing that order could deadlock.
    pub fn with_donor_cloning_secret<T>(&self, f: impl FnOnce(&str) -> Result<T>) -> Result<T> {
        let guard = self
            .donor_cloning_secret
            .lock()
            .map_err(|e| EnclaveError::Internal(format!("lock poisoned: {}", e)))?;
        match guard.as_ref() {
            Some(secret) => f(secret.expose_secret()),
            None => Err(EnclaveError::NotReady {
                state: "donor cloning secret not configured".into(),
            }),
        }
    }

    /// Current phase name: initial, initializing (KMS), cloning or active.
    pub fn phase_name(&self) -> &'static str {
        self.inner.lock().map(|g| g.name()).unwrap_or("poisoned")
    }

    /// True only when the state holds an active `KeyManager`.
    pub(crate) fn is_initialized(&self) -> bool {
        matches!(self.inner.lock().as_deref(), Ok(Phase::Active(_)))
    }

    /// Initialize from OS entropy. Returns the mnemonic for one-time logging.
    /// Valid only from `Phase::Initial`. `Initializing` returns `NotReady`.
    /// All other phases return `AlreadyInitialized`.
    pub fn initialize_from_entropy(&self, entropy: &mut [u8; 32]) -> Result<Mnemonic> {
        let mut guard = self.lock_phase()?;
        ensure_initial(&guard)?;
        let (manager, mnemonic) = KeyManager::generate(entropy, self.network)?;
        *guard = Phase::Active(Box::new(manager));
        Ok(mnemonic)
    }

    /// Initialize from a BIP-39 mnemonic. Test only, behind `allow-seed-import`.
    pub fn initialize_from_mnemonic(&self, mnemonic_str: &str) -> Result<()> {
        let mut guard = self.lock_phase()?;
        ensure_initial(&guard)?;
        let manager = KeyManager::from_mnemonic(mnemonic_str, self.network)?;
        *guard = Phase::Active(Box::new(manager));
        Ok(())
    }

    /// Initialize from a raw 64-byte seed. Test only, behind `allow-seed-import`.
    pub fn initialize_from_seed(&self, seed: [u8; 64]) -> Result<()> {
        let mut guard = self.lock_phase()?;
        ensure_initial(&guard)?;
        let manager = KeyManager::from_seed(seed, self.network)?;
        *guard = Phase::Active(Box::new(manager));
        Ok(())
    }

    /// Enter Cloning from Initial or an expired Cloning session.
    /// Returns AlreadyInitialized for all other phases.
    pub fn enter_cloning(&self, session: CloningSession) -> Result<()> {
        self.enter_cloning_at(session, Instant::now())
    }

    /// Use an explicit time to test session expiry.
    pub(super) fn enter_cloning_at(&self, session: CloningSession, now: Instant) -> Result<()> {
        let mut guard = self.lock_phase()?;
        match &*guard {
            Phase::Initial => {}
            // A new initiation can replace an expired handshake.
            Phase::Cloning(existing) if existing.is_expired(now) => {}
            _ => return Err(EnclaveError::AlreadyInitialized),
        }
        *guard = Phase::Cloning(session);
        Ok(())
    }

    /// Run `f` on the live `CloningSession` while the state lock is held.
    /// Returns `NotReady` if the phase is not `Cloning`.
    #[cfg(test)]
    pub(crate) fn with_cloning_session<T>(
        &self,
        f: impl FnOnce(&CloningSession) -> Result<T>,
    ) -> Result<T> {
        let guard = self.lock_phase()?;
        match &*guard {
            Phase::Cloning(s) => f(s),
            other => Err(EnclaveError::NotReady {
                state: other.name().into(),
            }),
        }
    }

    /// Seed access for the `GetClone` donor, which seals the seed in `Active`.
    pub fn with_seed<T>(&self, f: impl FnOnce(&[u8; 64]) -> Result<T>) -> Result<T> {
        self.with_active(|km| f(km.expose_seed()))
    }

    /// EVM address for the donor `GetClone` identity check (`cluster_public_key`).
    pub fn evm_address(&self) -> Result<[u8; 20]> {
        self.with_active(|km| Ok(*km.evm_address()))
    }

    /// Complete the cloning handshake atomically.
    ///
    /// The closure gets the current `CloningSession`. It must return a
    /// `KeyManager` from the unsealed seed, after any identity check
    /// (derived address vs `cluster_public_key`). On `Ok`, the session's donor
    /// credential replaces any boot credential and the phase goes to `Active`.
    /// On error both the pending session and existing donor credential remain
    /// unchanged, so the operator can retry.
    ///
    /// The phase stays locked across decrypt, derive, check and commit.
    /// This keeps the seed in memory for the shortest time.
    pub fn complete_cloning(
        &self,
        f: impl FnOnce(&CloningSession) -> Result<KeyManager>,
    ) -> Result<()> {
        let mut guard = self.lock_phase()?;
        let session = match &*guard {
            Phase::Cloning(s) => s,
            other => {
                return Err(EnclaveError::NotReady {
                    state: other.name().into(),
                });
            }
        };
        let manager = Box::new(f(session)?);
        // Lock order is phase -> donor credential. Acquire both locks and
        // finish every fallible operation before changing either value.
        let mut donor_secret = self
            .donor_cloning_secret
            .lock()
            .map_err(|e| EnclaveError::Internal(format!("lock poisoned: {}", e)))?;

        // `Initial` is only a temporary move placeholder under the phase lock;
        // no observer can see it. Move the authenticated session credential
        // without copying plaintext, then publish its keys under the same locks.
        let Phase::Cloning(session) = std::mem::replace(&mut *guard, Phase::Initial) else {
            unreachable!("the phase is locked in Cloning during completion");
        };
        *donor_secret = Some(session.into_donor_cloning_secret());
        *guard = Phase::Active(manager);
        Ok(())
    }

    /// Get public key info. Returns `KeyNotInitialized` if not in the `Active` phase.
    pub fn get_keys(&self) -> Result<KeyInfo> {
        self.with_active(|km| Ok(Self::key_info(km)))
    }

    /// Derive the public bundle without publishing candidate keys as Active.
    pub(crate) fn key_info(km: &KeyManager) -> KeyInfo {
        KeyInfo {
            evm_address: *km.evm_address(),
            evm_uncompressed_pub: *km.evm_uncompressed_pub(),
            evm_gas_tx_address: *km.evm_gas_tx_address(),
            evm_gas_tx_uncompressed_pub: *km.evm_gas_tx_uncompressed_pub(),
            master_fingerprint: km.master_fingerprint().to_bytes(),
            account_xpub_vanilla: km.account_xpub_vanilla().to_string(),
            account_xpub_colored: km.account_xpub_colored().to_string(),
        }
    }

    /// Sign a 32-byte EVM message hash. Returns 65-byte signature.
    pub fn sign_evm(&self, message_hash: &[u8; 32]) -> Result<[u8; 65]> {
        self.with_active(|km| km.sign_evm(message_hash))
    }

    /// Sign a 32-byte digest with the EVM gas TX key. Returns 65-byte signature.
    pub fn sign_evm_gas_tx(&self, message_hash: &[u8; 32]) -> Result<[u8; 65]> {
        self.with_active(|km| km.sign_evm_gas_tx(message_hash))
    }

    /// Sign the BIP-86 key-path inputs of either account. Returns
    /// (signed_psbt_bytes, inputs_signed).
    #[cfg(test)]
    pub fn sign_psbt(&self, psbt_bytes: &[u8]) -> Result<(Vec<u8>, usize)> {
        self.with_active(|km| km.sign_psbt(psbt_bytes))
    }

    /// Sign a PSBT for one BIP-86 account only
    /// (see [`crate::keys::KeyManager::sign_psbt_scoped`]). The plain-BTC path
    /// uses `Some(AccountType::Vanilla)`, so it cannot co-sign a Colored input.
    ///
    /// The validator child decodes the PSBT first, outside the key lock, so a
    /// slow decode does not hold the keys of other requests. A request whose
    /// PSBT it decoded at an earlier step does not send it again.
    pub fn sign_psbt_scoped(
        &self,
        psbt_bytes: &[u8],
        allowed_account: Option<crate::keys::AccountType>,
    ) -> Result<(Vec<u8>, usize)> {
        // An uninitialized enclave refuses before any work.
        self.with_active(|_| Ok(()))?;
        crate::config::check_psbt_size("psbt_bytes", psbt_bytes)?;
        #[cfg(feature = "rgb-validation")]
        crate::networks::rgb::validation::decode_first(
            crate::networks::rgb::validation::DecodeInput::Psbt(psbt_bytes),
        )?;
        self.with_active(|km| km.sign_psbt_scoped(psbt_bytes, allowed_account))
    }

    /// Run `f` on the active `KeyManager`, or return `KeyNotInitialized`.
    /// For validators that need the derivation, such as the plain-BTC output
    /// ownership proof ([`crate::networks::rgb::btc_ownership`]).
    pub(crate) fn with_keys<T>(&self, f: impl FnOnce(&KeyManager) -> Result<T>) -> Result<T> {
        self.with_active(f)
    }

    fn lock_phase(&self) -> Result<std::sync::MutexGuard<'_, Phase>> {
        self.inner
            .lock()
            .map_err(|e| EnclaveError::Internal(format!("lock poisoned: {}", e)))
    }

    fn with_active<T>(&self, f: impl FnOnce(&KeyManager) -> Result<T>) -> Result<T> {
        let guard = self.lock_phase()?;
        match &*guard {
            Phase::Active(km) => f(km),
            _ => Err(EnclaveError::KeyNotInitialized),
        }
    }
}

/// Drop guard for the `Initializing` reservation. If
/// `initialize_from_persistence_until` does not activate, the phase goes back
/// to `Initial` so the next request can retry.
#[cfg(feature = "kms-persistence")]
struct SeedInitialization<'a> {
    state: &'a EnclaveState,
}

#[cfg(feature = "kms-persistence")]
impl Drop for SeedInitialization<'_> {
    fn drop(&mut self) {
        let mut phase = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
        if matches!(*phase, Phase::Initializing) {
            *phase = Phase::Initial;
        }
    }
}

fn ensure_initial(phase: &Phase) -> Result<()> {
    match phase {
        Phase::Initial => Ok(()),
        #[cfg(feature = "kms-persistence")]
        Phase::Initializing => Err(EnclaveError::NotReady {
            state: phase.name().into(),
        }),
        _ => Err(EnclaveError::AlreadyInitialized),
    }
}
