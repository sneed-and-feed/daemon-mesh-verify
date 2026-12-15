//! Pluggable proximity witness HAL (`WitnessProvider`) and injectable `Clock` boundary.
//!
//! Keeps production wall-clock / UWB hardware adapters cleanly decoupled from
//! deterministic loopback and virtual-clock integration tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sim_core::{
    Cid, CryptoError, DaemonKeypair, Did, DistanceCm, SignedWitnessReceipt, Timestamp,
    WitnessReceiptBody,
};
use thiserror::Error;

/// Injectable timestamp source for deterministic evaluation and live operation.
pub trait Clock: Send + Sync + std::fmt::Debug + 'static {
    /// Return the current timestamp in Unix seconds.
    fn now_unix_secs(&self) -> Timestamp;
}

/// Production wall-clock implementation backed by `std::time::SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> Timestamp {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// Deterministic virtual clock for reproducible loopback and integration tests.
#[derive(Debug)]
pub struct VirtualClock {
    now: AtomicU64,
}

impl VirtualClock {
    #[must_use]
    pub const fn new(initial_unix_secs: Timestamp) -> Self {
        Self {
            now: AtomicU64::new(initial_unix_secs),
        }
    }

    pub fn set(&self, unix_secs: Timestamp) {
        self.now.store(unix_secs, Ordering::SeqCst);
    }

    pub fn advance(&self, delta_secs: Timestamp) -> Timestamp {
        self.now
            .fetch_add(delta_secs, Ordering::SeqCst)
            .saturating_add(delta_secs)
    }
}

impl Clock for VirtualClock {
    fn now_unix_secs(&self) -> Timestamp {
        self.now.load(Ordering::SeqCst)
    }
}

/// Errors produced by proximity witness hardware or loopback providers.
#[derive(Debug, Error)]
pub enum WitnessError {
    #[error("cryptographic signing error while creating witness receipt: {0}")]
    Crypto(#[from] CryptoError),
    #[error("witness provider unavailable: {0}")]
    Unavailable(String),
}

/// Pluggable proximity witness HAL boundary (e.g., IEEE 802.15.4z UWB ranging adapters
/// in production, or deterministic loopback mocks in tests).
pub trait WitnessProvider: Send + Sync + std::fmt::Debug + 'static {
    /// Collect Ed25519-signed proximity witness receipts for `subject` anchored at `epoch_cid`.
    fn collect_witnesses(
        &self,
        subject: Did,
        epoch_cid: Cid,
        now: Timestamp,
    ) -> Result<Vec<SignedWitnessReceipt>, WitnessError>;
}

/// Deterministic loopback `WitnessProvider` backed strictly by `BTreeMap`.
#[derive(Debug, Default, Clone)]
pub struct LoopbackWitnessProvider {
    witnesses: BTreeMap<Did, (DaemonKeypair, DistanceCm)>,
}

impl LoopbackWitnessProvider {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            witnesses: BTreeMap::new(),
        }
    }

    /// Register a witness keypair and deterministic simulated distance in centimeters.
    pub fn add_witness(&mut self, keypair: DaemonKeypair, distance_cm: DistanceCm) {
        self.witnesses.insert(keypair.did(), (keypair, distance_cm));
    }

    /// Remove a witness DID from the loopback set.
    pub fn remove_witness(&mut self, did: Did) {
        self.witnesses.remove(&did);
    }
}

impl WitnessProvider for LoopbackWitnessProvider {
    fn collect_witnesses(
        &self,
        subject: Did,
        epoch_cid: Cid,
        now: Timestamp,
    ) -> Result<Vec<SignedWitnessReceipt>, WitnessError> {
        let mut receipts = Vec::with_capacity(self.witnesses.len());
        for (&witness_did, (kp, distance_cm)) in &self.witnesses {
            let receipt = SignedWitnessReceipt::sign(
                kp,
                WitnessReceiptBody {
                    witness: witness_did,
                    subject,
                    epoch_cid,
                    distance_cm: *distance_cm,
                    timestamp: now,
                },
            )?;
            receipts.push(receipt);
        }
        Ok(receipts)
    }
}
