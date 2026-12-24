//! Authenticated offline Ed25519 key rotation with monotonic sequence tracking,
//! trusted root recovery, `CidCache` eviction, and deterministic equivocation quarantine.
//!
//! Every `KeyRotationRecord` signs a canonical domain-separated DAG-CBOR payload
//! (`DOMAIN_KEY_ROTATION = b"daemon-mesh/key-rotation/v1"`). Unknown DIDs are never
//! auto-registered; conflicting validly signed rotations for the same `(did, seq)` with
//! distinct `new_pubkey` values deterministically quarantine `did` into `NodeState.equivocators`
//! (matching Lean Theorem 4).

use std::collections::BTreeMap;
use std::sync::RwLock;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sim_core::{
    CryptoError, DaemonKeypair, Did, KeyRegistry, NodeState, Timestamp, WireError, blake3_cid,
    merge_equivocators, to_dag_cbor, verify_ed25519,
};
use thiserror::Error;

use crate::cache::CidCache;

/// Canonical domain separation prefix for authenticated offline key rotation records.
pub const DOMAIN_KEY_ROTATION: &[u8] = b"daemon-mesh/key-rotation/v1";

mod serde_bytes_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice().try_into().map_err(|_| {
            serde::de::Error::invalid_length(buf.len(), &"exactly 32 public key bytes")
        })
    }
}

mod serde_bytes_64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 64 signature bytes"))
    }
}

mod serde_opt_bytes_64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        opt: &Option<[u8; 64]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match opt {
            Some(bytes) => serializer.serialize_some(&serde_bytes::Bytes::new(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 64]>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(buf) => {
                let arr: [u8; 64] = buf.as_slice().try_into().map_err(|_| {
                    serde::de::Error::invalid_length(buf.len(), &"exactly 64 signature bytes")
                })?;
                Ok(Some(arr))
            }
        }
    }
}

/// Unsigned canonical CBOR signing body for `KeyRotationRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyRotationBody {
    did: Did,
    seq: u64,
    #[serde(with = "serde_bytes_32")]
    old_pubkey: [u8; 32],
    #[serde(with = "serde_bytes_32")]
    new_pubkey: [u8; 32],
    timestamp: Timestamp,
}

/// Authenticated offline key rotation record propagated via `iroh-gossip` or direct API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRotationRecord {
    pub did: Did,
    pub seq: u64,
    #[serde(with = "serde_bytes_32")]
    pub old_pubkey: [u8; 32],
    #[serde(with = "serde_bytes_32")]
    pub new_pubkey: [u8; 32],
    pub timestamp: Timestamp,
    #[serde(with = "serde_bytes_64")]
    pub sig_by_retiring: [u8; 64],
    #[serde(with = "serde_opt_bytes_64")]
    pub sig_by_root: Option<[u8; 64]>,
}

impl KeyRotationRecord {
    fn canonical_body(&self) -> KeyRotationBody {
        KeyRotationBody {
            did: self.did,
            seq: self.seq,
            old_pubkey: self.old_pubkey,
            new_pubkey: self.new_pubkey,
            timestamp: self.timestamp,
        }
    }

    fn signing_material(body: &KeyRotationBody) -> Result<(sim_core::Cid, Vec<u8>), RotationError> {
        let body_cbor = to_dag_cbor(body)?;
        let cid = blake3_cid(DOMAIN_KEY_ROTATION, &body_cbor);
        Ok((cid, body_cbor))
    }

    /// Sign a normal retiring-key rotation from `retiring_keypair` to `new_pubkey` at `seq`.
    pub fn sign_by_retiring(
        retiring_keypair: &DaemonKeypair,
        seq: u64,
        new_pubkey: [u8; 32],
        timestamp: Timestamp,
    ) -> Result<Self, RotationError> {
        let old_pubkey = retiring_keypair.public_key_bytes();
        if old_pubkey == new_pubkey {
            return Err(RotationError::SameKey {
                did: retiring_keypair.did(),
            });
        }
        let _ = VerifyingKey::from_bytes(&new_pubkey).map_err(|e| RotationError::InvalidKey {
            did: retiring_keypair.did(),
            reason: e.to_string(),
        })?;
        let body = KeyRotationBody {
            did: retiring_keypair.did(),
            seq,
            old_pubkey,
            new_pubkey,
            timestamp,
        };
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig_by_retiring = retiring_keypair.sign_bytes(DOMAIN_KEY_ROTATION, &cid, &body_cbor);
        Ok(Self {
            did: body.did,
            seq,
            old_pubkey,
            new_pubkey,
            timestamp,
            sig_by_retiring,
            sig_by_root: None,
        })
    }

    /// Attach a trusted root authority counter-signature to an existing rotation record.
    pub fn with_root_countersig(
        mut self,
        root_keypair: &DaemonKeypair,
    ) -> Result<Self, RotationError> {
        let body = self.canonical_body();
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig = root_keypair.sign_bytes(DOMAIN_KEY_ROTATION, &cid, &body_cbor);
        self.sig_by_root = Some(sig);
        Ok(self)
    }

    /// Sign a root-authorized recovery rotation when the retiring key is unavailable.
    pub fn sign_recovery_by_root(
        root_keypair: &DaemonKeypair,
        did: Did,
        seq: u64,
        old_pubkey: [u8; 32],
        new_pubkey: [u8; 32],
        timestamp: Timestamp,
    ) -> Result<Self, RotationError> {
        if old_pubkey == new_pubkey {
            return Err(RotationError::SameKey { did });
        }
        let _ = VerifyingKey::from_bytes(&new_pubkey).map_err(|e| RotationError::InvalidKey {
            did,
            reason: e.to_string(),
        })?;
        let body = KeyRotationBody {
            did,
            seq,
            old_pubkey,
            new_pubkey,
            timestamp,
        };
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig = root_keypair.sign_bytes(DOMAIN_KEY_ROTATION, &cid, &body_cbor);
        Ok(Self {
            did,
            seq,
            old_pubkey,
            new_pubkey,
            timestamp,
            sig_by_retiring: [0u8; 64],
            sig_by_root: Some(sig),
        })
    }

    /// Verify `sig_by_retiring` against `verifying_key`.
    pub fn verify_retiring_signature(
        &self,
        verifying_key: &VerifyingKey,
    ) -> Result<(), RotationError> {
        let body = self.canonical_body();
        let (cid, body_cbor) = Self::signing_material(&body)?;
        verify_ed25519(
            verifying_key,
            self.did,
            DOMAIN_KEY_ROTATION,
            &cid,
            &body_cbor,
            &self.sig_by_retiring,
        )?;
        Ok(())
    }

    /// Verify `sig_by_root` against `root_key` if present.
    pub fn verify_root_signature(
        &self,
        root_did: Did,
        root_key: &VerifyingKey,
    ) -> Result<(), RotationError> {
        let sig = self
            .sig_by_root
            .ok_or(RotationError::UnauthorizedRotation { did: self.did })?;
        let body = self.canonical_body();
        let (cid, body_cbor) = Self::signing_material(&body)?;
        verify_ed25519(
            root_key,
            root_did,
            DOMAIN_KEY_ROTATION,
            &cid,
            &body_cbor,
            &sig,
        )?;
        Ok(())
    }
}

/// Errors returned when validating or applying a `KeyRotationRecord`.
#[derive(Debug, Error)]
pub enum RotationError {
    #[error("DAG-CBOR codec error in key rotation: {0}")]
    Wire(#[from] WireError),
    #[error("cryptographic verification error in key rotation: {0}")]
    Crypto(#[from] CryptoError),
    #[error("unknown DID {did} cannot be auto-registered via key rotation")]
    UnknownDid { did: Did },
    #[error("DID {did} is revoked and cannot rotate keys")]
    RevokedDid { did: Did },
    #[error("DID {did} is quarantined as an equivocator and cannot rotate keys")]
    EquivocatingDid { did: Did },
    #[error("invalid Ed25519 public key in rotation for DID {did}: {reason}")]
    InvalidKey { did: Did, reason: String },
    #[error("rotation for DID {did} must specify new_pubkey != old_pubkey")]
    SameKey { did: Did },
    #[error("rotation sequence {provided} for DID {did} is not monotonic (current {current})")]
    NonMonotonicSequence {
        did: Did,
        current: u64,
        provided: u64,
    },
    #[error("retiring key mismatch for DID {did}")]
    OldKeyMismatch { did: Did },
    #[error("rotation for DID {did} lacks valid retiring or trusted root authorization")]
    UnauthorizedRotation { did: Did },
    #[error("internal lock poisoned while applying key rotation")]
    LockPoisoned,
}

/// Deterministic outcome of applying a `KeyRotationRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationOutcome {
    /// Key rotation accepted, `KeyRegistry` updated, `rotation_seq` advanced, and stale cache evicted.
    Applied {
        did: Did,
        seq: u64,
        evicted_cache_entries: usize,
    },
    /// Exact `(did, seq, new_pubkey)` was already observed and verified (idempotent replay).
    Duplicate { did: Did, seq: u64 },
    /// Conflicting validly signed rotation detected for `(did, seq)`; `did` was quarantined
    /// into `NodeState.equivocators` and stale cache entries were evicted.
    EquivocationQuarantined {
        did: Did,
        seq: u64,
        evicted_cache_entries: usize,
    },
}

/// Recorded observation for `(did, seq)` enabling deterministic equivocation detection even
/// after `KeyRegistry` has advanced to `new_pubkey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedRotation {
    pub old_pubkey: [u8; 32],
    pub new_pubkey: [u8; 32],
}

/// Synchronized per-DID key rotation sequence and `(did, seq)` history (`BTreeMap` only).
#[derive(Debug, Clone, Default)]
pub struct KeyRotationLedger {
    root_did: Option<Did>,
    rotation_seq: BTreeMap<Did, u64>,
    observed: BTreeMap<(Did, u64), ObservedRotation>,
}

impl KeyRotationLedger {
    /// Create a fresh rotation ledger with an optional trusted `root_did` for recovery rotations.
    #[must_use]
    pub const fn new(root_did: Option<Did>) -> Self {
        Self {
            root_did,
            rotation_seq: BTreeMap::new(),
            observed: BTreeMap::new(),
        }
    }

    /// Return the configured trusted `root_did` authorized for recovery rotations.
    #[must_use]
    pub const fn root_did(&self) -> Option<Did> {
        self.root_did
    }

    /// Update the active trusted `root_did` after an owner-root epoch transition.
    pub fn set_root_did(&mut self, root_did: Option<Did>) {
        self.root_did = root_did;
    }

    /// Drop rotation sequence entries for devices omitted from a rotated `RootTrustManifest`.
    pub fn retain_dids(&mut self, keep: &std::collections::BTreeSet<Did>) {
        self.rotation_seq.retain(|did, _| keep.contains(did));
        self.observed.retain(|(did, _), _| keep.contains(did));
    }

    /// Return the latest accepted rotation sequence number for `did` (`0` before any rotation).
    #[must_use]
    pub fn current_seq(&self, did: Did) -> u64 {
        self.rotation_seq.get(&did).copied().unwrap_or(0)
    }

    /// Return the previously observed `new_pubkey` for `(did, seq)` if present.
    #[must_use]
    pub fn observed_new_pubkey(&self, did: Did, seq: u64) -> Option<[u8; 32]> {
        self.observed.get(&(did, seq)).map(|o| o.new_pubkey)
    }

    /// Snapshot all recorded per-DID monotonic key rotation sequence numbers.
    #[must_use]
    pub fn all_seqs(&self) -> BTreeMap<Did, u64> {
        self.rotation_seq.clone()
    }

    /// Monotonically restore a persisted key rotation sequence number for `did` on durable reboot.
    pub fn restore_seq(&mut self, did: Did, seq: u64) {
        let entry = self.rotation_seq.entry(did).or_insert(0);
        if seq > *entry {
            *entry = seq;
        }
    }
}

/// Check whether `record` carries a valid root recovery signature under the configured `root_did`.
fn has_valid_root_recovery(
    record: &KeyRotationRecord,
    state: &NodeState,
    registry: &KeyRegistry,
    root_did: Option<Did>,
) -> bool {
    let Some(r_did) = root_did else {
        return false;
    };
    if state.revoked_dids.contains(&r_did) || state.equivocators.contains(&r_did) {
        return false;
    }
    let Some(root_vk) = registry.get(r_did) else {
        return false;
    };
    record.verify_root_signature(r_did, root_vk).is_ok()
}

/// Atomically verify and apply a `KeyRotationRecord` against synchronized node state.
///
/// Lock acquisition strictly follows the crate-wide lock hierarchy:
/// `state` -> `registry` -> `ledger` -> `cache`.
pub fn apply_key_rotation(
    state_lock: &RwLock<NodeState>,
    registry_lock: &RwLock<KeyRegistry>,
    ledger_lock: &RwLock<KeyRotationLedger>,
    cache_lock: &RwLock<CidCache>,
    record: &KeyRotationRecord,
) -> Result<RotationOutcome, RotationError> {
    // Cheap stateless checks before acquiring any locks.
    if record.new_pubkey == record.old_pubkey {
        return Err(RotationError::SameKey { did: record.did });
    }
    let new_vk =
        VerifyingKey::from_bytes(&record.new_pubkey).map_err(|e| RotationError::InvalidKey {
            did: record.did,
            reason: e.to_string(),
        })?;
    let _ =
        VerifyingKey::from_bytes(&record.old_pubkey).map_err(|e| RotationError::InvalidKey {
            did: record.did,
            reason: e.to_string(),
        })?;

    // Strict consistent lock order: state -> registry -> ledger -> cache.
    let mut state = state_lock
        .write()
        .map_err(|_| RotationError::LockPoisoned)?;
    let mut registry = registry_lock
        .write()
        .map_err(|_| RotationError::LockPoisoned)?;
    let mut ledger = ledger_lock
        .write()
        .map_err(|_| RotationError::LockPoisoned)?;
    let mut cache = cache_lock
        .write()
        .map_err(|_| RotationError::LockPoisoned)?;

    // 1. Unknown DIDs are strictly rejected (never auto-register unknown DIDs).
    let Some(current_vk) = registry.get(record.did).copied() else {
        return Err(RotationError::UnknownDid { did: record.did });
    };

    // 2. Reject revoked or already-quarantined DIDs.
    if state.equivocators.contains(&record.did) {
        return Err(RotationError::EquivocatingDid { did: record.did });
    }
    if state.revoked_dids.contains(&record.did) {
        return Err(RotationError::RevokedDid { did: record.did });
    }

    let root_did = ledger.root_did;

    // 3. Check for duplicate or conflicting validly signed rotation at `(did, seq)`.
    if let Some(prev) = ledger.observed.get(&(record.did, record.seq)).copied() {
        let valid_by_retiring = record.old_pubkey == prev.old_pubkey
            && VerifyingKey::from_bytes(&prev.old_pubkey)
                .ok()
                .is_some_and(|vk| record.verify_retiring_signature(&vk).is_ok());
        let valid_by_root = has_valid_root_recovery(record, &state, &registry, root_did);

        if !valid_by_retiring && !valid_by_root {
            return Err(RotationError::UnauthorizedRotation { did: record.did });
        }

        if prev.new_pubkey == record.new_pubkey {
            return Ok(RotationOutcome::Duplicate {
                did: record.did,
                seq: record.seq,
            });
        }

        // Conflicting validly signed KeyRotationRecord for the same `(did, seq)`!
        // Deterministically quarantine `did` into `NodeState.equivocators` (Lean Theorem 4).
        *state = merge_equivocators(&state, &[record.did]);
        let mut evicted = cache.evict_referencing_pubkey(&prev.old_pubkey);
        evicted += cache.evict_referencing_pubkey(&prev.new_pubkey);
        evicted += cache.evict_referencing_pubkey(current_vk.as_bytes());
        return Ok(RotationOutcome::EquivocationQuarantined {
            did: record.did,
            seq: record.seq,
            evicted_cache_entries: evicted,
        });
    }

    // 4. Fresh `(did, seq)`: enforce authorization and monotonicity.
    let current_seq = ledger.current_seq(record.did);
    let current_pubkey_bytes = *current_vk.as_bytes();

    if record.seq <= current_seq {
        return Err(RotationError::NonMonotonicSequence {
            did: record.did,
            current: current_seq,
            provided: record.seq,
        });
    }

    let authorized_by_retiring = record.seq == current_seq.saturating_add(1)
        && record.old_pubkey == current_pubkey_bytes
        && record.verify_retiring_signature(&current_vk).is_ok();

    let authorized_by_root = record.seq > current_seq
        && record.new_pubkey != current_pubkey_bytes
        && has_valid_root_recovery(record, &state, &registry, root_did);

    if !authorized_by_retiring && !authorized_by_root {
        if record.sig_by_root.is_none() && record.seq != current_seq.saturating_add(1) {
            return Err(RotationError::NonMonotonicSequence {
                did: record.did,
                current: current_seq,
                provided: record.seq,
            });
        }
        if record.sig_by_root.is_none() && record.old_pubkey != current_pubkey_bytes {
            return Err(RotationError::OldKeyMismatch { did: record.did });
        }
        return Err(RotationError::UnauthorizedRotation { did: record.did });
    }

    // 5. Atomically update `KeyRegistry`, advance `rotation_seq`, record `(did, seq)`,
    //    and evict any `CidCache` artifacts referencing the retiring public key.
    registry.register(record.did, new_vk);
    ledger.rotation_seq.insert(record.did, record.seq);
    ledger.observed.insert(
        (record.did, record.seq),
        ObservedRotation {
            old_pubkey: current_pubkey_bytes,
            new_pubkey: record.new_pubkey,
        },
    );

    let mut evicted = cache.evict_referencing_pubkey(&current_pubkey_bytes);
    if record.old_pubkey != current_pubkey_bytes {
        evicted += cache.evict_referencing_pubkey(&record.old_pubkey);
    }

    Ok(RotationOutcome::Applied {
        did: record.did,
        seq: record.seq,
        evicted_cache_entries: evicted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CachedArtifact;

    fn test_seed(did: Did, salt: u8) -> [u8; 32] {
        let mut buf = [0u8; 9];
        buf[..8].copy_from_slice(&did.to_le_bytes());
        buf[8] = salt;
        *blake3::hash(&buf).as_bytes()
    }

    fn empty_state() -> NodeState {
        NodeState {
            local_clock: 1_000,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![],
            equivocators: vec![],
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: sim_core::Hash::ZERO,
            active_successor_commitment: sim_core::Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: vec![],
        }
    }

    #[test]
    fn retiring_rotation_updates_registry_and_evicts_cache() {
        let root_kp = DaemonKeypair::from_seed(1, test_seed(1, 1));
        let old_kp = DaemonKeypair::from_seed(3, test_seed(3, 1));
        let new_kp = DaemonKeypair::from_seed(3, test_seed(3, 2));

        let mut reg = KeyRegistry::new();
        reg.register_keypair(&root_kp);
        reg.register_keypair(&old_kp);

        let mut cache = CidCache::new();
        let (cid, raw) = CachedArtifact::issuer_card(3, &old_kp.verifying_key())
            .encode_with_cid()
            .expect("encode card");
        cache.insert_verified(cid, raw).expect("insert card");
        assert_eq!(cache.len(), 1);

        let state_lock = RwLock::new(empty_state());
        let reg_lock = RwLock::new(reg);
        let ledger_lock = RwLock::new(KeyRotationLedger::new(Some(1)));
        let cache_lock = RwLock::new(cache);

        let rec = KeyRotationRecord::sign_by_retiring(&old_kp, 1, new_kp.public_key_bytes(), 1_001)
            .expect("sign rotation");

        let outcome = apply_key_rotation(&state_lock, &reg_lock, &ledger_lock, &cache_lock, &rec)
            .expect("apply rotation");
        assert_eq!(
            outcome,
            RotationOutcome::Applied {
                did: 3,
                seq: 1,
                evicted_cache_entries: 1,
            }
        );
        assert_eq!(
            reg_lock.read().unwrap().get(3).unwrap().to_bytes(),
            new_kp.public_key_bytes()
        );
        assert_eq!(cache_lock.read().unwrap().len(), 0);
        assert_eq!(ledger_lock.read().unwrap().current_seq(3), 1);

        // Idempotent replay succeeds without error or quarantine.
        let dup = apply_key_rotation(&state_lock, &reg_lock, &ledger_lock, &cache_lock, &rec)
            .expect("idempotent replay");
        assert_eq!(dup, RotationOutcome::Duplicate { did: 3, seq: 1 });
        assert!(state_lock.read().unwrap().equivocators.is_empty());
    }

    #[test]
    fn unknown_did_is_strictly_rejected() {
        let unknown_kp = DaemonKeypair::from_seed(99, test_seed(99, 1));
        let next_kp = DaemonKeypair::from_seed(99, test_seed(99, 2));
        let rec =
            KeyRotationRecord::sign_by_retiring(&unknown_kp, 1, next_kp.public_key_bytes(), 1_001)
                .expect("sign");

        let err = apply_key_rotation(
            &RwLock::new(empty_state()),
            &RwLock::new(KeyRegistry::new()),
            &RwLock::new(KeyRotationLedger::new(None)),
            &RwLock::new(CidCache::new()),
            &rec,
        )
        .expect_err("unknown DID must fail");
        assert!(matches!(err, RotationError::UnknownDid { did: 99 }));
    }

    #[test]
    fn root_recovery_rotation_skips_gap_and_conflicting_seq_quarantines() {
        let root_kp = DaemonKeypair::from_seed(1, test_seed(1, 5));
        let old_kp = DaemonKeypair::from_seed(3, test_seed(3, 5));
        let new_kp_1 = DaemonKeypair::from_seed(3, test_seed(3, 6));
        let new_kp_2 = DaemonKeypair::from_seed(3, test_seed(3, 7));

        let mut reg = KeyRegistry::new();
        reg.register_keypair(&root_kp);
        reg.register_keypair(&old_kp);

        let state_lock = RwLock::new(empty_state());
        let reg_lock = RwLock::new(reg);
        let ledger_lock = RwLock::new(KeyRotationLedger::new(Some(1)));
        let cache_lock = RwLock::new(CidCache::new());

        // Root recovery jumps directly to seq=3.
        let rec_a = KeyRotationRecord::sign_recovery_by_root(
            &root_kp,
            3,
            3,
            old_kp.public_key_bytes(),
            new_kp_1.public_key_bytes(),
            1_002,
        )
        .expect("sign recovery");
        let out_a = apply_key_rotation(&state_lock, &reg_lock, &ledger_lock, &cache_lock, &rec_a)
            .expect("apply recovery");
        assert!(matches!(out_a, RotationOutcome::Applied { seq: 3, .. }));

        // Conflicting validly signed rotation at same (did=3, seq=3) quarantines DID 3.
        let rec_b = KeyRotationRecord::sign_recovery_by_root(
            &root_kp,
            3,
            3,
            old_kp.public_key_bytes(),
            new_kp_2.public_key_bytes(),
            1_003,
        )
        .expect("sign conflicting");
        let out_b = apply_key_rotation(&state_lock, &reg_lock, &ledger_lock, &cache_lock, &rec_b)
            .expect("detect equivocation");
        assert!(matches!(
            out_b,
            RotationOutcome::EquivocationQuarantined { did: 3, seq: 3, .. }
        ));
        assert!(state_lock.read().unwrap().equivocators.contains(&3));

        // Subsequent rotation for quarantined DID 3 is rejected.
        let rec_c =
            KeyRotationRecord::sign_by_retiring(&new_kp_1, 4, new_kp_2.public_key_bytes(), 1_004)
                .expect("sign next");
        let err = apply_key_rotation(&state_lock, &reg_lock, &ledger_lock, &cache_lock, &rec_c)
            .expect_err("quarantined DID must be rejected");
        assert!(matches!(err, RotationError::EquivocatingDid { did: 3 }));
    }
}
