//! Crash-safe durable security state persistence and hardware-counter rollback sealing
//! for `mesh-iroh` daemons.
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]`, pure `std::fs` + canonical DAG-CBOR (`sim_core::{to_dag_cbor,
//!   from_dag_cbor}`) + `blake3` (zero additional crate dependencies).
//! - Deterministic ordered maps/sets (`BTreeMap` / `BTreeSet` only; zero `HashMap`/`HashSet`).
//! - Append-only BLAKE3-chained journal (`journal.cbor`, `[len: u32 BE][cbor][chain_hash: 32 B]`)
//!   flushed via `sync_data()` on every security-state mutation, with clean torn-tail partial-write
//!   recovery and fail-closed `StoreError::JournalHashMismatch` on committed-frame tampering.
//! - Atomic checkpoint replacement (`checkpoint.cbor.tmp -> sync_all() -> rename("checkpoint.cbor")`)
//!   sealed by a `&dyn SignerBackend` (`RollbackSeal`) over canonical DAG-CBOR with
//!   `DOMAIN_DURABLE_ROLLBACK_SEAL`.
//! - Strict rollback rejection: reopening a stale snapshot whose `seal.hardware_sign_counter <
//!   min_hw_counter` fails closed with `StoreError::RollbackDetected`.
//! - Forward-secrecy hygiene: `DurableGossipState` NEVER persists unratcheted epoch-root keys or
//!   unratcheted `k_0` chain keys (`send_chain_key` is only persisted when `send_step > 0`;
//!   per-sender `chain_key` is only persisted when `chain_step > 0`; skipped step `0` is never
//!   persisted), and all in-memory key copies implement `ZeroizeOnDrop`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, Did, PublicKeyMaterial, SignatureMaterial, SignerBackend, WireError, blake3_cid,
    from_dag_cbor, to_dag_cbor, verify_agile_raw,
};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::gossip::GossipKeyMode;

/// Canonical domain separation prefix for signing [`RollbackSeal`] checkpoint digests.
pub const DOMAIN_DURABLE_ROLLBACK_SEAL: &[u8] = b"daemon-mesh/durable-rollback-seal/v1";

/// Canonical domain separation prefix for content-addressing [`DurableSecuritySnapshot`].
pub const DOMAIN_DURABLE_SNAPSHOT_DIGEST: &[u8] = b"daemon-mesh/durable-snapshot-digest/v1";

/// Domain separation context for BLAKE3 journal chain-hash derivation.
pub const DOMAIN_DURABLE_JOURNAL_CHAIN: &str = "daemon-mesh/durable-journal-chain/v1";

/// Append-only hash-chained security journal filename.
pub const JOURNAL_FILENAME: &str = "journal.cbor";

/// Temporary staging filename used for atomic compacted journal rename.
pub const JOURNAL_TMP_FILENAME: &str = "journal.cbor.tmp";

/// 4-byte magic prefix marking a compacted journal anchor header:
/// `[b"DMJ1"][journal_seq: u64 BE][chain_hash: 32 B]` (44 bytes total).
///
/// Interpreted as big-endian `u32`, `0x444D4A31` strictly exceeds [`MAX_JOURNAL_ENTRY_BYTES`],
/// guaranteeing zero ambiguity against uncompacted `[len: u32 BE]` frames.
pub const COMPACTED_JOURNAL_MAGIC: &[u8; 4] = b"DMJ1";

/// Fixed byte length of a compacted journal anchor header (`4 B magic + 8 B seq + 32 B hash`).
pub const COMPACTED_JOURNAL_HEADER_BYTES: usize = 44;

/// Atomic rollback-sealed checkpoint filename.
pub const CHECKPOINT_FILENAME: &str = "checkpoint.cbor";

/// Temporary staging filename used for atomic checkpoint rename.
pub const CHECKPOINT_TMP_FILENAME: &str = "checkpoint.cbor.tmp";

/// Strict upper bound (1 MiB) on any single serialized journal entry to prevent OOM on corrupt headers.
pub const MAX_JOURNAL_ENTRY_BYTES: usize = 1_048_576;

mod serde_bytes_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(val)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 32 bytes"))
    }
}

mod serde_opt_bytes_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        val: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(bytes) => serializer.serialize_some(&serde_bytes::Bytes::new(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(buf) => {
                let arr: [u8; 32] = buf.as_slice().try_into().map_err(|_| {
                    serde::de::Error::invalid_length(buf.len(), &"exactly 32 bytes")
                })?;
                Ok(Some(arr))
            }
        }
    }
}

mod serde_skipped_map {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<u32, [u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded: BTreeMap<u32, serde_bytes::ByteBuf> = map
            .iter()
            .map(|(&step, bytes)| (step, serde_bytes::ByteBuf::from(bytes.as_slice())))
            .collect();
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<u32, [u8; 32]>, D::Error> {
        let decoded: BTreeMap<u32, serde_bytes::ByteBuf> = Deserialize::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (step, buf) in decoded {
            let arr: [u8; 32] = buf
                .as_slice()
                .try_into()
                .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 32 bytes"))?;
            out.insert(step, arr);
        }
        Ok(out)
    }
}

/// Errors surfaced by [`DurableNodeStore`] persistence, verification, and rollback protection.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("durable store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("durable store DAG-CBOR codec error: {0}")]
    Cbor(#[from] WireError),
    #[error("durable store rollback seal verification failed: {0}")]
    InvalidSeal(String),
    #[error("durable store journal BLAKE3 chain hash mismatch at sequence {seq}")]
    JournalHashMismatch { seq: u64 },
    #[error(
        "durable store rollback detected: persisted counter {persisted_counter} < required minimum {required_min_counter}"
    )]
    RollbackDetected {
        persisted_counter: u64,
        required_min_counter: u64,
    },
}

/// Durable per-sender receive ratchet state storing ONLY advanced chain keys (`chain_step > 0`),
/// monotonic `floor`, `consumed_steps`, and skipped keys strictly for `step > 0` (NEVER `k_0`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DurableRecvRatchetState {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_bytes_32"
    )]
    pub chain_key: Option<[u8; 32]>,
    pub chain_step: u32,
    pub floor: u32,
    pub consumed_steps: BTreeSet<u32>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "serde_skipped_map"
    )]
    pub skipped_keys: BTreeMap<u32, [u8; 32]>,
}

impl Zeroize for DurableRecvRatchetState {
    fn zeroize(&mut self) {
        if let Some(ref mut k) = self.chain_key {
            k.zeroize();
        }
        self.chain_key = None;
        for key in self.skipped_keys.values_mut() {
            key.zeroize();
        }
        self.skipped_keys.clear();
    }
}

impl Drop for DurableRecvRatchetState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DurableRecvRatchetState {}

/// Durable forward-secret gossip ratchet state storing ONLY advanced ratcheted chains and
/// per-sender `floor`/`consumed_steps` (NEVER unratcheted `k_0` or `epoch_root`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DurableGossipState {
    pub mode: GossipKeyMode,
    pub active_epoch: u64,
    pub rekey_gen: u64,
    /// Present ONLY when `send_step > 0`; `None` whenever the send chain is still at `k_0`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_bytes_32"
    )]
    pub send_chain_key: Option<[u8; 32]>,
    pub send_step: u32,
    /// Per-sender advanced receive ratchet state (only peers with advanced steps or consumption).
    pub recv_chains: BTreeMap<Did, DurableRecvRatchetState>,
}

impl Zeroize for DurableGossipState {
    fn zeroize(&mut self) {
        if let Some(ref mut k) = self.send_chain_key {
            k.zeroize();
        }
        self.send_chain_key = None;
        for entry in self.recv_chains.values_mut() {
            entry.zeroize();
        }
        self.recv_chains.clear();
    }
}

impl Drop for DurableGossipState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DurableGossipState {}

/// Durable snapshot of a daemon's monotonic security state persisted atomically in `checkpoint.cbor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DurableSecuritySnapshot {
    pub root_epoch: u64,
    pub current_checkpoint_epoch: u64,
    pub revoked_cids: BTreeSet<Cid>,
    #[serde(default)]
    pub revoked_dids: BTreeSet<Did>,
    pub quarantined_dids: BTreeSet<Did>,
    pub key_rotation_seqs: BTreeMap<Did, u64>,
    pub gossip_state: DurableGossipState,
}

impl DurableSecuritySnapshot {
    /// Compute the canonical domain-separated BLAKE3 digest (`Cid`) of this snapshot.
    pub fn digest(&self) -> Result<Cid, StoreError> {
        let cbor = to_dag_cbor(self)?;
        Ok(blake3_cid(DOMAIN_DURABLE_SNAPSHOT_DIGEST, &cbor))
    }
}

impl Zeroize for DurableSecuritySnapshot {
    fn zeroize(&mut self) {
        self.gossip_state.zeroize();
    }
}

impl Drop for DurableSecuritySnapshot {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DurableSecuritySnapshot {}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RollbackSealBody {
    journal_seq: u64,
    hardware_sign_counter: u64,
    state_digest: Cid,
    signer_did: Did,
}

/// Cryptographic rollback seal binding `(journal_seq, hardware_sign_counter, state_digest, signer_did)`
/// signed via any [`SignerBackend`] (including non-exportable hardware enclaves) with
/// [`DOMAIN_DURABLE_ROLLBACK_SEAL`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackSeal {
    pub journal_seq: u64,
    pub hardware_sign_counter: u64,
    pub state_digest: Cid,
    pub signer_did: Did,
    pub signature: SignatureMaterial,
}

impl RollbackSeal {
    /// Sign a fresh [`RollbackSeal`] over `(journal_seq, hardware_sign_counter, state_digest, signer_did)`.
    ///
    /// For hardware-backed signers (`hardware_attestation().is_some()`), binds the post-sign
    /// monotonic enclave counter (`att.sign_counter + 1`) so that after `sign_raw` succeeds,
    /// `seal.hardware_sign_counter == signer.hardware_attestation().unwrap().sign_counter`.
    pub fn sign(
        signer: &dyn SignerBackend,
        journal_seq: u64,
        state_digest: Cid,
    ) -> Result<Self, StoreError> {
        let hardware_sign_counter = match signer.hardware_attestation() {
            Some(att) => att.sign_counter.saturating_add(1),
            None => journal_seq,
        };
        let signer_did = signer.did();
        let body = RollbackSealBody {
            journal_seq,
            hardware_sign_counter,
            state_digest,
            signer_did,
        };
        let body_cbor = to_dag_cbor(&body)?;
        let signature = signer
            .sign_raw(DOMAIN_DURABLE_ROLLBACK_SEAL, &body_cbor)
            .map_err(|e| StoreError::InvalidSeal(e.to_string()))?;
        Ok(Self {
            journal_seq,
            hardware_sign_counter,
            state_digest,
            signer_did,
            signature,
        })
    }

    /// Verify the cryptographic signature against `verify_pk`, check `state_digest` equality,
    /// and enforce `self.hardware_sign_counter >= min_hw_counter` (failing closed with
    /// [`StoreError::RollbackDetected`] on stale state).
    pub fn verify(
        &self,
        verify_pk: &PublicKeyMaterial,
        expected_state_digest: Cid,
        min_hw_counter: u64,
    ) -> Result<(), StoreError> {
        if self.state_digest != expected_state_digest {
            return Err(StoreError::InvalidSeal(
                "rollback seal state_digest does not match checkpoint snapshot".to_owned(),
            ));
        }
        let body = RollbackSealBody {
            journal_seq: self.journal_seq,
            hardware_sign_counter: self.hardware_sign_counter,
            state_digest: self.state_digest,
            signer_did: self.signer_did,
        };
        let body_cbor = to_dag_cbor(&body)?;
        verify_agile_raw(
            verify_pk,
            DOMAIN_DURABLE_ROLLBACK_SEAL,
            &body_cbor,
            &self.signature,
        )
        .map_err(|e| StoreError::InvalidSeal(e.to_string()))?;

        if self.hardware_sign_counter < min_hw_counter {
            return Err(StoreError::RollbackDetected {
                persisted_counter: self.hardware_sign_counter,
                required_min_counter: min_hw_counter,
            });
        }
        Ok(())
    }
}

/// On-disk atomic checkpoint envelope persisted in `checkpoint.cbor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedCheckpoint {
    pub snapshot: DurableSecuritySnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<RollbackSeal>,
    pub journal_seq: u64,
    #[serde(with = "serde_bytes_32")]
    pub journal_chain_hash: [u8; 32],
}

/// Append-only journal record written to `journal.cbor`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entry", content = "payload", rename_all = "camelCase")]
pub enum DurableJournalEntry {
    SetRootEpoch(u64),
    SetCheckpointEpoch(u64),
    AddRevocation(Cid),
    AddRevokedDid(Did),
    QuarantineDid(Did),
    AdvanceKeyRotation { did: Did, seq: u64 },
    ConsumeRatchetStep { sender: Did, step: u32 },
    Checkpoint(DurableSecuritySnapshot),
}

/// Recovery telemetry reported by [`DurableNodeStore::open`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DurableRecoveryStats {
    pub loaded_checkpoint: bool,
    pub replayed_tail_entries: usize,
    pub journal_seq: u64,
    pub persisted_hw_counter: u64,
    pub torn_tail_bytes_truncated: usize,
}

/// State recovered from disk on [`DurableNodeStore::open`].
#[derive(Debug, Clone)]
pub struct RecoveredState {
    pub checkpoint: Option<DurableSecuritySnapshot>,
    pub tail_entries: Vec<DurableJournalEntry>,
    pub stats: DurableRecoveryStats,
}

fn compute_journal_chain_hash(prev_hash: &[u8; 32], seq: u64, cbor_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(DOMAIN_DURABLE_JOURNAL_CHAIN);
    hasher.update(prev_hash);
    hasher.update(&seq.to_be_bytes());
    hasher.update(&(cbor_bytes.len() as u32).to_be_bytes());
    hasher.update(cbor_bytes);
    *hasher.finalize().as_bytes()
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Crash-safe append-only journal + atomic rollback-sealed checkpoint store backed by `std::fs`.
#[derive(Debug)]
pub struct DurableNodeStore {
    dir: PathBuf,
    journal_path: PathBuf,
    journal_tmp_path: PathBuf,
    checkpoint_path: PathBuf,
    checkpoint_tmp_path: PathBuf,
    journal_file: File,
    journal_seq: u64,
    chain_hash: [u8; 32],
    persisted_hw_counter: u64,
}

impl DurableNodeStore {
    /// Open or initialize a crash-safe durable store at `dir`.
    ///
    /// - Verifies `checkpoint.cbor` (if present) against `verify_pk` and `min_hw_counter`.
    ///   Fails closed with [`StoreError::RollbackDetected`] if `min_hw_counter > 0` and either
    ///   `checkpoint.cbor` is missing or `seal.hardware_sign_counter < min_hw_counter`.
    /// - Walks `journal.cbor` (supporting both uncompacted journals starting at sequence `0` and
    ///   compacted `DMJ1` anchor headers starting at `offset = 44`), validating every committed
    ///   frame's BLAKE3 chain hash.
    /// - Cleanly recovers from torn-tail partial writes by truncating corrupt/incomplete trailing
    ///   bytes back to the last valid frame boundary (`sync_data()`), while rejecting tampered
    ///   complete frames with [`StoreError::JournalHashMismatch`].
    pub fn open(
        dir: impl AsRef<Path>,
        verify_pk: Option<&PublicKeyMaterial>,
        min_hw_counter: u64,
    ) -> Result<(Self, RecoveredState), StoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let journal_path = dir.join(JOURNAL_FILENAME);
        let journal_tmp_path = dir.join(JOURNAL_TMP_FILENAME);
        let checkpoint_path = dir.join(CHECKPOINT_FILENAME);
        let checkpoint_tmp_path = dir.join(CHECKPOINT_TMP_FILENAME);

        // Step 1: Load and verify atomic checkpoint if present.
        let sealed_checkpoint: Option<SealedCheckpoint> = if checkpoint_path.exists() {
            let raw = fs::read(&checkpoint_path)?;
            let ckpt: SealedCheckpoint = from_dag_cbor(&raw)?;
            let snapshot_digest = ckpt.snapshot.digest()?;
            if let Some(pk) = verify_pk {
                let seal = ckpt.seal.as_ref().ok_or_else(|| {
                    StoreError::InvalidSeal(
                        "checkpoint.cbor is missing required RollbackSeal".to_owned(),
                    )
                })?;
                if seal.journal_seq != ckpt.journal_seq {
                    return Err(StoreError::InvalidSeal(format!(
                        "seal journal_seq {} does not match checkpoint journal_seq {}",
                        seal.journal_seq, ckpt.journal_seq
                    )));
                }
                seal.verify(pk, snapshot_digest, min_hw_counter)?;
            } else if min_hw_counter > 0 {
                let persisted_counter = ckpt.seal.as_ref().map_or(0, |s| s.hardware_sign_counter);
                if persisted_counter < min_hw_counter {
                    return Err(StoreError::RollbackDetected {
                        persisted_counter,
                        required_min_counter: min_hw_counter,
                    });
                }
            }
            Some(ckpt)
        } else {
            if min_hw_counter > 0 {
                return Err(StoreError::RollbackDetected {
                    persisted_counter: 0,
                    required_min_counter: min_hw_counter,
                });
            }
            None
        };

        let persisted_hw_counter = sealed_checkpoint
            .as_ref()
            .and_then(|c| c.seal.as_ref())
            .map_or(0, |s| s.hardware_sign_counter);

        // Step 2: Walk journal.cbor, verify BLAKE3 hash chain, and recover any torn tail.
        let mut seq: u64 = 0;
        let mut chain_hash = [0u8; 32];
        let mut ckpt_hash_verified = sealed_checkpoint
            .as_ref()
            .is_none_or(|c| c.journal_seq == 0);
        let ckpt_seq = sealed_checkpoint.as_ref().map_or(0, |c| c.journal_seq);
        let ckpt_expected_hash = sealed_checkpoint.as_ref().map(|c| c.journal_chain_hash);

        let mut tail_entries: Vec<DurableJournalEntry> = Vec::new();
        let mut torn_tail_bytes_truncated: usize = 0;

        if journal_path.exists() {
            let bytes = fs::read(&journal_path)?;
            let mut offset: usize = 0;

            if bytes.len() >= COMPACTED_JOURNAL_HEADER_BYTES
                && bytes.starts_with(COMPACTED_JOURNAL_MAGIC)
            {
                let anchor_seq = u64::from_be_bytes([
                    bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10],
                    bytes[11],
                ]);
                let mut anchor_hash = [0u8; 32];
                anchor_hash.copy_from_slice(&bytes[12..COMPACTED_JOURNAL_HEADER_BYTES]);
                seq = anchor_seq;
                chain_hash = anchor_hash;
                offset = COMPACTED_JOURNAL_HEADER_BYTES;

                if let Some(expected_ckpt_hash) = ckpt_expected_hash
                    && seq == ckpt_seq
                {
                    if !bool::from(subtle::ConstantTimeEq::ct_eq(
                        chain_hash.as_slice(),
                        expected_ckpt_hash.as_slice(),
                    )) {
                        return Err(StoreError::JournalHashMismatch { seq });
                    }
                    ckpt_hash_verified = true;
                }
            }

            while offset < bytes.len() {
                let rem = bytes.len() - offset;
                if rem < 4 {
                    torn_tail_bytes_truncated = rem;
                    break;
                }
                let len = u32::from_be_bytes([
                    bytes[offset],
                    bytes[offset + 1],
                    bytes[offset + 2],
                    bytes[offset + 3],
                ]) as usize;

                if len == 0 || len > MAX_JOURNAL_ENTRY_BYTES {
                    torn_tail_bytes_truncated = rem;
                    break;
                }
                let frame_len = 4usize.saturating_add(len).saturating_add(32);
                if rem < frame_len {
                    torn_tail_bytes_truncated = rem;
                    break;
                }

                let cbor_slice = &bytes[offset + 4..offset + 4 + len];
                let stored_hash = &bytes[offset + 4 + len..offset + frame_len];
                let next_seq = seq.saturating_add(1);
                let expected_hash = compute_journal_chain_hash(&chain_hash, next_seq, cbor_slice);

                if !bool::from(subtle::ConstantTimeEq::ct_eq(
                    expected_hash.as_slice(),
                    stored_hash,
                )) {
                    return Err(StoreError::JournalHashMismatch { seq: next_seq });
                }

                let entry: DurableJournalEntry = from_dag_cbor(cbor_slice)?;
                seq = next_seq;
                chain_hash = expected_hash;
                offset += frame_len;

                if let Some(expected_ckpt_hash) = ckpt_expected_hash
                    && seq == ckpt_seq
                {
                    if !bool::from(subtle::ConstantTimeEq::ct_eq(
                        chain_hash.as_slice(),
                        expected_ckpt_hash.as_slice(),
                    )) {
                        return Err(StoreError::JournalHashMismatch { seq });
                    }
                    ckpt_hash_verified = true;
                }
                if seq > ckpt_seq {
                    tail_entries.push(entry);
                }
            }

            if !ckpt_hash_verified {
                return Err(StoreError::JournalHashMismatch { seq: ckpt_seq });
            }

            // Truncate any torn-tail partial write back to the last verified frame boundary.
            if torn_tail_bytes_truncated > 0 {
                let f = OpenOptions::new().write(true).open(&journal_path)?;
                f.set_len(offset as u64)?;
                f.sync_data()?;
            }
        } else if !ckpt_hash_verified {
            return Err(StoreError::JournalHashMismatch { seq: ckpt_seq });
        }

        let mut journal_file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&journal_path)?;
        journal_file.seek(SeekFrom::End(0))?;

        let stats = DurableRecoveryStats {
            loaded_checkpoint: sealed_checkpoint.is_some(),
            replayed_tail_entries: tail_entries.len(),
            journal_seq: seq,
            persisted_hw_counter,
            torn_tail_bytes_truncated,
        };

        let store = Self {
            dir,
            journal_path,
            journal_tmp_path,
            checkpoint_path,
            checkpoint_tmp_path,
            journal_file,
            journal_seq: seq,
            chain_hash,
            persisted_hw_counter,
        };

        let recovered = RecoveredState {
            checkpoint: sealed_checkpoint.map(|c| c.snapshot),
            tail_entries,
            stats,
        };

        Ok((store, recovered))
    }

    /// Append a single [`DurableJournalEntry`] as `[len: u32 BE][cbor][blake3_chain_hash: 32 B]`
    /// and flush via `sync_data()`. Returns the new monotonic `journal_seq`.
    pub fn append(&mut self, entry: &DurableJournalEntry) -> Result<u64, StoreError> {
        self.append_batch(std::slice::from_ref(entry))
    }

    /// Append a batch of [`DurableJournalEntry`] frames to `journal.cbor` and flush once via
    /// a single `sync_data()` call. Returns the current `journal_seq` without performing I/O
    /// when `entries` is empty.
    pub fn append_batch(&mut self, entries: &[DurableJournalEntry]) -> Result<u64, StoreError> {
        if entries.is_empty() {
            return Ok(self.journal_seq);
        }
        let mut cur_seq = self.journal_seq;
        let mut cur_hash = self.chain_hash;
        let mut frames: Vec<u8> = Vec::with_capacity(entries.len().saturating_mul(128));

        for entry in entries {
            let cbor = to_dag_cbor(entry)?;
            if cbor.is_empty() || cbor.len() > MAX_JOURNAL_ENTRY_BYTES {
                return Err(StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("journal entry size {} exceeds limit", cbor.len()),
                )));
            }
            let next_seq = cur_seq.saturating_add(1);
            let next_hash = compute_journal_chain_hash(&cur_hash, next_seq, &cbor);

            frames.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
            frames.extend_from_slice(&cbor);
            frames.extend_from_slice(&next_hash);

            cur_seq = next_seq;
            cur_hash = next_hash;
        }

        self.journal_file.write_all(&frames)?;
        self.journal_file.sync_data()?;

        self.journal_seq = cur_seq;
        self.chain_hash = cur_hash;
        Ok(self.journal_seq)
    }

    /// Atomically compact `journal.cbor` to a 44-byte hash-chain anchor header
    /// `[b"DMJ1"][journal_seq: u64 BE][chain_hash: 32 B]` via
    /// `journal.cbor.tmp -> sync_all() -> rename("journal.cbor") -> sync_dir_best_effort`,
    /// reopening `self.journal_file` at EOF. Returns the compacted journal file length (`44`).
    pub fn compact_journal(&mut self) -> Result<u64, StoreError> {
        let mut anchor = [0u8; COMPACTED_JOURNAL_HEADER_BYTES];
        anchor[..4].copy_from_slice(COMPACTED_JOURNAL_MAGIC);
        anchor[4..12].copy_from_slice(&self.journal_seq.to_be_bytes());
        anchor[12..COMPACTED_JOURNAL_HEADER_BYTES].copy_from_slice(&self.chain_hash);

        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.journal_tmp_path)?;
            tmp.write_all(&anchor)?;
            tmp.sync_all()?;
        }
        fs::rename(&self.journal_tmp_path, &self.journal_path)?;
        sync_dir_best_effort(&self.dir);

        let mut journal_file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.journal_path)?;
        journal_file.seek(SeekFrom::End(0))?;
        self.journal_file = journal_file;

        Ok(COMPACTED_JOURNAL_HEADER_BYTES as u64)
    }

    /// Atomically persist `snapshot` to `checkpoint.cbor.tmp -> sync_all() -> rename("checkpoint.cbor")`,
    /// signing a [`RollbackSeal`] via `signer` when provided.
    pub fn write_checkpoint(
        &mut self,
        snapshot: &DurableSecuritySnapshot,
        signer: Option<&dyn SignerBackend>,
    ) -> Result<Option<RollbackSeal>, StoreError> {
        let digest = snapshot.digest()?;
        let seal = match signer {
            Some(backend) => Some(RollbackSeal::sign(backend, self.journal_seq, digest)?),
            None => None,
        };
        let ckpt = SealedCheckpoint {
            snapshot: snapshot.clone(),
            seal: seal.clone(),
            journal_seq: self.journal_seq,
            journal_chain_hash: self.chain_hash,
        };
        let raw = to_dag_cbor(&ckpt)?;

        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.checkpoint_tmp_path)?;
            tmp.write_all(&raw)?;
            tmp.sync_all()?;
        }
        fs::rename(&self.checkpoint_tmp_path, &self.checkpoint_path)?;
        sync_dir_best_effort(&self.dir);

        if let Some(ref s) = seal {
            self.persisted_hw_counter = s.hardware_sign_counter;
        }
        Ok(seal)
    }

    /// Atomically persist a sealed checkpoint (`write_checkpoint`) and immediately compact
    /// `journal.cbor` to a 44-byte `DMJ1` chain-anchor header (`compact_journal`).
    pub fn write_checkpoint_and_compact(
        &mut self,
        snapshot: &DurableSecuritySnapshot,
        signer: Option<&dyn SignerBackend>,
    ) -> Result<Option<RollbackSeal>, StoreError> {
        let seal = self.write_checkpoint(snapshot, signer)?;
        let _ = self.compact_journal()?;
        Ok(seal)
    }

    /// Return the store directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Return the `journal.cbor` file path.
    #[must_use]
    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    /// Return the `checkpoint.cbor` file path.
    #[must_use]
    pub fn checkpoint_path(&self) -> &Path {
        &self.checkpoint_path
    }

    /// Return the current monotonic journal sequence number.
    #[must_use]
    pub const fn journal_seq(&self) -> u64 {
        self.journal_seq
    }

    /// Return the current 32-byte BLAKE3 journal chain head hash.
    #[must_use]
    pub const fn chain_hash(&self) -> &[u8; 32] {
        &self.chain_hash
    }

    /// Return the latest persisted hardware rollback-seal counter (`0` if unsealed).
    #[must_use]
    pub const fn persisted_hw_counter(&self) -> u64 {
        self.persisted_hw_counter
    }
}

#[derive(Debug)]
struct JournalFlushRequest {
    entries: Vec<DurableJournalEntry>,
    reply: tokio::sync::oneshot::Sender<Result<(), StoreError>>,
}

/// Non-blocking group-commit journal flusher backed by a dedicated Tokio blocking worker.
///
/// Drains all queued batches with `try_recv()` and persists them via a single
/// [`DurableNodeStore::append_batch`] (`sync_data()`) call off the async runtime.
#[derive(Debug, Clone)]
pub struct AsyncJournalFlusher {
    tx: tokio::sync::mpsc::UnboundedSender<JournalFlushRequest>,
}

impl AsyncJournalFlusher {
    /// Spawn a background `spawn_blocking` group-commit loop holding `store`.
    #[must_use]
    pub fn spawn(store: Arc<Mutex<DurableNodeStore>>) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<JournalFlushRequest>();
        tokio::task::spawn_blocking(move || {
            while let Some(first) = rx.blocking_recv() {
                let mut combined = first.entries;
                let mut waiters = vec![first.reply];
                while let Ok(next) = rx.try_recv() {
                    combined.extend(next.entries);
                    waiters.push(next.reply);
                }

                let res = match store.lock() {
                    Ok(mut guard) => guard.append_batch(&combined).map(|_| ()),
                    Err(_) => Err(StoreError::Io(std::io::Error::other(
                        "durable store mutex poisoned",
                    ))),
                };

                match res {
                    Ok(()) => {
                        for waiter in waiters {
                            let _ = waiter.send(Ok(()));
                        }
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        let mut first_err = Some(err);
                        for waiter in waiters {
                            let waiter_err = first_err.take().unwrap_or_else(|| {
                                StoreError::Io(std::io::Error::other(msg.clone()))
                            });
                            let _ = waiter.send(Err(waiter_err));
                        }
                    }
                }
            }
        });
        Self { tx }
    }

    /// Enqueue `entries` for group-committed persistence and await durable `sync_data()` completion.
    pub async fn flush_entries(&self, entries: Vec<DurableJournalEntry>) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(JournalFlushRequest {
                entries,
                reply: reply_tx,
            })
            .map_err(|_| {
                StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "async journal flusher channel closed",
                ))
            })?;
        reply_rx.await.map_err(|_| {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "async journal flusher worker dropped reply channel",
            ))
        })?
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use sim_core::{EnclaveKind, MockHardwareEnclaveSigner, SigAlg, blake3_cid};

    use super::*;

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn fresh_temp_dir(label: &str) -> PathBuf {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mesh-iroh-store-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn durable_store_append_checkpoint_torn_tail_and_rollback_detection() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<DurableRecvRatchetState>();
        assert_zeroize_on_drop::<DurableGossipState>();
        assert_zeroize_on_drop::<DurableSecuritySnapshot>();

        let dir = fresh_temp_dir("rollback");
        let stale_dir = fresh_temp_dir("rollback-stale");

        let hsm = MockHardwareEnclaveSigner::from_seed(
            4,
            SigAlg::Ed25519,
            [0x44u8; 32],
            EnclaveKind::SecureEnclave,
            [0x55u8; 32],
            false,
        )
        .expect("provision mock hardware enclave");
        let pk = hsm.public_key();

        let cid1 = blake3_cid(b"test/store", b"rev-1");
        let cid2 = blake3_cid(b"test/store", b"rev-2");
        let cid3 = blake3_cid(b"test/store", b"rev-3");

        // 1. Fresh open with hardware counter 0 succeeds.
        let (mut store, rec0) =
            DurableNodeStore::open(&dir, Some(&pk), hsm.sign_counter()).expect("fresh open");
        assert!(!rec0.stats.loaded_checkpoint);
        assert_eq!(rec0.tail_entries.len(), 0);

        store
            .append(&DurableJournalEntry::AddRevocation(cid1))
            .expect("append cid1");
        store
            .append(&DurableJournalEntry::ConsumeRatchetStep { sender: 1, step: 0 })
            .expect("append step 0");

        let mut snap1 = DurableSecuritySnapshot::default();
        snap1.revoked_cids.insert(cid1);
        let seal1 = store
            .write_checkpoint(&snap1, Some(&hsm))
            .expect("write checkpoint 1")
            .expect("seal 1");
        assert_eq!(seal1.hardware_sign_counter, 1);
        assert_eq!(hsm.sign_counter(), 1);

        // Snapshot directory before advancing further.
        fs::copy(
            dir.join(CHECKPOINT_FILENAME),
            stale_dir.join(CHECKPOINT_FILENAME),
        )
        .expect("copy stale checkpoint");
        fs::copy(dir.join(JOURNAL_FILENAME), stale_dir.join(JOURNAL_FILENAME))
            .expect("copy stale journal");

        // Advance further: checkpoint 2 + tail entry 3.
        store
            .append(&DurableJournalEntry::AddRevocation(cid2))
            .expect("append cid2");
        let mut snap2 = snap1.clone();
        snap2.revoked_cids.insert(cid2);
        let seal2 = store
            .write_checkpoint(&snap2, Some(&hsm))
            .expect("write checkpoint 2")
            .expect("seal 2");
        assert_eq!(seal2.hardware_sign_counter, 2);
        assert_eq!(hsm.sign_counter(), 2);

        store
            .append(&DurableJournalEntry::AddRevocation(cid3))
            .expect("append cid3");
        drop(store);

        // Append torn-tail partial write to journal.cbor.
        {
            let mut jf = OpenOptions::new()
                .append(true)
                .open(dir.join(JOURNAL_FILENAME))
                .expect("open journal for torn tail");
            jf.write_all(b"\x00\x00\x00\x80partial-torn-tail-bytes")
                .expect("write torn tail");
            jf.sync_data().expect("sync torn tail");
        }

        // 2. Reopen recovers checkpoint 2 + tail entry cid3 and truncates torn tail cleanly.
        let (_reopened, rec1) = DurableNodeStore::open(&dir, Some(&pk), hsm.sign_counter())
            .expect("reopen after crash");
        assert!(rec1.stats.loaded_checkpoint);
        assert_eq!(rec1.stats.persisted_hw_counter, 2);
        assert_eq!(rec1.stats.torn_tail_bytes_truncated, 27);
        assert_eq!(
            rec1.checkpoint.as_ref().expect("ckpt").revoked_cids,
            BTreeSet::from([cid1, cid2])
        );
        assert_eq!(
            rec1.tail_entries,
            vec![DurableJournalEntry::AddRevocation(cid3)]
        );

        // 3. Reopening stale snapshot directory MUST fail closed with RollbackDetected!
        let err = DurableNodeStore::open(&stale_dir, Some(&pk), hsm.sign_counter())
            .expect_err("stale snapshot must fail closed");
        assert!(matches!(
            err,
            StoreError::RollbackDetected {
                persisted_counter: 1,
                required_min_counter: 2
            }
        ));

        // 4. Tampering a committed journal frame triggers JournalHashMismatch!
        let tamper_dir = fresh_temp_dir("tamper");
        {
            let (mut s, _) = DurableNodeStore::open(&tamper_dir, None, 0).expect("open tamper");
            s.append(&DurableJournalEntry::QuarantineDid(42))
                .expect("append quarantine");
        }
        let mut raw_journal = fs::read(tamper_dir.join(JOURNAL_FILENAME)).expect("read journal");
        let last_idx = raw_journal.len() - 1;
        raw_journal[last_idx] ^= 0xFF;
        fs::write(tamper_dir.join(JOURNAL_FILENAME), &raw_journal).expect("write tampered journal");
        let hash_err =
            DurableNodeStore::open(&tamper_dir, None, 0).expect_err("tampered journal must fail");
        assert!(matches!(
            hash_err,
            StoreError::JournalHashMismatch { seq: 1 }
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&stale_dir);
        let _ = fs::remove_dir_all(&tamper_dir);
    }

    #[test]
    fn write_checkpoint_and_compact_shrinks_journal_recovers_torn_tail_and_enforces_integrity() {
        assert!(u32::from_be_bytes(*COMPACTED_JOURNAL_MAGIC) as usize > MAX_JOURNAL_ENTRY_BYTES);

        let dir = fresh_temp_dir("compact");
        let stale_dir = fresh_temp_dir("compact-stale");
        let anchor_tamper_dir = fresh_temp_dir("compact-anchor-tamper");
        let tail_tamper_dir = fresh_temp_dir("compact-tail-tamper");

        let hsm = MockHardwareEnclaveSigner::from_seed(
            5,
            SigAlg::Ed25519,
            [0x66u8; 32],
            EnclaveKind::SecureEnclave,
            [0x77u8; 32],
            false,
        )
        .expect("provision mock hardware enclave");
        let pk = hsm.public_key();

        let cid1 = blake3_cid(b"test/compact", b"rev-1");
        let cid2 = blake3_cid(b"test/compact", b"rev-2");
        let cid3 = blake3_cid(b"test/compact", b"rev-3");
        let cid4 = blake3_cid(b"test/compact", b"rev-4");

        let (mut store, _) =
            DurableNodeStore::open(&dir, Some(&pk), hsm.sign_counter()).expect("fresh open");

        // Empty batch is a zero-op.
        assert_eq!(store.append_batch(&[]).expect("empty batch"), 0);

        // Batch append 3 entries in one sync_data().
        let seq_after_batch = store
            .append_batch(&[
                DurableJournalEntry::AddRevocation(cid1),
                DurableJournalEntry::AddRevocation(cid2),
                DurableJournalEntry::ConsumeRatchetStep { sender: 7, step: 0 },
            ])
            .expect("append batch");
        assert_eq!(seq_after_batch, 3);
        let uncompacted_len = fs::metadata(store.journal_path())
            .expect("journal meta")
            .len();
        assert!(uncompacted_len > COMPACTED_JOURNAL_HEADER_BYTES as u64);

        // Write checkpoint 1 and compact journal -> shrinks journal.cbor to exact 44 B DMJ1 anchor.
        let mut snap1 = DurableSecuritySnapshot::default();
        snap1.revoked_cids.insert(cid1);
        snap1.revoked_cids.insert(cid2);
        let seal1 = store
            .write_checkpoint_and_compact(&snap1, Some(&hsm))
            .expect("checkpoint 1 and compact")
            .expect("seal 1");
        assert_eq!(seal1.hardware_sign_counter, 1);
        assert_eq!(seal1.journal_seq, 3);

        let compacted_raw = fs::read(store.journal_path()).expect("read compacted journal");
        assert_eq!(compacted_raw.len(), COMPACTED_JOURNAL_HEADER_BYTES);
        assert_eq!(&compacted_raw[..4], COMPACTED_JOURNAL_MAGIC);

        // Snapshot compacted state before advancing further.
        fs::copy(
            dir.join(CHECKPOINT_FILENAME),
            stale_dir.join(CHECKPOINT_FILENAME),
        )
        .expect("copy stale checkpoint");
        fs::copy(dir.join(JOURNAL_FILENAME), stale_dir.join(JOURNAL_FILENAME))
            .expect("copy stale journal");

        // Prepare anchor-tamper copy (flip a bit in the 32 B anchor hash).
        fs::copy(
            dir.join(CHECKPOINT_FILENAME),
            anchor_tamper_dir.join(CHECKPOINT_FILENAME),
        )
        .expect("copy anchor tamper checkpoint");
        let mut bad_anchor = compacted_raw.clone();
        bad_anchor[COMPACTED_JOURNAL_HEADER_BYTES - 1] ^= 0x01;
        fs::write(anchor_tamper_dir.join(JOURNAL_FILENAME), &bad_anchor)
            .expect("write tampered anchor");

        // Append post-compaction entries, advance checkpoint 2, compact again, then append tail.
        let seq4 = store
            .append(&DurableJournalEntry::AddRevocation(cid3))
            .expect("append cid3 after compact");
        assert_eq!(seq4, 4);
        let mut snap2 = snap1.clone();
        snap2.revoked_cids.insert(cid3);
        let seal2 = store
            .write_checkpoint_and_compact(&snap2, Some(&hsm))
            .expect("checkpoint 2 and compact")
            .expect("seal 2");
        assert_eq!(seal2.hardware_sign_counter, 2);
        assert_eq!(seal2.journal_seq, 4);
        assert_eq!(
            fs::metadata(store.journal_path()).expect("meta 2").len(),
            COMPACTED_JOURNAL_HEADER_BYTES as u64
        );

        let seq5 = store
            .append(&DurableJournalEntry::AddRevocation(cid4))
            .expect("append cid4 tail");
        assert_eq!(seq5, 5);
        drop(store);

        // Copy valid compacted + 1-frame tail for frame-tampering check.
        fs::copy(
            dir.join(CHECKPOINT_FILENAME),
            tail_tamper_dir.join(CHECKPOINT_FILENAME),
        )
        .expect("copy tail tamper checkpoint");
        let mut tampered_tail = fs::read(dir.join(JOURNAL_FILENAME)).expect("read tail journal");
        let last_idx = tampered_tail.len() - 1;
        tampered_tail[last_idx] ^= 0xFF;
        fs::write(tail_tamper_dir.join(JOURNAL_FILENAME), &tampered_tail)
            .expect("write tampered tail");

        // Append torn-tail partial write after frame 5.
        {
            let mut jf = OpenOptions::new()
                .append(true)
                .open(dir.join(JOURNAL_FILENAME))
                .expect("open for torn tail");
            jf.write_all(b"\x00\x00\x00\x99truncated-post-compact")
                .expect("write torn tail");
            jf.sync_data().expect("sync torn tail");
        }

        // Reboot recovery succeeds, replays cid4, and truncates torn tail cleanly.
        let (mut reopened, rec) = DurableNodeStore::open(&dir, Some(&pk), hsm.sign_counter())
            .expect("reopen compacted store after torn tail");
        assert!(rec.stats.loaded_checkpoint);
        assert_eq!(rec.stats.journal_seq, 5);
        assert_eq!(rec.stats.persisted_hw_counter, 2);
        assert_eq!(rec.stats.torn_tail_bytes_truncated, 26);
        assert_eq!(
            rec.checkpoint.as_ref().expect("ckpt 2").revoked_cids,
            BTreeSet::from([cid1, cid2, cid3])
        );
        assert_eq!(
            rec.tail_entries,
            vec![DurableJournalEntry::AddRevocation(cid4)]
        );
        assert_eq!(
            reopened
                .append(&DurableJournalEntry::QuarantineDid(99))
                .expect("append after reopen"),
            6
        );

        // Stale compacted snapshot directory MUST fail closed with RollbackDetected.
        let rb_err = DurableNodeStore::open(&stale_dir, Some(&pk), hsm.sign_counter())
            .expect_err("stale compacted dir must fail rollback check");
        assert!(matches!(
            rb_err,
            StoreError::RollbackDetected {
                persisted_counter: 1,
                required_min_counter: 2
            }
        ));

        // Tampered compacted anchor hash MUST fail closed with JournalHashMismatch at ckpt seq 3.
        let anchor_err = DurableNodeStore::open(&anchor_tamper_dir, Some(&pk), 1)
            .expect_err("tampered anchor must fail");
        assert!(matches!(
            anchor_err,
            StoreError::JournalHashMismatch { seq: 3 }
        ));

        // Tampered post-compaction frame 5 MUST fail closed with JournalHashMismatch at seq 5.
        let frame_err = DurableNodeStore::open(&tail_tamper_dir, Some(&pk), 2)
            .expect_err("tampered post-compact frame must fail");
        assert!(matches!(
            frame_err,
            StoreError::JournalHashMismatch { seq: 5 }
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&stale_dir);
        let _ = fs::remove_dir_all(&anchor_tamper_dir);
        let _ = fs::remove_dir_all(&tail_tamper_dir);
    }

    #[tokio::test]
    async fn async_journal_flusher_persists_batched_entries_off_runtime() {
        let dir = fresh_temp_dir("async-flusher");
        let (store, _) = DurableNodeStore::open(&dir, None, 0).expect("open store");
        let store_arc = Arc::new(Mutex::new(store));
        let flusher = AsyncJournalFlusher::spawn(Arc::clone(&store_arc));

        let cid_a = blake3_cid(b"test/flusher", b"a");
        let cid_b = blake3_cid(b"test/flusher", b"b");

        let (r0, r1, r2) = tokio::join!(
            flusher.flush_entries(Vec::new()),
            flusher.flush_entries(vec![
                DurableJournalEntry::AddRevocation(cid_a),
                DurableJournalEntry::ConsumeRatchetStep { sender: 2, step: 0 },
            ]),
            flusher.flush_entries(vec![
                DurableJournalEntry::AddRevocation(cid_b),
                DurableJournalEntry::QuarantineDid(77),
            ]),
        );
        r0.expect("empty flush");
        r1.expect("batch 1 flush");
        r2.expect("batch 2 flush");

        drop(flusher);
        drop(store_arc);

        let (_reopened, rec) = DurableNodeStore::open(&dir, None, 0).expect("reopen flusher dir");
        assert_eq!(rec.stats.journal_seq, 4);
        assert_eq!(rec.tail_entries.len(), 4);
        assert!(
            rec.tail_entries
                .contains(&DurableJournalEntry::AddRevocation(cid_a))
        );
        assert!(
            rec.tail_entries
                .contains(&DurableJournalEntry::AddRevocation(cid_b))
        );
        assert!(
            rec.tail_entries
                .contains(&DurableJournalEntry::QuarantineDid(77))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
