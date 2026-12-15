//! Deterministic, bounded content-addressed `CidCache` (`BTreeMap` only, zero `HashMap`).
//!
//! All cached entries are keyed by their 32-byte raw BLAKE3 digest (`blake3::hash(raw_blob)`),
//! bounded strictly at `MAX_CACHE_ENTRIES = 256` with deterministic LRU eviction, and ONLY
//! populated after BOTH digest verification AND full `sim-core` + `sim-policy` Cedar `Permit`.

use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sim_core::{Cid, Did, KeyRegistry, WireError, from_dag_cbor, to_dag_cbor};
use thiserror::Error;

/// Strict upper bound on cached content-addressed blobs per node.
pub const MAX_CACHE_ENTRIES: usize = 256;

/// Errors raised while verifying, decoding, or inserting content-addressed blobs.
#[derive(Debug, Error)]
pub enum CacheError {
    #[error("BLAKE3 digest mismatch for requested CID")]
    DigestMismatch {
        expected: [u8; 32],
        computed: [u8; 32],
    },
    #[error("DAG-CBOR decode/encode error for cached blob: {0}")]
    Cbor(#[from] WireError),
    #[error("invalid Ed25519 verifying key in cached blob for DID {did}: {reason}")]
    InvalidPublicKey { did: Did, reason: String },
    #[error("hydrated key for DID {did} conflicts with trusted KeyRegistry entry")]
    ConflictingKeyBinding { did: Did },
    #[error("missing Ed25519 verifying key in KeyRegistry for DID {0}")]
    MissingRegistryKey(Did),
    #[error("cache capacity must be non-zero")]
    ZeroCapacity,
}

/// Canonical CBOR payload stored inside `CidCache` for warm-cache CID references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CachedArtifact {
    /// Pre-exchanged root issuer public key binding (referenced by `issuer_card_cid`).
    IssuerCard {
        did: Did,
        public_key: serde_bytes::ByteBuf,
    },
    /// Sorted witness set public key bindings (referenced by `witness_set_cid`).
    WitnessSet { witnesses: Vec<WitnessKeyEntry> },
}

/// Single `(did, Ed25519 public key)` entry inside `CachedArtifact::WitnessSet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessKeyEntry {
    pub did: Did,
    pub public_key: serde_bytes::ByteBuf,
}

impl CachedArtifact {
    /// Construct a canonical `IssuerCard` artifact for `(did, verifying_key)`.
    #[must_use]
    pub fn issuer_card(did: Did, vk: &VerifyingKey) -> Self {
        Self::IssuerCard {
            did,
            public_key: serde_bytes::ByteBuf::from(vk.to_bytes().to_vec()),
        }
    }

    /// Construct a deterministically sorted, deduplicated `WitnessSet` artifact.
    #[must_use]
    pub fn witness_set(entries: &BTreeMap<Did, VerifyingKey>) -> Self {
        let witnesses = entries
            .iter()
            .map(|(&did, vk)| WitnessKeyEntry {
                did,
                public_key: serde_bytes::ByteBuf::from(vk.to_bytes().to_vec()),
            })
            .collect();
        Self::WitnessSet { witnesses }
    }

    /// Encode this artifact to canonical DAG-CBOR and compute its 32-byte `blake3::hash` CID.
    pub fn encode_with_cid(&self) -> Result<([u8; 32], Vec<u8>), WireError> {
        let raw = to_dag_cbor(self)?;
        let digest = *blake3::hash(&raw).as_bytes();
        Ok((digest, raw))
    }

    /// Verify `blake3::hash(raw_blob) == expected_cid` BEFORE decoding canonical DAG-CBOR.
    pub fn verify_and_decode(expected_cid: &[u8; 32], raw_blob: &[u8]) -> Result<Self, CacheError> {
        let computed = *blake3::hash(raw_blob).as_bytes();
        if &computed != expected_cid {
            return Err(CacheError::DigestMismatch {
                expected: *expected_cid,
                computed,
            });
        }
        let artifact: Self = from_dag_cbor(raw_blob)?;
        // Validate every embedded Ed25519 key parses cleanly.
        let _ = artifact.extract_keys()?;
        Ok(artifact)
    }

    /// Extract `(Did, VerifyingKey)` pairs from this artifact.
    pub fn extract_keys(&self) -> Result<BTreeMap<Did, VerifyingKey>, CacheError> {
        let mut out = BTreeMap::new();
        match self {
            Self::IssuerCard { did, public_key } => {
                let bytes: [u8; 32] =
                    public_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| CacheError::InvalidPublicKey {
                            did: *did,
                            reason: format!("expected 32 bytes, got {}", public_key.len()),
                        })?;
                let vk =
                    VerifyingKey::from_bytes(&bytes).map_err(|e| CacheError::InvalidPublicKey {
                        did: *did,
                        reason: e.to_string(),
                    })?;
                out.insert(*did, vk);
            }
            Self::WitnessSet { witnesses } => {
                for entry in witnesses {
                    let bytes: [u8; 32] = entry.public_key.as_slice().try_into().map_err(|_| {
                        CacheError::InvalidPublicKey {
                            did: entry.did,
                            reason: format!("expected 32 bytes, got {}", entry.public_key.len()),
                        }
                    })?;
                    let vk = VerifyingKey::from_bytes(&bytes).map_err(|e| {
                        CacheError::InvalidPublicKey {
                            did: entry.did,
                            reason: e.to_string(),
                        }
                    })?;
                    out.insert(entry.did, vk);
                }
            }
        }
        Ok(out)
    }

    /// Verify that every key in this artifact already exists in the trusted `base_registry`
    /// with identical bytes (forbidding both unauthenticated DID injection and key substitution)
    /// and register into `target`.
    pub fn merge_verified_into(
        &self,
        base_registry: &KeyRegistry,
        target: &mut KeyRegistry,
    ) -> Result<(), CacheError> {
        let keys = self.extract_keys()?;
        for (did, vk) in keys {
            let Some(existing) = base_registry.get(did) else {
                return Err(CacheError::MissingRegistryKey(did));
            };
            if existing.as_bytes() != vk.as_bytes() {
                return Err(CacheError::ConflictingKeyBinding { did });
            }
            target.register(did, vk);
        }
        Ok(())
    }
}

/// Canonical warm-cache CID references and their raw CBOR blobs keyed by `blake3::hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmCacheArtifacts {
    pub issuer_card_cid: Option<Cid>,
    pub witness_set_cid: Option<Cid>,
    pub blobs: BTreeMap<[u8; 32], Vec<u8>>,
}

/// Build the canonical warm-cache `(issuer_card_cid, witness_set_cid, blobs)` set
/// for a `CapabilityBundle` using keys from `registry`.
pub fn build_warm_cache_artifacts(
    bundle: &sim_core::CapabilityBundle,
    registry: &KeyRegistry,
) -> Result<WarmCacheArtifacts, CacheError> {
    let mut blobs = BTreeMap::new();

    let issuer_card_cid = if let Some(root) = bundle.chain.first() {
        let vk = registry
            .get(root.body.issuer)
            .ok_or(CacheError::MissingRegistryKey(root.body.issuer))?;
        let artifact = CachedArtifact::issuer_card(root.body.issuer, vk);
        let (cid_bytes, raw) = artifact.encode_with_cid()?;
        blobs.insert(cid_bytes, raw);
        Some(Cid(cid_bytes))
    } else {
        None
    };

    let witness_set_cid = if !bundle.witnesses.is_empty() {
        let mut w_keys = BTreeMap::new();
        for w in &bundle.witnesses {
            let vk = registry
                .get(w.body.witness)
                .ok_or(CacheError::MissingRegistryKey(w.body.witness))?;
            w_keys.insert(w.body.witness, *vk);
        }
        let artifact = CachedArtifact::witness_set(&w_keys);
        let (cid_bytes, raw) = artifact.encode_with_cid()?;
        blobs.insert(cid_bytes, raw);
        Some(Cid(cid_bytes))
    } else {
        None
    };

    Ok(WarmCacheArtifacts {
        issuer_card_cid,
        witness_set_cid,
        blobs,
    })
}

/// Single verified entry stored in `CidCache`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedBlob {
    pub raw_cbor: Vec<u8>,
    pub inserted_seq: u64,
    pub last_access_seq: u64,
}

/// Deterministic, bounded content-addressed blob cache backed strictly by `BTreeMap`.
#[derive(Debug, Clone)]
pub struct CidCache {
    entries: BTreeMap<[u8; 32], CachedBlob>,
    next_seq: u64,
    max_entries: usize,
}

impl Default for CidCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CidCache {
    /// Construct an empty `CidCache` bounded at `MAX_CACHE_ENTRIES` (256).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            next_seq: 1,
            max_entries: MAX_CACHE_ENTRIES,
        }
    }

    /// Construct a `CidCache` with a custom upper bound (capped at `MAX_CACHE_ENTRIES`).
    pub fn with_max_entries(max_entries: usize) -> Result<Self, CacheError> {
        if max_entries == 0 {
            return Err(CacheError::ZeroCapacity);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            next_seq: 1,
            max_entries: max_entries.min(MAX_CACHE_ENTRIES),
        })
    }

    /// Return the current number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` if no entries are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return the maximum number of entries permitted in this cache.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Return `true` if `cid` is currently cached.
    #[must_use]
    pub fn contains(&self, cid: &[u8; 32]) -> bool {
        self.entries.contains_key(cid)
    }

    /// Immutable lookup without updating LRU access order.
    #[must_use]
    pub fn peek(&self, cid: &[u8; 32]) -> Option<&[u8]> {
        self.entries.get(cid).map(|b| b.raw_cbor.as_slice())
    }

    /// Lookup `cid` and update its deterministic LRU sequence counter.
    pub fn get(&mut self, cid: &[u8; 32]) -> Option<&[u8]> {
        let seq = self.next_seq;
        let entry = self.entries.get_mut(cid)?;
        self.next_seq = seq.saturating_add(1);
        entry.last_access_seq = seq;
        Some(entry.raw_cbor.as_slice())
    }

    /// Verify `blake3::hash(raw_blob) == expected_cid`.
    #[must_use]
    pub fn verify_digest(expected_cid: &[u8; 32], raw_blob: &[u8]) -> bool {
        blake3::hash(raw_blob).as_bytes() == expected_cid
    }

    /// Insert a verified blob after confirming `blake3::hash(raw_blob) == expected_cid`.
    ///
    /// Callers MUST only invoke this after full `sim-core` cryptographic verification
    /// AND `sim-policy` Cedar `Permit`.
    pub fn insert_verified(
        &mut self,
        expected_cid: [u8; 32],
        raw_blob: Vec<u8>,
    ) -> Result<(), CacheError> {
        let computed = *blake3::hash(&raw_blob).as_bytes();
        if computed != expected_cid {
            return Err(CacheError::DigestMismatch {
                expected: expected_cid,
                computed,
            });
        }

        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);

        if let Some(existing) = self.entries.get_mut(&expected_cid) {
            existing.last_access_seq = seq;
            return Ok(());
        }

        if self.entries.len() >= self.max_entries {
            // Deterministic LRU eviction: smallest `(last_access_seq, cid)`.
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(cid, blob)| (blob.last_access_seq, *cid))
                .map(|(cid, _)| *cid)
            {
                self.entries.remove(&evict_key);
            }
        }

        self.entries.insert(
            expected_cid,
            CachedBlob {
                raw_cbor: raw_blob,
                inserted_seq: seq,
                last_access_seq: seq,
            },
        );
        Ok(())
    }

    /// Deterministically evict every cached `CachedArtifact` blob that references `pubkey`
    /// (either in `IssuerCard` or any `WitnessSet` entry), returning the number of evicted entries.
    pub fn evict_referencing_pubkey(&mut self, pubkey: &[u8; 32]) -> usize {
        let mut to_remove = Vec::new();
        for (cid, blob) in &self.entries {
            if let Ok(artifact) = from_dag_cbor::<CachedArtifact>(&blob.raw_cbor)
                && let Ok(keys) = artifact.extract_keys()
                && keys.values().any(|vk| vk.as_bytes() == pubkey)
            {
                to_remove.push(*cid);
            }
        }
        let evicted = to_remove.len();
        for cid in to_remove {
            self.entries.remove(&cid);
        }
        evicted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_lru_eviction_and_digest_check() {
        let mut cache = CidCache::with_max_entries(2).expect("cache");
        let b1 = b"blob-one".to_vec();
        let c1 = *blake3::hash(&b1).as_bytes();
        let b2 = b"blob-two".to_vec();
        let c2 = *blake3::hash(&b2).as_bytes();
        let b3 = b"blob-three".to_vec();
        let c3 = *blake3::hash(&b3).as_bytes();

        cache.insert_verified(c1, b1).expect("insert 1");
        cache.insert_verified(c2, b2).expect("insert 2");
        // Touch c1 so c2 becomes LRU.
        assert!(cache.get(&c1).is_some());
        cache.insert_verified(c3, b3).expect("insert 3");

        assert_eq!(cache.len(), 2);
        assert!(cache.contains(&c1));
        assert!(!cache.contains(&c2));
        assert!(cache.contains(&c3));

        // Tampered digest must be rejected.
        let err = cache
            .insert_verified(c2, b"tampered".to_vec())
            .expect_err("must reject mismatch");
        assert!(matches!(err, CacheError::DigestMismatch { .. }));
        assert_eq!(cache.len(), 2);
    }
}
