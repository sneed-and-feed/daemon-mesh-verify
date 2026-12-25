//! Deterministic, bounded content-addressed `CidCache` (`BTreeMap` only, zero `HashMap`).
//!
//! All cached entries are keyed by their 32-byte raw BLAKE3 digest (`blake3::hash(raw_blob)`),
//! bounded strictly at `MAX_CACHE_ENTRIES = 256` with deterministic LRU eviction, and ONLY
//! populated after BOTH digest verification AND full `sim-core` + `sim-policy` Cedar `Permit`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sim_core::{Cid, Did, KeyRegistry, PublicKeyMaterial, WireError, from_dag_cbor, to_dag_cbor};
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
    #[error("invalid public key in cached blob for DID {did}: {reason}")]
    InvalidPublicKey { did: Did, reason: String },
    #[error("hydrated key for DID {did} conflicts with trusted KeyRegistry entry")]
    ConflictingKeyBinding { did: Did },
    #[error("missing verifying key in KeyRegistry for DID {0}")]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_public_key: Option<PublicKeyMaterial>,
    },
    /// Sorted witness set public key bindings (referenced by `witness_set_cid`).
    WitnessSet { witnesses: Vec<WitnessKeyEntry> },
}

/// Single `(did, public key)` entry inside `CachedArtifact::WitnessSet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessKeyEntry {
    pub did: Did,
    pub public_key: serde_bytes::ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<PublicKeyMaterial>,
}

fn decode_agile_entry(
    did: Did,
    public_key: &[u8],
    pq_public_key: Option<&PublicKeyMaterial>,
) -> Result<PublicKeyMaterial, CacheError> {
    if let Some(pk) = pq_public_key {
        pk.validate().map_err(|e| CacheError::InvalidPublicKey {
            did,
            reason: e.to_string(),
        })?;
        match pk {
            PublicKeyMaterial::Ed25519(bytes) => {
                if public_key != bytes {
                    return Err(CacheError::InvalidPublicKey {
                        did,
                        reason: "classic public_key bytes mismatch pq_public_key".to_owned(),
                    });
                }
            }
            PublicKeyMaterial::HybridEd25519MlDsa44 { ed25519, .. } => {
                if public_key != ed25519 {
                    return Err(CacheError::InvalidPublicKey {
                        did,
                        reason: "hybrid ed25519 prefix mismatch".to_owned(),
                    });
                }
            }
            PublicKeyMaterial::MlDsa44(_) => {}
        }
        return Ok(pk.clone());
    }
    let bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| CacheError::InvalidPublicKey {
            did,
            reason: format!("expected 32 bytes, got {}", public_key.len()),
        })?;
    let _ = VerifyingKey::from_bytes(&bytes).map_err(|e| CacheError::InvalidPublicKey {
        did,
        reason: e.to_string(),
    })?;
    Ok(PublicKeyMaterial::Ed25519(bytes))
}

impl CachedArtifact {
    /// Construct a canonical classic Ed25519 `IssuerCard` artifact for `(did, verifying_key)`.
    #[must_use]
    pub fn issuer_card(did: Did, vk: &VerifyingKey) -> Self {
        Self::IssuerCard {
            did,
            public_key: serde_bytes::ByteBuf::from(vk.to_bytes().to_vec()),
            pq_public_key: None,
        }
    }

    /// Construct a crypto-agile `IssuerCard` artifact (classic Ed25519 CBOR bytes preserved when `Ed25519`).
    #[must_use]
    pub fn issuer_card_agile(did: Did, pk: &PublicKeyMaterial) -> Self {
        match pk {
            PublicKeyMaterial::Ed25519(bytes) => Self::IssuerCard {
                did,
                public_key: serde_bytes::ByteBuf::from(bytes.to_vec()),
                pq_public_key: None,
            },
            PublicKeyMaterial::HybridEd25519MlDsa44 { ed25519, .. } => Self::IssuerCard {
                did,
                public_key: serde_bytes::ByteBuf::from(ed25519.to_vec()),
                pq_public_key: Some(pk.clone()),
            },
            PublicKeyMaterial::MlDsa44(_) => Self::IssuerCard {
                did,
                public_key: serde_bytes::ByteBuf::from(vec![0u8; 32]),
                pq_public_key: Some(pk.clone()),
            },
        }
    }

    /// Construct a deterministically sorted, deduplicated classic Ed25519 `WitnessSet` artifact.
    #[must_use]
    pub fn witness_set(entries: &BTreeMap<Did, VerifyingKey>) -> Self {
        let witnesses = entries
            .iter()
            .map(|(&did, vk)| WitnessKeyEntry {
                did,
                public_key: serde_bytes::ByteBuf::from(vk.to_bytes().to_vec()),
                pq_public_key: None,
            })
            .collect();
        Self::WitnessSet { witnesses }
    }

    /// Construct a deterministically sorted, deduplicated crypto-agile `WitnessSet` artifact.
    #[must_use]
    pub fn witness_set_agile(entries: &BTreeMap<Did, PublicKeyMaterial>) -> Self {
        let witnesses = entries
            .iter()
            .map(|(&did, pk)| match pk {
                PublicKeyMaterial::Ed25519(bytes) => WitnessKeyEntry {
                    did,
                    public_key: serde_bytes::ByteBuf::from(bytes.to_vec()),
                    pq_public_key: None,
                },
                PublicKeyMaterial::HybridEd25519MlDsa44 { ed25519, .. } => WitnessKeyEntry {
                    did,
                    public_key: serde_bytes::ByteBuf::from(ed25519.to_vec()),
                    pq_public_key: Some(pk.clone()),
                },
                PublicKeyMaterial::MlDsa44(_) => WitnessKeyEntry {
                    did,
                    public_key: serde_bytes::ByteBuf::from(vec![0u8; 32]),
                    pq_public_key: Some(pk.clone()),
                },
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
        // Validate every embedded key (Ed25519 or PQ/hybrid) parses cleanly.
        let _ = artifact.extract_agile_keys()?;
        Ok(artifact)
    }

    /// Extract classic Ed25519 `(Did, VerifyingKey)` pairs from this artifact.
    pub fn extract_keys(&self) -> Result<BTreeMap<Did, VerifyingKey>, CacheError> {
        let agile = self.extract_agile_keys()?;
        let mut out = BTreeMap::new();
        for (did, pk) in agile {
            let bytes = pk
                .ed25519_bytes()
                .ok_or_else(|| CacheError::InvalidPublicKey {
                    did,
                    reason: format!(
                        "key algorithm {} has no Ed25519 component",
                        pk.alg().as_str()
                    ),
                })?;
            let vk = VerifyingKey::from_bytes(bytes).map_err(|e| CacheError::InvalidPublicKey {
                did,
                reason: e.to_string(),
            })?;
            out.insert(did, vk);
        }
        Ok(out)
    }

    /// Extract crypto-agile `(Did, PublicKeyMaterial)` pairs from this artifact.
    pub fn extract_agile_keys(&self) -> Result<BTreeMap<Did, PublicKeyMaterial>, CacheError> {
        let mut out = BTreeMap::new();
        match self {
            Self::IssuerCard {
                did,
                public_key,
                pq_public_key,
            } => {
                let pk = decode_agile_entry(*did, public_key.as_slice(), pq_public_key.as_ref())?;
                out.insert(*did, pk);
            }
            Self::WitnessSet { witnesses } => {
                for entry in witnesses {
                    let pk = decode_agile_entry(
                        entry.did,
                        entry.public_key.as_slice(),
                        entry.pq_public_key.as_ref(),
                    )?;
                    out.insert(entry.did, pk);
                }
            }
        }
        Ok(out)
    }

    /// Verify that every key in this artifact already exists in the trusted `base_registry`
    /// with identical material (forbidding both unauthenticated DID injection and key substitution)
    /// and register into `target`.
    pub fn merge_verified_into(
        &self,
        base_registry: &KeyRegistry,
        target: &mut KeyRegistry,
    ) -> Result<(), CacheError> {
        let keys = self.extract_agile_keys()?;
        for (did, pk) in keys {
            let Some(existing) = base_registry.get_agile(did) else {
                return Err(CacheError::MissingRegistryKey(did));
            };
            if existing != &pk {
                return Err(CacheError::ConflictingKeyBinding { did });
            }
            target.insert_agile(did, pk);
        }
        Ok(())
    }

    /// Verify that every key in this artifact already exists in the trusted `base_registry`
    /// with identical material (forbidding both unauthenticated DID injection and key substitution),
    /// without requiring a mutable cloned `KeyRegistry`.
    pub fn verify_against_registry(&self, base_registry: &KeyRegistry) -> Result<(), CacheError> {
        let keys = self.extract_agile_keys()?;
        for (did, pk) in keys {
            let Some(existing) = base_registry.get_agile(did) else {
                return Err(CacheError::MissingRegistryKey(did));
            };
            if existing != &pk {
                return Err(CacheError::ConflictingKeyBinding { did });
            }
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
/// for a `CapabilityBundle` using crypto-agile keys from `registry`.
pub fn build_warm_cache_artifacts(
    bundle: &sim_core::CapabilityBundle,
    registry: &KeyRegistry,
) -> Result<WarmCacheArtifacts, CacheError> {
    let mut blobs = BTreeMap::new();

    let issuer_card_cid = if let Some(root) = bundle.chain.first() {
        let pk = registry
            .get_agile(root.body.issuer)
            .ok_or(CacheError::MissingRegistryKey(root.body.issuer))?;
        let artifact = CachedArtifact::issuer_card_agile(root.body.issuer, pk);
        let (cid_bytes, raw) = artifact.encode_with_cid()?;
        blobs.insert(cid_bytes, raw);
        Some(Cid(cid_bytes))
    } else {
        None
    };

    let witness_set_cid = if !bundle.witnesses.is_empty() {
        let mut w_keys = BTreeMap::new();
        for w in &bundle.witnesses {
            let pk = registry
                .get_agile(w.body.witness)
                .ok_or(CacheError::MissingRegistryKey(w.body.witness))?;
            w_keys.insert(w.body.witness, pk.clone());
        }
        let artifact = CachedArtifact::witness_set_agile(&w_keys);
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
#[derive(Debug)]
pub struct CachedBlob {
    pub raw_cbor: Vec<u8>,
    pub parsed: Option<Arc<CachedArtifact>>,
    pub inserted_seq: u64,
    last_access_seq: AtomicU64,
}

impl CachedBlob {
    /// Return the most recently recorded LRU access sequence number.
    #[must_use]
    pub fn last_access_seq(&self) -> u64 {
        self.last_access_seq.load(Ordering::Relaxed)
    }
}

impl Clone for CachedBlob {
    fn clone(&self) -> Self {
        Self {
            raw_cbor: self.raw_cbor.clone(),
            parsed: self.parsed.clone(),
            inserted_seq: self.inserted_seq,
            last_access_seq: AtomicU64::new(self.last_access_seq.load(Ordering::Relaxed)),
        }
    }
}

impl PartialEq for CachedBlob {
    fn eq(&self, other: &Self) -> bool {
        self.raw_cbor == other.raw_cbor
            && self.inserted_seq == other.inserted_seq
            && self.last_access_seq.load(Ordering::Relaxed)
                == other.last_access_seq.load(Ordering::Relaxed)
    }
}

impl Eq for CachedBlob {}

/// Deterministic, bounded content-addressed blob cache backed strictly by `BTreeMap`.
#[derive(Debug)]
pub struct CidCache {
    entries: BTreeMap<[u8; 32], CachedBlob>,
    next_seq: AtomicU64,
    max_entries: usize,
}

impl Clone for CidCache {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            next_seq: AtomicU64::new(self.next_seq.load(Ordering::Relaxed)),
            max_entries: self.max_entries,
        }
    }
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
            next_seq: AtomicU64::new(1),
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
            next_seq: AtomicU64::new(1),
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
        let entry = self.entries.get(cid)?;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        entry.last_access_seq.store(seq, Ordering::Relaxed);
        Some(entry.raw_cbor.as_slice())
    }

    /// Lookup a pre-parsed `CachedArtifact` under a shared `&self` reference,
    /// updating the atomic LRU sequence counter without requiring a write lock
    /// and avoiding BLAKE3/CBOR re-decoding on warm cache hits.
    #[must_use]
    pub fn get_parsed(&self, cid: &[u8; 32]) -> Option<Arc<CachedArtifact>> {
        let entry = self.entries.get(cid)?;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        entry.last_access_seq.store(seq, Ordering::Relaxed);
        entry.parsed.as_ref().map(Arc::clone)
    }

    /// Verify `blake3::hash(raw_blob) == expected_cid`.
    #[must_use]
    pub fn verify_digest(expected_cid: &[u8; 32], raw_blob: &[u8]) -> bool {
        blake3::hash(raw_blob).as_bytes() == expected_cid
    }

    /// Insert a verified blob after confirming `blake3::hash(raw_blob) == expected_cid`.
    ///
    /// Pre-parses `CachedArtifact` once on insertion so warm lookups via [`Self::get_parsed`]
    /// avoid repeated BLAKE3 hashing and DAG-CBOR decoding.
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

        let parsed = from_dag_cbor::<CachedArtifact>(&raw_blob)
            .ok()
            .filter(|art| art.extract_agile_keys().is_ok())
            .map(Arc::new);

        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);

        if let Some(existing) = self.entries.get_mut(&expected_cid) {
            existing.last_access_seq.store(seq, Ordering::Relaxed);
            if existing.parsed.is_none() && parsed.is_some() {
                existing.parsed = parsed;
            }
            return Ok(());
        }

        if self.entries.len() >= self.max_entries {
            // Deterministic LRU eviction: smallest `(last_access_seq, cid)`.
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(cid, blob)| (blob.last_access_seq.load(Ordering::Relaxed), *cid))
                .map(|(cid, _)| *cid)
            {
                self.entries.remove(&evict_key);
            }
        }

        self.entries.insert(
            expected_cid,
            CachedBlob {
                raw_cbor: raw_blob,
                parsed,
                inserted_seq: seq,
                last_access_seq: AtomicU64::new(seq),
            },
        );
        Ok(())
    }

    /// Deterministically evict every cached `CachedArtifact` blob that references `pubkey`
    /// (either in `IssuerCard` or any `WitnessSet` entry), returning the number of evicted entries.
    pub fn evict_referencing_pubkey(&mut self, pubkey: &[u8; 32]) -> usize {
        let mut to_remove = Vec::new();
        for (cid, blob) in &self.entries {
            if let Some(artifact) = blob.parsed.as_deref()
                && let Ok(keys) = artifact.extract_agile_keys()
                && keys.values().any(|pk| pk.ed25519_bytes() == Some(pubkey))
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

    /// Deterministically evict every cached `CachedArtifact` blob that references `pk`
    /// (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`), returning the number of evicted entries.
    pub fn evict_referencing_agile_pubkey(&mut self, pk: &PublicKeyMaterial) -> usize {
        let mut to_remove = Vec::new();
        for (cid, blob) in &self.entries {
            if let Some(artifact) = blob.parsed.as_deref()
                && let Ok(keys) = artifact.extract_agile_keys()
                && keys.values().any(|entry| entry == pk)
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

    #[test]
    fn read_lock_get_parsed_hits_preparsed_artifact_and_updates_lru() {
        let mut cache = CidCache::with_max_entries(2).expect("cache");
        let kp1 = sim_core::DaemonKeypair::from_seed(1, [1u8; 32]);
        let kp2 = sim_core::DaemonKeypair::from_seed(2, [2u8; 32]);
        let kp3 = sim_core::DaemonKeypair::from_seed(3, [3u8; 32]);

        let a1 = CachedArtifact::issuer_card(1, &kp1.verifying_key());
        let a2 = CachedArtifact::issuer_card(2, &kp2.verifying_key());
        let a3 = CachedArtifact::issuer_card(3, &kp3.verifying_key());

        let (c1, raw1) = a1.encode_with_cid().expect("encode 1");
        let (c2, raw2) = a2.encode_with_cid().expect("encode 2");
        let (c3, raw3) = a3.encode_with_cid().expect("encode 3");

        cache.insert_verified(c1, raw1).expect("insert 1");
        cache.insert_verified(c2, raw2).expect("insert 2");

        // Shared reference lookup must return pre-parsed artifact and bump LRU seq of c1.
        let shared_ref: &CidCache = &cache;
        let hit = shared_ref.get_parsed(&c1).expect("pre-parsed hit");
        assert_eq!(*hit, a1);

        // Inserting c3 must evict c2 (LRU), preserving c1.
        cache.insert_verified(c3, raw3).expect("insert 3");
        assert!(cache.contains(&c1));
        assert!(!cache.contains(&c2));
        assert!(cache.contains(&c3));
    }
}
