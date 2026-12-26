//! Deterministic K-of-N observation signing, equivocation detection, Byzantine outlier
//! filtering, exact integer median consensus, and quorum report verification.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, CryptoError, DaemonKeypair, Did, KeyRegistry, NodeState, SignatureMaterial, SignerBackend,
    Timestamp, WireError, blake3_cid, from_dag_cbor, to_dag_cbor, verify_agile,
};
use thiserror::Error;

/// Domain separation prefix for BLAKE3 CIDs and signatures over [`OracleObservationBody`].
pub const DOMAIN_ORACLE_OBSERVATION: &[u8] = b"daemon-mesh/v1/oracle-observation";

/// Errors returned by oracle observation signing, consensus aggregation, report verification,
/// or live QUIC collection.
#[derive(Debug, Error)]
pub enum OracleError {
    #[error("oracle cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("oracle DAG-CBOR codec error: {0}")]
    Wire(#[from] WireError),
    #[error("unknown oracle feed '{0}'")]
    UnknownFeed(String),
    #[error(
        "insufficient oracle quorum for feed '{feed_id}': collected {collected}, required {required}"
    )]
    InsufficientQuorum {
        feed_id: String,
        collected: usize,
        required: usize,
    },
    #[error("oracle dispersion {observed} exceeded maximum {max_dispersion} for feed '{feed_id}'")]
    DispersionExceeded {
        feed_id: String,
        observed: u64,
        max_dispersion: u64,
    },
    #[error(
        "stale or future oracle observation (observed_at={observed_at}, now={now}, max_age_sec={max_age_sec})"
    )]
    StaleObservation {
        observed_at: Timestamp,
        now: Timestamp,
        max_age_sec: u64,
    },
    #[error("oracle equivocation detected for DID {oracle_did} on feed '{feed_id}' round {round}")]
    EquivocationDetected {
        feed_id: String,
        round: u64,
        oracle_did: Did,
    },
    #[error("oracle QUIC transport error: {0}")]
    Transport(String),
    #[error("invalid oracle wire frame: {0}")]
    InvalidFrame(String),
    #[error("oracle request timed out: {0}")]
    Timeout(String),
}

/// Canonical deterministic observation value reported by an oracle node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ObservationValue {
    /// Exact 32-byte digest (for example, BLAKE3 content hash, state root, or event digest).
    ExactDigest(#[serde(with = "sim_core::cbor::cbor_bytes32")] [u8; 32]),
    /// Deterministic fixed-point / scaled integer reading (zero floating-point arithmetic).
    ScaledInt(i64),
}

/// Unsigned observation body signed by an individual oracle node for `(feed_id, round)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleObservationBody {
    pub feed_id: String,
    pub round: u64,
    pub oracle_did: Did,
    pub observed_at: Timestamp,
    pub value: ObservationValue,
}

/// Domain-separated, BLAKE3 content-addressed, Ed25519 / crypto-agile signed oracle observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedOracleObservation {
    pub cid: Cid,
    pub body: OracleObservationBody,
    #[serde(with = "sim_core::cbor::cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

fn split_agile_signature(sig: SignatureMaterial) -> ([u8; 64], Option<SignatureMaterial>) {
    match sig {
        SignatureMaterial::Ed25519(bytes) => (bytes, None),
        SignatureMaterial::MlDsa44(_) => ([0u8; 64], Some(sig)),
        SignatureMaterial::HybridEd25519MlDsa44 { ed25519, .. } => (ed25519, Some(sig)),
    }
}

impl SignedOracleObservation {
    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and Ed25519 signature via [`DaemonKeypair`].
    pub fn sign(keypair: &DaemonKeypair, body: OracleObservationBody) -> Result<Self, OracleError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_ORACLE_OBSERVATION, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_ORACLE_OBSERVATION, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature: None,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and crypto-agile signature via any
    /// [`SignerBackend`] (software or hardware enclave).
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: OracleObservationBody,
    ) -> Result<Self, OracleError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_ORACLE_OBSERVATION, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_ORACLE_OBSERVATION, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Verify BLAKE3 CID integrity and Ed25519 / crypto-agile signature against `registry`.
    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), OracleError> {
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_ORACLE_OBSERVATION, &body_cbor);
        if computed != self.cid {
            return Err(OracleError::Crypto(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            }));
        }

        let pk = registry
            .get_agile(self.body.oracle_did)
            .ok_or(OracleError::Crypto(CryptoError::UnknownSigner(
                self.body.oracle_did,
            )))?;

        let sig_mat = match &self.pq_signature {
            Some(pq) => {
                if let SignatureMaterial::HybridEd25519MlDsa44 { ed25519, .. } = pq
                    && *ed25519 != self.signature
                {
                    return Err(OracleError::Crypto(CryptoError::InvalidSignature(
                        self.body.oracle_did,
                    )));
                }
                pq.clone()
            }
            None => SignatureMaterial::Ed25519(self.signature),
        };

        verify_agile(
            pk,
            self.body.oracle_did,
            DOMAIN_ORACLE_OBSERVATION,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )?;
        Ok(())
    }
}

/// Cryptographic evidence that a single oracle DID signed two conflicting observations
/// for the same `(feed_id, round)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleEquivocationEvidence {
    pub feed_id: String,
    pub round: u64,
    pub oracle_did: Did,
    pub obs1_cid: Cid,
    pub obs2_cid: Cid,
}

/// Policy thresholds governing K-of-N oracle quorum validity, freshness, and dispersion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleQuorumPolicy {
    pub quorum_k: usize,
    pub max_age_sec: u64,
    pub max_dispersion: u64,
}

/// Verified K-of-N consensus report carrying the exact inlier observations, sorted signer DIDs,
/// deterministic consensus value, and median observation timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleQuorumReport {
    pub feed_id: String,
    pub round: u64,
    pub consensus_value: ObservationValue,
    pub signer_dids: Vec<Did>,
    pub observations: Vec<SignedOracleObservation>,
    pub median_timestamp: Timestamp,
}

impl OracleQuorumReport {
    /// Encode this report into canonical deterministic DAG-CBOR bytes.
    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, OracleError> {
        Ok(to_dag_cbor(self)?)
    }

    /// Decode a canonical DAG-CBOR [`OracleQuorumReport`].
    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, OracleError> {
        Ok(from_dag_cbor(bytes)?)
    }

    /// Return the consensus integer if this report carries [`ObservationValue::ScaledInt`].
    #[must_use]
    pub const fn scaled_int_value(&self) -> Option<i64> {
        match self.consensus_value {
            ObservationValue::ScaledInt(v) => Some(v),
            ObservationValue::ExactDigest(_) => None,
        }
    }

    /// Independently re-verify every attached observation against `registry`, `state`, `now`,
    /// and `policy` (fail-closed on revoked/equivocating signers, stale/future timestamps,
    /// insufficient quorum, dispersion violations, or consensus/metadata tampering).
    pub fn verify(
        &self,
        registry: &KeyRegistry,
        state: &NodeState,
        now: Timestamp,
        policy: &OracleQuorumPolicy,
    ) -> Result<(), OracleError> {
        if policy.quorum_k == 0 {
            return Err(OracleError::InsufficientQuorum {
                feed_id: self.feed_id.clone(),
                collected: self.observations.len(),
                required: 1,
            });
        }
        if self.observations.len() < policy.quorum_k {
            return Err(OracleError::InsufficientQuorum {
                feed_id: self.feed_id.clone(),
                collected: self.observations.len(),
                required: policy.quorum_k,
            });
        }

        let mut seen_by_did: BTreeMap<Did, Cid> = BTreeMap::new();
        let mut timestamps: Vec<Timestamp> = Vec::with_capacity(self.observations.len());
        let mut scaled_values: Vec<i64> = Vec::new();
        let mut digest_values: Vec<[u8; 32]> = Vec::new();

        for obs in &self.observations {
            if obs.body.feed_id != self.feed_id || obs.body.round != self.round {
                return Err(OracleError::InvalidFrame(format!(
                    "observation feed/round mismatch: got ({}, {}), expected ({}, {})",
                    obs.body.feed_id, obs.body.round, self.feed_id, self.round
                )));
            }

            let did = obs.body.oracle_did;
            if state.revoked_dids.contains(&did) || state.equivocators.contains(&did) {
                return Err(OracleError::Crypto(CryptoError::InvalidSignature(did)));
            }

            obs.verify_with_registry(registry)?;

            if let Some(&prev_cid) = seen_by_did.get(&did) {
                if prev_cid != obs.cid {
                    return Err(OracleError::EquivocationDetected {
                        feed_id: self.feed_id.clone(),
                        round: self.round,
                        oracle_did: did,
                    });
                }
                return Err(OracleError::InvalidFrame(format!(
                    "duplicate observation from oracle DID {did} in quorum report"
                )));
            }
            seen_by_did.insert(did, obs.cid);

            if obs.body.observed_at > now
                || now.saturating_sub(obs.body.observed_at) > policy.max_age_sec
            {
                return Err(OracleError::StaleObservation {
                    observed_at: obs.body.observed_at,
                    now,
                    max_age_sec: policy.max_age_sec,
                });
            }

            timestamps.push(obs.body.observed_at);
            match obs.body.value {
                ObservationValue::ScaledInt(v) => scaled_values.push(v),
                ObservationValue::ExactDigest(d) => digest_values.push(d),
            }
        }

        if seen_by_did.len() < policy.quorum_k {
            return Err(OracleError::InsufficientQuorum {
                feed_id: self.feed_id.clone(),
                collected: seen_by_did.len(),
                required: policy.quorum_k,
            });
        }

        let expected_dids: Vec<Did> = seen_by_did.keys().copied().collect();
        if self.signer_dids != expected_dids {
            return Err(OracleError::InvalidFrame(
                "report signer_dids do not match sorted verified observation DIDs".to_owned(),
            ));
        }

        timestamps.sort_unstable();
        let expected_median_ts = exact_median_u64(&timestamps);
        if self.median_timestamp != expected_median_ts {
            return Err(OracleError::InvalidFrame(format!(
                "report median_timestamp {} does not match recomputed {}",
                self.median_timestamp, expected_median_ts
            )));
        }

        match self.consensus_value {
            ObservationValue::ScaledInt(claimed) => {
                if !digest_values.is_empty() || scaled_values.len() != self.observations.len() {
                    return Err(OracleError::InvalidFrame(
                        "mixed observation value variants inside ScaledInt quorum report"
                            .to_owned(),
                    ));
                }
                scaled_values.sort_unstable();
                let min_v = scaled_values[0];
                let max_v = scaled_values[scaled_values.len() - 1];
                let dispersion = max_v.abs_diff(min_v);
                if dispersion > policy.max_dispersion {
                    return Err(OracleError::DispersionExceeded {
                        feed_id: self.feed_id.clone(),
                        observed: dispersion,
                        max_dispersion: policy.max_dispersion,
                    });
                }
                let recomputed = exact_median_i64(&scaled_values);
                if claimed != recomputed {
                    return Err(OracleError::InvalidFrame(format!(
                        "report consensus value {claimed} does not match recomputed median {recomputed}"
                    )));
                }
            }
            ObservationValue::ExactDigest(claimed) => {
                if !scaled_values.is_empty() || digest_values.len() != self.observations.len() {
                    return Err(OracleError::InvalidFrame(
                        "mixed observation value variants inside ExactDigest quorum report"
                            .to_owned(),
                    ));
                }
                if digest_values.iter().any(|d| *d != claimed) {
                    return Err(OracleError::InvalidFrame(
                        "ExactDigest quorum report contains mismatched observation digest"
                            .to_owned(),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Output of [`aggregate_quorum_report`] and [`crate::collect_oracle_quorum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregationOutcome {
    /// Verified K-of-N consensus report if quorum and dispersion criteria were met.
    pub report: Option<OracleQuorumReport>,
    /// Deterministic equivocation evidence for any oracle DID that signed conflicting
    /// observations for the same `(feed_id, round)`.
    pub equivocations: Vec<OracleEquivocationEvidence>,
    /// Number of candidate observations rejected (invalid sig, unknown/revoked/equivocating
    /// DID, wrong feed/round, stale/future timestamp, or equivocation conflict).
    pub rejected_count: usize,
}

pub(crate) fn exact_median_i64(sorted: &[i64]) -> i64 {
    debug_assert!(!sorted.is_empty());
    let n = sorted.len();
    if n.is_multiple_of(2) {
        let lo = sorted[n / 2 - 1];
        let hi = sorted[n / 2];
        // Overflow-free bit-twiddling floor midpoint `floor((lo + hi) / 2)`,
        // verified across `[i64::MIN, i64::MAX]` in `crates/mesh-verus-v2/src/oracle_proofs.rs`.
        (lo & hi) + ((lo ^ hi) >> 1)
    } else {
        sorted[n / 2]
    }
}

pub(crate) fn exact_median_u64(sorted: &[u64]) -> u64 {
    debug_assert!(!sorted.is_empty());
    let n = sorted.len();
    if n.is_multiple_of(2) {
        let a = u128::from(sorted[n / 2 - 1]);
        let b = u128::from(sorted[n / 2]);
        ((a + b) / 2) as u64
    } else {
        sorted[n / 2]
    }
}

fn build_report(
    feed_id: &str,
    round: u64,
    consensus_value: ObservationValue,
    mut inliers: Vec<SignedOracleObservation>,
) -> OracleQuorumReport {
    inliers.sort_by_key(|obs| obs.body.oracle_did);
    let signer_dids: Vec<Did> = inliers.iter().map(|obs| obs.body.oracle_did).collect();
    let mut timestamps: Vec<Timestamp> = inliers.iter().map(|obs| obs.body.observed_at).collect();
    timestamps.sort_unstable();
    let median_timestamp = exact_median_u64(&timestamps);
    OracleQuorumReport {
        feed_id: feed_id.to_owned(),
        round,
        consensus_value,
        signer_dids,
        observations: inliers,
        median_timestamp,
    }
}

/// Deterministically aggregate raw signed oracle observations into a verified K-of-N
/// [`OracleQuorumReport`] while detecting equivocations and filtering Byzantine outliers.
///
/// - Rejects invalid signatures, unknown/revoked/equivocating DIDs in `state`, mismatched
///   `feed_id`/`round`, and stale or future timestamps (`observed_at > now` or
///   `now - observed_at > policy.max_age_sec`).
/// - Detects conflicting signed observations from the same `(feed_id, round, oracle_did)`,
///   emits [`OracleEquivocationEvidence`], and excludes that oracle from quorum.
/// - For [`ObservationValue::ScaledInt`]: sorts valid readings, computes exact deterministic
///   integer median (zero floats), selects the largest contiguous cluster of `>= quorum_k`
///   inliers bracketing the median with `max_inlier.abs_diff(min_inlier) <= policy.max_dispersion`,
///   and builds the [`OracleQuorumReport`] over those verified inliers.
/// - For [`ObservationValue::ExactDigest`]: requires `>= quorum_k` distinct valid oracles
///   agreeing on the identical 32-byte digest.
pub fn aggregate_quorum_report(
    feed_id: &str,
    round: u64,
    observations: &[SignedOracleObservation],
    registry: &KeyRegistry,
    state: &NodeState,
    now: Timestamp,
    policy: &OracleQuorumPolicy,
) -> Result<AggregationOutcome, OracleError> {
    if policy.quorum_k == 0 {
        return Err(OracleError::InsufficientQuorum {
            feed_id: feed_id.to_owned(),
            collected: 0,
            required: 1,
        });
    }

    let mut seen_sig_by_did: BTreeMap<Did, Cid> = BTreeMap::new();
    let mut fresh_by_did: BTreeMap<Did, SignedOracleObservation> = BTreeMap::new();
    let mut equivocated_dids: BTreeSet<Did> = BTreeSet::new();
    let mut equivocations: Vec<OracleEquivocationEvidence> = Vec::new();
    let mut rejected_count: usize = 0;

    for obs in observations {
        if obs.body.feed_id != feed_id || obs.body.round != round {
            rejected_count = rejected_count.saturating_add(1);
            continue;
        }

        let did = obs.body.oracle_did;
        if state.revoked_dids.contains(&did) || state.equivocators.contains(&did) {
            rejected_count = rejected_count.saturating_add(1);
            continue;
        }

        if obs.verify_with_registry(registry).is_err() {
            rejected_count = rejected_count.saturating_add(1);
            continue;
        }

        if equivocated_dids.contains(&did) {
            rejected_count = rejected_count.saturating_add(1);
            continue;
        }

        if let Some(&prev_cid) = seen_sig_by_did.get(&did) {
            if prev_cid == obs.cid {
                // Idempotent duplicate delivery of the exact same signed observation.
                continue;
            }
            equivocations.push(OracleEquivocationEvidence {
                feed_id: feed_id.to_owned(),
                round,
                oracle_did: did,
                obs1_cid: prev_cid,
                obs2_cid: obs.cid,
            });
            equivocated_dids.insert(did);
            if fresh_by_did.remove(&did).is_some() {
                rejected_count = rejected_count.saturating_add(1);
            }
            rejected_count = rejected_count.saturating_add(1);
            continue;
        }
        seen_sig_by_did.insert(did, obs.cid);

        if obs.body.observed_at > now
            || now.saturating_sub(obs.body.observed_at) > policy.max_age_sec
        {
            rejected_count = rejected_count.saturating_add(1);
            continue;
        }

        fresh_by_did.insert(did, obs.clone());
    }

    let mut scaled_obs: Vec<(i64, SignedOracleObservation)> = Vec::new();
    let mut digest_groups: BTreeMap<[u8; 32], Vec<SignedOracleObservation>> = BTreeMap::new();

    for obs in fresh_by_did.into_values() {
        match obs.body.value {
            ObservationValue::ScaledInt(v) => scaled_obs.push((v, obs)),
            ObservationValue::ExactDigest(d) => digest_groups.entry(d).or_default().push(obs),
        }
    }

    // Evaluate ScaledInt candidate (largest contiguous inlier cluster bracketing the median
    // with size >= quorum_k and max_inlier.abs_diff(min_inlier) <= max_dispersion).
    let scaled_candidate: Option<OracleQuorumReport> = if scaled_obs.len() >= policy.quorum_k {
        scaled_obs.sort_by_key(|(v, obs)| (*v, obs.body.oracle_did));
        let all_vals: Vec<i64> = scaled_obs.iter().map(|(v, _)| *v).collect();
        let anchor_median = exact_median_i64(&all_vals);

        let n = scaled_obs.len();
        let mut best: Option<(usize, usize, u64)> = None; // (left, right, dispersion)
        for left in 0..n {
            if all_vals[left] > anchor_median {
                break;
            }
            for right in (left + policy.quorum_k - 1)..n {
                if all_vals[right] < anchor_median {
                    continue;
                }
                let dispersion = all_vals[right].abs_diff(all_vals[left]);
                if dispersion > policy.max_dispersion {
                    break;
                }
                let len = right - left + 1;
                let is_better = match best {
                    None => true,
                    Some((b_left, b_right, b_disp)) => {
                        let b_len = b_right - b_left + 1;
                        len > b_len || (len == b_len && dispersion < b_disp)
                    }
                };
                if is_better {
                    best = Some((left, right, dispersion));
                }
            }
        }

        best.map(|(left, right, _)| {
            let inlier_vals = &all_vals[left..=right];
            let consensus_int = exact_median_i64(inlier_vals);
            let inliers: Vec<SignedOracleObservation> = scaled_obs[left..=right]
                .iter()
                .map(|(_, obs)| obs.clone())
                .collect();
            build_report(
                feed_id,
                round,
                ObservationValue::ScaledInt(consensus_int),
                inliers,
            )
        })
    } else {
        None
    };

    // Evaluate ExactDigest candidate (digest with largest agreement >= quorum_k).
    let digest_candidate: Option<OracleQuorumReport> = digest_groups
        .into_iter()
        .filter(|(_, group)| group.len() >= policy.quorum_k)
        .max_by(|(d1, g1), (d2, g2)| g1.len().cmp(&g2.len()).then_with(|| d2.cmp(d1)))
        .map(|(digest, group)| {
            build_report(feed_id, round, ObservationValue::ExactDigest(digest), group)
        });

    let report = match (scaled_candidate, digest_candidate) {
        (Some(s), Some(d)) => {
            if s.observations.len() >= d.observations.len() {
                Some(s)
            } else {
                Some(d)
            }
        }
        (Some(s), None) => Some(s),
        (None, Some(d)) => Some(d),
        (None, None) => None,
    };

    Ok(AggregationOutcome {
        report,
        equivocations,
        rejected_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Timestamp = 1_700_000_000;

    fn oracle_kp(did: Did) -> DaemonKeypair {
        let mut seed_input = [0u8; 9];
        seed_input[..8].copy_from_slice(&did.to_le_bytes());
        seed_input[8] = 0x4F;
        let seed = *blake3::hash(&seed_input).as_bytes();
        DaemonKeypair::from_seed(did, seed)
    }

    fn empty_node_state() -> NodeState {
        NodeState {
            local_clock: NOW,
            revoked_cids: Vec::new(),
            revoked_dids: Vec::new(),
            trusted_witnesses: Vec::new(),
            trusted_authenticators: Vec::new(),
            known_epochs: Vec::new(),
            equivocators: Vec::new(),
            quorum_k: 2,
            max_chain_depth: 4,
            radius_cm: 200,
            max_witness_age_sec: 30,
            max_presence_age_sec: 30,
            active_root_epoch: 0,
            active_manifest_hash: sim_core::Hash::ZERO,
            active_successor_commitment: sim_core::Hash::ZERO,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: sim_core::DEFAULT_RECOVERY_DELAY_EPOCHS,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: sim_core::DEFAULT_VETO_COOLDOWN_EPOCHS,
            known_root_manifests: Vec::new(),
        }
    }

    fn setup_oracles(dids: &[Did]) -> (Vec<DaemonKeypair>, KeyRegistry, NodeState) {
        let mut registry = KeyRegistry::new();
        let mut kps = Vec::with_capacity(dids.len());
        for &did in dids {
            let kp = oracle_kp(did);
            registry.register(did, kp.verifying_key());
            kps.push(kp);
        }
        let state = empty_node_state();
        (kps, registry, state)
    }

    fn sign_obs(
        kp: &DaemonKeypair,
        feed_id: &str,
        round: u64,
        observed_at: Timestamp,
        value: ObservationValue,
    ) -> SignedOracleObservation {
        SignedOracleObservation::sign(
            kp,
            OracleObservationBody {
                feed_id: feed_id.to_owned(),
                round,
                oracle_did: kp.did(),
                observed_at,
                value,
            },
        )
        .expect("sign observation")
    }

    #[test]
    fn exact_digest_consensus_and_cbor_roundtrip() {
        let (kps, registry, state) = setup_oracles(&[101, 102, 103, 104]);
        let honest_digest = *blake3::hash(b"weather/sensor/ok").as_bytes();
        let rogue_digest = *blake3::hash(b"weather/sensor/forged").as_bytes();

        let obs = vec![
            sign_obs(
                &kps[0],
                "feed/state-root",
                7,
                NOW - 3,
                ObservationValue::ExactDigest(honest_digest),
            ),
            sign_obs(
                &kps[1],
                "feed/state-root",
                7,
                NOW - 2,
                ObservationValue::ExactDigest(honest_digest),
            ),
            sign_obs(
                &kps[2],
                "feed/state-root",
                7,
                NOW - 1,
                ObservationValue::ExactDigest(honest_digest),
            ),
            sign_obs(
                &kps[3],
                "feed/state-root",
                7,
                NOW - 1,
                ObservationValue::ExactDigest(rogue_digest),
            ),
        ];

        let policy = OracleQuorumPolicy {
            quorum_k: 3,
            max_age_sec: 30,
            max_dispersion: 0,
        };
        let out =
            aggregate_quorum_report("feed/state-root", 7, &obs, &registry, &state, NOW, &policy)
                .expect("aggregate exact digest");

        assert!(out.equivocations.is_empty());
        assert_eq!(out.rejected_count, 0);
        let report = out.report.expect("3-of-4 digest quorum must succeed");
        assert_eq!(
            report.consensus_value,
            ObservationValue::ExactDigest(honest_digest)
        );
        assert_eq!(report.signer_dids, vec![101, 102, 103]);
        assert_eq!(report.scaled_int_value(), None);
        assert_eq!(report.median_timestamp, NOW - 2);

        let encoded = report.encode_dag_cbor().expect("encode report");
        assert!(
            encoded.len() < 1200,
            "3-signer ExactDigest quorum report should stay compact (got {} B)",
            encoded.len()
        );
        let decoded = OracleQuorumReport::decode_dag_cbor(&encoded).expect("decode report");
        assert_eq!(decoded, report);
        decoded
            .verify(&registry, &state, NOW, &policy)
            .expect("decoded report must verify");
    }

    #[test]
    fn byzantine_outlier_filtered_and_integer_median_computed() {
        let (kps, registry, state) = setup_oracles(&[201, 202, 203, 204, 205]);
        // 3 honest readings clustered around 65_000, plus 1 low outlier and 1 extreme high outlier.
        let obs = vec![
            sign_obs(
                &kps[0],
                "btc-usd-cents",
                42,
                NOW - 4,
                ObservationValue::ScaledInt(100),
            ),
            sign_obs(
                &kps[1],
                "btc-usd-cents",
                42,
                NOW - 3,
                ObservationValue::ScaledInt(65_000),
            ),
            sign_obs(
                &kps[2],
                "btc-usd-cents",
                42,
                NOW - 2,
                ObservationValue::ScaledInt(65_020),
            ),
            sign_obs(
                &kps[3],
                "btc-usd-cents",
                42,
                NOW - 1,
                ObservationValue::ScaledInt(65_040),
            ),
            sign_obs(
                &kps[4],
                "btc-usd-cents",
                42,
                NOW,
                ObservationValue::ScaledInt(999_999_999),
            ),
        ];

        let policy = OracleQuorumPolicy {
            quorum_k: 3,
            max_age_sec: 30,
            max_dispersion: 50,
        };
        let out =
            aggregate_quorum_report("btc-usd-cents", 42, &obs, &registry, &state, NOW, &policy)
                .expect("aggregate scaled int");

        let report = out.report.expect("3 honest inliers must form quorum");
        assert_eq!(report.scaled_int_value(), Some(65_020));
        assert_eq!(report.signer_dids, vec![202, 203, 204]);
        assert_eq!(report.median_timestamp, NOW - 2);
        report
            .verify(&registry, &state, NOW, &policy)
            .expect("inlier report must verify");
    }

    #[test]
    fn dispersion_exceeded_fails_closed() {
        let (kps, registry, state) = setup_oracles(&[301, 302, 303]);
        let obs = vec![
            sign_obs(
                &kps[0],
                "temp-mc",
                1,
                NOW,
                ObservationValue::ScaledInt(1_000),
            ),
            sign_obs(
                &kps[1],
                "temp-mc",
                1,
                NOW,
                ObservationValue::ScaledInt(2_500),
            ),
            sign_obs(
                &kps[2],
                "temp-mc",
                1,
                NOW,
                ObservationValue::ScaledInt(4_000),
            ),
        ];

        let policy = OracleQuorumPolicy {
            quorum_k: 3,
            max_age_sec: 30,
            max_dispersion: 500,
        };
        let out = aggregate_quorum_report("temp-mc", 1, &obs, &registry, &state, NOW, &policy)
            .expect("aggregate");
        assert!(out.report.is_none(), "excess dispersion must fail closed");

        // Crafting a report with wide dispersion must be rejected by OracleQuorumReport::verify.
        let wide_report = build_report("temp-mc", 1, ObservationValue::ScaledInt(2_500), obs);
        let err = wide_report
            .verify(&registry, &state, NOW, &policy)
            .expect_err("wide dispersion report must fail verification");
        assert!(matches!(
            err,
            OracleError::DispersionExceeded {
                observed: 3_000,
                max_dispersion: 500,
                ..
            }
        ));
    }

    #[test]
    fn equivocation_emits_evidence_and_excludes_oracle_from_quorum() {
        let (kps, registry, state) = setup_oracles(&[401, 402, 403]);
        // Oracle 401 signs two conflicting readings for the same (feed, round).
        let obs1_a = sign_obs(
            &kps[0],
            "fx/eur",
            9,
            NOW,
            ObservationValue::ScaledInt(10_800),
        );
        let obs1_b = sign_obs(
            &kps[0],
            "fx/eur",
            9,
            NOW,
            ObservationValue::ScaledInt(10_900),
        );
        let obs2 = sign_obs(
            &kps[1],
            "fx/eur",
            9,
            NOW,
            ObservationValue::ScaledInt(10_805),
        );
        let obs3 = sign_obs(
            &kps[2],
            "fx/eur",
            9,
            NOW,
            ObservationValue::ScaledInt(10_810),
        );

        let policy = OracleQuorumPolicy {
            quorum_k: 3,
            max_age_sec: 30,
            max_dispersion: 200,
        };
        let out = aggregate_quorum_report(
            "fx/eur",
            9,
            &[obs1_a.clone(), obs1_b.clone(), obs2, obs3],
            &registry,
            &state,
            NOW,
            &policy,
        )
        .expect("aggregate with equivocation");

        assert!(
            out.report.is_none(),
            "excluding equivocating oracle drops signers from 3 to 2"
        );
        assert_eq!(out.equivocations.len(), 1);
        assert_eq!(
            out.equivocations[0],
            OracleEquivocationEvidence {
                feed_id: "fx/eur".to_owned(),
                round: 9,
                oracle_did: 401,
                obs1_cid: obs1_a.cid,
                obs2_cid: obs1_b.cid,
            }
        );
        assert_eq!(out.rejected_count, 2);
    }

    #[test]
    fn filters_revoked_equivocator_stale_future_and_tampered_observations() {
        let (kps, registry, mut state) = setup_oracles(&[501, 502, 503, 504, 505, 506]);
        state.revoked_dids.push(503);
        state.equivocators.push(504);

        let mut tampered = sign_obs(&kps[5], "price", 3, NOW, ObservationValue::ScaledInt(500));
        tampered.signature[0] ^= 0xFF;

        let obs = vec![
            sign_obs(
                &kps[0],
                "price",
                3,
                NOW - 5,
                ObservationValue::ScaledInt(500),
            ),
            sign_obs(
                &kps[1],
                "price",
                3,
                NOW - 2,
                ObservationValue::ScaledInt(504),
            ),
            // Revoked DID 503
            sign_obs(
                &kps[2],
                "price",
                3,
                NOW - 1,
                ObservationValue::ScaledInt(502),
            ),
            // Quarantined equivocator DID 504
            sign_obs(
                &kps[3],
                "price",
                3,
                NOW - 1,
                ObservationValue::ScaledInt(502),
            ),
            // Stale timestamp (> max_age_sec = 30)
            sign_obs(
                &kps[4],
                "price",
                3,
                NOW - 60,
                ObservationValue::ScaledInt(502),
            ),
            // Tampered signature
            tampered,
            // Future timestamp (> NOW) from oracle 505 on same round? Use fresh unknown DID instead.
            sign_obs(
                &oracle_kp(999),
                "price",
                3,
                NOW + 10,
                ObservationValue::ScaledInt(502),
            ),
        ];

        let policy = OracleQuorumPolicy {
            quorum_k: 2,
            max_age_sec: 30,
            max_dispersion: 20,
        };
        let out = aggregate_quorum_report("price", 3, &obs, &registry, &state, NOW, &policy)
            .expect("aggregate filtered");

        let report = out.report.expect("2 clean oracles meet quorum_k=2");
        assert_eq!(report.signer_dids, vec![501, 502]);
        assert_eq!(report.scaled_int_value(), Some(502));
        assert_eq!(out.rejected_count, 5);
        report
            .verify(&registry, &state, NOW, &policy)
            .expect("clean report must verify");

        // Advancing `now` beyond `max_age_sec` makes verify fail with StaleObservation.
        let stale_err = report
            .verify(&registry, &state, NOW + 100, &policy)
            .expect_err("stale report must fail verify");
        assert!(matches!(stale_err, OracleError::StaleObservation { .. }));
    }

    #[test]
    fn negative_even_length_floor_median_matches_verus_proofs() {
        assert_eq!(exact_median_i64(&[-2, -1]), -2);
        assert_eq!(exact_median_i64(&[i64::MIN, i64::MAX]), -1);
        assert_eq!(exact_median_i64(&[i64::MIN, i64::MIN]), i64::MIN);
        assert_eq!(exact_median_i64(&[i64::MAX, i64::MAX]), i64::MAX);

        let (kps, registry, state) = setup_oracles(&[601, 602, 603, 604]);
        let obs = vec![
            sign_obs(
                &kps[0],
                "ofi-purified-i64",
                1,
                NOW - 1,
                ObservationValue::ScaledInt(-2),
            ),
            sign_obs(
                &kps[1],
                "ofi-purified-i64",
                1,
                NOW - 1,
                ObservationValue::ScaledInt(-1),
            ),
            sign_obs(
                &kps[2],
                "ofi-purified-i64",
                1,
                NOW - 1,
                ObservationValue::ScaledInt(0),
            ),
            sign_obs(
                &kps[3],
                "ofi-purified-i64",
                1,
                NOW - 1,
                ObservationValue::ScaledInt(100),
            ),
        ];
        let policy = OracleQuorumPolicy {
            quorum_k: 2,
            max_age_sec: 30,
            max_dispersion: 1,
        };
        let out =
            aggregate_quorum_report("ofi-purified-i64", 1, &obs, &registry, &state, NOW, &policy)
                .expect("aggregate negative floor median");
        let report = out.report.expect("quorum met");
        assert_eq!(report.scaled_int_value(), Some(-2));
        report
            .verify(&registry, &state, NOW, &policy)
            .expect("report verifies under floor median");
    }
}
