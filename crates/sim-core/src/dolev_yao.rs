//! Explicit symbolic Dolev-Yao payload hashing and oracle verification
//! mirroring `lean/DaemonSpec/DolevYao.lean` bit-for-bit.

use crate::types::{
    Delegation, Did, DistanceCm, EpochHeader, GuardianApproval, GuardianClass, GuardianEntry, Hash,
    OracleEntry, RecoveryVeto, RootManifest, ScopeEntry, SeqNo, Sig, Timestamp,
    UserPresenceAttestation, WitnessReceipt,
};

const FNV_OFFSET_BASIS: u64 = 14_695_981_039_346_656_037;
const FNV_PRIME: u64 = 1_099_511_628_211;
const HASH_MASK_53: u64 = 0x001F_FFFF_FFFF_FFFF;

/// Signable protocol payloads mirroring `DaemonSpec.SignedPayload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedPayload<'a> {
    Delegation {
        cid: Hash,
        issuer: Did,
        audience: Did,
        scope: &'a [ScopeEntry],
        not_before: Timestamp,
        expiry: Timestamp,
        parent_cid: Option<Hash>,
    },
    Witness {
        witness: Did,
        subject: Did,
        epoch_hash: Hash,
        distance_cm: DistanceCm,
        timestamp: Timestamp,
    },
    Epoch {
        author: Did,
        seq: SeqNo,
        parents: &'a [Hash],
        timestamp: Timestamp,
        root_hash: Hash,
    },
    Revocation {
        target_cid: Option<Hash>,
        target_did: Option<Did>,
        issuer: Did,
        timestamp: Timestamp,
    },
    UserPresence {
        authenticator: Did,
        subject: Did,
        challenge_hash: Hash,
        attested_at: Timestamp,
        user_verified: bool,
    },
    RootManifest {
        epoch: u64,
        root_did: Did,
        manifest_hash: Hash,
        prev_manifest_hash: Option<Hash>,
        successor_commitment: Hash,
        guardians: &'a [GuardianEntry],
        guardian_threshold: u64,
        carried_devices: &'a [Did],
        recovery_delay_epochs: u64,
        veto_cooldown_epochs: u64,
    },
    RootTransition {
        prev_epoch: u64,
        next_epoch: u64,
        new_root_did: Did,
        new_manifest_hash: Hash,
    },
    GuardianApproval {
        guardian: Did,
        target_epoch: u64,
        target_manifest_hash: Hash,
    },
    RecoveryVeto {
        root_did: Did,
        epoch: u64,
        target_manifest_hash: Hash,
        veto_checkpoint_epoch: u64,
    },
}

#[inline]
#[must_use]
const fn fnv_mix_u64(acc: u64, v: u64) -> u64 {
    let h0 = (acc ^ (v & 0xFF)).wrapping_mul(FNV_PRIME);
    let h1 = (h0 ^ ((v >> 8) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h2 = (h1 ^ ((v >> 16) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h3 = (h2 ^ ((v >> 24) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h4 = (h3 ^ ((v >> 32) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h5 = (h4 ^ ((v >> 40) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h6 = (h5 ^ ((v >> 48) & 0xFF)).wrapping_mul(FNV_PRIME);
    (h6 ^ ((v >> 56) & 0xFF)).wrapping_mul(FNV_PRIME)
}

#[inline]
#[must_use]
const fn fnv_mix_option_u64(acc: u64, v: Option<u64>) -> u64 {
    match v {
        None => fnv_mix_u64(acc, 0),
        Some(n) => fnv_mix_u64(fnv_mix_u64(acc, 1), n),
    }
}

#[must_use]
fn fnv_mix_scope(acc: u64, scope: &[ScopeEntry]) -> u64 {
    let mut h = fnv_mix_u64(acc, scope.len() as u64);
    for entry in scope {
        h = fnv_mix_u64(h, entry.action);
        h = fnv_mix_u64(h, entry.resource_mask);
    }
    h
}

#[must_use]
fn fnv_mix_u64_slice(acc: u64, xs: &[u64]) -> u64 {
    let mut h = fnv_mix_u64(acc, xs.len() as u64);
    for &x in xs {
        h = fnv_mix_u64(h, x);
    }
    h
}

#[must_use]
fn fnv_mix_guardians(acc: u64, gs: &[GuardianEntry]) -> u64 {
    let mut h = fnv_mix_u64(acc, gs.len() as u64);
    for g in gs {
        h = fnv_mix_u64(h, g.did);
        let tag = match g.gclass {
            GuardianClass::Human => 1,
            GuardianClass::Device => 2,
        };
        h = fnv_mix_u64(h, tag);
    }
    h
}

/// Deterministic domain-separated symbolic hash matching `DaemonSpec.payloadHash` bit-for-bit.
#[must_use]
pub fn payload_hash(payload: &SignedPayload<'_>) -> Hash {
    let raw = match *payload {
        SignedPayload::Delegation {
            cid,
            issuer,
            audience,
            scope,
            not_before,
            expiry,
            parent_cid,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 1);
            let h = fnv_mix_u64(h, cid);
            let h = fnv_mix_u64(h, issuer);
            let h = fnv_mix_u64(h, audience);
            let h = fnv_mix_scope(h, scope);
            let h = fnv_mix_u64(h, not_before);
            let h = fnv_mix_u64(h, expiry);
            fnv_mix_option_u64(h, parent_cid)
        }
        SignedPayload::Witness {
            witness,
            subject,
            epoch_hash,
            distance_cm,
            timestamp,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 2);
            let h = fnv_mix_u64(h, witness);
            let h = fnv_mix_u64(h, subject);
            let h = fnv_mix_u64(h, epoch_hash);
            let h = fnv_mix_u64(h, distance_cm);
            fnv_mix_u64(h, timestamp)
        }
        SignedPayload::Epoch {
            author,
            seq,
            parents,
            timestamp,
            root_hash,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 3);
            let h = fnv_mix_u64(h, author);
            let h = fnv_mix_u64(h, seq);
            let h = fnv_mix_u64_slice(h, parents);
            let h = fnv_mix_u64(h, timestamp);
            fnv_mix_u64(h, root_hash)
        }
        SignedPayload::Revocation {
            target_cid,
            target_did,
            issuer,
            timestamp,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 4);
            let h = fnv_mix_option_u64(h, target_cid);
            let h = fnv_mix_option_u64(h, target_did);
            let h = fnv_mix_u64(h, issuer);
            fnv_mix_u64(h, timestamp)
        }
        SignedPayload::UserPresence {
            authenticator,
            subject,
            challenge_hash,
            attested_at,
            user_verified,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 5);
            let h = fnv_mix_u64(h, authenticator);
            let h = fnv_mix_u64(h, subject);
            let h = fnv_mix_u64(h, challenge_hash);
            let h = fnv_mix_u64(h, attested_at);
            fnv_mix_u64(h, u64::from(user_verified))
        }
        SignedPayload::RootManifest {
            epoch,
            root_did,
            manifest_hash,
            prev_manifest_hash,
            successor_commitment,
            guardians,
            guardian_threshold,
            carried_devices,
            recovery_delay_epochs,
            veto_cooldown_epochs,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 6);
            let h = fnv_mix_u64(h, epoch);
            let h = fnv_mix_u64(h, root_did);
            let h = fnv_mix_u64(h, manifest_hash);
            let h = fnv_mix_option_u64(h, prev_manifest_hash);
            let h = fnv_mix_u64(h, successor_commitment);
            let h = fnv_mix_guardians(h, guardians);
            let h = fnv_mix_u64(h, guardian_threshold);
            let h = fnv_mix_u64_slice(h, carried_devices);
            let h = fnv_mix_u64(h, recovery_delay_epochs);
            fnv_mix_u64(h, veto_cooldown_epochs)
        }
        SignedPayload::RootTransition {
            prev_epoch,
            next_epoch,
            new_root_did,
            new_manifest_hash,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 7);
            let h = fnv_mix_u64(h, prev_epoch);
            let h = fnv_mix_u64(h, next_epoch);
            let h = fnv_mix_u64(h, new_root_did);
            fnv_mix_u64(h, new_manifest_hash)
        }
        SignedPayload::GuardianApproval {
            guardian,
            target_epoch,
            target_manifest_hash,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 8);
            let h = fnv_mix_u64(h, guardian);
            let h = fnv_mix_u64(h, target_epoch);
            fnv_mix_u64(h, target_manifest_hash)
        }
        SignedPayload::RecoveryVeto {
            root_did,
            epoch,
            target_manifest_hash,
            veto_checkpoint_epoch,
        } => {
            let h = fnv_mix_u64(FNV_OFFSET_BASIS, 9);
            let h = fnv_mix_u64(h, root_did);
            let h = fnv_mix_u64(h, epoch);
            let h = fnv_mix_u64(h, target_manifest_hash);
            fnv_mix_u64(h, veto_checkpoint_epoch)
        }
    };
    raw & HASH_MASK_53
}

#[must_use]
pub fn delegation_payload_hash(d: &Delegation) -> Hash {
    payload_hash(&SignedPayload::Delegation {
        cid: d.cid,
        issuer: d.issuer,
        audience: d.audience,
        scope: &d.scope,
        not_before: d.not_before,
        expiry: d.expiry,
        parent_cid: d.parent_cid,
    })
}

#[must_use]
pub fn witness_payload_hash(w: &WitnessReceipt) -> Hash {
    payload_hash(&SignedPayload::Witness {
        witness: w.witness,
        subject: w.subject,
        epoch_hash: w.epoch_hash,
        distance_cm: w.distance_cm,
        timestamp: w.timestamp,
    })
}

#[must_use]
pub fn epoch_payload_hash(e: &EpochHeader) -> Hash {
    payload_hash(&SignedPayload::Epoch {
        author: e.author,
        seq: e.seq,
        parents: &e.parents,
        timestamp: e.timestamp,
        root_hash: e.root_hash,
    })
}

/// Deterministic symbolic hash for a revocation payload mirroring `SignedPayload.revocation`.
#[must_use]
pub fn revocation_payload_hash(
    target_cid: Option<Hash>,
    target_did: Option<Did>,
    issuer: Did,
    timestamp: Timestamp,
) -> Hash {
    payload_hash(&SignedPayload::Revocation {
        target_cid,
        target_did,
        issuer,
        timestamp,
    })
}

/// Deterministic symbolic hash for a user-presence attestation mirroring `presencePayloadHash`.
#[must_use]
pub fn presence_payload_hash(a: &UserPresenceAttestation) -> Hash {
    payload_hash(&SignedPayload::UserPresence {
        authenticator: a.authenticator,
        subject: a.subject,
        challenge_hash: a.challenge_hash,
        attested_at: a.attested_at,
        user_verified: a.user_verified,
    })
}

/// Deterministic symbolic hash for a `RootManifest` mirroring `rootManifestPayloadHash`.
#[must_use]
pub fn root_manifest_payload_hash(m: &RootManifest) -> Hash {
    payload_hash(&SignedPayload::RootManifest {
        epoch: m.epoch,
        root_did: m.root_did,
        manifest_hash: m.manifest_hash,
        prev_manifest_hash: m.prev_manifest_hash,
        successor_commitment: m.successor_commitment,
        guardians: &m.guardians,
        guardian_threshold: m.guardian_threshold,
        carried_devices: &m.carried_devices,
        recovery_delay_epochs: m.recovery_delay_epochs,
        veto_cooldown_epochs: m.veto_cooldown_epochs,
    })
}

/// Deterministic symbolic hash for a root transition mirroring `rootTransitionPayloadHash`.
#[must_use]
pub fn root_transition_payload_hash(
    prev_epoch: u64,
    next_epoch: u64,
    new_root_did: Did,
    new_manifest_hash: Hash,
) -> Hash {
    payload_hash(&SignedPayload::RootTransition {
        prev_epoch,
        next_epoch,
        new_root_did,
        new_manifest_hash,
    })
}

/// Deterministic symbolic hash for a `GuardianApproval` mirroring `guardianApprovalPayloadHash`.
#[must_use]
pub fn guardian_approval_payload_hash(a: &GuardianApproval) -> Hash {
    payload_hash(&SignedPayload::GuardianApproval {
        guardian: a.guardian,
        target_epoch: a.target_epoch,
        target_manifest_hash: a.target_manifest_hash,
    })
}

/// Deterministic symbolic hash for a `RecoveryVeto` mirroring `recoveryVetoPayloadHash`.
#[must_use]
pub fn recovery_veto_payload_hash(v: &RecoveryVeto) -> Hash {
    payload_hash(&SignedPayload::RecoveryVeto {
        root_did: v.root_did,
        epoch: v.epoch,
        target_manifest_hash: v.target_manifest_hash,
        veto_checkpoint_epoch: v.veto_checkpoint_epoch,
    })
}

/// Symbolic default successor commitment helper mirroring `DaemonSpec.successorCommitmentHash`.
#[must_use]
pub const fn successor_commitment_hash(successor_did: Did) -> Hash {
    let h = fnv_mix_u64(fnv_mix_u64(FNV_OFFSET_BASIS, 10), successor_did) & HASH_MASK_53;
    if h == 0 { 1 } else { h }
}

/// Symbolic or cryptographic signature verification oracle.
pub trait VerifyOracle {
    fn verify(&self, signer: Did, payload_hash: Hash) -> bool;
}

/// Finite list-backed oracle matching `DaemonSpec.listOracle`.
#[derive(Debug, Clone, Default)]
pub struct ListOracle {
    pub valid_sigs: Vec<OracleEntry>,
}

impl ListOracle {
    #[must_use]
    pub const fn new(valid_sigs: Vec<OracleEntry>) -> Self {
        Self { valid_sigs }
    }

    pub fn insert(&mut self, signer: Did, payload_hash: Hash) {
        let entry = OracleEntry {
            signer,
            payload_hash,
        };
        if !self.valid_sigs.contains(&entry) {
            self.valid_sigs.push(entry);
        }
    }
}

impl VerifyOracle for ListOracle {
    fn verify(&self, signer: Did, payload_hash: Hash) -> bool {
        self.valid_sigs
            .iter()
            .any(|e| e.signer == signer && e.payload_hash == payload_hash)
    }
}

/// Mirrors `DaemonSpec.verifySig`.
#[must_use]
pub fn verify_sig<O: VerifyOracle + ?Sized>(oracle: &O, sig: &Sig, expected_hash: Hash) -> bool {
    sig.payload_hash == expected_hash && oracle.verify(sig.signer, expected_hash)
}
