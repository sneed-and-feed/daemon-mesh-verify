//! Explicit symbolic Dolev-Yao payload hashing and oracle verification
//! mirroring `lean/DaemonSpec/DolevYao.lean` bit-for-bit.

use crate::types::{
    Delegation, Did, DistanceCm, EpochHeader, GuardianApproval, GuardianClass, GuardianEntry, Hash,
    OracleEntry, RecoveryVeto, RootManifest, ScopeEntry, SeqNo, Sig, Timestamp,
    UserPresenceAttestation, WitnessReceipt,
};

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

const LANE_SEEDS: [u64; 4] = [
    FNV_OFFSET_BASIS,                         // 0xcbf29ce484222325
    FNV_OFFSET_BASIS ^ 0x9e37_79b9_7f4a_7c15, // 0x55c5e55dfb685f30
    FNV_OFFSET_BASIS ^ 0xbf58_476d_1ce4_e5b9, // 0x74aadb8998c6c69c
    FNV_OFFSET_BASIS ^ 0x94d0_49bb_1331_11eb, // 0x5f22d55f971332ce
];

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

#[derive(Clone, Copy)]
struct Fnv256State([u64; 4]);

impl Fnv256State {
    #[inline]
    #[must_use]
    const fn new() -> Self {
        Self(LANE_SEEDS)
    }

    #[inline]
    #[must_use]
    const fn mix_u64(self, v: u64) -> Self {
        Self([
            fnv_mix_u64(self.0[0], v),
            fnv_mix_u64(self.0[1], v),
            fnv_mix_u64(self.0[2], v),
            fnv_mix_u64(self.0[3], v),
        ])
    }

    #[inline]
    #[must_use]
    const fn mix_hash(self, h: Hash) -> Self {
        let limbs = h.to_be_limbs();
        self.mix_u64(limbs[0])
            .mix_u64(limbs[1])
            .mix_u64(limbs[2])
            .mix_u64(limbs[3])
    }

    #[inline]
    #[must_use]
    const fn mix_option_u64(self, v: Option<u64>) -> Self {
        match v {
            None => self.mix_u64(0),
            Some(n) => self.mix_u64(1).mix_u64(n),
        }
    }

    #[inline]
    #[must_use]
    const fn mix_option_hash(self, h: Option<Hash>) -> Self {
        match h {
            None => self.mix_u64(0),
            Some(val) => self.mix_u64(1).mix_hash(val),
        }
    }

    #[must_use]
    fn mix_scope(self, scope: &[ScopeEntry]) -> Self {
        let mut s = self.mix_u64(scope.len() as u64);
        for entry in scope {
            s = s.mix_u64(entry.action).mix_u64(entry.resource_mask);
        }
        s
    }

    #[must_use]
    fn mix_u64_slice(self, xs: &[u64]) -> Self {
        let mut s = self.mix_u64(xs.len() as u64);
        for &x in xs {
            s = s.mix_u64(x);
        }
        s
    }

    #[must_use]
    fn mix_hash_slice(self, hs: &[Hash]) -> Self {
        let mut s = self.mix_u64(hs.len() as u64);
        for &h in hs {
            s = s.mix_hash(h);
        }
        s
    }

    #[must_use]
    fn mix_guardians(self, gs: &[GuardianEntry]) -> Self {
        let mut s = self.mix_u64(gs.len() as u64);
        for g in gs {
            let tag = match g.gclass {
                GuardianClass::Human => 1,
                GuardianClass::Device => 2,
            };
            s = s.mix_u64(g.did).mix_u64(tag);
        }
        s
    }

    #[inline]
    #[must_use]
    const fn finalize(self) -> Hash {
        Hash::from_be_limbs(self.0)
    }
}

/// Deterministic 256-bit 4-lane FNV-1a hash over a sequence of `u64` words,
/// mirroring `DaemonSpec.hash256FromWords` bit-for-bit.
#[must_use]
pub fn hash256_from_words(words: &[u64]) -> Hash {
    let mut s = Fnv256State::new();
    for &w in words {
        s = s.mix_u64(w);
    }
    s.finalize()
}

/// Deterministic domain-separated 256-bit symbolic hash matching `DaemonSpec.payloadHash` bit-for-bit.
#[must_use]
pub fn payload_hash(payload: &SignedPayload<'_>) -> Hash {
    let state = match *payload {
        SignedPayload::Delegation {
            cid,
            issuer,
            audience,
            scope,
            not_before,
            expiry,
            parent_cid,
        } => Fnv256State::new()
            .mix_u64(1)
            .mix_hash(cid)
            .mix_u64(issuer)
            .mix_u64(audience)
            .mix_scope(scope)
            .mix_u64(not_before)
            .mix_u64(expiry)
            .mix_option_hash(parent_cid),
        SignedPayload::Witness {
            witness,
            subject,
            epoch_hash,
            distance_cm,
            timestamp,
        } => Fnv256State::new()
            .mix_u64(2)
            .mix_u64(witness)
            .mix_u64(subject)
            .mix_hash(epoch_hash)
            .mix_u64(distance_cm)
            .mix_u64(timestamp),
        SignedPayload::Epoch {
            author,
            seq,
            parents,
            timestamp,
            root_hash,
        } => Fnv256State::new()
            .mix_u64(3)
            .mix_u64(author)
            .mix_u64(seq)
            .mix_hash_slice(parents)
            .mix_u64(timestamp)
            .mix_hash(root_hash),
        SignedPayload::Revocation {
            target_cid,
            target_did,
            issuer,
            timestamp,
        } => Fnv256State::new()
            .mix_u64(4)
            .mix_option_hash(target_cid)
            .mix_option_u64(target_did)
            .mix_u64(issuer)
            .mix_u64(timestamp),
        SignedPayload::UserPresence {
            authenticator,
            subject,
            challenge_hash,
            attested_at,
            user_verified,
        } => Fnv256State::new()
            .mix_u64(5)
            .mix_u64(authenticator)
            .mix_u64(subject)
            .mix_hash(challenge_hash)
            .mix_u64(attested_at)
            .mix_u64(u64::from(user_verified)),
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
        } => Fnv256State::new()
            .mix_u64(6)
            .mix_u64(epoch)
            .mix_u64(root_did)
            .mix_hash(manifest_hash)
            .mix_option_hash(prev_manifest_hash)
            .mix_hash(successor_commitment)
            .mix_guardians(guardians)
            .mix_u64(guardian_threshold)
            .mix_u64_slice(carried_devices)
            .mix_u64(recovery_delay_epochs)
            .mix_u64(veto_cooldown_epochs),
        SignedPayload::RootTransition {
            prev_epoch,
            next_epoch,
            new_root_did,
            new_manifest_hash,
        } => Fnv256State::new()
            .mix_u64(7)
            .mix_u64(prev_epoch)
            .mix_u64(next_epoch)
            .mix_u64(new_root_did)
            .mix_hash(new_manifest_hash),
        SignedPayload::GuardianApproval {
            guardian,
            target_epoch,
            target_manifest_hash,
        } => Fnv256State::new()
            .mix_u64(8)
            .mix_u64(guardian)
            .mix_u64(target_epoch)
            .mix_hash(target_manifest_hash),
        SignedPayload::RecoveryVeto {
            root_did,
            epoch,
            target_manifest_hash,
            veto_checkpoint_epoch,
        } => Fnv256State::new()
            .mix_u64(9)
            .mix_u64(root_did)
            .mix_u64(epoch)
            .mix_hash(target_manifest_hash)
            .mix_u64(veto_checkpoint_epoch),
    };
    state.finalize()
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
    let h = Fnv256State::new()
        .mix_u64(10)
        .mix_u64(successor_did)
        .finalize();
    if h.is_zero() { Hash::ONE } else { h }
}

/// Deterministic symbolic hash for a key-rotation record mirroring `DaemonSpec.keyRotationPayloadHash`.
#[must_use]
pub const fn key_rotation_payload_hash(
    did: Did,
    seq: SeqNo,
    old_pubkey: u64,
    new_pubkey: u64,
    timestamp: Timestamp,
) -> Hash {
    Fnv256State::new()
        .mix_u64(11)
        .mix_u64(did)
        .mix_u64(seq)
        .mix_u64(old_pubkey)
        .mix_u64(new_pubkey)
        .mix_u64(timestamp)
        .finalize()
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
