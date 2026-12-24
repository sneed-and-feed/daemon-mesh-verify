//! Explicit owner-root enrollment ceremony and `RootTrustManifest` verification.
//!
//! Eliminates unspoken static trust by requiring every `DaemonNode` to bootstrap its
//! `KeyRegistry`, `trusted_witnesses`, `trusted_authenticators`, owner-root epoch state,
//! enrolled recovery guardians, and symmetric `mesh_gossip_key` from a cryptographically
//! verified `RootTrustManifest`.
//!
//! Every genesis (`root_epoch == 0`) and rotated (`root_epoch > 0`) `RootTrustManifest`
//! carries a **mandatory non-zero BLAKE3 `successor_commitment`**
//! (`sim_core::compute_successor_commitment`), explicit re-signed `EnrollmentRecord`s,
//! signed `GuardianEnrollment`s (`Human` | `Device`), strictly checkpoint-epoch-measured
//! recovery parameters (`recovery_delay_epochs`, `veto_cooldown_epochs`), and a root
//! Ed25519 signature over domain-separated canonical DAG-CBOR.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sim_core::{
    AgileKeypair, Cid, CryptoError, DEFAULT_RECOVERY_DELAY_EPOCHS, DEFAULT_VETO_COOLDOWN_EPOCHS,
    DaemonKeypair, Did, GuardianClass, GuardianEntry, Hash, KeyRegistry, PublicKeyMaterial,
    RootManifest, Sig, SigAlg, SignatureMaterial, Timestamp, WireError, blake3_cid, from_dag_cbor,
    root_manifest_payload_hash, to_dag_cbor, verify_agile, verify_ed25519,
};
use thiserror::Error;

/// Canonical domain separation prefix for owner-root device enrollment records.
pub const DOMAIN_ENROLLMENT: &[u8] = b"daemon-mesh/enrollment/v1";

/// Canonical domain separation prefix for owner-root guardian enrollment records.
pub const DOMAIN_GUARDIAN_ENROLLMENT: &[u8] = b"daemon-mesh/guardian-enrollment/v1";

/// Canonical domain separation prefix for signing `RootTrustManifest` bodies.
pub const DOMAIN_ROOT_TRUST_MANIFEST: &[u8] = b"daemon-mesh/root-trust-manifest/v1";

/// Domain separation context for deriving a mesh's symmetric 32-byte gossip key.
pub const DOMAIN_MESH_GOSSIP_KEY: &str = "daemon-mesh/gossip-key/v1";

mod serde_bytes_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 32 bytes"))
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

/// Explicit mesh device capability roles assigned during the owner-root enrollment ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeviceRole {
    /// Responder / protected resource actuator verifying capabilities and enforcing Cedar policy.
    Actuator,
    /// Client / wearable / agent presenting attenuated capability chains.
    Presenter,
    /// Physical co-presence witness signing distance-bounded `SignedWitnessReceipt`s.
    ProximityWitness,
    /// Hardware/passkey authenticator signing challenge-bound `SignedUserPresenceAttestation`s.
    UserPresenceAuthenticator,
}

/// Errors returned while signing or verifying an enrollment ceremony manifest.
#[derive(Debug, Error)]
pub enum EnrollmentError {
    #[error("DAG-CBOR codec error in enrollment record: {0}")]
    Wire(#[from] WireError),
    #[error("cryptographic verification error in enrollment ceremony: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid Ed25519 public key for DID {did}: {reason}")]
    InvalidPublicKey { did: Did, reason: String },
    #[error("enrollment record for DID {did} must declare at least one DeviceRole")]
    EmptyRoles { did: Did },
    #[error("duplicate enrollment record for DID {did}")]
    DuplicateEnrollment { did: Did },
    #[error("duplicate guardian enrollment record for DID {did}")]
    DuplicateGuardian { did: Did },
    #[error("enrollment record for DID {did} references root_did {found}, expected {expected}")]
    RootDidMismatch { did: Did, expected: Did, found: Did },
    #[error("enrollment record for root DID {root_did} conflicts with manifest root_pubkey")]
    RootKeyConflict { root_did: Did },
    #[error("guardian enrollment for DID {did} conflicts with enrolled device public key")]
    GuardianKeyConflict { did: Did },
    #[error("root_did_bytes topic tag must not be empty")]
    EmptyRootTopicTag,
    #[error("mesh_gossip_key must not be all-zero")]
    ZeroGossipKey,
    #[error("owner-root manifest requires a mandatory non-zero BLAKE3 successor_commitment")]
    EmptySuccessorCommitment,
    #[error("genesis manifest (root_epoch == 0) must not carry prev_manifest_cid")]
    GenesisHasPrevManifest,
    #[error("rotated manifest (root_epoch {epoch} > 0) must carry prev_manifest_cid")]
    MissingPrevManifestCid { epoch: u64 },
    #[error("invalid guardian_threshold {threshold} for {guardian_count} enrolled guardians")]
    InvalidGuardianThreshold {
        threshold: u64,
        guardian_count: usize,
    },
}

pub(crate) fn split_agile_signature(
    sig: SignatureMaterial,
) -> ([u8; 64], Option<SignatureMaterial>) {
    match sig {
        SignatureMaterial::Ed25519(s) => (s, None),
        SignatureMaterial::MlDsa44(_) => ([0u8; 64], Some(sig)),
        SignatureMaterial::HybridEd25519MlDsa44 { ed25519, .. } => (ed25519, Some(sig)),
    }
}

pub(crate) fn split_agile_pubkey(pk: PublicKeyMaterial) -> ([u8; 32], Option<PublicKeyMaterial>) {
    match pk {
        PublicKeyMaterial::Ed25519(b) => (b, None),
        PublicKeyMaterial::MlDsa44(_) => ([0u8; 32], Some(pk)),
        PublicKeyMaterial::HybridEd25519MlDsa44 { ed25519, .. } => (ed25519, Some(pk)),
    }
}

pub(crate) fn reconstruct_agile_pubkey(
    did: Did,
    classic_pubkey: [u8; 32],
    pq_pubkey: Option<&PublicKeyMaterial>,
) -> Result<PublicKeyMaterial, EnrollmentError> {
    if let Some(pk) = pq_pubkey {
        pk.validate()?;
        match pk {
            PublicKeyMaterial::Ed25519(b) if *b != classic_pubkey => {
                return Err(EnrollmentError::InvalidPublicKey {
                    did,
                    reason: "pq_pubkey Ed25519 bytes do not match pubkey".to_owned(),
                });
            }
            PublicKeyMaterial::HybridEd25519MlDsa44 { ed25519, .. }
                if *ed25519 != classic_pubkey =>
            {
                return Err(EnrollmentError::InvalidPublicKey {
                    did,
                    reason: "hybrid Ed25519 prefix does not match pubkey".to_owned(),
                });
            }
            _ => {}
        }
        return Ok(pk.clone());
    }
    let _ = VerifyingKey::from_bytes(&classic_pubkey).map_err(|e| {
        EnrollmentError::InvalidPublicKey {
            did,
            reason: e.to_string(),
        }
    })?;
    Ok(PublicKeyMaterial::Ed25519(classic_pubkey))
}

/// Unsigned canonical CBOR signing body for `EnrollmentRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnrollmentBody {
    did: Did,
    #[serde(with = "serde_bytes_32")]
    pubkey: [u8; 32],
    roles: BTreeSet<DeviceRole>,
    enrolled_at: Timestamp,
    root_did: Did,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_pubkey: Option<PublicKeyMaterial>,
}

/// Owner-root signed enrollment record binding a device's DID, public key (classic Ed25519
/// or optional PQ/hybrid `pq_pubkey`), and deterministic set of `DeviceRole`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentRecord {
    pub did: Did,
    #[serde(with = "serde_bytes_32")]
    pub pubkey: [u8; 32],
    pub roles: BTreeSet<DeviceRole>,
    pub enrolled_at: Timestamp,
    pub root_did: Did,
    #[serde(with = "serde_bytes_64")]
    pub sig_by_root: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<PublicKeyMaterial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig_by_root: Option<SignatureMaterial>,
}

impl EnrollmentRecord {
    fn canonical_body(&self) -> EnrollmentBody {
        EnrollmentBody {
            did: self.did,
            pubkey: self.pubkey,
            roles: self.roles.clone(),
            enrolled_at: self.enrolled_at,
            root_did: self.root_did,
            pq_pubkey: self.pq_pubkey.clone(),
        }
    }

    fn signing_material(body: &EnrollmentBody) -> Result<(Cid, Vec<u8>), EnrollmentError> {
        let body_cbor = to_dag_cbor(body)?;
        let cid = blake3_cid(DOMAIN_ENROLLMENT, &body_cbor);
        Ok((cid, body_cbor))
    }

    /// Reconstruct and validate the enrolled device's `PublicKeyMaterial`.
    pub fn device_public_key(&self) -> Result<PublicKeyMaterial, EnrollmentError> {
        reconstruct_agile_pubkey(self.did, self.pubkey, self.pq_pubkey.as_ref())
    }

    /// Return the root's `SignatureMaterial` covering this enrollment record.
    #[must_use]
    pub fn root_signature_material(&self) -> SignatureMaterial {
        self.pq_sig_by_root
            .clone()
            .unwrap_or(SignatureMaterial::Ed25519(self.sig_by_root))
    }

    /// Sign a new classic Ed25519 `EnrollmentRecord` under `root_keypair` using domain-separated
    /// DAG-CBOR (`DOMAIN_ENROLLMENT`).
    pub fn sign(
        root_keypair: &DaemonKeypair,
        did: Did,
        pubkey: [u8; 32],
        roles: BTreeSet<DeviceRole>,
        enrolled_at: Timestamp,
    ) -> Result<Self, EnrollmentError> {
        if roles.is_empty() {
            return Err(EnrollmentError::EmptyRoles { did });
        }
        let _ =
            VerifyingKey::from_bytes(&pubkey).map_err(|e| EnrollmentError::InvalidPublicKey {
                did,
                reason: e.to_string(),
            })?;
        let root_did = root_keypair.did();
        let body = EnrollmentBody {
            did,
            pubkey,
            roles: roles.clone(),
            enrolled_at,
            root_did,
            pq_pubkey: None,
        };
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig_by_root = root_keypair.sign_bytes(DOMAIN_ENROLLMENT, &cid, &body_cbor);
        Ok(Self {
            did,
            pubkey,
            roles,
            enrolled_at,
            root_did,
            sig_by_root,
            pq_pubkey: None,
            pq_sig_by_root: None,
        })
    }

    /// Sign a crypto-agile `EnrollmentRecord` under `root_keypair` (supporting Ed25519,
    /// ML-DSA-44, and Hybrid roots enrolling either classic Ed25519 or PQ/hybrid devices).
    pub fn sign_agile(
        root_keypair: &AgileKeypair,
        did: Did,
        device_pubkey: PublicKeyMaterial,
        roles: BTreeSet<DeviceRole>,
        enrolled_at: Timestamp,
    ) -> Result<Self, EnrollmentError> {
        if roles.is_empty() {
            return Err(EnrollmentError::EmptyRoles { did });
        }
        device_pubkey.validate()?;
        let (pubkey, pq_pubkey) = split_agile_pubkey(device_pubkey);
        let root_did = root_keypair.did();
        let body = EnrollmentBody {
            did,
            pubkey,
            roles: roles.clone(),
            enrolled_at,
            root_did,
            pq_pubkey: pq_pubkey.clone(),
        };
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig_mat = root_keypair.sign_bytes(DOMAIN_ENROLLMENT, &cid, &body_cbor)?;
        let (sig_by_root, pq_sig_by_root) = split_agile_signature(sig_mat);
        Ok(Self {
            did,
            pubkey,
            roles,
            enrolled_at,
            root_did,
            sig_by_root,
            pq_pubkey,
            pq_sig_by_root,
        })
    }

    /// Verify `pubkey` validity, non-empty roles, `root_did` match, and `sig_by_root`
    /// under classic Ed25519 `root_verifying_key`.
    pub fn verify(
        &self,
        expected_root_did: Did,
        root_verifying_key: &VerifyingKey,
    ) -> Result<VerifyingKey, EnrollmentError> {
        if self.roles.is_empty() {
            return Err(EnrollmentError::EmptyRoles { did: self.did });
        }
        if self.root_did != expected_root_did {
            return Err(EnrollmentError::RootDidMismatch {
                did: self.did,
                expected: expected_root_did,
                found: self.root_did,
            });
        }
        let device_vk = VerifyingKey::from_bytes(&self.pubkey).map_err(|e| {
            EnrollmentError::InvalidPublicKey {
                did: self.did,
                reason: e.to_string(),
            }
        })?;
        let body = self.canonical_body();
        let (cid, body_cbor) = Self::signing_material(&body)?;
        verify_ed25519(
            root_verifying_key,
            expected_root_did,
            DOMAIN_ENROLLMENT,
            &cid,
            &body_cbor,
            &self.sig_by_root,
        )?;
        Ok(device_vk)
    }

    /// Verify this enrollment record against a crypto-agile `root_pk`, returning the
    /// validated `PublicKeyMaterial` for `self.did`.
    pub fn verify_agile(
        &self,
        expected_root_did: Did,
        root_pk: &PublicKeyMaterial,
    ) -> Result<PublicKeyMaterial, EnrollmentError> {
        if self.roles.is_empty() {
            return Err(EnrollmentError::EmptyRoles { did: self.did });
        }
        if self.root_did != expected_root_did {
            return Err(EnrollmentError::RootDidMismatch {
                did: self.did,
                expected: expected_root_did,
                found: self.root_did,
            });
        }
        let device_pk = self.device_public_key()?;
        let body = self.canonical_body();
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig_mat = self.root_signature_material();
        verify_agile(
            root_pk,
            expected_root_did,
            DOMAIN_ENROLLMENT,
            &cid,
            &body_cbor,
            &sig_mat,
        )?;
        Ok(device_pk)
    }
}

/// Unsigned canonical CBOR signing body for `GuardianEnrollment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GuardianEnrollmentBody {
    did: Did,
    #[serde(with = "serde_bytes_32")]
    pubkey: [u8; 32],
    gclass: GuardianClass,
    enrolled_at: Timestamp,
    root_did: Did,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_pubkey: Option<PublicKeyMaterial>,
}

/// Owner-root signed recovery guardian enrollment binding a guardian DID, public key,
/// and `GuardianClass` (`Human` | `Device`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianEnrollment {
    pub did: Did,
    #[serde(with = "serde_bytes_32")]
    pub pubkey: [u8; 32],
    pub gclass: GuardianClass,
    pub enrolled_at: Timestamp,
    pub root_did: Did,
    #[serde(with = "serde_bytes_64")]
    pub sig_by_root: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<PublicKeyMaterial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig_by_root: Option<SignatureMaterial>,
}

impl GuardianEnrollment {
    fn canonical_body(&self) -> GuardianEnrollmentBody {
        GuardianEnrollmentBody {
            did: self.did,
            pubkey: self.pubkey,
            gclass: self.gclass,
            enrolled_at: self.enrolled_at,
            root_did: self.root_did,
            pq_pubkey: self.pq_pubkey.clone(),
        }
    }

    fn signing_material(body: &GuardianEnrollmentBody) -> Result<(Cid, Vec<u8>), EnrollmentError> {
        let body_cbor = to_dag_cbor(body)?;
        let cid = blake3_cid(DOMAIN_GUARDIAN_ENROLLMENT, &body_cbor);
        Ok((cid, body_cbor))
    }

    /// Reconstruct and validate the guardian's `PublicKeyMaterial`.
    pub fn guardian_public_key(&self) -> Result<PublicKeyMaterial, EnrollmentError> {
        reconstruct_agile_pubkey(self.did, self.pubkey, self.pq_pubkey.as_ref())
    }

    /// Return the root's `SignatureMaterial` covering this guardian enrollment.
    #[must_use]
    pub fn root_signature_material(&self) -> SignatureMaterial {
        self.pq_sig_by_root
            .clone()
            .unwrap_or(SignatureMaterial::Ed25519(self.sig_by_root))
    }

    /// Sign a new classic Ed25519 `GuardianEnrollment` under `root_keypair`.
    pub fn sign(
        root_keypair: &DaemonKeypair,
        did: Did,
        pubkey: [u8; 32],
        gclass: GuardianClass,
        enrolled_at: Timestamp,
    ) -> Result<Self, EnrollmentError> {
        let _ =
            VerifyingKey::from_bytes(&pubkey).map_err(|e| EnrollmentError::InvalidPublicKey {
                did,
                reason: e.to_string(),
            })?;
        let root_did = root_keypair.did();
        let body = GuardianEnrollmentBody {
            did,
            pubkey,
            gclass,
            enrolled_at,
            root_did,
            pq_pubkey: None,
        };
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig_by_root = root_keypair.sign_bytes(DOMAIN_GUARDIAN_ENROLLMENT, &cid, &body_cbor);
        Ok(Self {
            did,
            pubkey,
            gclass,
            enrolled_at,
            root_did,
            sig_by_root,
            pq_pubkey: None,
            pq_sig_by_root: None,
        })
    }

    /// Sign a crypto-agile `GuardianEnrollment` under `root_keypair`.
    pub fn sign_agile(
        root_keypair: &AgileKeypair,
        did: Did,
        guardian_pubkey: PublicKeyMaterial,
        gclass: GuardianClass,
        enrolled_at: Timestamp,
    ) -> Result<Self, EnrollmentError> {
        guardian_pubkey.validate()?;
        let (pubkey, pq_pubkey) = split_agile_pubkey(guardian_pubkey);
        let root_did = root_keypair.did();
        let body = GuardianEnrollmentBody {
            did,
            pubkey,
            gclass,
            enrolled_at,
            root_did,
            pq_pubkey: pq_pubkey.clone(),
        };
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig_mat = root_keypair.sign_bytes(DOMAIN_GUARDIAN_ENROLLMENT, &cid, &body_cbor)?;
        let (sig_by_root, pq_sig_by_root) = split_agile_signature(sig_mat);
        Ok(Self {
            did,
            pubkey,
            gclass,
            enrolled_at,
            root_did,
            sig_by_root,
            pq_pubkey,
            pq_sig_by_root,
        })
    }

    /// Verify `pubkey`, `root_did`, and `sig_by_root` under classic Ed25519 `root_verifying_key`.
    pub fn verify(
        &self,
        expected_root_did: Did,
        root_verifying_key: &VerifyingKey,
    ) -> Result<VerifyingKey, EnrollmentError> {
        if self.root_did != expected_root_did {
            return Err(EnrollmentError::RootDidMismatch {
                did: self.did,
                expected: expected_root_did,
                found: self.root_did,
            });
        }
        let guardian_vk = VerifyingKey::from_bytes(&self.pubkey).map_err(|e| {
            EnrollmentError::InvalidPublicKey {
                did: self.did,
                reason: e.to_string(),
            }
        })?;
        let body = self.canonical_body();
        let (cid, body_cbor) = Self::signing_material(&body)?;
        verify_ed25519(
            root_verifying_key,
            expected_root_did,
            DOMAIN_GUARDIAN_ENROLLMENT,
            &cid,
            &body_cbor,
            &self.sig_by_root,
        )?;
        Ok(guardian_vk)
    }

    /// Verify this guardian enrollment against a crypto-agile `root_pk`.
    pub fn verify_agile(
        &self,
        expected_root_did: Did,
        root_pk: &PublicKeyMaterial,
    ) -> Result<PublicKeyMaterial, EnrollmentError> {
        if self.root_did != expected_root_did {
            return Err(EnrollmentError::RootDidMismatch {
                did: self.did,
                expected: expected_root_did,
                found: self.root_did,
            });
        }
        let guardian_pk = self.guardian_public_key()?;
        let body = self.canonical_body();
        let (cid, body_cbor) = Self::signing_material(&body)?;
        let sig_mat = self.root_signature_material();
        verify_agile(
            root_pk,
            expected_root_did,
            DOMAIN_GUARDIAN_ENROLLMENT,
            &cid,
            &body_cbor,
            &sig_mat,
        )?;
        Ok(guardian_pk)
    }

    /// Project into `sim_core::GuardianEntry`.
    #[must_use]
    pub const fn to_entry(&self) -> GuardianEntry {
        GuardianEntry {
            did: self.did,
            gclass: self.gclass,
        }
    }
}

/// Unsigned canonical CBOR body hashed and signed by `RootTrustManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootTrustManifestBody {
    root_epoch: u64,
    root_did: Did,
    #[serde(with = "serde_bytes_32")]
    root_pubkey: [u8; 32],
    root_did_bytes: Vec<u8>,
    prev_manifest_cid: Option<Cid>,
    successor_commitment: Cid,
    #[serde(with = "serde_bytes_32")]
    mesh_gossip_key: [u8; 32],
    enrollments: Vec<EnrollmentRecord>,
    guardians: Vec<GuardianEnrollment>,
    guardian_threshold: u64,
    recovery_delay_epochs: u64,
    veto_cooldown_epochs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_pubkey: Option<PublicKeyMaterial>,
}

/// Unverified wire/storage owner-root trust manifest exchanged during onboarding and rotation.
///
/// Call [`RootTrustManifest::verify`] to validate mandatory non-zero `successor_commitment`,
/// `mesh_gossip_key`, every `EnrollmentRecord`, every `GuardianEnrollment`, and the manifest's
/// `sig_by_root` / `pq_sig_by_root` to obtain a [`VerifiedTrustManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootTrustManifest {
    pub root_epoch: u64,
    pub root_did: Did,
    #[serde(with = "serde_bytes_32")]
    pub root_pubkey: [u8; 32],
    pub root_did_bytes: Vec<u8>,
    pub prev_manifest_cid: Option<Cid>,
    /// Mandatory non-zero BLAKE3 commitment to the next pre-committed successor public key
    /// (`sim_core::compute_successor_commitment` or `sim_core::compute_successor_commitment_agile`).
    pub successor_commitment: Cid,
    #[serde(with = "serde_bytes_32")]
    pub mesh_gossip_key: [u8; 32],
    pub enrollments: Vec<EnrollmentRecord>,
    pub guardians: Vec<GuardianEnrollment>,
    pub guardian_threshold: u64,
    /// Strictly checkpoint-epoch-measured recovery challenge window (default 72 hourly epochs).
    pub recovery_delay_epochs: u64,
    /// Strictly checkpoint-epoch-measured post-veto cooldown window (default 24 hourly epochs).
    pub veto_cooldown_epochs: u64,
    #[serde(with = "serde_bytes_64")]
    pub sig_by_root: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<PublicKeyMaterial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig_by_root: Option<SignatureMaterial>,
}

impl RootTrustManifest {
    fn canonical_body(&self) -> RootTrustManifestBody {
        RootTrustManifestBody {
            root_epoch: self.root_epoch,
            root_did: self.root_did,
            root_pubkey: self.root_pubkey,
            root_did_bytes: self.root_did_bytes.clone(),
            prev_manifest_cid: self.prev_manifest_cid,
            successor_commitment: self.successor_commitment,
            mesh_gossip_key: self.mesh_gossip_key,
            enrollments: self.enrollments.clone(),
            guardians: self.guardians.clone(),
            guardian_threshold: self.guardian_threshold,
            recovery_delay_epochs: self.recovery_delay_epochs,
            veto_cooldown_epochs: self.veto_cooldown_epochs,
            pq_pubkey: self.pq_pubkey.clone(),
        }
    }

    /// Reconstruct and validate the manifest's owner-root `PublicKeyMaterial`.
    pub fn root_public_key(&self) -> Result<PublicKeyMaterial, EnrollmentError> {
        reconstruct_agile_pubkey(self.root_did, self.root_pubkey, self.pq_pubkey.as_ref())
    }

    /// Return the owner-root `SignatureMaterial` covering this manifest body.
    #[must_use]
    pub fn root_signature_material(&self) -> SignatureMaterial {
        self.pq_sig_by_root
            .clone()
            .unwrap_or(SignatureMaterial::Ed25519(self.sig_by_root))
    }

    /// Compute the deterministic BLAKE3 CID and canonical DAG-CBOR bytes of this manifest body.
    pub fn manifest_cid_and_body(&self) -> Result<(Cid, Vec<u8>), EnrollmentError> {
        let body_cbor = to_dag_cbor(&self.canonical_body())?;
        let cid = blake3_cid(DOMAIN_ROOT_TRUST_MANIFEST, &body_cbor);
        Ok((cid, body_cbor))
    }

    /// Compute the deterministic BLAKE3 `Cid` of this manifest body.
    pub fn manifest_cid(&self) -> Result<Cid, EnrollmentError> {
        Ok(self.manifest_cid_and_body()?.0)
    }

    /// Sign (or re-sign) this manifest body with classic Ed25519 `root_keypair`.
    pub fn sign(&mut self, root_keypair: &DaemonKeypair) -> Result<Cid, EnrollmentError> {
        let (cid, body_cbor) = self.manifest_cid_and_body()?;
        self.sig_by_root = root_keypair.sign_bytes(DOMAIN_ROOT_TRUST_MANIFEST, &cid, &body_cbor);
        self.pq_sig_by_root = None;
        Ok(cid)
    }

    /// Sign (or re-sign) this manifest body with crypto-agile `root_keypair`.
    pub fn sign_agile(&mut self, root_keypair: &AgileKeypair) -> Result<Cid, EnrollmentError> {
        let (cid, body_cbor) = self.manifest_cid_and_body()?;
        let sig_mat = root_keypair.sign_bytes(DOMAIN_ROOT_TRUST_MANIFEST, &cid, &body_cbor)?;
        let (sig_by_root, pq_sig_by_root) = split_agile_signature(sig_mat);
        self.sig_by_root = sig_by_root;
        self.pq_sig_by_root = pq_sig_by_root;
        Ok(cid)
    }

    /// Create a genesis (`root_epoch == 0`) `RootTrustManifest` anchored at classic Ed25519
    /// `root_keypair` with mandatory pre-committed `successor_commitment`, default `72`-epoch
    /// recovery delay, and default `24`-epoch veto cooldown.
    #[must_use]
    pub fn new(
        root_keypair: &DaemonKeypair,
        root_did_bytes: Vec<u8>,
        mesh_gossip_key: [u8; 32],
        successor_commitment: Cid,
    ) -> Self {
        let mut manifest = Self {
            root_epoch: 0,
            root_did: root_keypair.did(),
            root_pubkey: root_keypair.public_key_bytes(),
            root_did_bytes,
            prev_manifest_cid: None,
            successor_commitment,
            mesh_gossip_key,
            enrollments: Vec::new(),
            guardians: Vec::new(),
            guardian_threshold: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            sig_by_root: [0u8; 64],
            pq_pubkey: None,
            pq_sig_by_root: None,
        };
        if let Ok((cid, body_cbor)) = manifest.manifest_cid_and_body() {
            manifest.sig_by_root =
                root_keypair.sign_bytes(DOMAIN_ROOT_TRUST_MANIFEST, &cid, &body_cbor);
        }
        manifest
    }

    /// Create a genesis (`root_epoch == 0`) `RootTrustManifest` anchored at a crypto-agile
    /// `root_keypair` (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`).
    pub fn new_agile(
        root_keypair: &AgileKeypair,
        root_did_bytes: Vec<u8>,
        mesh_gossip_key: [u8; 32],
        successor_commitment: Cid,
    ) -> Result<Self, EnrollmentError> {
        let (root_pubkey, pq_pubkey) = split_agile_pubkey(root_keypair.public_key());
        let mut manifest = Self {
            root_epoch: 0,
            root_did: root_keypair.did(),
            root_pubkey,
            root_did_bytes,
            prev_manifest_cid: None,
            successor_commitment,
            mesh_gossip_key,
            enrollments: Vec::new(),
            guardians: Vec::new(),
            guardian_threshold: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            sig_by_root: [0u8; 64],
            pq_pubkey,
            pq_sig_by_root: None,
        };
        let _ = manifest.sign_agile(root_keypair)?;
        Ok(manifest)
    }

    /// Create a rotated (`root_epoch > 0`) `RootTrustManifest` chained from `prev_manifest_cid`
    /// with a fresh mandatory non-zero `successor_commitment` and rotated `mesh_gossip_key`.
    #[must_use]
    pub fn new_for_epoch(
        root_keypair: &DaemonKeypair,
        root_epoch: u64,
        prev_manifest_cid: Cid,
        root_did_bytes: Vec<u8>,
        mesh_gossip_key: [u8; 32],
        successor_commitment: Cid,
    ) -> Self {
        let mut manifest = Self {
            root_epoch,
            root_did: root_keypair.did(),
            root_pubkey: root_keypair.public_key_bytes(),
            root_did_bytes,
            prev_manifest_cid: Some(prev_manifest_cid),
            successor_commitment,
            mesh_gossip_key,
            enrollments: Vec::new(),
            guardians: Vec::new(),
            guardian_threshold: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            sig_by_root: [0u8; 64],
            pq_pubkey: None,
            pq_sig_by_root: None,
        };
        if let Ok((cid, body_cbor)) = manifest.manifest_cid_and_body() {
            manifest.sig_by_root =
                root_keypair.sign_bytes(DOMAIN_ROOT_TRUST_MANIFEST, &cid, &body_cbor);
        }
        manifest
    }

    /// Create a rotated (`root_epoch > 0`) `RootTrustManifest` anchored at a crypto-agile
    /// `root_keypair` (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`).
    pub fn new_for_epoch_agile(
        root_keypair: &AgileKeypair,
        root_epoch: u64,
        prev_manifest_cid: Cid,
        root_did_bytes: Vec<u8>,
        mesh_gossip_key: [u8; 32],
        successor_commitment: Cid,
    ) -> Result<Self, EnrollmentError> {
        let (root_pubkey, pq_pubkey) = split_agile_pubkey(root_keypair.public_key());
        let mut manifest = Self {
            root_epoch,
            root_did: root_keypair.did(),
            root_pubkey,
            root_did_bytes,
            prev_manifest_cid: Some(prev_manifest_cid),
            successor_commitment,
            mesh_gossip_key,
            enrollments: Vec::new(),
            guardians: Vec::new(),
            guardian_threshold: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            sig_by_root: [0u8; 64],
            pq_pubkey,
            pq_sig_by_root: None,
        };
        let _ = manifest.sign_agile(root_keypair)?;
        Ok(manifest)
    }

    /// Deterministically derive a non-zero 32-byte symmetric `mesh_gossip_key` using
    /// `blake3::derive_key` from explicit owner-root ceremony material.
    #[must_use]
    pub fn derive_mesh_gossip_key(
        root_did: Did,
        root_did_bytes: &[u8],
        ceremony_secret: &[u8],
    ) -> [u8; 32] {
        let mut material = Vec::with_capacity(8 + root_did_bytes.len() + ceremony_secret.len());
        material.extend_from_slice(&root_did.to_le_bytes());
        material.extend_from_slice(root_did_bytes);
        material.extend_from_slice(ceremony_secret);
        blake3::derive_key(DOMAIN_MESH_GOSSIP_KEY, &material)
    }

    /// Deterministically derive an epoch-scoped symmetric 32-byte `mesh_gossip_key` for a
    /// rotated root epoch.
    #[must_use]
    pub fn derive_epoch_gossip_key(
        root_did: Did,
        root_epoch: u64,
        root_did_bytes: &[u8],
        ceremony_secret: &[u8],
    ) -> [u8; 32] {
        let mut material = Vec::with_capacity(16 + root_did_bytes.len() + ceremony_secret.len());
        material.extend_from_slice(&root_did.to_le_bytes());
        material.extend_from_slice(&root_epoch.to_le_bytes());
        material.extend_from_slice(root_did_bytes);
        material.extend_from_slice(ceremony_secret);
        blake3::derive_key(DOMAIN_MESH_GOSSIP_KEY, &material)
    }

    /// Sign and append a new classic Ed25519 `EnrollmentRecord` for `(did, pubkey, roles)`
    /// under `root_keypair`, and re-sign the manifest body.
    pub fn enroll(
        &mut self,
        root_keypair: &DaemonKeypair,
        did: Did,
        pubkey: [u8; 32],
        roles: impl IntoIterator<Item = DeviceRole>,
        enrolled_at: Timestamp,
    ) -> Result<(), EnrollmentError> {
        let role_set: BTreeSet<DeviceRole> = roles.into_iter().collect();
        let record = EnrollmentRecord::sign(root_keypair, did, pubkey, role_set, enrolled_at)?;
        self.enrollments.push(record);
        self.sign(root_keypair)?;
        Ok(())
    }

    /// Sign and append a crypto-agile `EnrollmentRecord` for `(did, pubkey, roles)` under
    /// `root_keypair`, and re-sign the manifest body.
    pub fn enroll_agile(
        &mut self,
        root_keypair: &AgileKeypair,
        did: Did,
        device_pubkey: PublicKeyMaterial,
        roles: impl IntoIterator<Item = DeviceRole>,
        enrolled_at: Timestamp,
    ) -> Result<(), EnrollmentError> {
        let role_set: BTreeSet<DeviceRole> = roles.into_iter().collect();
        let record =
            EnrollmentRecord::sign_agile(root_keypair, did, device_pubkey, role_set, enrolled_at)?;
        self.enrollments.push(record);
        self.sign_agile(root_keypair)?;
        Ok(())
    }

    /// Sign and append a new classic Ed25519 `GuardianEnrollment` (`Human` | `Device`)
    /// under `root_keypair`, and re-sign the manifest body.
    pub fn enroll_guardian(
        &mut self,
        root_keypair: &DaemonKeypair,
        did: Did,
        pubkey: [u8; 32],
        gclass: GuardianClass,
        enrolled_at: Timestamp,
    ) -> Result<(), EnrollmentError> {
        let record = GuardianEnrollment::sign(root_keypair, did, pubkey, gclass, enrolled_at)?;
        self.guardians.push(record);
        self.sign(root_keypair)?;
        Ok(())
    }

    /// Sign and append a crypto-agile `GuardianEnrollment` (`Human` | `Device`) under
    /// `root_keypair`, and re-sign the manifest body.
    pub fn enroll_guardian_agile(
        &mut self,
        root_keypair: &AgileKeypair,
        did: Did,
        guardian_pubkey: PublicKeyMaterial,
        gclass: GuardianClass,
        enrolled_at: Timestamp,
    ) -> Result<(), EnrollmentError> {
        let record = GuardianEnrollment::sign_agile(
            root_keypair,
            did,
            guardian_pubkey,
            gclass,
            enrolled_at,
        )?;
        self.guardians.push(record);
        self.sign_agile(root_keypair)?;
        Ok(())
    }

    /// Configure guardian threshold and checkpoint-epoch recovery timing parameters,
    /// then re-sign the manifest body under classic Ed25519 `root_keypair`.
    pub fn set_recovery_policy(
        &mut self,
        root_keypair: &DaemonKeypair,
        guardian_threshold: u64,
        recovery_delay_epochs: u64,
        veto_cooldown_epochs: u64,
    ) -> Result<(), EnrollmentError> {
        self.guardian_threshold = guardian_threshold;
        self.recovery_delay_epochs = recovery_delay_epochs;
        self.veto_cooldown_epochs = veto_cooldown_epochs;
        self.sign(root_keypair)?;
        Ok(())
    }

    /// Configure guardian threshold and checkpoint-epoch recovery timing parameters,
    /// then re-sign the manifest body under crypto-agile `root_keypair`.
    pub fn set_recovery_policy_agile(
        &mut self,
        root_keypair: &AgileKeypair,
        guardian_threshold: u64,
        recovery_delay_epochs: u64,
        veto_cooldown_epochs: u64,
    ) -> Result<(), EnrollmentError> {
        self.guardian_threshold = guardian_threshold;
        self.recovery_delay_epochs = recovery_delay_epochs;
        self.veto_cooldown_epochs = veto_cooldown_epochs;
        self.sign_agile(root_keypair)?;
        Ok(())
    }

    /// Explicitly carry forward selected devices from `previous` into `self` by re-signing
    /// each kept device's `EnrollmentRecord` under classic Ed25519 `new_root_keypair`.
    pub fn carry_forward_devices(
        &mut self,
        new_root_keypair: &DaemonKeypair,
        previous: &VerifiedTrustManifest,
        keep_dids: &BTreeSet<Did>,
        enrolled_at: Timestamp,
    ) -> Result<(), EnrollmentError> {
        for rec in previous.enrollments() {
            if keep_dids.contains(&rec.did) {
                let re_signed = EnrollmentRecord::sign(
                    new_root_keypair,
                    rec.did,
                    rec.pubkey,
                    rec.roles.clone(),
                    enrolled_at,
                )?;
                self.enrollments.push(re_signed);
            }
        }
        self.sign(new_root_keypair)?;
        Ok(())
    }

    /// Explicitly carry forward selected devices (preserving each device's Ed25519 or PQ/hybrid
    /// `PublicKeyMaterial`) by re-signing under crypto-agile `new_root_keypair`.
    pub fn carry_forward_devices_agile(
        &mut self,
        new_root_keypair: &AgileKeypair,
        previous: &VerifiedTrustManifest,
        keep_dids: &BTreeSet<Did>,
        enrolled_at: Timestamp,
    ) -> Result<(), EnrollmentError> {
        for rec in previous.enrollments() {
            if keep_dids.contains(&rec.did) {
                let device_pk = rec.device_public_key()?;
                let re_signed = EnrollmentRecord::sign_agile(
                    new_root_keypair,
                    rec.did,
                    device_pk,
                    rec.roles.clone(),
                    enrolled_at,
                )?;
                self.enrollments.push(re_signed);
            }
        }
        self.sign_agile(new_root_keypair)?;
        Ok(())
    }

    /// Carry forward enrolled guardians from `previous` by re-signing each `GuardianEnrollment`
    /// under classic Ed25519 `new_root_keypair`.
    pub fn carry_forward_guardians(
        &mut self,
        new_root_keypair: &DaemonKeypair,
        previous: &VerifiedTrustManifest,
        enrolled_at: Timestamp,
    ) -> Result<(), EnrollmentError> {
        for g in previous.guardians() {
            let re_signed =
                GuardianEnrollment::sign(new_root_keypair, g.did, g.pubkey, g.gclass, enrolled_at)?;
            self.guardians.push(re_signed);
        }
        self.guardian_threshold = previous.guardian_threshold();
        self.recovery_delay_epochs = previous.recovery_delay_epochs();
        self.veto_cooldown_epochs = previous.veto_cooldown_epochs();
        self.sign(new_root_keypair)?;
        Ok(())
    }

    /// Carry forward enrolled guardians from `previous` by re-signing each `GuardianEnrollment`
    /// under crypto-agile `new_root_keypair`.
    pub fn carry_forward_guardians_agile(
        &mut self,
        new_root_keypair: &AgileKeypair,
        previous: &VerifiedTrustManifest,
        enrolled_at: Timestamp,
    ) -> Result<(), EnrollmentError> {
        for g in previous.guardians() {
            let g_pk = g.guardian_public_key()?;
            let re_signed = GuardianEnrollment::sign_agile(
                new_root_keypair,
                g.did,
                g_pk,
                g.gclass,
                enrolled_at,
            )?;
            self.guardians.push(re_signed);
        }
        self.guardian_threshold = previous.guardian_threshold();
        self.recovery_delay_epochs = previous.recovery_delay_epochs();
        self.veto_cooldown_epochs = previous.veto_cooldown_epochs();
        self.sign_agile(new_root_keypair)?;
        Ok(())
    }

    /// Encode this manifest to canonical DAG-CBOR.
    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    /// Decode a manifest from canonical DAG-CBOR.
    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }

    /// Cryptographically verify the mandatory non-zero `successor_commitment`, root key
    /// (classic Ed25519 or PQ/hybrid), epoch chaining, symmetric gossip key, every
    /// `EnrollmentRecord`, every `GuardianEnrollment`, guardian threshold bounds, and
    /// the manifest's `sig_by_root` / `pq_sig_by_root`.
    pub fn verify(&self) -> Result<VerifiedTrustManifest, EnrollmentError> {
        if self.root_did_bytes.is_empty() {
            return Err(EnrollmentError::EmptyRootTopicTag);
        }
        if self.mesh_gossip_key == [0u8; 32] {
            return Err(EnrollmentError::ZeroGossipKey);
        }
        if self.successor_commitment.0 == [0u8; 32] {
            return Err(EnrollmentError::EmptySuccessorCommitment);
        }
        if self.root_epoch == 0 && self.prev_manifest_cid.is_some() {
            return Err(EnrollmentError::GenesisHasPrevManifest);
        }
        if self.root_epoch > 0 && self.prev_manifest_cid.is_none() {
            return Err(EnrollmentError::MissingPrevManifestCid {
                epoch: self.root_epoch,
            });
        }
        if self.guardian_threshold > (self.guardians.len() as u64)
            || (!self.guardians.is_empty() && self.guardian_threshold == 0)
        {
            return Err(EnrollmentError::InvalidGuardianThreshold {
                threshold: self.guardian_threshold,
                guardian_count: self.guardians.len(),
            });
        }

        let root_pk = self.root_public_key()?;
        let root_vk = root_pk
            .ed25519_bytes()
            .map(|b| {
                VerifyingKey::from_bytes(b).map_err(|e| EnrollmentError::InvalidPublicKey {
                    did: self.root_did,
                    reason: e.to_string(),
                })
            })
            .transpose()?;

        let mut keys: BTreeMap<Did, VerifyingKey> = BTreeMap::new();
        let mut agile_keys: BTreeMap<Did, PublicKeyMaterial> = BTreeMap::new();
        if let Some(vk) = root_vk {
            keys.insert(self.root_did, vk);
        }
        agile_keys.insert(self.root_did, root_pk.clone());

        let mut roles_by_did: BTreeMap<Did, BTreeSet<DeviceRole>> = BTreeMap::new();
        let mut witnesses: BTreeSet<Did> = BTreeSet::new();
        let mut authenticators: BTreeSet<Did> = BTreeSet::new();
        let mut seen_dids: BTreeSet<Did> = BTreeSet::new();

        for record in &self.enrollments {
            if !seen_dids.insert(record.did) {
                return Err(EnrollmentError::DuplicateEnrollment { did: record.did });
            }
            let device_pk = record.verify_agile(self.root_did, &root_pk)?;
            if record.did == self.root_did && device_pk != root_pk {
                return Err(EnrollmentError::RootKeyConflict {
                    root_did: self.root_did,
                });
            }
            if let Some(ed_bytes) = device_pk.ed25519_bytes()
                && let Ok(vk) = VerifyingKey::from_bytes(ed_bytes)
            {
                keys.insert(record.did, vk);
            }
            agile_keys.insert(record.did, device_pk);
            if record.roles.contains(&DeviceRole::ProximityWitness) {
                witnesses.insert(record.did);
            }
            if record
                .roles
                .contains(&DeviceRole::UserPresenceAuthenticator)
            {
                authenticators.insert(record.did);
            }
            roles_by_did.insert(record.did, record.roles.clone());
        }

        let mut guardian_keys: BTreeMap<Did, VerifyingKey> = BTreeMap::new();
        let mut guardian_agile_keys: BTreeMap<Did, PublicKeyMaterial> = BTreeMap::new();
        let mut guardian_classes: BTreeMap<Did, GuardianClass> = BTreeMap::new();
        for guardian in &self.guardians {
            if guardian_agile_keys.contains_key(&guardian.did) {
                return Err(EnrollmentError::DuplicateGuardian { did: guardian.did });
            }
            let guardian_pk = guardian.verify_agile(self.root_did, &root_pk)?;
            if let Some(existing_pk) = agile_keys.get(&guardian.did)
                && existing_pk != &guardian_pk
            {
                return Err(EnrollmentError::GuardianKeyConflict { did: guardian.did });
            }
            if let Some(ed_bytes) = guardian_pk.ed25519_bytes()
                && let Ok(vk) = VerifyingKey::from_bytes(ed_bytes)
            {
                guardian_keys.insert(guardian.did, vk);
            }
            guardian_agile_keys.insert(guardian.did, guardian_pk);
            guardian_classes.insert(guardian.did, guardian.gclass);
        }

        let (manifest_cid, body_cbor) = self.manifest_cid_and_body()?;
        let root_sig = self.root_signature_material();
        verify_agile(
            &root_pk,
            self.root_did,
            DOMAIN_ROOT_TRUST_MANIFEST,
            &manifest_cid,
            &body_cbor,
            &root_sig,
        )?;

        Ok(VerifiedTrustManifest {
            manifest_cid,
            root_epoch: self.root_epoch,
            root_did: self.root_did,
            root_pubkey: self.root_pubkey,
            root_verifying_key: root_vk,
            root_public_key: root_pk,
            root_did_bytes: self.root_did_bytes.clone(),
            prev_manifest_cid: self.prev_manifest_cid,
            successor_commitment: self.successor_commitment,
            mesh_gossip_key: self.mesh_gossip_key,
            keys,
            agile_keys,
            roles_by_did,
            trusted_witnesses: witnesses.into_iter().collect(),
            trusted_authenticators: authenticators.into_iter().collect(),
            enrollments: self.enrollments.clone(),
            guardians: self.guardians.clone(),
            guardian_keys,
            guardian_agile_keys,
            guardian_classes,
            guardian_threshold: self.guardian_threshold,
            recovery_delay_epochs: self.recovery_delay_epochs,
            veto_cooldown_epochs: self.veto_cooldown_epochs,
            sig_by_root: self.sig_by_root,
            pq_sig_by_root: self.pq_sig_by_root.clone(),
            raw_manifest: self.clone(),
        })
    }
}

/// Cryptographically verified owner-root trust manifest.
///
/// Can ONLY be obtained via [`RootTrustManifest::verify`], ensuring `DaemonNode`
/// never boots from unverified static key tables or zero successor commitments.
#[derive(Debug, Clone)]
pub struct VerifiedTrustManifest {
    manifest_cid: Cid,
    root_epoch: u64,
    root_did: Did,
    root_pubkey: [u8; 32],
    root_verifying_key: Option<VerifyingKey>,
    root_public_key: PublicKeyMaterial,
    root_did_bytes: Vec<u8>,
    prev_manifest_cid: Option<Cid>,
    successor_commitment: Cid,
    mesh_gossip_key: [u8; 32],
    keys: BTreeMap<Did, VerifyingKey>,
    agile_keys: BTreeMap<Did, PublicKeyMaterial>,
    roles_by_did: BTreeMap<Did, BTreeSet<DeviceRole>>,
    trusted_witnesses: Vec<Did>,
    trusted_authenticators: Vec<Did>,
    enrollments: Vec<EnrollmentRecord>,
    guardians: Vec<GuardianEnrollment>,
    guardian_keys: BTreeMap<Did, VerifyingKey>,
    guardian_agile_keys: BTreeMap<Did, PublicKeyMaterial>,
    guardian_classes: BTreeMap<Did, GuardianClass>,
    guardian_threshold: u64,
    recovery_delay_epochs: u64,
    veto_cooldown_epochs: u64,
    sig_by_root: [u8; 64],
    pq_sig_by_root: Option<SignatureMaterial>,
    raw_manifest: RootTrustManifest,
}

impl VerifiedTrustManifest {
    #[must_use]
    pub const fn manifest_cid(&self) -> Cid {
        self.manifest_cid
    }

    #[must_use]
    pub const fn root_epoch(&self) -> u64 {
        self.root_epoch
    }

    #[must_use]
    pub const fn root_did(&self) -> Did {
        self.root_did
    }

    #[must_use]
    pub const fn root_pubkey(&self) -> [u8; 32] {
        self.root_pubkey
    }

    /// Return the owner-root's classic Ed25519 `VerifyingKey` if the root uses Ed25519 or Hybrid.
    #[must_use]
    pub const fn root_verifying_key(&self) -> Option<VerifyingKey> {
        self.root_verifying_key
    }

    /// Return the owner-root's crypto-agile `PublicKeyMaterial`.
    #[must_use]
    pub const fn root_public_key(&self) -> &PublicKeyMaterial {
        &self.root_public_key
    }

    /// Return the owner-root's signature algorithm (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`).
    #[must_use]
    pub const fn root_sig_alg(&self) -> SigAlg {
        self.root_public_key.alg()
    }

    #[must_use]
    pub fn root_did_bytes(&self) -> &[u8] {
        &self.root_did_bytes
    }

    #[must_use]
    pub const fn prev_manifest_cid(&self) -> Option<Cid> {
        self.prev_manifest_cid
    }

    #[must_use]
    pub const fn successor_commitment(&self) -> Cid {
        self.successor_commitment
    }

    #[must_use]
    pub const fn mesh_gossip_key(&self) -> &[u8; 32] {
        &self.mesh_gossip_key
    }

    /// Materialize a fresh `sim_core::KeyRegistry` populated strictly from verified enrollments
    /// and the manifest's `root_did` key using `KeyRegistry::insert_agile`.
    #[must_use]
    pub fn build_key_registry(&self) -> KeyRegistry {
        let mut reg = KeyRegistry::new();
        for (&did, pk) in &self.agile_keys {
            reg.insert_agile(did, pk.clone());
        }
        reg
    }

    /// Lookup an enrolled device's verified classic Ed25519 `VerifyingKey`, if present.
    #[must_use]
    pub fn classic_key(&self, did: Did) -> Option<&VerifyingKey> {
        self.keys.get(&did)
    }

    /// Lookup an enrolled device's verified crypto-agile `PublicKeyMaterial`.
    #[must_use]
    pub fn agile_key(&self, did: Did) -> Option<&PublicKeyMaterial> {
        self.agile_keys.get(&did)
    }

    /// Return the set of enrolled device DIDs (plus `root_did`) present in this manifest.
    #[must_use]
    pub fn enrolled_dids(&self) -> BTreeSet<Did> {
        self.agile_keys.keys().copied().collect()
    }

    /// Deterministically sorted list of enrolled `DeviceRole::ProximityWitness` DIDs.
    #[must_use]
    pub fn trusted_witnesses(&self) -> &[Did] {
        &self.trusted_witnesses
    }

    /// Deterministically sorted list of enrolled `DeviceRole::UserPresenceAuthenticator` DIDs.
    #[must_use]
    pub fn trusted_authenticators(&self) -> &[Did] {
        &self.trusted_authenticators
    }

    /// Return the enrolled roles for `did`, if any.
    #[must_use]
    pub fn roles_for(&self, did: Did) -> Option<&BTreeSet<DeviceRole>> {
        self.roles_by_did.get(&did)
    }

    /// Return `true` iff `did` was enrolled with `role`.
    #[must_use]
    pub fn has_role(&self, did: Did, role: DeviceRole) -> bool {
        self.roles_by_did
            .get(&did)
            .is_some_and(|roles| roles.contains(&role))
    }

    /// Return the verified `EnrollmentRecord`s.
    #[must_use]
    pub fn enrollments(&self) -> &[EnrollmentRecord] {
        &self.enrollments
    }

    /// Return the verified `GuardianEnrollment`s.
    #[must_use]
    pub fn guardians(&self) -> &[GuardianEnrollment] {
        &self.guardians
    }

    /// Return `sim_core::GuardianEntry` projections for all enrolled guardians.
    #[must_use]
    pub fn guardian_entries(&self) -> Vec<GuardianEntry> {
        self.guardians
            .iter()
            .map(GuardianEnrollment::to_entry)
            .collect()
    }

    /// Lookup an enrolled guardian's verified classic Ed25519 verifying key.
    #[must_use]
    pub fn guardian_key(&self, did: Did) -> Option<&VerifyingKey> {
        self.guardian_keys.get(&did)
    }

    /// Lookup an enrolled guardian's verified crypto-agile `PublicKeyMaterial`.
    #[must_use]
    pub fn guardian_public_key(&self, did: Did) -> Option<&PublicKeyMaterial> {
        self.guardian_agile_keys.get(&did)
    }

    /// Lookup an enrolled guardian's `GuardianClass` (`Human` | `Device`).
    #[must_use]
    pub fn guardian_class(&self, did: Did) -> Option<GuardianClass> {
        self.guardian_classes.get(&did).copied()
    }

    #[must_use]
    pub const fn guardian_threshold(&self) -> u64 {
        self.guardian_threshold
    }

    #[must_use]
    pub const fn recovery_delay_epochs(&self) -> u64 {
        self.recovery_delay_epochs
    }

    #[must_use]
    pub const fn veto_cooldown_epochs(&self) -> u64 {
        self.veto_cooldown_epochs
    }

    /// Return the underlying verified `RootTrustManifest`.
    #[must_use]
    pub const fn raw_manifest(&self) -> &RootTrustManifest {
        &self.raw_manifest
    }

    /// Project this verified trust manifest into `sim_core::RootManifest` for `NodeState`
    /// using lossless full 256-bit `Hash`.
    #[must_use]
    pub fn to_symbolic_root_manifest(&self) -> RootManifest {
        let root_sig = self
            .pq_sig_by_root
            .clone()
            .unwrap_or(SignatureMaterial::Ed25519(self.sig_by_root));
        let mut sym = RootManifest {
            epoch: self.root_epoch,
            root_did: self.root_did,
            manifest_hash: Hash::from(self.manifest_cid),
            prev_manifest_hash: self.prev_manifest_cid.map(Hash::from),
            successor_commitment: Hash::from(self.successor_commitment),
            guardians: self.guardian_entries(),
            guardian_threshold: self.guardian_threshold,
            carried_devices: self.enrollments.iter().map(|e| e.did).collect(),
            recovery_delay_epochs: self.recovery_delay_epochs,
            veto_cooldown_epochs: self.veto_cooldown_epochs,
            sig: Sig {
                signer: self.root_did,
                payload_hash: Hash::ZERO,
                tag: root_sig.tag_u64(),
            },
        };
        sym.sig.payload_hash = root_manifest_payload_hash(&sym);
        sym
    }
}

#[cfg(test)]
mod tests {
    use sim_core::compute_successor_commitment;

    use super::*;

    fn test_seed(did: Did, salt: u8) -> [u8; 32] {
        let mut buf = [0u8; 9];
        buf[..8].copy_from_slice(&did.to_le_bytes());
        buf[8] = salt;
        *blake3::hash(&buf).as_bytes()
    }

    #[test]
    fn enrollment_ceremony_bootstraps_registry_roles_guardians_and_gossip_key() {
        let root_kp = DaemonKeypair::from_seed(1, test_seed(1, 10));
        let succ_kp = DaemonKeypair::from_seed(1, test_seed(1, 11));
        let presenter_kp = DaemonKeypair::from_seed(3, test_seed(3, 10));
        let actuator_kp = DaemonKeypair::from_seed(4, test_seed(4, 10));
        let w1_kp = DaemonKeypair::from_seed(1001, test_seed(1001, 10));
        let auth_kp = DaemonKeypair::from_seed(2001, test_seed(2001, 10));
        let g_human_kp = DaemonKeypair::from_seed(4001, test_seed(4001, 10));
        let g_device_kp = DaemonKeypair::from_seed(4002, test_seed(4002, 10));

        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(1, b"did:daemon-mesh:root:1", b"ceremony-1");
        let succ_comm = compute_successor_commitment(&succ_kp.public_key_bytes());
        let mut manifest = RootTrustManifest::new(
            &root_kp,
            b"did:daemon-mesh:root:1".to_vec(),
            gossip_key,
            succ_comm,
        );
        manifest
            .enroll(
                &root_kp,
                presenter_kp.did(),
                presenter_kp.public_key_bytes(),
                [DeviceRole::Presenter],
                1_000,
            )
            .expect("enroll presenter");
        manifest
            .enroll(
                &root_kp,
                actuator_kp.did(),
                actuator_kp.public_key_bytes(),
                [DeviceRole::Actuator],
                1_000,
            )
            .expect("enroll actuator");
        manifest
            .enroll(
                &root_kp,
                w1_kp.did(),
                w1_kp.public_key_bytes(),
                [DeviceRole::ProximityWitness],
                1_000,
            )
            .expect("enroll witness");
        manifest
            .enroll(
                &root_kp,
                auth_kp.did(),
                auth_kp.public_key_bytes(),
                [DeviceRole::UserPresenceAuthenticator],
                1_000,
            )
            .expect("enroll authenticator");
        manifest
            .enroll_guardian(
                &root_kp,
                g_human_kp.did(),
                g_human_kp.public_key_bytes(),
                GuardianClass::Human,
                1_000,
            )
            .expect("enroll human guardian");
        manifest
            .enroll_guardian(
                &root_kp,
                g_device_kp.did(),
                g_device_kp.public_key_bytes(),
                GuardianClass::Device,
                1_000,
            )
            .expect("enroll device guardian");
        manifest
            .set_recovery_policy(&root_kp, 2, DEFAULT_RECOVERY_DELAY_EPOCHS, 24)
            .expect("set recovery policy");

        // Roundtrip through DAG-CBOR before verification.
        let encoded = manifest.encode_dag_cbor().expect("encode manifest");
        let decoded = RootTrustManifest::decode_dag_cbor(&encoded).expect("decode manifest");
        let verified = decoded.verify().expect("verify manifest");

        let reg = verified.build_key_registry();
        assert_eq!(reg.len(), 5);
        assert_eq!(
            reg.get(auth_kp.did()).expect("auth key").to_bytes(),
            auth_kp.public_key_bytes()
        );
        assert_eq!(verified.root_epoch(), 0);
        assert_eq!(verified.successor_commitment(), succ_comm);
        assert_eq!(verified.guardian_threshold(), 2);
        assert_eq!(
            verified.recovery_delay_epochs(),
            DEFAULT_RECOVERY_DELAY_EPOCHS
        );
        assert_eq!(verified.veto_cooldown_epochs(), 24);
        assert_eq!(
            verified.guardian_class(g_human_kp.did()),
            Some(GuardianClass::Human)
        );
        assert_eq!(
            verified.guardian_class(g_device_kp.did()),
            Some(GuardianClass::Device)
        );
        assert_eq!(verified.trusted_witnesses(), &[1001]);
        assert_eq!(verified.trusted_authenticators(), &[2001]);
        assert_eq!(verified.mesh_gossip_key(), &gossip_key);
        assert!(verified.has_role(4, DeviceRole::Actuator));
        assert!(!verified.has_role(4, DeviceRole::ProximityWitness));
    }

    #[test]
    fn tampered_enrollment_record_and_invalid_manifests_rejected() {
        let root_kp = DaemonKeypair::from_seed(1, test_seed(1, 20));
        let succ_kp = DaemonKeypair::from_seed(1, test_seed(1, 21));
        let other_kp = DaemonKeypair::from_seed(99, test_seed(99, 20));
        let dev_kp = DaemonKeypair::from_seed(3, test_seed(3, 20));
        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(1, b"did:daemon-mesh:root:1", b"ceremony-2");
        let succ_comm = compute_successor_commitment(&succ_kp.public_key_bytes());

        let mut manifest = RootTrustManifest::new(
            &root_kp,
            b"did:daemon-mesh:root:1".to_vec(),
            gossip_key,
            succ_comm,
        );
        manifest
            .enroll(
                &root_kp,
                dev_kp.did(),
                dev_kp.public_key_bytes(),
                [DeviceRole::Presenter],
                1_000,
            )
            .expect("enroll");

        // 1) Escalating role after signing invalidates sig_by_root.
        let mut tampered_role = manifest.clone();
        tampered_role.enrollments[0]
            .roles
            .insert(DeviceRole::UserPresenceAuthenticator);
        assert!(matches!(
            tampered_role.verify(),
            Err(EnrollmentError::Crypto(CryptoError::InvalidSignature(1)))
        ));

        // 2) Record signed by non-root key is rejected.
        let mut wrong_signer = manifest.clone();
        wrong_signer.enrollments[0] = EnrollmentRecord::sign(
            &other_kp,
            dev_kp.did(),
            dev_kp.public_key_bytes(),
            BTreeSet::from([DeviceRole::Presenter]),
            1_000,
        )
        .expect("sign by other");
        assert!(matches!(
            wrong_signer.verify(),
            Err(EnrollmentError::RootDidMismatch { .. })
        ));

        // 3) All-zero gossip key is rejected.
        let mut zero_key = manifest.clone();
        zero_key.mesh_gossip_key = [0u8; 32];
        assert!(matches!(
            zero_key.verify(),
            Err(EnrollmentError::ZeroGossipKey)
        ));

        // 4) Missing / all-zero successor_commitment is strictly rejected for both genesis and rotated manifests.
        let mut zero_comm = manifest.clone();
        zero_comm.successor_commitment = Cid([0u8; 32]);
        assert!(matches!(
            zero_comm.verify(),
            Err(EnrollmentError::EmptySuccessorCommitment)
        ));

        let mut rotated_zero_comm = RootTrustManifest::new_for_epoch(
            &succ_kp,
            1,
            manifest.manifest_cid().expect("cid"),
            b"did:daemon-mesh:root:1".to_vec(),
            gossip_key,
            Cid([0u8; 32]),
        );
        rotated_zero_comm.sign(&succ_kp).expect("sign");
        assert!(matches!(
            rotated_zero_comm.verify(),
            Err(EnrollmentError::EmptySuccessorCommitment)
        ));
    }
}
