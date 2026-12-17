//! Explicit owner-root enrollment ceremony and `RootTrustManifest` verification.
//!
//! Eliminates unspoken static trust by requiring every `DaemonNode` to bootstrap its
//! `KeyRegistry`, `trusted_witnesses`, `trusted_authenticators`, and symmetric
//! `mesh_gossip_key` from a cryptographically verified `RootTrustManifest` whose
//! `EnrollmentRecord`s are individually signed by `root_did`'s Ed25519 key over
//! domain-separated DAG-CBOR (`DOMAIN_ENROLLMENT = b"daemon-mesh/enrollment/v1"`).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sim_core::{
    CryptoError, DaemonKeypair, Did, KeyRegistry, Timestamp, WireError, blake3_cid, from_dag_cbor,
    to_dag_cbor, verify_ed25519,
};
use thiserror::Error;

/// Canonical domain separation prefix for owner-root device enrollment records.
pub const DOMAIN_ENROLLMENT: &[u8] = b"daemon-mesh/enrollment/v1";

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
    #[error("enrollment record for DID {did} references root_did {found}, expected {expected}")]
    RootDidMismatch { did: Did, expected: Did, found: Did },
    #[error("enrollment record for root DID {root_did} conflicts with manifest root_pubkey")]
    RootKeyConflict { root_did: Did },
    #[error("root_did_bytes topic tag must not be empty")]
    EmptyRootTopicTag,
    #[error("mesh_gossip_key must not be all-zero")]
    ZeroGossipKey,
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
}

/// Owner-root signed enrollment record binding a device's DID, Ed25519 public key,
/// and deterministic set of `DeviceRole`s.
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
}

impl EnrollmentRecord {
    fn canonical_body(&self) -> EnrollmentBody {
        EnrollmentBody {
            did: self.did,
            pubkey: self.pubkey,
            roles: self.roles.clone(),
            enrolled_at: self.enrolled_at,
            root_did: self.root_did,
        }
    }

    fn signing_material(
        body: &EnrollmentBody,
    ) -> Result<(sim_core::Cid, Vec<u8>), EnrollmentError> {
        let body_cbor = to_dag_cbor(body)?;
        let cid = blake3_cid(DOMAIN_ENROLLMENT, &body_cbor);
        Ok((cid, body_cbor))
    }

    /// Sign a new `EnrollmentRecord` under `root_keypair` using domain-separated DAG-CBOR
    /// (`DOMAIN_ENROLLMENT`).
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
        })
    }

    /// Verify `pubkey` validity, non-empty roles, `root_did` match, and `sig_by_root`
    /// under `root_verifying_key`.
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
}

/// Unverified wire/storage owner-root trust manifest exchanged during device onboarding.
///
/// Call [`RootTrustManifest::verify`] to validate every enrollment signature under
/// `root_did`'s Ed25519 public key and obtain a [`VerifiedTrustManifest`] suitable for
/// bootstrapping a `DaemonNode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootTrustManifest {
    pub root_did: Did,
    #[serde(with = "serde_bytes_32")]
    pub root_pubkey: [u8; 32],
    pub root_did_bytes: Vec<u8>,
    #[serde(with = "serde_bytes_32")]
    pub mesh_gossip_key: [u8; 32],
    pub enrollments: Vec<EnrollmentRecord>,
}

impl RootTrustManifest {
    /// Create an empty `RootTrustManifest` anchored at `root_keypair`.
    #[must_use]
    pub fn new(
        root_keypair: &DaemonKeypair,
        root_did_bytes: Vec<u8>,
        mesh_gossip_key: [u8; 32],
    ) -> Self {
        Self {
            root_did: root_keypair.did(),
            root_pubkey: root_keypair.public_key_bytes(),
            root_did_bytes,
            mesh_gossip_key,
            enrollments: Vec::new(),
        }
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

    /// Sign and append a new `EnrollmentRecord` for `(did, pubkey, roles)` under `root_keypair`.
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

    /// Cryptographically verify the root key, symmetric gossip key, and every `EnrollmentRecord`
    /// signature under `root_did`'s Ed25519 key.
    pub fn verify(&self) -> Result<VerifiedTrustManifest, EnrollmentError> {
        if self.root_did_bytes.is_empty() {
            return Err(EnrollmentError::EmptyRootTopicTag);
        }
        if self.mesh_gossip_key == [0u8; 32] {
            return Err(EnrollmentError::ZeroGossipKey);
        }
        let root_vk = VerifyingKey::from_bytes(&self.root_pubkey).map_err(|e| {
            EnrollmentError::InvalidPublicKey {
                did: self.root_did,
                reason: e.to_string(),
            }
        })?;

        let mut keys: BTreeMap<Did, VerifyingKey> = BTreeMap::new();
        keys.insert(self.root_did, root_vk);

        let mut roles_by_did: BTreeMap<Did, BTreeSet<DeviceRole>> = BTreeMap::new();
        let mut witnesses: BTreeSet<Did> = BTreeSet::new();
        let mut authenticators: BTreeSet<Did> = BTreeSet::new();
        let mut seen_dids: BTreeSet<Did> = BTreeSet::new();

        for record in &self.enrollments {
            if !seen_dids.insert(record.did) {
                return Err(EnrollmentError::DuplicateEnrollment { did: record.did });
            }
            if record.did == self.root_did && record.pubkey != self.root_pubkey {
                return Err(EnrollmentError::RootKeyConflict {
                    root_did: self.root_did,
                });
            }
            let device_vk = record.verify(self.root_did, &root_vk)?;
            keys.insert(record.did, device_vk);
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

        Ok(VerifiedTrustManifest {
            root_did: self.root_did,
            root_pubkey: self.root_pubkey,
            root_verifying_key: root_vk,
            root_did_bytes: self.root_did_bytes.clone(),
            mesh_gossip_key: self.mesh_gossip_key,
            keys,
            roles_by_did,
            trusted_witnesses: witnesses.into_iter().collect(),
            trusted_authenticators: authenticators.into_iter().collect(),
            enrollments: self.enrollments.clone(),
        })
    }
}

/// Cryptographically verified owner-root trust manifest.
///
/// Can ONLY be obtained via [`RootTrustManifest::verify`], ensuring `DaemonNode`
/// never boots from unverified static key tables.
#[derive(Debug, Clone)]
pub struct VerifiedTrustManifest {
    root_did: Did,
    root_pubkey: [u8; 32],
    root_verifying_key: VerifyingKey,
    root_did_bytes: Vec<u8>,
    mesh_gossip_key: [u8; 32],
    keys: BTreeMap<Did, VerifyingKey>,
    roles_by_did: BTreeMap<Did, BTreeSet<DeviceRole>>,
    trusted_witnesses: Vec<Did>,
    trusted_authenticators: Vec<Did>,
    enrollments: Vec<EnrollmentRecord>,
}

impl VerifiedTrustManifest {
    #[must_use]
    pub const fn root_did(&self) -> Did {
        self.root_did
    }

    #[must_use]
    pub const fn root_pubkey(&self) -> [u8; 32] {
        self.root_pubkey
    }

    #[must_use]
    pub const fn root_verifying_key(&self) -> VerifyingKey {
        self.root_verifying_key
    }

    #[must_use]
    pub fn root_did_bytes(&self) -> &[u8] {
        &self.root_did_bytes
    }

    #[must_use]
    pub const fn mesh_gossip_key(&self) -> &[u8; 32] {
        &self.mesh_gossip_key
    }

    /// Materialize a fresh `sim_core::KeyRegistry` populated strictly from verified enrollments
    /// and the manifest's `root_did` key.
    #[must_use]
    pub fn build_key_registry(&self) -> KeyRegistry {
        let mut reg = KeyRegistry::new();
        for (&did, &vk) in &self.keys {
            reg.register(did, vk);
        }
        reg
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_seed(did: Did, salt: u8) -> [u8; 32] {
        let mut buf = [0u8; 9];
        buf[..8].copy_from_slice(&did.to_le_bytes());
        buf[8] = salt;
        *blake3::hash(&buf).as_bytes()
    }

    #[test]
    fn enrollment_ceremony_bootstraps_registry_roles_and_gossip_key() {
        let root_kp = DaemonKeypair::from_seed(1, test_seed(1, 10));
        let presenter_kp = DaemonKeypair::from_seed(3, test_seed(3, 10));
        let actuator_kp = DaemonKeypair::from_seed(4, test_seed(4, 10));
        let w1_kp = DaemonKeypair::from_seed(1001, test_seed(1001, 10));
        let auth_kp = DaemonKeypair::from_seed(2001, test_seed(2001, 10));

        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(1, b"did:daemon-mesh:root:1", b"ceremony-1");
        let mut manifest =
            RootTrustManifest::new(&root_kp, b"did:daemon-mesh:root:1".to_vec(), gossip_key);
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
        assert_eq!(verified.trusted_witnesses(), &[1001]);
        assert_eq!(verified.trusted_authenticators(), &[2001]);
        assert_eq!(verified.mesh_gossip_key(), &gossip_key);
        assert!(verified.has_role(4, DeviceRole::Actuator));
        assert!(!verified.has_role(4, DeviceRole::ProximityWitness));
    }

    #[test]
    fn tampered_enrollment_record_and_invalid_manifests_rejected() {
        let root_kp = DaemonKeypair::from_seed(1, test_seed(1, 20));
        let other_kp = DaemonKeypair::from_seed(99, test_seed(99, 20));
        let dev_kp = DaemonKeypair::from_seed(3, test_seed(3, 20));
        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(1, b"did:daemon-mesh:root:1", b"ceremony-2");

        let mut manifest =
            RootTrustManifest::new(&root_kp, b"did:daemon-mesh:root:1".to_vec(), gossip_key);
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
        let mut zero_key = manifest;
        zero_key.mesh_gossip_key = [0u8; 32];
        assert!(matches!(
            zero_key.verify(),
            Err(EnrollmentError::ZeroGossipKey)
        ));
    }
}
