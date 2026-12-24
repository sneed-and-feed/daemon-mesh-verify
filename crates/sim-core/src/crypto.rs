//! Real cryptographic wire layer: Ed25519 (`ed25519-dalek`), BLAKE3 CIDs (`blake3`),
//! deterministic DAG-CBOR wire envelopes, and symbolic bridge into `VerifyOracle`.
//!
//! All randomness uses caller-supplied seeded RNGs (`ChaCha8Rng`); no wall clocks
//! or OS ambient entropy are consulted during simulation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ciborium::Value as CborValue;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cbor::{WireError, cbor_bytes32, cbor_bytes64, from_dag_cbor, to_dag_cbor};
use crate::dolev_yao::{
    ListOracle, delegation_payload_hash, epoch_payload_hash, guardian_approval_payload_hash,
    presence_payload_hash, recovery_veto_payload_hash, root_manifest_payload_hash,
    witness_payload_hash,
};
use crate::sig_alg::{AgileKeypair, PublicKeyMaterial, SigAlg, SignatureMaterial, verify_agile};
use crate::signer::SignerBackend;
use crate::types::{
    Delegation, Did, DistanceCm, EpochHeader, GuardianApproval, GuardianEntry, Hash, OracleEntry,
    RecoveryVeto, RootManifest, Scope, SeqNo, Sig, Timestamp, UserPresenceAttestation,
    WitnessReceipt,
};

/// Domain separation prefixes for BLAKE3 CIDs and Ed25519 signing transcripts.
pub const DOMAIN_DELEGATION: &[u8] = b"daemon-mesh/v1/delegation";
pub const DOMAIN_WITNESS: &[u8] = b"daemon-mesh/v1/witness";
pub const DOMAIN_EPOCH: &[u8] = b"daemon-mesh/v1/epoch";
pub const DOMAIN_REVOCATION: &[u8] = b"daemon-mesh/v1/revocation";
pub const DOMAIN_AGENT_CARD: &[u8] = b"daemon-mesh/v1/agent-card";
pub const DOMAIN_WITNESS_SET: &[u8] = b"daemon-mesh/v1/witness-set";
pub const DOMAIN_USER_PRESENCE: &[u8] = b"daemon-mesh/v1/user-presence";
pub const DOMAIN_ROOT_SUCCESSOR: &[u8] = b"daemon-mesh/root-successor/v1";
pub const DOMAIN_ROOT_MANIFEST: &[u8] = b"daemon-mesh/v1/root-manifest";
pub const DOMAIN_ROOT_TRANSITION: &[u8] = b"daemon-mesh/v1/root-transition";
pub const DOMAIN_GUARDIAN_APPROVAL: &[u8] = b"daemon-mesh/v1/guardian-approval";
pub const DOMAIN_RECOVERY_VETO: &[u8] = b"daemon-mesh/v1/recovery-veto";

/// Errors returned by cryptographic operations, CID verification, or key decoding.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("DAG-CBOR wire error: {0}")]
    Wire(#[from] WireError),
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid Ed25519 verifying key: {0}")]
    InvalidVerifyingKey(String),
    #[error("unknown signer DID {0} in key registry")]
    UnknownSigner(Did),
    #[error("BLAKE3 CID mismatch: expected {expected}, computed {computed}")]
    CidMismatch { expected: Cid, computed: Cid },
    #[error("signature verification failed for signer DID {0}")]
    InvalidSignature(Did),
    #[error("owner-root manifest requires a non-zero pre-committed successorCommitment")]
    EmptySuccessorCommitment,
    #[error("unsupported signature algorithm {0:?} (enable `pq-mldsa` feature)")]
    UnsupportedAlgorithm(SigAlg),
    #[error("signature algorithm mismatch: public key is {key_alg:?}, signature is {sig_alg:?}")]
    AlgorithmMismatch { key_alg: SigAlg, sig_alg: SigAlg },
    #[error("invalid public key material: {0}")]
    InvalidPublicKeyMaterial(String),
    #[error("invalid signature material: {0}")]
    InvalidSignatureMaterial(String),
    #[error("signing failed: {0}")]
    SigningFailed(String),
    #[error("hardware signer requires user presence authorization for DID {0}")]
    UserPresenceRequired(Did),
}

/// Constant-time byte-slice equality using `subtle::ConstantTimeEq`.
///
/// Returns `true` iff `a` and `b` have identical lengths and byte contents without
/// short-circuiting on the first differing byte.
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Encode bytes as lowercase hexadecimal string.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode a hexadecimal string into raw bytes.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, CryptoError> {
    if !hex.len().is_multiple_of(2) {
        return Err(CryptoError::InvalidHex("odd hex string length".to_owned()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decode a 64-character hexadecimal string into a fixed 32-byte array.
pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], CryptoError> {
    let raw = decode_hex(hex)?;
    raw.try_into().map_err(|v: Vec<u8>| {
        CryptoError::InvalidHex(format!("expected 32 bytes, got {}", v.len()))
    })
}

fn hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(CryptoError::InvalidHex(format!(
            "invalid hex character byte 0x{other:02x}"
        ))),
    }
}

/// 32-byte BLAKE3 Content Identifier (CID) over domain-separated DAG-CBOR bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Cid(#[serde(with = "cbor_bytes32")] pub [u8; 32]);

impl Cid {
    /// Compute a domain-separated BLAKE3 CID over canonical bytes.
    #[must_use]
    pub fn from_domain_bytes(domain: &[u8], data: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&(domain.len() as u64).to_le_bytes());
        hasher.update(domain);
        hasher.update(&(data.len() as u64).to_le_bytes());
        hasher.update(data);
        Self(*hasher.finalize().as_bytes())
    }

    /// Compute a domain-separated BLAKE3 CID of a DAG-CBOR-encoded value.
    pub fn of_dag_cbor<T: Serialize + ?Sized>(domain: &[u8], value: &T) -> Result<Self, WireError> {
        let bytes = to_dag_cbor(value)?;
        Ok(Self::from_domain_bytes(domain, &bytes))
    }

    /// Verify that `self` matches the BLAKE3 CID of `(domain, data)`.
    #[must_use]
    pub fn verify_domain_bytes(&self, domain: &[u8], data: &[u8]) -> bool {
        let computed = Self::from_domain_bytes(domain, data);
        ct_eq_bytes(computed.as_bytes(), self.as_bytes())
    }

    /// Return the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Format as lowercase 64-char hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parse from a 64-char hex string.
    pub fn from_hex(hex: &str) -> Result<Self, CryptoError> {
        Ok(Self(decode_hex_32(hex)?))
    }
}

impl fmt::Debug for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cid({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Compute a domain-separated BLAKE3 CID over canonical DAG-CBOR bytes.
#[must_use]
pub fn blake3_cid(domain: &[u8], cbor_bytes: &[u8]) -> Cid {
    Cid::from_domain_bytes(domain, cbor_bytes)
}

/// Verify a BLAKE3 CID against `(domain, cbor_bytes)`.
#[must_use]
pub fn verify_cid(domain: &[u8], cbor_bytes: &[u8], expected: &Cid) -> bool {
    expected.verify_domain_bytes(domain, cbor_bytes)
}

pub(crate) fn signing_transcript(domain: &[u8], cid: &Cid, body_cbor: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain.len() + 32 + body_cbor.len() + 16);
    msg.extend_from_slice(&(domain.len() as u64).to_le_bytes());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(cid.as_bytes());
    msg.extend_from_slice(&(body_cbor.len() as u64).to_le_bytes());
    msg.extend_from_slice(body_cbor);
    msg
}

/// Deterministic Ed25519 daemon signing identity bound to a numeric `Did`,
/// automatically zeroizing its signing key bytes on drop.
#[derive(Clone)]
pub struct DaemonKeypair {
    did: Did,
    signing_key: SigningKey,
}

impl Drop for DaemonKeypair {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl ZeroizeOnDrop for DaemonKeypair {}

impl fmt::Debug for DaemonKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonKeypair")
            .field("did", &self.did)
            .field("public_key_hex", &self.public_key_hex())
            .finish()
    }
}

impl DaemonKeypair {
    /// Explicitly scrub the Ed25519 signing key material (drops the active `SigningKey`,
    /// invoking `ed25519_dalek::SigningKey`'s `ZeroizeOnDrop` destructor immediately).
    pub(crate) fn zeroize_secrets(&mut self) {
        self.signing_key = SigningKey::from_bytes(&[0u8; 32]);
        self.did = 0;
    }

    /// Construct a deterministic Ed25519 keypair from an explicit 32-byte seed.
    #[must_use]
    pub fn from_seed(did: Did, mut seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self { did, signing_key }
    }

    /// Construct a deterministic Ed25519 keypair from a `u64` simulation seed via `ChaCha8Rng`.
    #[must_use]
    pub fn from_u64_seed(did: Did, seed: u64) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ did.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        Self::from_rng(did, &mut rng)
    }

    /// Construct a keypair from an explicit seeded cryptographic RNG.
    #[must_use]
    pub fn from_rng<R: CryptoRng + RngCore>(did: Did, rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let kp = Self::from_seed(did, seed);
        seed.zeroize();
        kp
    }

    #[must_use]
    pub const fn did(&self) -> Did {
        self.did
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    #[must_use]
    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key_bytes())
    }

    /// Sign a domain-separated message transcript using Ed25519.
    #[must_use]
    pub fn sign_bytes(&self, domain: &[u8], cid: &Cid, body_cbor: &[u8]) -> [u8; 64] {
        let transcript = signing_transcript(domain, cid, body_cbor);
        self.signing_key.sign(&transcript).to_bytes()
    }

    pub(crate) fn sign_raw_transcript(&self, transcript: &[u8]) -> [u8; 64] {
        self.signing_key.sign(transcript).to_bytes()
    }
}

/// Verify an Ed25519 signature over a domain-separated transcript.
pub fn verify_ed25519(
    verifying_key: &VerifyingKey,
    signer: Did,
    domain: &[u8],
    cid: &Cid,
    body_cbor: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let transcript = signing_transcript(domain, cid, body_cbor);
    let sig = Signature::from_bytes(sig_bytes);
    verifying_key
        .verify(&transcript, &sig)
        .map_err(|_| CryptoError::InvalidSignature(signer))
}

/// Decode a 64-character hex string into an Ed25519 `VerifyingKey`.
pub fn verifying_key_from_hex(hex: &str) -> Result<VerifyingKey, CryptoError> {
    let bytes = decode_hex_32(hex)?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| CryptoError::InvalidVerifyingKey(e.to_string()))
}

/// Registry mapping `Did` identities to verified Ed25519 and crypto-agile public keys.
#[derive(Debug, Clone, Default)]
pub struct KeyRegistry {
    keys: BTreeMap<Did, VerifyingKey>,
    agile_keys: BTreeMap<Did, PublicKeyMaterial>,
}

impl KeyRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
            agile_keys: BTreeMap::new(),
        }
    }

    /// Register a classic Ed25519 verifying key for `did`.
    pub fn register(&mut self, did: Did, key: VerifyingKey) {
        self.keys.insert(did, key);
        self.agile_keys
            .insert(did, PublicKeyMaterial::Ed25519(key.to_bytes()));
    }

    /// Alias for `register`, inserting a classic Ed25519 verifying key for `did`.
    pub fn insert(&mut self, did: Did, key: VerifyingKey) {
        self.register(did, key);
    }

    /// Register a classic Ed25519 `DaemonKeypair`.
    pub fn register_keypair(&mut self, kp: &DaemonKeypair) {
        self.register(kp.did(), kp.verifying_key());
    }

    /// Register crypto-agile `PublicKeyMaterial` (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`).
    ///
    /// For `PublicKeyMaterial::Ed25519`, also updates the classic Ed25519 map.
    /// For post-quantum / hybrid keys, removes any stale classic Ed25519 entry so classic
    /// Ed25519-only verification cannot silently accept a downgraded signature.
    pub fn insert_agile(&mut self, did: Did, pk: PublicKeyMaterial) {
        match &pk {
            PublicKeyMaterial::Ed25519(bytes) => {
                if let Ok(vk) = VerifyingKey::from_bytes(bytes) {
                    self.keys.insert(did, vk);
                } else {
                    self.keys.remove(&did);
                }
            }
            PublicKeyMaterial::MlDsa44(_) | PublicKeyMaterial::HybridEd25519MlDsa44 { .. } => {
                self.keys.remove(&did);
            }
        }
        self.agile_keys.insert(did, pk);
    }

    /// Register a crypto-agile `AgileKeypair`.
    pub fn register_agile_keypair(&mut self, kp: &AgileKeypair) {
        self.insert_agile(kp.did(), kp.public_key());
    }

    /// Register any `SignerBackend` (software or hardware enclave).
    pub fn register_signer(&mut self, signer: &dyn SignerBackend) {
        self.insert_agile(signer.did(), signer.public_key());
    }

    #[must_use]
    pub fn get(&self, did: Did) -> Option<&VerifyingKey> {
        self.keys.get(&did)
    }

    /// Look up crypto-agile `PublicKeyMaterial` for `did` (includes classic Ed25519 keys).
    #[must_use]
    pub fn get_agile(&self, did: Did) -> Option<&PublicKeyMaterial> {
        self.agile_keys.get(&did)
    }

    /// Return the registered `SigAlg` for `did`, if known.
    #[must_use]
    pub fn sig_alg(&self, did: Did) -> Option<SigAlg> {
        self.agile_keys.get(&did).map(PublicKeyMaterial::alg)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.agile_keys.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.agile_keys.is_empty()
    }

    /// Compute the canonical 32-byte BLAKE3 CID referencing a pre-exchanged issuer
    /// `AgentCard` key binding `(did, verifying_key)` in this registry.
    pub fn issuer_card_cid(&self, did: Did) -> Result<Cid, CryptoError> {
        let vk = self.get(did).ok_or(CryptoError::UnknownSigner(did))?;
        let mut buf = [0u8; 40];
        buf[..8].copy_from_slice(&did.to_le_bytes());
        buf[8..].copy_from_slice(vk.as_bytes());
        Ok(blake3_cid(DOMAIN_AGENT_CARD, &buf))
    }

    /// Compute the canonical 32-byte BLAKE3 CID referencing a deduplicated, sorted set
    /// of pre-exchanged witness `AgentCard` key bindings in this registry.
    pub fn witness_set_cid(&self, witness_dids: &[Did]) -> Result<Cid, CryptoError> {
        let unique: BTreeSet<Did> = witness_dids.iter().copied().collect();
        let mut buf = Vec::with_capacity(unique.len() * 40);
        for did in unique {
            let vk = self.get(did).ok_or(CryptoError::UnknownSigner(did))?;
            buf.extend_from_slice(&did.to_le_bytes());
            buf.extend_from_slice(vk.as_bytes());
        }
        Ok(blake3_cid(DOMAIN_WITNESS_SET, &buf))
    }
}

/// Unsigned canonical body of a UCAN 1.0 capability delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationBody {
    pub issuer: Did,
    pub audience: Did,
    pub scope: Scope,
    pub not_before: Timestamp,
    pub expiry: Timestamp,
    pub parent_cid: Option<Cid>,
}

fn split_agile_signature(sig: SignatureMaterial) -> ([u8; 64], Option<SignatureMaterial>) {
    match sig {
        SignatureMaterial::Ed25519(s) => (s, None),
        other => ([0u8; 64], Some(other)),
    }
}

fn effective_signature_material(
    ed_sig: &[u8; 64],
    pq: &Option<SignatureMaterial>,
) -> SignatureMaterial {
    match pq {
        Some(mat) => mat.clone(),
        None => SignatureMaterial::Ed25519(*ed_sig),
    }
}

fn ensure_classic_ed25519_compatible(
    ed_sig: &[u8; 64],
    pq: &Option<SignatureMaterial>,
) -> Result<(), CryptoError> {
    match pq {
        None => Ok(()),
        Some(SignatureMaterial::Ed25519(s2)) if ct_eq_bytes(s2, ed_sig) => Ok(()),
        Some(SignatureMaterial::Ed25519(_)) => Err(CryptoError::InvalidSignatureMaterial(
            "pq_signature Ed25519 bytes do not match classic signature field".to_owned(),
        )),
        Some(other) => Err(CryptoError::AlgorithmMismatch {
            key_alg: SigAlg::Ed25519,
            sig_alg: other.alg(),
        }),
    }
}

/// Wire-format UCAN 1.0 delegation carrying a BLAKE3 CID and Ed25519 / crypto-agile signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedDelegation {
    pub cid: Cid,
    pub body: DelegationBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

impl SignedDelegation {
    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and Ed25519 signature.
    pub fn sign(keypair: &DaemonKeypair, body: DelegationBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_DELEGATION, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_DELEGATION, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature: None,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and crypto-agile signature.
    pub fn sign_agile(keypair: &AgileKeypair, body: DelegationBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_DELEGATION, &body_cbor);
        let sig_mat = keypair.sign_bytes(DOMAIN_DELEGATION, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and signature via a `SignerBackend`.
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: DelegationBody,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_DELEGATION, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_DELEGATION, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Return the effective signature algorithm carried by this delegation.
    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.pq_signature
            .as_ref()
            .map_or(SigAlg::Ed25519, SignatureMaterial::alg)
    }

    /// Extract the effective `SignatureMaterial` (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`).
    #[must_use]
    pub fn signature_material(&self) -> SignatureMaterial {
        effective_signature_material(&self.signature, &self.pq_signature)
    }

    /// Verify BLAKE3 CID integrity and Ed25519 signature against `verifying_key`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
        ensure_classic_ed25519_compatible(&self.signature, &self.pq_signature)?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_DELEGATION, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        verify_ed25519(
            verifying_key,
            self.body.issuer,
            DOMAIN_DELEGATION,
            &self.cid,
            &body_cbor,
            &self.signature,
        )
    }

    /// Verify BLAKE3 CID integrity and crypto-agile signature against `public_key`.
    pub fn verify_agile(&self, public_key: &PublicKeyMaterial) -> Result<(), CryptoError> {
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_DELEGATION, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        let sig_mat = self.signature_material();
        verify_agile(
            public_key,
            self.body.issuer,
            DOMAIN_DELEGATION,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )
    }

    /// Verify using a `KeyRegistry` (classic Ed25519 path).
    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.issuer)
            .ok_or(CryptoError::UnknownSigner(self.body.issuer))?;
        self.verify(vk)
    }

    /// Verify using a `KeyRegistry` (crypto-agile path supporting Ed25519, ML-DSA-44, and Hybrid).
    pub fn verify_agile_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let pk = registry
            .get_agile(self.body.issuer)
            .ok_or(CryptoError::UnknownSigner(self.body.issuer))?;
        self.verify_agile(pk)
    }

    /// Project into the symbolic `Delegation` type consumed by `PolicyKernel::admit`.
    #[must_use]
    pub fn to_symbolic(&self) -> Delegation {
        let mut sym = Delegation {
            cid: Hash::from(self.cid),
            issuer: self.body.issuer,
            audience: self.body.audience,
            scope: self.body.scope.clone(),
            not_before: self.body.not_before,
            expiry: self.body.expiry,
            parent_cid: self.body.parent_cid.map(Hash::from),
            sig: Sig {
                signer: self.body.issuer,
                payload_hash: Hash::ZERO,
                tag: self.signature_material().tag_u64(),
            },
        };
        sym.sig.payload_hash = delegation_payload_hash(&sym);
        sym
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}

/// Unsigned canonical body of a physical co-presence witness receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessReceiptBody {
    pub witness: Did,
    pub subject: Did,
    pub epoch_cid: Cid,
    pub distance_cm: DistanceCm,
    pub timestamp: Timestamp,
}

/// Wire-format signed proximity witness receipt carrying BLAKE3 CID and Ed25519 / crypto-agile signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedWitnessReceipt {
    pub cid: Cid,
    pub body: WitnessReceiptBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

impl SignedWitnessReceipt {
    pub fn sign(keypair: &DaemonKeypair, body: WitnessReceiptBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_WITNESS, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_WITNESS, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature: None,
        })
    }

    pub fn sign_agile(
        keypair: &AgileKeypair,
        body: WitnessReceiptBody,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_WITNESS, &body_cbor);
        let sig_mat = keypair.sign_bytes(DOMAIN_WITNESS, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and signature via a `SignerBackend`.
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: WitnessReceiptBody,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_WITNESS, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_WITNESS, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.pq_signature
            .as_ref()
            .map_or(SigAlg::Ed25519, SignatureMaterial::alg)
    }

    #[must_use]
    pub fn signature_material(&self) -> SignatureMaterial {
        effective_signature_material(&self.signature, &self.pq_signature)
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
        ensure_classic_ed25519_compatible(&self.signature, &self.pq_signature)?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_WITNESS, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        verify_ed25519(
            verifying_key,
            self.body.witness,
            DOMAIN_WITNESS,
            &self.cid,
            &body_cbor,
            &self.signature,
        )
    }

    pub fn verify_agile(&self, public_key: &PublicKeyMaterial) -> Result<(), CryptoError> {
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_WITNESS, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        let sig_mat = self.signature_material();
        verify_agile(
            public_key,
            self.body.witness,
            DOMAIN_WITNESS,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )
    }

    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.witness)
            .ok_or(CryptoError::UnknownSigner(self.body.witness))?;
        self.verify(vk)
    }

    pub fn verify_agile_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let pk = registry
            .get_agile(self.body.witness)
            .ok_or(CryptoError::UnknownSigner(self.body.witness))?;
        self.verify_agile(pk)
    }

    #[must_use]
    pub fn to_symbolic(&self) -> WitnessReceipt {
        let mut sym = WitnessReceipt {
            witness: self.body.witness,
            subject: self.body.subject,
            epoch_hash: Hash::from(self.body.epoch_cid),
            distance_cm: self.body.distance_cm,
            timestamp: self.body.timestamp,
            sig: Sig {
                signer: self.body.witness,
                payload_hash: Hash::ZERO,
                tag: self.signature_material().tag_u64(),
            },
        };
        sym.sig.payload_hash = witness_payload_hash(&sym);
        sym
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}

/// Unsigned canonical body of a causal Merkle-DAG epoch header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochHeaderBody {
    pub author: Did,
    pub seq: SeqNo,
    pub parents: Vec<Cid>,
    pub timestamp: Timestamp,
    pub root_cid: Cid,
}

/// Wire-format signed causal epoch header with BLAKE3 CID, Ed25519 / crypto-agile signature, and counter-signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedEpochHeader {
    pub cid: Cid,
    pub body: EpochHeaderBody,
    pub witness_countersigs: Vec<SignedWitnessReceipt>,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

impl SignedEpochHeader {
    pub fn sign(
        keypair: &DaemonKeypair,
        body: EpochHeaderBody,
        witness_countersigs: Vec<SignedWitnessReceipt>,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_EPOCH, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_EPOCH, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            witness_countersigs,
            signature,
            pq_signature: None,
        })
    }

    pub fn sign_agile(
        keypair: &AgileKeypair,
        body: EpochHeaderBody,
        witness_countersigs: Vec<SignedWitnessReceipt>,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_EPOCH, &body_cbor);
        let sig_mat = keypair.sign_bytes(DOMAIN_EPOCH, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            witness_countersigs,
            signature,
            pq_signature,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and signature via a `SignerBackend`.
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: EpochHeaderBody,
        witness_countersigs: Vec<SignedWitnessReceipt>,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_EPOCH, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_EPOCH, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            witness_countersigs,
            signature,
            pq_signature,
        })
    }

    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.pq_signature
            .as_ref()
            .map_or(SigAlg::Ed25519, SignatureMaterial::alg)
    }

    #[must_use]
    pub fn signature_material(&self) -> SignatureMaterial {
        effective_signature_material(&self.signature, &self.pq_signature)
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
        ensure_classic_ed25519_compatible(&self.signature, &self.pq_signature)?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_EPOCH, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        verify_ed25519(
            verifying_key,
            self.body.author,
            DOMAIN_EPOCH,
            &self.cid,
            &body_cbor,
            &self.signature,
        )
    }

    pub fn verify_agile(&self, public_key: &PublicKeyMaterial) -> Result<(), CryptoError> {
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_EPOCH, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        let sig_mat = self.signature_material();
        verify_agile(
            public_key,
            self.body.author,
            DOMAIN_EPOCH,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )
    }

    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.author)
            .ok_or(CryptoError::UnknownSigner(self.body.author))?;
        self.verify(vk)?;
        for w in &self.witness_countersigs {
            w.verify_with_registry(registry)?;
        }
        Ok(())
    }

    pub fn verify_agile_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let pk = registry
            .get_agile(self.body.author)
            .ok_or(CryptoError::UnknownSigner(self.body.author))?;
        self.verify_agile(pk)?;
        for w in &self.witness_countersigs {
            w.verify_agile_with_registry(registry)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn to_symbolic(&self) -> EpochHeader {
        let mut sym = EpochHeader {
            author: self.body.author,
            seq: self.body.seq,
            parents: self.body.parents.iter().copied().map(Hash::from).collect(),
            witness_countersigs: self
                .witness_countersigs
                .iter()
                .map(SignedWitnessReceipt::to_symbolic)
                .collect(),
            timestamp: self.body.timestamp,
            root_hash: Hash::from(self.body.root_cid),
            sig: Sig {
                signer: self.body.author,
                payload_hash: Hash::ZERO,
                tag: self.signature_material().tag_u64(),
            },
        };
        sym.sig.payload_hash = epoch_payload_hash(&sym);
        sym
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}

/// Unsigned canonical body of a CRDT gossip revocation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationBody {
    pub target_cid: Option<Cid>,
    pub target_did: Option<Did>,
    pub issuer: Did,
    pub timestamp: Timestamp,
}

/// Wire-format signed revocation record exchanged during CRDT anti-entropy gossip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRevocation {
    pub cid: Cid,
    pub body: RevocationBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

impl SignedRevocation {
    pub fn sign(keypair: &DaemonKeypair, body: RevocationBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_REVOCATION, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_REVOCATION, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature: None,
        })
    }

    pub fn sign_agile(keypair: &AgileKeypair, body: RevocationBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_REVOCATION, &body_cbor);
        let sig_mat = keypair.sign_bytes(DOMAIN_REVOCATION, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and signature via a `SignerBackend`.
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: RevocationBody,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_REVOCATION, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_REVOCATION, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.pq_signature
            .as_ref()
            .map_or(SigAlg::Ed25519, SignatureMaterial::alg)
    }

    #[must_use]
    pub fn signature_material(&self) -> SignatureMaterial {
        effective_signature_material(&self.signature, &self.pq_signature)
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
        ensure_classic_ed25519_compatible(&self.signature, &self.pq_signature)?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_REVOCATION, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        verify_ed25519(
            verifying_key,
            self.body.issuer,
            DOMAIN_REVOCATION,
            &self.cid,
            &body_cbor,
            &self.signature,
        )
    }

    pub fn verify_agile(&self, public_key: &PublicKeyMaterial) -> Result<(), CryptoError> {
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_REVOCATION, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        let sig_mat = self.signature_material();
        verify_agile(
            public_key,
            self.body.issuer,
            DOMAIN_REVOCATION,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )
    }

    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.issuer)
            .ok_or(CryptoError::UnknownSigner(self.body.issuer))?;
        self.verify(vk)
    }

    pub fn verify_agile_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let pk = registry
            .get_agile(self.body.issuer)
            .ok_or(CryptoError::UnknownSigner(self.body.issuer))?;
        self.verify_agile(pk)
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}

/// Unsigned canonical body of a signed user-presence attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPresenceBody {
    pub authenticator: Did,
    pub subject: Did,
    pub challenge_cid: Cid,
    pub attested_at: Timestamp,
    pub user_verified: bool,
}

/// Wire-format signed user-presence attestation carrying a BLAKE3 CID and Ed25519 / crypto-agile signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedUserPresenceAttestation {
    pub cid: Cid,
    pub body: UserPresenceBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

impl SignedUserPresenceAttestation {
    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and Ed25519 signature.
    pub fn sign(keypair: &DaemonKeypair, body: UserPresenceBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_USER_PRESENCE, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_USER_PRESENCE, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature: None,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and crypto-agile signature.
    pub fn sign_agile(keypair: &AgileKeypair, body: UserPresenceBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_USER_PRESENCE, &body_cbor);
        let sig_mat = keypair.sign_bytes(DOMAIN_USER_PRESENCE, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and signature via a `SignerBackend`.
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: UserPresenceBody,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_USER_PRESENCE, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_USER_PRESENCE, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.pq_signature
            .as_ref()
            .map_or(SigAlg::Ed25519, SignatureMaterial::alg)
    }

    #[must_use]
    pub fn signature_material(&self) -> SignatureMaterial {
        effective_signature_material(&self.signature, &self.pq_signature)
    }

    /// Verify BLAKE3 CID integrity and Ed25519 signature against `verifying_key`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
        ensure_classic_ed25519_compatible(&self.signature, &self.pq_signature)?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_USER_PRESENCE, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        verify_ed25519(
            verifying_key,
            self.body.authenticator,
            DOMAIN_USER_PRESENCE,
            &self.cid,
            &body_cbor,
            &self.signature,
        )
    }

    /// Verify BLAKE3 CID integrity and crypto-agile signature against `public_key`.
    pub fn verify_agile(&self, public_key: &PublicKeyMaterial) -> Result<(), CryptoError> {
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_USER_PRESENCE, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        let sig_mat = self.signature_material();
        verify_agile(
            public_key,
            self.body.authenticator,
            DOMAIN_USER_PRESENCE,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )
    }

    /// Verify using a `KeyRegistry` (classic Ed25519 path).
    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.authenticator)
            .ok_or(CryptoError::UnknownSigner(self.body.authenticator))?;
        self.verify(vk)
    }

    /// Verify using a `KeyRegistry` (crypto-agile path).
    pub fn verify_agile_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let pk = registry
            .get_agile(self.body.authenticator)
            .ok_or(CryptoError::UnknownSigner(self.body.authenticator))?;
        self.verify_agile(pk)
    }

    /// Project into the symbolic `UserPresenceAttestation` consumed by `PolicyKernel::admit`.
    #[must_use]
    pub fn to_symbolic(&self) -> UserPresenceAttestation {
        let mut sym = UserPresenceAttestation {
            authenticator: self.body.authenticator,
            subject: self.body.subject,
            challenge_hash: Hash::from(self.body.challenge_cid),
            attested_at: self.body.attested_at,
            user_verified: self.body.user_verified,
            sig: Sig {
                signer: self.body.authenticator,
                payload_hash: Hash::ZERO,
                tag: self.signature_material().tag_u64(),
            },
        };
        sym.sig.payload_hash = presence_payload_hash(&sym);
        sym
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}

/// Compact DAG-CBOR wire bundle carrying a delegation chain, proximity witnesses,
/// optional causal history anchor CID, and optional signed user-presence attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityBundle {
    pub chain: Vec<SignedDelegation>,
    pub witnesses: Vec<SignedWitnessReceipt>,
    pub history_merkle_root: Option<Cid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence: Option<SignedUserPresenceAttestation>,
}

impl CapabilityBundle {
    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }

    /// Cryptographically verify every delegation, witness, and optional presence attestation in the bundle.
    pub fn verify_all(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        for d in &self.chain {
            d.verify_with_registry(registry)?;
        }
        for w in &self.witnesses {
            w.verify_with_registry(registry)?;
        }
        if let Some(p) = &self.presence {
            p.verify_with_registry(registry)?;
        }
        Ok(())
    }

    /// Cryptographically verify every delegation, witness, and optional presence attestation
    /// using crypto-agile verification (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`),
    /// returning the minimum effective `SigAlg` across all verified artifacts in the bundle.
    pub fn verify_all_agile(&self, registry: &KeyRegistry) -> Result<SigAlg, CryptoError> {
        let mut effective: Option<SigAlg> = None;
        let mut fold_alg = |alg: SigAlg| {
            effective = Some(match effective {
                None => alg,
                Some(prev) => prev.min_effective(alg),
            });
        };
        for d in &self.chain {
            d.verify_agile_with_registry(registry)?;
            fold_alg(d.sig_alg());
        }
        for w in &self.witnesses {
            w.verify_agile_with_registry(registry)?;
            fold_alg(w.sig_alg());
        }
        if let Some(p) = &self.presence {
            p.verify_agile_with_registry(registry)?;
            fold_alg(p.sig_alg());
        }
        Ok(effective.unwrap_or(SigAlg::Ed25519))
    }

    /// Verify every artifact against `registry` and project into symbolic `(chain, witnesses, oracle)`.
    ///
    /// Only artifacts whose BLAKE3 CID and Ed25519 signature cryptographically verify
    /// are inserted into the returned `ListOracle`, ensuring fail-closed Dolev-Yao soundness.
    #[must_use]
    pub fn verify_to_symbolic(
        &self,
        registry: &KeyRegistry,
    ) -> (Vec<Delegation>, Vec<WitnessReceipt>, ListOracle) {
        let (chain, witnesses, _presence, oracle) = self.verify_to_symbolic_with_presence(registry);
        (chain, witnesses, oracle)
    }

    /// Verify every artifact against `registry` and project into symbolic
    /// `(chain, witnesses, presence, oracle)`.
    #[must_use]
    pub fn verify_to_symbolic_with_presence(
        &self,
        registry: &KeyRegistry,
    ) -> (
        Vec<Delegation>,
        Vec<WitnessReceipt>,
        Option<UserPresenceAttestation>,
        ListOracle,
    ) {
        let mut valid_sigs = Vec::with_capacity(
            self.chain.len() + self.witnesses.len() + usize::from(self.presence.is_some()),
        );
        let mut sym_chain = Vec::with_capacity(self.chain.len());
        for d in &self.chain {
            let sym = d.to_symbolic();
            if d.verify_with_registry(registry).is_ok() {
                valid_sigs.push(OracleEntry {
                    signer: sym.issuer,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            sym_chain.push(sym);
        }

        let mut sym_witnesses = Vec::with_capacity(self.witnesses.len());
        for w in &self.witnesses {
            let sym = w.to_symbolic();
            if w.verify_with_registry(registry).is_ok() {
                valid_sigs.push(OracleEntry {
                    signer: sym.witness,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            sym_witnesses.push(sym);
        }

        let sym_presence = self.presence.as_ref().map(|p| {
            let sym = p.to_symbolic();
            if p.verify_with_registry(registry).is_ok() {
                valid_sigs.push(OracleEntry {
                    signer: sym.authenticator,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            sym
        });

        (
            sym_chain,
            sym_witnesses,
            sym_presence,
            ListOracle::new(valid_sigs),
        )
    }

    /// Crypto-agile counterpart to `verify_to_symbolic_with_presence`: verifies every
    /// delegation, witness, and optional presence attestation via `verify_agile_with_registry`
    /// and projects into `(chain, witnesses, presence, oracle)`.
    #[must_use]
    pub fn verify_to_symbolic_with_presence_agile(
        &self,
        registry: &KeyRegistry,
    ) -> (
        Vec<Delegation>,
        Vec<WitnessReceipt>,
        Option<UserPresenceAttestation>,
        ListOracle,
    ) {
        let mut valid_sigs = Vec::with_capacity(
            self.chain.len() + self.witnesses.len() + usize::from(self.presence.is_some()),
        );
        let mut sym_chain = Vec::with_capacity(self.chain.len());
        for d in &self.chain {
            let sym = d.to_symbolic();
            if d.verify_agile_with_registry(registry).is_ok() {
                valid_sigs.push(OracleEntry {
                    signer: sym.issuer,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            sym_chain.push(sym);
        }

        let mut sym_witnesses = Vec::with_capacity(self.witnesses.len());
        for w in &self.witnesses {
            let sym = w.to_symbolic();
            if w.verify_agile_with_registry(registry).is_ok() {
                valid_sigs.push(OracleEntry {
                    signer: sym.witness,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            sym_witnesses.push(sym);
        }

        let sym_presence = self.presence.as_ref().map(|p| {
            let sym = p.to_symbolic();
            if p.verify_agile_with_registry(registry).is_ok() {
                valid_sigs.push(OracleEntry {
                    signer: sym.authenticator,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            sym
        });

        (
            sym_chain,
            sym_witnesses,
            sym_presence,
            ListOracle::new(valid_sigs),
        )
    }
}

/// Compact integer-keyed CBOR delegation entry referencing pre-exchanged `AgentCard`
/// keys rather than repeating 32-byte public keys and verbose ASCII field names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactCborDelegation {
    pub issuer: Did,
    pub audience: Did,
    pub scope: Scope,
    pub not_before: Timestamp,
    pub expiry: Timestamp,
    pub signature: [u8; 64],
    /// Optional explicit parent CID override:
    /// - `None`: implied by chain order (`None` for root, `Some(prev.cid)` for subsequent links)
    /// - `Some(opt_cid)`: explicit override (encoded as CBOR `null` or 32-byte CID)
    pub explicit_parent_cid: Option<Option<Cid>>,
}

/// Compact integer-keyed CBOR proximity witness receipt entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactCborWitness {
    pub witness: Did,
    pub distance_cm: DistanceCm,
    pub timestamp: Timestamp,
    pub signature: [u8; 64],
    /// Optional explicit subject (omitted when equal to leaf delegation audience).
    pub explicit_subject: Option<Did>,
    /// Optional explicit epoch CID (omitted when equal to bundle `history_merkle_root`).
    pub explicit_epoch_cid: Option<Cid>,
}

/// Compact CID-referenced binary RFC 8949 DAG-CBOR wire profile for BLE 5.4 DLE /
/// IEEE 802.15.4z constrained links (`< 480 B` for depth-2 + 2 witnesses, `<= 2` BLE PDUs).
///
/// Uses integer CBOR map keys (`0..=6`) and 32-byte BLAKE3 CID references (`issuer_card_cid`,
/// `witness_set_cid`) against pre-exchanged `AgentCard`s while preserving full Ed25519
/// signature and BLAKE3 CID verification with zero cryptographic weakening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactCborBundle {
    pub history_merkle_root: Option<Cid>,
    pub issuer_card_cid: Option<Cid>,
    pub witness_set_cid: Option<Cid>,
    pub chain: Vec<CompactCborDelegation>,
    pub witnesses: Vec<CompactCborWitness>,
    pub presence: Option<SignedUserPresenceAttestation>,
}

fn cbor_u64(v: u64) -> CborValue {
    CborValue::Integer(ciborium::value::Integer::from(v))
}

fn parse_cbor_bool(v: &CborValue, ctx: &str) -> Result<bool, WireError> {
    match v {
        CborValue::Bool(b) => Ok(*b),
        _ => Err(WireError::Decode(format!("expected bool in {ctx}"))),
    }
}

fn parse_cbor_u64(v: &CborValue, ctx: &str) -> Result<u64, WireError> {
    match v {
        CborValue::Integer(i) => u64::try_from(*i)
            .map_err(|_| WireError::Decode(format!("negative or out-of-range u64 in {ctx}"))),
        _ => Err(WireError::Decode(format!("expected u64 integer in {ctx}"))),
    }
}

fn parse_cbor_bytes32(v: &CborValue, ctx: &str) -> Result<[u8; 32], WireError> {
    match v {
        CborValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| WireError::Decode(format!("expected 32 bytes in {ctx}, got {}", b.len()))),
        _ => Err(WireError::Decode(format!("expected byte string in {ctx}"))),
    }
}

fn parse_cbor_bytes64(v: &CborValue, ctx: &str) -> Result<[u8; 64], WireError> {
    match v {
        CborValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| WireError::Decode(format!("expected 64 bytes in {ctx}, got {}", b.len()))),
        _ => Err(WireError::Decode(format!("expected byte string in {ctx}"))),
    }
}

impl CompactCborBundle {
    /// Convert a self-contained `CapabilityBundle` into the compact integer-keyed CBOR profile
    /// with optional 32-byte `AgentCard` CID references.
    #[must_use]
    pub fn from_capability_bundle(
        bundle: &CapabilityBundle,
        issuer_card_cid: Option<Cid>,
        witness_set_cid: Option<Cid>,
    ) -> Self {
        let mut chain = Vec::with_capacity(bundle.chain.len());
        let mut prev_cid: Option<Cid> = None;
        for d in &bundle.chain {
            let explicit_parent_cid = if d.body.parent_cid == prev_cid {
                None
            } else {
                Some(d.body.parent_cid)
            };
            chain.push(CompactCborDelegation {
                issuer: d.body.issuer,
                audience: d.body.audience,
                scope: d.body.scope.clone(),
                not_before: d.body.not_before,
                expiry: d.body.expiry,
                signature: d.signature,
                explicit_parent_cid,
            });
            prev_cid = Some(d.cid);
        }

        let default_subject = bundle.chain.last().map(|d| d.body.audience);
        let mut witnesses = Vec::with_capacity(bundle.witnesses.len());
        for w in &bundle.witnesses {
            let explicit_subject = if Some(w.body.subject) == default_subject {
                None
            } else {
                Some(w.body.subject)
            };
            let explicit_epoch_cid = if Some(w.body.epoch_cid) == bundle.history_merkle_root {
                None
            } else {
                Some(w.body.epoch_cid)
            };
            witnesses.push(CompactCborWitness {
                witness: w.body.witness,
                distance_cm: w.body.distance_cm,
                timestamp: w.body.timestamp,
                signature: w.signature,
                explicit_subject,
                explicit_epoch_cid,
            });
        }

        Self {
            history_merkle_root: bundle.history_merkle_root,
            issuer_card_cid,
            witness_set_cid,
            chain,
            witnesses,
            presence: bundle.presence.clone(),
        }
    }

    /// Convert a `CapabilityBundle` into `CompactCborBundle`, computing canonical 32-byte
    /// `issuer_card_cid` and `witness_set_cid` references from `registry`.
    pub fn from_bundle_with_registry(
        bundle: &CapabilityBundle,
        registry: &KeyRegistry,
    ) -> Result<Self, CryptoError> {
        let issuer_card_cid = if let Some(root) = bundle.chain.first() {
            Some(registry.issuer_card_cid(root.body.issuer)?)
        } else {
            None
        };
        let witness_set_cid = if !bundle.witnesses.is_empty() {
            let w_dids: Vec<Did> = bundle.witnesses.iter().map(|w| w.body.witness).collect();
            Some(registry.witness_set_cid(&w_dids)?)
        } else {
            None
        };
        Ok(Self::from_capability_bundle(
            bundle,
            issuer_card_cid,
            witness_set_cid,
        ))
    }

    fn to_cbor_value(&self) -> Result<CborValue, WireError> {
        let mut top = Vec::with_capacity(6);
        if let Some(root) = self.history_merkle_root {
            top.push((cbor_u64(0), CborValue::Bytes(root.0.to_vec())));
        }
        if let Some(ic) = self.issuer_card_cid {
            top.push((cbor_u64(1), CborValue::Bytes(ic.0.to_vec())));
        }
        if let Some(wc) = self.witness_set_cid {
            top.push((cbor_u64(2), CborValue::Bytes(wc.0.to_vec())));
        }

        let chain_arr: Vec<CborValue> = self
            .chain
            .iter()
            .map(|d| {
                let scope_arr: Vec<CborValue> = d
                    .scope
                    .iter()
                    .map(|se| {
                        CborValue::Array(vec![cbor_u64(se.action), cbor_u64(se.resource_mask)])
                    })
                    .collect();
                let mut m = Vec::with_capacity(7);
                m.push((cbor_u64(0), cbor_u64(d.issuer)));
                m.push((cbor_u64(1), cbor_u64(d.audience)));
                m.push((cbor_u64(2), CborValue::Array(scope_arr)));
                m.push((cbor_u64(3), cbor_u64(d.not_before)));
                m.push((cbor_u64(4), cbor_u64(d.expiry)));
                m.push((cbor_u64(5), CborValue::Bytes(d.signature.to_vec())));
                if let Some(opt_pc) = d.explicit_parent_cid {
                    let v = match opt_pc {
                        Some(pc) => CborValue::Bytes(pc.0.to_vec()),
                        None => CborValue::Null,
                    };
                    m.push((cbor_u64(6), v));
                }
                CborValue::Map(m)
            })
            .collect();
        top.push((cbor_u64(3), CborValue::Array(chain_arr)));

        let wit_arr: Vec<CborValue> = self
            .witnesses
            .iter()
            .map(|w| {
                let mut m = Vec::with_capacity(6);
                m.push((cbor_u64(0), cbor_u64(w.witness)));
                m.push((cbor_u64(1), cbor_u64(w.distance_cm)));
                m.push((cbor_u64(2), cbor_u64(w.timestamp)));
                m.push((cbor_u64(3), CborValue::Bytes(w.signature.to_vec())));
                if let Some(subj) = w.explicit_subject {
                    m.push((cbor_u64(4), cbor_u64(subj)));
                }
                if let Some(ec) = w.explicit_epoch_cid {
                    m.push((cbor_u64(5), CborValue::Bytes(ec.0.to_vec())));
                }
                CborValue::Map(m)
            })
            .collect();
        top.push((cbor_u64(4), CborValue::Array(wit_arr)));

        if let Some(p) = &self.presence {
            let default_subject = self.chain.last().map(|d| d.audience);
            let computed_cid = blake3_cid(DOMAIN_USER_PRESENCE, &to_dag_cbor(&p.body)?);
            let mut pm = Vec::with_capacity(7);
            pm.push((cbor_u64(0), cbor_u64(p.body.authenticator)));
            pm.push((
                cbor_u64(1),
                CborValue::Bytes(p.body.challenge_cid.0.to_vec()),
            ));
            pm.push((cbor_u64(2), cbor_u64(p.body.attested_at)));
            pm.push((cbor_u64(3), CborValue::Bool(p.body.user_verified)));
            pm.push((cbor_u64(4), CborValue::Bytes(p.signature.to_vec())));
            if Some(p.body.subject) != default_subject {
                pm.push((cbor_u64(5), cbor_u64(p.body.subject)));
            }
            if p.cid != computed_cid {
                pm.push((cbor_u64(6), CborValue::Bytes(p.cid.0.to_vec())));
            }
            top.push((cbor_u64(5), CborValue::Map(pm)));
        }

        Ok(CborValue::Map(top))
    }

    /// Encode this compact bundle into canonical RFC 8949 DAG-CBOR bytes with integer keys.
    pub fn encode_compact_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(&self.to_cbor_value()?)
    }

    /// Decode a `CompactCborBundle` from canonical integer-keyed RFC 8949 DAG-CBOR bytes.
    pub fn decode_compact_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        let val: CborValue = from_dag_cbor(bytes)?;
        let CborValue::Map(entries) = val else {
            return Err(WireError::Decode(
                "CompactCborBundle must be a CBOR map".to_owned(),
            ));
        };

        let mut history_merkle_root = None;
        let mut issuer_card_cid = None;
        let mut witness_set_cid = None;
        let mut chain_val = None;
        let mut witnesses_val = None;
        let mut presence_val = None;
        let mut seen_top = BTreeSet::new();

        for (k, v) in entries {
            let key = parse_cbor_u64(&k, "CompactCborBundle key")?;
            if !seen_top.insert(key) {
                return Err(WireError::DuplicateMapKey);
            }
            match key {
                0 => {
                    history_merkle_root = Some(Cid(parse_cbor_bytes32(&v, "history_merkle_root")?))
                }
                1 => issuer_card_cid = Some(Cid(parse_cbor_bytes32(&v, "issuer_card_cid")?)),
                2 => witness_set_cid = Some(Cid(parse_cbor_bytes32(&v, "witness_set_cid")?)),
                3 => chain_val = Some(v),
                4 => witnesses_val = Some(v),
                5 => presence_val = Some(v),
                other => {
                    return Err(WireError::Decode(format!(
                        "unknown CompactCborBundle key {other}"
                    )));
                }
            }
        }

        let CborValue::Array(chain_items) =
            chain_val.ok_or_else(|| WireError::Decode("missing chain array (key 3)".to_owned()))?
        else {
            return Err(WireError::Decode(
                "chain (key 3) must be a CBOR array".to_owned(),
            ));
        };

        let mut chain = Vec::with_capacity(chain_items.len());
        for item in chain_items {
            let CborValue::Map(m) = item else {
                return Err(WireError::Decode(
                    "CompactCborDelegation must be a CBOR map".to_owned(),
                ));
            };
            let mut issuer = None;
            let mut audience = None;
            let mut scope = None;
            let mut not_before = None;
            let mut expiry = None;
            let mut signature = None;
            let mut explicit_parent_cid = None;
            let mut seen = BTreeSet::new();
            for (k, v) in m {
                let key = parse_cbor_u64(&k, "CompactCborDelegation key")?;
                if !seen.insert(key) {
                    return Err(WireError::DuplicateMapKey);
                }
                match key {
                    0 => issuer = Some(parse_cbor_u64(&v, "delegation.issuer")?),
                    1 => audience = Some(parse_cbor_u64(&v, "delegation.audience")?),
                    2 => {
                        let CborValue::Array(pairs) = v else {
                            return Err(WireError::Decode(
                                "delegation.scope must be an array".to_owned(),
                            ));
                        };
                        let mut s = Vec::with_capacity(pairs.len());
                        for p in pairs {
                            let CborValue::Array(pair) = p else {
                                return Err(WireError::Decode(
                                    "scope entry must be a 2-element array".to_owned(),
                                ));
                            };
                            if pair.len() != 2 {
                                return Err(WireError::Decode(
                                    "scope entry must have length 2".to_owned(),
                                ));
                            }
                            s.push(crate::types::ScopeEntry {
                                action: parse_cbor_u64(&pair[0], "scope.action")?,
                                resource_mask: parse_cbor_u64(&pair[1], "scope.resource_mask")?,
                            });
                        }
                        scope = Some(s);
                    }
                    3 => not_before = Some(parse_cbor_u64(&v, "delegation.not_before")?),
                    4 => expiry = Some(parse_cbor_u64(&v, "delegation.expiry")?),
                    5 => signature = Some(parse_cbor_bytes64(&v, "delegation.signature")?),
                    6 => {
                        explicit_parent_cid = Some(match v {
                            CborValue::Null => None,
                            other => {
                                Some(Cid(parse_cbor_bytes32(&other, "delegation.parent_cid")?))
                            }
                        });
                    }
                    other => {
                        return Err(WireError::Decode(format!(
                            "unknown CompactCborDelegation key {other}"
                        )));
                    }
                }
            }
            chain.push(CompactCborDelegation {
                issuer: issuer
                    .ok_or_else(|| WireError::Decode("missing delegation.issuer".to_owned()))?,
                audience: audience
                    .ok_or_else(|| WireError::Decode("missing delegation.audience".to_owned()))?,
                scope: scope
                    .ok_or_else(|| WireError::Decode("missing delegation.scope".to_owned()))?,
                not_before: not_before
                    .ok_or_else(|| WireError::Decode("missing delegation.not_before".to_owned()))?,
                expiry: expiry
                    .ok_or_else(|| WireError::Decode("missing delegation.expiry".to_owned()))?,
                signature: signature
                    .ok_or_else(|| WireError::Decode("missing delegation.signature".to_owned()))?,
                explicit_parent_cid,
            });
        }

        let CborValue::Array(wit_items) = witnesses_val
            .ok_or_else(|| WireError::Decode("missing witnesses array (key 4)".to_owned()))?
        else {
            return Err(WireError::Decode(
                "witnesses (key 4) must be a CBOR array".to_owned(),
            ));
        };

        let mut witnesses = Vec::with_capacity(wit_items.len());
        for item in wit_items {
            let CborValue::Map(m) = item else {
                return Err(WireError::Decode(
                    "CompactCborWitness must be a CBOR map".to_owned(),
                ));
            };
            let mut witness = None;
            let mut distance_cm = None;
            let mut timestamp = None;
            let mut signature = None;
            let mut explicit_subject = None;
            let mut explicit_epoch_cid = None;
            let mut seen = BTreeSet::new();
            for (k, v) in m {
                let key = parse_cbor_u64(&k, "CompactCborWitness key")?;
                if !seen.insert(key) {
                    return Err(WireError::DuplicateMapKey);
                }
                match key {
                    0 => witness = Some(parse_cbor_u64(&v, "witness.witness")?),
                    1 => distance_cm = Some(parse_cbor_u64(&v, "witness.distance_cm")?),
                    2 => timestamp = Some(parse_cbor_u64(&v, "witness.timestamp")?),
                    3 => signature = Some(parse_cbor_bytes64(&v, "witness.signature")?),
                    4 => explicit_subject = Some(parse_cbor_u64(&v, "witness.subject")?),
                    5 => {
                        explicit_epoch_cid = Some(Cid(parse_cbor_bytes32(&v, "witness.epoch_cid")?))
                    }
                    other => {
                        return Err(WireError::Decode(format!(
                            "unknown CompactCborWitness key {other}"
                        )));
                    }
                }
            }
            witnesses.push(CompactCborWitness {
                witness: witness
                    .ok_or_else(|| WireError::Decode("missing witness.witness".to_owned()))?,
                distance_cm: distance_cm
                    .ok_or_else(|| WireError::Decode("missing witness.distance_cm".to_owned()))?,
                timestamp: timestamp
                    .ok_or_else(|| WireError::Decode("missing witness.timestamp".to_owned()))?,
                signature: signature
                    .ok_or_else(|| WireError::Decode("missing witness.signature".to_owned()))?,
                explicit_subject,
                explicit_epoch_cid,
            });
        }

        let presence = if let Some(pv) = presence_val {
            let CborValue::Map(pm) = pv else {
                return Err(WireError::Decode(
                    "presence (key 5) must be a CBOR map".to_owned(),
                ));
            };
            let mut authenticator = None;
            let mut challenge_cid = None;
            let mut attested_at = None;
            let mut user_verified = None;
            let mut signature = None;
            let mut explicit_subject = None;
            let mut explicit_cid = None;
            let mut seen = BTreeSet::new();
            for (k, v) in pm {
                let key = parse_cbor_u64(&k, "CompactCborPresence key")?;
                if !seen.insert(key) {
                    return Err(WireError::DuplicateMapKey);
                }
                match key {
                    0 => authenticator = Some(parse_cbor_u64(&v, "presence.authenticator")?),
                    1 => {
                        challenge_cid = Some(Cid(parse_cbor_bytes32(&v, "presence.challenge_cid")?))
                    }
                    2 => attested_at = Some(parse_cbor_u64(&v, "presence.attested_at")?),
                    3 => user_verified = Some(parse_cbor_bool(&v, "presence.user_verified")?),
                    4 => signature = Some(parse_cbor_bytes64(&v, "presence.signature")?),
                    5 => explicit_subject = Some(parse_cbor_u64(&v, "presence.subject")?),
                    6 => explicit_cid = Some(Cid(parse_cbor_bytes32(&v, "presence.cid")?)),
                    other => {
                        return Err(WireError::Decode(format!(
                            "unknown CompactCborPresence key {other}"
                        )));
                    }
                }
            }
            let default_subject = chain.last().map(|d| d.audience);
            let subject = explicit_subject.or(default_subject).ok_or_else(|| {
                WireError::Decode("presence missing subject with empty chain".to_owned())
            })?;
            let body = UserPresenceBody {
                authenticator: authenticator.ok_or_else(|| {
                    WireError::Decode("missing presence.authenticator".to_owned())
                })?,
                subject,
                challenge_cid: challenge_cid.ok_or_else(|| {
                    WireError::Decode("missing presence.challenge_cid".to_owned())
                })?,
                attested_at: attested_at
                    .ok_or_else(|| WireError::Decode("missing presence.attested_at".to_owned()))?,
                user_verified: user_verified.ok_or_else(|| {
                    WireError::Decode("missing presence.user_verified".to_owned())
                })?,
            };
            let cid = match explicit_cid {
                Some(c) => c,
                None => blake3_cid(DOMAIN_USER_PRESENCE, &to_dag_cbor(&body)?),
            };
            Some(SignedUserPresenceAttestation {
                cid,
                body,
                signature: signature
                    .ok_or_else(|| WireError::Decode("missing presence.signature".to_owned()))?,
                pq_signature: None,
            })
        } else {
            None
        };

        Ok(Self {
            history_merkle_root,
            issuer_card_cid,
            witness_set_cid,
            chain,
            witnesses,
            presence,
        })
    }

    /// Reconstruct the full `CapabilityBundle`, recomputing canonical BLAKE3 CIDs
    /// and expanding omitted parent/subject/epoch references deterministically.
    pub fn to_capability_bundle(&self) -> Result<CapabilityBundle, WireError> {
        let mut chain = Vec::with_capacity(self.chain.len());
        let mut prev_cid: Option<Cid> = None;
        for d in &self.chain {
            let parent_cid = d.explicit_parent_cid.unwrap_or(prev_cid);
            let body = DelegationBody {
                issuer: d.issuer,
                audience: d.audience,
                scope: d.scope.clone(),
                not_before: d.not_before,
                expiry: d.expiry,
                parent_cid,
            };
            let body_cbor = to_dag_cbor(&body)?;
            let cid = blake3_cid(DOMAIN_DELEGATION, &body_cbor);
            prev_cid = Some(cid);
            chain.push(SignedDelegation {
                cid,
                body,
                signature: d.signature,
                pq_signature: None,
            });
        }

        let default_subject = chain.last().map(|d| d.body.audience);
        let mut witnesses = Vec::with_capacity(self.witnesses.len());
        for w in &self.witnesses {
            let subject = w.explicit_subject.or(default_subject).ok_or_else(|| {
                WireError::Decode("witness missing subject with empty chain".to_owned())
            })?;
            let epoch_cid = w
                .explicit_epoch_cid
                .or(self.history_merkle_root)
                .ok_or_else(|| {
                    WireError::Decode(
                        "witness missing epoch_cid with no history_merkle_root".to_owned(),
                    )
                })?;
            let body = WitnessReceiptBody {
                witness: w.witness,
                subject,
                epoch_cid,
                distance_cm: w.distance_cm,
                timestamp: w.timestamp,
            };
            let body_cbor = to_dag_cbor(&body)?;
            let cid = blake3_cid(DOMAIN_WITNESS, &body_cbor);
            witnesses.push(SignedWitnessReceipt {
                cid,
                body,
                signature: w.signature,
                pq_signature: None,
            });
        }

        Ok(CapabilityBundle {
            chain,
            witnesses,
            history_merkle_root: self.history_merkle_root,
            presence: self.presence.clone(),
        })
    }

    /// Verify pre-exchanged `AgentCard` CID references against `registry`, reconstruct the
    /// full `CapabilityBundle`, and verify every Ed25519 signature and BLAKE3 CID.
    pub fn verify_with_registry(
        &self,
        registry: &KeyRegistry,
    ) -> Result<CapabilityBundle, CryptoError> {
        if let Some(expected_issuer_cid) = self.issuer_card_cid
            && let Some(root) = self.chain.first()
        {
            let computed = registry.issuer_card_cid(root.issuer)?;
            if computed != expected_issuer_cid {
                return Err(CryptoError::CidMismatch {
                    expected: expected_issuer_cid,
                    computed,
                });
            }
        }
        if let Some(expected_wit_set_cid) = self.witness_set_cid
            && !self.witnesses.is_empty()
        {
            let w_dids: Vec<Did> = self.witnesses.iter().map(|w| w.witness).collect();
            let computed = registry.witness_set_cid(&w_dids)?;
            if computed != expected_wit_set_cid {
                return Err(CryptoError::CidMismatch {
                    expected: expected_wit_set_cid,
                    computed,
                });
            }
        }
        let bundle = self.to_capability_bundle()?;
        bundle.verify_all(registry)?;
        Ok(bundle)
    }
}

/// Compute the mandatory BLAKE3 pre-committed successor digest:
/// `blake3(b"daemon-mesh/root-successor/v1" || successor_pubkey)`.
#[must_use]
pub fn compute_successor_commitment(successor_pubkey: &[u8; 32]) -> Cid {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_ROOT_SUCCESSOR);
    hasher.update(successor_pubkey);
    Cid(*hasher.finalize().as_bytes())
}

/// Verify that `successor_pubkey` opens a non-zero pre-committed `commitment`.
#[must_use]
pub fn verify_successor_commitment(successor_pubkey: &[u8; 32], commitment: &Cid) -> bool {
    commitment.0 != [0u8; 32] && compute_successor_commitment(successor_pubkey) == *commitment
}

/// Unsigned canonical body of a signed owner-root manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootManifestBody {
    pub epoch: u64,
    pub root_did: Did,
    pub prev_manifest_cid: Option<Cid>,
    pub successor_commitment: Cid,
    pub guardians: Vec<GuardianEntry>,
    pub guardian_threshold: u64,
    pub carried_devices: Vec<Did>,
    pub recovery_delay_epochs: u64,
    pub veto_cooldown_epochs: u64,
}

/// Wire-format signed owner-root manifest carrying BLAKE3 CID and Ed25519 / crypto-agile signature.
/// Enforces mandatory non-zero `successor_commitment` at signing and verification time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRootManifest {
    pub cid: Cid,
    pub body: RootManifestBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

impl SignedRootManifest {
    pub fn sign(keypair: &DaemonKeypair, body: RootManifestBody) -> Result<Self, CryptoError> {
        if body.successor_commitment.0 == [0u8; 32] {
            return Err(CryptoError::EmptySuccessorCommitment);
        }
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_ROOT_MANIFEST, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_ROOT_MANIFEST, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature: None,
        })
    }

    pub fn sign_agile(keypair: &AgileKeypair, body: RootManifestBody) -> Result<Self, CryptoError> {
        if body.successor_commitment.0 == [0u8; 32] {
            return Err(CryptoError::EmptySuccessorCommitment);
        }
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_ROOT_MANIFEST, &body_cbor);
        let sig_mat = keypair.sign_bytes(DOMAIN_ROOT_MANIFEST, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and signature via a `SignerBackend`.
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: RootManifestBody,
    ) -> Result<Self, CryptoError> {
        if ct_eq_bytes(body.successor_commitment.as_bytes(), &[0u8; 32]) {
            return Err(CryptoError::EmptySuccessorCommitment);
        }
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_ROOT_MANIFEST, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_ROOT_MANIFEST, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.pq_signature
            .as_ref()
            .map_or(SigAlg::Ed25519, SignatureMaterial::alg)
    }

    #[must_use]
    pub fn signature_material(&self) -> SignatureMaterial {
        effective_signature_material(&self.signature, &self.pq_signature)
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
        ensure_classic_ed25519_compatible(&self.signature, &self.pq_signature)?;
        if self.body.successor_commitment.0 == [0u8; 32] {
            return Err(CryptoError::EmptySuccessorCommitment);
        }
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_ROOT_MANIFEST, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        verify_ed25519(
            verifying_key,
            self.body.root_did,
            DOMAIN_ROOT_MANIFEST,
            &self.cid,
            &body_cbor,
            &self.signature,
        )
    }

    pub fn verify_agile(&self, public_key: &PublicKeyMaterial) -> Result<(), CryptoError> {
        if self.body.successor_commitment.0 == [0u8; 32] {
            return Err(CryptoError::EmptySuccessorCommitment);
        }
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_ROOT_MANIFEST, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        let sig_mat = self.signature_material();
        verify_agile(
            public_key,
            self.body.root_did,
            DOMAIN_ROOT_MANIFEST,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )
    }

    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.root_did)
            .ok_or(CryptoError::UnknownSigner(self.body.root_did))?;
        self.verify(vk)
    }

    pub fn verify_agile_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let pk = registry
            .get_agile(self.body.root_did)
            .ok_or(CryptoError::UnknownSigner(self.body.root_did))?;
        self.verify_agile(pk)
    }

    #[must_use]
    pub fn to_symbolic(&self) -> RootManifest {
        let mut sym = RootManifest {
            epoch: self.body.epoch,
            root_did: self.body.root_did,
            manifest_hash: Hash::from(self.cid),
            prev_manifest_hash: self.body.prev_manifest_cid.map(Hash::from),
            successor_commitment: Hash::from(self.body.successor_commitment),
            guardians: self.body.guardians.clone(),
            guardian_threshold: self.body.guardian_threshold,
            carried_devices: self.body.carried_devices.clone(),
            recovery_delay_epochs: self.body.recovery_delay_epochs,
            veto_cooldown_epochs: self.body.veto_cooldown_epochs,
            sig: Sig {
                signer: self.body.root_did,
                payload_hash: Hash::ZERO,
                tag: self.signature_material().tag_u64(),
            },
        };
        sym.sig.payload_hash = root_manifest_payload_hash(&sym);
        sym
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}

/// Unsigned canonical body of a signed guardian recovery approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianApprovalBody {
    pub guardian: Did,
    pub target_epoch: u64,
    pub target_manifest_cid: Cid,
}

/// Wire-format signed guardian recovery approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedGuardianApproval {
    pub cid: Cid,
    pub body: GuardianApprovalBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

impl SignedGuardianApproval {
    pub fn sign(keypair: &DaemonKeypair, body: GuardianApprovalBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_GUARDIAN_APPROVAL, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_GUARDIAN_APPROVAL, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature: None,
        })
    }

    pub fn sign_agile(
        keypair: &AgileKeypair,
        body: GuardianApprovalBody,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_GUARDIAN_APPROVAL, &body_cbor);
        let sig_mat = keypair.sign_bytes(DOMAIN_GUARDIAN_APPROVAL, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and signature via a `SignerBackend`.
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: GuardianApprovalBody,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_GUARDIAN_APPROVAL, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_GUARDIAN_APPROVAL, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.pq_signature
            .as_ref()
            .map_or(SigAlg::Ed25519, SignatureMaterial::alg)
    }

    #[must_use]
    pub fn signature_material(&self) -> SignatureMaterial {
        effective_signature_material(&self.signature, &self.pq_signature)
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
        ensure_classic_ed25519_compatible(&self.signature, &self.pq_signature)?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_GUARDIAN_APPROVAL, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        verify_ed25519(
            verifying_key,
            self.body.guardian,
            DOMAIN_GUARDIAN_APPROVAL,
            &self.cid,
            &body_cbor,
            &self.signature,
        )
    }

    pub fn verify_agile(&self, public_key: &PublicKeyMaterial) -> Result<(), CryptoError> {
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_GUARDIAN_APPROVAL, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        let sig_mat = self.signature_material();
        verify_agile(
            public_key,
            self.body.guardian,
            DOMAIN_GUARDIAN_APPROVAL,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )
    }

    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.guardian)
            .ok_or(CryptoError::UnknownSigner(self.body.guardian))?;
        self.verify(vk)
    }

    pub fn verify_agile_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let pk = registry
            .get_agile(self.body.guardian)
            .ok_or(CryptoError::UnknownSigner(self.body.guardian))?;
        self.verify_agile(pk)
    }

    #[must_use]
    pub fn to_symbolic(&self) -> GuardianApproval {
        let mut sym = GuardianApproval {
            guardian: self.body.guardian,
            target_epoch: self.body.target_epoch,
            target_manifest_hash: Hash::from(self.body.target_manifest_cid),
            sig: Sig {
                signer: self.body.guardian,
                payload_hash: Hash::ZERO,
                tag: self.signature_material().tag_u64(),
            },
        };
        sym.sig.payload_hash = guardian_approval_payload_hash(&sym);
        sym
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}

/// Unsigned canonical body of an active-root-signed recovery veto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryVetoBody {
    pub root_did: Did,
    pub epoch: u64,
    pub target_manifest_cid: Cid,
    pub veto_checkpoint_epoch: u64,
}

/// Wire-format signed recovery veto cancelling a pending recovery attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRecoveryVeto {
    pub cid: Cid,
    pub body: RecoveryVetoBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SignatureMaterial>,
}

impl SignedRecoveryVeto {
    pub fn sign(keypair: &DaemonKeypair, body: RecoveryVetoBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_RECOVERY_VETO, &body_cbor);
        let signature = keypair.sign_bytes(DOMAIN_RECOVERY_VETO, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature: None,
        })
    }

    pub fn sign_agile(keypair: &AgileKeypair, body: RecoveryVetoBody) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_RECOVERY_VETO, &body_cbor);
        let sig_mat = keypair.sign_bytes(DOMAIN_RECOVERY_VETO, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    /// Compute canonical DAG-CBOR body, BLAKE3 CID, and signature via a `SignerBackend`.
    pub fn sign_with_backend(
        signer: &dyn SignerBackend,
        body: RecoveryVetoBody,
    ) -> Result<Self, CryptoError> {
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_RECOVERY_VETO, &body_cbor);
        let sig_mat = signer.sign_bytes(DOMAIN_RECOVERY_VETO, &cid, &body_cbor)?;
        let (signature, pq_signature) = split_agile_signature(sig_mat);
        Ok(Self {
            cid,
            body,
            signature,
            pq_signature,
        })
    }

    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.pq_signature
            .as_ref()
            .map_or(SigAlg::Ed25519, SignatureMaterial::alg)
    }

    #[must_use]
    pub fn signature_material(&self) -> SignatureMaterial {
        effective_signature_material(&self.signature, &self.pq_signature)
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
        ensure_classic_ed25519_compatible(&self.signature, &self.pq_signature)?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_RECOVERY_VETO, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        verify_ed25519(
            verifying_key,
            self.body.root_did,
            DOMAIN_RECOVERY_VETO,
            &self.cid,
            &body_cbor,
            &self.signature,
        )
    }

    pub fn verify_agile(&self, public_key: &PublicKeyMaterial) -> Result<(), CryptoError> {
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_RECOVERY_VETO, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            });
        }
        let sig_mat = self.signature_material();
        verify_agile(
            public_key,
            self.body.root_did,
            DOMAIN_RECOVERY_VETO,
            &self.cid,
            &body_cbor,
            &sig_mat,
        )
    }

    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.root_did)
            .ok_or(CryptoError::UnknownSigner(self.body.root_did))?;
        self.verify(vk)
    }

    pub fn verify_agile_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let pk = registry
            .get_agile(self.body.root_did)
            .ok_or(CryptoError::UnknownSigner(self.body.root_did))?;
        self.verify_agile(pk)
    }

    #[must_use]
    pub fn to_symbolic(&self) -> RecoveryVeto {
        let mut sym = RecoveryVeto {
            root_did: self.body.root_did,
            epoch: self.body.epoch,
            target_manifest_hash: Hash::from(self.body.target_manifest_cid),
            veto_checkpoint_epoch: self.body.veto_checkpoint_epoch,
            sig: Sig {
                signer: self.body.root_did,
                payload_hash: Hash::ZERO,
                tag: self.signature_material().tag_u64(),
            },
        };
        sym.sig.payload_hash = recovery_veto_payload_hash(&sym);
        sym
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}
