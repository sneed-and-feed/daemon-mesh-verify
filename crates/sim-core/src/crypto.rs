//! Real cryptographic wire layer: Ed25519 (`ed25519-dalek`), BLAKE3 CIDs (`blake3`),
//! deterministic DAG-CBOR wire envelopes, and symbolic bridge into `VerifyOracle`.
//!
//! All randomness uses caller-supplied seeded RNGs (`ChaCha8Rng`); no wall clocks
//! or OS ambient entropy are consulted during simulation.

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cbor::{WireError, cbor_bytes32, cbor_bytes64, from_dag_cbor, to_dag_cbor};
use crate::dolev_yao::{
    ListOracle, delegation_payload_hash, epoch_payload_hash, witness_payload_hash,
};
use crate::types::{
    Delegation, Did, DistanceCm, EpochHeader, Hash, OracleEntry, Scope, SeqNo, Sig, Timestamp,
    WitnessReceipt,
};

const HASH_MASK_53: u64 = 0x001F_FFFF_FFFF_FFFF;

/// Domain separation prefixes for BLAKE3 CIDs and Ed25519 signing transcripts.
pub const DOMAIN_DELEGATION: &[u8] = b"daemon-mesh/v1/delegation";
pub const DOMAIN_WITNESS: &[u8] = b"daemon-mesh/v1/witness";
pub const DOMAIN_EPOCH: &[u8] = b"daemon-mesh/v1/epoch";
pub const DOMAIN_REVOCATION: &[u8] = b"daemon-mesh/v1/revocation";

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
    #[error("Ed25519 signature verification failed for signer DID {0}")]
    InvalidSignature(Did),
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
        computed == *self
    }

    /// Return the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Project the 256-bit BLAKE3 CID into the 53-bit-safe symbolic `Hash` space
    /// used by the Lean 4 `DaemonSpec` kernel and JSON golden vectors.
    #[must_use]
    pub const fn to_hash53(&self) -> Hash {
        let low = u64::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]);
        low & HASH_MASK_53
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

fn signing_transcript(domain: &[u8], cid: &Cid, body_cbor: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain.len() + 32 + body_cbor.len() + 16);
    msg.extend_from_slice(&(domain.len() as u64).to_le_bytes());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(cid.as_bytes());
    msg.extend_from_slice(&(body_cbor.len() as u64).to_le_bytes());
    msg.extend_from_slice(body_cbor);
    msg
}

/// Deterministic Ed25519 daemon signing identity bound to a numeric `Did`.
#[derive(Clone)]
pub struct DaemonKeypair {
    did: Did,
    signing_key: SigningKey,
}

impl fmt::Debug for DaemonKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonKeypair")
            .field("did", &self.did)
            .field("public_key_hex", &self.public_key_hex())
            .finish()
    }
}

impl DaemonKeypair {
    /// Construct a deterministic Ed25519 keypair from an explicit 32-byte seed.
    #[must_use]
    pub fn from_seed(did: Did, seed: [u8; 32]) -> Self {
        Self {
            did,
            signing_key: SigningKey::from_bytes(&seed),
        }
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
        Self::from_seed(did, seed)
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

/// Registry mapping `Did` identities to verified Ed25519 public keys.
#[derive(Debug, Clone, Default)]
pub struct KeyRegistry {
    keys: BTreeMap<Did, VerifyingKey>,
}

impl KeyRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, did: Did, key: VerifyingKey) {
        self.keys.insert(did, key);
    }

    pub fn register_keypair(&mut self, kp: &DaemonKeypair) {
        self.register(kp.did(), kp.verifying_key());
    }

    #[must_use]
    pub fn get(&self, did: Did) -> Option<&VerifyingKey> {
        self.keys.get(&did)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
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

/// Wire-format UCAN 1.0 delegation carrying a BLAKE3 CID and 64-byte Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedDelegation {
    pub cid: Cid,
    pub body: DelegationBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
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
        })
    }

    /// Verify BLAKE3 CID integrity and Ed25519 signature against `verifying_key`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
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

    /// Verify using a `KeyRegistry`.
    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.issuer)
            .ok_or(CryptoError::UnknownSigner(self.body.issuer))?;
        self.verify(vk)
    }

    /// Project into the symbolic `Delegation` type consumed by `PolicyKernel::admit`.
    #[must_use]
    pub fn to_symbolic(&self) -> Delegation {
        let mut sym = Delegation {
            cid: self.cid.to_hash53(),
            issuer: self.body.issuer,
            audience: self.body.audience,
            scope: self.body.scope.clone(),
            not_before: self.body.not_before,
            expiry: self.body.expiry,
            parent_cid: self.body.parent_cid.map(|c| c.to_hash53()),
            sig: Sig {
                signer: self.body.issuer,
                payload_hash: 0,
                tag: u64::from_le_bytes([
                    self.signature[0],
                    self.signature[1],
                    self.signature[2],
                    self.signature[3],
                    self.signature[4],
                    self.signature[5],
                    self.signature[6],
                    self.signature[7],
                ]),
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

/// Wire-format signed proximity witness receipt carrying BLAKE3 CID and Ed25519 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedWitnessReceipt {
    pub cid: Cid,
    pub body: WitnessReceiptBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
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
        })
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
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

    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.witness)
            .ok_or(CryptoError::UnknownSigner(self.body.witness))?;
        self.verify(vk)
    }

    #[must_use]
    pub fn to_symbolic(&self) -> WitnessReceipt {
        let mut sym = WitnessReceipt {
            witness: self.body.witness,
            subject: self.body.subject,
            epoch_hash: self.body.epoch_cid.to_hash53(),
            distance_cm: self.body.distance_cm,
            timestamp: self.body.timestamp,
            sig: Sig {
                signer: self.body.witness,
                payload_hash: 0,
                tag: u64::from_le_bytes([
                    self.signature[0],
                    self.signature[1],
                    self.signature[2],
                    self.signature[3],
                    self.signature[4],
                    self.signature[5],
                    self.signature[6],
                    self.signature[7],
                ]),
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

/// Wire-format signed causal epoch header with BLAKE3 CID, Ed25519 signature, and counter-signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedEpochHeader {
    pub cid: Cid,
    pub body: EpochHeaderBody,
    pub witness_countersigs: Vec<SignedWitnessReceipt>,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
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
        })
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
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

    #[must_use]
    pub fn to_symbolic(&self) -> EpochHeader {
        let mut sym = EpochHeader {
            author: self.body.author,
            seq: self.body.seq,
            parents: self.body.parents.iter().map(Cid::to_hash53).collect(),
            witness_countersigs: self
                .witness_countersigs
                .iter()
                .map(SignedWitnessReceipt::to_symbolic)
                .collect(),
            timestamp: self.body.timestamp,
            root_hash: self.body.root_cid.to_hash53(),
            sig: Sig {
                signer: self.body.author,
                payload_hash: 0,
                tag: u64::from_le_bytes([
                    self.signature[0],
                    self.signature[1],
                    self.signature[2],
                    self.signature[3],
                    self.signature[4],
                    self.signature[5],
                    self.signature[6],
                    self.signature[7],
                ]),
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRevocation {
    pub cid: Cid,
    pub body: RevocationBody,
    #[serde(with = "cbor_bytes64")]
    pub signature: [u8; 64],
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
        })
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), CryptoError> {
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

    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        let vk = registry
            .get(self.body.issuer)
            .ok_or(CryptoError::UnknownSigner(self.body.issuer))?;
        self.verify(vk)
    }

    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }
}

/// Compact DAG-CBOR wire bundle carrying a delegation chain, proximity witnesses,
/// and optional causal history anchor CID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityBundle {
    pub chain: Vec<SignedDelegation>,
    pub witnesses: Vec<SignedWitnessReceipt>,
    pub history_merkle_root: Option<Cid>,
}

impl CapabilityBundle {
    pub fn encode_dag_cbor(&self) -> Result<Vec<u8>, WireError> {
        to_dag_cbor(self)
    }

    pub fn decode_dag_cbor(bytes: &[u8]) -> Result<Self, WireError> {
        from_dag_cbor(bytes)
    }

    /// Cryptographically verify every delegation and witness signature and CID in the bundle.
    pub fn verify_all(&self, registry: &KeyRegistry) -> Result<(), CryptoError> {
        for d in &self.chain {
            d.verify_with_registry(registry)?;
        }
        for w in &self.witnesses {
            w.verify_with_registry(registry)?;
        }
        Ok(())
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
        let mut valid_sigs = Vec::with_capacity(self.chain.len() + self.witnesses.len());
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

        (sym_chain, sym_witnesses, ListOracle::new(valid_sigs))
    }
}
