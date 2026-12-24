//! Crypto-agile digital signature primitives supporting classic Ed25519,
//! post-quantum FIPS 204 ML-DSA-44 (`pq-mldsa` feature), and strict AND-combiner
//! hybrid `Ed25519 + ML-DSA-44` signatures.
//!
//! # Transcript & Cross-Protocol Domain Separation
//!
//! - **`SigAlg::Ed25519`**:
//!   - Structured payloads (`sign_bytes` / `verify_agile`): identical to legacy
//!     `signing_transcript(domain, cid, body_cbor)` (`len(domain)_le64 || domain || cid_32 || len(body)_le64 || body`).
//!   - Raw payloads (`sign_raw` / `verify_agile_raw`): `len(domain)_le64 || domain || len(msg)_le64 || msg`.
//! - **`SigAlg::MlDsa44`**:
//!   - Signs the same structured/raw transcript with FIPS 204 context
//!     `CTX_ML_DSA_44 = b"daemon-mesh/sig/mldsa44/v1"` (26 bytes, always `<= 255` bytes).
//! - **`SigAlg::HybridEd25519MlDsa44`** (strict AND-combiner):
//!   - Ed25519 half signs `DOMAIN_HYBRID_ED25519_PREFIX || transcript`, preventing a
//!     standalone `SigAlg::Ed25519` signature from being replayed inside a hybrid envelope.
//!   - ML-DSA-44 half signs `transcript` with FIPS 204 context
//!     `CTX_HYBRID_ML_DSA_44 = b"daemon-mesh/sig/hybrid-ed25519-mldsa44/v1"` (41 bytes),
//!     preventing a standalone `SigAlg::MlDsa44` signature from being replayed inside a hybrid envelope.
//!   - Verification succeeds iff **both** halves verify; tampering either half fails closed.
//!
//! # Deterministic & Miri-Safe Execution
//!
//! `AgileKeypair::from_seed` derives deterministic key material via BLAKE3 and signs ML-DSA-44
//! via `fips204::traits::Signer::try_sign_with_seed` using a BLAKE3-derived deterministic hedge
//! seed over `(seed, domain, cid_or_raw, payload)` with zero OS RNG syscalls.

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
#[cfg(feature = "pq-mldsa")]
use subtle::Choice;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(feature = "pq-mldsa")]
use fips204::ml_dsa_44;
#[cfg(feature = "pq-mldsa")]
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};

use crate::cbor::{cbor_bytes_vec, cbor_bytes32, cbor_bytes64};
use crate::crypto::{
    Cid, CryptoError, DOMAIN_ROOT_SUCCESSOR, DaemonKeypair, blake3_cid,
    compute_successor_commitment, ct_eq_bytes, signing_transcript, verify_ed25519,
};
use crate::types::Did;

/// Ed25519 public key length in bytes.
pub const ED25519_PK_BYTES: usize = 32;
/// Ed25519 signature length in bytes.
pub const ED25519_SIG_BYTES: usize = 64;
/// FIPS 204 ML-DSA-44 public key length in bytes.
pub const ML_DSA_44_PK_BYTES: usize = 1312;
/// FIPS 204 ML-DSA-44 signature length in bytes.
pub const ML_DSA_44_SIG_BYTES: usize = 2420;
/// Raw hybrid (`Ed25519 || ML-DSA-44`) public key length in bytes (`32 + 1312 = 1344`).
pub const HYBRID_PK_BYTES: usize = ED25519_PK_BYTES + ML_DSA_44_PK_BYTES;
/// Raw hybrid (`Ed25519 || ML-DSA-44`) signature length in bytes (`64 + 2420 = 2484`).
pub const HYBRID_SIG_BYTES: usize = ED25519_SIG_BYTES + ML_DSA_44_SIG_BYTES;

#[cfg(feature = "pq-mldsa")]
const CTX_ML_DSA_44: &[u8] = b"daemon-mesh/sig/mldsa44/v1";
#[cfg(feature = "pq-mldsa")]
const CTX_HYBRID_ML_DSA_44: &[u8] = b"daemon-mesh/sig/hybrid-ed25519-mldsa44/v1";
#[cfg(feature = "pq-mldsa")]
const DOMAIN_HYBRID_ED25519_PREFIX: &[u8] = b"daemon-mesh/sig/hybrid-ed25519/v1";
#[cfg(feature = "pq-mldsa")]
const DOMAIN_KEYGEN_MLDSA44: &[u8] = b"daemon-mesh/keygen/mldsa44/v1";
#[cfg(feature = "pq-mldsa")]
const DOMAIN_KEYGEN_HYBRID_ED25519: &[u8] = b"daemon-mesh/keygen/hybrid-ed25519/v1";
#[cfg(feature = "pq-mldsa")]
const DOMAIN_KEYGEN_HYBRID_MLDSA44: &[u8] = b"daemon-mesh/keygen/hybrid-mldsa44/v1";
#[cfg(feature = "pq-mldsa")]
const DOMAIN_SIGN_HEDGE: &[u8] = b"daemon-mesh/sign-hedge/mldsa44/v1";

/// Signature algorithm suite selector for crypto-agile verification and downgrade prevention.
///
/// Ordered from weakest to strongest assurance:
/// `Ed25519 (1) < MlDsa44 (2) < HybridEd25519MlDsa44 (3)`.
#[repr(u8)]
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum SigAlg {
    /// Classic Ed25519 (RFC 8032), compact 32 B pk / 64 B sig for minimal BLE profiles.
    #[default]
    Ed25519 = 1,
    /// Pure post-quantum FIPS 204 ML-DSA-44 (1312 B pk / 2420 B sig).
    MlDsa44 = 2,
    /// Strict AND-combiner hybrid Ed25519 + FIPS 204 ML-DSA-44 (1344 B pk / 2484 B sig).
    HybridEd25519MlDsa44 = 3,
}

impl SigAlg {
    /// Wire tag byte representation (`1`, `2`, or `3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a wire tag byte into a `SigAlg`.
    #[must_use]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Ed25519),
            2 => Some(Self::MlDsa44),
            3 => Some(Self::HybridEd25519MlDsa44),
            _ => None,
        }
    }

    /// Canonical string identifier for logging and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::MlDsa44 => "MlDsa44",
            Self::HybridEd25519MlDsa44 => "HybridEd25519MlDsa44",
        }
    }

    /// Returns `true` iff this algorithm provides post-quantum security (`MlDsa44` or `HybridEd25519MlDsa44`).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::HybridEd25519MlDsa44)
    }

    /// Returns `true` iff `self` satisfies the minimum required security level `min`:
    /// - `Ed25519` satisfies only `Ed25519`.
    /// - `MlDsa44` satisfies `Ed25519` and `MlDsa44`.
    /// - `HybridEd25519MlDsa44` satisfies all three.
    #[must_use]
    pub const fn meets_minimum(self, min: Self) -> bool {
        (self as u8) >= (min as u8)
    }

    /// Return the weaker effective algorithm between `self` and `other`.
    #[must_use]
    pub const fn min_effective(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }
}

/// Algorithm-tagged public key material for Ed25519, ML-DSA-44, or Hybrid identities.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PublicKeyMaterial {
    /// 32-byte Ed25519 verifying key.
    Ed25519(#[serde(with = "cbor_bytes32")] [u8; ED25519_PK_BYTES]),
    /// Exact 1312-byte FIPS 204 ML-DSA-44 public key.
    MlDsa44(#[serde(with = "cbor_bytes_vec")] Vec<u8>),
    /// Hybrid Ed25519 (32 B) + FIPS 204 ML-DSA-44 (1312 B) public key (`1344 B` raw).
    HybridEd25519MlDsa44 {
        #[serde(with = "cbor_bytes32")]
        ed25519: [u8; ED25519_PK_BYTES],
        #[serde(with = "cbor_bytes_vec")]
        ml_dsa_44: Vec<u8>,
    },
}

impl PublicKeyMaterial {
    /// Return the `SigAlg` corresponding to this public key variant.
    #[must_use]
    pub const fn alg(&self) -> SigAlg {
        match self {
            Self::Ed25519(_) => SigAlg::Ed25519,
            Self::MlDsa44(_) => SigAlg::MlDsa44,
            Self::HybridEd25519MlDsa44 { .. } => SigAlg::HybridEd25519MlDsa44,
        }
    }

    /// Return the 32-byte Ed25519 public key bytes if present (`Ed25519` or `HybridEd25519MlDsa44`).
    #[must_use]
    pub const fn ed25519_bytes(&self) -> Option<&[u8; ED25519_PK_BYTES]> {
        match self {
            Self::Ed25519(pk) | Self::HybridEd25519MlDsa44 { ed25519: pk, .. } => Some(pk),
            Self::MlDsa44(_) => None,
        }
    }

    /// Encode as `[alg_u8 || raw_key_bytes]`.
    #[must_use]
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(pk) => {
                let mut out = Vec::with_capacity(1 + ED25519_PK_BYTES);
                out.push(SigAlg::Ed25519.as_u8());
                out.extend_from_slice(pk);
                out
            }
            Self::MlDsa44(pk) => {
                let mut out = Vec::with_capacity(1 + pk.len());
                out.push(SigAlg::MlDsa44.as_u8());
                out.extend_from_slice(pk);
                out
            }
            Self::HybridEd25519MlDsa44 { ed25519, ml_dsa_44 } => {
                let mut out = Vec::with_capacity(1 + ED25519_PK_BYTES + ml_dsa_44.len());
                out.push(SigAlg::HybridEd25519MlDsa44.as_u8());
                out.extend_from_slice(ed25519);
                out.extend_from_slice(ml_dsa_44);
                out
            }
        }
    }

    /// Decode from `[alg_u8 || raw_key_bytes]` and strictly validate key structure and lengths.
    pub fn from_tagged_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let Some((&tag, rest)) = bytes.split_first() else {
            return Err(CryptoError::InvalidPublicKeyMaterial(
                "empty tagged public key".to_owned(),
            ));
        };
        let alg = SigAlg::from_u8(tag).ok_or_else(|| {
            CryptoError::InvalidPublicKeyMaterial(format!("unknown SigAlg tag 0x{tag:02x}"))
        })?;
        let pk = match alg {
            SigAlg::Ed25519 => {
                let arr: [u8; ED25519_PK_BYTES] = rest.try_into().map_err(|_| {
                    CryptoError::InvalidPublicKeyMaterial(format!(
                        "Ed25519 public key must be {ED25519_PK_BYTES} bytes, got {}",
                        rest.len()
                    ))
                })?;
                Self::Ed25519(arr)
            }
            SigAlg::MlDsa44 => {
                if rest.len() != ML_DSA_44_PK_BYTES {
                    return Err(CryptoError::InvalidPublicKeyMaterial(format!(
                        "ML-DSA-44 public key must be {ML_DSA_44_PK_BYTES} bytes, got {}",
                        rest.len()
                    )));
                }
                Self::MlDsa44(rest.to_vec())
            }
            SigAlg::HybridEd25519MlDsa44 => {
                if rest.len() != HYBRID_PK_BYTES {
                    return Err(CryptoError::InvalidPublicKeyMaterial(format!(
                        "HybridEd25519MlDsa44 public key must be {HYBRID_PK_BYTES} bytes, got {}",
                        rest.len()
                    )));
                }
                let mut ed25519 = [0u8; ED25519_PK_BYTES];
                ed25519.copy_from_slice(&rest[..ED25519_PK_BYTES]);
                let ml_dsa_44 = rest[ED25519_PK_BYTES..].to_vec();
                Self::HybridEd25519MlDsa44 { ed25519, ml_dsa_44 }
            }
        };
        pk.validate()?;
        Ok(pk)
    }

    /// Validate key byte lengths and cryptographic encoding invariants.
    pub fn validate(&self) -> Result<(), CryptoError> {
        match self {
            Self::Ed25519(pk) => {
                VerifyingKey::from_bytes(pk)
                    .map_err(|e| CryptoError::InvalidVerifyingKey(e.to_string()))?;
                Ok(())
            }
            Self::MlDsa44(pk) => validate_mldsa44_pk_bytes(pk),
            Self::HybridEd25519MlDsa44 { ed25519, ml_dsa_44 } => {
                VerifyingKey::from_bytes(ed25519)
                    .map_err(|e| CryptoError::InvalidVerifyingKey(e.to_string()))?;
                validate_mldsa44_pk_bytes(ml_dsa_44)
            }
        }
    }
}

fn validate_mldsa44_pk_bytes(pk: &[u8]) -> Result<(), CryptoError> {
    if pk.len() != ML_DSA_44_PK_BYTES {
        return Err(CryptoError::InvalidPublicKeyMaterial(format!(
            "ML-DSA-44 public key must be {ML_DSA_44_PK_BYTES} bytes, got {}",
            pk.len()
        )));
    }
    #[cfg(feature = "pq-mldsa")]
    {
        let arr: [u8; ML_DSA_44_PK_BYTES] = pk.try_into().map_err(|_| {
            CryptoError::InvalidPublicKeyMaterial("ML-DSA-44 public key length mismatch".to_owned())
        })?;
        ml_dsa_44::PublicKey::try_from_bytes(arr)
            .map_err(|e| CryptoError::InvalidPublicKeyMaterial(e.to_owned()))?;
    }
    Ok(())
}

/// Algorithm-tagged signature material for Ed25519, ML-DSA-44, or Hybrid signatures.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureMaterial {
    /// 64-byte Ed25519 signature.
    Ed25519(#[serde(with = "cbor_bytes64")] [u8; ED25519_SIG_BYTES]),
    /// Exact 2420-byte FIPS 204 ML-DSA-44 signature.
    MlDsa44(#[serde(with = "cbor_bytes_vec")] Vec<u8>),
    /// Hybrid Ed25519 (64 B) + FIPS 204 ML-DSA-44 (2420 B) signature (`2484 B` raw).
    HybridEd25519MlDsa44 {
        #[serde(with = "cbor_bytes64")]
        ed25519: [u8; ED25519_SIG_BYTES],
        #[serde(with = "cbor_bytes_vec")]
        ml_dsa_44: Vec<u8>,
    },
}

impl SignatureMaterial {
    /// Return the `SigAlg` corresponding to this signature variant.
    #[must_use]
    pub const fn alg(&self) -> SigAlg {
        match self {
            Self::Ed25519(_) => SigAlg::Ed25519,
            Self::MlDsa44(_) => SigAlg::MlDsa44,
            Self::HybridEd25519MlDsa44 { .. } => SigAlg::HybridEd25519MlDsa44,
        }
    }

    /// Encode as `[alg_u8 || raw_sig_bytes]`.
    #[must_use]
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(sig) => {
                let mut out = Vec::with_capacity(1 + ED25519_SIG_BYTES);
                out.push(SigAlg::Ed25519.as_u8());
                out.extend_from_slice(sig);
                out
            }
            Self::MlDsa44(sig) => {
                let mut out = Vec::with_capacity(1 + sig.len());
                out.push(SigAlg::MlDsa44.as_u8());
                out.extend_from_slice(sig);
                out
            }
            Self::HybridEd25519MlDsa44 { ed25519, ml_dsa_44 } => {
                let mut out = Vec::with_capacity(1 + ED25519_SIG_BYTES + ml_dsa_44.len());
                out.push(SigAlg::HybridEd25519MlDsa44.as_u8());
                out.extend_from_slice(ed25519);
                out.extend_from_slice(ml_dsa_44);
                out
            }
        }
    }

    /// Decode from `[alg_u8 || raw_sig_bytes]` and strictly validate byte lengths.
    pub fn from_tagged_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let Some((&tag, rest)) = bytes.split_first() else {
            return Err(CryptoError::InvalidSignatureMaterial(
                "empty tagged signature".to_owned(),
            ));
        };
        let alg = SigAlg::from_u8(tag).ok_or_else(|| {
            CryptoError::InvalidSignatureMaterial(format!("unknown SigAlg tag 0x{tag:02x}"))
        })?;
        let sig = match alg {
            SigAlg::Ed25519 => {
                let arr: [u8; ED25519_SIG_BYTES] = rest.try_into().map_err(|_| {
                    CryptoError::InvalidSignatureMaterial(format!(
                        "Ed25519 signature must be {ED25519_SIG_BYTES} bytes, got {}",
                        rest.len()
                    ))
                })?;
                Self::Ed25519(arr)
            }
            SigAlg::MlDsa44 => {
                if rest.len() != ML_DSA_44_SIG_BYTES {
                    return Err(CryptoError::InvalidSignatureMaterial(format!(
                        "ML-DSA-44 signature must be {ML_DSA_44_SIG_BYTES} bytes, got {}",
                        rest.len()
                    )));
                }
                Self::MlDsa44(rest.to_vec())
            }
            SigAlg::HybridEd25519MlDsa44 => {
                if rest.len() != HYBRID_SIG_BYTES {
                    return Err(CryptoError::InvalidSignatureMaterial(format!(
                        "HybridEd25519MlDsa44 signature must be {HYBRID_SIG_BYTES} bytes, got {}",
                        rest.len()
                    )));
                }
                let mut ed25519 = [0u8; ED25519_SIG_BYTES];
                ed25519.copy_from_slice(&rest[..ED25519_SIG_BYTES]);
                let ml_dsa_44 = rest[ED25519_SIG_BYTES..].to_vec();
                Self::HybridEd25519MlDsa44 { ed25519, ml_dsa_44 }
            }
        };
        sig.validate()?;
        Ok(sig)
    }

    /// Derive the deterministic `u64` symbolic `Sig.tag` for Dolev-Yao projection.
    ///
    /// For `Ed25519`, preserves the exact legacy first-8-byte little-endian projection.
    /// For `MlDsa44` and `HybridEd25519MlDsa44`, hashes the tagged bytes with BLAKE3 so
    /// tampering any byte in either half changes the symbolic tag.
    #[must_use]
    pub fn tag_u64(&self) -> u64 {
        match self {
            Self::Ed25519(s) => {
                u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
            }
            Self::MlDsa44(_) | Self::HybridEd25519MlDsa44 { .. } => {
                let digest = blake3::hash(&self.to_tagged_bytes());
                let b = digest.as_bytes();
                u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            }
        }
    }

    /// Validate exact byte lengths for this signature variant.
    pub fn validate(&self) -> Result<(), CryptoError> {
        match self {
            Self::Ed25519(_) => Ok(()),
            Self::MlDsa44(sig) => {
                if sig.len() != ML_DSA_44_SIG_BYTES {
                    return Err(CryptoError::InvalidSignatureMaterial(format!(
                        "ML-DSA-44 signature must be {ML_DSA_44_SIG_BYTES} bytes, got {}",
                        sig.len()
                    )));
                }
                Ok(())
            }
            Self::HybridEd25519MlDsa44 { ml_dsa_44, .. } => {
                if ml_dsa_44.len() != ML_DSA_44_SIG_BYTES {
                    return Err(CryptoError::InvalidSignatureMaterial(format!(
                        "HybridEd25519MlDsa44 ML-DSA-44 half must be {ML_DSA_44_SIG_BYTES} bytes, got {}",
                        ml_dsa_44.len()
                    )));
                }
                Ok(())
            }
        }
    }
}

pub(crate) fn raw_signing_transcript(domain: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + msg.len() + 16);
    out.extend_from_slice(&(domain.len() as u64).to_le_bytes());
    out.extend_from_slice(domain);
    out.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    out.extend_from_slice(msg);
    out
}

#[cfg(feature = "pq-mldsa")]
fn hybrid_ed25519_message(transcript: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN_HYBRID_ED25519_PREFIX.len() + transcript.len() + 8);
    out.extend_from_slice(&(DOMAIN_HYBRID_ED25519_PREFIX.len() as u64).to_le_bytes());
    out.extend_from_slice(DOMAIN_HYBRID_ED25519_PREFIX);
    out.extend_from_slice(transcript);
    out
}

#[cfg(feature = "pq-mldsa")]
fn derive_subseed(domain: &[u8], did: Did, seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&(domain.len() as u64).to_le_bytes());
    h.update(domain);
    h.update(&did.to_le_bytes());
    h.update(seed);
    *h.finalize().as_bytes()
}

#[cfg(feature = "pq-mldsa")]
fn derive_hedge_seed(seed: &[u8; 32], domain: &[u8], tag: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_SIGN_HEDGE);
    h.update(seed);
    h.update(&(domain.len() as u64).to_le_bytes());
    h.update(domain);
    h.update(&(tag.len() as u64).to_le_bytes());
    h.update(tag);
    h.update(&(payload.len() as u64).to_le_bytes());
    h.update(payload);
    *h.finalize().as_bytes()
}

#[derive(Clone)]
enum AgileSecretKey {
    Ed25519 {
        keypair: DaemonKeypair,
    },
    #[cfg(feature = "pq-mldsa")]
    MlDsa44 {
        seed: [u8; 32],
        pk_bytes: Vec<u8>,
        sk: Box<ml_dsa_44::PrivateKey>,
    },
    #[cfg(feature = "pq-mldsa")]
    HybridEd25519MlDsa44 {
        seed: [u8; 32],
        ed_keypair: DaemonKeypair,
        ml_pk_bytes: Vec<u8>,
        ml_sk: Box<ml_dsa_44::PrivateKey>,
    },
}

impl AgileSecretKey {
    fn zeroize_secrets(&mut self) {
        match self {
            Self::Ed25519 { keypair } => {
                keypair.zeroize_secrets();
            }
            #[cfg(feature = "pq-mldsa")]
            Self::MlDsa44 { seed, sk, .. } => {
                seed.zeroize();
                sk.zeroize();
            }
            #[cfg(feature = "pq-mldsa")]
            Self::HybridEd25519MlDsa44 {
                seed,
                ed_keypair,
                ml_sk,
                ..
            } => {
                seed.zeroize();
                ed_keypair.zeroize_secrets();
                ml_sk.zeroize();
            }
        }
    }
}

impl Drop for AgileSecretKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl ZeroizeOnDrop for AgileSecretKey {}

/// Deterministic crypto-agile signing identity supporting `Ed25519`, `MlDsa44`, and
/// `HybridEd25519MlDsa44` with zero OS RNG syscalls and automatic `ZeroizeOnDrop`.
#[derive(Clone)]
pub struct AgileKeypair {
    did: Did,
    alg: SigAlg,
    inner: AgileSecretKey,
}

impl Drop for AgileKeypair {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl ZeroizeOnDrop for AgileKeypair {}

impl fmt::Debug for AgileKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgileKeypair")
            .field("did", &self.did)
            .field("alg", &self.alg)
            .finish()
    }
}

impl AgileKeypair {
    /// Explicitly scrub all secret key material held by this keypair.
    pub(crate) fn zeroize_secrets(&mut self) {
        self.inner.zeroize_secrets();
        self.did = 0;
    }

    /// Construct a deterministic `AgileKeypair` from `(did, alg, seed)`.
    ///
    /// For `SigAlg::Ed25519`, produces the exact same key as `DaemonKeypair::from_seed(did, seed)`.
    /// Returns `Err(CryptoError::UnsupportedAlgorithm)` for `MlDsa44` / `HybridEd25519MlDsa44`
    /// when built without the `pq-mldsa` feature.
    pub fn from_seed(did: Did, alg: SigAlg, mut seed: [u8; 32]) -> Result<Self, CryptoError> {
        match alg {
            SigAlg::Ed25519 => {
                let keypair = DaemonKeypair::from_seed(did, seed);
                seed.zeroize();
                Ok(Self {
                    did,
                    alg,
                    inner: AgileSecretKey::Ed25519 { keypair },
                })
            }
            SigAlg::MlDsa44 => {
                #[cfg(feature = "pq-mldsa")]
                {
                    let mut ml_seed = derive_subseed(DOMAIN_KEYGEN_MLDSA44, did, &seed);
                    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&ml_seed);
                    ml_seed.zeroize();
                    let pk_bytes = pk.into_bytes().to_vec();
                    Ok(Self {
                        did,
                        alg,
                        inner: AgileSecretKey::MlDsa44 {
                            seed,
                            pk_bytes,
                            sk: Box::new(sk),
                        },
                    })
                }
                #[cfg(not(feature = "pq-mldsa"))]
                {
                    seed.zeroize();
                    let _ = did;
                    Err(CryptoError::UnsupportedAlgorithm(SigAlg::MlDsa44))
                }
            }
            SigAlg::HybridEd25519MlDsa44 => {
                #[cfg(feature = "pq-mldsa")]
                {
                    let mut ed_seed = derive_subseed(DOMAIN_KEYGEN_HYBRID_ED25519, did, &seed);
                    let mut ml_seed = derive_subseed(DOMAIN_KEYGEN_HYBRID_MLDSA44, did, &seed);
                    let ed_keypair = DaemonKeypair::from_seed(did, ed_seed);
                    ed_seed.zeroize();
                    let (ml_pk, ml_sk) = ml_dsa_44::KG::keygen_from_seed(&ml_seed);
                    ml_seed.zeroize();
                    let ml_pk_bytes = ml_pk.into_bytes().to_vec();
                    Ok(Self {
                        did,
                        alg,
                        inner: AgileSecretKey::HybridEd25519MlDsa44 {
                            seed,
                            ed_keypair,
                            ml_pk_bytes,
                            ml_sk: Box::new(ml_sk),
                        },
                    })
                }
                #[cfg(not(feature = "pq-mldsa"))]
                {
                    seed.zeroize();
                    let _ = did;
                    Err(CryptoError::UnsupportedAlgorithm(
                        SigAlg::HybridEd25519MlDsa44,
                    ))
                }
            }
        }
    }

    /// Construct a deterministic `AgileKeypair` from a `u64` simulation seed via `ChaCha8Rng`.
    pub fn from_u64_seed(did: Did, alg: SigAlg, seed: u64) -> Result<Self, CryptoError> {
        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ did.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut raw_seed = [0u8; 32];
        rng.fill_bytes(&mut raw_seed);
        let res = Self::from_seed(did, alg, raw_seed);
        raw_seed.zeroize();
        res
    }

    #[must_use]
    pub const fn did(&self) -> Did {
        self.did
    }

    #[must_use]
    pub const fn alg(&self) -> SigAlg {
        self.alg
    }

    /// Export the algorithm-tagged `PublicKeyMaterial`.
    #[must_use]
    pub fn public_key(&self) -> PublicKeyMaterial {
        match &self.inner {
            AgileSecretKey::Ed25519 { keypair } => {
                PublicKeyMaterial::Ed25519(keypair.public_key_bytes())
            }
            #[cfg(feature = "pq-mldsa")]
            AgileSecretKey::MlDsa44 { pk_bytes, .. } => {
                PublicKeyMaterial::MlDsa44(pk_bytes.clone())
            }
            #[cfg(feature = "pq-mldsa")]
            AgileSecretKey::HybridEd25519MlDsa44 {
                ed_keypair,
                ml_pk_bytes,
                ..
            } => PublicKeyMaterial::HybridEd25519MlDsa44 {
                ed25519: ed_keypair.public_key_bytes(),
                ml_dsa_44: ml_pk_bytes.clone(),
            },
        }
    }

    /// Return the underlying Ed25519 `DaemonKeypair` when present (`Ed25519` or `HybridEd25519MlDsa44`).
    #[must_use]
    pub fn ed25519_keypair(&self) -> Option<DaemonKeypair> {
        match &self.inner {
            AgileSecretKey::Ed25519 { keypair } => Some(keypair.clone()),
            #[cfg(feature = "pq-mldsa")]
            AgileSecretKey::MlDsa44 { .. } => None,
            #[cfg(feature = "pq-mldsa")]
            AgileSecretKey::HybridEd25519MlDsa44 { ed_keypair, .. } => Some(ed_keypair.clone()),
        }
    }

    /// Deterministically sign a structured `(domain, cid, body_cbor)` wire transcript.
    pub fn sign_bytes(
        &self,
        domain: &[u8],
        cid: &Cid,
        body_cbor: &[u8],
    ) -> Result<SignatureMaterial, CryptoError> {
        match &self.inner {
            AgileSecretKey::Ed25519 { keypair } => Ok(SignatureMaterial::Ed25519(
                keypair.sign_bytes(domain, cid, body_cbor),
            )),
            #[cfg(feature = "pq-mldsa")]
            AgileSecretKey::MlDsa44 { seed, sk, .. } => {
                let transcript = signing_transcript(domain, cid, body_cbor);
                let mut hedge = derive_hedge_seed(seed, domain, cid.as_bytes(), body_cbor);
                let sig_res = sk
                    .try_sign_with_seed(&hedge, &transcript, CTX_ML_DSA_44)
                    .map_err(|e| CryptoError::SigningFailed(e.to_owned()));
                hedge.zeroize();
                Ok(SignatureMaterial::MlDsa44(sig_res?.to_vec()))
            }
            #[cfg(feature = "pq-mldsa")]
            AgileSecretKey::HybridEd25519MlDsa44 {
                seed,
                ed_keypair,
                ml_sk,
                ..
            } => {
                let transcript = signing_transcript(domain, cid, body_cbor);
                let ed_msg = hybrid_ed25519_message(&transcript);
                let ed_sig = ed_keypair.sign_raw_transcript(&ed_msg);
                let mut hedge = derive_hedge_seed(seed, domain, cid.as_bytes(), body_cbor);
                let ml_sig_res = ml_sk
                    .try_sign_with_seed(&hedge, &transcript, CTX_HYBRID_ML_DSA_44)
                    .map_err(|e| CryptoError::SigningFailed(e.to_owned()));
                hedge.zeroize();
                Ok(SignatureMaterial::HybridEd25519MlDsa44 {
                    ed25519: ed_sig,
                    ml_dsa_44: ml_sig_res?.to_vec(),
                })
            }
        }
    }

    /// Deterministically sign an arbitrary `(domain, msg)` raw byte message.
    pub fn sign_raw(&self, domain: &[u8], msg: &[u8]) -> Result<SignatureMaterial, CryptoError> {
        let transcript = raw_signing_transcript(domain, msg);
        match &self.inner {
            AgileSecretKey::Ed25519 { keypair } => Ok(SignatureMaterial::Ed25519(
                keypair.sign_raw_transcript(&transcript),
            )),
            #[cfg(feature = "pq-mldsa")]
            AgileSecretKey::MlDsa44 { seed, sk, .. } => {
                let mut hedge = derive_hedge_seed(seed, domain, b"raw", msg);
                let sig_res = sk
                    .try_sign_with_seed(&hedge, &transcript, CTX_ML_DSA_44)
                    .map_err(|e| CryptoError::SigningFailed(e.to_owned()));
                hedge.zeroize();
                Ok(SignatureMaterial::MlDsa44(sig_res?.to_vec()))
            }
            #[cfg(feature = "pq-mldsa")]
            AgileSecretKey::HybridEd25519MlDsa44 {
                seed,
                ed_keypair,
                ml_sk,
                ..
            } => {
                let ed_msg = hybrid_ed25519_message(&transcript);
                let ed_sig = ed_keypair.sign_raw_transcript(&ed_msg);
                let mut hedge = derive_hedge_seed(seed, domain, b"raw", msg);
                let ml_sig_res = ml_sk
                    .try_sign_with_seed(&hedge, &transcript, CTX_HYBRID_ML_DSA_44)
                    .map_err(|e| CryptoError::SigningFailed(e.to_owned()));
                hedge.zeroize();
                Ok(SignatureMaterial::HybridEd25519MlDsa44 {
                    ed25519: ed_sig,
                    ml_dsa_44: ml_sig_res?.to_vec(),
                })
            }
        }
    }
}

/// Verify an algorithm-tagged signature over a structured `(domain, cid, body_cbor)` transcript.
///
/// Enforces strict algorithm match (`pk.alg() == sig.alg()`), length validation, and
/// strict AND-combiner verification for `HybridEd25519MlDsa44`. Fails closed with
/// `CryptoError::UnsupportedAlgorithm` when ML-DSA-44 verification is requested without
/// the `pq-mldsa` feature.
pub fn verify_agile(
    pk: &PublicKeyMaterial,
    did: Did,
    domain: &[u8],
    cid: &Cid,
    body_cbor: &[u8],
    sig: &SignatureMaterial,
) -> Result<(), CryptoError> {
    if pk.alg() != sig.alg() {
        return Err(CryptoError::AlgorithmMismatch {
            key_alg: pk.alg(),
            sig_alg: sig.alg(),
        });
    }
    pk.validate()?;
    sig.validate()?;

    match (pk, sig) {
        (PublicKeyMaterial::Ed25519(pk32), SignatureMaterial::Ed25519(sig64)) => {
            let vk = VerifyingKey::from_bytes(pk32)
                .map_err(|e| CryptoError::InvalidVerifyingKey(e.to_string()))?;
            verify_ed25519(&vk, did, domain, cid, body_cbor, sig64)
        }
        (PublicKeyMaterial::MlDsa44(ml_pk), SignatureMaterial::MlDsa44(ml_sig)) => {
            let transcript = signing_transcript(domain, cid, body_cbor);
            verify_mldsa44_transcript(ml_pk, did, &transcript, ml_sig, false)
        }
        (
            PublicKeyMaterial::HybridEd25519MlDsa44 {
                ed25519: ed_pk,
                ml_dsa_44: ml_pk,
            },
            SignatureMaterial::HybridEd25519MlDsa44 {
                ed25519: ed_sig,
                ml_dsa_44: ml_sig,
            },
        ) => {
            let transcript = signing_transcript(domain, cid, body_cbor);
            verify_hybrid_transcript(ed_pk, ml_pk, did, &transcript, ed_sig, ml_sig)
        }
        _ => Err(CryptoError::AlgorithmMismatch {
            key_alg: pk.alg(),
            sig_alg: sig.alg(),
        }),
    }
}

/// Verify an algorithm-tagged signature over an arbitrary `(domain, msg)` raw byte message.
pub fn verify_agile_raw(
    pk: &PublicKeyMaterial,
    domain: &[u8],
    msg: &[u8],
    sig: &SignatureMaterial,
) -> Result<(), CryptoError> {
    if pk.alg() != sig.alg() {
        return Err(CryptoError::AlgorithmMismatch {
            key_alg: pk.alg(),
            sig_alg: sig.alg(),
        });
    }
    pk.validate()?;
    sig.validate()?;

    let transcript = raw_signing_transcript(domain, msg);
    match (pk, sig) {
        (PublicKeyMaterial::Ed25519(pk32), SignatureMaterial::Ed25519(sig64)) => {
            let vk = VerifyingKey::from_bytes(pk32)
                .map_err(|e| CryptoError::InvalidVerifyingKey(e.to_string()))?;
            let ed_sig = Signature::from_bytes(sig64);
            vk.verify(&transcript, &ed_sig)
                .map_err(|_| CryptoError::InvalidSignature(0))
        }
        (PublicKeyMaterial::MlDsa44(ml_pk), SignatureMaterial::MlDsa44(ml_sig)) => {
            verify_mldsa44_transcript(ml_pk, 0, &transcript, ml_sig, false)
        }
        (
            PublicKeyMaterial::HybridEd25519MlDsa44 {
                ed25519: ed_pk,
                ml_dsa_44: ml_pk,
            },
            SignatureMaterial::HybridEd25519MlDsa44 {
                ed25519: ed_sig,
                ml_dsa_44: ml_sig,
            },
        ) => verify_hybrid_transcript(ed_pk, ml_pk, 0, &transcript, ed_sig, ml_sig),
        _ => Err(CryptoError::AlgorithmMismatch {
            key_alg: pk.alg(),
            sig_alg: sig.alg(),
        }),
    }
}

fn verify_mldsa44_transcript(
    ml_pk: &[u8],
    did: Did,
    transcript: &[u8],
    ml_sig: &[u8],
    hybrid_ctx: bool,
) -> Result<(), CryptoError> {
    #[cfg(feature = "pq-mldsa")]
    {
        let pk_arr: [u8; ML_DSA_44_PK_BYTES] = ml_pk.try_into().map_err(|_| {
            CryptoError::InvalidPublicKeyMaterial(format!(
                "ML-DSA-44 public key must be {ML_DSA_44_PK_BYTES} bytes, got {}",
                ml_pk.len()
            ))
        })?;
        let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = ml_sig.try_into().map_err(|_| {
            CryptoError::InvalidSignatureMaterial(format!(
                "ML-DSA-44 signature must be {ML_DSA_44_SIG_BYTES} bytes, got {}",
                ml_sig.len()
            ))
        })?;
        let parsed_pk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| CryptoError::InvalidPublicKeyMaterial(e.to_owned()))?;
        let ctx = if hybrid_ctx {
            CTX_HYBRID_ML_DSA_44
        } else {
            CTX_ML_DSA_44
        };
        if parsed_pk.verify(transcript, &sig_arr, ctx) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature(did))
        }
    }
    #[cfg(not(feature = "pq-mldsa"))]
    {
        let _ = (ml_pk, did, transcript, ml_sig);
        Err(CryptoError::UnsupportedAlgorithm(if hybrid_ctx {
            SigAlg::HybridEd25519MlDsa44
        } else {
            SigAlg::MlDsa44
        }))
    }
}

#[cfg(feature = "pq-mldsa")]
pub(crate) fn verify_hybrid_pair_choices(
    ed_pk: &[u8; ED25519_PK_BYTES],
    ml_pk: &[u8],
    transcript: &[u8],
    ed_sig: &[u8; ED25519_SIG_BYTES],
    ml_sig: &[u8],
) -> Result<(Choice, Choice), CryptoError> {
    let vk = VerifyingKey::from_bytes(ed_pk)
        .map_err(|e| CryptoError::InvalidVerifyingKey(e.to_string()))?;
    let pk_arr: [u8; ML_DSA_44_PK_BYTES] = ml_pk.try_into().map_err(|_| {
        CryptoError::InvalidPublicKeyMaterial(format!(
            "ML-DSA-44 public key must be {ML_DSA_44_PK_BYTES} bytes, got {}",
            ml_pk.len()
        ))
    })?;
    let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = ml_sig.try_into().map_err(|_| {
        CryptoError::InvalidSignatureMaterial(format!(
            "ML-DSA-44 signature must be {ML_DSA_44_SIG_BYTES} bytes, got {}",
            ml_sig.len()
        ))
    })?;
    let parsed_ml_pk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| CryptoError::InvalidPublicKeyMaterial(e.to_owned()))?;

    // Strictly non-short-circuiting AND-combiner: ALWAYS execute BOTH Ed25519 and ML-DSA-44
    // verifications unconditionally and combine their `subtle::Choice` outcomes with `&`.
    let ed_msg = hybrid_ed25519_message(transcript);
    let parsed_ed_sig = Signature::from_bytes(ed_sig);
    let ed_ok = Choice::from(u8::from(vk.verify(&ed_msg, &parsed_ed_sig).is_ok()));
    let ml_ok = Choice::from(u8::from(parsed_ml_pk.verify(
        transcript,
        &sig_arr,
        CTX_HYBRID_ML_DSA_44,
    )));
    Ok((ed_ok, ml_ok))
}

fn verify_hybrid_transcript(
    ed_pk: &[u8; ED25519_PK_BYTES],
    ml_pk: &[u8],
    did: Did,
    transcript: &[u8],
    ed_sig: &[u8; ED25519_SIG_BYTES],
    ml_sig: &[u8],
) -> Result<(), CryptoError> {
    #[cfg(feature = "pq-mldsa")]
    {
        let (ed_ok, ml_ok) = verify_hybrid_pair_choices(ed_pk, ml_pk, transcript, ed_sig, ml_sig)?;
        let both_ok = ed_ok & ml_ok;
        if bool::from(both_ok) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature(did))
        }
    }
    #[cfg(not(feature = "pq-mldsa"))]
    {
        let _ = (ed_pk, ml_pk, did, transcript, ed_sig, ml_sig);
        Err(CryptoError::UnsupportedAlgorithm(
            SigAlg::HybridEd25519MlDsa44,
        ))
    }
}

/// Compute a crypto-agile BLAKE3 owner-root successor commitment:
/// - For `PublicKeyMaterial::Ed25519(pk32)`: returns exact `compute_successor_commitment(pk32)`
///   for 100% backward compatibility with classic Ed25519 roots.
/// - For `MlDsa44` / `HybridEd25519MlDsa44`: returns `blake3_cid(DOMAIN_ROOT_SUCCESSOR, &pk.to_tagged_bytes())`.
#[must_use]
pub fn compute_successor_commitment_agile(pk: &PublicKeyMaterial) -> Cid {
    match pk {
        PublicKeyMaterial::Ed25519(pk32) => compute_successor_commitment(pk32),
        PublicKeyMaterial::MlDsa44(_) | PublicKeyMaterial::HybridEd25519MlDsa44 { .. } => {
            blake3_cid(DOMAIN_ROOT_SUCCESSOR, &pk.to_tagged_bytes())
        }
    }
}

/// Verify that a validated `pk` opens a non-zero pre-committed successor `commitment`.
#[must_use]
pub fn verify_successor_commitment_agile(commitment: &Cid, pk: &PublicKeyMaterial) -> bool {
    !ct_eq_bytes(commitment.as_bytes(), &[0u8; 32])
        && pk.validate().is_ok()
        && ct_eq_bytes(
            compute_successor_commitment_agile(pk).as_bytes(),
            commitment.as_bytes(),
        )
}
