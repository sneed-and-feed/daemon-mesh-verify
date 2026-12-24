//! Hardware-enclave and software signer abstraction (`SignerBackend`).
//!
//! Decouples wire signing (`SignedDelegation`, `SignedWitnessReceipt`,
//! `SignedUserPresenceAttestation`, `SignedRevocation`, `SignedRootManifest`,
//! `SignedGuardianApproval`, `SignedRecoveryVeto`, `SignedEpochHeader`) from
//! raw in-process secret material so production builds can bind signing to a
//! non-exportable hardware enclave (`SecureEnclave`, `StrongBox`, `Tpm2`) while
//! deterministic simulations and Miri suites run against `SoftwareSigner` or
//! `MockHardwareEnclaveSigner`.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cbor::cbor_bytes32;
use crate::crypto::{Cid, CryptoError, blake3_cid, ct_eq_bytes};
use crate::sig_alg::{AgileKeypair, PublicKeyMaterial, SigAlg, SignatureMaterial};
use crate::types::Did;

/// Domain separation prefix for deterministic hardware key CIDs.
pub const DOMAIN_HARDWARE_KEY: &[u8] = b"daemon-mesh/v1/hardware-key";
/// Domain separation prefix for deterministic BLAKE3-keyed hardware attestation quotes.
pub const DOMAIN_HARDWARE_QUOTE: &[u8] = b"daemon-mesh/v1/hardware-quote";

/// Hardware or software execution environment backing a `SignerBackend`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EnclaveKind {
    /// In-process software keypair (no hardware isolation).
    Software = 0,
    /// Deterministic simulated Trusted Execution Environment for tests and evaluation.
    SimulatedTee = 1,
    /// Apple Secure Enclave Processor (SEP).
    SecureEnclave = 2,
    /// Android StrongBox Keymaster / KeyMint hardware security module.
    StrongBox = 3,
    /// Trusted Platform Module 2.0 (TPM 2.0).
    Tpm2 = 4,
}

impl EnclaveKind {
    /// Wire tag representation (`0..=4`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Canonical string identifier for diagnostics and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Software => "Software",
            Self::SimulatedTee => "SimulatedTee",
            Self::SecureEnclave => "SecureEnclave",
            Self::StrongBox => "StrongBox",
            Self::Tpm2 => "Tpm2",
        }
    }

    /// Returns `true` iff this backend represents a hardware-isolated enclave rather than software.
    #[must_use]
    pub const fn is_hardware_backed(self) -> bool {
        !matches!(self, Self::Software)
    }
}

/// Deterministic hardware attestation quote emitted by an enclave-backed signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareAttestation {
    pub backend: EnclaveKind,
    pub sign_counter: u64,
    pub key_cid: Cid,
    #[serde(with = "cbor_bytes32")]
    pub quote_mac: [u8; 32],
}

/// Compute the deterministic BLAKE3 key CID binding `(did, public_key)` inside a hardware enclave.
#[must_use]
pub fn compute_hardware_key_cid(did: Did, public_key: &PublicKeyMaterial) -> Cid {
    let tagged = public_key.to_tagged_bytes();
    let mut buf = Vec::with_capacity(8 + tagged.len());
    buf.extend_from_slice(&did.to_le_bytes());
    buf.extend_from_slice(&tagged);
    blake3_cid(DOMAIN_HARDWARE_KEY, &buf)
}

/// Compute the deterministic BLAKE3-keyed quote MAC for a `HardwareAttestation`.
#[must_use]
fn compute_quote_mac(
    attestation_key: &[u8; 32],
    backend: EnclaveKind,
    did: Did,
    sign_counter: u64,
    key_cid: &Cid,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(attestation_key);
    hasher.update(&(DOMAIN_HARDWARE_QUOTE.len() as u64).to_le_bytes());
    hasher.update(DOMAIN_HARDWARE_QUOTE);
    hasher.update(&[backend.as_u8()]);
    hasher.update(&did.to_le_bytes());
    hasher.update(&sign_counter.to_le_bytes());
    hasher.update(key_cid.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Verify a `HardwareAttestation` quote against `(did, public_key, attestation_key)` in constant time.
///
/// Checks that:
/// 1. `attestation.backend.is_hardware_backed()` is `true` (rejects `EnclaveKind::Software`).
/// 2. `attestation.key_cid` matches `compute_hardware_key_cid(did, public_key)` in constant time.
/// 3. `attestation.quote_mac` matches the keyed BLAKE3 quote MAC in constant time.
#[must_use]
pub fn verify_hardware_attestation(
    attestation: &HardwareAttestation,
    did: Did,
    public_key: &PublicKeyMaterial,
    attestation_key: &[u8; 32],
) -> bool {
    if !attestation.backend.is_hardware_backed() {
        return false;
    }
    let expected_key_cid = compute_hardware_key_cid(did, public_key);
    let expected_mac = compute_quote_mac(
        attestation_key,
        attestation.backend,
        did,
        attestation.sign_counter,
        &expected_key_cid,
    );
    let cid_ok = ct_eq_bytes(attestation.key_cid.as_bytes(), expected_key_cid.as_bytes());
    let mac_ok = ct_eq_bytes(&attestation.quote_mac, &expected_mac);
    cid_ok & mac_ok
}

/// Thread-safe signing abstraction supporting both in-process software signers
/// and non-exportable hardware-enclave signers across `Ed25519`, `MlDsa44`, and
/// `HybridEd25519MlDsa44`.
pub trait SignerBackend: Send + Sync {
    /// Numeric decentralized identifier bound to this signing key.
    fn did(&self) -> Did;

    /// Signature algorithm suite (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`).
    fn alg(&self) -> SigAlg;

    /// Export the algorithm-tagged public key material.
    fn public_key(&self) -> PublicKeyMaterial;

    /// Sign a structured `(domain, cid, body_cbor)` wire transcript.
    fn sign_bytes(
        &self,
        domain: &[u8],
        cid: &Cid,
        body_cbor: &[u8],
    ) -> Result<SignatureMaterial, CryptoError>;

    /// Sign an arbitrary `(domain, msg)` raw byte transcript.
    fn sign_raw(&self, domain: &[u8], msg: &[u8]) -> Result<SignatureMaterial, CryptoError>;

    /// Return a current hardware attestation quote if backed by a hardware enclave, or `None` for software.
    fn hardware_attestation(&self) -> Option<HardwareAttestation>;
}

/// In-process software signer wrapping an `AgileKeypair` with automatic `ZeroizeOnDrop`.
#[derive(Clone)]
pub struct SoftwareSigner {
    keypair: AgileKeypair,
}

impl fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareSigner")
            .field("did", &self.keypair.did())
            .field("alg", &self.keypair.alg())
            .finish()
    }
}

impl Drop for SoftwareSigner {
    fn drop(&mut self) {
        // Explicit drop order ensures inner `AgileKeypair` secret material is zeroized.
        self.keypair.zeroize_secrets();
    }
}

impl ZeroizeOnDrop for SoftwareSigner {}

impl SoftwareSigner {
    /// Wrap an existing `AgileKeypair` as a `SoftwareSigner`.
    #[must_use]
    pub const fn new(keypair: AgileKeypair) -> Self {
        Self { keypair }
    }

    /// Deterministically construct a `SoftwareSigner` from `(did, alg, seed)`.
    pub fn from_seed(did: Did, alg: SigAlg, mut seed: [u8; 32]) -> Result<Self, CryptoError> {
        let res = AgileKeypair::from_seed(did, alg, seed);
        seed.zeroize();
        Ok(Self { keypair: res? })
    }

    /// Deterministically construct a `SoftwareSigner` from a `u64` simulation seed.
    pub fn from_u64_seed(did: Did, alg: SigAlg, seed: u64) -> Result<Self, CryptoError> {
        Ok(Self {
            keypair: AgileKeypair::from_u64_seed(did, alg, seed)?,
        })
    }

    /// Borrow the wrapped `AgileKeypair`.
    #[must_use]
    pub const fn keypair(&self) -> &AgileKeypair {
        &self.keypair
    }
}

impl SignerBackend for SoftwareSigner {
    fn did(&self) -> Did {
        self.keypair.did()
    }

    fn alg(&self) -> SigAlg {
        self.keypair.alg()
    }

    fn public_key(&self) -> PublicKeyMaterial {
        self.keypair.public_key()
    }

    fn sign_bytes(
        &self,
        domain: &[u8],
        cid: &Cid,
        body_cbor: &[u8],
    ) -> Result<SignatureMaterial, CryptoError> {
        self.keypair.sign_bytes(domain, cid, body_cbor)
    }

    fn sign_raw(&self, domain: &[u8], msg: &[u8]) -> Result<SignatureMaterial, CryptoError> {
        self.keypair.sign_raw(domain, msg)
    }

    fn hardware_attestation(&self) -> Option<HardwareAttestation> {
        None
    }
}

/// Simulated non-exportable hardware enclave signer (`SimulatedTee`, `SecureEnclave`, `StrongBox`, `Tpm2`).
///
/// Security invariants:
/// - **Non-exportable key material**: exposes ZERO secret-export or `Clone` methods.
/// - **Zeroized on drop**: scrubs both internal `AgileKeypair` and `attestation_key` on `Drop`.
/// - **Monotonic sign counter**: atomically increments `sign_counter` on every successful signature;
///   rejected signing calls (such as missing user presence) never advance the counter.
/// - **Optional user-presence latch**: when `require_user_presence` is `true`, signing fails closed
///   with `CryptoError::UserPresenceRequired` unless `authorize_user_presence(true)` is active.
/// - **Crypto-agile**: supports `Ed25519`, `MlDsa44`, and `HybridEd25519MlDsa44`.
pub struct MockHardwareEnclaveSigner {
    keypair: AgileKeypair,
    backend: EnclaveKind,
    key_cid: Cid,
    attestation_key: [u8; 32],
    sign_counter: AtomicU64,
    require_user_presence: bool,
    user_presence_authorized: AtomicBool,
}

impl fmt::Debug for MockHardwareEnclaveSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockHardwareEnclaveSigner")
            .field("did", &self.keypair.did())
            .field("alg", &self.keypair.alg())
            .field("backend", &self.backend)
            .field("key_cid", &self.key_cid)
            .field("sign_counter", &self.sign_counter())
            .field("require_user_presence", &self.require_user_presence)
            .finish()
    }
}

impl Drop for MockHardwareEnclaveSigner {
    fn drop(&mut self) {
        self.keypair.zeroize_secrets();
        self.attestation_key.zeroize();
    }
}

impl ZeroizeOnDrop for MockHardwareEnclaveSigner {}

impl MockHardwareEnclaveSigner {
    /// Provision a deterministic non-exportable enclave signer from `(did, alg, seed)`.
    ///
    /// Rejects `EnclaveKind::Software` with `CryptoError::SigningFailed` so hardware signers
    /// always advertise a genuine hardware enclave kind.
    pub fn from_seed(
        did: Did,
        alg: SigAlg,
        mut seed: [u8; 32],
        backend: EnclaveKind,
        mut attestation_key: [u8; 32],
        require_user_presence: bool,
    ) -> Result<Self, CryptoError> {
        if !backend.is_hardware_backed() {
            seed.zeroize();
            attestation_key.zeroize();
            return Err(CryptoError::SigningFailed(
                "MockHardwareEnclaveSigner requires a hardware EnclaveKind (not Software)"
                    .to_owned(),
            ));
        }
        let keypair_res = AgileKeypair::from_seed(did, alg, seed);
        seed.zeroize();
        let keypair = match keypair_res {
            Ok(kp) => kp,
            Err(e) => {
                attestation_key.zeroize();
                return Err(e);
            }
        };
        let key_cid = compute_hardware_key_cid(did, &keypair.public_key());
        Ok(Self {
            keypair,
            backend,
            key_cid,
            attestation_key,
            sign_counter: AtomicU64::new(0),
            require_user_presence,
            user_presence_authorized: AtomicBool::new(false),
        })
    }

    /// Provision a deterministic non-exportable enclave signer from a `u64` simulation seed.
    pub fn from_u64_seed(
        did: Did,
        alg: SigAlg,
        seed: u64,
        backend: EnclaveKind,
        mut attestation_key: [u8; 32],
        require_user_presence: bool,
    ) -> Result<Self, CryptoError> {
        if !backend.is_hardware_backed() {
            attestation_key.zeroize();
            return Err(CryptoError::SigningFailed(
                "MockHardwareEnclaveSigner requires a hardware EnclaveKind (not Software)"
                    .to_owned(),
            ));
        }
        let keypair = match AgileKeypair::from_u64_seed(did, alg, seed) {
            Ok(kp) => kp,
            Err(e) => {
                attestation_key.zeroize();
                return Err(e);
            }
        };
        let key_cid = compute_hardware_key_cid(did, &keypair.public_key());
        Ok(Self {
            keypair,
            backend,
            key_cid,
            attestation_key,
            sign_counter: AtomicU64::new(0),
            require_user_presence,
            user_presence_authorized: AtomicBool::new(false),
        })
    }

    /// Return the enclave kind (`SimulatedTee`, `SecureEnclave`, `StrongBox`, or `Tpm2`).
    #[must_use]
    pub const fn backend(&self) -> EnclaveKind {
        self.backend
    }

    /// Return the deterministic BLAKE3 key CID bound to this enclave key.
    #[must_use]
    pub const fn key_cid(&self) -> Cid {
        self.key_cid
    }

    /// Return whether signing requires an authorized user-presence latch.
    #[must_use]
    pub const fn requires_user_presence(&self) -> bool {
        self.require_user_presence
    }

    /// Set or clear the hardware user-presence authorization latch.
    pub fn authorize_user_presence(&self, authorized: bool) {
        self.user_presence_authorized
            .store(authorized, Ordering::SeqCst);
    }

    /// Inspect the current state of the user-presence authorization latch.
    #[must_use]
    pub fn is_user_presence_authorized(&self) -> bool {
        self.user_presence_authorized.load(Ordering::SeqCst)
    }

    /// Read the current monotonic signature counter.
    #[must_use]
    pub fn sign_counter(&self) -> u64 {
        self.sign_counter.load(Ordering::SeqCst)
    }

    fn ensure_user_presence(&self) -> Result<(), CryptoError> {
        if self.require_user_presence && !self.user_presence_authorized.load(Ordering::SeqCst) {
            return Err(CryptoError::UserPresenceRequired(self.keypair.did()));
        }
        Ok(())
    }
}

impl SignerBackend for MockHardwareEnclaveSigner {
    fn did(&self) -> Did {
        self.keypair.did()
    }

    fn alg(&self) -> SigAlg {
        self.keypair.alg()
    }

    fn public_key(&self) -> PublicKeyMaterial {
        self.keypair.public_key()
    }

    fn sign_bytes(
        &self,
        domain: &[u8],
        cid: &Cid,
        body_cbor: &[u8],
    ) -> Result<SignatureMaterial, CryptoError> {
        self.ensure_user_presence()?;
        let sig = self.keypair.sign_bytes(domain, cid, body_cbor)?;
        self.sign_counter.fetch_add(1, Ordering::SeqCst);
        Ok(sig)
    }

    fn sign_raw(&self, domain: &[u8], msg: &[u8]) -> Result<SignatureMaterial, CryptoError> {
        self.ensure_user_presence()?;
        let sig = self.keypair.sign_raw(domain, msg)?;
        self.sign_counter.fetch_add(1, Ordering::SeqCst);
        Ok(sig)
    }

    fn hardware_attestation(&self) -> Option<HardwareAttestation> {
        let sign_counter = self.sign_counter.load(Ordering::SeqCst);
        let quote_mac = compute_quote_mac(
            &self.attestation_key,
            self.backend,
            self.keypair.did(),
            sign_counter,
            &self.key_cid,
        );
        Some(HardwareAttestation {
            backend: self.backend,
            sign_counter,
            key_cid: self.key_cid,
            quote_mac,
        })
    }
}
