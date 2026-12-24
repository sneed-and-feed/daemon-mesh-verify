//! Post-quantum transport KEM introspection, zero-downgrade `rustls` provider builders,
//! RFC 5705 / RFC 8446 TLS-exporter L7 session binding, and `PqEnforcementPolicy`.
//!
//! Decouples L7 post-quantum presenter identities (`MlDsa44` / `HybridEd25519MlDsa44` /
//! `Ed25519`) from Iroh's static Ed25519 QUIC `EndpointId` by binding an agile L7 signature
//! to the live QUIC connection's exported keying material (`EXPORTER-daemon-mesh-binding-v1`)
//! and negotiated ALPN.

use std::sync::Arc;

use iroh::endpoint::Connection;
use mesh_codec::wire_cell::WireProfile;
use noq::crypto::rustls::{HandshakeData, X25519MLKEM768};
use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use sim_core::{
    AgileKeypair, CryptoError, Did, KeyRegistry, PublicKeyMaterial, SigAlg, SignatureMaterial,
    SignerBackend, Tier, verify_agile_raw,
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::handler::{SessionBinding, SessionBindingVerifier};

/// RFC 8446 / QUIC TLS exporter label for binding L7 identities to a live QUIC session.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-daemon-mesh-binding-v1";

/// Domain separation prefix for agile L7 signatures over TLS exporter session-binding tokens.
pub const DOMAIN_TLS_EXPORTER_BINDING: &[u8] = b"daemon-mesh/v1/tls-exporter-session-binding";

/// Errors raised by PQ transport introspection or TLS keying-material export.
#[derive(Debug, Error)]
pub enum PqTransportError {
    #[error("TLS keying material export failed: {0}")]
    ExporterFailed(String),
}

/// Inspect the negotiated TLS 1.3 key-exchange group on a live Iroh QUIC connection.
///
/// Returns `None` if handshake data is unavailable or does not contain rustls `HandshakeData`.
#[must_use]
pub fn negotiated_kx_group(conn: &Connection) -> Option<NamedGroup> {
    let data = conn.handshake_data()?;
    let hs = data.downcast_ref::<HandshakeData>()?;
    hs.negotiated_key_exchange_group
}

/// Return `true` iff the live QUIC connection negotiated hybrid post-quantum `X25519MLKEM768`.
#[must_use]
pub fn is_pq_kem_negotiated(conn: &Connection) -> bool {
    negotiated_kx_group(conn) == Some(NamedGroup::X25519MLKEM768)
}

/// Build a `rustls` `CryptoProvider` backed by `*ring*` restricted EXCLUSIVELY to the
/// hybrid post-quantum key exchange group `X25519MLKEM768` (zero classical downgrade).
#[must_use]
#[allow(deprecated)] // We explicitly override `kx_groups` with `noq::crypto::rustls::X25519MLKEM768`.
pub fn pq_only_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![X25519MLKEM768];
    Arc::new(provider)
}

/// Build a classical-only `rustls` `CryptoProvider` (`X25519` only, no ML-KEM)
/// for E2E downgrade-rejection verification.
#[must_use]
#[allow(deprecated)] // Intentionally constructs a classical-only X25519 provider for negative tests.
pub fn classical_only_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    Arc::new(provider)
}

/// Export a 32-byte connection-unique session-binding token bound to `TLS_EXPORTER_LABEL`
/// and the connection's negotiated ALPN, wrapped in [`Zeroizing`] so stack/heap copies are
/// cleared on drop.
pub fn export_session_binding_token(
    conn: &Connection,
) -> Result<Zeroizing<[u8; 32]>, PqTransportError> {
    let mut ekm = Zeroizing::new([0u8; 32]);
    conn.export_keying_material(&mut *ekm, TLS_EXPORTER_LABEL, conn.alpn())
        .map_err(|err| PqTransportError::ExporterFailed(format!("{err:?}")))?;
    Ok(ekm)
}

fn exporter_binding_message(alpn: &[u8], presenter_did: Did, exporter_token: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(alpn.len() + 8 + 32);
    msg.extend_from_slice(alpn);
    msg.extend_from_slice(&presenter_did.to_be_bytes());
    msg.extend_from_slice(exporter_token);
    msg
}

/// Sign a TLS-exporter channel-binding proof over `alpn || kp.did().to_be_bytes() || exporter_token`
/// under `DOMAIN_TLS_EXPORTER_BINDING` using any crypto-agile `AgileKeypair`.
pub fn sign_tls_exporter_binding(
    kp: &AgileKeypair,
    alpn: &[u8],
    exporter_token: &[u8; 32],
) -> Result<SignatureMaterial, CryptoError> {
    let msg = exporter_binding_message(alpn, kp.did(), exporter_token);
    kp.sign_raw(DOMAIN_TLS_EXPORTER_BINDING, &msg)
}

/// Sign a TLS-exporter channel-binding proof over `alpn || signer.did().to_be_bytes() || exporter_token`
/// under `DOMAIN_TLS_EXPORTER_BINDING` using any [`SignerBackend`] (including non-exportable
/// hardware enclaves such as [`sim_core::MockHardwareEnclaveSigner`]).
pub fn sign_tls_exporter_binding_with_backend(
    signer: &dyn SignerBackend,
    alpn: &[u8],
    exporter_token: &[u8; 32],
) -> Result<SignatureMaterial, CryptoError> {
    let msg = exporter_binding_message(alpn, signer.did(), exporter_token);
    signer.sign_raw(DOMAIN_TLS_EXPORTER_BINDING, &msg)
}

/// Verify a TLS-exporter channel-binding proof over `alpn || presenter_did.to_be_bytes() || exporter_token`
/// under `DOMAIN_TLS_EXPORTER_BINDING` using strict crypto-agile verification (`verify_agile_raw`).
pub fn verify_tls_exporter_binding(
    pk: &PublicKeyMaterial,
    alpn: &[u8],
    presenter_did: Did,
    exporter_token: &[u8; 32],
    sig: &SignatureMaterial,
) -> Result<(), CryptoError> {
    let msg = exporter_binding_message(alpn, presenter_did, exporter_token);
    verify_agile_raw(pk, DOMAIN_TLS_EXPORTER_BINDING, &msg, sig)
}

/// Fail-closed [`SessionBindingVerifier`] authenticating a presenter's L7 crypto-agile key
/// (`KeyRegistry::get_agile`) against a live QUIC TLS exporter token and ALPN.
///
/// Rejects missing keys, algorithm mismatches, missing binding proofs, invalid signatures,
/// and non-`TlsExporter` session bindings.
#[derive(Debug, Default, Clone, Copy)]
pub struct TlsExporterSessionBindingVerifier;

impl SessionBindingVerifier for TlsExporterSessionBindingVerifier {
    fn verify_binding(
        &self,
        presenter_did: Did,
        binding: &SessionBinding,
        registry: &KeyRegistry,
    ) -> bool {
        let SessionBinding::TlsExporter {
            exporter_token,
            alpn,
            l7_binding_proof,
        } = binding
        else {
            return false;
        };
        let Some(pk) = registry.get_agile(presenter_did) else {
            return false;
        };
        let Some(proof) = l7_binding_proof else {
            return false;
        };
        verify_tls_exporter_binding(pk, alpn, presenter_did, exporter_token, proof).is_ok()
    }
}

/// Opt-in post-quantum transport, root, signature-tier, and wire-framing enforcement policy.
///
/// Defaults to 100% classic BLE-compatible posture (`require_pq_kem = false`,
/// `require_pq_root = false`, `SigAlg::Ed25519` across all tiers, `WireProfile::ClassicBle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqEnforcementPolicy {
    /// Require `X25519MLKEM768` hybrid PQ KEM at both TLS provider and QUIC accept layers.
    pub require_pq_kem: bool,
    /// Require the active owner-root manifest key to be post-quantum (`MlDsa44` or `HybridEd25519MlDsa44`).
    pub require_pq_root: bool,
    /// Minimum signature algorithm required for `Tier::Low` capability bundles.
    pub min_sig_alg_low: SigAlg,
    /// Minimum signature algorithm required for `Tier::Medium` capability bundles.
    pub min_sig_alg_medium: SigAlg,
    /// Minimum signature algorithm required for `Tier::High` capability bundles.
    pub min_sig_alg_high: SigAlg,
    /// Fixed-cell wire framing profile (`ClassicBle` `640/1280/2048 B` or `PostQuantum` `8192/16384/32768 B`).
    pub wire_profile: WireProfile,
}

impl Default for PqEnforcementPolicy {
    fn default() -> Self {
        Self {
            require_pq_kem: false,
            require_pq_root: false,
            min_sig_alg_low: SigAlg::Ed25519,
            min_sig_alg_medium: SigAlg::Ed25519,
            min_sig_alg_high: SigAlg::Ed25519,
            wire_profile: WireProfile::ClassicBle,
        }
    }
}

impl PqEnforcementPolicy {
    /// Return the configured minimum `SigAlg` required for `tier`.
    #[must_use]
    pub const fn min_sig_alg_for_tier(&self, tier: Tier) -> SigAlg {
        match tier {
            Tier::Low => self.min_sig_alg_low,
            Tier::Medium => self.min_sig_alg_medium,
            Tier::High => self.min_sig_alg_high,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_classic_ble_and_providers_have_expected_kx_groups() {
        let policy = PqEnforcementPolicy::default();
        assert!(!policy.require_pq_kem);
        assert!(!policy.require_pq_root);
        assert_eq!(policy.min_sig_alg_for_tier(Tier::Low), SigAlg::Ed25519);
        assert_eq!(policy.min_sig_alg_for_tier(Tier::Medium), SigAlg::Ed25519);
        assert_eq!(policy.min_sig_alg_for_tier(Tier::High), SigAlg::Ed25519);
        assert_eq!(policy.wire_profile, WireProfile::ClassicBle);

        let pq_provider = pq_only_crypto_provider();
        assert_eq!(pq_provider.kx_groups.len(), 1);
        assert_eq!(pq_provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);

        let classical_provider = classical_only_crypto_provider();
        assert_eq!(classical_provider.kx_groups.len(), 1);
        assert_eq!(classical_provider.kx_groups[0].name(), NamedGroup::X25519);
    }

    #[test]
    fn tls_exporter_binding_roundtrip_and_fail_closed_checks() {
        let kp = AgileKeypair::from_u64_seed(42, SigAlg::Ed25519, 100).expect("ed25519 kp");
        let other_kp = AgileKeypair::from_u64_seed(42, SigAlg::Ed25519, 101).expect("other kp");
        let mut reg = KeyRegistry::new();
        reg.register_agile_keypair(&kp);

        let alpn = b"/sneed-daemon/auth-cbor/1";
        let token = [0xABu8; 32];
        let proof = sign_tls_exporter_binding(&kp, alpn, &token).expect("sign exporter binding");

        let verifier = TlsExporterSessionBindingVerifier;
        assert!(verifier.verify_binding(
            42,
            &SessionBinding::TlsExporter {
                exporter_token: token,
                alpn: alpn.to_vec(),
                l7_binding_proof: Some(proof.clone()),
            },
            &reg
        ));

        // Missing proof fails closed.
        assert!(!verifier.verify_binding(
            42,
            &SessionBinding::TlsExporter {
                exporter_token: token,
                alpn: alpn.to_vec(),
                l7_binding_proof: None,
            },
            &reg
        ));

        // Wrong ALPN fails closed.
        assert!(!verifier.verify_binding(
            42,
            &SessionBinding::TlsExporter {
                exporter_token: token,
                alpn: b"/wrong/alpn".to_vec(),
                l7_binding_proof: Some(proof.clone()),
            },
            &reg
        ));

        // Wrong exporter token fails closed.
        let mut bad_token = token;
        bad_token[0] ^= 0x01;
        assert!(!verifier.verify_binding(
            42,
            &SessionBinding::TlsExporter {
                exporter_token: bad_token,
                alpn: alpn.to_vec(),
                l7_binding_proof: Some(proof),
            },
            &reg
        ));

        // Wrong signer key fails closed.
        let wrong_proof =
            sign_tls_exporter_binding(&other_kp, alpn, &token).expect("sign wrong proof");
        assert!(!verifier.verify_binding(
            42,
            &SessionBinding::TlsExporter {
                exporter_token: token,
                alpn: alpn.to_vec(),
                l7_binding_proof: Some(wrong_proof),
            },
            &reg
        ));

        // Missing DID in registry fails closed.
        assert!(!verifier.verify_binding(
            999,
            &SessionBinding::TlsExporter {
                exporter_token: token,
                alpn: alpn.to_vec(),
                l7_binding_proof: None,
            },
            &reg
        ));

        // Non-TlsExporter binding fails closed.
        assert!(!verifier.verify_binding(42, &SessionBinding::Ed25519EndpointId([0u8; 32]), &reg));
    }

    #[test]
    fn signer_backend_exporter_binding_enforces_user_presence_and_verifies() {
        use sim_core::{EnclaveKind, MockHardwareEnclaveSigner};

        let att_key = [0x44u8; 32];
        let enclave = MockHardwareEnclaveSigner::from_u64_seed(
            77,
            SigAlg::Ed25519,
            7701,
            EnclaveKind::SecureEnclave,
            att_key,
            true,
        )
        .expect("create mock enclave");
        let mut reg = KeyRegistry::new();
        reg.register_signer(&enclave);

        let alpn = b"/sneed-daemon/auth-cbor/1";
        let token = [0xCDu8; 32];

        // Fails closed before user presence is authorized.
        assert!(matches!(
            sign_tls_exporter_binding_with_backend(&enclave, alpn, &token),
            Err(CryptoError::UserPresenceRequired(77))
        ));
        assert_eq!(enclave.sign_counter(), 0);

        enclave.authorize_user_presence(true);
        let proof = sign_tls_exporter_binding_with_backend(&enclave, alpn, &token)
            .expect("sign exporter binding with mock enclave");
        assert_eq!(enclave.sign_counter(), 1);

        let verifier = TlsExporterSessionBindingVerifier;
        assert!(verifier.verify_binding(
            77,
            &SessionBinding::TlsExporter {
                exporter_token: token,
                alpn: alpn.to_vec(),
                l7_binding_proof: Some(proof),
            },
            &reg
        ));
    }
}
