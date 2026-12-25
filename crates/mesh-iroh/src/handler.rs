//! `iroh::protocol::ProtocolHandler` for `DAEMON_AUTH_ALPN`.
//!
//! Enforces:
//! - Transport-agnostic L7 cryptographic channel binding via [`SessionBinding`] and
//!   [`SessionBindingVerifier`] (defaulting to [`Ed25519SessionBindingVerifier`] over
//!   `SessionBinding::Ed25519EndpointId(*conn.remote_id().as_bytes())`); mismatch fails
//!   closed, emits a rejection receipt, and closes with `403` + `b"channel-binding-mismatch"`.
//! - Bounded fixed-cell reads (`MAX_FRAME_BYTES = 2048` enforced before CBOR decode).
//! - Deterministic 1-RTT blobs-only cache-miss hydration driven by
//!   `mesh_codec::session::AuthSessionMachine<[u8; 32]>` (`0x01` -> `0x03 NeedCidResponse`
//!   -> `0x05 HydrateBlobs` on the SAME bidirectional QUIC stream) with
//!   `blake3::hash(raw_blob) == requested_cid` verification and zero cache mutation on any failure.
//! - Full 256-bit `Cid` defense-in-depth checks (`revoked_full_cids`, `parent_cid` chain linkage,
//!   and `intent_challenge_cid` equality) prior to symbolic evaluation.
//! - Synchronous execution of unmodified `sim-core` + `sim-policy` under short locks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use mesh_codec::session::{AuthSessionEvent, AuthSessionMachine, AuthSessionOutput};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, CryptoError, DecisionKind, Delegation, DenyReason,
    Did, Hash, IntentRequest, KeyRegistry, ListOracle, NodeState, OracleEntry, PolicyReceipt,
    PublicKeyMaterial, SigAlg, SignatureMaterial, UserPresenceAttestation, WitnessReceipt,
    evaluate_intent, from_dag_cbor,
};
use sim_policy::{CedarPolicyReceipt, PolicyEngine};
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::app_policy::{AppPolicyContext, AuthPolicyMode};
use crate::cache::{CachedArtifact, CidCache, build_warm_cache_artifacts};
use crate::gossip::{ArtifactStore, GossipKeyRing};
use crate::pq_transport::{
    PqEnforcementPolicy, export_session_binding_token, is_pq_kem_negotiated,
};
use crate::root_recovery::RootTrustLedger;
use crate::rotation::KeyRotationLedger;
use crate::wire::{
    InvokeMeta, NeedCidResponse, PolicyReceiptFrame, PqWarmBundle, WireFrame, WireProfile,
    compute_intent_challenge_cid, read_frame_with_profile, write_frame_with_profile,
};
use crate::witness::Clock;

/// Application close error code used when presenter binding fails L7 channel-binding verification.
pub const CHANNEL_BINDING_CLOSE_CODE: u32 = 403;

/// Application close reason bytes for channel-binding mismatch.
pub const CHANNEL_BINDING_CLOSE_REASON: &[u8] = b"channel-binding-mismatch";

/// Transport-agnostic L7 presenter session binding token.
///
/// Decouples L7 capability admission and witness authentication from Iroh's static
/// Ed25519 QUIC `EndpointId`, allowing TLS-exporter / PQ-KEM channel bindings to
/// verify presenter identity without modifying admission logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionBinding {
    /// Standard Iroh QUIC static Ed25519 `EndpointId` public key bytes.
    Ed25519EndpointId([u8; 32]),
    /// Transport-agnostic 32-byte exported channel-binding token.
    AbstractToken([u8; 32]),
    /// RFC 8446 / QUIC TLS-exporter token with negotiated ALPN and optional agile L7 binding proof.
    TlsExporter {
        exporter_token: [u8; 32],
        alpn: Vec<u8>,
        l7_binding_proof: Option<SignatureMaterial>,
    },
}

impl SessionBinding {
    /// Return the underlying 32-byte binding identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        match self {
            Self::Ed25519EndpointId(bytes)
            | Self::AbstractToken(bytes)
            | Self::TlsExporter {
                exporter_token: bytes,
                ..
            } => bytes,
        }
    }
}

/// Pluggable L7 channel-binding verifier decoupling presenter `Did` authentication from
/// transport-specific identity types.
pub trait SessionBindingVerifier: Send + Sync + fmt::Debug {
    /// Return `true` iff `presenter_did` is cryptographically bound to `binding` under `registry`.
    fn verify_binding(
        &self,
        presenter_did: Did,
        binding: &SessionBinding,
        registry: &KeyRegistry,
    ) -> bool;
}

/// Default [`SessionBindingVerifier`] matching `SessionBinding::Ed25519EndpointId` against
/// `KeyRegistry` and failing closed on unrecognized abstract or TLS-exporter tokens.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519SessionBindingVerifier;

impl SessionBindingVerifier for Ed25519SessionBindingVerifier {
    fn verify_binding(
        &self,
        presenter_did: Did,
        binding: &SessionBinding,
        registry: &KeyRegistry,
    ) -> bool {
        match binding {
            SessionBinding::Ed25519EndpointId(remote_pk) => registry
                .get(presenter_did)
                .is_some_and(|vk| vk.as_bytes() == remote_pk),
            SessionBinding::AbstractToken(_) | SessionBinding::TlsExporter { .. } => false,
        }
    }
}

/// Shared node state accessed by `DaemonAuthHandler`, `WitnessHandler`, and `GossipHandle`.
#[derive(Debug, Clone)]
pub struct SharedDaemonContext {
    pub state: Arc<RwLock<NodeState>>,
    pub registry: Arc<RwLock<KeyRegistry>>,
    pub rotation_ledger: Arc<RwLock<KeyRotationLedger>>,
    pub root_ledger: Arc<RwLock<RootTrustLedger>>,
    pub gossip_key_ring: Arc<RwLock<GossipKeyRing>>,
    pub cache: Arc<RwLock<CidCache>>,
    pub artifact_store: Arc<RwLock<ArtifactStore>>,
    pub policy_engine: Arc<PolicyEngine>,
    pub clock: Arc<dyn Clock>,
    pub permitted_epochs: Arc<RwLock<BTreeSet<Cid>>>,
    /// Full 256-bit revoked delegation CIDs populated by verified gossip revocations
    /// alongside native 256-bit `NodeState.revoked_cids`.
    pub revoked_full_cids: Arc<RwLock<BTreeSet<Cid>>>,
    /// Pluggable L7 channel-binding verifier used by `DaemonAuthHandler` and `WitnessHandler`.
    pub session_binding_verifier: Arc<dyn SessionBindingVerifier>,
    /// Opt-in post-quantum transport, root, signature-tier, and wire-framing enforcement policy.
    pub pq_policy: PqEnforcementPolicy,
    /// Policy evaluation mode (`FastKernelWithAppCedar` default or `FullProtocolCedar`).
    pub policy_mode: AuthPolicyMode,
    /// Optional expiry timestamps (Unix seconds) associated with revoked delegation CIDs
    /// for bounded garbage collection via [`Self::prune_expired_revocations`].
    pub revoked_cid_expiries: Arc<RwLock<BTreeMap<Cid, u64>>>,
}

impl SharedDaemonContext {
    /// Snapshot the current `NodeState`.
    #[must_use]
    pub fn state_snapshot(&self) -> NodeState {
        self.state.read().expect("state lock").clone()
    }

    /// Return the current number of verified entries in `CidCache`.
    #[must_use]
    pub fn cid_cache_len(&self) -> usize {
        self.cache.read().expect("cache lock").len()
    }

    /// Snapshot the full 256-bit revoked delegation CIDs currently enforced by this node.
    #[must_use]
    pub fn revoked_full_cids_snapshot(&self) -> BTreeSet<Cid> {
        self.revoked_full_cids
            .read()
            .expect("revoked_full_cids lock")
            .clone()
    }

    /// Prune revoked delegation CIDs whose recorded expiry timestamp is strictly less than
    /// `now_unix_secs` from `revoked_cid_expiries`, `revoked_full_cids`, and `state.revoked_cids`.
    ///
    /// Returns the number of expired revocation entries pruned.
    pub fn prune_expired_revocations(&self, now_unix_secs: u64) -> usize {
        let expired: Vec<Cid> = {
            let Ok(mut expiries) = self.revoked_cid_expiries.write() else {
                return 0;
            };
            let expired: Vec<Cid> = expiries
                .iter()
                .filter(|&(_, &expiry)| expiry < now_unix_secs)
                .map(|(&cid, _)| cid)
                .collect();
            for cid in &expired {
                expiries.remove(cid);
            }
            expired
        };

        if expired.is_empty() {
            return 0;
        }

        if let Ok(mut revoked_full) = self.revoked_full_cids.write() {
            for cid in &expired {
                revoked_full.remove(cid);
            }
        }

        if let Ok(mut state) = self.state.write() {
            let expired_hashes: BTreeSet<Hash> = expired.iter().copied().map(Hash::from).collect();
            state.revoked_cids.retain(|h| !expired_hashes.contains(h));
        }

        expired.len()
    }
}

struct SinglePassBundleVerification {
    sym_chain: Vec<Delegation>,
    sym_witnesses: Vec<WitnessReceipt>,
    sym_presence: Option<UserPresenceAttestation>,
    oracle: ListOracle,
    min_effective_alg: Option<SigAlg>,
    first_error: Option<CryptoError>,
}

/// Single-pass agile verification over `bundle.chain`, `bundle.witnesses`, and `bundle.presence`.
///
/// Verifies each signature at most once, tracks the minimum effective [`SigAlg`], captures the
/// first cryptographic verification error, and projects verified artifacts into the symbolic
/// `(chain, witnesses, presence, ListOracle)` tuple consumed by `sim-core` / `sim-policy`.
fn verify_bundle_single_pass_agile(
    bundle: &CapabilityBundle,
    registry: &KeyRegistry,
    root_already_verified: bool,
    abort_on_error: bool,
) -> SinglePassBundleVerification {
    let mut valid_sigs = Vec::with_capacity(
        bundle.chain.len() + bundle.witnesses.len() + usize::from(bundle.presence.is_some()),
    );
    let mut min_effective_alg: Option<SigAlg> = None;
    let mut first_error: Option<CryptoError> = None;

    let mut fold_alg = |alg: SigAlg| {
        min_effective_alg = Some(match min_effective_alg {
            None => alg,
            Some(prev) => prev.min_effective(alg),
        });
    };

    let mut sym_chain = Vec::with_capacity(bundle.chain.len());
    for (idx, d) in bundle.chain.iter().enumerate() {
        let sym = d.to_symbolic();
        let verify_res = if idx == 0 && root_already_verified {
            Ok(())
        } else {
            d.verify_agile_with_registry(registry)
        };
        match verify_res {
            Ok(()) => {
                fold_alg(d.sig_alg());
                valid_sigs.push(OracleEntry {
                    signer: sym.issuer,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
                if abort_on_error {
                    return SinglePassBundleVerification {
                        sym_chain,
                        sym_witnesses: Vec::new(),
                        sym_presence: None,
                        oracle: ListOracle::new(valid_sigs),
                        min_effective_alg,
                        first_error,
                    };
                }
            }
        }
        sym_chain.push(sym);
    }

    let mut sym_witnesses = Vec::with_capacity(bundle.witnesses.len());
    for w in &bundle.witnesses {
        let sym = w.to_symbolic();
        match w.verify_agile_with_registry(registry) {
            Ok(()) => {
                fold_alg(w.sig_alg());
                valid_sigs.push(OracleEntry {
                    signer: sym.witness,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
                if abort_on_error {
                    return SinglePassBundleVerification {
                        sym_chain,
                        sym_witnesses,
                        sym_presence: None,
                        oracle: ListOracle::new(valid_sigs),
                        min_effective_alg,
                        first_error,
                    };
                }
            }
        }
        sym_witnesses.push(sym);
    }

    let sym_presence = if let Some(p) = &bundle.presence {
        let sym = p.to_symbolic();
        match p.verify_agile_with_registry(registry) {
            Ok(()) => {
                fold_alg(p.sig_alg());
                valid_sigs.push(OracleEntry {
                    signer: sym.authenticator,
                    payload_hash: sym.sig.payload_hash,
                });
            }
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
        Some(sym)
    } else {
        None
    };

    SinglePassBundleVerification {
        sym_chain,
        sym_witnesses,
        sym_presence,
        oracle: ListOracle::new(valid_sigs),
        min_effective_alg,
        first_error,
    }
}

/// Iroh `ProtocolHandler` implementing `DAEMON_AUTH_ALPN` capability admission.
#[derive(Debug, Clone)]
pub struct DaemonAuthHandler {
    ctx: SharedDaemonContext,
}

impl DaemonAuthHandler {
    #[must_use]
    pub const fn new(ctx: SharedDaemonContext) -> Self {
        Self { ctx }
    }

    /// Build a fail-closed rejection `PolicyReceiptFrame`.
    fn deny_receipt(
        request_id: u64,
        evaluated_at: u64,
        reason: DenyReason,
        diagnostic: impl Into<String>,
    ) -> PolicyReceiptFrame {
        PolicyReceiptFrame {
            cedar_receipt: CedarPolicyReceipt {
                receipt: PolicyReceipt {
                    request_id,
                    decision: DecisionKind::Deny,
                    deny_reason: Some(reason),
                    evaluated_at,
                    verified_witness_count: 0,
                    chain_depth: 0,
                    causal_anchored: false,
                },
                fired_policies: Vec::new(),
                diagnostics: vec![diagnostic.into()],
            },
            decision: DecisionKind::Deny,
            deny_reason: Some(reason),
        }
    }

    /// Evaluate a decoded `CapabilityBundle` through abstract [`SessionBinding`], full 256-bit
    /// CID defense-in-depth checks, unmodified `sim-core`, and configured policy engine
    /// synchronously under short locks.
    ///
    /// Returns `(PolicyReceiptFrame, is_channel_binding_mismatch, permitted_epoch_cid)`.
    pub fn evaluate_bundle_with_binding(
        &self,
        session_binding: &SessionBinding,
        meta: &InvokeMeta,
        bundle: &CapabilityBundle,
        hydrated_artifacts: &[CachedArtifact],
    ) -> (PolicyReceiptFrame, bool, Option<Cid>) {
        self.evaluate_bundle_with_app_context(
            session_binding,
            meta,
            bundle,
            hydrated_artifacts,
            None,
        )
    }

    /// Evaluate a decoded `CapabilityBundle` with optional application-level [`AppPolicyContext`]
    /// for `AuthPolicyMode::FastKernelWithAppCedar`.
    ///
    /// Returns `(PolicyReceiptFrame, is_channel_binding_mismatch, permitted_epoch_cid)`.
    pub fn evaluate_bundle_with_app_context(
        &self,
        session_binding: &SessionBinding,
        meta: &InvokeMeta,
        bundle: &CapabilityBundle,
        hydrated_artifacts: &[CachedArtifact],
        app_ctx: Option<&AppPolicyContext>,
    ) -> (PolicyReceiptFrame, bool, Option<Cid>) {
        self.evaluate_bundle_with_app_context_refs(
            session_binding,
            meta,
            bundle,
            hydrated_artifacts.iter(),
            app_ctx,
        )
    }

    fn evaluate_bundle_with_app_context_refs<'a>(
        &self,
        session_binding: &SessionBinding,
        meta: &InvokeMeta,
        bundle: &CapabilityBundle,
        hydrated_artifacts: impl IntoIterator<Item = &'a CachedArtifact>,
        app_ctx: Option<&AppPolicyContext>,
    ) -> (PolicyReceiptFrame, bool, Option<Cid>) {
        let now = self.ctx.clock.now_unix_secs();

        // Leaf delegation audience identifies the presenter DID.
        let Some(leaf) = bundle.chain.last() else {
            return (
                Self::deny_receipt(
                    meta.request_id,
                    now,
                    DenyReason::EmptyOrMalformedChain,
                    "empty-delegation-chain",
                ),
                false,
                None,
            );
        };
        let invoker = leaf.body.audience;

        // Borrow KeyRegistry under a short read lock (zero clones): verify hydrated artifacts
        // against the trusted KeyRegistry (forbidding key substitution / unauthenticated DID
        // injection) and enforce L7 channel binding via `SessionBindingVerifier`.
        {
            let base_registry = match self.ctx.registry.read() {
                Ok(guard) => guard,
                Err(_) => {
                    return (
                        Self::deny_receipt(
                            meta.request_id,
                            now,
                            DenyReason::PolicyForbid,
                            "registry-lock-poisoned",
                        ),
                        false,
                        None,
                    );
                }
            };
            for artifact in hydrated_artifacts {
                if let Err(err) = artifact.verify_against_registry(&base_registry) {
                    return (
                        Self::deny_receipt(
                            meta.request_id,
                            now,
                            DenyReason::InvalidSignature,
                            format!("hydration-key-conflict: {err}"),
                        ),
                        false,
                        None,
                    );
                }
            }

            let presenter_binding_ok = self.ctx.session_binding_verifier.verify_binding(
                invoker,
                session_binding,
                &base_registry,
            );
            if !presenter_binding_ok {
                warn!(
                    invoker,
                    "channel-binding-mismatch: presenter DID failed SessionBindingVerifier check"
                );
                return (
                    Self::deny_receipt(
                        meta.request_id,
                        now,
                        DenyReason::InvalidSignature,
                        "channel-binding-mismatch",
                    ),
                    true,
                    None,
                );
            }
        }

        // Full 256-bit defense-in-depth check 1: exact 32-byte `parent_cid` chain linkage
        // prior to symbolic 256-bit `Hash` (`Cid`) projection.
        let full_cid_chain_linked = bundle
            .chain
            .first()
            .is_some_and(|root| root.body.parent_cid.is_none())
            && bundle.chain.windows(2).all(|w| {
                w[1].body.parent_cid == Some(w[0].cid) && w[1].body.issuer == w[0].body.audience
            });
        if !full_cid_chain_linked {
            return (
                Self::deny_receipt(
                    meta.request_id,
                    now,
                    DenyReason::EmptyOrMalformedChain,
                    "full-256bit-parent-cid-linkage-mismatch",
                ),
                false,
                None,
            );
        }

        // Full 256-bit defense-in-depth check 2: exact 32-byte `Cid` revocation membership
        // on every delegation CID in the chain (redundant check alongside native 256-bit `Hash`).
        let revoked_full_hit = match self.ctx.revoked_full_cids.read() {
            Ok(revoked_full) => bundle.chain.iter().any(|d| revoked_full.contains(&d.cid)),
            Err(_) => {
                return (
                    Self::deny_receipt(
                        meta.request_id,
                        now,
                        DenyReason::PolicyForbid,
                        "revoked-full-cids-lock-poisoned",
                    ),
                    false,
                    None,
                );
            }
        };
        if revoked_full_hit {
            return (
                Self::deny_receipt(
                    meta.request_id,
                    now,
                    DenyReason::RevokedCid,
                    "revoked-full-256bit-cid",
                ),
                false,
                None,
            );
        }

        // Snapshot active and historical verified root keys under a short read lock so old-root
        // chains are cryptographically bound to their originating root epoch:
        // - `Tier::High` old-root chains fail closed with `Deny(StaleRootManifest)`.
        // - `Tier::Low` / `Tier::Medium` old-root chains from carried-forward devices are
        //   grandfathered until natural expiry.
        let (
            active_root_epoch_ledger,
            active_root_did,
            active_root_pk,
            active_root_alg,
            historical_root_pks,
        ) = match self.ctx.root_ledger.read() {
            Ok(rl) => {
                let am = rl.active_manifest();
                (
                    am.root_epoch(),
                    am.root_did(),
                    am.root_public_key().clone(),
                    rl.active_root_alg(),
                    rl.historical_root_pks_snapshot(),
                )
            }
            Err(_) => {
                return (
                    Self::deny_receipt(
                        meta.request_id,
                        now,
                        DenyReason::PolicyForbid,
                        "root-ledger-lock-poisoned",
                    ),
                    false,
                    None,
                );
            }
        };

        // Opt-in PQ owner-root enforcement: fail closed if active root is classical-only.
        if self.ctx.pq_policy.require_pq_root && !active_root_alg.is_post_quantum() {
            return (
                Self::deny_receipt(
                    meta.request_id,
                    now,
                    DenyReason::InvalidSignature,
                    format!(
                        "pq-root-required: active root uses {}",
                        active_root_alg.as_str()
                    ),
                ),
                false,
                None,
            );
        }

        let mut verified_root_epoch: Option<u64> = None;
        let mut verified_root_pk: Option<(Did, PublicKeyMaterial)> = None;
        let mut hist_overlay: Option<(Did, PublicKeyMaterial)> = None;
        if let Some(d_root) = bundle.chain.first() {
            if d_root.body.issuer == active_root_did && d_root.verify_agile(&active_root_pk).is_ok()
            {
                verified_root_epoch = Some(active_root_epoch_ledger);
                verified_root_pk = Some((active_root_did, active_root_pk));
            } else {
                for (&hist_epoch, (hist_did, hist_pk)) in historical_root_pks.iter().rev() {
                    if hist_epoch < active_root_epoch_ledger
                        && d_root.body.issuer == *hist_did
                        && d_root.verify_agile(hist_pk).is_ok()
                    {
                        verified_root_epoch = Some(hist_epoch);
                        // Overlay the verified historical root key ONLY when it cannot shadow
                        // any subsequent delegation link, witness, or presence authenticator.
                        let shadows_non_root = bundle
                            .chain
                            .iter()
                            .skip(1)
                            .any(|d| d.body.issuer == *hist_did)
                            || bundle.witnesses.iter().any(|w| w.body.witness == *hist_did)
                            || bundle
                                .presence
                                .as_ref()
                                .is_some_and(|p| p.body.authenticator == *hist_did);
                        if !shadows_non_root {
                            hist_overlay = Some((*hist_did, hist_pk.clone()));
                        }
                        verified_root_pk = Some((*hist_did, hist_pk.clone()));
                        break;
                    }
                }
            }
        }

        // Single-pass agile signature verification & symbolic projection under a short `registry`
        // read lock (cloning `KeyRegistry` at most once when a historical root key overlay is needed,
        // and strictly dropping the `registry` lock before acquiring `state`).
        let min_sig_alg = self.ctx.pq_policy.min_sig_alg_for_tier(meta.tier);
        let enforce_min_sig_alg = min_sig_alg != SigAlg::Ed25519;
        let verify_res = {
            let reg_guard = match self.ctx.registry.read() {
                Ok(guard) => guard,
                Err(_) => {
                    return (
                        Self::deny_receipt(
                            meta.request_id,
                            now,
                            DenyReason::PolicyForbid,
                            "registry-lock-poisoned",
                        ),
                        false,
                        None,
                    );
                }
            };
            if let Some((hist_did, hist_pk)) = hist_overlay {
                let mut overlay_registry = reg_guard.clone();
                drop(reg_guard);
                overlay_registry.insert_agile(hist_did, hist_pk);
                verify_bundle_single_pass_agile(
                    bundle,
                    &overlay_registry,
                    true,
                    enforce_min_sig_alg,
                )
            } else {
                let root_already_verified = verified_root_pk
                    .as_ref()
                    .is_some_and(|(did, pk)| reg_guard.get_agile(*did) == Some(pk));
                verify_bundle_single_pass_agile(
                    bundle,
                    &reg_guard,
                    root_already_verified,
                    enforce_min_sig_alg,
                )
            }
        };

        // Opt-in per-tier minimum signature algorithm enforcement (checked from the single pass).
        if enforce_min_sig_alg {
            if let Some(err) = verify_res.first_error {
                return (
                    Self::deny_receipt(
                        meta.request_id,
                        now,
                        DenyReason::InvalidSignature,
                        format!("pq-bundle-verify-failed: {err}"),
                    ),
                    false,
                    None,
                );
            }
            let effective_alg = verify_res.min_effective_alg.unwrap_or(SigAlg::Ed25519);
            if !effective_alg.meets_minimum(min_sig_alg) {
                return (
                    Self::deny_receipt(
                        meta.request_id,
                        now,
                        DenyReason::InvalidSignature,
                        format!(
                            "min-sig-alg-unmet: got {}, need {}",
                            effective_alg.as_str(),
                            min_sig_alg.as_str()
                        ),
                    ),
                    false,
                    None,
                );
            }
        }

        let SinglePassBundleVerification {
            sym_chain,
            sym_witnesses,
            sym_presence,
            oracle,
            ..
        } = verify_res;

        let required_scope = meta
            .required_scope
            .clone()
            .unwrap_or_else(|| leaf.body.scope.clone());

        // Independently derive the deterministic intent challenge CID so presence attestations
        // are cryptographically bound to this exact invocation (request_id, target_resource_id,
        // invoker, tier, required_scope, history_merkle_root).
        let expected_challenge_cid = match compute_intent_challenge_cid(
            meta.request_id,
            meta.target_resource_id,
            invoker,
            meta.tier,
            &required_scope,
            bundle.history_merkle_root,
        ) {
            Ok(cid) => cid,
            Err(err) => {
                return (
                    Self::deny_receipt(
                        meta.request_id,
                        now,
                        DenyReason::InvalidUserPresence,
                        format!("intent-challenge-cid-error: {err}"),
                    ),
                    false,
                    None,
                );
            }
        };

        // Full 256-bit defense-in-depth check 3: exact 32-byte `intent_challenge_cid` equality
        // on any attached user-presence attestation prior to symbolic evaluation.
        if let Some(presence) = &bundle.presence
            && presence.body.challenge_cid != expected_challenge_cid
        {
            return (
                Self::deny_receipt(
                    meta.request_id,
                    now,
                    DenyReason::InvalidUserPresence,
                    "full-256bit-intent-challenge-cid-mismatch",
                ),
                false,
                None,
            );
        }

        // Snapshot NodeState under a short read lock (monotonically reflecting the node's clock),
        // then evaluate through `AuthPolicyMode`.
        let mut state_snapshot = match self.ctx.state.read() {
            Ok(guard) => guard.clone(),
            Err(_) => {
                return (
                    Self::deny_receipt(
                        meta.request_id,
                        now,
                        DenyReason::PolicyForbid,
                        "state-lock-poisoned",
                    ),
                    false,
                    None,
                );
            }
        };
        if now > state_snapshot.local_clock {
            state_snapshot.local_clock = now;
        }

        let active_epoch = state_snapshot.active_root_epoch;
        let manifest_epoch = meta.manifest_epoch.unwrap_or(active_epoch);
        let intent_root_epoch = match (verified_root_epoch, meta.intent_root_epoch) {
            (Some(v_ep), Some(m_ep)) => {
                if v_ep < active_epoch {
                    v_ep
                } else {
                    m_ep
                }
            }
            (Some(v_ep), None) => v_ep,
            (None, Some(m_ep)) => m_ep,
            (None, None) => active_epoch,
        };

        let intent = IntentRequest {
            request_id: meta.request_id,
            invoker,
            tier: meta.tier,
            required_scope,
            now,
            chain: sym_chain,
            witnesses: sym_witnesses,
            causal_anchor: bundle.history_merkle_root.map(Hash::from),
            intent_challenge_hash: Hash::from(expected_challenge_cid),
            presence: sym_presence,
            policy_forbid_flag: meta.policy_forbid_flag,
            intent_root_epoch,
            manifest_epoch,
        };

        let cedar_receipt = match &self.ctx.policy_mode {
            AuthPolicyMode::FastKernelWithAppCedar(app_opt) => {
                let mut kernel_receipt = evaluate_intent(&oracle, &state_snapshot, &intent);
                if kernel_receipt.decision == DecisionKind::Permit
                    && let Some(app_engine) = app_opt
                {
                    let default_ctx;
                    let effective_app_ctx = match app_ctx {
                        Some(ctx) => ctx,
                        None => {
                            default_ctx = AppPolicyContext::default();
                            &default_ctx
                        }
                    };
                    match app_engine.evaluate(invoker, meta.tier, effective_app_ctx) {
                        Ok(app_decision) => {
                            if !app_decision.permit {
                                kernel_receipt.decision = DecisionKind::Deny;
                                kernel_receipt.deny_reason = Some(DenyReason::PolicyForbid);
                            }
                            CedarPolicyReceipt {
                                receipt: kernel_receipt,
                                fired_policies: app_decision.fired_policies,
                                diagnostics: app_decision.diagnostics,
                            }
                        }
                        Err(err) => {
                            return (
                                Self::deny_receipt(
                                    meta.request_id,
                                    now,
                                    DenyReason::PolicyForbid,
                                    format!("app-cedar-eval-error: {err}"),
                                ),
                                false,
                                None,
                            );
                        }
                    }
                } else {
                    CedarPolicyReceipt {
                        receipt: kernel_receipt,
                        fired_policies: Vec::new(),
                        diagnostics: Vec::new(),
                    }
                }
            }
            AuthPolicyMode::FullProtocolCedar => match self.ctx.policy_engine.evaluate_intent(
                &oracle,
                &state_snapshot,
                &intent,
                meta.target_resource_id,
            ) {
                Ok(r) => r,
                Err(err) => {
                    return (
                        Self::deny_receipt(
                            meta.request_id,
                            now,
                            DenyReason::PolicyForbid,
                            format!("cedar-eval-error: {err}"),
                        ),
                        false,
                        None,
                    );
                }
            },
        };

        let frame = PolicyReceiptFrame::from_cedar(cedar_receipt);
        let permitted_epoch = if frame.decision == DecisionKind::Permit {
            bundle.history_merkle_root
        } else {
            None
        };
        (frame, false, permitted_epoch)
    }

    /// Record permitted epoch and insert verified `(cid, raw_blob)` pairs into `CidCache`.
    /// Called strictly AFTER full `sim-core` crypto verification, `AuthSessionMachine` permit,
    /// AND Cedar `Permit`.
    fn commit_permit_effects(
        &self,
        permitted_epoch: Option<Cid>,
        verified_blobs: Vec<([u8; 32], Vec<u8>)>,
    ) {
        if let Some(epoch_cid) = permitted_epoch
            && let Ok(mut epochs) = self.ctx.permitted_epochs.write()
        {
            epochs.insert(epoch_cid);
        }
        if !verified_blobs.is_empty()
            && let Ok(mut cache) = self.ctx.cache.write()
        {
            for (cid, raw) in verified_blobs {
                if let Err(err) = cache.insert_verified(cid, raw) {
                    warn!(error = %err, "skipped invalid cache entry on permit commit");
                }
            }
        }
    }

    fn collect_required_cids(compact: &CompactCborBundle) -> Vec<[u8; 32]> {
        let mut cids = Vec::with_capacity(2);
        if let Some(ic) = compact.issuer_card_cid {
            cids.push(ic.0);
        }
        if let Some(wc) = compact.witness_set_cid
            && !cids.contains(&wc.0)
        {
            cids.push(wc.0);
        }
        cids
    }

    async fn finish_stream_with_receipt(
        send: &mut SendStream,
        receipt: PolicyReceiptFrame,
        wire_profile: WireProfile,
        channel_binding_mismatch: bool,
    ) -> bool {
        let _ =
            write_frame_with_profile(send, &WireFrame::PolicyReceipt(receipt), wire_profile).await;
        let _ = send.finish();

        if channel_binding_mismatch {
            // Allow the rejection receipt frame to flush to the peer before sending
            // QUIC APPLICATION_CLOSE (403, b"channel-binding-mismatch").
            let _ = timeout(Duration::from_millis(50), send.stopped()).await;
            return true;
        }
        false
    }

    /// Process a single bidirectional auth stream on a (possibly pooled) QUIC connection.
    ///
    /// Returns `true` iff `channel_binding_mismatch` occurred and the caller must close
    /// the connection with `403` + [`CHANNEL_BINDING_CLOSE_REASON`].
    async fn handle_bi_stream(
        &self,
        conn: &Connection,
        mut send: SendStream,
        mut recv: RecvStream,
        remote_id: EndpointId,
        wire_profile: WireProfile,
    ) -> bool {
        let mut session_binding = SessionBinding::Ed25519EndpointId(*remote_id.as_bytes());
        let now = self.ctx.clock.now_unix_secs();

        let (mut first_frame, _bytes_read) = match read_frame_with_profile(&mut recv, wire_profile)
            .await
        {
            Ok(f) => f,
            Err(err) => {
                let mut session = AuthSessionMachine::<[u8; 32]>::new(BTreeSet::new());
                let _ = session.step(AuthSessionEvent::RecvUnexpected);
                debug_assert!(session.is_terminated() && !session.cache_mutated());
                debug!(error = %err, remote = %remote_id.fmt_short(), "rejected malformed or oversize initial frame");
                let receipt = Self::deny_receipt(
                    0,
                    now,
                    DenyReason::EmptyOrMalformedChain,
                    format!("wire-read-error: {err}"),
                );
                return Self::finish_stream_with_receipt(&mut send, receipt, wire_profile, false)
                    .await;
            }
        };

        // Optional leading 0x06 ExporterBindingProof frame establishes a live TLS-exporter
        // L7 session binding (without altering the classic 640 B BLE warm/cold wire format).
        if let WireFrame::ExporterBindingProof(proof) = first_frame {
            let exporter_token = match export_session_binding_token(conn) {
                Ok(tok) => tok,
                Err(err) => {
                    let receipt = Self::deny_receipt(
                        0,
                        now,
                        DenyReason::InvalidSignature,
                        format!("tls-exporter-error: {err}"),
                    );
                    return Self::finish_stream_with_receipt(
                        &mut send,
                        receipt,
                        wire_profile,
                        false,
                    )
                    .await;
                }
            };
            session_binding = SessionBinding::TlsExporter {
                exporter_token: *exporter_token,
                alpn: conn.alpn().to_vec(),
                l7_binding_proof: Some(proof),
            };
            first_frame = match read_frame_with_profile(&mut recv, wire_profile).await {
                Ok((f, _)) => f,
                Err(err) => {
                    let receipt = Self::deny_receipt(
                        0,
                        now,
                        DenyReason::EmptyOrMalformedChain,
                        format!("wire-read-error-after-binding: {err}"),
                    );
                    return Self::finish_stream_with_receipt(
                        &mut send,
                        receipt,
                        wire_profile,
                        false,
                    )
                    .await;
                }
            };
        }

        let (receipt, channel_binding_mismatch) = match first_frame {
            WireFrame::ColdBundle { meta, bundle_bytes } => {
                let mut session = AuthSessionMachine::<[u8; 32]>::new(BTreeSet::new());
                match CapabilityBundle::decode_dag_cbor(&bundle_bytes) {
                    Ok(bundle) => {
                        let (receipt, mismatch, permitted_epoch) = self
                            .evaluate_bundle_with_binding(&session_binding, &meta, &bundle, &[]);
                        let admit_permits = receipt.decision == DecisionKind::Permit;
                        let blobs_to_warm = if admit_permits {
                            // On Cold Permit, deterministically compute canonical warm-cache blobs
                            // from trusted KeyRegistry so subsequent Warm calls hit cache.
                            self.ctx
                                .registry
                                .read()
                                .ok()
                                .and_then(|reg| build_warm_cache_artifacts(&bundle, &reg).ok())
                                .map(|art| art.blobs.into_iter().collect::<Vec<_>>())
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let warm_cids: Vec<[u8; 32]> =
                            blobs_to_warm.iter().map(|(cid, _)| *cid).collect();
                        let out = session.step(AuthSessionEvent::RecvCold {
                            required_cids: warm_cids,
                            admit_permits,
                        });
                        debug_assert_eq!(
                            out,
                            AuthSessionOutput::Receipt {
                                permit: admit_permits
                            }
                        );
                        debug_assert!(session.is_terminated());
                        if session.is_permitted() {
                            self.commit_permit_effects(permitted_epoch, blobs_to_warm);
                        } else {
                            debug_assert!(!session.cache_mutated());
                        }
                        (receipt, mismatch)
                    }
                    Err(err) => {
                        let _ = session.step(AuthSessionEvent::RecvUnexpected);
                        debug_assert!(session.is_terminated() && !session.cache_mutated());
                        (
                            Self::deny_receipt(
                                meta.request_id,
                                now,
                                DenyReason::EmptyOrMalformedChain,
                                format!("cold-cbor-decode-error: {err}"),
                            ),
                            false,
                        )
                    }
                }
            }

            WireFrame::WarmBundle {
                meta,
                compact_bundle_bytes,
            } => {
                let (required_cids, expanded_bundle) =
                    match CompactCborBundle::decode_compact_cbor(&compact_bundle_bytes) {
                        Ok(c) => {
                            let cids = Self::collect_required_cids(&c);
                            (cids, c.to_capability_bundle())
                        }
                        Err(err) if wire_profile == WireProfile::PostQuantum => {
                            match from_dag_cbor::<PqWarmBundle>(&compact_bundle_bytes) {
                                Ok(pq_warm) => {
                                    let mut cids = Vec::with_capacity(2);
                                    if let Some(ic) = pq_warm.issuer_card_cid {
                                        cids.push(ic.0);
                                    }
                                    if let Some(wc) = pq_warm.witness_set_cid
                                        && !cids.contains(&wc.0)
                                    {
                                        cids.push(wc.0);
                                    }
                                    (cids, pq_warm.to_capability_bundle())
                                }
                                Err(_) => {
                                    let mut session =
                                        AuthSessionMachine::<[u8; 32]>::new(BTreeSet::new());
                                    let _ = session.step(AuthSessionEvent::RecvUnexpected);
                                    debug_assert!(
                                        session.is_terminated() && !session.cache_mutated()
                                    );
                                    let receipt = Self::deny_receipt(
                                        meta.request_id,
                                        now,
                                        DenyReason::EmptyOrMalformedChain,
                                        format!("warm-cbor-decode-error: {err}"),
                                    );
                                    return Self::finish_stream_with_receipt(
                                        &mut send,
                                        receipt,
                                        wire_profile,
                                        false,
                                    )
                                    .await;
                                }
                            }
                        }
                        Err(err) => {
                            let mut session = AuthSessionMachine::<[u8; 32]>::new(BTreeSet::new());
                            let _ = session.step(AuthSessionEvent::RecvUnexpected);
                            debug_assert!(session.is_terminated() && !session.cache_mutated());
                            let receipt = Self::deny_receipt(
                                meta.request_id,
                                now,
                                DenyReason::EmptyOrMalformedChain,
                                format!("warm-cbor-decode-error: {err}"),
                            );
                            return Self::finish_stream_with_receipt(
                                &mut send,
                                receipt,
                                wire_profile,
                                false,
                            )
                            .await;
                        }
                    };

                // Warm cache read-lock fast path: acquire shared `RwLock::read()` and fetch
                // pre-parsed `Arc<CachedArtifact>`s with atomic LRU updates (zero write-lock
                // contention and zero BLAKE3/CBOR re-decode on warm cache hits).
                let (mut cached_artifacts, present_cids) = {
                    let cache = self.ctx.cache.read().expect("cache lock");
                    let mut present_map: BTreeMap<[u8; 32], Arc<CachedArtifact>> = BTreeMap::new();
                    let mut present_set = BTreeSet::new();
                    for cid in &required_cids {
                        if let Some(art) = cache.get_parsed(cid) {
                            present_map.insert(*cid, art);
                            present_set.insert(*cid);
                        }
                    }
                    (present_map, present_set)
                };

                let mut session = AuthSessionMachine::new(present_cids);
                let all_cached = required_cids.iter().all(|c| session.cache().contains(c));

                if all_cached {
                    // Warm cache HIT: evaluate directly using pre-parsed `CachedArtifact`s.
                    let (receipt, mismatch, permitted_epoch) = match expanded_bundle {
                        Ok(bundle) => self.evaluate_bundle_with_app_context_refs(
                            &session_binding,
                            &meta,
                            &bundle,
                            cached_artifacts.values().map(Arc::as_ref),
                            None,
                        ),
                        Err(err) => (
                            Self::deny_receipt(
                                meta.request_id,
                                now,
                                DenyReason::EmptyOrMalformedChain,
                                format!("compact-expand-error: {err}"),
                            ),
                            false,
                            None,
                        ),
                    };

                    let admit_permits = receipt.decision == DecisionKind::Permit;
                    let out = session.step(AuthSessionEvent::RecvWarm {
                        required_cids,
                        admit_permits,
                    });
                    debug_assert_eq!(
                        out,
                        AuthSessionOutput::Receipt {
                            permit: admit_permits
                        }
                    );
                    debug_assert!(session.is_terminated() && !session.cache_mutated());
                    if session.is_permitted() {
                        self.commit_permit_effects(permitted_epoch, Vec::new());
                    }
                    (receipt, mismatch)
                } else {
                    // Warm cache MISS: drive 1-RTT blobs-only hydration on the SAME bi-stream
                    // via `AuthSessionMachine` (`Idle -> AwaitingHydration -> Terminated`).
                    let missing_cids = match session.step(AuthSessionEvent::RecvWarm {
                        required_cids,
                        admit_permits: true,
                    }) {
                        AuthSessionOutput::NeedCids(missing) => missing,
                        other => {
                            debug_assert!(
                                false,
                                "unexpected AuthSessionOutput on cache miss: {other:?}"
                            );
                            Vec::new()
                        }
                    };
                    debug_assert!(!session.cache_mutated());

                    let need_frame = WireFrame::NeedCidResponse(NeedCidResponse {
                        missing_cids: missing_cids.clone(),
                    });
                    if let Err(err) =
                        write_frame_with_profile(&mut send, &need_frame, wire_profile).await
                    {
                        debug!(error = %err, "failed to write NeedCidResponse");
                        return false;
                    }

                    let follow_up = match read_frame_with_profile(&mut recv, wire_profile).await {
                        Ok((frame, _)) => frame,
                        Err(err) => {
                            let _ = session.step(AuthSessionEvent::RecvUnexpected);
                            debug_assert!(session.is_terminated() && !session.cache_mutated());
                            debug!(error = %err, "peer failed to hydrate missing CIDs");
                            let receipt = Self::deny_receipt(
                                meta.request_id,
                                now,
                                DenyReason::EmptyOrMalformedChain,
                                format!("hydration-read-failed: {err}"),
                            );
                            return Self::finish_stream_with_receipt(
                                &mut send,
                                receipt,
                                wire_profile,
                                false,
                            )
                            .await;
                        }
                    };

                    let mut newly_hydrated: Vec<([u8; 32], Vec<u8>)> = Vec::new();
                    let mut provided_blobs: Vec<([u8; 32], [u8; 32])> = Vec::new();

                    match follow_up {
                        WireFrame::HydrateBlobs(hydrate) => {
                            // Verify exact requested blob count and BLAKE3 digests
                            // (`blake3::hash(raw_blob) == requested_cid`) BEFORE CBOR decode.
                            let mut digest_err: Option<String> = None;
                            if hydrate.blobs.len() < missing_cids.len() {
                                digest_err = Some("hydration-missing-requested-cid".to_owned());
                                for raw_blob in &hydrate.blobs {
                                    let computed = *blake3::hash(raw_blob).as_bytes();
                                    provided_blobs.push((computed, computed));
                                }
                            } else if hydrate.blobs.len() > missing_cids.len() {
                                digest_err = Some("hydration-unexpected-extra-blob".to_owned());
                                for raw_blob in &hydrate.blobs {
                                    let computed = *blake3::hash(raw_blob).as_bytes();
                                    provided_blobs.push((computed, computed));
                                }
                            } else {
                                let mut supplied_by_digest: BTreeMap<[u8; 32], Vec<u8>> =
                                    BTreeMap::new();
                                for raw_blob in hydrate.blobs {
                                    let computed = *blake3::hash(&raw_blob).as_bytes();
                                    supplied_by_digest.insert(computed, raw_blob);
                                }
                                for req_cid in &missing_cids {
                                    match supplied_by_digest.remove(req_cid) {
                                        Some(raw_blob) => {
                                            debug_assert!(CidCache::verify_digest(
                                                req_cid, &raw_blob
                                            ));
                                            provided_blobs.push((*req_cid, *req_cid));
                                            newly_hydrated.push((*req_cid, raw_blob));
                                        }
                                        None => {
                                            // Record an explicit digest mismatch for AuthSessionMachine.
                                            let mismatched_digest = supplied_by_digest
                                                .keys()
                                                .next()
                                                .copied()
                                                .unwrap_or_else(|| {
                                                    let mut alt = *req_cid;
                                                    alt[0] ^= 0xFF;
                                                    alt
                                                });
                                            provided_blobs.push((*req_cid, mismatched_digest));
                                            digest_err =
                                                Some("hydration-blake3-digest-mismatch".to_owned());
                                            break;
                                        }
                                    }
                                }
                            }

                            if let Some(reason_msg) = digest_err {
                                let out =
                                    session.step(AuthSessionEvent::RecvHydrate { provided_blobs });
                                debug_assert_eq!(out, AuthSessionOutput::Receipt { permit: false });
                                debug_assert!(session.is_terminated() && !session.cache_mutated());
                                // Fail closed with ZERO cache writes!
                                let receipt = Self::deny_receipt(
                                    meta.request_id,
                                    now,
                                    DenyReason::InvalidSignature,
                                    reason_msg,
                                );
                                return Self::finish_stream_with_receipt(
                                    &mut send,
                                    receipt,
                                    wire_profile,
                                    false,
                                )
                                .await;
                            }
                        }
                        _ => {
                            let _ = session.step(AuthSessionEvent::RecvUnexpected);
                            debug_assert!(session.is_terminated() && !session.cache_mutated());
                            let receipt = Self::deny_receipt(
                                meta.request_id,
                                now,
                                DenyReason::EmptyOrMalformedChain,
                                "unexpected-frame-during-hydration",
                            );
                            return Self::finish_stream_with_receipt(
                                &mut send,
                                receipt,
                                wire_profile,
                                false,
                            )
                            .await;
                        }
                    }

                    // Decode newly hydrated blobs into `CachedArtifact`s (checking BLAKE3 digest).
                    let mut decode_failed: Option<String> = None;
                    for (cid, raw_blob) in &newly_hydrated {
                        match CachedArtifact::verify_and_decode(cid, raw_blob) {
                            Ok(art) => {
                                cached_artifacts.insert(*cid, Arc::new(art));
                            }
                            Err(err) => {
                                decode_failed = Some(format!("cached-artifact-invalid: {err}"));
                                break;
                            }
                        }
                    }

                    let (receipt, mismatch, permitted_epoch) = if let Some(err_msg) = decode_failed
                    {
                        (
                            Self::deny_receipt(
                                meta.request_id,
                                now,
                                DenyReason::InvalidSignature,
                                err_msg,
                            ),
                            false,
                            None,
                        )
                    } else {
                        match expanded_bundle {
                            Ok(bundle) => self.evaluate_bundle_with_app_context_refs(
                                &session_binding,
                                &meta,
                                &bundle,
                                cached_artifacts.values().map(Arc::as_ref),
                                None,
                            ),
                            Err(err) => (
                                Self::deny_receipt(
                                    meta.request_id,
                                    now,
                                    DenyReason::EmptyOrMalformedChain,
                                    format!("compact-expand-error: {err}"),
                                ),
                                false,
                                None,
                            ),
                        }
                    };

                    // Commit hydrated blobs to CidCache STRICTLY when AuthSessionMachine AND policy Permit!
                    if receipt.decision == DecisionKind::Permit {
                        let out = session.step(AuthSessionEvent::RecvHydrate { provided_blobs });
                        debug_assert_eq!(out, AuthSessionOutput::Receipt { permit: true });
                        debug_assert!(session.is_terminated() && session.is_permitted());
                        if session.is_permitted() {
                            self.commit_permit_effects(permitted_epoch, newly_hydrated);
                        }
                    } else {
                        // Policy Deny or decode failure: transition to Terminated { permit: false }
                        // with ZERO cache mutation!
                        let out = session.step(AuthSessionEvent::RecvUnexpected);
                        debug_assert_eq!(out, AuthSessionOutput::Receipt { permit: false });
                        debug_assert!(session.is_terminated() && !session.cache_mutated());
                    }
                    (receipt, mismatch)
                }
            }

            other => {
                let mut session = AuthSessionMachine::<[u8; 32]>::new(BTreeSet::new());
                let _ = session.step(AuthSessionEvent::RecvUnexpected);
                debug_assert!(session.is_terminated() && !session.cache_mutated());
                (
                    Self::deny_receipt(
                        0,
                        now,
                        DenyReason::EmptyOrMalformedChain,
                        format!("unexpected-initial-tag-0x{:02x}", other.tag()),
                    ),
                    false,
                )
            }
        };

        Self::finish_stream_with_receipt(&mut send, receipt, wire_profile, channel_binding_mismatch)
            .await
    }
}

impl ProtocolHandler for DaemonAuthHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let remote_id = conn.remote_id();
        if self.ctx.pq_policy.require_pq_kem && !is_pq_kem_negotiated(&conn) {
            warn!(
                remote = %remote_id.fmt_short(),
                "pq-kem-required: rejecting QUIC connection without X25519MLKEM768"
            );
            conn.close(CHANNEL_BINDING_CLOSE_CODE.into(), b"pq-kem-required");
            return Ok(());
        }

        let wire_profile = self.ctx.pq_policy.wire_profile;
        loop {
            let (send, recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let channel_binding_mismatch = self
                .handle_bi_stream(&conn, send, recv, remote_id, wire_profile)
                .await;
            if channel_binding_mismatch {
                conn.close(
                    CHANNEL_BINDING_CLOSE_CODE.into(),
                    CHANNEL_BINDING_CLOSE_REASON,
                );
                break;
            }
        }

        Ok(())
    }
}
