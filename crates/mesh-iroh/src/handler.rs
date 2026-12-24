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

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use mesh_codec::session::{AuthSessionEvent, AuthSessionMachine, AuthSessionOutput};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, DecisionKind, DenyReason, Did, Hash, IntentRequest,
    KeyRegistry, NodeState, PolicyReceipt, SigAlg, SignatureMaterial, from_dag_cbor,
};
use sim_policy::{CedarPolicyReceipt, PolicyEngine};
use tokio::time::timeout;
use tracing::{debug, warn};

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
    /// CID defense-in-depth checks, unmodified `sim-core`, and unmodified `sim-policy`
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
        let now = self.ctx.clock.now_unix_secs();

        // Snapshot KeyRegistry under a short read lock and merge any digest-verified hydrated keys
        // without mutating the node's trust store (no key substitution allowed).
        let base_registry = match self.ctx.registry.read() {
            Ok(guard) => guard.clone(),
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
        let mut effective_registry = base_registry.clone();
        for artifact in hydrated_artifacts {
            if let Err(err) = artifact.merge_verified_into(&base_registry, &mut effective_registry)
            {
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

        // Strict cryptographic channel binding via abstract SessionBindingVerifier:
        // The leaf delegation audience (presenter DID) MUST verify against `session_binding`.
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
        if let Some(d_root) = bundle.chain.first() {
            if d_root.body.issuer == active_root_did && d_root.verify_agile(&active_root_pk).is_ok()
            {
                verified_root_epoch = Some(active_root_epoch_ledger);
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
                            effective_registry.insert_agile(*hist_did, hist_pk.clone());
                        }
                        break;
                    }
                }
            }
        }

        // Opt-in per-tier minimum signature algorithm enforcement via `verify_all_agile`.
        let min_sig_alg = self.ctx.pq_policy.min_sig_alg_for_tier(meta.tier);
        if min_sig_alg != SigAlg::Ed25519 {
            match bundle.verify_all_agile(&effective_registry) {
                Ok(effective_alg) => {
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
                Err(err) => {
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
            }
        }

        // Verify all signatures (Ed25519 / ML-DSA-44 / Hybrid) and domain-separated BLAKE3 CIDs
        // via unmodified sim-core agile verification.
        let (sym_chain, sym_witnesses, sym_presence, oracle) =
            bundle.verify_to_symbolic_with_presence_agile(&effective_registry);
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
        // then run unmodified sim-policy Cedar engine.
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

        let cedar_receipt = match self.ctx.policy_engine.evaluate_intent(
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
        let mut session_binding = SessionBinding::Ed25519EndpointId(*remote_id.as_bytes());
        let (mut send, mut recv) = conn.accept_bi().await?;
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
                let _ = write_frame_with_profile(
                    &mut send,
                    &WireFrame::PolicyReceipt(receipt),
                    wire_profile,
                )
                .await;
                let _ = send.finish();
                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                return Ok(());
            }
        };

        // Optional leading 0x06 ExporterBindingProof frame establishes a live TLS-exporter
        // L7 session binding (without altering the classic 640 B BLE warm/cold wire format).
        if let WireFrame::ExporterBindingProof(proof) = first_frame {
            let exporter_token = match export_session_binding_token(&conn) {
                Ok(tok) => tok,
                Err(err) => {
                    let receipt = Self::deny_receipt(
                        0,
                        now,
                        DenyReason::InvalidSignature,
                        format!("tls-exporter-error: {err}"),
                    );
                    let _ = write_frame_with_profile(
                        &mut send,
                        &WireFrame::PolicyReceipt(receipt),
                        wire_profile,
                    )
                    .await;
                    let _ = send.finish();
                    let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                    return Ok(());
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
                    let _ = write_frame_with_profile(
                        &mut send,
                        &WireFrame::PolicyReceipt(receipt),
                        wire_profile,
                    )
                    .await;
                    let _ = send.finish();
                    let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                    return Ok(());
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
                                    let _ = write_frame_with_profile(
                                        &mut send,
                                        &WireFrame::PolicyReceipt(receipt),
                                        wire_profile,
                                    )
                                    .await;
                                    let _ = send.finish();
                                    let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                                    return Ok(());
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
                            let _ = write_frame_with_profile(
                                &mut send,
                                &WireFrame::PolicyReceipt(receipt),
                                wire_profile,
                            )
                            .await;
                            let _ = send.finish();
                            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                            return Ok(());
                        }
                    };
                let (mut cached_blobs, present_cids) = {
                    let mut cache = self.ctx.cache.write().expect("cache lock");
                    let mut present_map = BTreeMap::new();
                    let mut present_set = BTreeSet::new();
                    for cid in &required_cids {
                        if let Some(raw) = cache.get(cid) {
                            present_map.insert(*cid, raw.to_vec());
                            present_set.insert(*cid);
                        }
                    }
                    (present_map, present_set)
                };

                let mut session = AuthSessionMachine::new(present_cids);
                let all_cached = required_cids.iter().all(|c| session.cache().contains(c));

                if all_cached {
                    // Warm cache HIT: decode cached artifacts and evaluate immediately.
                    let mut artifacts = Vec::with_capacity(cached_blobs.len());
                    let mut decode_failed: Option<String> = None;
                    for (cid, raw_blob) in &cached_blobs {
                        match CachedArtifact::verify_and_decode(cid, raw_blob) {
                            Ok(art) => artifacts.push(art),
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
                            Ok(bundle) => self.evaluate_bundle_with_binding(
                                &session_binding,
                                &meta,
                                &bundle,
                                &artifacts,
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
                        return Ok(());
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
                            let _ = write_frame_with_profile(
                                &mut send,
                                &WireFrame::PolicyReceipt(receipt),
                                wire_profile,
                            )
                            .await;
                            let _ = send.finish();
                            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                            return Ok(());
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
                                            cached_blobs.insert(*req_cid, raw_blob.clone());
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
                                let _ = write_frame_with_profile(
                                    &mut send,
                                    &WireFrame::PolicyReceipt(receipt),
                                    wire_profile,
                                )
                                .await;
                                let _ = send.finish();
                                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                                return Ok(());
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
                            let _ = write_frame_with_profile(
                                &mut send,
                                &WireFrame::PolicyReceipt(receipt),
                                wire_profile,
                            )
                            .await;
                            let _ = send.finish();
                            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                            return Ok(());
                        }
                    }

                    // Decode verified blobs into `CachedArtifact`s (checking BLAKE3 digest again).
                    let mut artifacts = Vec::with_capacity(cached_blobs.len());
                    let mut decode_failed: Option<String> = None;
                    for (cid, raw_blob) in &cached_blobs {
                        match CachedArtifact::verify_and_decode(cid, raw_blob) {
                            Ok(art) => artifacts.push(art),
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
                            Ok(bundle) => self.evaluate_bundle_with_binding(
                                &session_binding,
                                &meta,
                                &bundle,
                                &artifacts,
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

                    // Commit hydrated blobs to CidCache STRICTLY when AuthSessionMachine AND Cedar Permit!
                    if receipt.decision == DecisionKind::Permit {
                        let out = session.step(AuthSessionEvent::RecvHydrate { provided_blobs });
                        debug_assert_eq!(out, AuthSessionOutput::Receipt { permit: true });
                        debug_assert!(session.is_terminated() && session.is_permitted());
                        if session.is_permitted() {
                            self.commit_permit_effects(permitted_epoch, newly_hydrated);
                        }
                    } else {
                        // Cedar Deny or decode failure: transition to Terminated { permit: false }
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

        let _ =
            write_frame_with_profile(&mut send, &WireFrame::PolicyReceipt(receipt), wire_profile)
                .await;
        let _ = send.finish();

        if channel_binding_mismatch {
            // Allow the rejection receipt frame to flush to the peer before sending
            // QUIC APPLICATION_CLOSE (403, b"channel-binding-mismatch").
            let _ = timeout(Duration::from_millis(50), send.stopped()).await;
            conn.close(
                CHANNEL_BINDING_CLOSE_CODE.into(),
                CHANNEL_BINDING_CLOSE_REASON,
            );
        } else {
            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
        }

        Ok(())
    }
}
