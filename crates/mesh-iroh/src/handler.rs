//! `iroh::protocol::ProtocolHandler` for `DAEMON_AUTH_ALPN`.
//!
//! Enforces:
//! - Strict cryptographic channel binding (`presenter_pubkey == conn.remote_id().as_bytes()`);
//!   mismatch fails closed, emits a rejection receipt, and closes with `403` +
//!   `b"channel-binding-mismatch"`.
//! - Bounded reads (`MAX_FRAME_BYTES = 2048` enforced before CBOR decode).
//! - True 1-RTT cache-miss hydration (`0x01` -> `0x03 NeedCidResponse` -> `0x05 HydrateAndRetry`
//!   on the SAME bidirectional QUIC stream) with `blake3::hash(raw_blob) == requested_cid`
//!   verification and zero cache poisoning on any crypto or Cedar failure.
//! - Synchronous execution of unmodified `sim-core` + `sim-policy` under short locks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, DecisionKind, DenyReason, IntentRequest, KeyRegistry,
    NodeState, PolicyReceipt,
};
use sim_policy::{CedarPolicyReceipt, PolicyEngine};
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::cache::{CachedArtifact, CidCache, build_warm_cache_artifacts};
use crate::wire::{
    InvokeMeta, NeedCidResponse, PolicyReceiptFrame, WireFrame, read_frame, write_frame,
};
use crate::witness::Clock;

/// Application close error code used when presenter Ed25519 key does not match QUIC `remote_id`.
pub const CHANNEL_BINDING_CLOSE_CODE: u32 = 403;

/// Application close reason bytes for channel-binding mismatch.
pub const CHANNEL_BINDING_CLOSE_REASON: &[u8] = b"channel-binding-mismatch";

/// Shared node state accessed by `DaemonAuthHandler` and `GossipHandle`.
#[derive(Debug, Clone)]
pub struct SharedDaemonContext {
    pub state: Arc<RwLock<NodeState>>,
    pub registry: Arc<RwLock<KeyRegistry>>,
    pub cache: Arc<RwLock<CidCache>>,
    pub policy_engine: Arc<PolicyEngine>,
    pub clock: Arc<dyn Clock>,
    pub permitted_epochs: Arc<RwLock<BTreeSet<Cid>>>,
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

    /// Evaluate a decoded `CapabilityBundle` through channel binding, unmodified `sim-core`,
    /// and unmodified `sim-policy` synchronously under short locks.
    ///
    /// Returns `(PolicyReceiptFrame, is_channel_binding_mismatch, permitted_epoch_cid)`.
    fn evaluate_bundle_sync(
        &self,
        remote_id: EndpointId,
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

        // Strict cryptographic channel binding:
        // The leaf delegation audience (presenter DID) MUST map to an Ed25519 verifying key
        // whose 32 bytes equal `conn.remote_id().as_bytes()`.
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
        let presenter_key_matches = base_registry
            .get(invoker)
            .is_some_and(|vk| vk.as_bytes() == remote_id.as_bytes());
        if !presenter_key_matches {
            warn!(
                invoker,
                remote = %remote_id.fmt_short(),
                "channel-binding-mismatch: presenter Ed25519 key does not match QUIC remote_id"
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

        // Verify all Ed25519 signatures and domain-separated BLAKE3 CIDs via unmodified sim-core.
        let (sym_chain, sym_witnesses, oracle) = bundle.verify_to_symbolic(&effective_registry);
        let required_scope = meta
            .required_scope
            .clone()
            .unwrap_or_else(|| leaf.body.scope.clone());

        let intent = IntentRequest {
            request_id: meta.request_id,
            invoker,
            tier: meta.tier,
            required_scope,
            now,
            chain: sym_chain,
            witnesses: sym_witnesses,
            causal_anchor: bundle.history_merkle_root.map(|c| c.to_hash53()),
            biometric_recent: meta.biometric_recent,
            policy_forbid_flag: meta.policy_forbid_flag,
        };

        // Snapshot NodeState under a short read lock, then run unmodified sim-policy Cedar engine.
        let state_snapshot = match self.ctx.state.read() {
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
    /// Called strictly AFTER full `sim-core` crypto verification AND Cedar `Permit`.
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
        let (mut send, mut recv) = conn.accept_bi().await?;
        let now = self.ctx.clock.now_unix_secs();

        let (first_frame, _bytes_read) = match read_frame(&mut recv).await {
            Ok(f) => f,
            Err(err) => {
                debug!(error = %err, remote = %remote_id.fmt_short(), "rejected malformed or oversize initial frame");
                let receipt = Self::deny_receipt(
                    0,
                    now,
                    DenyReason::EmptyOrMalformedChain,
                    format!("wire-read-error: {err}"),
                );
                let _ = write_frame(&mut send, &WireFrame::PolicyReceipt(receipt)).await;
                let _ = send.finish();
                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                return Ok(());
            }
        };

        let (receipt, channel_binding_mismatch) = match first_frame {
            WireFrame::ColdBundle { meta, bundle_bytes } => {
                match CapabilityBundle::decode_dag_cbor(&bundle_bytes) {
                    Ok(bundle) => {
                        let (receipt, mismatch, permitted_epoch) =
                            self.evaluate_bundle_sync(remote_id, &meta, &bundle, &[]);
                        if receipt.decision == DecisionKind::Permit {
                            // On Cold Permit, deterministically compute canonical warm-cache blobs
                            // from trusted KeyRegistry so subsequent 452 B Warm calls hit cache.
                            let blobs_to_warm = self
                                .ctx
                                .registry
                                .read()
                                .ok()
                                .and_then(|reg| build_warm_cache_artifacts(&bundle, &reg).ok())
                                .map(|art| art.blobs.into_iter().collect::<Vec<_>>())
                                .unwrap_or_default();
                            self.commit_permit_effects(permitted_epoch, blobs_to_warm);
                        }
                        (receipt, mismatch)
                    }
                    Err(err) => (
                        Self::deny_receipt(
                            meta.request_id,
                            now,
                            DenyReason::EmptyOrMalformedChain,
                            format!("cold-cbor-decode-error: {err}"),
                        ),
                        false,
                    ),
                }
            }

            WireFrame::WarmBundle {
                meta,
                compact_bundle_bytes,
            } => {
                let compact = match CompactCborBundle::decode_compact_cbor(&compact_bundle_bytes) {
                    Ok(c) => c,
                    Err(err) => {
                        let receipt = Self::deny_receipt(
                            meta.request_id,
                            now,
                            DenyReason::EmptyOrMalformedChain,
                            format!("warm-cbor-decode-error: {err}"),
                        );
                        let _ = write_frame(&mut send, &WireFrame::PolicyReceipt(receipt)).await;
                        let _ = send.finish();
                        let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                        return Ok(());
                    }
                };

                let required_cids = Self::collect_required_cids(&compact);
                let (mut cached_blobs, missing_cids) = {
                    let mut cache = self.ctx.cache.write().expect("cache lock");
                    let mut present = BTreeMap::new();
                    let mut missing = Vec::new();
                    for cid in &required_cids {
                        if let Some(raw) = cache.get(cid) {
                            present.insert(*cid, raw.to_vec());
                        } else {
                            missing.push(*cid);
                        }
                    }
                    (present, missing)
                };

                let mut newly_hydrated: Vec<([u8; 32], Vec<u8>)> = Vec::new();
                let mut active_meta = meta;
                let mut active_compact = compact;

                if !missing_cids.is_empty() {
                    // 1-RTT cache-miss recovery on the SAME bidirectional QUIC stream.
                    let need_frame = WireFrame::NeedCidResponse(NeedCidResponse {
                        missing_cids: missing_cids.clone(),
                    });
                    if let Err(err) = write_frame(&mut send, &need_frame).await {
                        debug!(error = %err, "failed to write NeedCidResponse");
                        return Ok(());
                    }

                    let follow_up = match read_frame(&mut recv).await {
                        Ok((frame, _)) => frame,
                        Err(err) => {
                            // Fail closed on stream close / oversize / malformed retry.
                            debug!(error = %err, "peer failed to hydrate missing CIDs");
                            let receipt = Self::deny_receipt(
                                active_meta.request_id,
                                now,
                                DenyReason::EmptyOrMalformedChain,
                                format!("hydration-read-failed: {err}"),
                            );
                            let _ =
                                write_frame(&mut send, &WireFrame::PolicyReceipt(receipt)).await;
                            let _ = send.finish();
                            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                            return Ok(());
                        }
                    };

                    match follow_up {
                        WireFrame::HydrateAndRetry(hydrate) => {
                            // Verify EVERY requested CID is present and matches
                            // `blake3::hash(raw_blob) == requested_cid` BEFORE CBOR decode!
                            let mut digest_err: Option<String> = None;
                            for req_cid in &missing_cids {
                                match hydrate.blobs.get(req_cid) {
                                    Some(raw_blob) => {
                                        if !CidCache::verify_digest(req_cid, raw_blob) {
                                            digest_err =
                                                Some("hydration-blake3-digest-mismatch".to_owned());
                                            break;
                                        }
                                        cached_blobs.insert(*req_cid, raw_blob.clone());
                                        newly_hydrated.push((*req_cid, raw_blob.clone()));
                                    }
                                    None => {
                                        digest_err =
                                            Some("hydration-missing-requested-cid".to_owned());
                                        break;
                                    }
                                }
                            }

                            if let Some(reason_msg) = digest_err {
                                // Fail closed with ZERO cache writes!
                                let receipt = Self::deny_receipt(
                                    hydrate.meta.request_id,
                                    now,
                                    DenyReason::InvalidSignature,
                                    reason_msg,
                                );
                                let _ = write_frame(&mut send, &WireFrame::PolicyReceipt(receipt))
                                    .await;
                                let _ = send.finish();
                                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                                return Ok(());
                            }

                            if hydrate.compact_bundle_bytes != compact_bundle_bytes
                                || hydrate.meta != active_meta
                            {
                                // Fail closed on mid-hydration bundle or metadata swap with ZERO cache writes!
                                let receipt = Self::deny_receipt(
                                    active_meta.request_id,
                                    now,
                                    DenyReason::InvalidSignature,
                                    "hydration-bundle-mismatch",
                                );
                                let _ = write_frame(&mut send, &WireFrame::PolicyReceipt(receipt))
                                    .await;
                                let _ = send.finish();
                                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                                return Ok(());
                            }

                            match CompactCborBundle::decode_compact_cbor(
                                &hydrate.compact_bundle_bytes,
                            ) {
                                Ok(retry_compact) => {
                                    active_meta = hydrate.meta;
                                    active_compact = retry_compact;
                                }
                                Err(err) => {
                                    let receipt = Self::deny_receipt(
                                        hydrate.meta.request_id,
                                        now,
                                        DenyReason::EmptyOrMalformedChain,
                                        format!("hydrate-compact-decode-error: {err}"),
                                    );
                                    let _ =
                                        write_frame(&mut send, &WireFrame::PolicyReceipt(receipt))
                                            .await;
                                    let _ = send.finish();
                                    let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                                    return Ok(());
                                }
                            }
                        }
                        _ => {
                            let receipt = Self::deny_receipt(
                                active_meta.request_id,
                                now,
                                DenyReason::EmptyOrMalformedChain,
                                "unexpected-frame-during-hydration",
                            );
                            let _ =
                                write_frame(&mut send, &WireFrame::PolicyReceipt(receipt)).await;
                            let _ = send.finish();
                            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                            return Ok(());
                        }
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

                if let Some(err_msg) = decode_failed {
                    (
                        Self::deny_receipt(
                            active_meta.request_id,
                            now,
                            DenyReason::InvalidSignature,
                            err_msg,
                        ),
                        false,
                    )
                } else {
                    match active_compact.to_capability_bundle() {
                        Ok(bundle) => {
                            let (receipt, mismatch, permitted_epoch) = self.evaluate_bundle_sync(
                                remote_id,
                                &active_meta,
                                &bundle,
                                &artifacts,
                            );
                            // Insert hydrated blobs into CidCache STRICTLY on Cedar Permit!
                            if receipt.decision == DecisionKind::Permit {
                                self.commit_permit_effects(permitted_epoch, newly_hydrated);
                            }
                            (receipt, mismatch)
                        }
                        Err(err) => (
                            Self::deny_receipt(
                                active_meta.request_id,
                                now,
                                DenyReason::EmptyOrMalformedChain,
                                format!("compact-expand-error: {err}"),
                            ),
                            false,
                        ),
                    }
                }
            }

            other => (
                Self::deny_receipt(
                    0,
                    now,
                    DenyReason::EmptyOrMalformedChain,
                    format!("unexpected-initial-tag-0x{:02x}", other.tag()),
                ),
                false,
            ),
        };

        let _ = write_frame(&mut send, &WireFrame::PolicyReceipt(receipt)).await;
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
