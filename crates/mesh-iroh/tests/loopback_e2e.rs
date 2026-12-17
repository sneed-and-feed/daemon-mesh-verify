//! Live offline-first loopback E2E tests for `mesh-iroh` (v0.0.4).
//!
//! All 12 tests run strictly on `127.0.0.1:0` with `presets::Minimal` + `RelayMode::Disabled`,
//! `MemoryLookup`, virtual clocks, verified owner-root `RootTrustManifest`s, signed
//! challenge-bound `UserPresenceAttestation`s, 2-step timed nonce-echo distance-bounding on
//! `DAEMON_WITNESS_ALPN`, and fixed-size 256 B authenticated encrypted gossip envelopes.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::ConnectionError;
use mesh_iroh::cache::build_warm_cache_artifacts;
use mesh_iroh::enrollment::{DeviceRole, RootTrustManifest, VerifiedTrustManifest};
use mesh_iroh::gossip::{
    BLINDED_GOSSIP_WIRE_BYTES, BlindedGossipEnvelope, GossipDelta, SignedFaultEvidence,
};
use mesh_iroh::handler::{CHANNEL_BINDING_CLOSE_CODE, CHANNEL_BINDING_CLOSE_REASON};
use mesh_iroh::rotation::{KeyRotationRecord, RotationError};
use mesh_iroh::transport::TransportMode;
use mesh_iroh::wire::{InvokeMeta, compute_intent_challenge_cid};
use mesh_iroh::witness::{
    LoopbackWitnessProvider, QuicWitnessProvider, RangingSensor, StaticRangingSensor, VirtualClock,
    WitnessChallenge, WitnessError, WitnessProvider, WitnessResponse,
};
use mesh_iroh::{DaemonNode, DaemonNodeConfig};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, DOMAIN_EPOCH, DaemonKeypair, DecisionKind,
    DelegationBody, DenyReason, Did, EpochHeader, KeyRegistry, ListOracle, NodeState,
    RevocationBody, ScopeEntry, Sig, SignedDelegation, SignedRevocation,
    SignedUserPresenceAttestation, SignedWitnessReceipt, Tier, Timestamp, UserPresenceBody,
    blake3_cid, detect_equivocation, epoch_payload_hash,
};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const ROOT_DID: Did = 1;
const DELEGATE_DID: Did = 2;
const PRESENTER_DID: Did = 3;
const RESPONDER_DID: Did = 4;
const MONITOR_DID: Did = 5;
const OTHER_PEER_DID: Did = 6;
const WITNESS_1_DID: Did = 1001;
const WITNESS_2_DID: Did = 1002;
const AUTHENTICATOR_DID: Did = 2001;
const NOW_TS: u64 = 1_000_000;
const ROOT_TOPIC_TAG: &[u8] = b"did:daemon-mesh:root:1";

fn deterministic_seed(did: Did, salt: u8) -> [u8; 32] {
    let mut input = [0u8; 9];
    input[..8].copy_from_slice(&did.to_le_bytes());
    input[8] = salt;
    *blake3::hash(&input).as_bytes()
}

struct TestFixture {
    kp_root: DaemonKeypair,
    kp_delegate: DaemonKeypair,
    kp_presenter: DaemonKeypair,
    kp_responder: DaemonKeypair,
    kp_monitor: DaemonKeypair,
    kp_other_peer: DaemonKeypair,
    kp_w1: DaemonKeypair,
    kp_w2: DaemonKeypair,
    kp_auth: DaemonKeypair,
    seed_root: [u8; 32],
    seed_presenter: [u8; 32],
    seed_responder: [u8; 32],
    seed_monitor: [u8; 32],
    seed_other_peer: [u8; 32],
    seed_w1: [u8; 32],
    seed_w2: [u8; 32],
    seed_auth: [u8; 32],
    manifest: VerifiedTrustManifest,
    registry: KeyRegistry,
    epoch_cid: Cid,
    genesis_epoch: EpochHeader,
    d1: SignedDelegation,
    d2: SignedDelegation,
    witnesses: Vec<SignedWitnessReceipt>,
    issuer_card_cid: Option<Cid>,
    witness_set_cid: Option<Cid>,
    local_blobs: BTreeMap<[u8; 32], Vec<u8>>,
    base_state: NodeState,
}

impl TestFixture {
    fn new(salt: u8) -> Self {
        let seed_root = deterministic_seed(ROOT_DID, salt);
        let seed_delegate = deterministic_seed(DELEGATE_DID, salt);
        let seed_presenter = deterministic_seed(PRESENTER_DID, salt);
        let seed_responder = deterministic_seed(RESPONDER_DID, salt);
        let seed_monitor = deterministic_seed(MONITOR_DID, salt);
        let seed_other_peer = deterministic_seed(OTHER_PEER_DID, salt);
        let seed_w1 = deterministic_seed(WITNESS_1_DID, salt);
        let seed_w2 = deterministic_seed(WITNESS_2_DID, salt);
        let seed_auth = deterministic_seed(AUTHENTICATOR_DID, salt);

        let kp_root = DaemonKeypair::from_seed(ROOT_DID, seed_root);
        let kp_delegate = DaemonKeypair::from_seed(DELEGATE_DID, seed_delegate);
        let kp_presenter = DaemonKeypair::from_seed(PRESENTER_DID, seed_presenter);
        let kp_responder = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);
        let kp_monitor = DaemonKeypair::from_seed(MONITOR_DID, seed_monitor);
        let kp_other_peer = DaemonKeypair::from_seed(OTHER_PEER_DID, seed_other_peer);
        let kp_w1 = DaemonKeypair::from_seed(WITNESS_1_DID, seed_w1);
        let kp_w2 = DaemonKeypair::from_seed(WITNESS_2_DID, seed_w2);
        let kp_auth = DaemonKeypair::from_seed(AUTHENTICATOR_DID, seed_auth);

        // Explicit owner-root enrollment ceremony producing a verified RootTrustManifest.
        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, ROOT_TOPIC_TAG, &[salt]);
        let mut raw_manifest =
            RootTrustManifest::new(&kp_root, ROOT_TOPIC_TAG.to_vec(), gossip_key);
        raw_manifest
            .enroll(
                &kp_root,
                DELEGATE_DID,
                kp_delegate.public_key_bytes(),
                [DeviceRole::Presenter],
                NOW_TS - 500,
            )
            .expect("enroll delegate");
        raw_manifest
            .enroll(
                &kp_root,
                PRESENTER_DID,
                kp_presenter.public_key_bytes(),
                [DeviceRole::Presenter],
                NOW_TS - 500,
            )
            .expect("enroll presenter");
        raw_manifest
            .enroll(
                &kp_root,
                RESPONDER_DID,
                kp_responder.public_key_bytes(),
                [DeviceRole::Actuator],
                NOW_TS - 500,
            )
            .expect("enroll responder");
        raw_manifest
            .enroll(
                &kp_root,
                MONITOR_DID,
                kp_monitor.public_key_bytes(),
                [DeviceRole::Actuator],
                NOW_TS - 500,
            )
            .expect("enroll monitor");
        raw_manifest
            .enroll(
                &kp_root,
                OTHER_PEER_DID,
                kp_other_peer.public_key_bytes(),
                [DeviceRole::Presenter],
                NOW_TS - 500,
            )
            .expect("enroll other peer");
        raw_manifest
            .enroll(
                &kp_root,
                WITNESS_1_DID,
                kp_w1.public_key_bytes(),
                [DeviceRole::ProximityWitness],
                NOW_TS - 500,
            )
            .expect("enroll w1");
        raw_manifest
            .enroll(
                &kp_root,
                WITNESS_2_DID,
                kp_w2.public_key_bytes(),
                [DeviceRole::ProximityWitness],
                NOW_TS - 500,
            )
            .expect("enroll w2");
        raw_manifest
            .enroll(
                &kp_root,
                AUTHENTICATOR_DID,
                kp_auth.public_key_bytes(),
                [DeviceRole::UserPresenceAuthenticator],
                NOW_TS - 500,
            )
            .expect("enroll authenticator");

        let manifest = raw_manifest.verify().expect("verify owner-root manifest");
        let registry = manifest.build_key_registry();

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"mesh-iroh-genesis-epoch-v1");
        let mut genesis_epoch = EpochHeader {
            author: ROOT_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 10,
            root_hash: epoch_cid.to_hash53(),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: 0,
                tag: 1,
            },
        };
        genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

        let d1 = SignedDelegation::sign(
            &kp_root,
            DelegationBody {
                issuer: ROOT_DID,
                audience: DELEGATE_DID,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0xFF,
                }],
                not_before: NOW_TS - 3_600,
                expiry: NOW_TS + 86_400,
                parent_cid: None,
            },
        )
        .expect("sign d1");

        let d2 = SignedDelegation::sign(
            &kp_delegate,
            DelegationBody {
                issuer: DELEGATE_DID,
                audience: PRESENTER_DID,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0x7F,
                }],
                not_before: NOW_TS - 3_599,
                expiry: NOW_TS + 86_399,
                parent_cid: Some(d1.cid),
            },
        )
        .expect("sign d2");

        let mut witness_provider = LoopbackWitnessProvider::new();
        witness_provider.add_witness(kp_w1.clone(), 110);
        witness_provider.add_witness(kp_w2.clone(), 125);
        let witnesses = witness_provider
            .collect_witnesses(PRESENTER_DID, epoch_cid, NOW_TS - 2)
            .expect("collect witnesses");

        let base_bundle = CapabilityBundle {
            chain: vec![d1.clone(), d2.clone()],
            witnesses: witnesses.clone(),
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let warm_artifacts =
            build_warm_cache_artifacts(&base_bundle, &registry).expect("build warm artifacts");

        // Leave trusted_witnesses and trusted_authenticators empty so DaemonNode::spawn
        // proves they are populated exclusively from VerifiedTrustManifest.
        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch.clone()],
            equivocators: vec![],
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: 0,
            active_successor_commitment: 1,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: vec![],
        };

        Self {
            kp_root,
            kp_delegate,
            kp_presenter,
            kp_responder,
            kp_monitor,
            kp_other_peer,
            kp_w1,
            kp_w2,
            kp_auth,
            seed_root,
            seed_presenter,
            seed_responder,
            seed_monitor,
            seed_other_peer,
            seed_w1,
            seed_w2,
            seed_auth,
            manifest,
            registry,
            epoch_cid,
            genesis_epoch,
            d1,
            d2,
            witnesses,
            issuer_card_cid: warm_artifacts.issuer_card_cid,
            witness_set_cid: warm_artifacts.witness_set_cid,
            local_blobs: warm_artifacts.blobs,
            base_state,
        }
    }

    fn meta(request_id: u64) -> InvokeMeta {
        InvokeMeta {
            request_id,
            target_resource_id: 1,
            tier: Tier::High,
            policy_forbid_flag: false,
            required_scope: None,
        }
    }

    fn challenge_cid_for(&self, meta: &InvokeMeta) -> Cid {
        let scope = meta
            .required_scope
            .as_deref()
            .unwrap_or(&self.d2.body.scope);
        compute_intent_challenge_cid(
            meta.request_id,
            meta.target_resource_id,
            PRESENTER_DID,
            meta.tier,
            scope,
            Some(self.epoch_cid),
        )
        .expect("compute intent challenge cid")
    }

    fn sign_presence(
        &self,
        meta: &InvokeMeta,
        signer: &DaemonKeypair,
        attested_at: Timestamp,
        user_verified: bool,
    ) -> SignedUserPresenceAttestation {
        let challenge_cid = self.challenge_cid_for(meta);
        SignedUserPresenceAttestation::sign(
            signer,
            UserPresenceBody {
                authenticator: signer.did(),
                subject: PRESENTER_DID,
                challenge_cid,
                attested_at,
                user_verified,
            },
        )
        .expect("sign presence attestation")
    }

    fn bundle_for(&self, meta: &InvokeMeta) -> CapabilityBundle {
        let presence = if meta.tier == Tier::High {
            Some(self.sign_presence(meta, &self.kp_auth, NOW_TS - 1, true))
        } else {
            None
        };
        CapabilityBundle {
            chain: vec![self.d1.clone(), self.d2.clone()],
            witnesses: self.witnesses.clone(),
            history_merkle_root: Some(self.epoch_cid),
            presence,
        }
    }

    fn compact_for(&self, meta: &InvokeMeta) -> CompactCborBundle {
        let bundle = self.bundle_for(meta);
        CompactCborBundle::from_capability_bundle(
            &bundle,
            self.issuer_card_cid,
            self.witness_set_cid,
        )
    }

    async fn spawn_loopback_node(
        &self,
        did: Did,
        seed: [u8; 32],
        lookup: MemoryLookup,
        bootstrap: Vec<iroh::EndpointId>,
    ) -> DaemonNode {
        self.spawn_loopback_node_full(
            did,
            seed,
            lookup,
            bootstrap,
            Arc::new(VirtualClock::new(NOW_TS)),
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_loopback_node_full(
        &self,
        did: Did,
        seed: [u8; 32],
        lookup: MemoryLookup,
        bootstrap: Vec<iroh::EndpointId>,
        clock: Arc<VirtualClock>,
        ranging_sensor: Option<Arc<dyn RangingSensor>>,
        max_bound_rtt_ns: Option<u64>,
    ) -> DaemonNode {
        DaemonNode::spawn(DaemonNodeConfig {
            did,
            secret_seed: seed,
            trust_manifest: self.manifest.clone(),
            initial_state: self.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup),
            transport_hook: None,
            clock,
            gossip_bootstrap: bootstrap,
            policy_engine: None,
            ranging_sensor,
            max_bound_rtt_ns,
        })
        .await
        .expect("spawn loopback DaemonNode")
    }
}

async fn wait_for_neighbor_up(node: &DaemonNode) {
    let mut rx = node.gossip().subscribe_state_version();
    timeout(Duration::from_secs(5), async {
        loop {
            if node.gossip().metrics().neighbor_up_events >= 1 {
                break;
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for gossip neighbor_up");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cold_944b_warms_cache_then_warm_452b_permits() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(1);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        let presenter = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;

        lookup.add_endpoint_info(responder.endpoint_addr());
        lookup.add_endpoint_info(presenter.endpoint_addr());

        assert_eq!(responder.cid_cache_len(), 0);
        // Verify trust manifest bootstrapped both witness and authenticator sets.
        let snap = responder.state_snapshot();
        assert_eq!(snap.trusted_witnesses, vec![WITNESS_1_DID, WITNESS_2_DID]);
        assert_eq!(snap.trusted_authenticators, vec![AUTHENTICATOR_DID]);

        // 1) Cold Tier::High with signed UserPresenceAttestation warms CidCache.
        let meta_cold = TestFixture::meta(1);
        let bundle_cold = fx.bundle_for(&meta_cold);
        let cold_out = presenter
            .invoke_cold(responder.endpoint_id(), meta_cold, &bundle_cold)
            .await
            .expect("cold invoke");
        println!(
            "[loopback_e2e] cold_with_presence_wire_bytes={} B (payload={} B)",
            cold_out.initial_wire_bytes,
            bundle_cold.encode_dag_cbor().expect("cbor").len()
        );
        assert!(
            cold_out.initial_wire_bytes <= 1250,
            "cold frame with presence exceeded 1250 B: {} B",
            cold_out.initial_wire_bytes
        );
        assert_eq!(cold_out.receipt.decision, DecisionKind::Permit);
        assert_eq!(cold_out.receipt.deny_reason, None);
        assert!(cold_out.hydrated_cids.is_empty());
        assert_eq!(
            responder.cid_cache_len(),
            2,
            "cold Permit must warm CidCache with issuer_card + witness_set"
        );

        // 2) Warm Tier::High WITH signed UserPresenceAttestation (0-RTT cache hit).
        let meta_warm_high = TestFixture::meta(2);
        let compact_high = fx.compact_for(&meta_warm_high);
        let warm_high = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_warm_high,
                &compact_high,
                &fx.local_blobs,
            )
            .await
            .expect("warm Tier::High invoke");
        println!(
            "[loopback_e2e] warm_with_presence_wire_bytes={} B (payload={} B)",
            warm_high.initial_wire_bytes,
            compact_high.encode_compact_cbor().expect("compact").len()
        );
        assert!(
            warm_high.initial_wire_bytes <= 600,
            "warm frame with presence exceeded 600 B: {} B",
            warm_high.initial_wire_bytes
        );
        assert_eq!(warm_high.receipt.decision, DecisionKind::Permit);
        assert_eq!(warm_high.receipt.deny_reason, None);
        assert!(
            warm_high.hydrated_cids.is_empty(),
            "warm call after cold warm-up must hit CidCache with zero hydration RTTs"
        );

        // 3) Warm Tier::Medium WITHOUT presence stays exact 452 B compact payload (458 B total wire frame).
        let meta_warm_med = InvokeMeta {
            request_id: 3,
            target_resource_id: 1,
            tier: Tier::Medium,
            policy_forbid_flag: false,
            required_scope: None,
        };
        let compact_med = fx.compact_for(&meta_warm_med);
        let warm_med = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_warm_med,
                &compact_med,
                &fx.local_blobs,
            )
            .await
            .expect("warm Tier::Medium invoke");
        let compact_med_payload = compact_med
            .encode_compact_cbor()
            .expect("compact med")
            .len();
        println!(
            "[loopback_e2e] warm_without_presence_wire_bytes={} B (payload={} B)",
            warm_med.initial_wire_bytes, compact_med_payload
        );
        assert_eq!(compact_med_payload, 452);
        assert!(
            warm_med.initial_wire_bytes <= 480,
            "warm frame without presence exceeded 480 B: {} B",
            warm_med.initial_wire_bytes
        );
        assert_eq!(warm_med.receipt.decision, DecisionKind::Permit);
        assert!(warm_med.hydrated_cids.is_empty());

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cache_miss_triggers_1rtt_need_cid_hydration() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(2);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        let presenter = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        assert_eq!(responder.cid_cache_len(), 0);

        // Direct Warm invocation against empty cache triggers 1-RTT 0x03 -> 0x05 blobs-only on SAME bi-stream.
        let meta_10 = TestFixture::meta(10);
        let compact_10 = fx.compact_for(&meta_10);
        let out = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_10,
                &compact_10,
                &fx.local_blobs,
            )
            .await
            .expect("warm invoke with 1-RTT hydration");
        let hydrate_bytes = out
            .hydration_wire_bytes
            .expect("expected 0x05 HydrateBlobs frame on cache miss");
        println!(
            "[loopback_e2e] warm_0x01_with_presence_bytes={} B, hydrate_0x05_blobs_only_bytes={} B",
            out.initial_wire_bytes, hydrate_bytes
        );
        assert!(out.initial_wire_bytes <= 600);
        assert!(
            hydrate_bytes < out.initial_wire_bytes,
            "blobs-only 0x05 frame ({hydrate_bytes} B) must omit the ~{} B duplicate warm bundle",
            out.initial_wire_bytes
        );
        assert!(
            hydrate_bytes <= 250,
            "blobs-only 0x05 frame unexpectedly large: {hydrate_bytes} B"
        );
        assert_eq!(
            out.hydrated_cids.len(),
            2,
            "expected 2 hydrated CIDs (issuer_card + witness_set)"
        );
        assert_eq!(out.receipt.decision, DecisionKind::Permit);
        assert_eq!(out.receipt.deny_reason, None);
        assert_eq!(responder.cid_cache_len(), 2);

        // Second Warm invocation must be a pure 0-RTT cache hit.
        let meta_11 = TestFixture::meta(11);
        let compact_11 = fx.compact_for(&meta_11);
        let hit = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_11,
                &compact_11,
                &fx.local_blobs,
            )
            .await
            .expect("warm cache hit");
        assert!(hit.hydrated_cids.is_empty());
        assert_eq!(hit.hydration_wire_bytes, None);
        assert_eq!(hit.receipt.decision, DecisionKind::Permit);

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tampered_hydration_cid_rejected_and_not_cached() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(3);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        let presenter = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        assert_eq!(responder.cid_cache_len(), 0);

        // 1) Flip 1 byte in one hydrated blob -> BLAKE3 digest mismatch -> Deny + 0 cache writes.
        let meta_20 = TestFixture::meta(20);
        let compact_20 = fx.compact_for(&meta_20);
        let tampered_out = presenter
            .invoke_warm_with_hydrator(responder.endpoint_id(), meta_20, &compact_20, |missing| {
                let mut out = Vec::with_capacity(missing.len());
                for (idx, cid) in missing.iter().enumerate() {
                    let mut raw = fx.local_blobs.get(cid).expect("blob").clone();
                    if idx == 0 {
                        raw[0] ^= 0xFF;
                    }
                    out.push(raw);
                }
                out
            })
            .await
            .expect("tampered hydration invoke");

        let tampered_hydrate_bytes = tampered_out
            .hydration_wire_bytes
            .expect("expected 0x05 HydrateBlobs frame");
        assert!(tampered_hydrate_bytes < tampered_out.initial_wire_bytes);
        assert_eq!(tampered_out.hydrated_cids.len(), 2);
        assert_eq!(tampered_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            tampered_out.receipt.deny_reason,
            Some(DenyReason::InvalidSignature)
        );
        assert_eq!(
            responder.cid_cache_len(),
            0,
            "tampered hydration blob MUST NOT poison CidCache"
        );

        // 2) Even with valid BLAKE3 digests, Cedar Deny MUST NOT populate CidCache.
        let mut forbid_meta = TestFixture::meta(21);
        forbid_meta.policy_forbid_flag = true;
        let compact_21 = fx.compact_for(&forbid_meta);
        let deny_out = presenter
            .invoke_warm(
                responder.endpoint_id(),
                forbid_meta,
                &compact_21,
                &fx.local_blobs,
            )
            .await
            .expect("policy forbid invoke");
        assert_eq!(deny_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(deny_out.receipt.deny_reason, Some(DenyReason::PolicyForbid));
        assert_eq!(
            responder.cid_cache_len(),
            0,
            "Cedar Deny MUST NOT populate CidCache"
        );

        // 3) Unenrolled peer attempting self-asserted IssuerCard hydration for an unknown DID
        //    on Tier::Low MUST be rejected and MUST NOT poison CidCache.
        let unenrolled_did: Did = 9999;
        let unenrolled_seed = deterministic_seed(unenrolled_did, 33);
        let kp_unenrolled = DaemonKeypair::from_seed(unenrolled_did, unenrolled_seed);
        let mut unenrolled_reg = KeyRegistry::new();
        unenrolled_reg.register_keypair(&kp_unenrolled);

        let unenrolled_gossip_key = RootTrustManifest::derive_mesh_gossip_key(
            unenrolled_did,
            b"did:daemon-mesh:separate-root:9999",
            b"separate",
        );
        let unenrolled_manifest = RootTrustManifest::new(
            &kp_unenrolled,
            b"did:daemon-mesh:separate-root:9999".to_vec(),
            unenrolled_gossip_key,
        )
        .verify()
        .expect("verify separate manifest");

        let unenrolled_del = SignedDelegation::sign(
            &kp_unenrolled,
            DelegationBody {
                issuer: unenrolled_did,
                audience: unenrolled_did,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: 0x01,
                }],
                not_before: NOW_TS - 10,
                expiry: NOW_TS + 600,
                parent_cid: None,
            },
        )
        .expect("sign unenrolled delegation");
        let unenrolled_bundle = CapabilityBundle {
            chain: vec![unenrolled_del],
            witnesses: vec![],
            history_merkle_root: None,
            presence: None,
        };
        let unenrolled_warm = build_warm_cache_artifacts(&unenrolled_bundle, &unenrolled_reg)
            .expect("unenrolled warm artifacts");
        let unenrolled_compact = CompactCborBundle::from_capability_bundle(
            &unenrolled_bundle,
            unenrolled_warm.issuer_card_cid,
            unenrolled_warm.witness_set_cid,
        );
        let unenrolled_node = DaemonNode::spawn(DaemonNodeConfig {
            did: unenrolled_did,
            secret_seed: unenrolled_seed,
            trust_manifest: unenrolled_manifest,
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
        })
        .await
        .expect("spawn unenrolled node");

        let unenrolled_meta = InvokeMeta {
            request_id: 22,
            target_resource_id: 1,
            tier: Tier::Low,
            policy_forbid_flag: false,
            required_scope: None,
        };
        let unenrolled_out = unenrolled_node
            .invoke_warm(
                responder.endpoint_id(),
                unenrolled_meta,
                &unenrolled_compact,
                &unenrolled_warm.blobs,
            )
            .await
            .expect("unenrolled invoke");
        assert_eq!(unenrolled_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            unenrolled_out.receipt.deny_reason,
            Some(DenyReason::InvalidSignature)
        );
        assert_eq!(
            responder.cid_cache_len(),
            0,
            "unauthenticated DID self-hydration MUST NOT poison CidCache"
        );
        unenrolled_node
            .shutdown()
            .await
            .expect("shutdown unenrolled");

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_channel_binding_rejects_mismatched_presenter_key() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(4);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        // Connect with OTHER_PEER_DID's Ed25519 key while presenting PRESENTER_DID's valid chain.
        let other_peer = fx
            .spawn_loopback_node(OTHER_PEER_DID, fx.seed_other_peer, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        assert_ne!(
            other_peer.keypair().public_key_bytes(),
            fx.kp_presenter.public_key_bytes()
        );

        let meta_30 = TestFixture::meta(30);
        let bundle_30 = fx.bundle_for(&meta_30);
        let out = other_peer
            .invoke_cold(responder.endpoint_id(), meta_30, &bundle_30)
            .await
            .expect("other peer invoke");

        assert_eq!(out.receipt.decision, DecisionKind::Deny);
        assert_eq!(out.receipt.deny_reason, Some(DenyReason::InvalidSignature));
        assert!(
            out.receipt
                .cedar_receipt
                .diagnostics
                .iter()
                .any(|d| d == "channel-binding-mismatch")
        );
        match out.connection_close {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, CHANNEL_BINDING_CLOSE_CODE.into());
                assert_eq!(close.reason.as_ref(), CHANNEL_BINDING_CLOSE_REASON);
            }
            other => {
                panic!("expected ApplicationClosed(403, channel-binding-mismatch), got {other:?}")
            }
        }
        assert_eq!(responder.cid_cache_len(), 0);

        other_peer.shutdown().await.expect("shutdown other peer");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_gossip_crdt_revocation_propagates_and_blocks_warm_bundle() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(5);
        let lookup = MemoryLookup::new();

        // 3-node loopback mesh: responder (verifier), presenter, revoker (root authority).
        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        let presenter = fx
            .spawn_loopback_node(
                PRESENTER_DID,
                fx.seed_presenter,
                lookup.clone(),
                vec![responder.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(presenter.endpoint_addr());

        let revoker = fx
            .spawn_loopback_node(
                ROOT_DID,
                fx.seed_root,
                lookup.clone(),
                vec![responder.endpoint_id(), presenter.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(revoker.endpoint_addr());

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&revoker).await;

        // Warm cache & confirm initial Warm Permit.
        let meta_40 = TestFixture::meta(40);
        let cold_ok = presenter
            .invoke_cold(
                responder.endpoint_id(),
                meta_40.clone(),
                &fx.bundle_for(&meta_40),
            )
            .await
            .expect("initial cold");
        assert_eq!(cold_ok.receipt.decision, DecisionKind::Permit);

        let meta_41 = TestFixture::meta(41);
        let warm_ok = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_41.clone(),
                &fx.compact_for(&meta_41),
                &fx.local_blobs,
            )
            .await
            .expect("initial warm");
        assert!(warm_ok.initial_wire_bytes <= 600);
        assert_eq!(warm_ok.receipt.decision, DecisionKind::Permit);

        // Broadcast signed revocation of leaf delegation CID `d2.cid` in a 256 B blinded envelope.
        let signed_rev = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: Some(fx.d2.cid),
                target_did: None,
                issuer: ROOT_DID,
                timestamp: NOW_TS,
            },
        )
        .expect("sign revocation");
        let target_hash53 = fx.d2.cid.to_hash53();

        let t0 = Instant::now();
        revoker
            .broadcast_revocation(signed_rev)
            .await
            .expect("broadcast revocation");

        let mut version_rx = responder.gossip().subscribe_state_version();
        timeout(Duration::from_secs(2), async {
            loop {
                if responder
                    .state_snapshot()
                    .revoked_cids
                    .contains(&target_hash53)
                    && responder.gossip().metrics().applied_revocations >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("gossip revocation did not converge within 2s");
        let convergence = t0.elapsed();
        println!(
            "[loopback_e2e] gossip_revocation_convergence_ms={:.2}",
            convergence.as_secs_f64() * 1000.0
        );
        assert!(convergence < Duration::from_secs(2));
        assert!(responder.gossip().metrics().applied_revocations >= 1);

        // Re-sending warm CompactCborBundle must now Deny with RevokedCid.
        let meta_42 = TestFixture::meta(42);
        let warm_blocked = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_42.clone(),
                &fx.compact_for(&meta_42),
                &fx.local_blobs,
            )
            .await
            .expect("post-revocation warm invoke");
        assert!(warm_blocked.initial_wire_bytes <= 600);
        assert_eq!(warm_blocked.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            warm_blocked.receipt.deny_reason,
            Some(DenyReason::RevokedCid)
        );

        revoker.shutdown().await.expect("shutdown revoker");
        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_gossip_equivocation_quarantines_witness_and_breaks_quorum() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(6);
        let lookup = MemoryLookup::new();

        // 3-node loopback mesh: responder, presenter, monitor.
        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        let presenter = fx
            .spawn_loopback_node(
                PRESENTER_DID,
                fx.seed_presenter,
                lookup.clone(),
                vec![responder.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(presenter.endpoint_addr());

        let monitor = fx
            .spawn_loopback_node(
                MONITOR_DID,
                fx.seed_monitor,
                lookup.clone(),
                vec![responder.endpoint_id(), presenter.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(monitor.endpoint_addr());

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&monitor).await;

        // 1) Baseline Tier::High with witnesses [1001, 1002] (quorum_k = 2) -> Permit.
        let meta_50 = TestFixture::meta(50);
        let baseline = presenter
            .invoke_cold(
                responder.endpoint_id(),
                meta_50.clone(),
                &fx.bundle_for(&meta_50),
            )
            .await
            .expect("baseline cold");
        assert_eq!(baseline.receipt.decision, DecisionKind::Permit);

        // 2) Witness 1001 equivocates at seq=0; monitor detects via sim-core::detect_equivocation.
        let mut oracle = ListOracle::default();
        let mut ep_a = EpochHeader {
            author: WITNESS_1_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 5,
            root_hash: 111_111,
            sig: Sig {
                signer: WITNESS_1_DID,
                payload_hash: 0,
                tag: 1,
            },
        };
        ep_a.sig.payload_hash = epoch_payload_hash(&ep_a);
        oracle.insert(WITNESS_1_DID, ep_a.sig.payload_hash);

        let mut ep_b = EpochHeader {
            author: WITNESS_1_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 4,
            root_hash: 222_222,
            sig: Sig {
                signer: WITNESS_1_DID,
                payload_hash: 0,
                tag: 2,
            },
        };
        ep_b.sig.payload_hash = epoch_payload_hash(&ep_b);
        oracle.insert(WITNESS_1_DID, ep_b.sig.payload_hash);

        let mut monitor_state = fx.base_state.clone();
        monitor_state.known_epochs.push(ep_a);
        let evidence =
            detect_equivocation(&oracle, &monitor_state, &ep_b).expect("detect equivocation");
        assert_eq!(evidence.actor, WITNESS_1_DID);

        let signed_fault =
            SignedFaultEvidence::sign(&fx.kp_monitor, evidence, NOW_TS).expect("sign fault");
        let t0 = Instant::now();
        monitor
            .broadcast_fault_evidence(signed_fault)
            .await
            .expect("broadcast fault evidence");

        let mut version_rx = responder.gossip().subscribe_state_version();
        timeout(Duration::from_secs(2), async {
            loop {
                if responder
                    .state_snapshot()
                    .equivocators
                    .contains(&WITNESS_1_DID)
                    && responder.gossip().metrics().applied_faults >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("equivocation quarantine did not converge within 2s");
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(responder.gossip().metrics().applied_faults >= 1);

        // 3a) Re-submitting with quarantined witness 1001 included -> Deny(EquivocatingActor).
        let meta_51 = TestFixture::meta(51);
        let with_equiv = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_51.clone(),
                &fx.compact_for(&meta_51),
                &fx.local_blobs,
            )
            .await
            .expect("invoke with equivocating witness");
        assert_eq!(with_equiv.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            with_equiv.receipt.deny_reason,
            Some(DenyReason::EquivocatingActor)
        );

        // 3b) Dropping witness 1001 leaves only 1 witness (< quorum_k=2) -> InsufficientWitnessQuorum.
        let mut single_witness_provider = LoopbackWitnessProvider::new();
        single_witness_provider.add_witness(fx.kp_w2.clone(), 125);
        let single_witness = single_witness_provider
            .collect_witnesses(PRESENTER_DID, fx.epoch_cid, NOW_TS - 1)
            .expect("single witness");
        let meta_52 = TestFixture::meta(52);
        let reduced_bundle = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: single_witness,
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(fx.sign_presence(&meta_52, &fx.kp_auth, NOW_TS - 1, true)),
        };
        let reduced_out = presenter
            .invoke_cold(responder.endpoint_id(), meta_52, &reduced_bundle)
            .await
            .expect("invoke with reduced witness set");
        assert_eq!(reduced_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            reduced_out.receipt.deny_reason,
            Some(DenyReason::InsufficientWitnessQuorum)
        );

        let _ = (
            &fx.kp_delegate,
            &fx.kp_responder,
            &fx.kp_other_peer,
            &fx.kp_w1,
            &fx.genesis_epoch,
            &fx.seed_auth,
        );

        monitor.shutdown().await.expect("shutdown monitor");
        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_offline_key_rotation_over_gossip_retires_old_key_and_admits_new_key() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(7);
        let lookup = MemoryLookup::new();

        // Live loopback nodes: car (responder) and old_glasses (presenter with initial key).
        let car = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(car.endpoint_addr());

        let old_glasses = fx
            .spawn_loopback_node(
                PRESENTER_DID,
                fx.seed_presenter,
                lookup.clone(),
                vec![car.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(old_glasses.endpoint_addr());

        wait_for_neighbor_up(&car).await;
        wait_for_neighbor_up(&old_glasses).await;

        // Baseline: old_glasses unlocks car with cold -> warm Permit.
        let meta_70 = TestFixture::meta(70);
        let baseline_cold = old_glasses
            .invoke_cold(car.endpoint_id(), meta_70.clone(), &fx.bundle_for(&meta_70))
            .await
            .expect("baseline cold");
        assert_eq!(baseline_cold.receipt.decision, DecisionKind::Permit);
        assert_eq!(car.cid_cache_len(), 2);

        // Glasses rotates to a brand-new Ed25519 keypair/node for PRESENTER_DID.
        let new_seed = deterministic_seed(PRESENTER_DID, 77);
        let new_kp = DaemonKeypair::from_seed(PRESENTER_DID, new_seed);
        assert_ne!(
            new_kp.public_key_bytes(),
            fx.kp_presenter.public_key_bytes()
        );

        let new_glasses = fx
            .spawn_loopback_node(PRESENTER_DID, new_seed, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(new_glasses.endpoint_addr());

        // Before rotation, new_glasses MUST fail channel binding on car (403).
        let meta_71 = TestFixture::meta(71);
        let pre_rot_new = new_glasses
            .invoke_cold(car.endpoint_id(), meta_71.clone(), &fx.bundle_for(&meta_71))
            .await
            .expect("pre-rotation new_glasses invoke");
        assert_eq!(pre_rot_new.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            pre_rot_new.receipt.deny_reason,
            Some(DenyReason::InvalidSignature)
        );
        match pre_rot_new.connection_close {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, CHANNEL_BINDING_CLOSE_CODE.into());
                assert_eq!(close.reason.as_ref(), CHANNEL_BINDING_CLOSE_REASON);
            }
            other => panic!("expected pre-rotation 403 close, got {other:?}"),
        }

        // Gossip signed KeyRotationRecord inside a 256 B blinded envelope from old_glasses -> car.
        let rotation = KeyRotationRecord::sign_by_retiring(
            &fx.kp_presenter,
            1,
            new_kp.public_key_bytes(),
            NOW_TS,
        )
        .expect("sign key rotation");

        let t0 = Instant::now();
        old_glasses
            .broadcast_key_rotation(rotation)
            .await
            .expect("broadcast key rotation");

        let mut version_rx = car.gossip().subscribe_state_version();
        timeout(Duration::from_secs(2), async {
            loop {
                if car.rotation_seq(PRESENTER_DID) == 1
                    && car
                        .registry_key(PRESENTER_DID)
                        .is_some_and(|vk| vk.to_bytes() == new_kp.public_key_bytes())
                    && car.gossip().metrics().applied_rotations >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("key rotation did not converge over gossip within 2s");
        let convergence = t0.elapsed();
        println!(
            "[loopback_e2e] gossip_key_rotation_convergence_ms={:.2}",
            convergence.as_secs_f64() * 1000.0
        );
        assert!(convergence < Duration::from_secs(2));
        assert!(car.gossip().metrics().applied_rotations >= 1);

        // Post-rotation: old_glasses MUST immediately fail channel binding (403)!
        let meta_72 = TestFixture::meta(72);
        let retired_out = old_glasses
            .invoke_warm(
                car.endpoint_id(),
                meta_72.clone(),
                &fx.compact_for(&meta_72),
                &fx.local_blobs,
            )
            .await
            .expect("post-rotation old_glasses invoke");
        assert_eq!(retired_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            retired_out.receipt.deny_reason,
            Some(DenyReason::InvalidSignature)
        );
        assert!(
            retired_out
                .receipt
                .cedar_receipt
                .diagnostics
                .iter()
                .any(|d| d == "channel-binding-mismatch")
        );
        match retired_out.connection_close {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, CHANNEL_BINDING_CLOSE_CODE.into());
                assert_eq!(close.reason.as_ref(), CHANNEL_BINDING_CLOSE_REASON);
            }
            other => panic!("expected retired key 403 close, got {other:?}"),
        }

        // Post-rotation: new_glasses (EndpointId == new_pubkey) unlocks car with cold -> warm Permit!
        let meta_73 = TestFixture::meta(73);
        let new_cold = new_glasses
            .invoke_cold(car.endpoint_id(), meta_73.clone(), &fx.bundle_for(&meta_73))
            .await
            .expect("new_glasses cold invoke");
        assert_eq!(new_cold.receipt.decision, DecisionKind::Permit);
        assert_eq!(new_cold.receipt.deny_reason, None);

        let meta_74 = TestFixture::meta(74);
        let new_warm = new_glasses
            .invoke_warm(
                car.endpoint_id(),
                meta_74.clone(),
                &fx.compact_for(&meta_74),
                &fx.local_blobs,
            )
            .await
            .expect("new_glasses warm invoke");
        assert!(
            new_warm.initial_wire_bytes <= 600,
            "warm frame exceeded 600 B: {} B",
            new_warm.initial_wire_bytes
        );
        assert_eq!(new_warm.receipt.decision, DecisionKind::Permit);
        assert_eq!(new_warm.receipt.deny_reason, None);
        assert!(new_warm.hydrated_cids.is_empty());

        // Also verify cache eviction when a cached issuer key rotates (ROOT_DID in IssuerCard).
        let new_root_seed = deterministic_seed(ROOT_DID, 79);
        let new_root_kp = DaemonKeypair::from_seed(ROOT_DID, new_root_seed);
        let root_rot = KeyRotationRecord::sign_by_retiring(
            &fx.kp_root,
            1,
            new_root_kp.public_key_bytes(),
            NOW_TS + 1,
        )
        .expect("sign root rotation");
        let root_outcome = car
            .apply_key_rotation(&root_rot)
            .expect("apply root key rotation");
        assert_eq!(
            root_outcome,
            mesh_iroh::rotation::RotationOutcome::Applied {
                did: ROOT_DID,
                seq: 1,
                evicted_cache_entries: 1,
            }
        );
        assert_eq!(
            car.cid_cache_len(),
            1,
            "rotating ROOT_DID must evict IssuerCard referencing old root pubkey"
        );

        new_glasses.shutdown().await.expect("shutdown new_glasses");
        old_glasses.shutdown().await.expect("shutdown old_glasses");
        car.shutdown().await.expect("shutdown car");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_conflicting_key_rotation_triggers_equivocation_quarantine() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(8);
        let lookup = MemoryLookup::new();

        let car = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(car.endpoint_addr());

        let old_glasses = fx
            .spawn_loopback_node(
                PRESENTER_DID,
                fx.seed_presenter,
                lookup.clone(),
                vec![car.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(old_glasses.endpoint_addr());

        wait_for_neighbor_up(&car).await;
        wait_for_neighbor_up(&old_glasses).await;

        let seed_new_1 = deterministic_seed(PRESENTER_DID, 81);
        let seed_new_2 = deterministic_seed(PRESENTER_DID, 82);
        let kp_new_1 = DaemonKeypair::from_seed(PRESENTER_DID, seed_new_1);
        let kp_new_2 = DaemonKeypair::from_seed(PRESENTER_DID, seed_new_2);
        assert_ne!(kp_new_1.public_key_bytes(), kp_new_2.public_key_bytes());

        let new_glasses_1 = fx
            .spawn_loopback_node(PRESENTER_DID, seed_new_1, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(new_glasses_1.endpoint_addr());

        // Sign TWO conflicting KeyRotationRecords for the exact same (PRESENTER_DID, seq=1).
        let rot_a = KeyRotationRecord::sign_by_retiring(
            &fx.kp_presenter,
            1,
            kp_new_1.public_key_bytes(),
            NOW_TS,
        )
        .expect("sign rot_a");
        let rot_b = KeyRotationRecord::sign_by_retiring(
            &fx.kp_presenter,
            1,
            kp_new_2.public_key_bytes(),
            NOW_TS + 1,
        )
        .expect("sign rot_b");

        // Broadcast rot_a first and wait for convergence on car.
        let mut version_rx = car.gossip().subscribe_state_version();
        old_glasses
            .broadcast_key_rotation(rot_a)
            .await
            .expect("broadcast rot_a");
        timeout(Duration::from_secs(2), async {
            loop {
                if car.rotation_seq(PRESENTER_DID) == 1
                    && car.gossip().metrics().applied_rotations >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("rot_a did not converge within 2s");
        assert!(!car.state_snapshot().equivocators.contains(&PRESENTER_DID));

        let _ = version_rx.borrow_and_update();

        // Broadcast conflicting rot_b for the same (PRESENTER_DID, seq=1) -> equivocation quarantine!
        old_glasses
            .broadcast_key_rotation(rot_b)
            .await
            .expect("broadcast rot_b");
        timeout(Duration::from_secs(2), async {
            loop {
                if car.state_snapshot().equivocators.contains(&PRESENTER_DID)
                    && car.gossip().metrics().rotation_equivocations >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("equivocation quarantine did not converge within 2s");
        assert!(car.gossip().metrics().rotation_equivocations >= 1);

        // Subsequent intent from new_glasses_1 MUST fail closed with Deny(EquivocatingActor).
        let meta_80 = TestFixture::meta(80);
        let blocked = new_glasses_1
            .invoke_cold(car.endpoint_id(), meta_80.clone(), &fx.bundle_for(&meta_80))
            .await
            .expect("quarantined invoke");
        assert_eq!(blocked.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            blocked.receipt.deny_reason,
            Some(DenyReason::EquivocatingActor)
        );

        // Further key rotation attempts for quarantined PRESENTER_DID MUST be rejected.
        let seed_new_3 = deterministic_seed(PRESENTER_DID, 83);
        let kp_new_3 = DaemonKeypair::from_seed(PRESENTER_DID, seed_new_3);
        let rot_c = KeyRotationRecord::sign_by_retiring(
            &kp_new_1,
            2,
            kp_new_3.public_key_bytes(),
            NOW_TS + 2,
        )
        .expect("sign rot_c");
        let err = car
            .apply_key_rotation(&rot_c)
            .expect_err("quarantined DID must not rotate");
        assert!(matches!(
            err,
            RotationError::EquivocatingDid { did: PRESENTER_DID }
        ));

        new_glasses_1
            .shutdown()
            .await
            .expect("shutdown new_glasses_1");
        old_glasses.shutdown().await.expect("shutdown old_glasses");
        car.shutdown().await.expect("shutdown car");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_live_quic_multi_witness_collection_end_to_end() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(9);
        let lookup = MemoryLookup::new();

        // 4 live DaemonNodes on loopback: glasses, witness-1, witness-2, car.
        // glasses holds ONLY its own private key (zero witness private keys!).
        let car = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        let witness_1 = fx
            .spawn_loopback_node_full(
                WITNESS_1_DID,
                fx.seed_w1,
                lookup.clone(),
                vec![],
                Arc::new(VirtualClock::new(NOW_TS)),
                Some(Arc::new(StaticRangingSensor::new(110))),
                None,
            )
            .await;
        let witness_2 = fx
            .spawn_loopback_node_full(
                WITNESS_2_DID,
                fx.seed_w2,
                lookup.clone(),
                vec![],
                Arc::new(VirtualClock::new(NOW_TS)),
                Some(Arc::new(StaticRangingSensor::new(125))),
                None,
            )
            .await;
        let glasses = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;

        lookup.add_endpoint_info(car.endpoint_addr());
        lookup.add_endpoint_info(witness_1.endpoint_addr());
        lookup.add_endpoint_info(witness_2.endpoint_addr());
        lookup.add_endpoint_info(glasses.endpoint_addr());

        // 1) Verify an unenrolled caller querying witness-1 is rejected via channel binding (403).
        let unenrolled_did: Did = 9999;
        let unenrolled_seed = deterministic_seed(unenrolled_did, 99);
        let kp_unenrolled = DaemonKeypair::from_seed(unenrolled_did, unenrolled_seed);
        let sep_key = RootTrustManifest::derive_mesh_gossip_key(
            unenrolled_did,
            b"did:daemon-mesh:separate:9999",
            b"sep",
        );
        let sep_manifest = RootTrustManifest::new(
            &kp_unenrolled,
            b"did:daemon-mesh:separate:9999".to_vec(),
            sep_key,
        )
        .verify()
        .expect("verify separate manifest");

        let unenrolled_node = DaemonNode::spawn(DaemonNodeConfig {
            did: unenrolled_did,
            secret_seed: unenrolled_seed,
            trust_manifest: sep_manifest,
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
        })
        .await
        .expect("spawn unenrolled caller");

        let mismatched_subject_challenge =
            WitnessChallenge::new(PRESENTER_DID, [0x42; 16], fx.epoch_cid, NOW_TS);
        let (unauth_resp, unauth_close) = unenrolled_node
            .request_witness_receipt(witness_1.endpoint_id(), mismatched_subject_challenge)
            .await
            .expect("unenrolled witness query");
        assert_eq!(
            unauth_resp,
            WitnessResponse::Rejected {
                code: CHANNEL_BINDING_CLOSE_CODE,
                reason: "channel-binding-mismatch".to_owned(),
            }
        );
        match unauth_close {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, CHANNEL_BINDING_CLOSE_CODE.into());
                assert_eq!(close.reason.as_ref(), CHANNEL_BINDING_CLOSE_REASON);
            }
            other => {
                panic!("expected 403 channel-binding-mismatch close on witness, got {other:?}")
            }
        }

        let unknown_did_challenge =
            WitnessChallenge::new(unenrolled_did, [0x43; 16], fx.epoch_cid, NOW_TS);
        let (unknown_resp, _) = unenrolled_node
            .request_witness_receipt(witness_1.endpoint_id(), unknown_did_challenge)
            .await
            .expect("unknown DID witness query");
        assert_eq!(
            unknown_resp,
            WitnessResponse::Rejected {
                code: CHANNEL_BINDING_CLOSE_CODE,
                reason: "channel-binding-mismatch".to_owned(),
            }
        );
        unenrolled_node
            .shutdown()
            .await
            .expect("shutdown unenrolled");

        // 2) glasses collects 2 live Ed25519-signed WitnessReceipts concurrently over DAEMON_WITNESS_ALPN
        //    (completing the 2-step timed nonce-echo handshake!) with ZERO witness private keys.
        let quic_provider = QuicWitnessProvider::new(
            glasses.endpoint().clone(),
            vec![witness_1.endpoint_addr(), witness_2.endpoint_addr()],
            2,
        )
        .with_registry(fx.registry.clone());
        let provider_ref: &dyn WitnessProvider = &quic_provider;
        let live_receipts = provider_ref
            .collect_witnesses(PRESENTER_DID, fx.epoch_cid, NOW_TS)
            .expect("collect 2 live QUIC witness receipts");
        assert_eq!(live_receipts.len(), 2);
        assert_eq!(live_receipts[0].body.witness, WITNESS_1_DID);
        assert_eq!(live_receipts[0].body.distance_cm, 110);
        assert_eq!(live_receipts[1].body.witness, WITNESS_2_DID);
        assert_eq!(live_receipts[1].body.distance_cm, 125);
        for r in &live_receipts {
            r.verify_with_registry(&fx.registry)
                .expect("live witness receipt signature must verify");
        }

        // 3) Assemble CapabilityBundle + CompactCborBundle using live receipts + signed presence
        //    and unlock car with warm bundle + Cedar Permit!
        let meta_90 = TestFixture::meta(90);
        let live_bundle_90 = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: live_receipts.clone(),
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(fx.sign_presence(&meta_90, &fx.kp_auth, NOW_TS - 1, true)),
        };
        let live_warm_artifacts =
            build_warm_cache_artifacts(&live_bundle_90, &fx.registry).expect("warm artifacts");
        let live_compact_90 = CompactCborBundle::from_capability_bundle(
            &live_bundle_90,
            live_warm_artifacts.issuer_card_cid,
            live_warm_artifacts.witness_set_cid,
        );

        let hydrate_out = glasses
            .invoke_warm(
                car.endpoint_id(),
                meta_90,
                &live_compact_90,
                &live_warm_artifacts.blobs,
            )
            .await
            .expect("live witness warm invoke with hydration");
        assert!(hydrate_out.initial_wire_bytes <= 600);
        assert_eq!(hydrate_out.receipt.decision, DecisionKind::Permit);
        assert_eq!(hydrate_out.receipt.deny_reason, None);
        assert_eq!(
            hydrate_out
                .receipt
                .cedar_receipt
                .receipt
                .verified_witness_count,
            2
        );

        // Second call is a 0-RTT warm cache hit with Cedar Permit!
        let meta_91 = TestFixture::meta(91);
        let live_bundle_91 = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: live_receipts,
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(fx.sign_presence(&meta_91, &fx.kp_auth, NOW_TS - 1, true)),
        };
        let live_compact_91 = CompactCborBundle::from_capability_bundle(
            &live_bundle_91,
            live_warm_artifacts.issuer_card_cid,
            live_warm_artifacts.witness_set_cid,
        );
        let warm_hit = glasses
            .invoke_warm(
                car.endpoint_id(),
                meta_91,
                &live_compact_91,
                &live_warm_artifacts.blobs,
            )
            .await
            .expect("live witness warm 0-RTT hit");
        println!(
            "[loopback_e2e] live_quic_witness_warm_with_presence_bytes={} B, verified_witnesses={}",
            warm_hit.initial_wire_bytes,
            warm_hit
                .receipt
                .cedar_receipt
                .receipt
                .verified_witness_count
        );
        assert!(warm_hit.initial_wire_bytes <= 600);
        assert!(warm_hit.hydrated_cids.is_empty());
        assert_eq!(warm_hit.receipt.decision, DecisionKind::Permit);
        assert_eq!(warm_hit.receipt.deny_reason, None);
        assert_eq!(
            warm_hit
                .receipt
                .cedar_receipt
                .receipt
                .verified_witness_count,
            2
        );

        glasses.shutdown().await.expect("shutdown glasses");
        witness_1.shutdown().await.expect("shutdown witness_1");
        witness_2.shutdown().await.expect("shutdown witness_2");
        car.shutdown().await.expect("shutdown car");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_presence_attestation_guards_tier_high() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(10);
        let lookup = MemoryLookup::new();

        let responder_clock = Arc::new(VirtualClock::new(NOW_TS));
        let responder = fx
            .spawn_loopback_node_full(
                RESPONDER_DID,
                fx.seed_responder,
                lookup.clone(),
                vec![],
                Arc::clone(&responder_clock),
                None,
                None,
            )
            .await;
        let presenter = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        let authenticator = fx
            .spawn_loopback_node(AUTHENTICATOR_DID, fx.seed_auth, lookup.clone(), vec![])
            .await;

        lookup.add_endpoint_info(responder.endpoint_addr());

        // 1) Tier::Low and Tier::Medium WITHOUT presence -> Permit.
        for (req_id, tier) in [(100, Tier::Low), (101, Tier::Medium)] {
            let meta = InvokeMeta {
                request_id: req_id,
                target_resource_id: 1,
                tier,
                policy_forbid_flag: false,
                required_scope: None,
            };
            let bundle = CapabilityBundle {
                chain: vec![fx.d1.clone(), fx.d2.clone()],
                witnesses: vec![],
                history_merkle_root: Some(fx.epoch_cid),
                presence: None,
            };
            let out = presenter
                .invoke_cold(responder.endpoint_id(), meta, &bundle)
                .await
                .expect("low/med invoke");
            assert_eq!(
                out.receipt.decision,
                DecisionKind::Permit,
                "{tier:?} must not require user presence"
            );
        }

        // 2) Tier::High with missing presence -> MissingUserPresence.
        let meta_missing = TestFixture::meta(102);
        let bundle_missing = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: fx.witnesses.clone(),
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let out_missing = presenter
            .invoke_cold(responder.endpoint_id(), meta_missing, &bundle_missing)
            .await
            .expect("missing presence invoke");
        assert_eq!(out_missing.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            out_missing.receipt.deny_reason,
            Some(DenyReason::MissingUserPresence)
        );

        // 3) Tier::High with stale presence (age 61 s > max_presence_age_sec 60 s) -> StaleUserPresence.
        let meta_stale = TestFixture::meta(103);
        let stale_presence = fx.sign_presence(&meta_stale, &fx.kp_auth, NOW_TS - 61, true);
        let bundle_stale = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: fx.witnesses.clone(),
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(stale_presence),
        };
        let out_stale = presenter
            .invoke_cold(responder.endpoint_id(), meta_stale, &bundle_stale)
            .await
            .expect("stale presence invoke");
        assert_eq!(out_stale.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            out_stale.receipt.deny_reason,
            Some(DenyReason::StaleUserPresence)
        );

        // 4) Tier::High with wrong challenge binding (signed for request_id=999, presented for 104) -> InvalidUserPresence.
        let meta_wrong_ch = TestFixture::meta(104);
        let other_meta = TestFixture::meta(999);
        let wrong_ch_presence = fx.sign_presence(&other_meta, &fx.kp_auth, NOW_TS - 1, true);
        let bundle_wrong_ch = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: fx.witnesses.clone(),
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(wrong_ch_presence),
        };
        let out_wrong_ch = presenter
            .invoke_cold(responder.endpoint_id(), meta_wrong_ch, &bundle_wrong_ch)
            .await
            .expect("wrong challenge invoke");
        assert_eq!(out_wrong_ch.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            out_wrong_ch.receipt.deny_reason,
            Some(DenyReason::InvalidUserPresence)
        );

        // 5) Tier::High signed by a device NOT enrolled with UserPresenceAuthenticator role -> InvalidUserPresence.
        let meta_unenrolled_auth = TestFixture::meta(105);
        let non_auth_presence =
            fx.sign_presence(&meta_unenrolled_auth, &fx.kp_presenter, NOW_TS - 1, true);
        let bundle_non_auth = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: fx.witnesses.clone(),
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(non_auth_presence),
        };
        let out_non_auth = presenter
            .invoke_cold(
                responder.endpoint_id(),
                meta_unenrolled_auth,
                &bundle_non_auth,
            )
            .await
            .expect("non-authenticator signer invoke");
        assert_eq!(out_non_auth.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            out_non_auth.receipt.deny_reason,
            Some(DenyReason::InvalidUserPresence)
        );

        // 6) Tier::High with user_verified == false -> InvalidUserPresence.
        let meta_unverified = TestFixture::meta(106);
        let unverified_presence =
            fx.sign_presence(&meta_unverified, &fx.kp_auth, NOW_TS - 1, false);
        let bundle_unverified = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: fx.witnesses.clone(),
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(unverified_presence),
        };
        let out_unverified = presenter
            .invoke_cold(responder.endpoint_id(), meta_unverified, &bundle_unverified)
            .await
            .expect("unverified presence invoke");
        assert_eq!(out_unverified.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            out_unverified.receipt.deny_reason,
            Some(DenyReason::InvalidUserPresence)
        );

        // 7) Valid, enrolled, challenge-bound, fresh presence signed by live authenticator DaemonNode -> Permit!
        let meta_valid = TestFixture::meta(107);
        let challenge_cid = fx.challenge_cid_for(&meta_valid);
        let valid_presence = authenticator
            .attest_user_presence(PRESENTER_DID, challenge_cid, true)
            .expect("live authenticator sign presence");
        let bundle_valid = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: fx.witnesses.clone(),
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(valid_presence),
        };
        let compact_valid = CompactCborBundle::from_capability_bundle(
            &bundle_valid,
            fx.issuer_card_cid,
            fx.witness_set_cid,
        );
        let out_valid = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_valid,
                &compact_valid,
                &fx.local_blobs,
            )
            .await
            .expect("valid presence warm invoke");
        assert_eq!(out_valid.receipt.decision, DecisionKind::Permit);
        assert_eq!(out_valid.receipt.deny_reason, None);

        authenticator
            .shutdown()
            .await
            .expect("shutdown authenticator");
        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_timed_distance_bounding_rejects_excess_transit_delay() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(11);
        let lookup = MemoryLookup::new();

        // Configure a 25 ms timed nonce-echo RTT bound on witness-1 and witness-2.
        let bound_ns: u64 = 25_000_000;
        let car = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        let witness_1 = fx
            .spawn_loopback_node_full(
                WITNESS_1_DID,
                fx.seed_w1,
                lookup.clone(),
                vec![],
                Arc::new(VirtualClock::new(NOW_TS)),
                Some(Arc::new(StaticRangingSensor::new(110))),
                Some(bound_ns),
            )
            .await;
        let witness_2 = fx
            .spawn_loopback_node_full(
                WITNESS_2_DID,
                fx.seed_w2,
                lookup.clone(),
                vec![],
                Arc::new(VirtualClock::new(NOW_TS)),
                Some(Arc::new(StaticRangingSensor::new(120))),
                Some(bound_ns),
            )
            .await;
        let glasses = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;

        lookup.add_endpoint_info(car.endpoint_addr());
        lookup.add_endpoint_info(witness_1.endpoint_addr());
        lookup.add_endpoint_info(witness_2.endpoint_addr());
        lookup.add_endpoint_info(glasses.endpoint_addr());

        // 1) Baseline: prompt local echo completes within 25 ms bound -> 2 live receipts collected.
        let prompt_provider = QuicWitnessProvider::new(
            glasses.endpoint().clone(),
            vec![witness_1.endpoint_addr(), witness_2.endpoint_addr()],
            2,
        )
        .with_registry(fx.registry.clone());
        let ok_receipts = prompt_provider
            .collect_witnesses_async(PRESENTER_DID, fx.epoch_cid, NOW_TS)
            .await
            .expect("prompt local echo should satisfy 25 ms bound");
        assert_eq!(ok_receipts.len(), 2);

        // 2) Single witness with excess transit delay (60 ms > 25 ms) -> WitnessError::BoundTimeout!
        let delayed_challenge =
            WitnessChallenge::new(PRESENTER_DID, [0x77; 16], fx.epoch_cid, NOW_TS);
        let timeout_err = glasses
            .request_witness_receipt_with_echo_delay(
                witness_1.endpoint_id(),
                delayed_challenge,
                Duration::from_millis(60),
            )
            .await
            .expect_err("60 ms echo delay MUST exceed 25 ms distance bound");
        match timeout_err {
            WitnessError::BoundTimeout {
                rtt_ns,
                max_bound_rtt_ns,
            } => {
                println!(
                    "[loopback_e2e] distance_bound_rejected: rtt_ns={rtt_ns} > max_bound_rtt_ns={max_bound_rtt_ns}"
                );
                assert_eq!(max_bound_rtt_ns, bound_ns);
                assert!(rtt_ns > bound_ns);
            }
            other => panic!("expected WitnessError::BoundTimeout, got {other:?}"),
        }

        // 3) Multi-witness quorum collection with excess transit delay fails closed!
        let delayed_provider = QuicWitnessProvider::new(
            glasses.endpoint().clone(),
            vec![witness_1.endpoint_addr(), witness_2.endpoint_addr()],
            2,
        )
        .with_registry(fx.registry.clone())
        .with_echo_delay(Duration::from_millis(60));
        let quorum_err = delayed_provider
            .collect_witnesses_async(PRESENTER_DID, fx.epoch_cid, NOW_TS)
            .await
            .expect_err("delayed echo MUST fail quorum closed");
        match quorum_err {
            WitnessError::InsufficientQuorum {
                collected,
                required,
                detail,
            } => {
                assert_eq!(collected, 0);
                assert_eq!(required, 2);
                assert!(
                    detail.contains("exceeded bound"),
                    "unexpected failure detail: {detail}"
                );
            }
            other => panic!("expected InsufficientQuorum due to BoundTimeout, got {other:?}"),
        }

        // 4) Even if one witness succeeds and the other rejects via BoundTimeout, presenting
        //    only 1 receipt to car fails closed with InsufficientWitnessQuorum.
        let meta_110 = TestFixture::meta(110);
        let partial_bundle = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: vec![ok_receipts[0]],
            history_merkle_root: Some(fx.epoch_cid),
            presence: Some(fx.sign_presence(&meta_110, &fx.kp_auth, NOW_TS - 1, true)),
        };
        let car_out = glasses
            .invoke_cold(car.endpoint_id(), meta_110, &partial_bundle)
            .await
            .expect("partial witness invoke");
        assert_eq!(car_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            car_out.receipt.deny_reason,
            Some(DenyReason::InsufficientWitnessQuorum)
        );

        glasses.shutdown().await.expect("shutdown glasses");
        witness_1.shutdown().await.expect("shutdown witness_1");
        witness_2.shutdown().await.expect("shutdown witness_2");
        car.shutdown().await.expect("shutdown car");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_encrypted_padded_gossip_hides_metadata_and_rejects_wrong_key() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(12);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        let revoker = fx
            .spawn_loopback_node(
                ROOT_DID,
                fx.seed_root,
                lookup.clone(),
                vec![responder.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(revoker.endpoint_addr());

        // Third node subscribes to the SAME gossip TopicId (same ROOT_TOPIC_TAG) but holds a
        // DIFFERENT symmetric mesh_gossip_key.
        let wrong_did: Did = 77;
        let wrong_seed = deterministic_seed(wrong_did, 12);
        let kp_wrong = DaemonKeypair::from_seed(wrong_did, wrong_seed);
        let wrong_gossip_key = RootTrustManifest::derive_mesh_gossip_key(
            ROOT_DID,
            ROOT_TOPIC_TAG,
            b"different-mesh-gossip-key",
        );
        assert_ne!(&wrong_gossip_key, fx.manifest.mesh_gossip_key());
        let wrong_manifest =
            RootTrustManifest::new(&kp_wrong, ROOT_TOPIC_TAG.to_vec(), wrong_gossip_key)
                .verify()
                .expect("verify wrong-key manifest");

        let wrong_key_node = DaemonNode::spawn(DaemonNodeConfig {
            did: wrong_did,
            secret_seed: wrong_seed,
            trust_manifest: wrong_manifest,
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![responder.endpoint_id(), revoker.endpoint_id()],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
        })
        .await
        .expect("spawn wrong-key gossip peer");
        lookup.add_endpoint_info(wrong_key_node.endpoint_addr());

        assert_eq!(
            wrong_key_node.gossip().topic_id(),
            responder.gossip().topic_id(),
            "wrong-key node must share topic_id to test cryptographic envelope isolation"
        );

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&revoker).await;
        wait_for_neighbor_up(&wrong_key_node).await;

        // 1) Inspect raw sealed wire envelopes for all 3 delta types:
        //    assert exact 256 B wire size and zero cleartext DID/CID bytes!
        let distinct_did: Did = 0x1122_3344_5566_7788;
        let signed_rev = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: Some(fx.d2.cid),
                target_did: Some(distinct_did),
                issuer: ROOT_DID,
                timestamp: NOW_TS,
            },
        )
        .expect("sign revocation");
        let target_hash53 = fx.d2.cid.to_hash53();

        let env_rev = revoker
            .gossip()
            .seal_delta(&GossipDelta::RevocationNotice(signed_rev))
            .expect("seal revocation");
        let raw_rev = env_rev.to_bytes();
        assert_eq!(raw_rev.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(raw_rev.len(), 256);

        // Zero cleartext CID or DID bytes may appear anywhere in the 256 B wire frame.
        assert!(
            !raw_rev.windows(32).any(|w| w == fx.d2.cid.as_bytes()),
            "256 B gossip frame must hide target_cid"
        );
        assert!(
            !raw_rev.windows(8).any(|w| w == &fx.d2.cid.as_bytes()[..8]),
            "256 B gossip frame must not leak target_cid prefix"
        );
        assert!(
            !raw_rev.windows(8).any(|w| w == distinct_did.to_le_bytes()),
            "256 B gossip frame must hide target_did (LE)"
        );
        assert!(
            !raw_rev.windows(8).any(|w| w == distinct_did.to_be_bytes()),
            "256 B gossip frame must hide target_did (BE)"
        );
        assert!(
            !raw_rev.windows(6).any(|w| w == b"revoca"),
            "256 B gossip frame must contain zero cleartext CBOR tag strings"
        );

        let rot_kp = DaemonKeypair::from_seed(PRESENTER_DID, deterministic_seed(PRESENTER_DID, 99));
        let rot = KeyRotationRecord::sign_by_retiring(
            &fx.kp_presenter,
            1,
            rot_kp.public_key_bytes(),
            NOW_TS,
        )
        .expect("sign rotation");
        let env_rot = revoker
            .gossip()
            .seal_delta(&GossipDelta::KeyRotation(rot))
            .expect("seal rotation");
        let raw_rot = env_rot.to_bytes();
        assert_eq!(raw_rot.len(), 256);
        assert!(
            !raw_rot.windows(32).any(|w| w == rot_kp.public_key_bytes()),
            "256 B rotation frame must hide new_pubkey"
        );

        println!(
            "[loopback_e2e] blinded_gossip_wire_bytes={} B (revocation={} B, rotation={} B)",
            BLINDED_GOSSIP_WIRE_BYTES,
            raw_rev.len(),
            raw_rot.len()
        );

        // 2) Wrong mesh_gossip_key envelope broadcast over live iroh-gossip MUST be rejected
        //    before state locking (revoked_cids remains empty).
        let mut version_rx = responder.gossip().subscribe_state_version();
        wrong_key_node
            .broadcast_revocation(signed_rev)
            .await
            .expect("broadcast wrong-key revocation");

        timeout(Duration::from_secs(2), async {
            loop {
                if responder.gossip().metrics().rejected_invalid_messages >= 1 {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("responder did not observe wrong-key gossip rejection within 2s");
        assert!(
            !responder
                .state_snapshot()
                .revoked_cids
                .contains(&target_hash53),
            "wrong-key gossip MUST NOT modify NodeState"
        );
        assert_eq!(responder.gossip().metrics().applied_revocations, 0);

        // 3) Tampered 256 B envelope (1-bit ciphertext flip on valid-key envelope) MUST also be rejected.
        let prev_rejected = responder.gossip().metrics().rejected_invalid_messages;
        let _ = version_rx.borrow_and_update();
        let mut tampered_wire = raw_rev;
        tampered_wire[64] ^= 0x01;
        assert!(
            BlindedGossipEnvelope::open(fx.manifest.mesh_gossip_key(), &tampered_wire).is_err()
        );
        revoker
            .gossip()
            .broadcast_raw_envelope(Bytes::copy_from_slice(&tampered_wire))
            .await
            .expect("broadcast tampered envelope");

        timeout(Duration::from_secs(2), async {
            loop {
                if responder.gossip().metrics().rejected_invalid_messages > prev_rejected {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("responder did not observe tampered envelope rejection within 2s");
        assert!(
            !responder
                .state_snapshot()
                .revoked_cids
                .contains(&target_hash53),
            "tampered gossip envelope MUST NOT modify NodeState"
        );

        // 4) Genuine 256 B envelope under valid mesh_gossip_key converges < 2 s!
        let _ = version_rx.borrow_and_update();
        let t0 = Instant::now();
        revoker
            .broadcast_revocation(signed_rev)
            .await
            .expect("broadcast valid blinded revocation");

        timeout(Duration::from_secs(2), async {
            loop {
                if responder
                    .state_snapshot()
                    .revoked_cids
                    .contains(&target_hash53)
                    && responder
                        .state_snapshot()
                        .revoked_dids
                        .contains(&distinct_did)
                    && responder.gossip().metrics().applied_revocations >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("valid blinded gossip did not converge within 2s");
        let convergence = t0.elapsed();
        println!(
            "[loopback_e2e] blinded_gossip_convergence_ms={:.2}",
            convergence.as_secs_f64() * 1000.0
        );
        assert!(convergence < Duration::from_secs(2));

        wrong_key_node
            .shutdown()
            .await
            .expect("shutdown wrong_key_node");
        revoker.shutdown().await.expect("shutdown revoker");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}
