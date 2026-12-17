//! Live offline-first loopback E2E tests for `mesh-iroh`.
//!
//! All tests run strictly on `127.0.0.1:0` with `presets::Minimal` + `RelayMode::Disabled`,
//! `MemoryLookup`, virtual clocks, and bounded 10-second timeouts (zero external network).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::ConnectionError;
use mesh_iroh::cache::build_warm_cache_artifacts;
use mesh_iroh::gossip::SignedFaultEvidence;
use mesh_iroh::handler::{CHANNEL_BINDING_CLOSE_CODE, CHANNEL_BINDING_CLOSE_REASON};
use mesh_iroh::rotation::{KeyRotationRecord, RotationError};
use mesh_iroh::transport::TransportMode;
use mesh_iroh::wire::InvokeMeta;
use mesh_iroh::witness::{
    LoopbackWitnessProvider, QuicWitnessProvider, RangingSensor, StaticRangingSensor, VirtualClock,
    WitnessChallenge, WitnessProvider, WitnessResponse,
};
use mesh_iroh::{DaemonNode, DaemonNodeConfig};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, DOMAIN_EPOCH, DaemonKeypair, DecisionKind,
    DelegationBody, DenyReason, Did, EpochHeader, KeyRegistry, ListOracle, NodeState,
    RevocationBody, ScopeEntry, Sig, SignedDelegation, SignedRevocation, Tier, blake3_cid,
    detect_equivocation, epoch_payload_hash,
};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const ROOT_DID: Did = 1;
const DELEGATE_DID: Did = 2;
const PRESENTER_DID: Did = 3;
const RESPONDER_DID: Did = 4;
const MONITOR_DID: Did = 5;
const IMPOSTOR_DID: Did = 6;
const WITNESS_1_DID: Did = 1001;
const WITNESS_2_DID: Did = 1002;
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
    kp_impostor: DaemonKeypair,
    kp_w1: DaemonKeypair,
    kp_w2: DaemonKeypair,
    seed_root: [u8; 32],
    seed_presenter: [u8; 32],
    seed_responder: [u8; 32],
    seed_monitor: [u8; 32],
    seed_impostor: [u8; 32],
    seed_w1: [u8; 32],
    seed_w2: [u8; 32],
    registry: KeyRegistry,
    epoch_cid: Cid,
    genesis_epoch: EpochHeader,
    d1: SignedDelegation,
    d2: SignedDelegation,
    bundle: CapabilityBundle,
    compact: CompactCborBundle,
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
        let seed_impostor = deterministic_seed(IMPOSTOR_DID, salt);
        let seed_w1 = deterministic_seed(WITNESS_1_DID, salt);
        let seed_w2 = deterministic_seed(WITNESS_2_DID, salt);

        let kp_root = DaemonKeypair::from_seed(ROOT_DID, seed_root);
        let kp_delegate = DaemonKeypair::from_seed(DELEGATE_DID, seed_delegate);
        let kp_presenter = DaemonKeypair::from_seed(PRESENTER_DID, seed_presenter);
        let kp_responder = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);
        let kp_monitor = DaemonKeypair::from_seed(MONITOR_DID, seed_monitor);
        let kp_impostor = DaemonKeypair::from_seed(IMPOSTOR_DID, seed_impostor);
        let kp_w1 = DaemonKeypair::from_seed(WITNESS_1_DID, seed_w1);
        let kp_w2 = DaemonKeypair::from_seed(WITNESS_2_DID, seed_w2);

        let mut registry = KeyRegistry::new();
        for kp in [
            &kp_root,
            &kp_delegate,
            &kp_presenter,
            &kp_responder,
            &kp_monitor,
            &kp_impostor,
            &kp_w1,
            &kp_w2,
        ] {
            registry.register_keypair(kp);
        }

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

        let bundle = CapabilityBundle {
            chain: vec![d1.clone(), d2.clone()],
            witnesses,
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };

        let warm_artifacts =
            build_warm_cache_artifacts(&bundle, &registry).expect("build warm artifacts");
        let compact = CompactCborBundle::from_capability_bundle(
            &bundle,
            warm_artifacts.issuer_card_cid,
            warm_artifacts.witness_set_cid,
        );

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![WITNESS_1_DID, WITNESS_2_DID],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch.clone()],
            equivocators: vec![],
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
        };

        Self {
            kp_root,
            kp_delegate,
            kp_presenter,
            kp_responder,
            kp_monitor,
            kp_impostor,
            kp_w1,
            kp_w2,
            seed_root,
            seed_presenter,
            seed_responder,
            seed_monitor,
            seed_impostor,
            seed_w1,
            seed_w2,
            registry,
            epoch_cid,
            genesis_epoch,
            d1,
            d2,
            bundle,
            compact,
            local_blobs: warm_artifacts.blobs,
            base_state,
        }
    }

    fn meta(request_id: u64) -> InvokeMeta {
        InvokeMeta {
            request_id,
            target_resource_id: 1,
            tier: Tier::High,
            biometric_recent: true,
            policy_forbid_flag: false,
            required_scope: None,
        }
    }

    async fn spawn_loopback_node(
        &self,
        did: Did,
        seed: [u8; 32],
        lookup: MemoryLookup,
        bootstrap: Vec<iroh::EndpointId>,
    ) -> DaemonNode {
        self.spawn_loopback_node_with_sensor(did, seed, lookup, bootstrap, None)
            .await
    }

    async fn spawn_loopback_node_with_sensor(
        &self,
        did: Did,
        seed: [u8; 32],
        lookup: MemoryLookup,
        bootstrap: Vec<iroh::EndpointId>,
        ranging_sensor: Option<Arc<dyn RangingSensor>>,
    ) -> DaemonNode {
        DaemonNode::spawn(DaemonNodeConfig {
            did,
            secret_seed: seed,
            initial_state: self.base_state.clone(),
            registry: self.registry.clone(),
            transport_mode: TransportMode::loopback_with(lookup),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            root_did_bytes: ROOT_TOPIC_TAG.to_vec(),
            root_did: Some(ROOT_DID),
            gossip_bootstrap: bootstrap,
            policy_engine: None,
            ranging_sensor,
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

        // 1) Cold self-contained DAG-CBOR invocation (~944 B payload, <= 1000 B total wire frame).
        let cold_out = presenter
            .invoke_cold(responder.endpoint_id(), TestFixture::meta(1), &fx.bundle)
            .await
            .expect("cold invoke");
        println!(
            "[loopback_e2e] cold_wire_bytes={} B (payload={} B)",
            cold_out.initial_wire_bytes,
            fx.bundle.encode_dag_cbor().expect("cbor").len()
        );
        assert!(
            cold_out.initial_wire_bytes <= 1000,
            "cold frame exceeded 1000 B: {} B",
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

        // 2) Warm CID-referenced CompactCborBundle (~452 B payload, <= 480 B total wire frame).
        let warm_out = presenter
            .invoke_warm(
                responder.endpoint_id(),
                TestFixture::meta(2),
                &fx.compact,
                &fx.local_blobs,
            )
            .await
            .expect("warm invoke");
        println!(
            "[loopback_e2e] warm_wire_bytes={} B (payload={} B)",
            warm_out.initial_wire_bytes,
            fx.compact.encode_compact_cbor().expect("compact").len()
        );
        assert!(
            warm_out.initial_wire_bytes <= 480,
            "warm frame exceeded 480 B: {} B",
            warm_out.initial_wire_bytes
        );
        assert_eq!(warm_out.receipt.decision, DecisionKind::Permit);
        assert_eq!(warm_out.receipt.deny_reason, None);
        assert!(
            warm_out.hydrated_cids.is_empty(),
            "warm call after cold warm-up must hit CidCache with zero hydration RTTs"
        );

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
        let out = presenter
            .invoke_warm(
                responder.endpoint_id(),
                TestFixture::meta(10),
                &fx.compact,
                &fx.local_blobs,
            )
            .await
            .expect("warm invoke with 1-RTT hydration");
        let hydrate_bytes = out
            .hydration_wire_bytes
            .expect("expected 0x05 HydrateBlobs frame on cache miss");
        println!(
            "[loopback_e2e] warm_0x01_bytes={} B, hydrate_0x05_blobs_only_bytes={} B (saved ~{} B vs duplicate warm bundle)",
            out.initial_wire_bytes, hydrate_bytes, out.initial_wire_bytes
        );
        assert!(out.initial_wire_bytes <= 480);
        // Blobs-only 0x05 omits the duplicate ~458 B warm bundle and InvokeMeta.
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
        let hit = presenter
            .invoke_warm(
                responder.endpoint_id(),
                TestFixture::meta(11),
                &fx.compact,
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
        let tampered_out = presenter
            .invoke_warm_with_hydrator(
                responder.endpoint_id(),
                TestFixture::meta(20),
                &fx.compact,
                |missing| {
                    let mut out = Vec::with_capacity(missing.len());
                    for (idx, cid) in missing.iter().enumerate() {
                        let mut raw = fx.local_blobs.get(cid).expect("blob").clone();
                        if idx == 0 {
                            raw[0] ^= 0xFF;
                        }
                        out.push(raw);
                    }
                    out
                },
            )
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
        let deny_out = presenter
            .invoke_warm(
                responder.endpoint_id(),
                forbid_meta,
                &fx.compact,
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

        // 3) Unregistered peer attempting self-asserted IssuerCard hydration for an unknown DID
        //    on Tier::Low MUST be rejected and MUST NOT poison CidCache.
        let rogue_did: Did = 9999;
        let rogue_seed = deterministic_seed(rogue_did, 33);
        let kp_rogue = DaemonKeypair::from_seed(rogue_did, rogue_seed);
        let mut rogue_reg = KeyRegistry::new();
        rogue_reg.register_keypair(&kp_rogue);

        let rogue_del = SignedDelegation::sign(
            &kp_rogue,
            DelegationBody {
                issuer: rogue_did,
                audience: rogue_did,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: 0x01,
                }],
                not_before: NOW_TS - 10,
                expiry: NOW_TS + 600,
                parent_cid: None,
            },
        )
        .expect("sign rogue delegation");
        let rogue_bundle = CapabilityBundle {
            chain: vec![rogue_del],
            witnesses: vec![],
            history_merkle_root: None,
            presence: None,
        };
        let rogue_warm =
            build_warm_cache_artifacts(&rogue_bundle, &rogue_reg).expect("rogue warm artifacts");
        let rogue_compact = CompactCborBundle::from_capability_bundle(
            &rogue_bundle,
            rogue_warm.issuer_card_cid,
            rogue_warm.witness_set_cid,
        );
        let rogue_node = DaemonNode::spawn(DaemonNodeConfig {
            did: rogue_did,
            secret_seed: rogue_seed,
            initial_state: fx.base_state.clone(),
            registry: rogue_reg,
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            root_did_bytes: ROOT_TOPIC_TAG.to_vec(),
            root_did: Some(ROOT_DID),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
        })
        .await
        .expect("spawn rogue node");

        let rogue_meta = InvokeMeta {
            request_id: 22,
            target_resource_id: 1,
            tier: Tier::Low,
            biometric_recent: false,
            policy_forbid_flag: false,
            required_scope: None,
        };
        let rogue_out = rogue_node
            .invoke_warm(
                responder.endpoint_id(),
                rogue_meta,
                &rogue_compact,
                &rogue_warm.blobs,
            )
            .await
            .expect("rogue invoke");
        assert_eq!(rogue_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            rogue_out.receipt.deny_reason,
            Some(DenyReason::InvalidSignature)
        );
        assert_eq!(
            responder.cid_cache_len(),
            0,
            "unauthenticated DID self-hydration MUST NOT poison CidCache"
        );
        rogue_node.shutdown().await.expect("shutdown rogue");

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
        // Connect with IMPOSTOR_DID's Ed25519 key while presenting PRESENTER_DID's valid chain.
        let impostor = fx
            .spawn_loopback_node(IMPOSTOR_DID, fx.seed_impostor, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        assert_ne!(
            impostor.keypair().public_key_bytes(),
            fx.kp_presenter.public_key_bytes()
        );

        let out = impostor
            .invoke_cold(responder.endpoint_id(), TestFixture::meta(30), &fx.bundle)
            .await
            .expect("impostor invoke");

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

        impostor.shutdown().await.expect("shutdown impostor");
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

        // Ensure gossip overlay links are active before timing revocation convergence.
        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&revoker).await;

        // Warm cache & confirm initial Warm Permit.
        let cold_ok = presenter
            .invoke_cold(responder.endpoint_id(), TestFixture::meta(40), &fx.bundle)
            .await
            .expect("initial cold");
        assert_eq!(cold_ok.receipt.decision, DecisionKind::Permit);

        let warm_ok = presenter
            .invoke_warm(
                responder.endpoint_id(),
                TestFixture::meta(41),
                &fx.compact,
                &fx.local_blobs,
            )
            .await
            .expect("initial warm");
        assert!(warm_ok.initial_wire_bytes <= 480);
        assert_eq!(warm_ok.receipt.decision, DecisionKind::Permit);

        // Broadcast signed revocation of leaf delegation CID `d2.cid` from root authority.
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

        // Re-sending the exact same warm CompactCborBundle must now Deny with RevokedCid.
        let warm_blocked = presenter
            .invoke_warm(
                responder.endpoint_id(),
                TestFixture::meta(42),
                &fx.compact,
                &fx.local_blobs,
            )
            .await
            .expect("post-revocation warm invoke");
        assert!(warm_blocked.initial_wire_bytes <= 480);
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
        let baseline = presenter
            .invoke_cold(responder.endpoint_id(), TestFixture::meta(50), &fx.bundle)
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
        let with_equiv = presenter
            .invoke_warm(
                responder.endpoint_id(),
                TestFixture::meta(51),
                &fx.compact,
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
        let reduced_bundle = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: single_witness,
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let reduced_out = presenter
            .invoke_cold(
                responder.endpoint_id(),
                TestFixture::meta(52),
                &reduced_bundle,
            )
            .await
            .expect("invoke with reduced witness set");
        assert_eq!(reduced_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            reduced_out.receipt.deny_reason,
            Some(DenyReason::InsufficientWitnessQuorum)
        );

        // Keep unused fixture fields referenced for clarity.
        let _ = (
            &fx.kp_delegate,
            &fx.kp_responder,
            &fx.kp_impostor,
            &fx.kp_w1,
            &fx.genesis_epoch,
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
        let baseline_cold = old_glasses
            .invoke_cold(car.endpoint_id(), TestFixture::meta(70), &fx.bundle)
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
        let pre_rot_new = new_glasses
            .invoke_cold(car.endpoint_id(), TestFixture::meta(71), &fx.bundle)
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

        // Gossip signed KeyRotationRecord (signed by retiring key) from old_glasses -> car.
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
        let retired_out = old_glasses
            .invoke_warm(
                car.endpoint_id(),
                TestFixture::meta(72),
                &fx.compact,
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

        // Post-rotation: new_glasses (EndpointId == new_pubkey) unlocks car with cold -> warm 458 B Permit!
        let new_cold = new_glasses
            .invoke_cold(car.endpoint_id(), TestFixture::meta(73), &fx.bundle)
            .await
            .expect("new_glasses cold invoke");
        assert_eq!(new_cold.receipt.decision, DecisionKind::Permit);
        assert_eq!(new_cold.receipt.deny_reason, None);

        let new_warm = new_glasses
            .invoke_warm(
                car.endpoint_id(),
                TestFixture::meta(74),
                &fx.compact,
                &fx.local_blobs,
            )
            .await
            .expect("new_glasses warm invoke");
        assert!(
            new_warm.initial_wire_bytes <= 480,
            "warm frame exceeded 480 B: {} B",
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

        // Mark latest version seen before broadcasting conflicting rot_b.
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

        // Subsequent intent from new_glasses_1 (whose key matches car's registry) MUST fail closed
        // with Deny(EquivocatingActor).
        let blocked = new_glasses_1
            .invoke_cold(car.endpoint_id(), TestFixture::meta(80), &fx.bundle)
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
            .spawn_loopback_node_with_sensor(
                WITNESS_1_DID,
                fx.seed_w1,
                lookup.clone(),
                vec![],
                Some(Arc::new(StaticRangingSensor::new(110))),
            )
            .await;
        let witness_2 = fx
            .spawn_loopback_node_with_sensor(
                WITNESS_2_DID,
                fx.seed_w2,
                lookup.clone(),
                vec![],
                Some(Arc::new(StaticRangingSensor::new(125))),
            )
            .await;
        let glasses = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;

        lookup.add_endpoint_info(car.endpoint_addr());
        lookup.add_endpoint_info(witness_1.endpoint_addr());
        lookup.add_endpoint_info(witness_2.endpoint_addr());
        lookup.add_endpoint_info(glasses.endpoint_addr());

        // 1) Verify an unregistered caller querying witness-1 is rejected via channel binding (403).
        let rogue_did: Did = 9999;
        let rogue_seed = deterministic_seed(rogue_did, 99);
        let rogue_node = DaemonNode::spawn(DaemonNodeConfig {
            did: rogue_did,
            secret_seed: rogue_seed,
            initial_state: fx.base_state.clone(),
            registry: KeyRegistry::new(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            root_did_bytes: ROOT_TOPIC_TAG.to_vec(),
            root_did: Some(ROOT_DID),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
        })
        .await
        .expect("spawn rogue caller");

        let spoofed_challenge =
            WitnessChallenge::new(PRESENTER_DID, [0x42; 16], fx.epoch_cid, NOW_TS);
        let (rogue_resp, rogue_close) = rogue_node
            .request_witness_receipt(witness_1.endpoint_id(), spoofed_challenge)
            .await
            .expect("rogue witness query");
        assert_eq!(
            rogue_resp,
            WitnessResponse::Rejected {
                code: CHANNEL_BINDING_CLOSE_CODE,
                reason: "channel-binding-mismatch".to_owned(),
            }
        );
        match rogue_close {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, CHANNEL_BINDING_CLOSE_CODE.into());
                assert_eq!(close.reason.as_ref(), CHANNEL_BINDING_CLOSE_REASON);
            }
            other => {
                panic!("expected 403 channel-binding-mismatch close on witness, got {other:?}")
            }
        }

        let unknown_did_challenge =
            WitnessChallenge::new(rogue_did, [0x43; 16], fx.epoch_cid, NOW_TS);
        let (unknown_resp, _) = rogue_node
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
        rogue_node.shutdown().await.expect("shutdown rogue");

        // 2) glasses collects 2 live Ed25519-signed WitnessReceipts concurrently over DAEMON_WITNESS_ALPN
        //    using QuicWitnessProvider (implementing WitnessProvider) — holding ZERO witness private keys.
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

        // 3) Assemble CapabilityBundle + CompactCborBundle using live receipts and unlock car
        //    with a warm 458 B bundle + Cedar Permit!
        let live_bundle = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: live_receipts,
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let live_warm_artifacts =
            build_warm_cache_artifacts(&live_bundle, &fx.registry).expect("warm artifacts");
        let live_compact = CompactCborBundle::from_capability_bundle(
            &live_bundle,
            live_warm_artifacts.issuer_card_cid,
            live_warm_artifacts.witness_set_cid,
        );

        // First call hydrates via 1-RTT blobs-only 0x05 and warms car's CidCache.
        let hydrate_out = glasses
            .invoke_warm(
                car.endpoint_id(),
                TestFixture::meta(90),
                &live_compact,
                &live_warm_artifacts.blobs,
            )
            .await
            .expect("live witness warm invoke with hydration");
        assert!(hydrate_out.initial_wire_bytes <= 480);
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

        // Second call is a 0-RTT warm 458 B cache hit with Cedar Permit!
        let warm_hit = glasses
            .invoke_warm(
                car.endpoint_id(),
                TestFixture::meta(91),
                &live_compact,
                &live_warm_artifacts.blobs,
            )
            .await
            .expect("live witness warm 0-RTT hit");
        println!(
            "[loopback_e2e] live_quic_witness_warm_bytes={} B, verified_witnesses={}",
            warm_hit.initial_wire_bytes,
            warm_hit
                .receipt
                .cedar_receipt
                .receipt
                .verified_witness_count
        );
        assert!(warm_hit.initial_wire_bytes <= 480);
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
