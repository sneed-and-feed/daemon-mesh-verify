//! Live offline-first loopback E2E tests for `mesh-iroh` (v0.0.6).
//!
//! All 21 tests run strictly on `127.0.0.1:0` with `presets::Minimal` + `RelayMode::Disabled`,
//! `MemoryLookup`, virtual clocks, verified owner-root `RootTrustManifest`s with mandatory
//! non-zero BLAKE3 successor commitments, signed challenge-bound `UserPresenceAttestation`s,
//! 2-step timed nonce-echo distance-bounding on `DAEMON_WITNESS_ALPN`, uniform 640 B / 1,280 B
//! padded cells on `DAEMON_AUTH_ALPN`, abstract `SessionBinding` decoupling, live 256-bit `Cid`
//! revocation, fixed-size 256 B epoch-AAD authenticated encrypted gossip envelopes with bounded
//! overlap key rotation, mixed Human+Device guardian recovery, active-root veto burn & cooldown,
//! and root equivocation lock.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::ConnectionError;
use mesh_iroh::cache::{CidCache, build_warm_cache_artifacts};
use mesh_iroh::enrollment::{
    DeviceRole, EnrollmentError, RootTrustManifest, VerifiedTrustManifest,
};
use mesh_iroh::gossip::{
    ArtifactStore, BLINDED_GOSSIP_SENDER_SALT_BYTES, BLINDED_GOSSIP_WIRE_BYTES,
    BlindedGossipEnvelope, GossipDelta, GossipError, GossipKeyMode, GossipKeyRing,
    MAX_RATCHET_SKIP, SignedFaultEvidence, SignedRootFaultEvidence, derive_sender_ratchet_root,
    derive_static_subroot, extract_ratchet_step_from_nonce,
};
#[cfg(feature = "pq-mldsa")]
use mesh_iroh::gossip::{
    CID_ANNOUNCE_KIND_GOSSIP_REKEY, CID_ANNOUNCE_KIND_REVOCATION, GossipKemKeypair,
    GossipRekeyBundle, MLKEM768_CIPHERTEXT_BYTES,
};
use mesh_iroh::handler::{
    CHANNEL_BINDING_CLOSE_CODE, CHANNEL_BINDING_CLOSE_REASON, DaemonAuthHandler,
    SharedDaemonContext,
};
use mesh_iroh::root_recovery::{
    GuardianRecoveryProposal, RootRecoveryError, RootSuccessorRotation, RootTransitionBundle,
    RootTransitionOutcome, RootTrustLedger,
};
use mesh_iroh::rotation::{KeyRotationLedger, KeyRotationRecord, RotationError};
use mesh_iroh::store::{CHECKPOINT_FILENAME, JOURNAL_FILENAME, StoreError};
use mesh_iroh::transport::TransportMode;
use mesh_iroh::wire::{DAEMON_AUTH_ALPN, InvokeMeta, compute_intent_challenge_cid};
use mesh_iroh::witness::{
    LoopbackWitnessProvider, QuicWitnessProvider, RangingSensor, StaticRangingSensor, VirtualClock,
    WitnessChallenge, WitnessError, WitnessProvider, WitnessResponse,
};
use mesh_iroh::{
    CELL_COLD_BYTES, CELL_WARM_BYTES, DaemonNode, DaemonNodeConfig, Ed25519SessionBindingVerifier,
    NodeError, PqEnforcementPolicy, SessionBinding, SessionBindingVerifier,
    classical_only_crypto_provider, is_pq_kem_negotiated, negotiated_kx_group,
};
#[cfg(feature = "pq-mldsa")]
use mesh_iroh::{
    CELL_PQ_WARM_BYTES, TlsExporterSessionBindingVerifier, WireProfile, sign_tls_exporter_binding,
};
#[cfg(feature = "pq-mldsa")]
use sim_core::{
    AgileKeypair, CryptoError, PublicKeyMaterial, WitnessReceiptBody,
    compute_successor_commitment_agile, verify_hardware_attestation,
};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, DEFAULT_RECOVERY_DELAY_EPOCHS,
    DEFAULT_VETO_COOLDOWN_EPOCHS, DOMAIN_EPOCH, DaemonKeypair, DecisionKind, DelegationBody,
    DenyReason, Did, EnclaveKind, EpochHeader, GuardianApprovalBody, GuardianClass, Hash,
    KeyRegistry, ListOracle, MockHardwareEnclaveSigner, NodeState, RecoveryVetoBody,
    RevocationBody, ScopeEntry, Sig, SigAlg, SignedDelegation, SignedGuardianApproval,
    SignedRecoveryVeto, SignedRevocation, SignedUserPresenceAttestation, SignedWitnessReceipt,
    SignerBackend, Tier, Timestamp, UserPresenceBody, blake3_cid, compute_successor_commitment,
    detect_equivocation, epoch_payload_hash,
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

        // Explicit owner-root enrollment ceremony producing a verified RootTrustManifest
        // with mandatory non-zero BLAKE3 successor_commitment.
        let kp_root_succ = DaemonKeypair::from_seed(
            ROOT_DID,
            deterministic_seed(ROOT_DID, salt.wrapping_add(100)),
        );
        let succ_comm = compute_successor_commitment(&kp_root_succ.public_key_bytes());
        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, ROOT_TOPIC_TAG, &[salt]);
        let mut raw_manifest =
            RootTrustManifest::new(&kp_root, ROOT_TOPIC_TAG.to_vec(), gossip_key, succ_comm);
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
            root_hash: Hash::from(epoch_cid),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: Hash::ZERO,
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
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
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
        InvokeMeta::new(request_id, 1, Tier::High)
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
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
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
        assert_eq!(
            cold_out.initial_wire_bytes, CELL_COLD_BYTES,
            "cold depth-2 frame must pad to CELL_COLD_BYTES (1280 B): {} B",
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

        // 2) Warm Tier::High WITH signed UserPresenceAttestation (0-RTT cache hit, padded to 640 B).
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
        assert_eq!(
            warm_high.initial_wire_bytes, CELL_WARM_BYTES,
            "warm frame with presence must pad to CELL_WARM_BYTES (640 B): {} B",
            warm_high.initial_wire_bytes
        );
        assert_eq!(warm_high.receipt.decision, DecisionKind::Permit);
        assert_eq!(warm_high.receipt.deny_reason, None);
        assert!(
            warm_high.hydrated_cids.is_empty(),
            "warm call after cold warm-up must hit CidCache with zero hydration RTTs"
        );

        // 3) Warm Tier::Medium WITHOUT presence keeps exact 452 B compact payload and pads to identical 640 B wire cell.
        let meta_warm_med = InvokeMeta::new(3, 1, Tier::Medium);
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
        assert_eq!(
            warm_med.initial_wire_bytes, CELL_WARM_BYTES,
            "warm frame without presence must pad to CELL_WARM_BYTES (640 B): {} B",
            warm_med.initial_wire_bytes
        );
        assert_eq!(
            warm_med.initial_wire_bytes, warm_high.initial_wire_bytes,
            "warm frames with and without presence must occupy identical 640 B wire cells"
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
        assert_eq!(out.initial_wire_bytes, CELL_WARM_BYTES);
        assert_eq!(
            hydrate_bytes, CELL_WARM_BYTES,
            "blobs-only 0x05 frame must pad to CELL_WARM_BYTES (640 B): {hydrate_bytes} B"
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
        assert_eq!(tampered_out.initial_wire_bytes, CELL_WARM_BYTES);
        assert_eq!(tampered_hydrate_bytes, CELL_WARM_BYTES);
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
        let unenrolled_succ =
            DaemonKeypair::from_seed(unenrolled_did, deterministic_seed(unenrolled_did, 99));
        let unenrolled_manifest = RootTrustManifest::new(
            &kp_unenrolled,
            b"did:daemon-mesh:separate-root:9999".to_vec(),
            unenrolled_gossip_key,
            compute_successor_commitment(&unenrolled_succ.public_key_bytes()),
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
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn unenrolled node");

        let unenrolled_meta = InvokeMeta::new(22, 1, Tier::Low);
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
        assert_eq!(warm_ok.initial_wire_bytes, CELL_WARM_BYTES);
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
        let target_hash = Hash::from(fx.d2.cid);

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
                    .contains(&target_hash)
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
        assert!(
            responder.revoked_full_cids_snapshot().contains(&fx.d2.cid),
            "verified gossip revocation must record full 256-bit target_cid"
        );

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
        assert_eq!(warm_blocked.initial_wire_bytes, CELL_WARM_BYTES);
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
            root_hash: Hash::from_u64(111_111),
            sig: Sig {
                signer: WITNESS_1_DID,
                payload_hash: Hash::ZERO,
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
            root_hash: Hash::from_u64(222_222),
            sig: Sig {
                signer: WITNESS_1_DID,
                payload_hash: Hash::ZERO,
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
        assert_eq!(
            new_warm.initial_wire_bytes, CELL_WARM_BYTES,
            "warm frame must pad to CELL_WARM_BYTES (640 B): {} B",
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
        let sep_succ =
            DaemonKeypair::from_seed(unenrolled_did, deterministic_seed(unenrolled_did, 100));
        let sep_manifest = RootTrustManifest::new(
            &kp_unenrolled,
            b"did:daemon-mesh:separate:9999".to_vec(),
            sep_key,
            compute_successor_commitment(&sep_succ.public_key_bytes()),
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
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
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
        assert_eq!(hydrate_out.initial_wire_bytes, CELL_WARM_BYTES);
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
        assert_eq!(warm_hit.initial_wire_bytes, CELL_WARM_BYTES);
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
            let meta = InvokeMeta::new(req_id, 1, tier);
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
            witnesses: vec![ok_receipts[0].clone()],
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
        let wrong_succ = DaemonKeypair::from_seed(wrong_did, deterministic_seed(wrong_did, 112));
        let wrong_manifest = RootTrustManifest::new(
            &kp_wrong,
            ROOT_TOPIC_TAG.to_vec(),
            wrong_gossip_key,
            compute_successor_commitment(&wrong_succ.public_key_bytes()),
        )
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
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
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
        let target_hash = Hash::from(fx.d2.cid);

        let env_rev = revoker
            .gossip()
            .seal_delta(&GossipDelta::RevocationNotice(signed_rev.clone()))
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
            .broadcast_revocation(signed_rev.clone())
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
                .contains(&target_hash),
            "wrong-key gossip MUST NOT modify NodeState"
        );
        assert_eq!(responder.gossip().metrics().applied_revocations, 0);

        // 3) Tampered 256 B envelope (1-bit ciphertext flip on valid-key envelope) MUST also be rejected.
        let prev_rejected = responder.gossip().metrics().rejected_invalid_messages;
        let _ = version_rx.borrow_and_update();
        let mut tampered_wire = raw_rev;
        tampered_wire[64] ^= 0x01;
        assert!(
            BlindedGossipEnvelope::open(
                fx.manifest.mesh_gossip_key(),
                fx.manifest.root_epoch(),
                &tampered_wire,
            )
            .is_err()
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
                .contains(&target_hash),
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
                    .contains(&target_hash)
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

// ---------------------------------------------------------------------------
// Wave 5 (v0.0.5) Owner-Root Rotation, Mixed-Class Guardian Recovery,
// Old-Root Veto Burn & Cooldown, Root Equivocation & Split-Brain Tests (13-17)
// ---------------------------------------------------------------------------

const GUARDIAN_HUMAN_1_DID: Did = 4001;
const GUARDIAN_HUMAN_2_DID: Did = 4002;
const GUARDIAN_DEVICE_1_DID: Did = 4003;
const GUARDIAN_DEVICE_2_DID: Did = 4004;
const EXTRA_WITNESS_DID: Did = 1003;
const EXTRA_AUTH_DID: Did = 2002;

struct RootRecoveryFixture {
    kp_root0: DaemonKeypair,
    kp_root1: DaemonKeypair,
    kp_root2: DaemonKeypair,
    kp_delegate: DaemonKeypair,
    kp_monitor: DaemonKeypair,
    kp_auth: DaemonKeypair,
    kp_gh1: DaemonKeypair,
    kp_gh2: DaemonKeypair,
    kp_gd1: DaemonKeypair,
    kp_gd2: DaemonKeypair,
    seed_presenter: [u8; 32],
    seed_responder: [u8; 32],
    seed_monitor: [u8; 32],
    seed_other_peer: [u8; 32],
    genesis_manifest: VerifiedTrustManifest,
    epoch_cid: Cid,
    base_state: NodeState,
    d1_e0: SignedDelegation,
    d2_e0: SignedDelegation,
    witnesses: Vec<SignedWitnessReceipt>,
}

impl RootRecoveryFixture {
    fn new(salt: u8, initial_checkpoint_epoch: u64) -> Self {
        let seed_root0 = deterministic_seed(ROOT_DID, salt);
        let seed_root1 = deterministic_seed(ROOT_DID, salt.wrapping_add(50));
        let seed_root2 = deterministic_seed(ROOT_DID, salt.wrapping_add(100));
        let seed_delegate = deterministic_seed(DELEGATE_DID, salt);
        let seed_presenter = deterministic_seed(PRESENTER_DID, salt);
        let seed_responder = deterministic_seed(RESPONDER_DID, salt);
        let seed_monitor = deterministic_seed(MONITOR_DID, salt);
        let seed_other_peer = deterministic_seed(OTHER_PEER_DID, salt);
        let seed_w1 = deterministic_seed(WITNESS_1_DID, salt);
        let seed_w2 = deterministic_seed(WITNESS_2_DID, salt);
        let seed_w_extra = deterministic_seed(EXTRA_WITNESS_DID, salt);
        let seed_auth = deterministic_seed(AUTHENTICATOR_DID, salt);
        let seed_auth_extra = deterministic_seed(EXTRA_AUTH_DID, salt);
        let seed_gh1 = deterministic_seed(GUARDIAN_HUMAN_1_DID, salt);
        let seed_gh2 = deterministic_seed(GUARDIAN_HUMAN_2_DID, salt);
        let seed_gd1 = deterministic_seed(GUARDIAN_DEVICE_1_DID, salt);
        let seed_gd2 = deterministic_seed(GUARDIAN_DEVICE_2_DID, salt);

        let kp_root0 = DaemonKeypair::from_seed(ROOT_DID, seed_root0);
        let kp_root1 = DaemonKeypair::from_seed(ROOT_DID, seed_root1);
        let kp_root2 = DaemonKeypair::from_seed(ROOT_DID, seed_root2);
        let kp_delegate = DaemonKeypair::from_seed(DELEGATE_DID, seed_delegate);
        let kp_presenter = DaemonKeypair::from_seed(PRESENTER_DID, seed_presenter);
        let kp_responder = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);
        let kp_monitor = DaemonKeypair::from_seed(MONITOR_DID, seed_monitor);
        let kp_other_peer = DaemonKeypair::from_seed(OTHER_PEER_DID, seed_other_peer);
        let kp_w1 = DaemonKeypair::from_seed(WITNESS_1_DID, seed_w1);
        let kp_w2 = DaemonKeypair::from_seed(WITNESS_2_DID, seed_w2);
        let kp_w_extra = DaemonKeypair::from_seed(EXTRA_WITNESS_DID, seed_w_extra);
        let kp_auth = DaemonKeypair::from_seed(AUTHENTICATOR_DID, seed_auth);
        let kp_auth_extra = DaemonKeypair::from_seed(EXTRA_AUTH_DID, seed_auth_extra);
        let kp_gh1 = DaemonKeypair::from_seed(GUARDIAN_HUMAN_1_DID, seed_gh1);
        let kp_gh2 = DaemonKeypair::from_seed(GUARDIAN_HUMAN_2_DID, seed_gh2);
        let kp_gd1 = DaemonKeypair::from_seed(GUARDIAN_DEVICE_1_DID, seed_gd1);
        let kp_gd2 = DaemonKeypair::from_seed(GUARDIAN_DEVICE_2_DID, seed_gd2);

        let gossip_key_e0 =
            RootTrustManifest::derive_epoch_gossip_key(ROOT_DID, 0, ROOT_TOPIC_TAG, &[salt]);
        let comm_e1 = compute_successor_commitment(&kp_root1.public_key_bytes());
        let mut raw =
            RootTrustManifest::new(&kp_root0, ROOT_TOPIC_TAG.to_vec(), gossip_key_e0, comm_e1);

        // Verify empty successor commitment is rejected on genesis manifest.
        let mut bad_zero_comm = raw.clone();
        bad_zero_comm.successor_commitment = Cid([0u8; 32]);
        assert!(matches!(
            bad_zero_comm.verify(),
            Err(EnrollmentError::EmptySuccessorCommitment)
        ));

        for (kp, role) in [
            (&kp_delegate, DeviceRole::Presenter),
            (&kp_presenter, DeviceRole::Presenter),
            (&kp_responder, DeviceRole::Actuator),
            (&kp_monitor, DeviceRole::Actuator),
            (&kp_other_peer, DeviceRole::Presenter),
            (&kp_w1, DeviceRole::ProximityWitness),
            (&kp_w2, DeviceRole::ProximityWitness),
            (&kp_w_extra, DeviceRole::ProximityWitness),
            (&kp_auth, DeviceRole::UserPresenceAuthenticator),
            (&kp_auth_extra, DeviceRole::UserPresenceAuthenticator),
        ] {
            raw.enroll(
                &kp_root0,
                kp.did(),
                kp.public_key_bytes(),
                [role],
                NOW_TS - 500,
            )
            .expect("enroll device");
        }
        for (kp, gclass) in [
            (&kp_gh1, GuardianClass::Human),
            (&kp_gh2, GuardianClass::Human),
            (&kp_gd1, GuardianClass::Device),
            (&kp_gd2, GuardianClass::Device),
        ] {
            raw.enroll_guardian(
                &kp_root0,
                kp.did(),
                kp.public_key_bytes(),
                gclass,
                NOW_TS - 500,
            )
            .expect("enroll guardian");
        }
        raw.set_recovery_policy(
            &kp_root0,
            2,
            DEFAULT_RECOVERY_DELAY_EPOCHS,
            DEFAULT_VETO_COOLDOWN_EPOCHS,
        )
        .expect("set recovery policy");

        let genesis_manifest = raw.verify().expect("verify genesis manifest");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, &[b'v', b'5', salt]);
        let mut genesis_epoch = EpochHeader {
            author: ROOT_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 10,
            root_hash: Hash::from(epoch_cid),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

        let d1_e0 = SignedDelegation::sign(
            &kp_root0,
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
        .expect("sign d1_e0");
        let d2_e0 = SignedDelegation::sign(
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
                parent_cid: Some(d1_e0.cid),
            },
        )
        .expect("sign d2_e0");

        let mut wp = LoopbackWitnessProvider::new();
        wp.add_witness(kp_w1.clone(), 110);
        wp.add_witness(kp_w2.clone(), 125);
        let witnesses = wp
            .collect_witnesses(PRESENTER_DID, epoch_cid, NOW_TS - 2)
            .expect("collect witnesses");

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch],
            equivocators: vec![],
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            current_checkpoint_epoch: initial_checkpoint_epoch,
            last_veto_epoch: None,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            known_root_manifests: vec![],
        };

        Self {
            kp_root0,
            kp_root1,
            kp_root2,
            kp_delegate,
            kp_monitor,
            kp_auth,
            kp_gh1,
            kp_gh2,
            kp_gd1,
            kp_gd2,
            seed_presenter,
            seed_responder,
            seed_monitor,
            seed_other_peer,
            genesis_manifest,
            epoch_cid,
            base_state,
            d1_e0,
            d2_e0,
            witnesses,
        }
    }

    fn build_epoch1_manifest(
        &self,
        new_root_kp: &DaemonKeypair,
        next_succ_pubkey: &[u8; 32],
        keep_dids: &BTreeSet<Did>,
        salt: &[u8],
    ) -> RootTrustManifest {
        let gossip_key_e1 =
            RootTrustManifest::derive_epoch_gossip_key(new_root_kp.did(), 1, ROOT_TOPIC_TAG, salt);
        let next_comm = compute_successor_commitment(next_succ_pubkey);
        let mut m1 = RootTrustManifest::new_for_epoch(
            new_root_kp,
            1,
            self.genesis_manifest.manifest_cid(),
            ROOT_TOPIC_TAG.to_vec(),
            gossip_key_e1,
            next_comm,
        );
        m1.carry_forward_devices(new_root_kp, &self.genesis_manifest, keep_dids, NOW_TS)
            .expect("carry forward devices");
        m1.carry_forward_guardians(new_root_kp, &self.genesis_manifest, NOW_TS)
            .expect("carry forward guardians");
        m1
    }

    fn default_keep_dids(&self) -> BTreeSet<Did> {
        BTreeSet::from([
            DELEGATE_DID,
            PRESENTER_DID,
            RESPONDER_DID,
            MONITOR_DID,
            WITNESS_1_DID,
            WITNESS_2_DID,
            AUTHENTICATOR_DID,
        ])
    }

    fn bundle_for_chain(
        &self,
        meta: &InvokeMeta,
        chain: Vec<SignedDelegation>,
        subject: Did,
    ) -> CapabilityBundle {
        let presence = if meta.tier == Tier::High {
            let scope = meta
                .required_scope
                .as_deref()
                .unwrap_or(&chain.last().expect("leaf").body.scope);
            let challenge_cid = compute_intent_challenge_cid(
                meta.request_id,
                meta.target_resource_id,
                subject,
                meta.tier,
                scope,
                Some(self.epoch_cid),
            )
            .expect("challenge cid");
            Some(
                SignedUserPresenceAttestation::sign(
                    &self.kp_auth,
                    UserPresenceBody {
                        authenticator: AUTHENTICATOR_DID,
                        subject,
                        challenge_cid,
                        attested_at: NOW_TS - 1,
                        user_verified: true,
                    },
                )
                .expect("sign presence"),
            )
        } else {
            None
        };
        CapabilityBundle {
            chain,
            witnesses: if meta.tier == Tier::High {
                self.witnesses.clone()
            } else {
                vec![]
            },
            history_merkle_root: Some(self.epoch_cid),
            presence,
        }
    }

    fn new_root_chain(&self, root_kp: &DaemonKeypair) -> Vec<SignedDelegation> {
        let d1 = SignedDelegation::sign(
            root_kp,
            DelegationBody {
                issuer: root_kp.did(),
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
        .expect("sign new d1");
        let d2 = SignedDelegation::sign(
            &self.kp_delegate,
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
        .expect("sign new d2");
        vec![d1, d2]
    }

    async fn spawn_node(
        &self,
        did: Did,
        seed: [u8; 32],
        lookup: MemoryLookup,
        bootstrap: Vec<iroh::EndpointId>,
    ) -> DaemonNode {
        DaemonNode::spawn(DaemonNodeConfig {
            did,
            secret_seed: seed,
            trust_manifest: self.genesis_manifest.clone(),
            initial_state: self.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: bootstrap,
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn wave5 node")
    }
}

/// Test 13: Instant planned pre-committed successor rotation, explicit carry-forward device drop
/// across KeyRegistry/trusted_witnesses/trusted_authenticators, bounded gossip key overlap,
/// old-root Tier::High denial (`StaleRootManifest`), and old-root Tier::Low/Medium grandfathering.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_planned_root_successor_rotation_and_carry_forward() {
    timeout(TEST_TIMEOUT, async {
        let fx = RootRecoveryFixture::new(13, 10);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        let monitor = fx
            .spawn_node(
                MONITOR_DID,
                fx.seed_monitor,
                lookup.clone(),
                vec![responder.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(monitor.endpoint_addr());

        let presenter = fx
            .spawn_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(presenter.endpoint_addr());

        let other_peer = fx
            .spawn_node(OTHER_PEER_DID, fx.seed_other_peer, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(other_peer.endpoint_addr());

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&monitor).await;

        // Pre-rotation: OTHER_PEER_DID is enrolled and permitted at Tier::Low; extra witness/auth present.
        assert!(responder.registry_key(OTHER_PEER_DID).is_some());
        assert!(
            responder
                .state_snapshot()
                .trusted_witnesses
                .contains(&EXTRA_WITNESS_DID)
        );
        assert!(
            responder
                .state_snapshot()
                .trusted_authenticators
                .contains(&EXTRA_AUTH_DID)
        );
        let other_del = SignedDelegation::sign(
            &fx.kp_root0,
            DelegationBody {
                issuer: ROOT_DID,
                audience: OTHER_PEER_DID,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: 0x01,
                }],
                not_before: NOW_TS - 100,
                expiry: NOW_TS + 1_000,
                parent_cid: None,
            },
        )
        .expect("sign other_peer del");
        let other_bundle = CapabilityBundle {
            chain: vec![other_del],
            witnesses: vec![],
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let other_pre = other_peer
            .invoke_cold(
                responder.endpoint_id(),
                InvokeMeta::new(1301, 1, Tier::Low),
                &other_bundle,
            )
            .await
            .expect("other pre-rotation invoke");
        assert_eq!(other_pre.receipt.decision, DecisionKind::Permit);

        // Construct epoch-1 manifest carrying forward ONLY default_keep_dids
        // (explicitly omitting OTHER_PEER_DID, EXTRA_WITNESS_DID, EXTRA_AUTH_DID).
        let keep_dids = fx.default_keep_dids();
        let m1 = fx.build_epoch1_manifest(
            &fx.kp_root1,
            &fx.kp_root2.public_key_bytes(),
            &keep_dids,
            b"epoch-1-rot",
        );
        let rot =
            RootSuccessorRotation::sign(&fx.kp_root1, 0, fx.genesis_manifest.manifest_cid(), m1)
                .expect("sign successor rotation")
                .with_prev_root_countersig(&fx.kp_root0)
                .expect("prev root countersig");

        // Instant activation (0 delay)!
        let outcome = responder
            .apply_successor_rotation(&rot)
            .expect("instant successor rotation");
        match outcome {
            RootTransitionOutcome::SuccessorRotated {
                new_epoch,
                dropped_dids,
                ..
            } => {
                assert_eq!(new_epoch, 1);
                assert!(dropped_dids.contains(&OTHER_PEER_DID));
                assert!(dropped_dids.contains(&EXTRA_WITNESS_DID));
                assert!(dropped_dids.contains(&EXTRA_AUTH_DID));
            }
            other => panic!("expected SuccessorRotated, got {other:?}"),
        }
        assert_eq!(responder.active_root_epoch(), 1);
        assert!(responder.registry_key(OTHER_PEER_DID).is_none());
        assert!(
            !responder
                .state_snapshot()
                .trusted_witnesses
                .contains(&EXTRA_WITNESS_DID)
        );
        assert!(
            !responder
                .state_snapshot()
                .trusted_authenticators
                .contains(&EXTRA_AUTH_DID)
        );

        // Omitted device is immediately denied on live QUIC invocation (channel-binding mismatch).
        let other_post = other_peer
            .invoke_cold(
                responder.endpoint_id(),
                InvokeMeta::new(1302, 1, Tier::Low),
                &other_bundle,
            )
            .await
            .expect("other post-rotation invoke");
        assert_eq!(other_post.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            other_post.receipt.deny_reason,
            Some(DenyReason::InvalidSignature)
        );

        // Old-root Tier::High chain from carried-forward presenter MUST be denied StaleRootManifest!
        let old_high_meta = InvokeMeta::new(1303, 1, Tier::High);
        let old_high_bundle = fx.bundle_for_chain(
            &old_high_meta,
            vec![fx.d1_e0.clone(), fx.d2_e0.clone()],
            PRESENTER_DID,
        );
        let old_high_out = presenter
            .invoke_cold(responder.endpoint_id(), old_high_meta, &old_high_bundle)
            .await
            .expect("old-root high invoke");
        assert_eq!(old_high_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            old_high_out.receipt.deny_reason,
            Some(DenyReason::StaleRootManifest)
        );

        // Old-root Tier::Low AND Tier::Medium chains from carried-forward presenter are grandfathered!
        for (req_id, tier) in [(1304, Tier::Low), (1305, Tier::Medium)] {
            let meta = InvokeMeta::new(req_id, 1, tier);
            let bundle = fx.bundle_for_chain(
                &meta,
                vec![fx.d1_e0.clone(), fx.d2_e0.clone()],
                PRESENTER_DID,
            );
            let out = presenter
                .invoke_cold(responder.endpoint_id(), meta, &bundle)
                .await
                .expect("old-root grandfathered invoke");
            assert_eq!(
                out.receipt.decision,
                DecisionKind::Permit,
                "old-root {tier:?} chain should be grandfathered until natural expiry"
            );
        }

        // New-root Tier::High chain is immediately Permitted!
        let new_high_meta = InvokeMeta::new(1306, 1, Tier::High);
        let new_high_bundle = fx.bundle_for_chain(
            &new_high_meta,
            fx.new_root_chain(&fx.kp_root1),
            PRESENTER_DID,
        );
        let new_high_out = presenter
            .invoke_cold(responder.endpoint_id(), new_high_meta, &new_high_bundle)
            .await
            .expect("new-root high invoke");
        assert_eq!(new_high_out.receipt.decision, DecisionKind::Permit);

        // Bounded gossip key overlap:
        // responder is now on gossip_key_e1 (with gossip_key_e0 in bounded overlap through cp 12).
        // monitor is still on gossip_key_e0 and broadcasts a pre-rotation revocation -> decrypts via overlap!
        assert_eq!(responder.gossip_key_ring_snapshot().overlap_keys().len(), 1);
        let mut version_rx = responder.gossip().subscribe_state_version();
        let rev_overlap = SignedRevocation::sign(
            &fx.kp_monitor,
            RevocationBody {
                target_cid: None,
                target_did: Some(7777),
                issuer: MONITOR_DID,
                timestamp: NOW_TS,
            },
        )
        .expect("sign overlap rev");
        monitor
            .broadcast_revocation(rev_overlap)
            .await
            .expect("broadcast pre-rotation revocation");

        timeout(Duration::from_secs(2), async {
            loop {
                if responder.state_snapshot().revoked_dids.contains(&7777)
                    && responder.gossip().metrics().overlap_key_decryptions >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("overlap pre-rotation gossip did not converge");

        // Advance responder past the bounded overlap window (10 + 2 = 12 -> 13):
        // old gossip_key_e0 is now evicted and subsequent old-key envelopes fail closed!
        responder
            .advance_checkpoint_epoch(13)
            .expect("advance past overlap");
        assert!(
            responder
                .gossip_key_ring_snapshot()
                .overlap_keys()
                .is_empty()
        );

        let prev_rejected = responder.gossip().metrics().rejected_invalid_messages;
        let _ = version_rx.borrow_and_update();
        let rev_expired_key = SignedRevocation::sign(
            &fx.kp_monitor,
            RevocationBody {
                target_cid: None,
                target_did: Some(8888),
                issuer: MONITOR_DID,
                timestamp: NOW_TS + 1,
            },
        )
        .expect("sign post-overlap rev");
        monitor
            .broadcast_revocation(rev_expired_key)
            .await
            .expect("broadcast retired-key rev");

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
        .expect("expired overlap key rejection not observed");
        assert!(!responder.state_snapshot().revoked_dids.contains(&8888));

        other_peer.shutdown().await.expect("shutdown other_peer");
        presenter.shutdown().await.expect("shutdown presenter");
        monitor.shutdown().await.expect("shutdown monitor");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

/// Test 14: Guardian-quorum recovery rejects homogeneous device-only and human-only subsets,
/// enforces `recovery_delay_epochs` (72 checkpoints, `RecoveryPending` on Tier::High), and
/// activates cleanly once unvetoed delay elapses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_guardian_quorum_enforces_mixed_human_device_and_delay() {
    timeout(TEST_TIMEOUT, async {
        let fx = RootRecoveryFixture::new(14, 100);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());
        let presenter = fx
            .spawn_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(presenter.endpoint_addr());

        let kp_recovered = DaemonKeypair::from_seed(ROOT_DID, deterministic_seed(ROOT_DID, 214));
        let keep_dids = fx.default_keep_dids();
        let m1 = fx.build_epoch1_manifest(
            &kp_recovered,
            &fx.kp_root2.public_key_bytes(),
            &keep_dids,
            b"epoch-1-recovery",
        );
        let m1_cid = m1.manifest_cid().expect("m1 cid");

        let sign_approval = |kp: &DaemonKeypair| {
            SignedGuardianApproval::sign(
                kp,
                GuardianApprovalBody {
                    guardian: kp.did(),
                    target_epoch: 1,
                    target_manifest_cid: m1_cid,
                },
            )
            .expect("sign guardian approval")
        };

        // 1) Device-only quorum (2 >= threshold, 0 Human) MUST be rejected!
        let dev_only = GuardianRecoveryProposal {
            prev_epoch: 0,
            prev_manifest_cid: fx.genesis_manifest.manifest_cid(),
            new_manifest: m1.clone(),
            approvals: vec![sign_approval(&fx.kp_gd1), sign_approval(&fx.kp_gd2)],
            initiated_at_checkpoint_epoch: 100,
            pq_pubkey: None,
        };
        assert!(matches!(
            responder.propose_guardian_recovery(&dev_only),
            Err(RootRecoveryError::HomogeneousGuardianQuorum {
                has_human: false,
                has_device: true
            })
        ));

        // 2) Human-only quorum (2 >= threshold, 0 Device) MUST be rejected!
        let human_only = GuardianRecoveryProposal {
            prev_epoch: 0,
            prev_manifest_cid: fx.genesis_manifest.manifest_cid(),
            new_manifest: m1.clone(),
            approvals: vec![sign_approval(&fx.kp_gh1), sign_approval(&fx.kp_gh2)],
            initiated_at_checkpoint_epoch: 100,
            pq_pubkey: None,
        };
        assert!(matches!(
            responder.propose_guardian_recovery(&human_only),
            Err(RootRecoveryError::HomogeneousGuardianQuorum {
                has_human: true,
                has_device: false
            })
        ));

        // 3) Mixed Human + Device quorum enters 72-checkpoint delay window (100 -> 172).
        let mixed = GuardianRecoveryProposal {
            prev_epoch: 0,
            prev_manifest_cid: fx.genesis_manifest.manifest_cid(),
            new_manifest: m1,
            approvals: vec![sign_approval(&fx.kp_gh1), sign_approval(&fx.kp_gd1)],
            initiated_at_checkpoint_epoch: 100,
            pq_pubkey: None,
        };
        let pending = responder
            .propose_guardian_recovery(&mixed)
            .expect("accept mixed guardian recovery");
        assert!(matches!(
            pending,
            RootTransitionOutcome::GuardianRecoveryPending {
                target_epoch: 1,
                start_epoch: 100,
                ready_at_epoch: 172,
                verified_guardians: 2,
                ..
            }
        ));

        // During delay (cp = 100 and cp = 171): Tier::High denied RecoveryPending, finalize rejected!
        responder
            .advance_checkpoint_epoch(171)
            .expect("advance to 171");
        assert!(matches!(
            responder.finalize_guardian_recovery(),
            Err(RootRecoveryError::RecoveryDelayNotElapsed {
                current_epoch: 171,
                ready_at_epoch: 172
            })
        ));
        let high_during = InvokeMeta::new(1401, 1, Tier::High);
        let bundle_during = fx.bundle_for_chain(
            &high_during,
            vec![fx.d1_e0.clone(), fx.d2_e0.clone()],
            PRESENTER_DID,
        );
        let out_during = presenter
            .invoke_cold(responder.endpoint_id(), high_during, &bundle_during)
            .await
            .expect("invoke during recovery delay");
        assert_eq!(out_during.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            out_during.receipt.deny_reason,
            Some(DenyReason::RecoveryPending)
        );

        // Advance to cp = 172 (100 + 72): recovery activates cleanly!
        responder
            .advance_checkpoint_epoch(172)
            .expect("advance to 172");
        let activated = responder
            .finalize_guardian_recovery()
            .expect("finalize unvetoed guardian recovery");
        assert!(matches!(
            activated,
            RootTransitionOutcome::GuardianRecoveryActivated { new_epoch: 1, .. }
        ));
        assert_eq!(responder.active_root_epoch(), 1);
        assert!(!responder.state_snapshot().recovery_pending);

        // New recovered root Tier::High chain is now Permitted over live QUIC!
        let high_after = InvokeMeta::new(1402, 1, Tier::High);
        let bundle_after =
            fx.bundle_for_chain(&high_after, fx.new_root_chain(&kp_recovered), PRESENTER_DID);
        let out_after = presenter
            .invoke_cold(responder.endpoint_id(), high_after, &bundle_after)
            .await
            .expect("invoke after recovery activation");
        assert_eq!(out_after.receipt.decision, DecisionKind::Permit);

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

/// Test 15: Active old-root `RecoveryVeto` (propagated via 256 B blinded gossip) burns the pending
/// recovery attempt, records `RootFaultEvidence`, rejects immediate retry during `veto_cooldown_epochs`,
/// rejects replay of the burned proposal CID, and allows fresh re-initiation after cooldown elapses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_root_veto_burns_recovery_and_enforces_cooldown() {
    timeout(TEST_TIMEOUT, async {
        let fx = RootRecoveryFixture::new(15, 100);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        let monitor = fx
            .spawn_node(
                MONITOR_DID,
                fx.seed_monitor,
                lookup.clone(),
                vec![responder.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(monitor.endpoint_addr());

        let presenter = fx
            .spawn_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(presenter.endpoint_addr());

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&monitor).await;

        let kp_rec_a = DaemonKeypair::from_seed(ROOT_DID, deterministic_seed(ROOT_DID, 215));
        let keep_dids = fx.default_keep_dids();
        let m1_a = fx.build_epoch1_manifest(
            &kp_rec_a,
            &fx.kp_root2.public_key_bytes(),
            &keep_dids,
            b"epoch-1-rec-a",
        );
        let m1_a_cid = m1_a.manifest_cid().expect("m1_a cid");

        let prop_a = GuardianRecoveryProposal {
            prev_epoch: 0,
            prev_manifest_cid: fx.genesis_manifest.manifest_cid(),
            new_manifest: m1_a,
            approvals: vec![
                SignedGuardianApproval::sign(
                    &fx.kp_gh1,
                    GuardianApprovalBody {
                        guardian: GUARDIAN_HUMAN_1_DID,
                        target_epoch: 1,
                        target_manifest_cid: m1_a_cid,
                    },
                )
                .expect("gh1"),
                SignedGuardianApproval::sign(
                    &fx.kp_gd1,
                    GuardianApprovalBody {
                        guardian: GUARDIAN_DEVICE_1_DID,
                        target_epoch: 1,
                        target_manifest_cid: m1_a_cid,
                    },
                )
                .expect("gd1"),
            ],
            initiated_at_checkpoint_epoch: 100,
            pq_pubkey: None,
        };
        responder
            .propose_guardian_recovery(&prop_a)
            .expect("propose recovery A");
        assert!(responder.state_snapshot().recovery_pending);

        // Active old root signs RecoveryVeto at checkpoint epoch 110 (inside 100..172)
        // and gossips it inside an exact 256 B BlindedGossipEnvelope!
        let veto = SignedRecoveryVeto::sign(
            &fx.kp_root0,
            RecoveryVetoBody {
                root_did: ROOT_DID,
                epoch: 0,
                target_manifest_cid: m1_a_cid,
                veto_checkpoint_epoch: 110,
            },
        )
        .expect("sign recovery veto");

        let veto_env = monitor
            .gossip()
            .seal_delta(&GossipDelta::RecoveryVetoNotice(veto.clone()))
            .expect("seal veto");
        let raw_veto = veto_env.to_bytes();
        assert_eq!(raw_veto.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(raw_veto.len(), 256);
        assert!(
            !raw_veto.windows(32).any(|w| w == m1_a_cid.as_bytes()),
            "256 B veto envelope must not expose target_manifest_cid in cleartext"
        );

        let mut version_rx = responder.gossip().subscribe_state_version();
        monitor
            .broadcast_recovery_veto(veto)
            .await
            .expect("broadcast veto");

        timeout(Duration::from_secs(2), async {
            loop {
                if !responder.state_snapshot().recovery_pending
                    && responder.state_snapshot().last_veto_epoch == Some(110)
                    && responder.gossip().metrics().applied_recovery_vetoes >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("recovery veto did not converge via 256 B blinded gossip");

        // RootFaultEvidence was raised on responder, and active root Tier::High resumes Permit!
        assert_eq!(responder.root_fault_evidence().len(), 1);
        assert!(!responder.state_snapshot().root_equivocated);
        let high_resumed = InvokeMeta::new(1501, 1, Tier::High);
        let bundle_resumed = fx.bundle_for_chain(
            &high_resumed,
            vec![fx.d1_e0.clone(), fx.d2_e0.clone()],
            PRESENTER_DID,
        );
        let out_resumed = presenter
            .invoke_cold(responder.endpoint_id(), high_resumed, &bundle_resumed)
            .await
            .expect("invoke after veto");
        assert_eq!(out_resumed.receipt.decision, DecisionKind::Permit);

        // Fresh proposal B during cooldown (110 + 23 = 133 < 134) MUST be rejected!
        let kp_rec_b = DaemonKeypair::from_seed(ROOT_DID, deterministic_seed(ROOT_DID, 216));
        let m1_b = fx.build_epoch1_manifest(
            &kp_rec_b,
            &fx.kp_root2.public_key_bytes(),
            &keep_dids,
            b"epoch-1-rec-b",
        );
        let m1_b_cid = m1_b.manifest_cid().expect("m1_b cid");
        let make_prop_b = |init_ep: u64| GuardianRecoveryProposal {
            prev_epoch: 0,
            prev_manifest_cid: fx.genesis_manifest.manifest_cid(),
            new_manifest: m1_b.clone(),
            approvals: vec![
                SignedGuardianApproval::sign(
                    &fx.kp_gh2,
                    GuardianApprovalBody {
                        guardian: GUARDIAN_HUMAN_2_DID,
                        target_epoch: 1,
                        target_manifest_cid: m1_b_cid,
                    },
                )
                .expect("gh2"),
                SignedGuardianApproval::sign(
                    &fx.kp_gd2,
                    GuardianApprovalBody {
                        guardian: GUARDIAN_DEVICE_2_DID,
                        target_epoch: 1,
                        target_manifest_cid: m1_b_cid,
                    },
                )
                .expect("gd2"),
            ],
            initiated_at_checkpoint_epoch: init_ep,
            pq_pubkey: None,
        };

        responder
            .advance_checkpoint_epoch(133)
            .expect("advance to 133");
        assert!(matches!(
            responder.propose_guardian_recovery(&make_prop_b(133)),
            Err(RootRecoveryError::VetoCooldownActive {
                last_veto_epoch: 110,
                cooldown_epochs: 24,
                current_epoch: 133
            })
        ));

        // Advance to 134 (110 + 24, cooldown elapsed):
        // - Replaying burned proposal A is strictly rejected (RecoveryAttemptBurned).
        // - Fresh proposal B succeeds cleanly!
        responder
            .advance_checkpoint_epoch(134)
            .expect("advance to 134");
        let mut replay_a = prop_a;
        replay_a.initiated_at_checkpoint_epoch = 134;
        assert!(matches!(
            responder.propose_guardian_recovery(&replay_a),
            Err(RootRecoveryError::RecoveryAttemptBurned { .. })
        ));
        let reinit = responder
            .propose_guardian_recovery(&make_prop_b(134))
            .expect("re-initiate recovery after cooldown");
        assert!(matches!(
            reinit,
            RootTransitionOutcome::GuardianRecoveryPending {
                start_epoch: 134,
                ready_at_epoch: 206,
                ..
            }
        ));

        presenter.shutdown().await.expect("shutdown presenter");
        monitor.shutdown().await.expect("shutdown monitor");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

/// Test 16: Same-epoch conflicting valid manifests set `root_equivocated = true`, gossip
/// `RootFaultEvidence` in exact 256 B `BlindedGossipEnvelope`, freeze `Tier::High` with
/// `DenyReason::RootEquivocation`, reject rollback (`RootEpochRollback`), and verify
/// split-brain partition healing to a higher verified `root_epoch`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_root_equivocation_freezes_tier_high_and_rejects_rollback() {
    timeout(TEST_TIMEOUT, async {
        let fx = RootRecoveryFixture::new(16, 20);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());

        let monitor = fx
            .spawn_node(
                MONITOR_DID,
                fx.seed_monitor,
                lookup.clone(),
                vec![responder.endpoint_id()],
            )
            .await;
        lookup.add_endpoint_info(monitor.endpoint_addr());

        let presenter = fx
            .spawn_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(presenter.endpoint_addr());

        let partition_peer = fx
            .spawn_node(OTHER_PEER_DID, fx.seed_other_peer, lookup.clone(), vec![])
            .await;

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&monitor).await;

        // 1) Rotate responder & monitor cleanly from epoch 0 -> epoch 1.
        let keep_dids = fx.default_keep_dids();
        let m1_a = fx.build_epoch1_manifest(
            &fx.kp_root1,
            &fx.kp_root2.public_key_bytes(),
            &keep_dids,
            b"epoch-1a",
        );
        let rot_1a =
            RootSuccessorRotation::sign(&fx.kp_root1, 0, fx.genesis_manifest.manifest_cid(), m1_a)
                .expect("sign rot 1a");

        responder
            .apply_successor_rotation(&rot_1a)
            .expect("responder epoch 0 -> 1");
        monitor
            .apply_successor_rotation(&rot_1a)
            .expect("monitor epoch 0 -> 1");

        // 2) Split-brain partition peer (at epoch 0) heals automatically to verified epoch 1!
        assert_eq!(partition_peer.active_root_epoch(), 0);
        let healed = partition_peer
            .heal_partition_with_transitions(&[RootTransitionBundle::Successor(rot_1a.clone())])
            .expect("heal partition peer to epoch 1");
        assert!(matches!(
            healed,
            RootTransitionOutcome::PartitionHealed {
                from_epoch: 0,
                to_epoch: 1,
                ..
            }
        ));
        assert_eq!(partition_peer.active_root_epoch(), 1);

        // 3) Rollback to epoch 0 MUST be rejected fail-closed both locally AND over live QUIC!
        let mut rollback_meta = InvokeMeta::new(1601, 1, Tier::High);
        rollback_meta.manifest_epoch = Some(0);
        let new_chain = fx.new_root_chain(&fx.kp_root1);
        let rollback_bundle = fx.bundle_for_chain(&rollback_meta, new_chain.clone(), PRESENTER_DID);
        let rollback_out = presenter
            .invoke_cold(responder.endpoint_id(), rollback_meta, &rollback_bundle)
            .await
            .expect("rollback invoke");
        assert_eq!(rollback_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            rollback_out.receipt.deny_reason,
            Some(DenyReason::RootEpochRollback)
        );

        // 4) Conflicting valid manifest at the SAME epoch 1 triggers root_equivocated = true!
        let kp_alt_next = DaemonKeypair::from_seed(ROOT_DID, deterministic_seed(ROOT_DID, 219));
        let m1_b = fx.build_epoch1_manifest(
            &fx.kp_root1,
            &kp_alt_next.public_key_bytes(),
            &keep_dids,
            b"epoch-1b-conflict",
        );
        let eq_outcome = monitor
            .ingest_root_manifest(&m1_b)
            .expect("detect same-epoch root equivocation");
        let evidence = match eq_outcome {
            RootTransitionOutcome::EquivocationDetected { evidence } => evidence,
            other => panic!("expected EquivocationDetected, got {other:?}"),
        };
        assert!(monitor.state_snapshot().root_equivocated);

        // Broadcast RootFaultEvidence inside exact 256 B BlindedGossipEnvelope (zero cleartext)!
        let signed_rf = SignedRootFaultEvidence::sign(&fx.kp_monitor, evidence, true, NOW_TS)
            .expect("sign root fault evidence");
        let rf_env = monitor
            .gossip()
            .seal_delta(&GossipDelta::RootFaultEvidenceNotice(signed_rf))
            .expect("seal root fault");
        let raw_rf = rf_env.to_bytes();
        assert_eq!(raw_rf.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(raw_rf.len(), 256);
        assert!(
            !raw_rf
                .windows(32)
                .any(|w| w == evidence.manifest_hash1.as_bytes()),
            "256 B root fault envelope must hide manifest_hash1"
        );

        let mut version_rx = responder.gossip().subscribe_state_version();
        monitor
            .broadcast_root_fault_evidence(signed_rf)
            .await
            .expect("broadcast root fault evidence");

        timeout(Duration::from_secs(2), async {
            loop {
                if responder.state_snapshot().root_equivocated
                    && responder.gossip().metrics().applied_root_faults >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("root equivocation fault did not converge via 256 B blinded gossip");

        // 5) Tier::High is frozen with DenyReason::RootEquivocation; equal-epoch conflict never auto-resolves.
        let frozen_meta = InvokeMeta::new(1602, 1, Tier::High);
        let frozen_bundle = fx.bundle_for_chain(&frozen_meta, new_chain, PRESENTER_DID);
        let frozen_out = presenter
            .invoke_cold(responder.endpoint_id(), frozen_meta, &frozen_bundle)
            .await
            .expect("invoke while root equivocated");
        assert_eq!(frozen_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            frozen_out.receipt.deny_reason,
            Some(DenyReason::RootEquivocation)
        );
        assert!(matches!(
            responder.heal_partition_with_transitions(&[RootTransitionBundle::Successor(rot_1a)]),
            Err(RootRecoveryError::RootEquivocated)
        ));

        partition_peer
            .shutdown()
            .await
            .expect("shutdown partition_peer");
        presenter.shutdown().await.expect("shutdown presenter");
        monitor.shutdown().await.expect("shutdown monitor");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

/// Test 17: A faulty holder of the current root key cannot rotate past the mandatory BLAKE3
/// `successor_commitment` to an arbitrary key; the legitimate owner wins immediately (`0` delay)
/// via pre-committed successor reveal without needing the old root's signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_faulty_root_cannot_rotate_past_successor_commitment() {
    timeout(TEST_TIMEOUT, async {
        let fx = RootRecoveryFixture::new(17, 50);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());
        let presenter = fx
            .spawn_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(presenter.endpoint_addr());

        let keep_dids = fx.default_keep_dids();

        // 1) Faulty holder of current root key `kp_root0` attempts to rotate to an arbitrary
        //    replacement key `kp_arbitrary` (even with `kp_root0` counter-signature!).
        let kp_arbitrary = DaemonKeypair::from_seed(ROOT_DID, deterministic_seed(ROOT_DID, 240));
        let kp_arb_next = DaemonKeypair::from_seed(ROOT_DID, deterministic_seed(ROOT_DID, 241));
        let faulty_m1 = fx.build_epoch1_manifest(
            &kp_arbitrary,
            &kp_arb_next.public_key_bytes(),
            &keep_dids,
            b"faulty-epoch-1",
        );
        let faulty_rot = RootSuccessorRotation::sign(
            &kp_arbitrary,
            0,
            fx.genesis_manifest.manifest_cid(),
            faulty_m1,
        )
        .expect("sign faulty rotation")
        .with_prev_root_countersig(&fx.kp_root0)
        .expect("sign with current root");

        let err = responder
            .apply_successor_rotation(&faulty_rot)
            .expect_err("arbitrary key not matching successor_commitment must fail closed");
        assert!(matches!(
            err,
            RootRecoveryError::SuccessorCommitmentMismatch
        ));
        assert_eq!(responder.active_root_epoch(), 0);

        // 2) Legitimate owner holding offline pre-committed successor `kp_root1` wins immediately
        //    (0 delay, without needing `kp_root0`'s counter-signature!).
        let owner_m1 = fx.build_epoch1_manifest(
            &fx.kp_root1,
            &fx.kp_root2.public_key_bytes(),
            &keep_dids,
            b"owner-epoch-1",
        );
        let owner_rot = RootSuccessorRotation::sign(
            &fx.kp_root1,
            0,
            fx.genesis_manifest.manifest_cid(),
            owner_m1,
        )
        .expect("sign owner successor reveal");
        assert!(owner_rot.sig_by_prev_root.is_none());

        let out = responder
            .apply_successor_rotation(&owner_rot)
            .expect("owner pre-committed successor reveal wins instantly");
        assert!(matches!(
            out,
            RootTransitionOutcome::SuccessorRotated { new_epoch: 1, .. }
        ));
        assert_eq!(responder.active_root_epoch(), 1);

        // 3) Faulty holder's old-root Tier::High chain is immediately denied StaleRootManifest,
        //    while owner's new-root Tier::High chain is Permitted!
        let old_meta = InvokeMeta::new(1701, 1, Tier::High);
        let old_bundle = fx.bundle_for_chain(
            &old_meta,
            vec![fx.d1_e0.clone(), fx.d2_e0.clone()],
            PRESENTER_DID,
        );
        let old_res = presenter
            .invoke_cold(responder.endpoint_id(), old_meta, &old_bundle)
            .await
            .expect("old-root high invoke");
        assert_eq!(old_res.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            old_res.receipt.deny_reason,
            Some(DenyReason::StaleRootManifest)
        );

        let new_meta = InvokeMeta::new(1702, 1, Tier::High);
        let new_bundle =
            fx.bundle_for_chain(&new_meta, fx.new_root_chain(&fx.kp_root1), PRESENTER_DID);
        let new_res = presenter
            .invoke_cold(responder.endpoint_id(), new_meta, &new_bundle)
            .await
            .expect("owner new-root high invoke");
        assert_eq!(new_res.receipt.decision, DecisionKind::Permit);

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_warm_low_and_warm_high_identical_640b_wire_cells_over_live_quic() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(18);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        let presenter = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());
        lookup.add_endpoint_info(presenter.endpoint_addr());

        // Warm the responder's CidCache via a cold depth-2 call (1280 B cell).
        let meta_cold = TestFixture::meta(1801);
        let bundle_cold = fx.bundle_for(&meta_cold);
        let cold_out = presenter
            .invoke_cold(responder.endpoint_id(), meta_cold, &bundle_cold)
            .await
            .expect("cold invoke");
        assert_eq!(cold_out.initial_wire_bytes, CELL_COLD_BYTES);
        assert_eq!(cold_out.receipt.decision, DecisionKind::Permit);

        // Warm Tier::Low (NO user presence -> 452 B inner compact payload).
        let meta_low = InvokeMeta::new(1802, 1, Tier::Low);
        let compact_low = fx.compact_for(&meta_low);
        let low_inner_len = compact_low.encode_compact_cbor().expect("compact low").len();
        assert_eq!(low_inner_len, 452);
        let warm_low = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_low,
                &compact_low,
                &fx.local_blobs,
            )
            .await
            .expect("warm Tier::Low invoke");
        assert_eq!(warm_low.receipt.decision, DecisionKind::Permit);

        // Warm Tier::High (WITH signed user presence -> larger inner compact payload).
        let meta_high = InvokeMeta::new(1803, 1, Tier::High);
        let compact_high = fx.compact_for(&meta_high);
        let high_inner_len = compact_high
            .encode_compact_cbor()
            .expect("compact high")
            .len();
        assert!(high_inner_len > low_inner_len);
        let warm_high = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_high,
                &compact_high,
                &fx.local_blobs,
            )
            .await
            .expect("warm Tier::High invoke");
        assert_eq!(warm_high.receipt.decision, DecisionKind::Permit);

        // Uniform fixed-cell framing guarantees identical 640 B wire length across tiers.
        assert_eq!(warm_low.initial_wire_bytes, CELL_WARM_BYTES);
        assert_eq!(warm_high.initial_wire_bytes, CELL_WARM_BYTES);
        assert_eq!(warm_low.initial_wire_bytes, 640);
        assert_eq!(warm_low.initial_wire_bytes, warm_high.initial_wire_bytes);
        println!(
            "[loopback_e2e] fixed_cell_equivalence: warm_low={} B (inner={} B) == warm_high={} B (inner={} B)",
            warm_low.initial_wire_bytes,
            low_inner_len,
            warm_high.initial_wire_bytes,
            high_inner_len
        );

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cross_epoch_aad_rejection_for_non_tagged_gossip_variants() {
    timeout(TEST_TIMEOUT, async {
        let fx = RootRecoveryFixture::new(19, 10);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());
        let revoker = fx
            .spawn_node(MONITOR_DID, fx.seed_monitor, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(revoker.endpoint_addr());
        revoker
            .gossip()
            .join_peers(vec![responder.endpoint_id()])
            .await
            .expect("join responder");
        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&revoker).await;

        let signed_rev = SignedRevocation::sign(
            &fx.kp_root0,
            RevocationBody {
                target_cid: Some(fx.d2_e0.cid),
                target_did: None,
                issuer: ROOT_DID,
                timestamp: NOW_TS,
            },
        )
        .expect("sign rev");
        let delta_rev = GossipDelta::RevocationNotice(signed_rev);
        assert_eq!(delta_rev.root_epoch_tag(), None);

        // 1) Direct MAC check: RevocationNotice sealed at epoch 0 MUST fail MAC at epoch 1.
        let key_e0 = *fx.genesis_manifest.mesh_gossip_key();
        let env_e0 = BlindedGossipEnvelope::seal(&key_e0, 0, [0x42u8; 24], &delta_rev)
            .expect("seal rev at epoch 0");
        let wire_e0 = env_e0.to_bytes();
        assert_eq!(wire_e0.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(
            BlindedGossipEnvelope::open(&key_e0, 0, &wire_e0).expect("open epoch 0"),
            delta_rev
        );
        assert!(matches!(
            BlindedGossipEnvelope::open(&key_e0, 1, &wire_e0),
            Err(GossipError::AuthenticationFailed)
        ));

        // 2) Live gossip check: rotate responder to epoch 1, then broadcast a RevocationNotice
        //    sealed under epoch 1's key but with WRONG epoch AAD (0 instead of 1).
        let keep_dids = BTreeSet::from([
            RESPONDER_DID,
            PRESENTER_DID,
            MONITOR_DID,
            AUTHENTICATOR_DID,
            WITNESS_1_DID,
            WITNESS_2_DID,
        ]);
        let m1 = fx.build_epoch1_manifest(
            &fx.kp_root1,
            &fx.kp_root2.public_key_bytes(),
            &keep_dids,
            b"aad-epoch-1",
        );
        let m1_verified = m1.verify().expect("verify m1");
        let m1_static_key = *derive_static_subroot(m1_verified.mesh_gossip_key());
        let rot =
            RootSuccessorRotation::sign(&fx.kp_root1, 0, fx.genesis_manifest.manifest_cid(), m1)
                .expect("sign successor rotation");
        responder
            .apply_successor_rotation(&rot)
            .expect("apply rotation on responder");
        assert_eq!(responder.active_root_epoch(), 1);

        let wrong_aad_env = revoker
            .gossip()
            .seal_delta_with_key(&m1_static_key, 0, &delta_rev)
            .expect("seal with m1_static_key and mismatched epoch 0 AAD");
        let prev_rejected = responder.gossip().metrics().rejected_invalid_messages;
        let mut version_rx = responder.gossip().subscribe_state_version();
        revoker
            .gossip()
            .broadcast_raw_envelope(Bytes::copy_from_slice(&wrong_aad_env.to_bytes()))
            .await
            .expect("broadcast mismatched AAD envelope");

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
        .expect("responder did not reject cross-epoch AAD envelope within 2s");
        assert!(
            !responder
                .revoked_full_cids_snapshot()
                .contains(&fx.d2_e0.cid),
            "cross-epoch AAD envelope must not mutate revoked_full_cids"
        );
        assert!(
            !responder
                .state_snapshot()
                .revoked_cids
                .contains(&Hash::from(fx.d2_e0.cid)),
            "cross-epoch AAD envelope must not mutate NodeState.revoked_cids"
        );

        revoker.shutdown().await.expect("shutdown revoker");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

#[derive(Debug)]
struct AbstractTokenVerifier {
    expected_did: Did,
    expected_token: [u8; 32],
}

impl SessionBindingVerifier for AbstractTokenVerifier {
    fn verify_binding(
        &self,
        presenter_did: Did,
        binding: &SessionBinding,
        _registry: &KeyRegistry,
    ) -> bool {
        match binding {
            SessionBinding::AbstractToken(tok) => {
                presenter_did == self.expected_did && tok == &self.expected_token
            }
            SessionBinding::Ed25519EndpointId(_) | SessionBinding::TlsExporter { .. } => false,
        }
    }
}

#[test]
fn test_abstract_session_binding_token_decouples_l7_admission() {
    let fx = TestFixture::new(20);
    let registry = fx.manifest.build_key_registry();
    let expected_token = *blake3::hash(b"daemon-mesh/pq-kem-exporter-session/v1").as_bytes();
    let wrong_token = *blake3::hash(b"daemon-mesh/wrong-session-token/v1").as_bytes();

    // Default Ed25519 verifier must fail closed on AbstractToken bindings.
    let default_verifier = Ed25519SessionBindingVerifier;
    assert!(!default_verifier.verify_binding(
        PRESENTER_DID,
        &SessionBinding::AbstractToken(expected_token),
        &registry,
    ));

    let mut initial_state = fx.base_state.clone();
    mesh_iroh::root_recovery::sync_state_from_manifest(&mut initial_state, &fx.manifest);
    let ctx = SharedDaemonContext {
        state: Arc::new(std::sync::RwLock::new(initial_state)),
        registry: Arc::new(std::sync::RwLock::new(registry)),
        rotation_ledger: Arc::new(std::sync::RwLock::new(KeyRotationLedger::new(Some(
            ROOT_DID,
        )))),
        root_ledger: Arc::new(std::sync::RwLock::new(RootTrustLedger::new(
            fx.manifest.clone(),
        ))),
        gossip_key_ring: Arc::new(std::sync::RwLock::new(GossipKeyRing::new(
            fx.manifest.root_epoch(),
            *fx.manifest.mesh_gossip_key(),
        ))),
        cache: Arc::new(std::sync::RwLock::new(CidCache::new())),
        artifact_store: Arc::new(std::sync::RwLock::new(ArtifactStore::new())),
        policy_engine: Arc::new(sim_policy::PolicyEngine::default_embedded().expect("policy")),
        clock: Arc::new(VirtualClock::new(NOW_TS)),
        permitted_epochs: Arc::new(std::sync::RwLock::new(BTreeSet::new())),
        revoked_full_cids: Arc::new(std::sync::RwLock::new(BTreeSet::new())),
        session_binding_verifier: Arc::new(AbstractTokenVerifier {
            expected_did: PRESENTER_DID,
            expected_token,
        }),
        pq_policy: PqEnforcementPolicy::default(),
        policy_mode: mesh_iroh::AuthPolicyMode::default(),
        revoked_cid_expiries: Arc::new(std::sync::RwLock::new(BTreeMap::new())),
    };
    let handler = DaemonAuthHandler::new(ctx);

    let meta = TestFixture::meta(2001);
    let bundle = fx.bundle_for(&meta);

    // Matching AbstractToken permits full Cedar admission without an Ed25519 EndpointId!
    let (ok_receipt, ok_mismatch, _) = handler.evaluate_bundle_with_binding(
        &SessionBinding::AbstractToken(expected_token),
        &meta,
        &bundle,
        &[],
    );
    assert!(!ok_mismatch);
    assert_eq!(ok_receipt.decision, DecisionKind::Permit);
    assert_eq!(ok_receipt.deny_reason, None);

    // Mismatched AbstractToken fails closed with channel-binding-mismatch!
    let (bad_receipt, bad_mismatch, _) = handler.evaluate_bundle_with_binding(
        &SessionBinding::AbstractToken(wrong_token),
        &meta,
        &bundle,
        &[],
    );
    assert!(bad_mismatch);
    assert_eq!(bad_receipt.decision, DecisionKind::Deny);
    assert_eq!(bad_receipt.deny_reason, Some(DenyReason::InvalidSignature));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_full_256bit_cid_revocation_enforcement_in_live_daemon_node() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(21);
        let lookup = MemoryLookup::new();

        let responder = fx
            .spawn_loopback_node(RESPONDER_DID, fx.seed_responder, lookup.clone(), vec![])
            .await;
        let presenter = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(responder.endpoint_addr());
        lookup.add_endpoint_info(presenter.endpoint_addr());

        // 1) Initial Warm Tier::High succeeds and warms cache.
        let meta_ok = TestFixture::meta(2101);
        let warm_ok = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_ok.clone(),
                &fx.compact_for(&meta_ok),
                &fx.local_blobs,
            )
            .await
            .expect("initial warm invoke");
        assert_eq!(warm_ok.receipt.decision, DecisionKind::Permit);

        // 2) Record ONLY the full 256-bit Cid in `revoked_full_cids` (leaving NodeState's
        //    `revoked_cids` empty) to verify live 256-bit defense-in-depth enforcement.
        responder.record_revoked_full_cid(fx.d2.cid);
        assert!(responder.revoked_full_cids_snapshot().contains(&fx.d2.cid));
        assert!(
            !responder
                .state_snapshot()
                .revoked_cids
                .contains(&Hash::from(fx.d2.cid)),
            "test isolates full 256-bit Cid revocation path independent of NodeState.revoked_cids"
        );

        let meta_warm_denied = TestFixture::meta(2102);
        let warm_denied = presenter
            .invoke_warm(
                responder.endpoint_id(),
                meta_warm_denied.clone(),
                &fx.compact_for(&meta_warm_denied),
                &fx.local_blobs,
            )
            .await
            .expect("warm invoke after 256-bit CID revocation");
        assert_eq!(warm_denied.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            warm_denied.receipt.deny_reason,
            Some(DenyReason::RevokedCid)
        );

        let meta_cold_denied = TestFixture::meta(2103);
        let cold_denied = presenter
            .invoke_cold(
                responder.endpoint_id(),
                meta_cold_denied.clone(),
                &fx.bundle_for(&meta_cold_denied),
            )
            .await
            .expect("cold invoke after 256-bit CID revocation");
        assert_eq!(cold_denied.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            cold_denied.receipt.deny_reason,
            Some(DenyReason::RevokedCid)
        );

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

// ============================================================================
// Wave 7 (v0.0.7) Post-Quantum Transport, Hybrid Root & 0x06 CidAnnounce E2E Tests
// ============================================================================

/// Test 22 (always runs under default features): Live Iroh 1.7 QUIC negotiates
/// `NamedGroup::X25519MLKEM768` by default, `require_pq_kem = true` rejects classical-only
/// X25519 downgrade at the TLS handshake layer, and `DaemonAuthHandler::accept` provides
/// defense-in-depth fail-closed rejection if a classical handshake ever reaches L7.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_quic_handshake_negotiates_x25519mlkem768_and_rejects_downgrade() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(22);
        let lookup = MemoryLookup::new();

        // 1) Responder with `require_pq_kem = true` (auto-configures `pq_only_crypto_provider()`).
        let pq_policy = PqEnforcementPolicy {
            require_pq_kem: true,
            ..PqEnforcementPolicy::default()
        };
        let responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: fx.seed_responder,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn PQ-KEM-only responder");
        lookup.add_endpoint_info(responder.endpoint_addr());

        // Default Iroh 1.7 presenter (uses `tls-ring-ml-kem`, preferring X25519MLKEM768).
        let presenter = fx
            .spawn_loopback_node(PRESENTER_DID, fx.seed_presenter, lookup.clone(), vec![])
            .await;
        lookup.add_endpoint_info(presenter.endpoint_addr());

        // Direct QUIC connection introspection confirms X25519MLKEM768 negotiated!
        let conn = presenter
            .endpoint()
            .connect(responder.endpoint_id(), DAEMON_AUTH_ALPN)
            .await
            .expect("default Iroh 1.7 client must negotiate X25519MLKEM768");
        assert_eq!(
            negotiated_kx_group(&conn),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "live QUIC handshake must negotiate X25519MLKEM768"
        );
        assert!(is_pq_kem_negotiated(&conn));
        conn.close(0u32.into(), b"kx-checked");

        // End-to-end Cedar admission over the PQ-KEM-enforced responder succeeds.
        let meta_2201 = TestFixture::meta(2201);
        let out = presenter
            .invoke_cold(
                responder.endpoint_id(),
                meta_2201.clone(),
                &fx.bundle_for(&meta_2201),
            )
            .await
            .expect("PQ-KEM invoke_cold");
        assert_eq!(out.receipt.decision, DecisionKind::Permit);

        // 2) Classical-only client (`X25519` only, no ML-KEM) MUST be rejected at TLS handshake!
        let classical_client = DaemonNode::spawn(DaemonNodeConfig {
            did: PRESENTER_DID,
            secret_seed: fx.seed_presenter,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: Some(classical_only_crypto_provider()),
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn classical-only client");

        let downgrade_res = classical_client
            .endpoint()
            .connect(responder.endpoint_id(), DAEMON_AUTH_ALPN)
            .await;
        assert!(
            downgrade_res.is_err(),
            "classical-only X25519 peer MUST fail TLS handshake against pq_only_crypto_provider"
        );

        // 3) Defense-in-depth: even if a responder were misconfigured with classical_only_crypto_provider
        //    while `require_pq_kem = true`, `DaemonAuthHandler::accept` still fails closed!
        let dod_responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: deterministic_seed(RESPONDER_DID, 222),
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: Some(classical_only_crypto_provider()),
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn defense-in-depth responder");
        lookup.add_endpoint_info(dod_responder.endpoint_addr());

        let meta_2202 = TestFixture::meta(2202);
        let dod_invoke = classical_client
            .invoke_cold(
                dod_responder.endpoint_id(),
                meta_2202.clone(),
                &fx.bundle_for(&meta_2202),
            )
            .await;
        assert!(
            dod_invoke.is_err(),
            "DaemonAuthHandler::accept must close non-PQ-KEM connection fail-closed"
        );

        dod_responder.shutdown().await.expect("shutdown dod");
        classical_client
            .shutdown()
            .await
            .expect("shutdown classical_client");
        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

/// Test 23 (`--features pq-mldsa`): RFC 8446 / QUIC TLS-exporter L7 session binding
/// authenticates a pure `MlDsa44` presenter identity completely decoupled from its Iroh
/// Ed25519 transport `EndpointId`, while rejecting missing or forged exporter proofs fail-closed.
#[cfg(feature = "pq-mldsa")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tls_exporter_session_binding_authenticates_pq_l7_identity() {
    timeout(TEST_TIMEOUT, async {
        let salt = 23u8;
        let lookup = MemoryLookup::new();

        let kp_root = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt),
        )
        .expect("hybrid root");
        let kp_root_succ = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt + 1),
        )
        .expect("hybrid root succ");
        // Pure ML-DSA-44 presenter identity (NO Ed25519 key at all — decoupled from QUIC EndpointId!).
        let kp_presenter_pq = AgileKeypair::from_seed(
            PRESENTER_DID,
            SigAlg::MlDsa44,
            deterministic_seed(PRESENTER_DID, salt),
        )
        .expect("ml-dsa-44 presenter");
        let kp_wrong_pq = AgileKeypair::from_seed(
            PRESENTER_DID,
            SigAlg::MlDsa44,
            deterministic_seed(OTHER_PEER_DID, salt),
        )
        .expect("wrong ml-dsa-44 key");

        let seed_presenter_transport = deterministic_seed(PRESENTER_DID, salt + 50);
        let seed_responder_transport = deterministic_seed(RESPONDER_DID, salt + 50);
        let kp_responder_ed = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder_transport);

        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, ROOT_TOPIC_TAG, b"pq-exporter-23");
        let succ_comm = compute_successor_commitment_agile(&kp_root_succ.public_key());
        let mut raw_manifest =
            RootTrustManifest::new_agile(&kp_root, ROOT_TOPIC_TAG.to_vec(), gossip_key, succ_comm)
                .expect("new_agile manifest");
        raw_manifest
            .enroll_agile(
                &kp_root,
                PRESENTER_DID,
                kp_presenter_pq.public_key(),
                [DeviceRole::Presenter],
                NOW_TS - 100,
            )
            .expect("enroll ML-DSA-44 presenter");
        raw_manifest
            .enroll_agile(
                &kp_root,
                RESPONDER_DID,
                PublicKeyMaterial::Ed25519(kp_responder_ed.public_key_bytes()),
                [DeviceRole::Actuator],
                NOW_TS - 100,
            )
            .expect("enroll responder");
        let manifest = raw_manifest.verify().expect("verify agile manifest");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"pq-exporter-epoch-23");
        let mut genesis_epoch = EpochHeader {
            author: ROOT_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 10,
            root_hash: Hash::from(epoch_cid),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch],
            equivocators: vec![],
            quorum_k: 1,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: vec![],
        };

        let pq_policy = PqEnforcementPolicy {
            require_pq_kem: true,
            require_pq_root: true,
            min_sig_alg_low: SigAlg::MlDsa44,
            min_sig_alg_medium: SigAlg::MlDsa44,
            min_sig_alg_high: SigAlg::MlDsa44,
            wire_profile: WireProfile::PostQuantum,
        };

        let responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: seed_responder_transport,
            trust_manifest: manifest.clone(),
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: Some(Arc::new(TlsExporterSessionBindingVerifier)),
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn TlsExporter responder");
        lookup.add_endpoint_info(responder.endpoint_addr());

        let presenter = DaemonNode::spawn(DaemonNodeConfig {
            did: PRESENTER_DID,
            secret_seed: seed_presenter_transport,
            trust_manifest: manifest,
            initial_state: base_state,
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn presenter");
        lookup.add_endpoint_info(presenter.endpoint_addr());

        let d1 = SignedDelegation::sign_agile(
            &kp_root,
            DelegationBody {
                issuer: ROOT_DID,
                audience: PRESENTER_DID,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0x7F,
                }],
                not_before: NOW_TS - 3_600,
                expiry: NOW_TS + 86_400,
                parent_cid: None,
            },
        )
        .expect("sign hybrid root -> ML-DSA-44 presenter delegation");
        let bundle = CapabilityBundle {
            chain: vec![d1],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };

        // 1) Valid ML-DSA-44 TLS-exporter binding over live X25519MLKEM768 QUIC -> Permit!
        let ok_out = presenter
            .invoke_cold_with_exporter_binding(
                responder.endpoint_id(),
                InvokeMeta::new(2301, 1, Tier::Low),
                &bundle,
                &kp_presenter_pq,
            )
            .await
            .expect("invoke with ML-DSA-44 exporter binding");
        assert_eq!(ok_out.receipt.decision, DecisionKind::Permit);
        assert_eq!(ok_out.receipt.deny_reason, None);

        // 2) Omitting TLS-exporter proof fails closed with channel-binding-mismatch (403)!
        let no_proof_out = presenter
            .invoke_cold(
                responder.endpoint_id(),
                InvokeMeta::new(2302, 1, Tier::Low),
                &bundle,
            )
            .await
            .expect("invoke without exporter proof");
        assert_eq!(no_proof_out.receipt.decision, DecisionKind::Deny);
        assert!(
            no_proof_out
                .receipt
                .cedar_receipt
                .diagnostics
                .iter()
                .any(|d| d == "channel-binding-mismatch")
        );
        match no_proof_out.connection_close {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, CHANNEL_BINDING_CLOSE_CODE.into());
                assert_eq!(close.reason.as_ref(), CHANNEL_BINDING_CLOSE_REASON);
            }
            other => panic!("expected 403 channel-binding-mismatch close, got {other:?}"),
        }

        // 3) Forged/wrong-key ML-DSA-44 exporter proof fails closed with channel-binding-mismatch!
        let forged_proof = sign_tls_exporter_binding(&kp_wrong_pq, DAEMON_AUTH_ALPN, &[0x55u8; 32])
            .expect("sign forged proof");
        let forged_out = presenter
            .invoke_cold_with_custom_exporter_proof(
                responder.endpoint_id(),
                InvokeMeta::new(2303, 1, Tier::Low),
                &bundle,
                forged_proof,
            )
            .await
            .expect("invoke with forged exporter proof");
        assert_eq!(forged_out.receipt.decision, DecisionKind::Deny);
        assert!(
            forged_out
                .receipt
                .cedar_receipt
                .diagnostics
                .iter()
                .any(|d| d == "channel-binding-mismatch")
        );

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

/// Test 24 (`--features pq-mldsa`): Cold-path owner-root rotation from classic `Ed25519` (epoch 0)
/// to `HybridEd25519MlDsa44` (epoch 1) via `compute_successor_commitment_agile` +
/// `RootSuccessorRotation::sign_agile`, while keeping classic `Ed25519` BLE devices working
/// seamlessly on `640 B` warm cells and immediately permitting epoch-1 hybrid-root chains.
#[cfg(feature = "pq-mldsa")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cold_path_hybrid_pq_root_rotation_with_classic_ble_devices() {
    timeout(TEST_TIMEOUT, async {
        let salt = 24u8;
        let lookup = MemoryLookup::new();

        // Epoch 0: classic Ed25519 root pre-committing to Epoch 1 HybridEd25519MlDsa44 root!
        let kp_root0 = DaemonKeypair::from_seed(ROOT_DID, deterministic_seed(ROOT_DID, salt));
        let kp_root1_hybrid = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt + 1),
        )
        .expect("hybrid root1");
        let kp_root2_hybrid = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt + 2),
        )
        .expect("hybrid root2");

        let seed_delegate = deterministic_seed(DELEGATE_DID, salt);
        let seed_presenter = deterministic_seed(PRESENTER_DID, salt);
        let seed_responder = deterministic_seed(RESPONDER_DID, salt);
        let seed_w1 = deterministic_seed(WITNESS_1_DID, salt);
        let seed_w2 = deterministic_seed(WITNESS_2_DID, salt);
        let seed_auth = deterministic_seed(AUTHENTICATOR_DID, salt);

        let kp_delegate = DaemonKeypair::from_seed(DELEGATE_DID, seed_delegate);
        let kp_presenter = DaemonKeypair::from_seed(PRESENTER_DID, seed_presenter);
        let kp_responder = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);
        let kp_w1 = DaemonKeypair::from_seed(WITNESS_1_DID, seed_w1);
        let kp_w2 = DaemonKeypair::from_seed(WITNESS_2_DID, seed_w2);
        let kp_auth = DaemonKeypair::from_seed(AUTHENTICATOR_DID, seed_auth);

        let gossip_key_e0 = RootTrustManifest::derive_epoch_gossip_key(
            ROOT_DID,
            0,
            ROOT_TOPIC_TAG,
            b"hybrid-rot-e0",
        );
        let succ_comm_e0 = compute_successor_commitment_agile(&kp_root1_hybrid.public_key());
        let mut raw_e0 = RootTrustManifest::new(
            &kp_root0,
            ROOT_TOPIC_TAG.to_vec(),
            gossip_key_e0,
            succ_comm_e0,
        );
        for (did, pk, roles) in [
            (
                DELEGATE_DID,
                kp_delegate.public_key_bytes(),
                vec![DeviceRole::Presenter],
            ),
            (
                PRESENTER_DID,
                kp_presenter.public_key_bytes(),
                vec![DeviceRole::Presenter],
            ),
            (
                RESPONDER_DID,
                kp_responder.public_key_bytes(),
                vec![DeviceRole::Actuator],
            ),
            (
                WITNESS_1_DID,
                kp_w1.public_key_bytes(),
                vec![DeviceRole::ProximityWitness],
            ),
            (
                WITNESS_2_DID,
                kp_w2.public_key_bytes(),
                vec![DeviceRole::ProximityWitness],
            ),
            (
                AUTHENTICATOR_DID,
                kp_auth.public_key_bytes(),
                vec![DeviceRole::UserPresenceAuthenticator],
            ),
        ] {
            raw_e0
                .enroll(&kp_root0, did, pk, roles, NOW_TS - 100)
                .expect("enroll classic device");
        }
        let manifest_e0 = raw_e0.verify().expect("verify epoch-0 Ed25519 manifest");
        assert_eq!(manifest_e0.root_sig_alg(), SigAlg::Ed25519);

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"hybrid-rot-epoch-24");
        let mut genesis_epoch = EpochHeader {
            author: ROOT_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 10,
            root_hash: Hash::from(epoch_cid),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch],
            equivocators: vec![],
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 10,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: vec![],
        };

        // Responder A (default ClassicBle 640 B profile) + Responder B (opt-in PostQuantum profile).
        let responder_ble = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: seed_responder,
            trust_manifest: manifest_e0.clone(),
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn BLE responder");
        lookup.add_endpoint_info(responder_ble.endpoint_addr());

        let pq_wire_policy = PqEnforcementPolicy {
            wire_profile: WireProfile::PostQuantum,
            ..PqEnforcementPolicy::default()
        };
        let responder_pq = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: deterministic_seed(RESPONDER_DID, salt + 90),
            trust_manifest: manifest_e0.clone(),
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: pq_wire_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn PQ-wire responder");
        lookup.add_endpoint_info(responder_pq.endpoint_addr());

        let presenter = DaemonNode::spawn(DaemonNodeConfig {
            did: PRESENTER_DID,
            secret_seed: seed_presenter,
            trust_manifest: manifest_e0.clone(),
            initial_state: base_state,
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn classic Ed25519 BLE presenter");
        lookup.add_endpoint_info(presenter.endpoint_addr());

        // Build epoch-1 HybridEd25519MlDsa44 manifest carrying forward all classic Ed25519 devices!
        let keep_dids = BTreeSet::from([
            DELEGATE_DID,
            PRESENTER_DID,
            RESPONDER_DID,
            WITNESS_1_DID,
            WITNESS_2_DID,
            AUTHENTICATOR_DID,
        ]);
        let gossip_key_e1 = RootTrustManifest::derive_epoch_gossip_key(
            ROOT_DID,
            1,
            ROOT_TOPIC_TAG,
            b"hybrid-rot-e1",
        );
        let succ_comm_e1 = compute_successor_commitment_agile(&kp_root2_hybrid.public_key());
        let mut raw_e1 = RootTrustManifest::new_for_epoch_agile(
            &kp_root1_hybrid,
            1,
            manifest_e0.manifest_cid(),
            ROOT_TOPIC_TAG.to_vec(),
            gossip_key_e1,
            succ_comm_e1,
        )
        .expect("new_for_epoch_agile");
        raw_e1
            .carry_forward_devices_agile(&kp_root1_hybrid, &manifest_e0, &keep_dids, NOW_TS)
            .expect("carry forward classic Ed25519 devices under hybrid PQ root");

        let rot = RootSuccessorRotation::sign_agile(
            &kp_root1_hybrid,
            0,
            manifest_e0.manifest_cid(),
            raw_e1,
        )
        .expect("sign_agile successor rotation")
        .with_prev_root_countersig(&kp_root0)
        .expect("classic Ed25519 prev-root countersig");

        // Apply instant Ed25519 -> HybridEd25519MlDsa44 root rotation on both responders!
        for r in [&responder_ble, &responder_pq] {
            let outcome = r
                .apply_successor_rotation(&rot)
                .expect("apply Ed25519 -> Hybrid PQ root rotation");
            assert!(matches!(
                outcome,
                RootTransitionOutcome::SuccessorRotated { new_epoch: 1, .. }
            ));
            assert_eq!(r.active_root_epoch(), 1);
            assert_eq!(r.active_root_alg(), SigAlg::HybridEd25519MlDsa44);
        }

        // 1) Classic BLE device presenting grandfathered epoch-0 Tier::Low chain inside
        //    exact 640 B ClassicBle warm cell -> Permit!
        let d1_e0 = SignedDelegation::sign(
            &kp_root0,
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
        .expect("sign d1_e0");
        let d2_e0 = SignedDelegation::sign(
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
                parent_cid: Some(d1_e0.cid),
            },
        )
        .expect("sign d2_e0");
        let e0_low_bundle = CapabilityBundle {
            chain: vec![d1_e0.clone(), d2_e0.clone()],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let e0_compact = CompactCborBundle::from_capability_bundle(&e0_low_bundle, None, None);
        let ble_warm_out = presenter
            .invoke_warm(
                responder_ble.endpoint_id(),
                InvokeMeta::new(2401, 1, Tier::Low),
                &e0_compact,
                &BTreeMap::new(),
            )
            .await
            .expect("classic 640 B BLE warm invoke after hybrid PQ root rotation");
        assert_eq!(ble_warm_out.initial_wire_bytes, CELL_WARM_BYTES);
        assert_eq!(ble_warm_out.initial_wire_bytes, 640);
        assert_eq!(ble_warm_out.receipt.decision, DecisionKind::Permit);

        // 2) Epoch-0 Tier::High is denied StaleRootManifest after hybrid PQ root rotation!
        let mut wp = LoopbackWitnessProvider::new();
        wp.add_witness(kp_w1.clone(), 110);
        wp.add_witness(kp_w2.clone(), 125);
        let witnesses = wp
            .collect_witnesses(PRESENTER_DID, epoch_cid, NOW_TS - 2)
            .expect("collect classic witnesses");
        let meta_e0_high = InvokeMeta::new(2402, 1, Tier::High);
        let ch_e0 = compute_intent_challenge_cid(
            meta_e0_high.request_id,
            meta_e0_high.target_resource_id,
            PRESENTER_DID,
            Tier::High,
            &d2_e0.body.scope,
            Some(epoch_cid),
        )
        .expect("ch_e0");
        let pres_e0 = SignedUserPresenceAttestation::sign(
            &kp_auth,
            UserPresenceBody {
                authenticator: AUTHENTICATOR_DID,
                subject: PRESENTER_DID,
                challenge_cid: ch_e0,
                attested_at: NOW_TS - 1,
                user_verified: true,
            },
        )
        .expect("pres_e0");
        let e0_high_bundle = CapabilityBundle {
            chain: vec![d1_e0, d2_e0],
            witnesses: witnesses.clone(),
            history_merkle_root: Some(epoch_cid),
            presence: Some(pres_e0),
        };
        let e0_high_out = presenter
            .invoke_cold(responder_ble.endpoint_id(), meta_e0_high, &e0_high_bundle)
            .await
            .expect("epoch-0 high invoke");
        assert_eq!(e0_high_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            e0_high_out.receipt.deny_reason,
            Some(DenyReason::StaleRootManifest)
        );

        // 3) Epoch-1 Tier::High chain rooted at HybridEd25519MlDsa44 root -> classic Ed25519
        //    delegate -> classic Ed25519 presenter + classic Ed25519 witnesses & authenticator -> Permit!
        let d1_e1 = SignedDelegation::sign_agile(
            &kp_root1_hybrid,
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
        .expect("sign hybrid root1 -> classic delegate");
        let d2_e1 = SignedDelegation::sign(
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
                parent_cid: Some(d1_e1.cid),
            },
        )
        .expect("sign classic delegate -> classic presenter");
        let meta_e1_high = InvokeMeta::new(2403, 1, Tier::High);
        let ch_e1 = compute_intent_challenge_cid(
            meta_e1_high.request_id,
            meta_e1_high.target_resource_id,
            PRESENTER_DID,
            Tier::High,
            &d2_e1.body.scope,
            Some(epoch_cid),
        )
        .expect("ch_e1");
        let pres_e1 = SignedUserPresenceAttestation::sign(
            &kp_auth,
            UserPresenceBody {
                authenticator: AUTHENTICATOR_DID,
                subject: PRESENTER_DID,
                challenge_cid: ch_e1,
                attested_at: NOW_TS - 1,
                user_verified: true,
            },
        )
        .expect("pres_e1");
        let e1_high_bundle = CapabilityBundle {
            chain: vec![d1_e1, d2_e1],
            witnesses,
            history_merkle_root: Some(epoch_cid),
            presence: Some(pres_e1),
        };
        let e1_high_out = presenter
            .invoke_cold_with_profile(
                responder_pq.endpoint_id(),
                meta_e1_high,
                &e1_high_bundle,
                WireProfile::PostQuantum,
            )
            .await
            .expect("epoch-1 hybrid root high invoke");
        assert_eq!(e1_high_out.receipt.decision, DecisionKind::Permit);

        presenter.shutdown().await.expect("shutdown presenter");
        responder_pq
            .shutdown()
            .await
            .expect("shutdown responder_pq");
        responder_ble
            .shutdown()
            .await
            .expect("shutdown responder_ble");
    })
    .await
    .expect("test timed out");
}

/// Test 25 (`--features pq-mldsa`): Opt-in `WireProfile::PostQuantum` guarantees identical
/// `8192 B` (`CELL_PQ_WARM_BYTES`) wire cells for PQ-signed `Tier::Low` and `Tier::High` warm
/// bundles, enforces `min_sig_alg_high = MlDsa44` (rejecting classical downgrade on `Tier::High`
/// while permitting `Tier::Low`), and enforces `require_pq_root = true` fail-closed.
#[cfg(feature = "pq-mldsa")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_opt_in_pq_wire_profile_8192b_length_equivalence_and_tier_enforcement() {
    timeout(TEST_TIMEOUT, async {
        let salt = 25u8;
        let lookup = MemoryLookup::new();

        let kp_root_pq = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt),
        )
        .expect("hybrid root");
        let kp_root_succ = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt + 1),
        )
        .expect("hybrid succ");
        let kp_w1_pq = AgileKeypair::from_seed(
            WITNESS_1_DID,
            SigAlg::MlDsa44,
            deterministic_seed(WITNESS_1_DID, salt),
        )
        .expect("ml-dsa-44 witness");
        let kp_auth_pq = AgileKeypair::from_seed(
            AUTHENTICATOR_DID,
            SigAlg::MlDsa44,
            deterministic_seed(AUTHENTICATOR_DID, salt),
        )
        .expect("ml-dsa-44 auth");

        // Classic Ed25519 delegate + presenter for tier-policy downgrade test.
        let seed_delegate = deterministic_seed(DELEGATE_DID, salt);
        let seed_presenter = deterministic_seed(PRESENTER_DID, salt);
        let seed_responder = deterministic_seed(RESPONDER_DID, salt);
        let kp_delegate_ed = DaemonKeypair::from_seed(DELEGATE_DID, seed_delegate);
        let kp_presenter_ed = DaemonKeypair::from_seed(PRESENTER_DID, seed_presenter);
        let kp_responder_ed = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);

        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, ROOT_TOPIC_TAG, b"pq-wire-25");
        let succ_comm = compute_successor_commitment_agile(&kp_root_succ.public_key());
        let mut raw_manifest = RootTrustManifest::new_agile(
            &kp_root_pq,
            ROOT_TOPIC_TAG.to_vec(),
            gossip_key,
            succ_comm,
        )
        .expect("new_agile");
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                DELEGATE_DID,
                PublicKeyMaterial::Ed25519(kp_delegate_ed.public_key_bytes()),
                [DeviceRole::Presenter],
                NOW_TS - 100,
            )
            .expect("enroll ed25519 delegate");
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                PRESENTER_DID,
                PublicKeyMaterial::Ed25519(kp_presenter_ed.public_key_bytes()),
                [DeviceRole::Presenter],
                NOW_TS - 100,
            )
            .expect("enroll ed25519 presenter");
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                RESPONDER_DID,
                PublicKeyMaterial::Ed25519(kp_responder_ed.public_key_bytes()),
                [DeviceRole::Actuator],
                NOW_TS - 100,
            )
            .expect("enroll responder");
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                WITNESS_1_DID,
                kp_w1_pq.public_key(),
                [DeviceRole::ProximityWitness],
                NOW_TS - 100,
            )
            .expect("enroll ml-dsa-44 witness");
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                AUTHENTICATOR_DID,
                kp_auth_pq.public_key(),
                [DeviceRole::UserPresenceAuthenticator],
                NOW_TS - 100,
            )
            .expect("enroll ml-dsa-44 auth");
        let manifest = raw_manifest.verify().expect("verify manifest");
        let registry = manifest.build_key_registry();

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"pq-wire-epoch-25");
        let mut genesis_epoch = EpochHeader {
            author: ROOT_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 10,
            root_hash: Hash::from(epoch_cid),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch],
            equivocators: vec![],
            quorum_k: 1,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: vec![],
        };

        let pq_policy = PqEnforcementPolicy {
            require_pq_kem: true,
            require_pq_root: true,
            min_sig_alg_low: SigAlg::Ed25519,
            min_sig_alg_medium: SigAlg::Ed25519,
            min_sig_alg_high: SigAlg::MlDsa44,
            wire_profile: WireProfile::PostQuantum,
        };

        let responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: seed_responder,
            trust_manifest: manifest.clone(),
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn PQ-wire responder");
        lookup.add_endpoint_info(responder.endpoint_addr());

        let presenter = DaemonNode::spawn(DaemonNodeConfig {
            did: PRESENTER_DID,
            secret_seed: seed_presenter,
            trust_manifest: manifest,
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn presenter");
        lookup.add_endpoint_info(presenter.endpoint_addr());

        // Depth-1 PQ delegation (Hybrid root -> presenter) + ML-DSA-44 witness + ML-DSA-44 presence.
        let leaf_scope = vec![ScopeEntry {
            action: 7,
            resource_mask: 0x7F,
        }];
        let d_pq = SignedDelegation::sign_agile(
            &kp_root_pq,
            DelegationBody {
                issuer: ROOT_DID,
                audience: PRESENTER_DID,
                scope: leaf_scope.clone(),
                not_before: NOW_TS - 3_600,
                expiry: NOW_TS + 86_400,
                parent_cid: None,
            },
        )
        .expect("sign hybrid d_pq");
        let w1_pq = SignedWitnessReceipt::sign_agile(
            &kp_w1_pq,
            WitnessReceiptBody {
                witness: WITNESS_1_DID,
                subject: PRESENTER_DID,
                epoch_cid,
                distance_cm: 105,
                timestamp: NOW_TS - 2,
            },
        )
        .expect("sign ml-dsa-44 witness");

        // Warm cache via Cold High first.
        let meta_cold = InvokeMeta::new(2501, 1, Tier::High);
        let ch_cold = compute_intent_challenge_cid(
            meta_cold.request_id,
            meta_cold.target_resource_id,
            PRESENTER_DID,
            Tier::High,
            &leaf_scope,
            Some(epoch_cid),
        )
        .expect("ch_cold");
        let pres_cold = SignedUserPresenceAttestation::sign_agile(
            &kp_auth_pq,
            UserPresenceBody {
                authenticator: AUTHENTICATOR_DID,
                subject: PRESENTER_DID,
                challenge_cid: ch_cold,
                attested_at: NOW_TS - 1,
                user_verified: true,
            },
        )
        .expect("pres_cold");
        let cold_bundle = CapabilityBundle {
            chain: vec![d_pq.clone()],
            witnesses: vec![w1_pq.clone()],
            history_merkle_root: Some(epoch_cid),
            presence: Some(pres_cold),
        };
        let warm_arts =
            build_warm_cache_artifacts(&cold_bundle, &registry).expect("warm artifacts");
        let cold_out = presenter
            .invoke_cold(responder.endpoint_id(), meta_cold, &cold_bundle)
            .await
            .expect("PQ cold high");
        assert_eq!(cold_out.receipt.decision, DecisionKind::Permit);

        // 1) Warm PQ Tier::Low vs Warm PQ Tier::High -> IDENTICAL 8192 B wire cells!
        let meta_low = InvokeMeta::new(2502, 1, Tier::Low);
        let bundle_low = CapabilityBundle {
            chain: vec![d_pq.clone()],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let pq_warm_low = mesh_iroh::wire::PqWarmBundle::from_capability_bundle(
            &bundle_low,
            warm_arts.issuer_card_cid,
            None,
        );
        let low_inner_len = sim_core::to_dag_cbor(&pq_warm_low).expect("low cbor").len();
        let warm_low = presenter
            .invoke_warm_pq(
                responder.endpoint_id(),
                meta_low,
                &pq_warm_low,
                &warm_arts.blobs,
            )
            .await
            .expect("PQ warm low");
        assert_eq!(warm_low.receipt.decision, DecisionKind::Permit);

        let meta_high = InvokeMeta::new(2503, 1, Tier::High);
        let ch_high = compute_intent_challenge_cid(
            meta_high.request_id,
            meta_high.target_resource_id,
            PRESENTER_DID,
            Tier::High,
            &leaf_scope,
            Some(epoch_cid),
        )
        .expect("ch_high");
        let pres_high = SignedUserPresenceAttestation::sign_agile(
            &kp_auth_pq,
            UserPresenceBody {
                authenticator: AUTHENTICATOR_DID,
                subject: PRESENTER_DID,
                challenge_cid: ch_high,
                attested_at: NOW_TS - 1,
                user_verified: true,
            },
        )
        .expect("pres_high");
        let bundle_high = CapabilityBundle {
            chain: vec![d_pq],
            witnesses: vec![w1_pq.clone()],
            history_merkle_root: Some(epoch_cid),
            presence: Some(pres_high),
        };
        let pq_warm_high = mesh_iroh::wire::PqWarmBundle::from_capability_bundle(
            &bundle_high,
            warm_arts.issuer_card_cid,
            warm_arts.witness_set_cid,
        );
        let high_inner_len = sim_core::to_dag_cbor(&pq_warm_high)
            .expect("high cbor")
            .len();
        assert!(high_inner_len > low_inner_len);
        let warm_high = presenter
            .invoke_warm_pq(
                responder.endpoint_id(),
                meta_high,
                &pq_warm_high,
                &warm_arts.blobs,
            )
            .await
            .expect("PQ warm high");
        assert_eq!(warm_high.receipt.decision, DecisionKind::Permit);

        assert_eq!(warm_low.initial_wire_bytes, CELL_PQ_WARM_BYTES);
        assert_eq!(warm_high.initial_wire_bytes, CELL_PQ_WARM_BYTES);
        assert_eq!(warm_low.initial_wire_bytes, 8192);
        assert_eq!(warm_low.initial_wire_bytes, warm_high.initial_wire_bytes);
        println!(
            "[loopback_e2e] pq_fixed_cell_equivalence: warm_low={} B (inner={} B) == warm_high={} B (inner={} B)",
            warm_low.initial_wire_bytes,
            low_inner_len,
            warm_high.initial_wire_bytes,
            high_inner_len
        );

        // 2) Tier enforcement: depth-2 chain with classic Ed25519 leaf link (`kp_delegate_ed`)
        //    is PERMITTED at Tier::Low (`min_sig_alg_low = Ed25519`) but DENIED at Tier::High
        //    (`min_sig_alg_high = MlDsa44`) with `min-sig-alg-unmet`!
        let d1_hyb = SignedDelegation::sign_agile(
            &kp_root_pq,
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
        .expect("d1_hyb");
        let d2_ed = SignedDelegation::sign(
            &kp_delegate_ed,
            DelegationBody {
                issuer: DELEGATE_DID,
                audience: PRESENTER_DID,
                scope: leaf_scope.clone(),
                not_before: NOW_TS - 3_599,
                expiry: NOW_TS + 86_399,
                parent_cid: Some(d1_hyb.cid),
            },
        )
        .expect("d2_ed");

        let mixed_low = CapabilityBundle {
            chain: vec![d1_hyb.clone(), d2_ed.clone()],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let mixed_low_out = presenter
            .invoke_cold(
                responder.endpoint_id(),
                InvokeMeta::new(2504, 1, Tier::Low),
                &mixed_low,
            )
            .await
            .expect("mixed low invoke");
        assert_eq!(mixed_low_out.receipt.decision, DecisionKind::Permit);

        let meta_mixed_high = InvokeMeta::new(2505, 1, Tier::High);
        let ch_mixed = compute_intent_challenge_cid(
            meta_mixed_high.request_id,
            meta_mixed_high.target_resource_id,
            PRESENTER_DID,
            Tier::High,
            &leaf_scope,
            Some(epoch_cid),
        )
        .expect("ch_mixed");
        let pres_mixed = SignedUserPresenceAttestation::sign_agile(
            &kp_auth_pq,
            UserPresenceBody {
                authenticator: AUTHENTICATOR_DID,
                subject: PRESENTER_DID,
                challenge_cid: ch_mixed,
                attested_at: NOW_TS - 1,
                user_verified: true,
            },
        )
        .expect("pres_mixed");
        let mixed_high = CapabilityBundle {
            chain: vec![d1_hyb, d2_ed],
            witnesses: vec![w1_pq],
            history_merkle_root: Some(epoch_cid),
            presence: Some(pres_mixed),
        };
        let mixed_high_out = presenter
            .invoke_cold(responder.endpoint_id(), meta_mixed_high, &mixed_high)
            .await
            .expect("mixed high invoke");
        assert_eq!(mixed_high_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            mixed_high_out.receipt.deny_reason,
            Some(DenyReason::InvalidSignature)
        );
        assert!(
            mixed_high_out
                .receipt
                .cedar_receipt
                .diagnostics
                .iter()
                .any(|d| d.starts_with("min-sig-alg-unmet")),
            "expected min-sig-alg-unmet diagnostic, got {:?}",
            mixed_high_out.receipt.cedar_receipt.diagnostics
        );

        // 3) `require_pq_root = true` fails closed when active root is classical Ed25519!
        let classic_fx = TestFixture::new(25);
        let classic_lookup = MemoryLookup::new();
        let strict_classic_responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: classic_fx.seed_responder,
            trust_manifest: classic_fx.manifest.clone(),
            initial_state: classic_fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(classic_lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy {
                require_pq_root: true,
                ..PqEnforcementPolicy::default()
            },
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn strict classic responder");
        let classic_presenter = classic_fx
            .spawn_loopback_node(
                PRESENTER_DID,
                classic_fx.seed_presenter,
                classic_lookup.clone(),
                vec![],
            )
            .await;
        classic_lookup.add_endpoint_info(strict_classic_responder.endpoint_addr());

        let meta_2506 = InvokeMeta::new(2506, 1, Tier::Low);
        let root_req_out = classic_presenter
            .invoke_cold(
                strict_classic_responder.endpoint_id(),
                meta_2506.clone(),
                &classic_fx.bundle_for(&meta_2506),
            )
            .await
            .expect("strict root check");
        assert_eq!(root_req_out.receipt.decision, DecisionKind::Deny);
        assert!(
            root_req_out
                .receipt
                .cedar_receipt
                .diagnostics
                .iter()
                .any(|d| d.starts_with("pq-root-required")),
            "expected pq-root-required diagnostic, got {:?}",
            root_req_out.receipt.cedar_receipt.diagnostics
        );

        classic_presenter
            .shutdown()
            .await
            .expect("shutdown classic_presenter");
        strict_classic_responder
            .shutdown()
            .await
            .expect("shutdown strict_classic_responder");
        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

/// Test 26 (`--features pq-mldsa`): `0x06 CidAnnounce` inside the frozen `256 B` blinded
/// gossip envelope triggers bounded on-demand QUIC fetch (`DAEMON_ARTIFACT_ALPN`), verifies
/// `blake3_cid` + `HybridEd25519MlDsa44` signature on a `~2.6 KiB` PQ-signed `SignedRevocation`,
/// merges into `NodeState.revoked_cids` + `revoked_full_cids`, and blocks subsequent invocations.
#[cfg(feature = "pq-mldsa")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cid_announce_256b_gossip_delivers_pq_signed_revocation() {
    timeout(TEST_TIMEOUT, async {
        let salt = 26u8;
        let lookup = MemoryLookup::new();

        let kp_root_pq = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt),
        )
        .expect("hybrid root");
        let kp_root_succ = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt + 1),
        )
        .expect("hybrid succ");

        let seed_root = deterministic_seed(ROOT_DID, salt + 50);
        let seed_delegate = deterministic_seed(DELEGATE_DID, salt);
        let seed_presenter = deterministic_seed(PRESENTER_DID, salt);
        let seed_responder = deterministic_seed(RESPONDER_DID, salt);
        let kp_delegate = DaemonKeypair::from_seed(DELEGATE_DID, seed_delegate);
        let kp_presenter = DaemonKeypair::from_seed(PRESENTER_DID, seed_presenter);
        let kp_responder = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);

        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, ROOT_TOPIC_TAG, b"pq-rev-26");
        let succ_comm = compute_successor_commitment_agile(&kp_root_succ.public_key());
        let mut raw_manifest = RootTrustManifest::new_agile(
            &kp_root_pq,
            ROOT_TOPIC_TAG.to_vec(),
            gossip_key,
            succ_comm,
        )
        .expect("new_agile");
        for (did, pk, roles) in [
            (
                DELEGATE_DID,
                PublicKeyMaterial::Ed25519(kp_delegate.public_key_bytes()),
                vec![DeviceRole::Presenter],
            ),
            (
                PRESENTER_DID,
                PublicKeyMaterial::Ed25519(kp_presenter.public_key_bytes()),
                vec![DeviceRole::Presenter],
            ),
            (
                RESPONDER_DID,
                PublicKeyMaterial::Ed25519(kp_responder.public_key_bytes()),
                vec![DeviceRole::Actuator],
            ),
        ] {
            raw_manifest
                .enroll_agile(&kp_root_pq, did, pk, roles, NOW_TS - 100)
                .expect("enroll");
        }
        let manifest = raw_manifest.verify().expect("verify manifest");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"pq-rev-epoch-26");
        let mut genesis_epoch = EpochHeader {
            author: ROOT_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 10,
            root_hash: Hash::from(epoch_cid),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch],
            equivocators: vec![],
            quorum_k: 1,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: vec![],
        };

        let pq_policy = PqEnforcementPolicy {
            require_pq_kem: true,
            wire_profile: WireProfile::PostQuantum,
            ..PqEnforcementPolicy::default()
        };

        let responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: seed_responder,
            trust_manifest: manifest.clone(),
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn responder");
        lookup.add_endpoint_info(responder.endpoint_addr());

        let revoker = DaemonNode::spawn(DaemonNodeConfig {
            did: ROOT_DID,
            secret_seed: seed_root,
            trust_manifest: manifest.clone(),
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![responder.endpoint_id()],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn revoker");
        lookup.add_endpoint_info(revoker.endpoint_addr());

        let presenter = DaemonNode::spawn(DaemonNodeConfig {
            did: PRESENTER_DID,
            secret_seed: seed_presenter,
            trust_manifest: manifest,
            initial_state: base_state,
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn presenter");
        lookup.add_endpoint_info(presenter.endpoint_addr());

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&revoker).await;

        let d1 = SignedDelegation::sign_agile(
            &kp_root_pq,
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
        let bundle = CapabilityBundle {
            chain: vec![d1, d2.clone()],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };

        // 1) Baseline Tier::Low call succeeds before PQ revocation.
        let pre_out = presenter
            .invoke_cold(
                responder.endpoint_id(),
                InvokeMeta::new(2601, 1, Tier::Low),
                &bundle,
            )
            .await
            .expect("baseline invoke");
        assert_eq!(pre_out.receipt.decision, DecisionKind::Permit);

        // 2) Sign a HybridEd25519MlDsa44 revocation (~2.6 KiB CBOR — far larger than 214 B gossip payload!).
        let pq_rev = SignedRevocation::sign_agile(
            &kp_root_pq,
            RevocationBody {
                target_cid: Some(d2.cid),
                target_did: None,
                issuer: ROOT_DID,
                timestamp: NOW_TS,
            },
        )
        .expect("sign hybrid PQ revocation");
        assert!(pq_rev.pq_signature.is_some());
        let pq_rev_cbor = sim_core::to_dag_cbor(&pq_rev).expect("cbor");
        assert!(
            pq_rev_cbor.len() > 2500,
            "expected PQ revocation > 2500 B, got {}",
            pq_rev_cbor.len()
        );

        // Verify the 0x06 CidAnnounce envelope is exact 256 B with zero cleartext artifact CID!
        let artifact_cid = ArtifactStore::compute_cid(&pq_rev_cbor);
        let env = revoker
            .gossip()
            .seal_delta(&GossipDelta::CidAnnounce {
                kind: CID_ANNOUNCE_KIND_REVOCATION,
                root_epoch: None,
                cid: artifact_cid,
                byte_len: pq_rev_cbor.len() as u32,
            })
            .expect("seal CidAnnounce");
        let wire = env.to_bytes();
        assert_eq!(wire.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(wire.len(), 256);
        assert!(
            !wire.windows(32).any(|w| w == artifact_cid.as_bytes()),
            "256 B CidAnnounce envelope must hide artifact CID"
        );

        // 3) Broadcast via 0x06 CidAnnounce; responder fetches over DAEMON_ARTIFACT_ALPN,
        //    verifies BLAKE3 CID + HybridEd25519MlDsa44 signature, and revokes d2.cid!
        let mut version_rx = responder.gossip().subscribe_state_version();
        let t0 = Instant::now();
        let announced_cid = revoker
            .broadcast_pq_revocation(pq_rev)
            .await
            .expect("broadcast PQ revocation via 0x06 CidAnnounce");
        assert_eq!(announced_cid, artifact_cid);

        let target_hash = Hash::from(d2.cid);
        timeout(Duration::from_secs(3), async {
            loop {
                if responder
                    .state_snapshot()
                    .revoked_cids
                    .contains(&target_hash)
                    && responder.revoked_full_cids_snapshot().contains(&d2.cid)
                    && responder.gossip().metrics().applied_cid_announces >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("0x06 CidAnnounce PQ revocation did not converge within 3s");
        println!(
            "[loopback_e2e] cid_announce_pq_revocation_ms={:.2} (artifact={} B, gossip=256 B)",
            t0.elapsed().as_secs_f64() * 1000.0,
            pq_rev_cbor.len()
        );

        // 4) Subsequent invocation presenting d2 is immediately denied RevokedCid!
        let post_out = presenter
            .invoke_cold(
                responder.endpoint_id(),
                InvokeMeta::new(2602, 1, Tier::Low),
                &bundle,
            )
            .await
            .expect("post-PQ-revocation invoke");
        assert_eq!(post_out.receipt.decision, DecisionKind::Deny);
        assert_eq!(post_out.receipt.deny_reason, Some(DenyReason::RevokedCid));

        presenter.shutdown().await.expect("shutdown presenter");
        revoker.shutdown().await.expect("shutdown revoker");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

// ============================================================================
// Test 27 (always-on): Option A Forward-Secret Ratcheted Gossip — Out-of-Order,
// Forward Secrecy, Skipped-Key Zeroization, and Live Replay / Window Rejection
// ============================================================================
#[tokio::test]
async fn test_ratcheted_gossip_forward_secrecy_out_of_order_and_replay_rejection() {
    timeout(TEST_TIMEOUT, async {
        let fx = TestFixture::new(27);
        let lookup = MemoryLookup::new();

        let responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: fx.seed_responder,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn responder");
        lookup.add_endpoint_info(responder.endpoint_addr());

        let revoker = DaemonNode::spawn(DaemonNodeConfig {
            did: ROOT_DID,
            secret_seed: fx.seed_root,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![responder.endpoint_id()],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn revoker");
        lookup.add_endpoint_info(revoker.endpoint_addr());

        let presenter = DaemonNode::spawn(DaemonNodeConfig {
            did: PRESENTER_DID,
            secret_seed: fx.seed_presenter,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn presenter");
        lookup.add_endpoint_info(presenter.endpoint_addr());

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&revoker).await;

        let rev0 = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: Some(fx.d2.cid),
                target_did: None,
                issuer: ROOT_DID,
                timestamp: NOW_TS + 1,
            },
        )
        .expect("sign rev0");
        let rev1 = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: None,
                target_did: Some(7_001),
                issuer: ROOT_DID,
                timestamp: NOW_TS + 2,
            },
        )
        .expect("sign rev1");
        let rev2 = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: None,
                target_did: Some(7_002),
                issuer: ROOT_DID,
                timestamp: NOW_TS + 3,
            },
        )
        .expect("sign rev2");

        // Seal 3 consecutive Option A ratcheted envelopes (steps 0, 1, 2).
        let env0 = revoker
            .gossip()
            .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev0.clone()))
            .expect("seal ratcheted step 0");
        let env1 = revoker
            .gossip()
            .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev1))
            .expect("seal ratcheted step 1");
        // Snapshot pre-step-2 ring so we can craft a distinct-salt duplicate step-2 wire frame
        // (bypassing iroh-gossip payload-hash dedup) to verify live over-the-wire replay rejection.
        let mut pre_step2_ring = revoker.gossip_key_ring_snapshot();
        let env2 = revoker
            .gossip()
            .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev2.clone()))
            .expect("seal ratcheted step 2");
        let replay_step2_distinct_wire = pre_step2_ring
            .seal_sender_ratcheted_envelope(
                &GossipDelta::RevocationNotice(rev2.clone()),
                [0xEE; BLINDED_GOSSIP_SENDER_SALT_BYTES],
            )
            .expect("seal distinct-salt step 2 replay")
            .to_bytes();

        let w0 = env0.to_bytes();
        let w1 = env1.to_bytes();
        let w2 = env2.to_bytes();
        assert_eq!(w0.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(w1.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(w2.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(extract_ratchet_step_from_nonce(&env0.nonce), 0);
        assert_eq!(extract_ratchet_step_from_nonce(&env1.nonce), 1);
        assert_eq!(extract_ratchet_step_from_nonce(&env2.nonce), 2);
        assert!(
            !w0.windows(32).any(|w| w == fx.d2.cid.as_bytes()),
            "ratcheted 256 B envelope must not leak cleartext target CID"
        );

        // Forward secrecy check: adversary compromising sender's post-step-2 send_chain_key
        // CANNOT decrypt earlier envelopes (steps 0, 1, 2).
        let post_step2_chain = *revoker.gossip_key_ring_snapshot().send_chain_key();
        let mut fs_adversary_ring = GossipKeyRing::new_for_mesh(
            fx.manifest.root_epoch(),
            post_step2_chain,
            RESPONDER_DID,
            fx.manifest.enrolled_dids(),
            GossipKeyMode::RatchetStrict,
        );
        for past_wire in [&w0, &w1, &w2] {
            assert!(matches!(
                fs_adversary_ring.open_sender_ratcheted_envelope(past_wire),
                Err(GossipError::AuthenticationFailed)
            ));
        }

        // 1) Broadcast step 2 FIRST (out-of-order!) over live iroh-gossip.
        let mut version_rx = responder.gossip().subscribe_state_version();
        revoker
            .gossip()
            .broadcast_raw_envelope(Bytes::copy_from_slice(&w2))
            .await
            .expect("broadcast step 2");

        timeout(Duration::from_secs(3), async {
            loop {
                if responder.state_snapshot().revoked_dids.contains(&7_002)
                    && responder.gossip().metrics().ratcheted_decryptions >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("out-of-order step 2 did not converge");

        let snap_after_2 = responder.gossip_key_ring_snapshot();
        assert_eq!(snap_after_2.recv_floor_for(ROOT_DID), Some(0));
        assert_eq!(snap_after_2.skipped_keys_len_for(ROOT_DID), 2);

        // 2) Replay step 2 (both direct ring check AND live over-the-wire distinct-salt frame).
        let mut direct_replay_ring = snap_after_2.clone();
        assert!(matches!(
            direct_replay_ring.open_sender_ratcheted_envelope(&w2),
            Err(GossipError::RatchetReplayOrOutOfWindow { step: 2, .. })
        ));
        let rej_before = responder.gossip().metrics().rejected_invalid_messages;
        revoker
            .gossip()
            .broadcast_raw_envelope(Bytes::copy_from_slice(&replay_step2_distinct_wire))
            .await
            .expect("broadcast replay step 2");
        timeout(Duration::from_secs(3), async {
            loop {
                if responder.gossip().metrics().rejected_invalid_messages > rej_before {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("replayed step 2 was not rejected");

        // 3) Deliver step 0 and step 1 out-of-order; responder consumes & zeroizes cached skipped
        //    keys and advances recv_floor to 3.
        revoker
            .gossip()
            .broadcast_raw_envelope(Bytes::copy_from_slice(&w0))
            .await
            .expect("broadcast step 0");
        revoker
            .gossip()
            .broadcast_raw_envelope(Bytes::copy_from_slice(&w1))
            .await
            .expect("broadcast step 1");

        let target_hash = Hash::from(fx.d2.cid);
        timeout(Duration::from_secs(3), async {
            loop {
                let st = responder.state_snapshot();
                if st.revoked_cids.contains(&target_hash)
                    && st.revoked_dids.contains(&7_001)
                    && responder
                        .gossip_key_ring_snapshot()
                        .recv_floor_for(ROOT_DID)
                        == Some(3)
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("steps 0 and 1 did not converge");

        let snap_after_all = responder.gossip_key_ring_snapshot();
        assert_eq!(snap_after_all.recv_floor_for(ROOT_DID), Some(3));
        assert_eq!(snap_after_all.skipped_keys_len_for(ROOT_DID), 0);
        assert!(responder.gossip().metrics().ratcheted_decryptions >= 3);

        // 4) Out-of-window step (recv_floor + MAX_RATCHET_SKIP + 1) rejected fail-closed.
        let mut far_sender_ring = revoker.gossip_key_ring_snapshot();
        let far_delta = GossipDelta::RevocationNotice(rev2);
        let mut far_wire = [0u8; BLINDED_GOSSIP_WIRE_BYTES];
        for idx in 0..=(MAX_RATCHET_SKIP + 1) {
            let mut salt_16 = [0u8; BLINDED_GOSSIP_SENDER_SALT_BYTES];
            salt_16[0] = idx as u8;
            far_wire = far_sender_ring
                .seal_sender_ratcheted_envelope(&far_delta, salt_16)
                .expect("advance sender ring beyond window")
                .to_bytes();
        }
        let mut oow_ring = snap_after_all.clone();
        assert!(matches!(
            oow_ring.open_sender_ratcheted_envelope(&far_wire),
            Err(GossipError::RatchetReplayOrOutOfWindow { .. })
        ));

        // 5) Revoked delegation d2 from ratcheted step 0 is enforced at live QUIC admission.
        let bundle = CapabilityBundle {
            chain: vec![fx.d1.clone(), fx.d2.clone()],
            witnesses: vec![],
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let out = presenter
            .invoke_cold(
                responder.endpoint_id(),
                InvokeMeta::new(2701, 1, Tier::Low),
                &bundle,
            )
            .await
            .expect("invoke after ratcheted revocation");
        assert_eq!(out.receipt.decision, DecisionKind::Deny);
        assert_eq!(out.receipt.deny_reason, Some(DenyReason::RevokedCid));

        presenter.shutdown().await.expect("shutdown presenter");
        revoker.shutdown().await.expect("shutdown revoker");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

// ============================================================================
// Test 28 (pq-mldsa): FIPS 203 ML-KEM-768 PCS Gossip Re-Key via
// CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7 Heals After Symmetric Key Compromise
// ============================================================================
#[cfg(feature = "pq-mldsa")]
#[tokio::test]
async fn test_mlkem768_pcs_gossip_rekey_via_cid_announce_heals_after_key_compromise() {
    timeout(TEST_TIMEOUT, async {
        let salt = 28u8;
        let lookup = MemoryLookup::new();

        let kp_root_pq = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt),
        )
        .expect("hybrid root");
        let kp_root_succ = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt + 1),
        )
        .expect("hybrid succ");

        let seed_root = deterministic_seed(ROOT_DID, salt + 50);
        let seed_responder = deterministic_seed(RESPONDER_DID, salt);
        let kp_root_classic = DaemonKeypair::from_seed(ROOT_DID, seed_root);
        let kp_responder = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);

        let initial_gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, ROOT_TOPIC_TAG, b"pq-rekey-28");
        let succ_comm = compute_successor_commitment_agile(&kp_root_succ.public_key());
        let mut raw_manifest = RootTrustManifest::new_agile(
            &kp_root_pq,
            ROOT_TOPIC_TAG.to_vec(),
            initial_gossip_key,
            succ_comm,
        )
        .expect("new_agile");
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                RESPONDER_DID,
                PublicKeyMaterial::Ed25519(kp_responder.public_key_bytes()),
                vec![DeviceRole::Actuator],
                NOW_TS - 100,
            )
            .expect("enroll responder");
        // Also register an Ed25519 monitor key so classic compact revocations verify in the mesh.
        let seed_monitor = deterministic_seed(MONITOR_DID, salt);
        let kp_monitor = DaemonKeypair::from_seed(MONITOR_DID, seed_monitor);
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                MONITOR_DID,
                PublicKeyMaterial::Ed25519(kp_monitor.public_key_bytes()),
                vec![DeviceRole::Presenter],
                NOW_TS - 100,
            )
            .expect("enroll monitor");
        let manifest = raw_manifest.verify().expect("verify manifest");

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![],
            equivocators: vec![],
            quorum_k: 1,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: vec![],
        };

        let pq_policy = PqEnforcementPolicy {
            require_pq_kem: true,
            wire_profile: WireProfile::PostQuantum,
            ..PqEnforcementPolicy::default()
        };

        let responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: seed_responder,
            trust_manifest: manifest.clone(),
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn responder");
        lookup.add_endpoint_info(responder.endpoint_addr());

        let revoker = DaemonNode::spawn(DaemonNodeConfig {
            did: ROOT_DID,
            secret_seed: seed_root,
            trust_manifest: manifest.clone(),
            initial_state: base_state,
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![responder.endpoint_id()],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn revoker");
        lookup.add_endpoint_info(revoker.endpoint_addr());

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&revoker).await;

        // Install FIPS 203 ML-KEM-768 keypairs on responder and revoker.
        let responder_kem = GossipKemKeypair::from_u64_seed(RESPONDER_DID, 28_001);
        let responder_ek = responder_kem.encapsulation_key_bytes().to_vec();
        responder.set_gossip_kem_keypair(responder_kem);
        revoker.set_gossip_kem_keypair(GossipKemKeypair::from_u64_seed(ROOT_DID, 28_002));

        // 1) Simulate full compromise of initial symmetric mesh_gossip_key & static sub-root.
        let compromised_static = *responder
            .gossip_key_ring_snapshot()
            .static_key()
            .expect("static sub-root in StaticCompat");
        assert_eq!(
            compromised_static,
            *derive_static_subroot(&initial_gossip_key)
        );
        let mut adversary_ring = GossipKeyRing::new_for_mesh(
            0,
            initial_gossip_key,
            RESPONDER_DID,
            manifest.enrolled_dids(),
            GossipKeyMode::StaticCompat,
        );

        // Verify root-scoped overlap enforcement for CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7.
        {
            let mut rotated_ring = GossipKeyRing::with_overlap_window(0, initial_gossip_key, 2);
            rotated_ring.rotate(1, [0x99; 32], 5);
            let bad_overlap_rekey = BlindedGossipEnvelope::seal(
                &compromised_static,
                0,
                [0x28; 24],
                &GossipDelta::CidAnnounce {
                    kind: CID_ANNOUNCE_KIND_GOSSIP_REKEY,
                    root_epoch: None,
                    cid: blake3_cid(b"test/rekey", b"overlap-none"),
                    byte_len: 1400,
                },
            )
            .expect("seal bad overlap rekey")
            .to_bytes();
            assert!(matches!(
                rotated_ring.open_envelope(&bad_overlap_rekey, 5),
                Err(GossipError::PreRotationOverlapViolation { .. })
            ));
        }

        // 2) Issuer creates & broadcasts ML-KEM-768 GossipRekeyBundle (rekey_gen = 1)
        //    via 0x06 CidAnnounce (kind = CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7) + DAEMON_ARTIFACT_ALPN.
        let (rekey_bundle, issuer_secret) = GossipRekeyBundle::seal_and_sign(
            &kp_root_pq,
            1,
            0,
            &[(RESPONDER_DID, responder_ek.as_slice())],
            [0x5Au8; 32],
        )
        .expect("seal & sign ML-KEM-768 GossipRekeyBundle");
        assert_eq!(
            rekey_bundle.recipients[0].kem_ciphertext.len(),
            MLKEM768_CIPHERTEXT_BYTES
        );

        let mut version_rx = responder.gossip().subscribe_state_version();
        let t0 = Instant::now();
        let _rekey_cid = revoker
            .broadcast_gossip_rekey(rekey_bundle, *issuer_secret)
            .await
            .expect("broadcast ML-KEM-768 gossip rekey");

        timeout(Duration::from_secs(3), async {
            loop {
                if responder.gossip_key_ring_snapshot().rekey_gen() == 1
                    && responder.gossip().metrics().applied_gossip_rekeys >= 1
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("ML-KEM-768 gossip rekey did not converge within 3s");
        println!(
            "[loopback_e2e] mlkem768_pcs_gossip_rekey_ms={:.2}",
            t0.elapsed().as_secs_f64() * 1000.0
        );

        // Both revoker and responder converged to the exact same healed post-quantum key!
        let revoker_healed = revoker.gossip_key_ring_snapshot();
        let responder_healed = responder.gossip_key_ring_snapshot();
        assert_eq!(revoker_healed.rekey_gen(), 1);
        assert_eq!(responder_healed.rekey_gen(), 1);
        assert_eq!(revoker_healed.static_key(), responder_healed.static_key());
        assert_ne!(revoker_healed.static_key(), Some(&compromised_static));

        // 3) Adversary holding the compromised pre-rekey symmetric key attempts to inject a
        //    forged revocation envelope -> responder REJECTS it fail-closed!
        let forged_rev = SignedRevocation::sign(
            &kp_monitor,
            RevocationBody {
                target_cid: None,
                target_did: Some(88_888),
                issuer: MONITOR_DID,
                timestamp: NOW_TS + 10,
            },
        )
        .expect("sign forged rev");
        let forged_env = revoker
            .gossip()
            .seal_delta_with_key(
                &compromised_static,
                0,
                &GossipDelta::RevocationNotice(forged_rev),
            )
            .expect("seal forged under compromised key");
        let rej_before = responder.gossip().metrics().rejected_invalid_messages;
        revoker
            .gossip()
            .broadcast_raw_envelope(Bytes::copy_from_slice(&forged_env.to_bytes()))
            .await
            .expect("broadcast forged pre-rekey envelope");

        timeout(Duration::from_secs(3), async {
            loop {
                if responder.gossip().metrics().rejected_invalid_messages > rej_before {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("pre-rekey compromised envelope was not rejected");
        assert!(!responder.state_snapshot().revoked_dids.contains(&88_888));

        // 4) Post-rekey ratcheted revocation heals confidentiality AND integrity:
        //    adversary holding compromised_key CANNOT decrypt it, while responder DOES apply it!
        let post_rekey_rev = SignedRevocation::sign(
            &kp_monitor,
            RevocationBody {
                target_cid: None,
                target_did: Some(99_999),
                issuer: MONITOR_DID,
                timestamp: NOW_TS + 20,
            },
        )
        .expect("sign post-rekey rev");
        let _ = &kp_root_classic;
        let healed_env = revoker
            .broadcast_ratcheted_revocation(post_rekey_rev)
            .await
            .expect("broadcast healed post-rekey ratcheted revocation");
        let healed_wire = healed_env.to_bytes();
        assert_eq!(healed_wire.len(), BLINDED_GOSSIP_WIRE_BYTES);

        // Adversary with pre-rekey key fails both standard and per-sender ratcheted open!
        assert!(matches!(
            adversary_ring.open_envelope(&healed_wire, 0),
            Err(GossipError::AuthenticationFailed)
        ));
        assert!(matches!(
            adversary_ring.open_sender_ratcheted_envelope(&healed_wire),
            Err(GossipError::AuthenticationFailed)
        ));

        timeout(Duration::from_secs(3), async {
            loop {
                if responder.state_snapshot().revoked_dids.contains(&99_999) {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("healed post-rekey ratcheted revocation did not converge");

        revoker.shutdown().await.expect("shutdown revoker");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

// ============================================================================
// Test 29 (pq-mldsa): Non-Exportable MockHardwareEnclaveSigner (Hybrid PQ)
// Enforces User-Presence Gate & Admits Over Live X25519MLKEM768 TLS-Exporter
// ============================================================================
#[cfg(feature = "pq-mldsa")]
#[tokio::test]
async fn test_mock_hardware_enclave_signer_backend_admits_hybrid_pq_invocation() {
    timeout(TEST_TIMEOUT, async {
        let salt = 29u8;
        let lookup = MemoryLookup::new();

        // Owner root is a HybridEd25519MlDsa44 keypair; presenter is a non-exportable
        // MockHardwareEnclaveSigner (SecureEnclave + HybridEd25519MlDsa44 + require_user_presence).
        let kp_root_pq = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt),
        )
        .expect("hybrid root");
        let kp_root_succ = AgileKeypair::from_seed(
            ROOT_DID,
            SigAlg::HybridEd25519MlDsa44,
            deterministic_seed(ROOT_DID, salt + 1),
        )
        .expect("hybrid succ");

        let att_key = *blake3::hash(b"test-29-hardware-enclave-attestation-key").as_bytes();
        let enclave_presenter = MockHardwareEnclaveSigner::from_u64_seed(
            PRESENTER_DID,
            SigAlg::HybridEd25519MlDsa44,
            29_001,
            EnclaveKind::SecureEnclave,
            att_key,
            true,
        )
        .expect("create hybrid MockHardwareEnclaveSigner");

        // Verify hardware attestation quote cryptographically before admission.
        let initial_att = enclave_presenter
            .hardware_attestation()
            .expect("enclave must produce hardware attestation");
        assert_eq!(initial_att.backend, EnclaveKind::SecureEnclave);
        assert_eq!(initial_att.sign_counter, 0);
        assert!(verify_hardware_attestation(
            &initial_att,
            PRESENTER_DID,
            &enclave_presenter.public_key(),
            &att_key
        ));

        let seed_presenter_transport = deterministic_seed(PRESENTER_DID, salt + 40);
        let seed_responder = deterministic_seed(RESPONDER_DID, salt);
        let kp_responder = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);

        let gossip_key =
            RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, ROOT_TOPIC_TAG, b"enclave-29");
        let succ_comm = compute_successor_commitment_agile(&kp_root_succ.public_key());
        let mut raw_manifest = RootTrustManifest::new_agile(
            &kp_root_pq,
            ROOT_TOPIC_TAG.to_vec(),
            gossip_key,
            succ_comm,
        )
        .expect("new_agile");
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                PRESENTER_DID,
                enclave_presenter.public_key(),
                vec![DeviceRole::Presenter],
                NOW_TS - 100,
            )
            .expect("enroll hybrid enclave presenter");
        raw_manifest
            .enroll_agile(
                &kp_root_pq,
                RESPONDER_DID,
                PublicKeyMaterial::Ed25519(kp_responder.public_key_bytes()),
                vec![DeviceRole::Actuator],
                NOW_TS - 100,
            )
            .expect("enroll responder");
        let manifest = raw_manifest.verify().expect("verify manifest");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"enclave-epoch-29");
        let mut genesis_epoch = EpochHeader {
            author: ROOT_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 10,
            root_hash: Hash::from(epoch_cid),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch],
            equivocators: vec![],
            quorum_k: 1,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: vec![],
        };

        let pq_policy = PqEnforcementPolicy {
            require_pq_kem: true,
            require_pq_root: true,
            min_sig_alg_low: SigAlg::HybridEd25519MlDsa44,
            min_sig_alg_medium: SigAlg::HybridEd25519MlDsa44,
            min_sig_alg_high: SigAlg::HybridEd25519MlDsa44,
            wire_profile: WireProfile::PostQuantum,
        };

        let responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: seed_responder,
            trust_manifest: manifest.clone(),
            initial_state: base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: Some(Arc::new(TlsExporterSessionBindingVerifier)),
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn responder");
        lookup.add_endpoint_info(responder.endpoint_addr());

        let presenter = DaemonNode::spawn(DaemonNodeConfig {
            did: PRESENTER_DID,
            secret_seed: seed_presenter_transport,
            trust_manifest: manifest,
            initial_state: base_state,
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: Some(Arc::new(TlsExporterSessionBindingVerifier)),
            pq_policy,
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::default(),
        })
        .await
        .expect("spawn presenter");
        lookup.add_endpoint_info(presenter.endpoint_addr());

        // Sign delegation to PRESENTER_DID via root's SoftwareSigner (SignerBackend path).
        let root_signer = sim_core::SoftwareSigner::new(kp_root_pq);
        let d1 = SignedDelegation::sign_with_backend(
            &root_signer,
            DelegationBody {
                issuer: ROOT_DID,
                audience: PRESENTER_DID,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0xFF,
                }],
                not_before: NOW_TS - 3_600,
                expiry: NOW_TS + 86_400,
                parent_cid: None,
            },
        )
        .expect("sign delegation with SignerBackend");

        let bundle = CapabilityBundle {
            chain: vec![d1],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };

        // 1) Before authorizing user presence on the enclave, invoke MUST fail closed with
        //    UserPresenceRequired and zero increment to sign_counter.
        let blocked = presenter
            .invoke_cold_with_exporter_backend(
                responder.endpoint_id(),
                InvokeMeta::new(2901, 1, Tier::Low),
                &bundle,
                &enclave_presenter,
            )
            .await;
        assert!(matches!(
            blocked,
            Err(NodeError::Crypto(CryptoError::UserPresenceRequired(
                PRESENTER_DID
            )))
        ));
        assert_eq!(enclave_presenter.sign_counter(), 0);

        // 2) Authorize local user presence on the mock hardware enclave and invoke over live
        //    X25519MLKEM768 QUIC + TlsExporterSessionBindingVerifier -> Permit!
        enclave_presenter.authorize_user_presence(true);
        let out = presenter
            .invoke_cold_with_exporter_backend(
                responder.endpoint_id(),
                InvokeMeta::new(2902, 1, Tier::Low),
                &bundle,
                &enclave_presenter,
            )
            .await
            .expect("enclave-backed hybrid PQ invocation should succeed");
        assert_eq!(out.receipt.decision, DecisionKind::Permit);
        assert_eq!(enclave_presenter.sign_counter(), 1);

        let updated_att = enclave_presenter
            .hardware_attestation()
            .expect("updated hardware attestation");
        assert_eq!(updated_att.sign_counter, 1);
        assert!(verify_hardware_attestation(
            &updated_att,
            PRESENTER_DID,
            &enclave_presenter.public_key(),
            &att_key
        ));

        presenter.shutdown().await.expect("shutdown presenter");
        responder.shutdown().await.expect("shutdown responder");
    })
    .await
    .expect("test timed out");
}

// ============================================================================
// Test 30 (always-on): 5-Node Concurrent Per-Sender Sender-Key Ratchet Storm
// in GossipKeyMode::RatchetStrict with Zero Step-0 Collisions & Zero k_0 RAM Retention
// ============================================================================
#[tokio::test]
async fn test_five_node_concurrent_sender_key_ratchet_storm_and_zero_k0_retention() {
    timeout(Duration::from_secs(20), async {
        let fx = TestFixture::new(30);
        let lookup = MemoryLookup::new();
        let epoch_root = *fx.manifest.mesh_gossip_key();

        let node_specs: [(Did, [u8; 32]); 5] = [
            (ROOT_DID, fx.seed_root),
            (PRESENTER_DID, fx.seed_presenter),
            (RESPONDER_DID, fx.seed_responder),
            (MONITOR_DID, fx.seed_monitor),
            (OTHER_PEER_DID, fx.seed_other_peer),
        ];

        let mut nodes: Vec<DaemonNode> = Vec::with_capacity(5);
        let mut spawned_ids = Vec::with_capacity(5);

        for (did, seed) in node_specs {
            let node = DaemonNode::spawn(DaemonNodeConfig {
                did,
                secret_seed: seed,
                trust_manifest: fx.manifest.clone(),
                initial_state: fx.base_state.clone(),
                transport_mode: TransportMode::loopback_with(lookup.clone()),
                transport_hook: None,
                clock: Arc::new(VirtualClock::new(NOW_TS)),
                gossip_bootstrap: spawned_ids.clone(),
                policy_engine: None,
                ranging_sensor: None,
                max_bound_rtt_ns: None,
                session_binding_verifier: None,
                pq_policy: PqEnforcementPolicy::default(),
                crypto_provider: None,
                durable_dir: None,
                signer_backend: None,
                gossip_key_mode: GossipKeyMode::RatchetStrict,
            })
            .await
            .expect("spawn RatchetStrict daemon");

            assert_eq!(node.gossip_key_mode(), GossipKeyMode::RatchetStrict);
            let snap = node.gossip_key_ring_snapshot();
            assert!(!snap.has_static_key());
            assert!(snap.static_key().is_none());
            assert!(snap.recv_chain_state(did).is_none());

            lookup.add_endpoint_info(node.endpoint_addr());
            spawned_ids.push(node.endpoint_id());
            nodes.push(node);
        }

        // Ensure every node has joined the 5-node gossip mesh before starting the concurrent storm.
        for (idx, node) in nodes.iter().enumerate() {
            let peers: Vec<_> = spawned_ids
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != idx)
                .map(|(_, &id)| id)
                .collect();
            node.gossip()
                .join_peers(peers)
                .await
                .expect("join mesh peers");
        }
        for node in &nodes {
            wait_for_neighbor_up(node).await;
        }
        // Wait until the hub node sees at least 2 neighbors so HyParView active views are linked.
        {
            let mut rx = nodes[0].gossip().subscribe_state_version();
            timeout(Duration::from_secs(5), async {
                loop {
                    if nodes[0].gossip().metrics().neighbor_up_events >= 2 {
                        break;
                    }
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .expect("5-node mesh did not form active neighborhood");
        }

        // All 5 nodes concurrently emit steps 0, 1, 2 (15 simultaneous 256 B envelopes!).
        let kp_root = &fx.kp_root;
        let make_rev = |sender_idx: usize, step: u32| {
            let target_did = 30_000 + (sender_idx as u64) * 100 + u64::from(step);
            SignedRevocation::sign(
                kp_root,
                RevocationBody {
                    target_cid: None,
                    target_did: Some(target_did),
                    issuer: ROOT_DID,
                    timestamp: NOW_TS + (sender_idx as u64) * 10 + u64::from(step),
                },
            )
            .expect("sign storm revocation")
        };

        let mut version_rxs: Vec<_> = nodes
            .iter()
            .map(|n| n.gossip().subscribe_state_version())
            .collect();

        let (r0, r1, r2, r3, r4) = tokio::join!(
            async {
                let mut wires = Vec::new();
                for step in 0..3u32 {
                    let env = nodes[0]
                        .broadcast_ratcheted_revocation(make_rev(0, step))
                        .await
                        .expect("node 0 broadcast");
                    wires.push(env.to_bytes());
                }
                wires
            },
            async {
                let mut wires = Vec::new();
                for step in 0..3u32 {
                    let env = nodes[1]
                        .broadcast_ratcheted_revocation(make_rev(1, step))
                        .await
                        .expect("node 1 broadcast");
                    wires.push(env.to_bytes());
                }
                wires
            },
            async {
                let mut wires = Vec::new();
                for step in 0..3u32 {
                    let env = nodes[2]
                        .broadcast_ratcheted_revocation(make_rev(2, step))
                        .await
                        .expect("node 2 broadcast");
                    wires.push(env.to_bytes());
                }
                wires
            },
            async {
                let mut wires = Vec::new();
                for step in 0..3u32 {
                    let env = nodes[3]
                        .broadcast_ratcheted_revocation(make_rev(3, step))
                        .await
                        .expect("node 3 broadcast");
                    wires.push(env.to_bytes());
                }
                wires
            },
            async {
                let mut wires = Vec::new();
                for step in 0..3u32 {
                    let env = nodes[4]
                        .broadcast_ratcheted_revocation(make_rev(4, step))
                        .await
                        .expect("node 4 broadcast");
                    wires.push(env.to_bytes());
                }
                wires
            },
        );
        let all_wires = [r0, r1, r2, r3, r4];
        for node_wires in &all_wires {
            for wire in node_wires {
                assert_eq!(wire.len(), BLINDED_GOSSIP_WIRE_BYTES);
            }
        }

        // Wait for all 5 nodes to converge on all 4 peers' steps 0, 1, 2 (zero step-0 collisions!).
        for (recv_idx, node) in nodes.iter().enumerate() {
            let rx = &mut version_rxs[recv_idx];
            timeout(Duration::from_secs(8), async {
                loop {
                    let st = node.state_snapshot();
                    let kr = node.gossip_key_ring_snapshot();
                    let all_converged =
                        node_specs.iter().enumerate().all(|(s_idx, &(s_did, _))| {
                            if s_idx == recv_idx {
                                return true;
                            }
                            let floor_ok = kr.recv_floor_for(s_did) == Some(3);
                            let revs_ok = (0..3u32).all(|step| {
                                let target = 30_000 + (s_idx as u64) * 100 + u64::from(step);
                                st.revoked_dids.contains(&target)
                            });
                            floor_ok && revs_ok
                        });
                    if all_converged {
                        break;
                    }
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("node {recv_idx} did not converge on 5-node ratchet storm"));
        }

        // Verify per-node forward-secrecy invariants, zero k_0 RAM retention, and per-sender replay rejection.
        for (recv_idx, node) in nodes.iter().enumerate() {
            let my_did = node_specs[recv_idx].0;
            let snap = node.gossip_key_ring_snapshot();
            assert!(!snap.has_static_key());
            assert_eq!(snap.send_step(), 3);
            let k0_self = derive_sender_ratchet_root(&epoch_root, my_did);
            assert_ne!(
                snap.send_chain_key(),
                &*k0_self,
                "node {my_did} must NOT retain its own k_{{0, did}} in RAM"
            );
            assert!(snap.recv_chain_state(my_did).is_none());

            for (s_idx, &(peer_did, _)) in node_specs.iter().enumerate() {
                if s_idx == recv_idx {
                    continue;
                }
                let peer_state = snap
                    .recv_chain_state(peer_did)
                    .expect("peer receive ratchet state");
                assert_eq!(peer_state.floor(), 3);
                assert_eq!(peer_state.skipped_keys_len(), 0);
                let k0_peer = derive_sender_ratchet_root(&epoch_root, peer_did);
                assert_ne!(
                    peer_state.chain_key(),
                    &*k0_peer,
                    "node {my_did} must NOT retain peer {peer_did}'s k_{{0, did}} in RAM"
                );

                // Replaying step 0 from peer_did MUST be rejected per-sender!
                let mut replay_ring = snap.clone();
                assert!(matches!(
                    replay_ring.open_sender_ratcheted_envelope(&all_wires[s_idx][0]),
                    Err(GossipError::RatchetReplayOrOutOfWindow { step: 0, .. })
                ));
            }
        }

        // Static envelope sealed under static sub-root MUST be rejected in RatchetStrict mode!
        let static_sub = *derive_static_subroot(&epoch_root);
        let static_rev = SignedRevocation::sign(
            kp_root,
            RevocationBody {
                target_cid: None,
                target_did: Some(30_999),
                issuer: ROOT_DID,
                timestamp: NOW_TS + 999,
            },
        )
        .expect("sign static rev");
        let static_env = nodes[0]
            .gossip()
            .seal_delta_with_key(&static_sub, 0, &GossipDelta::RevocationNotice(static_rev))
            .expect("seal static envelope");
        let rej_before = nodes[1].gossip().metrics().rejected_invalid_messages;
        let mut rx1 = nodes[1].gossip().subscribe_state_version();
        nodes[0]
            .gossip()
            .broadcast_raw_envelope(Bytes::copy_from_slice(&static_env.to_bytes()))
            .await
            .expect("broadcast static envelope");
        timeout(Duration::from_secs(3), async {
            loop {
                if nodes[1].gossip().metrics().rejected_invalid_messages > rej_before {
                    break;
                }
                if rx1.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("RatchetStrict node did not reject static envelope");
        assert!(!nodes[1].state_snapshot().revoked_dids.contains(&30_999));

        for node in nodes {
            node.shutdown().await.expect("shutdown storm node");
        }
    })
    .await
    .expect("test timed out");
}

// ============================================================================
// Test 31 (always-on): Crash-Safe Durable Reboot, Torn-Tail Recovery, and
// Hardware-Counter Rollback-Sealed Snapshot Rejection
// ============================================================================
#[tokio::test]
async fn test_crash_safe_durable_reboot_torn_tail_and_rollback_rejection() {
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    timeout(Duration::from_secs(15), async {
        let fx = TestFixture::new(31);
        let lookup = MemoryLookup::new();
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("mesh-iroh-e2e-durable-31-{pid}"));
        let stale_dir = std::env::temp_dir().join(format!("mesh-iroh-e2e-durable-31-stale-{pid}"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&stale_dir);
        fs::create_dir_all(&dir).expect("create durable dir");
        fs::create_dir_all(&stale_dir).expect("create stale snapshot dir");

        let hsm = Arc::new(
            MockHardwareEnclaveSigner::from_seed(
                RESPONDER_DID,
                SigAlg::Ed25519,
                fx.seed_responder,
                EnclaveKind::SecureEnclave,
                [0x31u8; 32],
                false,
            )
            .expect("provision MockHardwareEnclaveSigner"),
        );

        let responder = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: fx.seed_responder,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: Some(dir.clone()),
            signer_backend: Some(hsm.clone() as Arc<dyn SignerBackend>),
            gossip_key_mode: GossipKeyMode::RatchetStrict,
        })
        .await
        .expect("spawn durable responder");
        lookup.add_endpoint_info(responder.endpoint_addr());

        let revoker = DaemonNode::spawn(DaemonNodeConfig {
            did: ROOT_DID,
            secret_seed: fx.seed_root,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![responder.endpoint_id()],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::RatchetStrict,
        })
        .await
        .expect("spawn revoker");
        lookup.add_endpoint_info(revoker.endpoint_addr());

        wait_for_neighbor_up(&responder).await;
        wait_for_neighbor_up(&revoker).await;

        let mut version_rx = responder.gossip().subscribe_state_version();

        // 1) Ingest ratcheted revocation step 0 (target_cid = d2.cid) & seal checkpoint #1.
        let rev0 = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: Some(fx.d2.cid),
                target_did: None,
                issuer: ROOT_DID,
                timestamp: NOW_TS + 1,
            },
        )
        .expect("sign rev0");
        let w0 = revoker
            .broadcast_ratcheted_revocation(rev0)
            .await
            .expect("broadcast ratcheted step 0")
            .to_bytes();

        timeout(Duration::from_secs(3), async {
            loop {
                if responder.revoked_full_cids_snapshot().contains(&fx.d2.cid)
                    && responder
                        .gossip_key_ring_snapshot()
                        .recv_floor_for(ROOT_DID)
                        == Some(1)
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("step 0 did not converge");

        let seal1 = responder
            .checkpoint_durable_state()
            .expect("checkpoint 1")
            .expect("rollback seal 1");
        assert_eq!(seal1.hardware_sign_counter, 1);
        assert_eq!(hsm.sign_counter(), 1);

        // Verify unratcheted k_{0, ROOT_DID} NEVER appears on disk in checkpoint.cbor!
        let k0_root = derive_sender_ratchet_root(fx.manifest.mesh_gossip_key(), ROOT_DID);
        let ckpt_bytes = fs::read(dir.join(CHECKPOINT_FILENAME)).expect("read checkpoint.cbor");
        assert!(
            !ckpt_bytes.windows(32).any(|w| w == k0_root.as_slice()),
            "checkpoint.cbor must NEVER persist unratcheted k_0"
        );

        // Snapshot durable directory at hardware_sign_counter = 1 for rollback testing.
        fs::copy(
            dir.join(CHECKPOINT_FILENAME),
            stale_dir.join(CHECKPOINT_FILENAME),
        )
        .expect("copy stale checkpoint");
        fs::copy(dir.join(JOURNAL_FILENAME), stale_dir.join(JOURNAL_FILENAME))
            .expect("copy stale journal");

        // 2) Advance further: ratcheted step 1 -> checkpoint #2 (hw_counter = 2),
        //    then uncheckpointed ratcheted step 2 -> journal tail!
        let rev1 = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: None,
                target_did: Some(31_001),
                issuer: ROOT_DID,
                timestamp: NOW_TS + 2,
            },
        )
        .expect("sign rev1");
        let _w1 = revoker
            .broadcast_ratcheted_revocation(rev1)
            .await
            .expect("broadcast ratcheted step 1")
            .to_bytes();

        timeout(Duration::from_secs(3), async {
            loop {
                if responder.state_snapshot().revoked_dids.contains(&31_001)
                    && responder
                        .gossip_key_ring_snapshot()
                        .recv_floor_for(ROOT_DID)
                        == Some(2)
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("step 1 did not converge");

        let seal2 = responder
            .checkpoint_durable_state()
            .expect("checkpoint 2")
            .expect("rollback seal 2");
        assert_eq!(seal2.hardware_sign_counter, 2);
        assert_eq!(hsm.sign_counter(), 2);

        let tail_cid = blake3_cid(b"test/durable-31", b"uncheckpointed-tail-revocation");
        let rev2 = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: Some(tail_cid),
                target_did: Some(31_002),
                issuer: ROOT_DID,
                timestamp: NOW_TS + 3,
            },
        )
        .expect("sign rev2");
        let w2 = revoker
            .broadcast_ratcheted_revocation(rev2)
            .await
            .expect("broadcast ratcheted step 2")
            .to_bytes();

        timeout(Duration::from_secs(3), async {
            loop {
                if responder.revoked_full_cids_snapshot().contains(&tail_cid)
                    && responder.state_snapshot().revoked_dids.contains(&31_002)
                    && responder
                        .gossip_key_ring_snapshot()
                        .recv_floor_for(ROOT_DID)
                        == Some(3)
                {
                    break;
                }
                if version_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("step 2 did not converge");

        // Simulate crash before checkpoint #3 + append torn-tail garbage bytes to journal.cbor.
        responder.shutdown().await.expect("shutdown responder");
        let torn_tail = b"\x00\x00\x00\x77torn-tail-partial-write";
        {
            let mut jf = OpenOptions::new()
                .append(true)
                .open(dir.join(JOURNAL_FILENAME))
                .expect("open journal for torn tail");
            jf.write_all(torn_tail).expect("write torn tail");
            jf.sync_data().expect("sync torn tail");
        }

        // 3) Reboot responder on dir -> recovers checkpoint #2 + replays step 2 tail + truncates torn tail.
        let responder_rebooted = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: fx.seed_responder,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![revoker.endpoint_id()],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: Some(dir.clone()),
            signer_backend: Some(hsm.clone() as Arc<dyn SignerBackend>),
            gossip_key_mode: GossipKeyMode::RatchetStrict,
        })
        .await
        .expect("reboot durable responder");
        lookup.add_endpoint_info(responder_rebooted.endpoint_addr());

        let stats = responder_rebooted
            .durable_recovery_stats()
            .expect("durable recovery stats");
        assert!(stats.loaded_checkpoint);
        assert_eq!(stats.persisted_hw_counter, 2);
        assert_eq!(stats.torn_tail_bytes_truncated, torn_tail.len());
        assert!(stats.replayed_tail_entries >= 2);

        // Zero security-state loss across checkpoint + journal tail!
        let reboot_full_cids = responder_rebooted.revoked_full_cids_snapshot();
        let reboot_state = responder_rebooted.state_snapshot();
        assert!(reboot_full_cids.contains(&fx.d2.cid));
        assert!(reboot_full_cids.contains(&tail_cid));
        assert!(reboot_state.revoked_cids.contains(&Hash::from(fx.d2.cid)));
        assert!(reboot_state.revoked_cids.contains(&Hash::from(tail_cid)));
        assert!(reboot_state.revoked_dids.contains(&31_001));
        assert!(reboot_state.revoked_dids.contains(&31_002));

        let mut reboot_ring = responder_rebooted.gossip_key_ring_snapshot();
        assert_eq!(reboot_ring.recv_floor_for(ROOT_DID), Some(3));
        // Previously consumed steps 0 and 2 remain rejected as replays after reboot!
        assert!(matches!(
            reboot_ring.open_sender_ratcheted_envelope(&w0),
            Err(GossipError::RatchetReplayOrOutOfWindow { step: 0, .. })
        ));
        assert!(matches!(
            reboot_ring.open_sender_ratcheted_envelope(&w2),
            Err(GossipError::RatchetReplayOrOutOfWindow { step: 2, .. })
        ));

        // Step 3 from revoker opens seamlessly on the rebooted responder's restored advanced chain!
        let rev3 = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: None,
                target_did: Some(31_003),
                issuer: ROOT_DID,
                timestamp: NOW_TS + 4,
            },
        )
        .expect("sign rev3");
        let w3 = revoker
            .gossip()
            .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev3))
            .expect("seal step 3")
            .to_bytes();
        let (_, _, sender_did, step3) = reboot_ring
            .open_sender_ratcheted_envelope(&w3)
            .expect("post-reboot step 3 must open seamlessly");
        assert_eq!(sender_did, ROOT_DID);
        assert_eq!(step3, 3);

        responder_rebooted
            .shutdown()
            .await
            .expect("shutdown rebooted responder");
        revoker.shutdown().await.expect("shutdown revoker");

        // 4) Swapping in the stale snapshot directory (hw_counter = 1 < hsm.sign_counter() = 2)
        //    MUST fail closed with StoreError::RollbackDetected!
        let rollback_err = DaemonNode::spawn(DaemonNodeConfig {
            did: RESPONDER_DID,
            secret_seed: fx.seed_responder,
            trust_manifest: fx.manifest.clone(),
            initial_state: fx.base_state.clone(),
            transport_mode: TransportMode::loopback_with(lookup.clone()),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: Some(stale_dir.clone()),
            signer_backend: Some(hsm as Arc<dyn SignerBackend>),
            gossip_key_mode: GossipKeyMode::RatchetStrict,
        })
        .await
        .expect_err("stale snapshot directory MUST fail closed with RollbackDetected");

        assert!(matches!(
            rollback_err,
            NodeError::Store(StoreError::RollbackDetected {
                persisted_counter: 1,
                required_min_counter: 2
            })
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&stale_dir);
    })
    .await
    .expect("test timed out");
}
