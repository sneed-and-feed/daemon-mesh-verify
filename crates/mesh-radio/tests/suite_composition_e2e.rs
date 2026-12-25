//! Cross-pillar End-to-End Composition Verification Suite (Wave 3B).
//!
//! Exercises all three product pillars (`mesh-guard`, `mesh-oracle`, `mesh-radio`) together with
//! Wave 1 optimizations in `mesh-iroh` (`QuicConnectionPool`, `AppCedarEngine`, read-lock
//! `CidCache`, `DMJ1` journal compaction + `AsyncJournalFlusher`, revocation expiry pruning):
//!
//! 1. `pooled_quic_25_warm_invocations_reuse_single_connection_and_evict_on_403`
//! 2. `app_cedar_and_oracle_quorum_gate_mcp_tool_calls`
//! 3. `offgrid_lora237_kiss_revocation_and_warm_auth_under_loss_and_flood`
//! 4. `durable_checkpoint_journal_compaction_torn_tail_and_rollback_seal`
//! 5. `revocation_expiry_pruning_keeps_memory_bounded`

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::ConnectionError;
use iroh::protocol::Router;
use mesh_codec::wire_cell::WireProfile;
use mesh_guard::{
    GuardedToolSpec, LocalToolGuardrail, MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, McpGuardServer,
    StaticToolRegistry,
};
use mesh_iroh::cache::build_warm_cache_artifacts;
use mesh_iroh::enrollment::{DeviceRole, RootTrustManifest, VerifiedTrustManifest};
use mesh_iroh::gossip::{GossipDelta, GossipKeyMode};
use mesh_iroh::handler::{CHANNEL_BINDING_CLOSE_CODE, CHANNEL_BINDING_CLOSE_REASON};
use mesh_iroh::pool::QuicConnectionPool;
use mesh_iroh::store::{
    CHECKPOINT_FILENAME, COMPACTED_JOURNAL_HEADER_BYTES, COMPACTED_JOURNAL_MAGIC, DurableNodeStore,
    JOURNAL_FILENAME, StoreError,
};
use mesh_iroh::transport::{TransportMode, bind_offline_endpoint};
use mesh_iroh::wire::{InvokeMeta, WireFrame};
use mesh_iroh::witness::{StaticRangingSensor, VirtualClock, WitnessChallenge, WitnessResponse};
use mesh_iroh::{
    AppCedarEngine, AuthPolicyMode, CELL_WARM_BYTES, DaemonNode, DaemonNodeConfig,
    PqEnforcementPolicy, SessionBinding,
};
use mesh_oracle::{
    DAEMON_ORACLE_ALPN, ObservationValue, OracleHandler, OracleQuorumPolicy,
    StaticObservationProvider, collect_oracle_quorum,
};
use mesh_radio::{
    RadioBridgeOutcome, RadioError, RadioMeshBridge, RadioMtuProfile, RadioPayloadKind,
    UdpRadioLink, fragment_payload,
};
use serde_json::{Value, json};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, DOMAIN_EPOCH, DaemonKeypair, DecisionKind,
    DelegationBody, DenyReason, Did, EnclaveKind, EpochHeader, Hash, MockHardwareEnclaveSigner,
    NodeState, NumericBound, ParamSchema, RevocationBody, ScopeEntry, Sig, SigAlg,
    SignedDelegation, SignedRevocation, SignerBackend, Tier, blake3_cid,
    compute_successor_commitment, encode_hex, epoch_payload_hash,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);
const NOW_TS: u64 = 1_700_000_000;

const ROOT_DID: Did = 1;
const PHONE_DID: Did = 3;
const HUB_DID: Did = 4;
const OTHER_DID: Did = 5;
const WATCH_DID: Did = 1001;
const ORACLE_1_DID: Did = 701;
const ORACLE_2_DID: Did = 702;
const ORACLE_3_DID: Did = 703;

static TMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = TMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mesh-radio-suite-e2e-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn det_seed(did: Did, salt: u8) -> [u8; 32] {
    let mut input = [0u8; 9];
    input[..8].copy_from_slice(&did.to_le_bytes());
    input[8] = salt;
    *blake3::hash(&input).as_bytes()
}

struct SuiteFixture {
    kp_root: DaemonKeypair,
    kp_phone: DaemonKeypair,
    kp_o1: DaemonKeypair,
    kp_o2: DaemonKeypair,
    kp_o3: DaemonKeypair,
    seed_phone: [u8; 32],
    seed_hub: [u8; 32],
    seed_watch: [u8; 32],
    manifest: VerifiedTrustManifest,
    epoch_cid: Cid,
    base_state: NodeState,
}

impl SuiteFixture {
    fn new(salt: u8, quorum_k: u64) -> Self {
        let seed_root = det_seed(ROOT_DID, salt);
        let seed_phone = det_seed(PHONE_DID, salt);
        let seed_hub = det_seed(HUB_DID, salt);
        let seed_other = det_seed(OTHER_DID, salt);
        let seed_watch = det_seed(WATCH_DID, salt);
        let seed_o1 = det_seed(ORACLE_1_DID, salt);
        let seed_o2 = det_seed(ORACLE_2_DID, salt);
        let seed_o3 = det_seed(ORACLE_3_DID, salt);

        let kp_root = DaemonKeypair::from_seed(ROOT_DID, seed_root);
        let kp_phone = DaemonKeypair::from_seed(PHONE_DID, seed_phone);
        let kp_hub = DaemonKeypair::from_seed(HUB_DID, seed_hub);
        let kp_other = DaemonKeypair::from_seed(OTHER_DID, seed_other);
        let kp_watch = DaemonKeypair::from_seed(WATCH_DID, seed_watch);
        let kp_o1 = DaemonKeypair::from_seed(ORACLE_1_DID, seed_o1);
        let kp_o2 = DaemonKeypair::from_seed(ORACLE_2_DID, seed_o2);
        let kp_o3 = DaemonKeypair::from_seed(ORACLE_3_DID, seed_o3);

        let kp_succ = DaemonKeypair::from_seed(ROOT_DID, det_seed(ROOT_DID, salt.wrapping_add(99)));
        let succ_comm = compute_successor_commitment(&kp_succ.public_key_bytes());
        let topic_tag = b"did:daemon-mesh:suite-e2e:1";
        let gossip_key = RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, topic_tag, &[salt]);

        let mut raw = RootTrustManifest::new(&kp_root, topic_tag.to_vec(), gossip_key, succ_comm);
        raw.enroll(
            &kp_root,
            PHONE_DID,
            kp_phone.public_key_bytes(),
            [DeviceRole::Presenter],
            NOW_TS - 200,
        )
        .expect("enroll phone");
        raw.enroll(
            &kp_root,
            HUB_DID,
            kp_hub.public_key_bytes(),
            [DeviceRole::Actuator],
            NOW_TS - 200,
        )
        .expect("enroll hub");
        raw.enroll(
            &kp_root,
            OTHER_DID,
            kp_other.public_key_bytes(),
            [DeviceRole::Presenter],
            NOW_TS - 200,
        )
        .expect("enroll other");
        raw.enroll(
            &kp_root,
            WATCH_DID,
            kp_watch.public_key_bytes(),
            [DeviceRole::ProximityWitness],
            NOW_TS - 200,
        )
        .expect("enroll watch");
        for kp_o in [&kp_o1, &kp_o2, &kp_o3] {
            raw.enroll(
                &kp_root,
                kp_o.did(),
                kp_o.public_key_bytes(),
                [DeviceRole::Presenter],
                NOW_TS - 200,
            )
            .expect("enroll oracle");
        }
        let manifest = raw.verify().expect("verify manifest");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"suite-composition-e2e-epoch-v1");
        let mut genesis = EpochHeader {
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
        genesis.sig.payload_hash = epoch_payload_hash(&genesis);

        let base_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis],
            equivocators: vec![],
            quorum_k,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 60,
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
            kp_phone,
            kp_o1,
            kp_o2,
            kp_o3,
            seed_phone,
            seed_hub,
            seed_watch,
            manifest,
            epoch_cid,
            base_state,
        }
    }

    fn delegation_for(&self, audience: Did, action: u64, resource_mask: u64) -> SignedDelegation {
        SignedDelegation::sign(
            &self.kp_root,
            DelegationBody {
                issuer: ROOT_DID,
                audience,
                scope: vec![ScopeEntry {
                    action,
                    resource_mask,
                }],
                not_before: NOW_TS - 3_600,
                expiry: NOW_TS + 86_400,
                parent_cid: None,
            },
        )
        .expect("sign delegation")
    }

    fn node_config(
        &self,
        did: Did,
        secret_seed: [u8; 32],
        lookup: MemoryLookup,
        ranging_sensor: Option<Arc<StaticRangingSensor>>,
        durable_dir: Option<PathBuf>,
        signer_backend: Option<Arc<dyn SignerBackend>>,
    ) -> DaemonNodeConfig {
        DaemonNodeConfig {
            did,
            secret_seed,
            trust_manifest: self.manifest.clone(),
            initial_state: self.base_state.clone(),
            transport_mode: TransportMode::Loopback { lookup },
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: Vec::new(),
            policy_engine: None,
            ranging_sensor: ranging_sensor.map(|s| s as Arc<dyn mesh_iroh::witness::RangingSensor>),
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir,
            signer_backend,
            gossip_key_mode: GossipKeyMode::RatchetStrict,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pooled_quic_25_warm_invocations_reuse_single_connection_and_evict_on_403() {
    timeout(TEST_TIMEOUT, async {
        let fx = SuiteFixture::new(1, 1);
        let lookup = MemoryLookup::new();

        let hub = DaemonNode::spawn(fx.node_config(
            HUB_DID,
            fx.seed_hub,
            lookup.clone(),
            None,
            None,
            None,
        ))
        .await
        .expect("spawn hub");
        let phone = DaemonNode::spawn(fx.node_config(
            PHONE_DID,
            fx.seed_phone,
            lookup.clone(),
            None,
            None,
            None,
        ))
        .await
        .expect("spawn phone");
        let watch = DaemonNode::spawn(fx.node_config(
            WATCH_DID,
            fx.seed_watch,
            lookup.clone(),
            Some(Arc::new(StaticRangingSensor::new(115))),
            None,
            None,
        ))
        .await
        .expect("spawn watch");

        for addr in [
            hub.endpoint_addr(),
            phone.endpoint_addr(),
            watch.endpoint_addr(),
        ] {
            lookup.add_endpoint_info(addr);
        }

        // Collect a live proximity witness receipt from `watch` over pooled DAEMON_WITNESS_ALPN.
        let (witness_resp, witness_close) = phone
            .request_witness_receipt(
                watch.endpoint_addr(),
                WitnessChallenge::new(PHONE_DID, [0x42; 16], fx.epoch_cid, NOW_TS - 1),
            )
            .await
            .expect("collect live witness receipt");
        assert!(witness_close.is_none());
        let witness_receipt = match witness_resp {
            WitnessResponse::Receipt { receipt, .. } => receipt,
            other => {
                panic!("watch unexpectedly did not issue witness receipt: {other:?}")
            }
        };

        let del = fx.delegation_for(PHONE_DID, 7, 0xFF);
        let bundle = CapabilityBundle {
            chain: vec![del],
            witnesses: vec![witness_receipt],
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let registry = fx.manifest.build_key_registry();
        let warm_artifacts =
            build_warm_cache_artifacts(&bundle, &registry).expect("build warm artifacts");
        let compact = CompactCborBundle::from_capability_bundle(
            &bundle,
            warm_artifacts.issuer_card_cid,
            warm_artifacts.witness_set_cid,
        );

        let connects_before_auth = phone.connection_pool().connect_count();
        let reuses_before_auth = phone.connection_pool().reuse_count();

        // Execute 25 consecutive warm invocations from phone -> hub over ONE pooled connection.
        for i in 0..25u64 {
            let outcome = phone
                .invoke_warm(
                    hub.endpoint_addr(),
                    InvokeMeta::new(100 + i, 1, Tier::Medium),
                    &compact,
                    &warm_artifacts.blobs,
                )
                .await
                .expect("warm invoke");
            assert_eq!(outcome.receipt.decision, DecisionKind::Permit);
            assert_eq!(outcome.initial_wire_bytes, CELL_WARM_BYTES);
            assert!(outcome.connection_close.is_none());
            if i > 0 {
                assert!(outcome.hydrated_cids.is_empty());
                assert!(outcome.hydration_wire_bytes.is_none());
            }
        }

        // Exactly 1 DAEMON_AUTH_ALPN connection established and reused 24 times!
        assert_eq!(
            phone.connection_pool().connect_count() - connects_before_auth,
            1
        );
        assert!(phone.connection_pool().reuse_count() - reuses_before_auth >= 24);
        let active_before_403 = phone.connection_pool().active_connection_count();
        assert!(active_before_403 >= 1);

        // Send a mismatched-presenter invocation (leaf audience = OTHER_DID over phone's connection)
        // triggering 403 `channel-binding-mismatch` and evicting the closed connection from pool.
        let wrong_del = fx.delegation_for(OTHER_DID, 7, 0xFF);
        let wrong_bundle = CapabilityBundle {
            chain: vec![wrong_del],
            witnesses: vec![],
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let bad_outcome = phone
            .invoke_cold(
                hub.endpoint_addr(),
                InvokeMeta::new(999, 1, Tier::Low),
                &wrong_bundle,
            )
            .await
            .expect("mismatched presenter invoke returns deny receipt");
        assert_eq!(bad_outcome.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            bad_outcome.receipt.deny_reason,
            Some(DenyReason::InvalidSignature)
        );
        assert!(
            bad_outcome
                .receipt
                .cedar_receipt
                .diagnostics
                .iter()
                .any(|d| d == "channel-binding-mismatch")
        );
        assert!(matches!(
            bad_outcome.connection_close,
            Some(ConnectionError::ApplicationClosed(ref close))
                if close.error_code.into_inner() == u64::from(CHANNEL_BINDING_CLOSE_CODE)
                    && close.reason.as_ref() == CHANNEL_BINDING_CLOSE_REASON
        ));
        assert_eq!(
            phone.connection_pool().active_connection_count(),
            active_before_403 - 1
        );

        // Subsequent valid warm call cleanly reconnects on a fresh QUIC connection and succeeds.
        let recovered = phone
            .invoke_warm(
                hub.endpoint_addr(),
                InvokeMeta::new(1000, 1, Tier::Medium),
                &compact,
                &warm_artifacts.blobs,
            )
            .await
            .expect("reconnect after 403 eviction");
        assert_eq!(recovered.receipt.decision, DecisionKind::Permit);
        assert_eq!(
            phone.connection_pool().connect_count() - connects_before_auth,
            2
        );

        phone.shutdown().await.expect("shutdown phone");
        watch.shutdown().await.expect("shutdown watch");
        hub.shutdown().await.expect("shutdown hub");
    })
    .await
    .expect("test 1 timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_cedar_and_oracle_quorum_gate_mcp_tool_calls() {
    timeout(TEST_TIMEOUT, async {
        let fx = SuiteFixture::new(2, 0);
        let lookup = MemoryLookup::new();

        // Spawn 3 oracle routers on DAEMON_ORACLE_ALPN: 2 honest (2000, 2010) + 1 outlier (999_999).
        let spawn_oracle = |kp: DaemonKeypair, seed: [u8; 32], reading: i64, lkp: MemoryLookup| async move {
            let bound = bind_offline_endpoint(
                SecretKey::from_bytes(&seed),
                TransportMode::loopback_with(lkp.clone()),
                None,
            )
            .await
            .expect("bind oracle endpoint");
            lkp.add_endpoint_info(bound.endpoint.addr());
            let mut provider = StaticObservationProvider::new();
            provider.insert("eth-usd-cents", ObservationValue::ScaledInt(reading));
            let handler = OracleHandler::new(
                kp,
                Arc::new(VirtualClock::new(NOW_TS)),
                Arc::new(provider),
            );
            Router::builder(bound.endpoint)
                .accept(DAEMON_ORACLE_ALPN, handler)
                .spawn()
        };

        let r1 = spawn_oracle(
            fx.kp_o1.clone(),
            det_seed(ORACLE_1_DID, 2),
            2_000,
            lookup.clone(),
        )
        .await;
        let r2 = spawn_oracle(
            fx.kp_o2.clone(),
            det_seed(ORACLE_2_DID, 2),
            2_010,
            lookup.clone(),
        )
        .await;
        let r3 = spawn_oracle(
            fx.kp_o3.clone(),
            det_seed(ORACLE_3_DID, 2),
            999_999,
            lookup.clone(),
        )
        .await;

        let app_policy_src = r#"
@id("permit-treasury-with-oracle")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "treasury.pay" &&
  context.amountCents <= 2500 &&
  context.oracleVerified &&
  context.oracleSignerCount >= 2
};

@id("forbid-over-spend-cap")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.amountCents > 2500
};
"#;
        let app_engine =
            Arc::new(AppCedarEngine::from_cedar_str(app_policy_src).expect("compile app cedar"));

        let hub = Arc::new(
            DaemonNode::spawn_with_policy_mode(
                fx.node_config(HUB_DID, fx.seed_hub, lookup.clone(), None, None, None),
                AuthPolicyMode::FastKernelWithAppCedar(Some(app_engine)),
            )
            .await
            .expect("spawn hub with app policy"),
        );
        lookup.add_endpoint_info(hub.endpoint_addr());

        // Collect 2-of-3 Byzantine-tolerant quorum report over pooled QUIC.
        let oracle_policy = OracleQuorumPolicy {
            quorum_k: 2,
            max_age_sec: 30,
            max_dispersion: 50,
        };
        let registry = fx.manifest.build_key_registry();
        let state_snap = hub.state_snapshot();
        let oracle_peers = vec![
            r1.endpoint().addr(),
            r2.endpoint().addr(),
            r3.endpoint().addr(),
        ];
        let oracle_pool = QuicConnectionPool::new();
        let agg = collect_oracle_quorum(
            hub.endpoint(),
            &oracle_pool,
            &oracle_peers,
            "eth-usd-cents",
            1,
            Duration::from_secs(3),
            &registry,
            &state_snap,
            NOW_TS,
            &oracle_policy,
        )
        .await
        .expect("collect 2-of-3 oracle quorum");
        let report = agg.report.expect("verified quorum report");
        assert_eq!(report.signer_dids, vec![ORACLE_1_DID, ORACLE_2_DID]);
        assert_eq!(report.scaled_int_value(), Some(2_005));
        let report_hex = encode_hex(&report.encode_dag_cbor().expect("encode oracle report"));

        // Wire LocalToolGuardrail + McpGuardServer over tokio::io::duplex.
        let exec_calls = Arc::new(AtomicUsize::new(0));
        let exec_calls_bg = Arc::clone(&exec_calls);
        let tools_exec = StaticToolRegistry::new().with_handler("treasury.pay", move |args| {
            exec_calls_bg.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "status": "settled", "amountCents": args["amountCents"] }))
        });
        let mut bounds = BTreeMap::new();
        bounds.insert(
            "amountCents".to_owned(),
            NumericBound {
                min: 1.0,
                max: 1_000_000.0,
            },
        );
        let spec = GuardedToolSpec {
            name: "treasury.pay".to_owned(),
            description: "Spend-capped oracle-gated payment".to_owned(),
            required_tier: Tier::Low,
            scope_action: 7,
            resource_mask: 0xFF,
            param_schema: ParamSchema {
                schema_id: "treasury.pay.v1".to_owned(),
                required_keys: vec!["to".to_owned(), "amountCents".to_owned()],
                numeric_bounds: bounds,
                allow_additional_properties: false,
            },
            requires_oracle_feed: Some("eth-usd-cents".to_owned()),
            oracle_policy: Some(oracle_policy),
            amount_param_key: Some("amountCents".to_owned()),
        };
        let guardrail = Arc::new(LocalToolGuardrail::new(Arc::new(tools_exec)).with_tool(spec));
        let server = Arc::new(McpGuardServer::new(Arc::clone(&hub), guardrail));

        let (client_io, server_io) = duplex(64 * 1024);
        let (srv_read, srv_write) = tokio::io::split(server_io);
        let server_task = {
            let srv = Arc::clone(&server);
            tokio::spawn(async move { srv.serve_io(BufReader::new(srv_read), srv_write).await })
        };
        let (cli_read, mut cli_write) = tokio::io::split(client_io);
        let mut cli_lines = BufReader::new(cli_read).lines();

        // 1. initialize + notifications/initialized + tools/list
        let init_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
        cli_write
            .write_all(format!("{init_req}\n").as_bytes())
            .await
            .expect("write init");
        cli_write.flush().await.expect("flush");
        let init_resp: Value =
            serde_json::from_str(&cli_lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(init_resp["result"]["serverInfo"]["name"], MCP_SERVER_NAME);

        let del = fx.delegation_for(PHONE_DID, 7, 0xFF);
        let bundle = CapabilityBundle {
            chain: vec![del],
            witnesses: vec![],
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let bundle_hex = encode_hex(&bundle.encode_dag_cbor().expect("encode bundle"));
        let presenter_hex = encode_hex(&fx.kp_phone.public_key_bytes());

        // 2. Within-cap (1500 <= 2500) + verified 2-of-3 oracle -> Permit & execute!
        let call_permit = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "treasury.pay",
                "arguments": { "to": "did:peer:vendor", "amountCents": 1500 },
                "_mesh": {
                    "bundleCborHex": bundle_hex,
                    "meta": { "requestId": 10, "targetResourceId": 1, "tier": "Low" },
                    "oracleReportCborHex": report_hex,
                    "presenterEndpointHex": presenter_hex
                }
            }
        });
        cli_write
            .write_all(format!("{call_permit}\n").as_bytes())
            .await
            .expect("write permit");
        cli_write.flush().await.expect("flush");
        let permit_resp: Value =
            serde_json::from_str(&cli_lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(permit_resp["result"]["isError"], json!(false));
        assert_eq!(permit_resp["result"]["_meta"]["decision"], json!("Permit"));
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

        // 3. Over-cap (5000 > 2500) + verified oracle -> Deny(PolicyForbid), tool NOT executed!
        let call_over_cap = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "treasury.pay",
                "arguments": { "to": "did:peer:vendor", "amountCents": 5000 },
                "_mesh": {
                    "bundleCborHex": bundle_hex,
                    "meta": { "requestId": 11, "targetResourceId": 1, "tier": "Low" },
                    "oracleReportCborHex": report_hex,
                    "presenterEndpointHex": presenter_hex
                }
            }
        });
        cli_write
            .write_all(format!("{call_over_cap}\n").as_bytes())
            .await
            .expect("write over cap");
        cli_write.flush().await.expect("flush");
        let over_cap_resp: Value =
            serde_json::from_str(&cli_lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(over_cap_resp["result"]["isError"], json!(true));
        assert_eq!(over_cap_resp["result"]["_meta"]["decision"], json!("Deny"));
        assert_eq!(
            over_cap_resp["result"]["_meta"]["denyReason"],
            json!("PolicyForbid")
        );
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

        // 4. Within-cap (1500) WITHOUT oracle report -> denied fail-closed, tool NOT executed!
        let call_no_oracle = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "treasury.pay",
                "arguments": { "to": "did:peer:vendor", "amountCents": 1500 },
                "_mesh": {
                    "bundleCborHex": bundle_hex,
                    "meta": { "requestId": 12, "targetResourceId": 1, "tier": "Low" },
                    "presenterEndpointHex": presenter_hex
                }
            }
        });
        cli_write
            .write_all(format!("{call_no_oracle}\n").as_bytes())
            .await
            .expect("write no oracle");
        cli_write.flush().await.expect("flush");
        let no_oracle_resp: Value =
            serde_json::from_str(&cli_lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(no_oracle_resp["result"]["isError"], json!(true));
        assert_eq!(no_oracle_resp["result"]["_meta"]["decision"], json!("Deny"));
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

        cli_write.shutdown().await.expect("shutdown duplex");
        drop(cli_write);
        drop(cli_lines);
        server_task.await.expect("join server").expect("server ok");
        drop(server);

        oracle_pool.close_all(0, b"done");
        Arc::try_unwrap(hub)
            .expect("unique hub")
            .shutdown()
            .await
            .expect("shutdown hub");
        r1.shutdown().await.expect("shutdown r1");
        r2.shutdown().await.expect("shutdown r2");
        r3.shutdown().await.expect("shutdown r3");
    })
    .await
    .expect("test 2 timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offgrid_lora237_kiss_revocation_and_warm_auth_under_loss_and_flood() {
    timeout(TEST_TIMEOUT, async {
        let fx = SuiteFixture::new(3, 0);

        // Completely disconnected DaemonNodes (separate empty MemoryLookups -> ZERO QUIC!).
        let phone = Arc::new(
            DaemonNode::spawn(fx.node_config(
                PHONE_DID,
                fx.seed_phone,
                MemoryLookup::new(),
                None,
                None,
                None,
            ))
            .await
            .expect("spawn phone"),
        );
        let hub = Arc::new(
            DaemonNode::spawn(fx.node_config(
                HUB_DID,
                fx.seed_hub,
                MemoryLookup::new(),
                None,
                None,
                None,
            ))
            .await
            .expect("spawn hub"),
        );

        let link_phone_lossy = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind lossy phone link")
            .with_drop_schedule([0]); // deterministically drop 1st transmitted fragment
        let link_phone = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind phone link");
        let link_hub = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind hub link");
        let phone_addr = link_phone.local_addr().expect("phone udp addr");
        let hub_addr = link_hub.local_addr().expect("hub udp addr");

        let bridge_phone =
            RadioMeshBridge::new(Arc::clone(&phone), RadioMtuProfile::MeshtasticLoRa237);
        let bridge_hub = RadioMeshBridge::new(Arc::clone(&hub), RadioMtuProfile::MeshtasticLoRa237);

        let del_good = fx.delegation_for(PHONE_DID, 7, 0xFF);
        let del_revoked = fx.delegation_for(PHONE_DID, 8, 0xFF);
        let revoked_cid = del_revoked.cid;

        // 1. Seal 256 B RatchetStrict revocation for `del_revoked` on `phone` (zero QUIC).
        let rev = SignedRevocation::sign(
            &fx.kp_root,
            RevocationBody {
                target_cid: Some(revoked_cid),
                target_did: None,
                issuer: ROOT_DID,
                timestamp: NOW_TS,
            },
        )
        .expect("sign revocation");
        let env = phone
            .gossip()
            .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev))
            .expect("seal ratcheted rev");
        let env_bytes = env.to_bytes();
        assert_eq!(env_bytes.len(), 256);

        // First transmission drops fragment 0 deterministically; only fragment 1 arrives at hub.
        let sent_lossy = link_phone_lossy
            .send_payload(hub_addr, RadioPayloadKind::Gossip256, 50, &env_bytes)
            .await
            .expect("lossy send");
        assert_eq!(sent_lossy, 1);
        assert_eq!(link_phone_lossy.stats().dropped_tx, 1);
        assert!(
            bridge_hub
                .recv_and_ingest_one(&link_hub, None)
                .await
                .expect("recv frag 1")
                .is_none()
        );

        // Retransmit both LoRa fragments (msg_id = 50): frag 0 completes reassembly, frag 1 is
        // a duplicate flood retransmission that is suppressed cleanly!
        let sent_retry = link_phone
            .send_payload(hub_addr, RadioPayloadKind::Gossip256, 50, &env_bytes)
            .await
            .expect("retransmit both frags");
        assert_eq!(sent_retry, 2);

        let applied = bridge_hub
            .recv_and_ingest_one(&link_hub, None)
            .await
            .expect("recv frag 0 completes")
            .expect("revocation applied");
        assert!(matches!(
            applied.0,
            RadioBridgeOutcome::GossipApplied(GossipDelta::RevocationNotice(_))
        ));
        // Second fragment from retry starts a partial; flood retransmission of full message is deduped.
        let _ = bridge_hub
            .recv_and_ingest_one(&link_hub, None)
            .await
            .expect("recv trailing dup frag 1");
        let flood_sent = link_phone
            .send_payload(hub_addr, RadioPayloadKind::Gossip256, 50, &env_bytes)
            .await
            .expect("send duplicate flood");
        assert_eq!(flood_sent, 2);
        let _ = bridge_hub
            .recv_and_ingest_one(&link_hub, None)
            .await
            .expect("flood frag 0");
        let _ = bridge_hub
            .recv_and_ingest_one(&link_hub, None)
            .await
            .expect("flood frag 1");
        assert!(bridge_hub.deduped_messages() >= 1);

        // Hub immediately denies the revoked capability locally!
        let presenter_binding = SessionBinding::Ed25519EndpointId(fx.kp_phone.public_key_bytes());
        let revoked_bundle = CapabilityBundle {
            chain: vec![del_revoked],
            witnesses: vec![],
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let (rev_receipt, _, _) = hub.evaluate_local_bundle(
            &presenter_binding,
            &InvokeMeta::new(1, 1, Tier::Low),
            &revoked_bundle,
            None,
        );
        assert_eq!(rev_receipt.decision, DecisionKind::Deny);
        assert_eq!(rev_receipt.deny_reason, Some(DenyReason::RevokedCid));

        // 2. Deliver a 640 B ClassicBle warm capability cell in 3 LoRa fragments into hub,
        //    and receive the 640 B PolicyReceipt back in 3 LoRa fragments (Permit).
        let good_bundle = CapabilityBundle {
            chain: vec![del_good],
            witnesses: vec![],
            history_merkle_root: Some(fx.epoch_cid),
            presence: None,
        };
        let compact = CompactCborBundle::from_capability_bundle(&good_bundle, None, None);
        let warm_640 = WireFrame::WarmBundle {
            meta: InvokeMeta::new(2, 1, Tier::Low),
            compact_bundle_bytes: compact.encode_compact_cbor().expect("encode compact"),
        }
        .encode_with_profile(WireProfile::ClassicBle)
        .expect("encode 640 B warm cell");
        assert_eq!(warm_640.len(), CELL_WARM_BYTES);

        let auth_frags = bridge_phone
            .send_warm_auth_640(&link_phone, hub_addr, &warm_640)
            .await
            .expect("send 640 B warm cell");
        assert_eq!(auth_frags, 3);

        let mut eval_outcome = None;
        for _ in 0..3 {
            if let Some((out, _)) = bridge_hub
                .recv_and_ingest_one(&link_hub, Some(&presenter_binding))
                .await
                .expect("recv warm auth frag")
            {
                eval_outcome = Some(out);
            }
        }
        let receipt_640 = match eval_outcome.expect("evaluated warm auth") {
            RadioBridgeOutcome::AuthEvaluated {
                receipt,
                receipt_wire_640,
                channel_binding_mismatch,
                ..
            } => {
                assert!(!channel_binding_mismatch);
                assert_eq!(receipt.decision, DecisionKind::Permit);
                assert_eq!(receipt_wire_640.len(), CELL_WARM_BYTES);
                receipt_wire_640
            }
            other => panic!("expected AuthEvaluated, got {other:?}"),
        };

        let rcpt_frags = bridge_hub
            .send_auth_receipt_640(&link_hub, phone_addr, &receipt_640)
            .await
            .expect("send 640 B receipt");
        assert_eq!(rcpt_frags, 3);

        let mut returned_receipt = None;
        for _ in 0..3 {
            if let Some((out, _)) = bridge_phone
                .recv_and_ingest_one(&link_phone, None)
                .await
                .expect("recv receipt frag")
            {
                returned_receipt = Some(out);
            }
        }
        assert!(matches!(
            returned_receipt,
            Some(RadioBridgeOutcome::AuthReceiptReceived(r)) if r.decision == DecisionKind::Permit
        ));

        // 3. Oversized 8192 B PQ payload fails closed with PostQuantumUnsupportedOnLowMtu.
        let pq_err = fragment_payload(
            RadioMtuProfile::MeshtasticLoRa237,
            RadioPayloadKind::AuthCell640,
            99,
            &vec![0x55u8; 8192],
        )
        .expect_err("8192 B PQ payload must fail closed on LoRa237");
        assert!(matches!(
            pq_err,
            RadioError::PostQuantumUnsupportedOnLowMtu { size: 8192, .. }
        ));

        drop(bridge_phone);
        drop(bridge_hub);
        Arc::try_unwrap(phone)
            .expect("unique phone")
            .shutdown()
            .await
            .expect("shutdown phone");
        Arc::try_unwrap(hub)
            .expect("unique hub")
            .shutdown()
            .await
            .expect("shutdown hub");
    })
    .await
    .expect("test 3 timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_checkpoint_journal_compaction_torn_tail_and_rollback_seal() {
    timeout(TEST_TIMEOUT, async {
        let fx = SuiteFixture::new(4, 0);
        let dir = fresh_temp_dir("compact-node");
        let stale_dir = fresh_temp_dir("compact-stale");

        let hsm = Arc::new(
            MockHardwareEnclaveSigner::from_seed(
                HUB_DID,
                SigAlg::Ed25519,
                fx.seed_hub,
                EnclaveKind::SecureEnclave,
                det_seed(HUB_DID, 88),
                false,
            )
            .expect("provision mock hardware enclave"),
        );
        let hsm_pk = hsm.public_key();

        let cid1 = blake3_cid(b"suite-e2e/durable", b"rev-1");
        let cid2 = blake3_cid(b"suite-e2e/durable", b"rev-2");
        let cid3 = blake3_cid(b"suite-e2e/durable", b"rev-3");

        // Boot 1: record cid1, checkpoint & compact -> journal.cbor shrinks to exact 44 B DMJ1.
        let node1 = DaemonNode::spawn(fx.node_config(
            HUB_DID,
            fx.seed_hub,
            MemoryLookup::new(),
            None,
            Some(dir.clone()),
            Some(Arc::clone(&hsm) as Arc<dyn SignerBackend>),
        ))
        .await
        .expect("spawn boot 1");

        node1.record_revoked_full_cid(cid1);
        let seal1 = node1
            .checkpoint_durable_state_and_compact()
            .expect("checkpoint 1 and compact")
            .expect("seal 1");
        assert_eq!(seal1.hardware_sign_counter, 1);

        let compacted_raw = fs::read(dir.join(JOURNAL_FILENAME)).expect("read compacted journal");
        assert_eq!(compacted_raw.len(), COMPACTED_JOURNAL_HEADER_BYTES);
        assert!(compacted_raw.starts_with(COMPACTED_JOURNAL_MAGIC));

        // Copy stale snapshot (hw_counter = 1) before advancing further.
        fs::copy(
            dir.join(CHECKPOINT_FILENAME),
            stale_dir.join(CHECKPOINT_FILENAME),
        )
        .expect("copy stale ckpt");
        fs::copy(dir.join(JOURNAL_FILENAME), stale_dir.join(JOURNAL_FILENAME))
            .expect("copy stale journal");

        // Advance to checkpoint 2 + compact, then append tail cid3 without checkpointing.
        node1.record_revoked_full_cid(cid2);
        let seal2 = node1
            .checkpoint_durable_state_and_compact()
            .expect("checkpoint 2 and compact")
            .expect("seal 2");
        assert_eq!(seal2.hardware_sign_counter, 2);
        assert_eq!(
            fs::metadata(dir.join(JOURNAL_FILENAME))
                .expect("journal meta 2")
                .len(),
            COMPACTED_JOURNAL_HEADER_BYTES as u64
        );

        node1.record_revoked_full_cid(cid3);
        node1.shutdown().await.expect("shutdown boot 1");

        // Inject torn-tail partial write after cid3 frame.
        {
            let mut jf = OpenOptions::new()
                .append(true)
                .open(dir.join(JOURNAL_FILENAME))
                .expect("open journal for torn tail");
            jf.write_all(b"\x00\x00\x00\x77torn-tail-after-compact")
                .expect("write torn tail");
            jf.sync_data().expect("sync torn tail");
        }

        // Boot 2: cleanly recovers checkpoint 2 + tail cid3 and truncates torn tail.
        let node2 = DaemonNode::spawn(fx.node_config(
            HUB_DID,
            fx.seed_hub,
            MemoryLookup::new(),
            None,
            Some(dir.clone()),
            Some(Arc::clone(&hsm) as Arc<dyn SignerBackend>),
        ))
        .await
        .expect("spawn boot 2");

        let stats = node2.durable_recovery_stats().expect("recovery stats");
        assert!(stats.loaded_checkpoint);
        assert_eq!(stats.persisted_hw_counter, 2);
        assert_eq!(stats.replayed_tail_entries, 1);
        assert_eq!(stats.torn_tail_bytes_truncated, 27);

        let revoked_full = node2.revoked_full_cids_snapshot();
        assert!(revoked_full.contains(&cid1));
        assert!(revoked_full.contains(&cid2));
        assert!(revoked_full.contains(&cid3));
        node2.shutdown().await.expect("shutdown boot 2");

        // Stale snapshot (counter 1 < enclave counter 2) MUST fail closed with RollbackDetected!
        let err = DurableNodeStore::open(&stale_dir, Some(&hsm_pk), hsm.sign_counter())
            .expect_err("stale compacted snapshot must fail rollback check");
        assert!(matches!(
            err,
            StoreError::RollbackDetected {
                persisted_counter: 1,
                required_min_counter: 2
            }
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&stale_dir);
    })
    .await
    .expect("test 4 timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_expiry_pruning_keeps_memory_bounded() {
    timeout(TEST_TIMEOUT, async {
        let fx = SuiteFixture::new(5, 0);
        let hub = DaemonNode::spawn(fx.node_config(
            HUB_DID,
            fx.seed_hub,
            MemoryLookup::new(),
            None,
            None,
            None,
        ))
        .await
        .expect("spawn hub");

        let expired_cid = blake3_cid(b"suite-e2e/prune", b"expired-delegation");
        let active_cid = blake3_cid(b"suite-e2e/prune", b"active-delegation");

        hub.record_revoked_full_cid_with_expiry(expired_cid, NOW_TS - 10);
        hub.record_revoked_full_cid_with_expiry(active_cid, NOW_TS + 3_600);

        assert!(hub.revoked_full_cids_snapshot().contains(&expired_cid));
        assert!(hub.revoked_full_cids_snapshot().contains(&active_cid));
        assert!(
            hub.state_snapshot()
                .revoked_cids
                .contains(&Hash::from(expired_cid))
        );
        assert!(
            hub.state_snapshot()
                .revoked_cids
                .contains(&Hash::from(active_cid))
        );

        let pruned = hub.prune_expired_revocations(NOW_TS);
        assert_eq!(pruned, 1);

        // Expired CID removed from BOTH revoked_full_cids and NodeState.revoked_cids; active retained.
        let full_after = hub.revoked_full_cids_snapshot();
        let state_after = hub.state_snapshot();
        assert!(!full_after.contains(&expired_cid));
        assert!(full_after.contains(&active_cid));
        assert!(!state_after.revoked_cids.contains(&Hash::from(expired_cid)));
        assert!(state_after.revoked_cids.contains(&Hash::from(active_cid)));

        // Second prune at same timestamp is an idempotent zero-op.
        assert_eq!(hub.prune_expired_revocations(NOW_TS), 0);

        hub.shutdown().await.expect("shutdown hub");
    })
    .await
    .expect("test 5 timed out");
}
