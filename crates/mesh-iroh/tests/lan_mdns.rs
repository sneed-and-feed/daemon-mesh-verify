//! Live offline LAN mDNS zero-IP discovery test for `mesh-iroh`.
//!
//! Passes ONLY the responder's 32-byte `EndpointId` (zero `SocketAddr`, zero `MemoryLookup`,
//! zero cloud DNS/Pkarr, `presets::Minimal` + `RelayMode::Disabled`) and verifies cold + warm
//! Cedar `Permit` over mDNS-discovered direct LAN QUIC.
//!
//! Environment controls:
//! - `SIM_REQUIRE_MDNS=1`: fail hard if mDNS initialization or peer discovery fails.
//! - `SIM_ALLOW_MDNS_SKIP=1`: gracefully skip when multicast is unavailable in cloud CI runners.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointAddr;
use iroh_mdns_address_lookup::DiscoveryEvent;
use mesh_iroh::cache::build_warm_cache_artifacts;
use mesh_iroh::transport::TransportMode;
use mesh_iroh::wire::InvokeMeta;
use mesh_iroh::witness::{LoopbackWitnessProvider, VirtualClock, WitnessProvider};
use mesh_iroh::{DaemonNode, DaemonNodeConfig};
use n0_future::StreamExt;
use sim_core::{
    CapabilityBundle, CompactCborBundle, DOMAIN_EPOCH, DaemonKeypair, DecisionKind, DelegationBody,
    Did, EpochHeader, KeyRegistry, NodeState, ScopeEntry, Sig, SignedDelegation, Tier, blake3_cid,
    epoch_payload_hash,
};
use tokio::time::timeout;

const NOW_TS: u64 = 1_000_000;
const ROOT_DID: Did = 1;
const DELEGATE_DID: Did = 2;
const PRESENTER_DID: Did = 3;
const RESPONDER_DID: Did = 4;
const WITNESS_1_DID: Did = 1001;
const WITNESS_2_DID: Did = 1002;

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn is_multicast_permission_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("eperm")
        || lower.contains("eacces")
        || lower.contains("enodev")
        || lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("no such device")
        || lower.contains("multicast")
        || lower.contains("network is unreachable")
}

fn deterministic_seed(did: Did, salt: u8) -> [u8; 32] {
    let mut input = [0u8; 9];
    input[..8].copy_from_slice(&did.to_le_bytes());
    input[8] = salt;
    *blake3::hash(&input).as_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_lan_mdns_discovers_peer_by_endpoint_id_without_ip_exchange() {
    let require_mdns = env_flag("SIM_REQUIRE_MDNS");
    let allow_skip = env_flag("SIM_ALLOW_MDNS_SKIP");

    let seed_root = deterministic_seed(ROOT_DID, 77);
    let seed_delegate = deterministic_seed(DELEGATE_DID, 77);
    let seed_presenter = deterministic_seed(PRESENTER_DID, 77);
    let seed_responder = deterministic_seed(RESPONDER_DID, 77);
    let seed_w1 = deterministic_seed(WITNESS_1_DID, 77);
    let seed_w2 = deterministic_seed(WITNESS_2_DID, 77);

    let kp_root = DaemonKeypair::from_seed(ROOT_DID, seed_root);
    let kp_delegate = DaemonKeypair::from_seed(DELEGATE_DID, seed_delegate);
    let kp_presenter = DaemonKeypair::from_seed(PRESENTER_DID, seed_presenter);
    let kp_responder = DaemonKeypair::from_seed(RESPONDER_DID, seed_responder);
    let kp_w1 = DaemonKeypair::from_seed(WITNESS_1_DID, seed_w1);
    let kp_w2 = DaemonKeypair::from_seed(WITNESS_2_DID, seed_w2);

    let mut registry = KeyRegistry::new();
    for kp in [
        &kp_root,
        &kp_delegate,
        &kp_presenter,
        &kp_responder,
        &kp_w1,
        &kp_w2,
    ] {
        registry.register_keypair(kp);
    }

    let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"mesh-iroh-lan-mdns-epoch-v1");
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
    witness_provider.add_witness(kp_w1, 105);
    witness_provider.add_witness(kp_w2, 118);
    let witnesses = witness_provider
        .collect_witnesses(PRESENTER_DID, epoch_cid, NOW_TS - 2)
        .expect("collect witnesses");

    let bundle = CapabilityBundle {
        chain: vec![d1, d2],
        witnesses,
        history_merkle_root: Some(epoch_cid),
        presence: None,
    };
    let warm_artifacts = build_warm_cache_artifacts(&bundle, &registry).expect("warm artifacts");
    let compact = CompactCborBundle::from_capability_bundle(
        &bundle,
        warm_artifacts.issuer_card_cid,
        warm_artifacts.witness_set_cid,
    );

    let state = NodeState {
        local_clock: NOW_TS,
        revoked_cids: vec![],
        revoked_dids: vec![],
        trusted_witnesses: vec![WITNESS_1_DID, WITNESS_2_DID],
        trusted_authenticators: vec![],
        known_epochs: vec![genesis_epoch],
        equivocators: vec![],
        quorum_k: 2,
        max_chain_depth: 10,
        radius_cm: 300,
        max_witness_age_sec: 30,
        max_presence_age_sec: 60,
    };

    let mode = TransportMode::LanMdns {
        service_name: Some("dmvmdns".to_owned()),
        discovery_cadence: Some(Duration::from_millis(250)),
    };

    let responder = DaemonNode::spawn(DaemonNodeConfig {
        did: RESPONDER_DID,
        secret_seed: seed_responder,
        initial_state: state.clone(),
        registry: registry.clone(),
        transport_mode: mode.clone(),
        transport_hook: None,
        clock: Arc::new(VirtualClock::new(NOW_TS)),
        root_did_bytes: b"did:daemon-mesh:lan-root:1".to_vec(),
        root_did: Some(ROOT_DID),
        gossip_bootstrap: vec![],
        policy_engine: None,
        ranging_sensor: None,
    })
    .await
    .expect("spawn LAN mDNS responder");

    let presenter = DaemonNode::spawn(DaemonNodeConfig {
        did: PRESENTER_DID,
        secret_seed: seed_presenter,
        initial_state: state,
        registry,
        transport_mode: mode,
        transport_hook: None,
        clock: Arc::new(VirtualClock::new(NOW_TS)),
        root_did_bytes: b"did:daemon-mesh:lan-root:1".to_vec(),
        root_did: Some(ROOT_DID),
        gossip_bootstrap: vec![],
        policy_engine: None,
        ranging_sensor: None,
    })
    .await
    .expect("spawn LAN mDNS presenter");

    assert!(responder.memory_lookup().is_none());
    assert!(presenter.memory_lookup().is_none());

    // Handle environments where multicast is blocked (e.g., restricted cloud CI runners).
    if responder.mdns().is_none() || presenter.mdns().is_none() {
        let err_msg = responder
            .mdns_error()
            .or_else(|| presenter.mdns_error())
            .unwrap_or("mDNS unavailable")
            .to_owned();
        presenter.shutdown().await.ok();
        responder.shutdown().await.ok();
        if !require_mdns && (allow_skip || is_multicast_permission_error(&err_msg)) {
            println!("[lan_mdns] SKIP (multicast unavailable): {err_msg}");
            return;
        }
        panic!("SIM_REQUIRE_MDNS=1 or non-skippable mDNS init failure: {err_msg}");
    }

    // Pass ONLY the responder's 32-byte EndpointId (zero SocketAddr, zero MemoryLookup).
    let responder_id = responder.endpoint_id();
    let id_only_addr = EndpointAddr::from(responder_id);
    assert!(
        id_only_addr.addrs.is_empty(),
        "EndpointAddr must carry zero SocketAddrs or RelayUrls"
    );

    let presenter_mdns = presenter.mdns().expect("presenter mDNS active");
    let mut events = presenter_mdns.subscribe().await;
    let discovered = timeout(Duration::from_secs(8), async {
        while let Some(ev) = events.next().await {
            if let DiscoveryEvent::Discovered { endpoint_info, .. } = ev
                && endpoint_info.endpoint_id == responder_id
            {
                return Some(endpoint_info);
            }
        }
        None
    })
    .await;

    let endpoint_info = match discovered {
        Ok(Some(info)) => info,
        other => {
            presenter.shutdown().await.ok();
            responder.shutdown().await.ok();
            if !require_mdns && allow_skip {
                println!(
                    "[lan_mdns] SKIP (SIM_ALLOW_MDNS_SKIP=1; mDNS multicast discovery unavailable in runner: {other:?})"
                );
                return;
            }
            panic!("mDNS failed to discover responder EndpointId {responder_id}: {other:?}");
        }
    };

    // Strict offline guarantee: mDNS MUST publish zero relay URLs.
    assert!(
        endpoint_info.data.relay_urls().next().is_none(),
        "offline LAN mDNS MUST NOT advertise any relay URL"
    );
    let ip_count = endpoint_info.data.ip_addrs().count();
    assert!(
        ip_count > 0,
        "discovered mDNS EndpointInfo must advertise at least one direct LAN IP"
    );
    println!(
        "[lan_mdns] discovered peer {} via mDNS ({ip_count} direct LAN addr(s), 0 relay URLs)",
        responder_id.fmt_short()
    );

    let meta_cold = InvokeMeta {
        request_id: 101,
        target_resource_id: 1,
        tier: Tier::High,
        biometric_recent: true,
        policy_forbid_flag: false,
        required_scope: None,
    };
    let cold_out = timeout(
        Duration::from_secs(10),
        presenter.invoke_cold(id_only_addr.clone(), meta_cold, &bundle),
    )
    .await
    .expect("cold invoke over mDNS timed out")
    .expect("cold invoke over mDNS");
    assert!(cold_out.initial_wire_bytes <= 1000);
    assert_eq!(cold_out.receipt.decision, DecisionKind::Permit);
    assert_eq!(responder.cid_cache_len(), 2);

    let meta_warm = InvokeMeta {
        request_id: 102,
        target_resource_id: 1,
        tier: Tier::High,
        biometric_recent: true,
        policy_forbid_flag: false,
        required_scope: None,
    };
    let warm_out = timeout(
        Duration::from_secs(10),
        presenter.invoke_warm(id_only_addr, meta_warm, &compact, &warm_artifacts.blobs),
    )
    .await
    .expect("warm invoke over mDNS timed out")
    .expect("warm invoke over mDNS");
    assert!(warm_out.initial_wire_bytes <= 480);
    assert_eq!(warm_out.receipt.decision, DecisionKind::Permit);
    assert!(warm_out.hydrated_cids.is_empty());

    println!(
        "[lan_mdns] PASS: zero-IP 32-byte EndpointId discovery + cold ({} B) + warm ({} B) Cedar Permit",
        cold_out.initial_wire_bytes, warm_out.initial_wire_bytes
    );

    presenter.shutdown().await.expect("shutdown presenter");
    responder.shutdown().await.expect("shutdown responder");
}
