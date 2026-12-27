//! Subcommand implementations for `daemon-mesh`:
//! `enroll`, `serve`, `witness`, `invoke`, `revoke`, `recover`, `guard`, `oracle`, `radio`, and `demo`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::SecretKey;
use iroh::address_lookup::MemoryLookup;
use iroh::protocol::Router;
use mesh_guard::{
    AuthContextProvider, CausalReceiptJournal, EnforcementMode, EnvPolicy, GuardedToolSpec,
    HttpSecurityConfig, HttpServerConfig, HttpUpstreamConfig, LocalToolGuardrail, McpGuardServer,
    McpLockfile, ReferenceMonitorConfig, ReferenceMonitorProxy, ResolvedAuthContext, SchemaLimits,
    SessionBudgetPolicy, SessionLeaseLedger, StaticAuthContextProvider, StaticToolRegistry,
    ToolDescriptor, UpstreamBackend, UpstreamHttpClient, UpstreamStdioClient, UpstreamStdioConfig,
    bind_mcp_http_listener, serve_mcp_http, serve_mcp_tcp, validate_json_schema_definition,
    validate_server_id,
};
use mesh_iroh::cache::build_warm_cache_artifacts;
use mesh_iroh::enrollment::{DeviceRole, RootTrustManifest, VerifiedTrustManifest};
use mesh_iroh::gossip::{BLINDED_GOSSIP_WIRE_BYTES, GossipDelta, GossipError};
use mesh_iroh::root_recovery::{
    GuardianRecoveryProposal, RootRecoveryError, RootSuccessorRotation, RootTransitionOutcome,
};
use mesh_iroh::transport::{TransportMode, bind_offline_endpoint};
use mesh_iroh::wire::{InvokeMeta, compute_intent_challenge_cid};
use mesh_iroh::witness::{Clock, VirtualClock, WitnessChallenge, WitnessResponse};
use mesh_iroh::{
    AppCedarEngine, AuthPolicyMode, CELL_WARM_BYTES, DaemonNode, DaemonNodeConfig, GossipKeyMode,
    JOURNAL_FILENAME, PqEnforcementPolicy, QuicConnectionPool, SessionBinding,
};
use mesh_oracle::{
    DAEMON_ORACLE_ALPN, ObservationValue, OracleHandler, OracleQuorumPolicy, OracleQuorumReport,
    StaticObservationProvider, collect_oracle_quorum_with_clock,
};
use mesh_radio::{RadioBridgeOutcome, RadioMeshBridge, RadioMtuProfile, UdpRadioLink};
use serde::Deserialize;
use serde_json::{Value, json};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, CryptoError, DaemonKeypair, DecisionKind,
    DelegationBody, DenyReason, Did, GuardianApprovalBody, GuardianClass, Hash, NumericBound,
    ParamSchema, RevocationBody, ScopeEntry, SignedDelegation, SignedGuardianApproval,
    SignedRevocation, SignedUserPresenceAttestation, SignerBackend, Tier, UserPresenceBody,
    blake3_cid, compute_successor_commitment, to_dag_cbor,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

use crate::mesh::{
    MeshCeremonyConfig, NodeBootstrapConfig, ROOT_DID, ROOT_TOPIC_TAG, SpawnOptions,
    all_enrolled_device_dids, build_genesis_epoch, build_hardware_enclave_signer,
    build_initial_state, derive_seed, hex_decode_32, hex_encode, load_ceremony,
    load_live_endpoints, load_node_config, load_verified_manifest, now_unix_secs,
    resolve_target_addr, run_enrollment_ceremony, spawn_daemon_node,
    spawn_daemon_node_with_policy_mode, system_clock, wait_for_neighbor_up, write_live_endpoint,
};

/// `daemon-mesh enroll --mesh-dir <dir> [--peers <n>] [--seed <u64>]`
pub fn cmd_enroll(mesh_dir: &Path, peers: usize, seed: u64) -> Result<(), String> {
    let ts = now_unix_secs();
    let summary = run_enrollment_ceremony(mesh_dir, peers, seed, ts)?;

    println!("=== Daemon Mesh Enrollment Complete ===");
    println!("mesh_dir:         {}", mesh_dir.display());
    println!("manifest_cbor:    {}", summary.manifest_path.display());
    println!(
        "manifest_cid:     {}",
        hex_encode(summary.manifest.manifest_cid().as_bytes())
    );
    println!("root_did:         {}", summary.manifest.root_did());
    println!("root_epoch:       {}", summary.manifest.root_epoch());
    println!(
        "successor_commit: {}",
        hex_encode(summary.manifest.successor_commitment().as_bytes())
    );
    println!(
        "guardians:        {} (threshold={}, mixed Human+Device)",
        summary.ceremony.guardians.len(),
        summary.manifest.guardian_threshold()
    );
    println!("enrolled_peers:   {}", summary.ceremony.peers.len());
    for peer in &summary.ceremony.peers {
        println!(
            "  - {:<8} did={:<4} endpoint_id={} roles={:?}",
            peer.name, peer.did, peer.endpoint_id, peer.roles
        );
    }
    println!("bootstrap_files:  {} written", summary.node_files.len());
    Ok(())
}

/// Options for `daemon-mesh serve`.
pub struct ServeArgs {
    pub mesh_dir: PathBuf,
    pub node: String,
    pub data_dir: Option<PathBuf>,
    pub app_policy: Option<PathBuf>,
    pub mdns: bool,
    pub uwb_cm: Option<u32>,
    pub require_presence: bool,
    pub duration_ms: Option<u64>,
}

/// `daemon-mesh serve --mesh-dir <dir> --node <name> [--data-dir <dir>] [--app-policy <file>] [--mdns] [--uwb-cm <cm>] [--require-presence] [--duration-ms <ms>]`
pub async fn cmd_serve(args: ServeArgs) -> Result<(), String> {
    let manifest = load_verified_manifest(&args.mesh_dir)?;
    let ceremony = load_ceremony(&args.mesh_dir)?;
    let node_cfg = load_node_config(&args.mesh_dir, &args.node)?;
    let seed = hex_decode_32(&node_cfg.seed_hex)?;

    let policy_mode = match &args.app_policy {
        Some(path) => {
            let engine = AppCedarEngine::from_file(path)
                .map_err(|e| format!("failed to load --app-policy '{}': {e}", path.display()))?;
            AuthPolicyMode::FastKernelWithAppCedar(Some(Arc::new(engine)))
        }
        None => AuthPolicyMode::default(),
    };

    let lookup = MemoryLookup::new();
    let live_peers = load_live_endpoints(&args.mesh_dir, &lookup);
    let self_id = SecretKey::from_bytes(&seed).public();
    let gossip_bootstrap: Vec<_> = live_peers
        .keys()
        .copied()
        .filter(|&id| id != self_id)
        .collect();

    let hsm = if args.data_dir.is_some() || args.require_presence {
        Some(build_hardware_enclave_signer(
            node_cfg.did,
            seed,
            ceremony.seed,
            args.require_presence,
        )?)
    } else {
        None
    };
    let signer_backend = hsm.as_ref().map(|s| s.clone() as Arc<dyn SignerBackend>);

    let node = Box::pin(spawn_daemon_node_with_policy_mode(
        &node_cfg,
        &ceremony,
        manifest,
        SpawnOptions {
            mdns: args.mdns,
            lookup,
            uwb_cm: args.uwb_cm,
            durable_dir: args.data_dir.clone(),
            signer_backend,
            gossip_bootstrap,
            clock: system_clock(),
        },
        policy_mode,
    ))
    .await?;

    let addr = node.endpoint_addr();
    let live_file = write_live_endpoint(&args.mesh_dir, &node_cfg.name, node_cfg.did, &addr)?;

    let addrs_str: Vec<String> = addr.ip_addrs().map(ToString::to_string).collect();
    println!("=== Daemon Mesh Node Serving ===");
    println!("node:             {} (did={})", node_cfg.name, node_cfg.did);
    println!("endpoint_id:      {}", node.endpoint_id());
    println!("listen_addrs:     {}", addrs_str.join(", "));
    println!("root_epoch:       {}", node.active_root_epoch());
    println!("gossip_key_mode:  {:?}", node.gossip_key_mode());
    println!(
        "app_policy:       {}",
        args.app_policy.as_ref().map_or_else(
            || "none (FastKernel default)".to_owned(),
            |p| p.display().to_string()
        )
    );
    println!(
        "transport_mode:   {}",
        if args.mdns { "LanMdns" } else { "Loopback" }
    );
    if let Some(err) = node.mdns_error() {
        println!("mdns_notice:      {err}");
    }
    println!(
        "uwb_ranging:      {}",
        args.uwb_cm.map_or_else(
            || "unavailable (fail-closed)".to_owned(),
            |c| format!("{c} cm")
        )
    );
    println!(
        "durable_dir:      {}",
        args.data_dir
            .as_ref()
            .map_or_else(|| "in-memory".to_owned(), |p| p.display().to_string())
    );
    println!("require_presence: {}", args.require_presence);
    if let Some(stats) = node.durable_recovery_stats() {
        println!(
            "durable_recovery: checkpoint={} hw_counter={} replayed_tail={} torn_tail_truncated={}B",
            stats.loaded_checkpoint,
            stats.persisted_hw_counter,
            stats.replayed_tail_entries,
            stats.torn_tail_bytes_truncated
        );
    }

    if let Some(ms) = args.duration_ms {
        println!("listening for {ms} ms (or Ctrl-C)...");
        tokio::select! {
            _ = sleep(Duration::from_millis(ms)) => {}
            _ = tokio::signal::ctrl_c() => {
                println!("received Ctrl-C, shutting down...");
            }
        }
    } else {
        println!("listening until Ctrl-C...");
        let _ = tokio::signal::ctrl_c().await;
        println!("received Ctrl-C, shutting down...");
    }

    if args.data_dir.is_some() {
        if let Some(ref signer) = hsm
            && args.require_presence
        {
            signer.authorize_user_presence(true);
        }
        match node.checkpoint_durable_state() {
            Ok(Some(seal)) => {
                println!(
                    "sealed durable checkpoint: hw_counter={}",
                    seal.hardware_sign_counter
                );
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("warning: durable checkpoint failed on shutdown: {e}");
            }
        }
        if let Some(ref signer) = hsm
            && args.require_presence
        {
            signer.authorize_user_presence(false);
        }
    }

    let _ = fs::remove_file(live_file);
    node.shutdown()
        .await
        .map_err(|e| format!("shutdown error: {e}"))?;
    println!("node '{}' stopped cleanly.", node_cfg.name);
    Ok(())
}

/// Options for `daemon-mesh witness`.
pub struct WitnessArgs {
    pub mesh_dir: PathBuf,
    pub node: String,
    pub target: String,
    pub subject_did: Did,
    pub uwb_cm: Option<u32>,
    pub mdns: bool,
}

/// `daemon-mesh witness --mesh-dir <dir> --node <name> --target <endpoint_id> --subject-did <did> [--uwb-cm <cm>]`
pub async fn cmd_witness(args: WitnessArgs) -> Result<(), String> {
    let manifest = load_verified_manifest(&args.mesh_dir)?;
    let ceremony = load_ceremony(&args.mesh_dir)?;
    let node_cfg = load_node_config(&args.mesh_dir, &args.node)?;

    let lookup = MemoryLookup::new();
    let live_map = load_live_endpoints(&args.mesh_dir, &lookup);
    let target_addr = resolve_target_addr(&args.mesh_dir, &ceremony, &args.target, &live_map)?;
    lookup.add_endpoint_info(target_addr.clone());

    let node = spawn_daemon_node(
        &node_cfg,
        &ceremony,
        manifest,
        SpawnOptions {
            mdns: args.mdns,
            lookup,
            uwb_cm: args.uwb_cm,
            durable_dir: None,
            signer_backend: None,
            gossip_bootstrap: vec![],
            clock: system_clock(),
        },
    )
    .await?;

    let epoch_cid = Cid(hex_decode_32(&ceremony.genesis_epoch_cid_hex)?);
    let now = now_unix_secs();
    let nonce_seed = derive_seed(
        ceremony.seed ^ now,
        &format!("witness-nonce:{}", args.subject_did),
    );
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_seed[..16]);

    let challenge = WitnessChallenge::new(args.subject_did, nonce, epoch_cid, now);
    let started = Instant::now();
    let res = node
        .request_witness_receipt(target_addr.clone(), challenge)
        .await;
    let rtt = started.elapsed();

    let _ = node.shutdown().await;

    let (response, _close) = res.map_err(|e| format!("DAEMON_WITNESS_ALPN request failed: {e}"))?;
    match response {
        WitnessResponse::Receipt { receipt, .. } => {
            println!("=== Witness Co-Presence Receipt ===");
            println!("target_endpoint: {}", target_addr.id);
            println!("witness_did:     {}", receipt.body.witness);
            println!("subject_did:     {}", receipt.body.subject);
            println!("distance_cm:     {} cm", receipt.body.distance_cm);
            println!(
                "measured_rtt:    {:.2} ms ({} us)",
                rtt.as_secs_f64() * 1_000.0,
                rtt.as_micros()
            );
            println!("receipt_cid:     {}", hex_encode(receipt.cid.as_bytes()));
            Ok(())
        }
        WitnessResponse::BoundTimeout {
            rtt_ns,
            max_bound_rtt_ns,
        } => Err(format!(
            "witness distance-bounding timeout: rtt={rtt_ns}ns > bound={max_bound_rtt_ns}ns"
        )),
        WitnessResponse::Rejected { code, reason } => {
            Err(format!("witness rejected challenge ({code}): {reason}"))
        }
    }
}

/// Options for `daemon-mesh invoke`.
pub struct InvokeArgs {
    pub mesh_dir: PathBuf,
    pub node: String,
    pub target: String,
    pub tier: Tier,
    pub presence: bool,
    pub witnesses: Vec<String>,
    pub mdns: bool,
}

/// `daemon-mesh invoke --mesh-dir <dir> --node <name> --target <endpoint_id> --tier <low|medium|high> [--presence] [--witness <endpoint_id>]`
pub async fn cmd_invoke(args: InvokeArgs) -> Result<(), String> {
    let manifest = load_verified_manifest(&args.mesh_dir)?;
    let ceremony = load_ceremony(&args.mesh_dir)?;
    let node_cfg = load_node_config(&args.mesh_dir, &args.node)?;

    let lookup = MemoryLookup::new();
    let live_map = load_live_endpoints(&args.mesh_dir, &lookup);
    let target_addr = resolve_target_addr(&args.mesh_dir, &ceremony, &args.target, &live_map)?;
    lookup.add_endpoint_info(target_addr.clone());

    let mut witness_addrs = Vec::with_capacity(args.witnesses.len());
    for w in &args.witnesses {
        let w_addr = resolve_target_addr(&args.mesh_dir, &ceremony, w, &live_map)?;
        lookup.add_endpoint_info(w_addr.clone());
        witness_addrs.push(w_addr);
    }

    let registry = manifest.build_key_registry();
    let node = spawn_daemon_node(
        &node_cfg,
        &ceremony,
        manifest,
        SpawnOptions {
            mdns: args.mdns,
            lookup,
            uwb_cm: None,
            durable_dir: None,
            signer_backend: None,
            gossip_bootstrap: vec![],
            clock: system_clock(),
        },
    )
    .await?;

    let now = now_unix_secs();
    let epoch_cid = Cid(hex_decode_32(&ceremony.genesis_epoch_cid_hex)?);
    let root_seed = hex_decode_32(&ceremony.root_seed_e0_hex)?;
    let kp_root = DaemonKeypair::from_seed(ROOT_DID, root_seed);

    let scope = vec![ScopeEntry {
        action: 7,
        resource_mask: 0xFF,
    }];
    let delegation = SignedDelegation::sign(
        &kp_root,
        DelegationBody {
            issuer: ROOT_DID,
            audience: node_cfg.did,
            scope: scope.clone(),
            not_before: now.saturating_sub(60),
            expiry: now.saturating_add(3_600),
            parent_cid: None,
        },
    )
    .map_err(|e| format!("failed to sign delegation: {e}"))?;

    let mut collected_witnesses = Vec::with_capacity(witness_addrs.len());
    for (idx, w_addr) in witness_addrs.iter().enumerate() {
        let nonce_seed = derive_seed(ceremony.seed ^ now, &format!("invoke-wit:{idx}"));
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&nonce_seed[..16]);
        let challenge = WitnessChallenge::new(node_cfg.did, nonce, epoch_cid, now);
        let (resp, _) = node
            .request_witness_receipt(w_addr.clone(), challenge)
            .await
            .map_err(|e| format!("witness {} request failed: {e}", w_addr.id))?;
        match resp {
            WitnessResponse::Receipt { receipt, .. } => collected_witnesses.push(receipt),
            WitnessResponse::BoundTimeout {
                rtt_ns,
                max_bound_rtt_ns,
            } => {
                let _ = node.shutdown().await;
                return Err(format!(
                    "witness {} distance-bounding timeout: {rtt_ns}ns > {max_bound_rtt_ns}ns",
                    w_addr.id
                ));
            }
            WitnessResponse::Rejected { code, reason } => {
                let _ = node.shutdown().await;
                return Err(format!("witness {} rejected ({code}): {reason}", w_addr.id));
            }
        }
    }

    let request_id = now;
    let meta = InvokeMeta::new(request_id, 1, args.tier);

    let presence = if args.presence {
        let (auth_did, auth_seed) = pick_authenticator(&args.mesh_dir, &node_cfg, &ceremony)?;
        let hsm = build_hardware_enclave_signer(auth_did, auth_seed, ceremony.seed, true)?;
        let challenge_cid = compute_intent_challenge_cid(
            meta.request_id,
            meta.target_resource_id,
            node_cfg.did,
            meta.tier,
            &scope,
            Some(epoch_cid),
        )
        .map_err(|e| format!("failed to compute intent challenge CID: {e}"))?;

        hsm.authorize_user_presence(true);
        let att = SignedUserPresenceAttestation::sign_with_backend(
            hsm.as_ref(),
            UserPresenceBody {
                authenticator: auth_did,
                subject: node_cfg.did,
                challenge_cid,
                attested_at: now,
                user_verified: true,
            },
        )
        .map_err(|e| format!("failed to sign user presence attestation: {e}"))?;
        hsm.authorize_user_presence(false);
        Some(att)
    } else {
        None
    };

    let bundle = CapabilityBundle {
        chain: vec![delegation.clone()],
        witnesses: collected_witnesses,
        history_merkle_root: Some(epoch_cid),
        presence,
    };
    let warm_artifacts = build_warm_cache_artifacts(&bundle, &registry)
        .map_err(|e| format!("failed to build warm cache artifacts: {e}"))?;
    let compact = CompactCborBundle::from_capability_bundle(
        &bundle,
        warm_artifacts.issuer_card_cid,
        warm_artifacts.witness_set_cid,
    );

    let outcome = node
        .invoke_warm(target_addr.clone(), meta, &compact, &warm_artifacts.blobs)
        .await;
    let _ = node.shutdown().await;

    let outcome = outcome.map_err(|e| format!("DAEMON_AUTH_ALPN warm invocation failed: {e}"))?;
    println!("=== Warm Invocation Result (DAEMON_AUTH_ALPN) ===");
    println!("target_endpoint:      {}", target_addr.id);
    println!("tier:                 {:?}", args.tier);
    println!(
        "delegation_cid:       {}",
        hex_encode(delegation.cid.as_bytes())
    );
    println!("initial_wire_bytes:   {} B", outcome.initial_wire_bytes);
    if let Some(hb) = outcome.hydration_wire_bytes {
        println!("hydration_wire_bytes: {hb} B (1-RTT CidCache miss hydrated)");
    } else {
        println!("hydration_wire_bytes: 0 B (CidCache hit)");
    }
    println!("hydrated_cids_count:  {}", outcome.hydrated_cids.len());
    for cid in &outcome.hydrated_cids {
        println!("  hydrated_cid:       {}", hex_encode(cid));
    }
    println!("decision:             {:?}", outcome.receipt.decision);
    println!("deny_reason:          {:?}", outcome.receipt.deny_reason);
    println!(
        "verified_witnesses:   {}",
        outcome.receipt.cedar_receipt.receipt.verified_witness_count
    );
    if !outcome.receipt.cedar_receipt.diagnostics.is_empty() {
        println!(
            "diagnostics:          {:?}",
            outcome.receipt.cedar_receipt.diagnostics
        );
    }
    Ok(())
}

fn pick_authenticator(
    mesh_dir: &Path,
    node_cfg: &crate::mesh::NodeBootstrapConfig,
    ceremony: &crate::mesh::MeshCeremonyConfig,
) -> Result<(Did, [u8; 32]), String> {
    if node_cfg
        .roles
        .contains(&DeviceRole::UserPresenceAuthenticator)
    {
        return Ok((node_cfg.did, hex_decode_32(&node_cfg.seed_hex)?));
    }
    for peer in &ceremony.peers {
        if peer.roles.contains(&DeviceRole::UserPresenceAuthenticator) {
            let cfg = load_node_config(mesh_dir, &peer.name)?;
            return Ok((cfg.did, hex_decode_32(&cfg.seed_hex)?));
        }
    }
    Err("no enrolled UserPresenceAuthenticator found in mesh".to_owned())
}

/// Options for `daemon-mesh revoke`.
pub struct RevokeArgs {
    pub mesh_dir: PathBuf,
    pub node: String,
    pub peer: String,
    pub cid_hex: String,
    pub mdns: bool,
}

/// `daemon-mesh revoke --mesh-dir <dir> --node <name> --peer <endpoint_id> --cid <hex>`
pub async fn cmd_revoke(args: RevokeArgs) -> Result<(), String> {
    let manifest = load_verified_manifest(&args.mesh_dir)?;
    let ceremony = load_ceremony(&args.mesh_dir)?;
    let node_cfg = load_node_config(&args.mesh_dir, &args.node)?;
    let target_cid = Cid(hex_decode_32(&args.cid_hex)?);

    let lookup = MemoryLookup::new();
    let live_map = load_live_endpoints(&args.mesh_dir, &lookup);
    let peer_addr = resolve_target_addr(&args.mesh_dir, &ceremony, &args.peer, &live_map)?;
    lookup.add_endpoint_info(peer_addr.clone());

    let node = spawn_daemon_node(
        &node_cfg,
        &ceremony,
        manifest,
        SpawnOptions {
            mdns: args.mdns,
            lookup,
            uwb_cm: None,
            durable_dir: None,
            signer_backend: None,
            gossip_bootstrap: vec![peer_addr.id],
            clock: system_clock(),
        },
    )
    .await?;

    wait_for_neighbor_up(&node, Duration::from_secs(5)).await?;

    let revocation = SignedRevocation::sign(
        node.keypair(),
        RevocationBody {
            target_cid: Some(target_cid),
            target_did: None,
            issuer: node.did(),
            timestamp: now_unix_secs(),
        },
    )
    .map_err(|e| format!("failed to sign revocation: {e}"))?;

    let envelope = node
        .broadcast_ratcheted_revocation(revocation)
        .await
        .map_err(|e| format!("ratcheted gossip broadcast failed: {e}"))?;
    let wire_bytes = envelope.to_bytes();

    // Allow brief flush window for gossip stream propagation before shutting down.
    sleep(Duration::from_millis(200)).await;
    let _ = node.shutdown().await;

    println!("=== Forward-Secret Sender-Key Revocation Broadcast ===");
    println!("issuer_node:     {} (did={})", node_cfg.name, node_cfg.did);
    println!("peer_endpoint:   {}", peer_addr.id);
    println!("revoked_cid:     {}", hex_encode(target_cid.as_bytes()));
    println!("gossip_key_mode: {:?}", GossipKeyMode::RatchetStrict);
    println!("wire_bytes:      {} B", wire_bytes.len());
    Ok(())
}

/// Recovery mode for `daemon-mesh recover`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverMode {
    Successor,
    Guardian,
}

/// `daemon-mesh recover --mesh-dir <dir> --mode <successor|guardian> [--data-dir <dir>]`
pub async fn cmd_recover(
    mesh_dir: &Path,
    mode: RecoverMode,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let manifest = load_verified_manifest(mesh_dir)?;
    let ceremony = load_ceremony(mesh_dir)?;
    let primary_peer = ceremony
        .peers
        .first()
        .ok_or_else(|| "ceremony has no enrolled peers".to_owned())?;
    let node_cfg = load_node_config(mesh_dir, &primary_peer.name)?;
    let node_seed = hex_decode_32(&node_cfg.seed_hex)?;

    let hsm = if data_dir.is_some() {
        Some(build_hardware_enclave_signer(
            node_cfg.did,
            node_seed,
            ceremony.seed,
            false,
        )?)
    } else {
        None
    };
    let signer_backend = hsm.as_ref().map(|s| s.clone() as Arc<dyn SignerBackend>);

    let node = spawn_daemon_node(
        &node_cfg,
        &ceremony,
        manifest.clone(),
        SpawnOptions {
            mdns: false,
            lookup: MemoryLookup::new(),
            uwb_cm: None,
            durable_dir: data_dir.clone(),
            signer_backend,
            gossip_bootstrap: vec![],
            clock: system_clock(),
        },
    )
    .await?;

    let kp_root_e0 = DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_e0_hex)?);
    let kp_root_e1 = DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_e1_hex)?);
    let kp_root_e2 = DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_e2_hex)?);
    let kp_root_rec =
        DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_recovered_hex)?);

    let keep_dids = all_enrolled_device_dids(&manifest);
    let now = now_unix_secs();

    match mode {
        RecoverMode::Successor => {
            let gossip_key_e1 = RootTrustManifest::derive_epoch_gossip_key(
                ROOT_DID,
                1,
                ROOT_TOPIC_TAG,
                b"cli-successor-rotation",
            );
            let next_comm = compute_successor_commitment(&kp_root_e2.public_key_bytes());
            let mut m1 = RootTrustManifest::new_for_epoch(
                &kp_root_e1,
                1,
                manifest.manifest_cid(),
                ROOT_TOPIC_TAG.to_vec(),
                gossip_key_e1,
                next_comm,
            );
            m1.carry_forward_devices(&kp_root_e1, &manifest, &keep_dids, now)
                .map_err(|e| format!("carry_forward_devices failed: {e}"))?;
            m1.carry_forward_guardians(&kp_root_e1, &manifest, now)
                .map_err(|e| format!("carry_forward_guardians failed: {e}"))?;

            let m1_cbor = to_dag_cbor(&m1).map_err(|e| format!("encode m1 failed: {e}"))?;
            let m1_cid = m1
                .manifest_cid()
                .map_err(|e| format!("compute m1 cid failed: {e}"))?;

            let rotation = RootSuccessorRotation::sign(&kp_root_e1, 0, manifest.manifest_cid(), m1)
                .map_err(|e| format!("sign RootSuccessorRotation failed: {e}"))?
                .with_prev_root_countersig(&kp_root_e0)
                .map_err(|e| format!("countersign RootSuccessorRotation failed: {e}"))?;

            let outcome = node
                .apply_successor_rotation(&rotation)
                .map_err(|e| format!("apply_successor_rotation failed: {e}"))?;

            match outcome {
                RootTransitionOutcome::SuccessorRotated {
                    new_epoch,
                    dropped_dids,
                    ..
                } => {
                    let out_path = mesh_dir.join(format!("mesh_manifest_epoch_{new_epoch}.cbor"));
                    fs::write(&out_path, &m1_cbor)
                        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;
                    let seal = node
                        .checkpoint_durable_state()
                        .map_err(|e| format!("durable checkpoint failed: {e}"))?;

                    println!("=== Planned Owner-Root Successor Rotation Complete ===");
                    println!("mode:              successor (0-epoch immediate activation)");
                    println!("epoch_transition:  0 -> {new_epoch}");
                    println!("active_root_epoch: {}", node.active_root_epoch());
                    println!("new_manifest_cid:  {}", hex_encode(m1_cid.as_bytes()));
                    println!("manifest_saved:    {}", out_path.display());
                    println!("dropped_dids:      {}", dropped_dids.len());
                    if let Some(s) = seal {
                        println!(
                            "durable_seal:      hw_counter={} root_epoch={}",
                            s.hardware_sign_counter,
                            node.durable_security_snapshot().root_epoch
                        );
                    }
                }
                other => {
                    let _ = node.shutdown().await;
                    return Err(format!("unexpected successor rotation outcome: {other:?}"));
                }
            }
        }
        RecoverMode::Guardian => {
            let gossip_key_e1 = RootTrustManifest::derive_epoch_gossip_key(
                ROOT_DID,
                1,
                ROOT_TOPIC_TAG,
                b"cli-guardian-recovery",
            );
            let next_comm = compute_successor_commitment(&kp_root_e2.public_key_bytes());
            let mut m1 = RootTrustManifest::new_for_epoch(
                &kp_root_rec,
                1,
                manifest.manifest_cid(),
                ROOT_TOPIC_TAG.to_vec(),
                gossip_key_e1,
                next_comm,
            );
            m1.carry_forward_devices(&kp_root_rec, &manifest, &keep_dids, now)
                .map_err(|e| format!("carry_forward_devices failed: {e}"))?;
            m1.carry_forward_guardians(&kp_root_rec, &manifest, now)
                .map_err(|e| format!("carry_forward_guardians failed: {e}"))?;

            let m1_cbor = to_dag_cbor(&m1).map_err(|e| format!("encode m1 failed: {e}"))?;
            let m1_cid = m1
                .manifest_cid()
                .map_err(|e| format!("compute m1 cid failed: {e}"))?;

            let mut human_kps = Vec::new();
            let mut device_kps = Vec::new();
            for g in &ceremony.guardians {
                let gkp = DaemonKeypair::from_seed(g.did, hex_decode_32(&g.seed_hex)?);
                match g.gclass {
                    GuardianClass::Human => human_kps.push(gkp),
                    GuardianClass::Device => device_kps.push(gkp),
                }
            }
            if human_kps.is_empty() || device_kps.len() < 2 {
                let _ = node.shutdown().await;
                return Err("ceremony missing mixed Human + Device guardians".to_owned());
            }

            let sign_approval = |kp: &DaemonKeypair| -> Result<SignedGuardianApproval, String> {
                SignedGuardianApproval::sign(
                    kp,
                    GuardianApprovalBody {
                        guardian: kp.did(),
                        target_epoch: 1,
                        target_manifest_cid: m1_cid,
                    },
                )
                .map_err(|e| format!("sign guardian approval failed: {e}"))
            };

            // Verify homogeneous Device-only quorum fails closed before mixed recovery.
            let dev_only = GuardianRecoveryProposal {
                prev_epoch: 0,
                prev_manifest_cid: manifest.manifest_cid(),
                new_manifest: m1.clone(),
                approvals: vec![
                    sign_approval(&device_kps[0])?,
                    sign_approval(&device_kps[1])?,
                ],
                initiated_at_checkpoint_epoch: 0,
                pq_pubkey: None,
            };
            match node.propose_guardian_recovery(&dev_only) {
                Err(RootRecoveryError::HomogeneousGuardianQuorum {
                    has_human: false,
                    has_device: true,
                }) => {}
                other => {
                    let _ = node.shutdown().await;
                    return Err(format!(
                        "expected HomogeneousGuardianQuorum rejection, got {other:?}"
                    ));
                }
            }

            // Submit mixed Human + Device guardian quorum proposal.
            let mixed = GuardianRecoveryProposal {
                prev_epoch: 0,
                prev_manifest_cid: manifest.manifest_cid(),
                new_manifest: m1,
                approvals: vec![
                    sign_approval(&human_kps[0])?,
                    sign_approval(&device_kps[0])?,
                ],
                initiated_at_checkpoint_epoch: 0,
                pq_pubkey: None,
            };
            let pending = node
                .propose_guardian_recovery(&mixed)
                .map_err(|e| format!("propose_guardian_recovery failed: {e}"))?;
            let ready_at = match pending {
                RootTransitionOutcome::GuardianRecoveryPending { ready_at_epoch, .. } => {
                    ready_at_epoch
                }
                other => {
                    let _ = node.shutdown().await;
                    return Err(format!("expected GuardianRecoveryPending, got {other:?}"));
                }
            };

            node.advance_checkpoint_epoch(ready_at)
                .map_err(|e| format!("advance_checkpoint_epoch failed: {e}"))?;
            let activated = node
                .finalize_guardian_recovery()
                .map_err(|e| format!("finalize_guardian_recovery failed: {e}"))?;

            match activated {
                RootTransitionOutcome::GuardianRecoveryActivated {
                    new_epoch,
                    dropped_dids,
                    ..
                } => {
                    let out_path =
                        mesh_dir.join(format!("mesh_manifest_recovered_epoch_{new_epoch}.cbor"));
                    fs::write(&out_path, &m1_cbor)
                        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;
                    let seal = node
                        .checkpoint_durable_state()
                        .map_err(|e| format!("durable checkpoint failed: {e}"))?;

                    println!("=== Mixed Human+Device Guardian Recovery Complete ===");
                    println!("mode:              guardian (Human + Device quorum)");
                    println!("device_only_check: rejected (HomogeneousGuardianQuorum)");
                    println!("challenge_window:  0 -> {ready_at} checkpoint epochs elapsed");
                    println!("epoch_transition:  0 -> {new_epoch}");
                    println!("active_root_epoch: {}", node.active_root_epoch());
                    println!("new_manifest_cid:  {}", hex_encode(m1_cid.as_bytes()));
                    println!("manifest_saved:    {}", out_path.display());
                    println!("dropped_dids:      {}", dropped_dids.len());
                    if let Some(s) = seal {
                        println!(
                            "durable_seal:      hw_counter={} root_epoch={}",
                            s.hardware_sign_counter,
                            node.durable_security_snapshot().root_epoch
                        );
                    }
                }
                other => {
                    let _ = node.shutdown().await;
                    return Err(format!(
                        "unexpected guardian recovery finalization outcome: {other:?}"
                    ));
                }
            }
        }
    }

    node.shutdown()
        .await
        .map_err(|e| format!("shutdown error: {e}"))?;
    Ok(())
}

/// Options for `daemon-mesh guard`.
pub struct GuardArgs {
    pub mesh_dir: PathBuf,
    pub node: String,
    pub app_policy: Option<PathBuf>,
    pub mcp_stdio: bool,
    pub listen: Option<String>,
    pub duration_ms: Option<u64>,
}

fn build_cli_guardrail(
    oracle_feed: Option<String>,
    oracle_policy: Option<OracleQuorumPolicy>,
    exec_counter: Option<Arc<AtomicUsize>>,
) -> LocalToolGuardrail {
    let transfer_counter = exec_counter.clone();
    let registry = StaticToolRegistry::new()
        .with_handler("treasury.transfer", move |args| {
            if let Some(ref c) = transfer_counter {
                c.fetch_add(1, Ordering::SeqCst);
            }
            Ok(json!({
                "status": "executed",
                "to": args["to"],
                "amountCents": args["amountCents"],
            }))
        })
        .with_handler("status.ping", move |_args| {
            if let Some(ref c) = exec_counter {
                c.fetch_add(1, Ordering::SeqCst);
            }
            Ok(json!({ "status": "pong" }))
        });

    let mut transfer_bounds = BTreeMap::new();
    transfer_bounds.insert(
        "amountCents".to_owned(),
        NumericBound {
            min: 1.0,
            max: 10_000_000.0,
        },
    );
    let transfer_spec = GuardedToolSpec {
        name: "treasury.transfer".to_owned(),
        description: "Transfer treasury funds under capability + AppCedar + optional oracle gates"
            .to_owned(),
        required_tier: Tier::Medium,
        scope_action: 7,
        resource_mask: 0x0F,
        param_schema: ParamSchema {
            schema_id: "treasury.transfer.v1".to_owned(),
            required_keys: vec!["to".to_owned(), "amountCents".to_owned()],
            numeric_bounds: transfer_bounds,
            allow_additional_properties: false,
        },
        requires_oracle_feed: oracle_feed,
        oracle_policy,
        amount_param_key: Some("amountCents".to_owned()),
    };

    let ping_spec = GuardedToolSpec {
        name: "status.ping".to_owned(),
        description: "Low-tier health check tool".to_owned(),
        required_tier: Tier::Low,
        scope_action: 1,
        resource_mask: 0x01,
        param_schema: ParamSchema {
            schema_id: "status.ping.v1".to_owned(),
            required_keys: vec![],
            numeric_bounds: BTreeMap::new(),
            allow_additional_properties: true,
        },
        requires_oracle_feed: None,
        oracle_policy: None,
        amount_param_key: None,
    };

    LocalToolGuardrail::new(Arc::new(registry))
        .with_tool(transfer_spec)
        .with_tool(ping_spec)
}

/// `daemon-mesh guard --mesh-dir <dir> --node <name> [--app-policy <path.cedar>] [--mcp-stdio | --listen <addr>] [--duration-ms <ms>]`
pub async fn cmd_guard(args: GuardArgs) -> Result<(), String> {
    let manifest = load_verified_manifest(&args.mesh_dir)?;
    let ceremony = load_ceremony(&args.mesh_dir)?;
    let node_cfg = load_node_config(&args.mesh_dir, &args.node)?;
    let node_seed = hex_decode_32(&node_cfg.seed_hex)?;

    let policy_mode = match &args.app_policy {
        Some(path) => {
            let engine = AppCedarEngine::from_file(path)
                .map_err(|e| format!("failed to load --app-policy '{}': {e}", path.display()))?;
            AuthPolicyMode::FastKernelWithAppCedar(Some(Arc::new(engine)))
        }
        None => AuthPolicyMode::default(),
    };

    let node = Arc::new(
        Box::pin(spawn_daemon_node_with_policy_mode(
            &node_cfg,
            &ceremony,
            manifest,
            SpawnOptions {
                mdns: false,
                lookup: MemoryLookup::new(),
                uwb_cm: None,
                durable_dir: None,
                signer_backend: None,
                gossip_bootstrap: vec![],
                clock: system_clock(),
            },
            policy_mode,
        ))
        .await?,
    );

    // Build a default local AuthContextProvider so MCP clients can call guarded tools
    // with or without an inline `_mesh` envelope.
    let now = now_unix_secs();
    let epoch_cid = Cid(hex_decode_32(&ceremony.genesis_epoch_cid_hex)?);
    let kp_root = DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_e0_hex)?);
    let kp_self = DaemonKeypair::from_seed(node_cfg.did, node_seed);
    let default_del = SignedDelegation::sign(
        &kp_root,
        DelegationBody {
            issuer: ROOT_DID,
            audience: node_cfg.did,
            scope: vec![
                ScopeEntry {
                    action: 1,
                    resource_mask: 0xFF,
                },
                ScopeEntry {
                    action: 7,
                    resource_mask: 0xFF,
                },
            ],
            not_before: now.saturating_sub(60),
            expiry: now.saturating_add(3_600),
            parent_cid: None,
        },
    )
    .map_err(|e| format!("failed to sign default guard delegation: {e}"))?;
    let default_auth = Arc::new(StaticAuthContextProvider::new(ResolvedAuthContext {
        binding: SessionBinding::Ed25519EndpointId(kp_self.public_key_bytes()),
        meta: InvokeMeta::new(1, 1, Tier::Medium),
        bundle: CapabilityBundle {
            chain: vec![default_del],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        },
        oracle_report: None,
    }));

    let guardrail = Arc::new(build_cli_guardrail(None, None, None));
    let server =
        Arc::new(McpGuardServer::new(Arc::clone(&node), guardrail).with_default_auth(default_auth));

    let policy_label = args.app_policy.as_ref().map_or_else(
        || "none (FastKernel default)".to_owned(),
        |p| p.display().to_string(),
    );

    if args.mcp_stdio {
        // Strict stdio hygiene: route all human diagnostic banners to stderr so stdout carries
        // exclusively UTF-8 NDJSON JSON-RPC 2.0 frames.
        eprintln!("=== Daemon Mesh MCP Guardrail Serving ===");
        eprintln!("node:             {} (did={})", node_cfg.name, node_cfg.did);
        eprintln!("app_policy:       {policy_label}");
        eprintln!("tools:            status.ping, treasury.transfer");
        eprintln!("transport:        mcp-stdio");
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        if let Some(ms) = args.duration_ms {
            tokio::select! {
                res = server.serve_io(stdin, stdout) => {
                    res.map_err(|e| format!("MCP stdio error: {e}"))?;
                }
                _ = sleep(Duration::from_millis(ms)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        } else {
            tokio::select! {
                res = server.serve_io(stdin, stdout) => {
                    res.map_err(|e| format!("MCP stdio error: {e}"))?;
                }
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    } else {
        println!("=== Daemon Mesh MCP Guardrail Serving ===");
        println!("node:             {} (did={})", node_cfg.name, node_cfg.did);
        println!("app_policy:       {policy_label}");
        println!("tools:            status.ping, treasury.transfer");
        let listen_addr = args
            .listen
            .clone()
            .unwrap_or_else(|| "127.0.0.1:0".to_owned());
        let listener = TcpListener::bind(&listen_addr)
            .await
            .map_err(|e| format!("failed to bind MCP TCP '{listen_addr}': {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to read local TCP address: {e}"))?;
        println!("transport:        tcp");
        println!("listen_addr:      {local_addr}");
        if let Some(ms) = args.duration_ms {
            println!("serving MCP for {ms} ms (or Ctrl-C)...");
            tokio::select! {
                res = serve_mcp_tcp(listener, Arc::clone(&server)) => {
                    res.map_err(|e| format!("MCP TCP server error: {e}"))?;
                }
                _ = sleep(Duration::from_millis(ms)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        } else {
            println!("serving MCP until Ctrl-C...");
            tokio::select! {
                res = serve_mcp_tcp(listener, Arc::clone(&server)) => {
                    res.map_err(|e| format!("MCP TCP server error: {e}"))?;
                }
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    }

    drop(server);
    if let Ok(owned_node) = Arc::try_unwrap(node) {
        let _ = owned_node.shutdown().await;
    }
    if args.mcp_stdio {
        eprintln!("guard '{}' stopped cleanly.", node_cfg.name);
    } else {
        println!("guard '{}' stopped cleanly.", node_cfg.name);
    }
    Ok(())
}

/// Upstream MCP source selector for `daemon-mesh guard wrap` and `daemon-mesh guard pin`.
#[derive(Debug, Clone)]
pub enum GuardUpstreamSource {
    Stdio { command: String, args: Vec<String> },
    Http { url: String },
    ServersConfig(PathBuf),
}

/// Options for `daemon-mesh guard wrap`.
pub struct GuardWrapArgs {
    pub mesh_dir: Option<PathBuf>,
    pub node: Option<String>,
    pub app_policy: Option<PathBuf>,
    pub lock_path: Option<PathBuf>,
    pub mode: EnforcementMode,
    pub receipt_log: Option<PathBuf>,
    pub lease_state: Option<PathBuf>,
    pub http_listen: Option<String>,
    pub bearer_token: Option<String>,
    pub server_id: String,
    pub allow_env: Vec<String>,
    pub max_calls: Option<u64>,
    pub max_spend_cents: Option<i64>,
    pub duration_ms: Option<u64>,
    pub upstream: GuardUpstreamSource,
}

/// Options for `daemon-mesh guard pin`.
pub struct GuardPinArgs {
    pub lock_path: PathBuf,
    pub policy_out: Option<PathBuf>,
    pub server_id: String,
    pub allow_env: Vec<String>,
    pub bearer_token: Option<String>,
    pub upstream: GuardUpstreamSource,
}

/// Target MCP host application format for `daemon-mesh guard init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardInitClient {
    ClaudeDesktop,
    Cursor,
    ClaudeCode,
    VsCode,
    Zed,
}

/// Options for `daemon-mesh guard init`.
pub struct GuardInitArgs {
    pub client: GuardInitClient,
    pub name: String,
    pub lock_path: Option<PathBuf>,
    pub app_policy: Option<PathBuf>,
    pub mode: Option<EnforcementMode>,
    pub allow_env: Vec<String>,
    pub command: String,
    pub command_args: Vec<String>,
}

/// Options for `daemon-mesh guard verify-log`.
pub struct GuardVerifyLogArgs {
    pub receipt_log: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ServersConfigFile {
    Wrapped {
        servers: BTreeMap<String, UpstreamServerEntry>,
    },
    Flat(BTreeMap<String, UpstreamServerEntry>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpstreamServerEntry {
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<PathBuf>,
    #[serde(default)]
    allow_env: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    bearer_token: Option<String>,
}

fn parse_http_upstream_url(
    server_id: &str,
    raw_url: &str,
    bearer_token: Option<String>,
) -> Result<HttpUpstreamConfig, String> {
    let trimmed = raw_url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("--upstream-http must begin with 'http://' (got '{raw_url}')"))?;
    let (authority, endpoint_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/mcp"),
    };
    if authority.is_empty() {
        return Err(format!("missing host in --upstream-http '{raw_url}'"));
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| format!("unterminated IPv6 literal in '{raw_url}'"))?;
        let host_inner = &bracketed[..close];
        let after = &bracketed[close + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|e| format!("invalid port in '{raw_url}': {e}"))?
        } else if after.is_empty() {
            80
        } else {
            return Err(format!("unexpected authority suffix in '{raw_url}'"));
        };
        (format!("[{host_inner}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|e| format!("invalid port in '{raw_url}': {e}"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 80)
    };

    if host.is_empty() {
        return Err(format!("empty host in --upstream-http '{raw_url}'"));
    }

    let mut cfg = HttpUpstreamConfig {
        server_id: server_id.to_owned(),
        host,
        port,
        endpoint_path: if endpoint_path.is_empty() {
            "/mcp".to_owned()
        } else {
            endpoint_path.to_owned()
        },
        bearer_token,
        ..HttpUpstreamConfig::from_loopback(
            server_id,
            SocketAddr::from(([127, 0, 0, 1], port)),
            "/mcp",
        )
    };
    if cfg.endpoint_path.is_empty() {
        cfg.endpoint_path = "/mcp".to_owned();
    }
    Ok(cfg)
}

async fn bootstrap_guard_node_and_auth(
    mesh_dir: Option<&Path>,
    node_name: Option<&str>,
    policy_mode: AuthPolicyMode,
) -> Result<(Arc<DaemonNode>, Arc<dyn AuthContextProvider>, String), String> {
    let now = now_unix_secs();

    if let (Some(dir), Some(name)) = (mesh_dir, node_name) {
        let manifest = load_verified_manifest(dir)?;
        let ceremony = load_ceremony(dir)?;
        let node_cfg = load_node_config(dir, name)?;
        let node_seed = hex_decode_32(&node_cfg.seed_hex)?;

        let node = Arc::new(
            Box::pin(spawn_daemon_node_with_policy_mode(
                &node_cfg,
                &ceremony,
                manifest,
                SpawnOptions {
                    mdns: false,
                    lookup: MemoryLookup::new(),
                    uwb_cm: None,
                    durable_dir: None,
                    signer_backend: None,
                    gossip_bootstrap: vec![],
                    clock: system_clock(),
                },
                policy_mode,
            ))
            .await?,
        );

        let epoch_cid = Cid(hex_decode_32(&ceremony.genesis_epoch_cid_hex)?);
        let kp_root =
            DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_e0_hex)?);
        let kp_self = DaemonKeypair::from_seed(node_cfg.did, node_seed);
        let default_del = SignedDelegation::sign(
            &kp_root,
            DelegationBody {
                issuer: ROOT_DID,
                audience: node_cfg.did,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: u64::MAX,
                }],
                not_before: now.saturating_sub(60),
                expiry: now.saturating_add(86_400),
                parent_cid: None,
            },
        )
        .map_err(|e| format!("failed to sign default guard delegation: {e}"))?;
        let default_auth: Arc<dyn AuthContextProvider> =
            Arc::new(StaticAuthContextProvider::new(ResolvedAuthContext {
                binding: SessionBinding::Ed25519EndpointId(kp_self.public_key_bytes()),
                meta: InvokeMeta::new(1, 1, Tier::Medium),
                bundle: CapabilityBundle {
                    chain: vec![default_del],
                    witnesses: vec![],
                    history_merkle_root: Some(epoch_cid),
                    presence: None,
                },
                oracle_report: None,
            }));
        return Ok((
            node,
            default_auth,
            format!("{} (did={})", node_cfg.name, node_cfg.did),
        ));
    }

    // Zero-ceremony ephemeral local DaemonNode + StaticAuthContextProvider (no prior `enroll`).
    let ephemeral_seed = now ^ u64::from(std::process::id()).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let sidecar_did: Did = 10;
    let root_seed_e0 = derive_seed(ephemeral_seed, "ephemeral-root-e0");
    let root_seed_e1 = derive_seed(ephemeral_seed, "ephemeral-root-e1");
    let sidecar_seed = derive_seed(ephemeral_seed, "ephemeral-sidecar");
    let gossip_key = derive_seed(ephemeral_seed, "ephemeral-gossip-key");

    let kp_root = DaemonKeypair::from_seed(ROOT_DID, root_seed_e0);
    let kp_next = DaemonKeypair::from_seed(ROOT_DID, root_seed_e1);
    let kp_sidecar = DaemonKeypair::from_seed(sidecar_did, sidecar_seed);
    let successor_commitment = compute_successor_commitment(&kp_next.public_key_bytes());

    let mut manifest = RootTrustManifest::new(
        &kp_root,
        ROOT_TOPIC_TAG.to_vec(),
        gossip_key,
        successor_commitment,
    );
    manifest
        .enroll(
            &kp_root,
            sidecar_did,
            kp_sidecar.public_key_bytes(),
            [DeviceRole::Presenter, DeviceRole::Actuator],
            now.saturating_sub(60),
        )
        .map_err(|e| format!("failed to enroll ephemeral sidecar device: {e}"))?;
    let verified = manifest
        .verify()
        .map_err(|e| format!("failed to verify ephemeral trust manifest: {e}"))?;

    let (epoch_cid, epoch_header) = build_genesis_epoch(ephemeral_seed, now.saturating_sub(60));
    let initial_state = build_initial_state(epoch_header, now);

    let cfg = DaemonNodeConfig {
        did: sidecar_did,
        secret_seed: sidecar_seed,
        trust_manifest: verified,
        initial_state,
        transport_mode: TransportMode::loopback(),
        transport_hook: None,
        clock: system_clock(),
        gossip_bootstrap: vec![],
        policy_engine: None,
        ranging_sensor: None,
        max_bound_rtt_ns: None,
        session_binding_verifier: None,
        pq_policy: PqEnforcementPolicy::default(),
        crypto_provider: None,
        durable_dir: None,
        signer_backend: None,
        gossip_key_mode: GossipKeyMode::RatchetStrict,
    };

    let node = Arc::new(
        Box::pin(DaemonNode::spawn_with_policy_mode(cfg, policy_mode))
            .await
            .map_err(|e| format!("failed to spawn ephemeral DaemonNode: {e}"))?,
    );

    let default_del = SignedDelegation::sign(
        &kp_root,
        DelegationBody {
            issuer: ROOT_DID,
            audience: sidecar_did,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: u64::MAX,
            }],
            not_before: now.saturating_sub(60),
            expiry: now.saturating_add(86_400),
            parent_cid: None,
        },
    )
    .map_err(|e| format!("failed to sign ephemeral guard delegation: {e}"))?;
    let default_auth: Arc<dyn AuthContextProvider> =
        Arc::new(StaticAuthContextProvider::new(ResolvedAuthContext {
            binding: SessionBinding::Ed25519EndpointId(kp_sidecar.public_key_bytes()),
            meta: InvokeMeta::new(1, 1, Tier::Medium),
            bundle: CapabilityBundle {
                chain: vec![default_del],
                witnesses: vec![],
                history_merkle_root: Some(epoch_cid),
                presence: None,
            },
            oracle_report: None,
        }));

    Ok((
        node,
        default_auth,
        format!("ephemeral-sidecar (did={sidecar_did})"),
    ))
}

fn build_stdio_upstream_config(
    server_id: &str,
    command: String,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    allow_env: &[String],
    explicit_env: BTreeMap<String, String>,
) -> UpstreamStdioConfig {
    let mut cfg = UpstreamStdioConfig::new(server_id, command);
    cfg.args = args;
    cfg.cwd = cwd;
    cfg.env_policy = EnvPolicy::ScrubbedAllowlist {
        pass_through_keys: allow_env.iter().cloned().collect::<BTreeSet<String>>(),
        explicit_env,
    };
    cfg
}

/// `daemon-mesh guard wrap [OPTIONS] (-- <cmd> [args...] | --upstream-http <url> | --servers-config <path.json>)`
#[allow(clippy::too_many_lines)]
pub async fn cmd_guard_wrap(args: GuardWrapArgs) -> Result<(), String> {
    let policy_mode = match &args.app_policy {
        Some(path) => {
            let engine = AppCedarEngine::from_file(path)
                .map_err(|e| format!("failed to load --app-policy '{}': {e}", path.display()))?;
            AuthPolicyMode::FastKernelWithAppCedar(Some(Arc::new(engine)))
        }
        None => AuthPolicyMode::default(),
    };

    let (node, default_auth, node_label) =
        bootstrap_guard_node_and_auth(args.mesh_dir.as_deref(), args.node.as_deref(), policy_mode)
            .await?;

    let lockfile = match &args.lock_path {
        Some(path) => Some(
            McpLockfile::load_from_path(path)
                .map_err(|e| format!("failed to load --lock '{}': {e}", path.display()))?,
        ),
        None => None,
    };

    let mut budget_policy = SessionBudgetPolicy::default();
    if let Some(max_calls) = args.max_calls {
        budget_policy.max_total_calls = max_calls;
    }
    if let Some(max_spend) = args.max_spend_cents {
        budget_policy.max_cumulative_spend_cents = max_spend;
    }
    let lease_ledger = match &args.lease_state {
        Some(path) => Arc::new(
            SessionLeaseLedger::open_durable(budget_policy, path)
                .map_err(|e| format!("failed to open --lease-state '{}': {e}", path.display()))?,
        ),
        None => Arc::new(SessionLeaseLedger::new(budget_policy)),
    };

    let receipt_journal = match &args.receipt_log {
        Some(path) => Arc::new(
            CausalReceiptJournal::open(path)
                .map_err(|e| format!("failed to open --receipt-log '{}': {e}", path.display()))?,
        ),
        None => Arc::new(CausalReceiptJournal::in_memory()),
    };

    let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
    let mut stdio_watchers: Vec<(String, tokio::sync::watch::Receiver<u64>)> = Vec::new();

    match args.upstream {
        GuardUpstreamSource::Stdio {
            command,
            args: cmd_args,
        } => {
            validate_server_id(&args.server_id)
                .map_err(|e| format!("invalid --server-id '{}': {e}", args.server_id))?;
            let cfg = build_stdio_upstream_config(
                &args.server_id,
                command,
                cmd_args,
                None,
                &args.allow_env,
                BTreeMap::new(),
            );
            let client = Arc::new(
                UpstreamStdioClient::spawn(cfg)
                    .await
                    .map_err(|e| format!("failed to spawn stdio upstream: {e}"))?,
            );
            stdio_watchers.push((args.server_id.clone(), client.tools_changed_rx()));
            upstreams.insert(args.server_id.clone(), client);
        }
        GuardUpstreamSource::Http { url } => {
            validate_server_id(&args.server_id)
                .map_err(|e| format!("invalid --server-id '{}': {e}", args.server_id))?;
            let cfg = parse_http_upstream_url(&args.server_id, &url, None)?;
            let client = Arc::new(
                UpstreamHttpClient::connect(cfg)
                    .await
                    .map_err(|e| format!("failed to connect HTTP upstream '{url}': {e}"))?,
            );
            upstreams.insert(args.server_id.clone(), client);
        }
        GuardUpstreamSource::ServersConfig(cfg_path) => {
            let raw = fs::read_to_string(&cfg_path).map_err(|e| {
                format!(
                    "failed to read --servers-config '{}': {e}",
                    cfg_path.display()
                )
            })?;
            let parsed: ServersConfigFile = serde_json::from_str(&raw).map_err(|e| {
                format!(
                    "failed to parse --servers-config '{}': {e}",
                    cfg_path.display()
                )
            })?;
            let map = match parsed {
                ServersConfigFile::Wrapped { servers } | ServersConfigFile::Flat(servers) => {
                    servers
                }
            };
            if map.is_empty() {
                return Err(format!(
                    "--servers-config '{}' defines zero upstream servers",
                    cfg_path.display()
                ));
            }
            for (sid, entry) in map {
                validate_server_id(&sid)
                    .map_err(|e| format!("invalid server_id '{sid}' in servers-config: {e}"))?;
                match (entry.command, entry.url) {
                    (Some(command), None) => {
                        let mut merged_allow = args.allow_env.clone();
                        merged_allow.extend(entry.allow_env);
                        let cfg = build_stdio_upstream_config(
                            &sid,
                            command,
                            entry.args,
                            entry.cwd,
                            &merged_allow,
                            entry.env,
                        );
                        let client =
                            Arc::new(UpstreamStdioClient::spawn(cfg).await.map_err(|e| {
                                format!("failed to spawn stdio server '{sid}': {e}")
                            })?);
                        stdio_watchers.push((sid.clone(), client.tools_changed_rx()));
                        upstreams.insert(sid, client);
                    }
                    (None, Some(url)) => {
                        let cfg = parse_http_upstream_url(&sid, &url, entry.bearer_token)?;
                        let client =
                            Arc::new(UpstreamHttpClient::connect(cfg).await.map_err(|e| {
                                format!("failed to connect HTTP server '{sid}': {e}")
                            })?);
                        upstreams.insert(sid, client);
                    }
                    _ => {
                        return Err(format!(
                            "servers-config entry '{sid}' must specify exactly one of 'command' or 'url'"
                        ));
                    }
                }
            }
        }
    }

    let is_stdio_downstream = args.http_listen.is_none();
    let monitor_cfg = ReferenceMonitorConfig {
        fail_closed_on_unpinned: lockfile.is_some(),
        lockfile,
        enforcement_mode: args.mode,
        transport_medium: if is_stdio_downstream {
            "mcp-stdio".to_owned()
        } else {
            "mcp-http".to_owned()
        },
        ..ReferenceMonitorConfig::default()
    };

    let proxy = Arc::new(
        ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams,
            lease_ledger,
            receipt_journal,
            Some(default_auth),
            monitor_cfg,
        )
        .map_err(|e| format!("failed to construct ReferenceMonitorProxy: {e}"))?,
    );

    let reports = proxy
        .reconcile_all()
        .await
        .map_err(|e| format!("initial upstream tool reconciliation failed: {e}"))?;
    let verified_total: usize = reports.iter().map(|r| r.verified.len()).sum();
    let quarantined_total: usize = reports.iter().map(|r| r.quarantined.len()).sum();

    let mut watcher_handles = Vec::with_capacity(stdio_watchers.len());
    for (sid, rx) in stdio_watchers {
        watcher_handles.push(proxy.spawn_tools_changed_watcher(sid, rx));
    }

    if let Some(listen_raw) = args.http_listen {
        let bind_addr: SocketAddr = listen_raw
            .parse()
            .map_err(|e| format!("invalid --http-listen '{listen_raw}': {e}"))?;
        let http_cfg = HttpServerConfig {
            bind_addr,
            security: HttpSecurityConfig {
                bearer_token: args.bearer_token,
                ..HttpSecurityConfig::default()
            },
            ..HttpServerConfig::default()
        };
        let listener = bind_mcp_http_listener(&http_cfg)
            .await
            .map_err(|e| format!("failed to bind HTTP listener '{bind_addr}': {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to read bound HTTP address: {e}"))?;

        println!("=== Daemon Mesh Reference Monitor Sidecar (HTTP) ===");
        println!("node:              {node_label}");
        println!("mode:              {:?}", args.mode);
        println!("listen_addr:       http://{local_addr}/mcp");
        println!("tools_verified:    {verified_total}");
        println!("tools_quarantined: {quarantined_total}");

        if let Some(ms) = args.duration_ms {
            tokio::select! {
                res = serve_mcp_http(listener, Arc::clone(&proxy), http_cfg) => {
                    res.map_err(|e| format!("MCP HTTP server error: {e}"))?;
                }
                _ = sleep(Duration::from_millis(ms)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        } else {
            tokio::select! {
                res = serve_mcp_http(listener, Arc::clone(&proxy), http_cfg) => {
                    res.map_err(|e| format!("MCP HTTP server error: {e}"))?;
                }
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    } else {
        // Strict stdio hygiene: ALL human diagnostics go strictly to stderr!
        eprintln!(
            "daemon-mesh guard wrap ready (node={node_label}, mode={:?}, verified={verified_total}, quarantined={quarantined_total})",
            args.mode
        );
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        if let Some(ms) = args.duration_ms {
            tokio::select! {
                res = proxy.serve_io(stdin, stdout) => {
                    res.map_err(|e| format!("MCP stdio monitor error: {e}"))?;
                }
                _ = sleep(Duration::from_millis(ms)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        } else {
            tokio::select! {
                res = proxy.serve_io(stdin, stdout) => {
                    res.map_err(|e| format!("MCP stdio monitor error: {e}"))?;
                }
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    }

    for handle in watcher_handles {
        handle.abort();
    }
    let _ = proxy.shutdown_all().await;
    drop(proxy);
    if let Ok(owned_node) = Arc::try_unwrap(node) {
        let _ = owned_node.shutdown().await;
    }
    Ok(())
}

fn escape_cedar_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn generate_starter_cedar_policy(
    server_id: &str,
    tools: &[ToolDescriptor],
) -> Result<String, String> {
    let mut sorted_tools: Vec<&ToolDescriptor> = tools.iter().collect();
    sorted_tools.sort_by(|a, b| a.name.cmp(&b.name));

    let escaped_server = escape_cedar_str(server_id);
    let mut src = String::from(
        "// Auto-generated DaemonApp Cedar 4.15 starter policy pinning discovered MCP interfaces.\n",
    );

    for (idx, desc) in sorted_tools.iter().enumerate() {
        let cid_hex = desc
            .canonical_cid()
            .map_err(|e| format!("failed to compute canonical CID for '{}': {e}", desc.name))?
            .to_hex();
        let escaped_tool = escape_cedar_str(&desc.name);
        let safe_id: String = desc
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        src.push_str(&format!(
            "\n@id(\"pin-{idx}-{safe_id}\")\npermit (\n  principal is DaemonApp::Agent,\n  action == DaemonApp::Action::\"Invoke\",\n  resource is DaemonApp::Tool\n)\nwhen {{\n  context.serverId == \"{escaped_server}\" &&\n  context.toolName == \"{escaped_tool}\" &&\n  context.interfaceCid == \"{cid_hex}\"\n}};\n"
        ));
    }

    src.push_str(
        "\n@id(\"forbid-tainted-open-world-confinement\")\nforbid (\n  principal is DaemonApp::Agent,\n  action == DaemonApp::Action::\"Invoke\",\n  resource is DaemonApp::Tool\n)\nwhen {\n  context.sessionTainted && context.openWorldHint\n};\n",
    );

    AppCedarEngine::check_schema_valid(&src)
        .map_err(|e| format!("generated starter Cedar policy failed schema validation: {e}"))?;
    Ok(src)
}

/// `daemon-mesh guard pin [OPTIONS] (-- <cmd> [args...] | --upstream-http <url>)`
pub async fn cmd_guard_pin(args: GuardPinArgs) -> Result<(), String> {
    validate_server_id(&args.server_id)
        .map_err(|e| format!("invalid --server-id '{}': {e}", args.server_id))?;

    let backend: Arc<dyn UpstreamBackend> = match args.upstream {
        GuardUpstreamSource::Stdio {
            command,
            args: cmd_args,
        } => {
            let cfg = build_stdio_upstream_config(
                &args.server_id,
                command,
                cmd_args,
                None,
                &args.allow_env,
                BTreeMap::new(),
            );
            Arc::new(
                UpstreamStdioClient::spawn(cfg)
                    .await
                    .map_err(|e| format!("failed to spawn stdio upstream for pin: {e}"))?,
            )
        }
        GuardUpstreamSource::Http { url } => {
            let cfg = parse_http_upstream_url(&args.server_id, &url, args.bearer_token)?;
            Arc::new(
                UpstreamHttpClient::connect(cfg)
                    .await
                    .map_err(|e| format!("failed to connect HTTP upstream '{url}' for pin: {e}"))?,
            )
        }
        GuardUpstreamSource::ServersConfig(_) => {
            return Err("`guard pin` accepts `-- <cmd>` or `--upstream-http <url>`".to_owned());
        }
    };

    let tools = backend
        .list_tools()
        .await
        .map_err(|e| format!("upstream tools/list failed: {e}"))?;
    let _ = backend.shutdown().await;

    let limits = SchemaLimits::default();
    for desc in &tools {
        desc.validate()
            .map_err(|e| format!("invalid tool descriptor '{}': {e}", desc.name))?;
        validate_json_schema_definition(&desc.input_schema, limits)
            .map_err(|e| format!("invalid inputSchema for tool '{}': {e}", desc.name))?;
        if let Some(ref out_schema) = desc.output_schema {
            validate_json_schema_definition(out_schema, limits)
                .map_err(|e| format!("invalid outputSchema for tool '{}': {e}", desc.name))?;
        }
    }

    let lockfile = McpLockfile::from_discovered(&args.server_id, &tools)
        .map_err(|e| format!("failed to build McpLockfile: {e}"))?;
    lockfile.save_to_path(&args.lock_path).map_err(|e| {
        format!(
            "failed to save lockfile '{}': {e}",
            args.lock_path.display()
        )
    })?;

    if let Some(ref policy_path) = args.policy_out {
        let cedar_src = generate_starter_cedar_policy(&args.server_id, &tools)?;
        if let Some(parent) = policy_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create policy output directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
        fs::write(policy_path, cedar_src).map_err(|e| {
            format!(
                "failed to write --policy-out '{}': {e}",
                policy_path.display()
            )
        })?;
    }

    println!("=== Daemon Mesh MCP Interface Pin Complete ===");
    println!("server_id:     {}", args.server_id);
    println!("pinned_tools:  {}", tools.len());
    println!("lockfile:      {}", args.lock_path.display());
    if let Some(ref policy_path) = args.policy_out {
        println!("policy_out:    {}", policy_path.display());
    }
    Ok(())
}

/// `daemon-mesh guard init --client <claude-desktop|cursor|claude-code|vscode|zed> --name <server-name> ... -- <cmd> [args...]`
pub fn cmd_guard_init(args: GuardInitArgs) -> Result<(), String> {
    validate_server_id(&args.name).map_err(|e| format!("invalid --name '{}': {e}", args.name))?;
    if args.command.trim().is_empty() {
        return Err("command after `--` must not be empty".to_owned());
    }

    let raw_exe = std::env::current_exe()
        .map_err(|e| format!("failed to resolve current executable path: {e}"))?;
    let abs_exe = fs::canonicalize(&raw_exe).unwrap_or(raw_exe);
    let exe_str = abs_exe.to_string_lossy().into_owned();

    let mut wrap_args = vec![
        "guard".to_owned(),
        "wrap".to_owned(),
        "--server-id".to_owned(),
        args.name.clone(),
    ];
    if let Some(ref lock) = args.lock_path {
        wrap_args.push("--lock".to_owned());
        wrap_args.push(lock.to_string_lossy().into_owned());
    }
    if let Some(ref policy) = args.app_policy {
        wrap_args.push("--app-policy".to_owned());
        wrap_args.push(policy.to_string_lossy().into_owned());
    }
    if let Some(mode) = args.mode {
        wrap_args.push("--mode".to_owned());
        wrap_args.push(match mode {
            EnforcementMode::Enforce => "enforce".to_owned(),
            EnforcementMode::Audit => "audit".to_owned(),
        });
    }
    for var in &args.allow_env {
        wrap_args.push("--allow-env".to_owned());
        wrap_args.push(var.clone());
    }
    wrap_args.push("--".to_owned());
    wrap_args.push(args.command);
    wrap_args.extend(args.command_args);

    let config_json = match args.client {
        GuardInitClient::ClaudeDesktop | GuardInitClient::Cursor | GuardInitClient::ClaudeCode => {
            json!({
                "mcpServers": {
                    args.name: {
                        "command": exe_str,
                        "args": wrap_args
                    }
                }
            })
        }
        GuardInitClient::VsCode => json!({
            "servers": {
                args.name: {
                    "type": "stdio",
                    "command": exe_str,
                    "args": wrap_args
                }
            }
        }),
        GuardInitClient::Zed => json!({
            "context_servers": {
                args.name: {
                    "command": exe_str,
                    "args": wrap_args,
                    "env": {}
                }
            }
        }),
    };

    let formatted = serde_json::to_string_pretty(&config_json)
        .map_err(|e| format!("failed to serialize host configuration JSON: {e}"))?;
    println!("{formatted}");
    Ok(())
}

/// `daemon-mesh guard verify-log --receipt-log <path>`
pub fn cmd_guard_verify_log(args: GuardVerifyLogArgs) -> Result<(), String> {
    if !args.receipt_log.is_file() {
        return Err(format!(
            "receipt journal file not found: '{}'",
            args.receipt_log.display()
        ));
    }
    let report = CausalReceiptJournal::verify_file(&args.receipt_log)
        .map_err(|e| format!("receipt journal verification failed: {e}"))?;

    println!("=== Daemon Mesh Causal Receipt Journal Verification ===");
    println!("receipt_log:               {}", args.receipt_log.display());
    println!("entries:                   {}", report.entry_count);
    println!("tip_seq:                   {}", report.tip_seq);
    println!(
        "tip_chain_hash:            {}",
        hex_encode(&report.tip_chain_hash)
    );
    println!("torn_tail_bytes_truncated: {}", report.torn_tail_bytes);
    println!("status:                    VERIFIED");
    Ok(())
}

/// Options for `daemon-mesh oracle`.
pub struct OracleArgs {
    pub mesh_dir: PathBuf,
    pub feed: String,
    pub round: u64,
    pub quorum: usize,
    pub values: Vec<i64>,
    pub max_dispersion: u64,
}

struct OracleRoundRequest<'a> {
    mesh_dir: &'a Path,
    ceremony: &'a MeshCeremonyConfig,
    manifest: &'a VerifiedTrustManifest,
    feed_id: &'a str,
    round: u64,
    values: &'a [i64],
    policy: &'a OracleQuorumPolicy,
    clock: Arc<dyn Clock>,
}

struct OracleRoundResult {
    report: OracleQuorumReport,
    cbor_bytes: usize,
    connects: u64,
    reuses: u64,
    outliers_filtered: usize,
}

async fn run_oracle_consensus_round(
    req: OracleRoundRequest<'_>,
) -> Result<OracleRoundResult, String> {
    if req.values.len() > req.ceremony.peers.len() {
        return Err(format!(
            "requested {} oracle values but mesh only enrolled {} peers (re-enroll with `--peers {}`)",
            req.values.len(),
            req.ceremony.peers.len(),
            req.values.len()
        ));
    }
    let lookup = MemoryLookup::new();
    let mut routers = Vec::with_capacity(req.values.len());
    let mut peer_addrs = Vec::with_capacity(req.values.len());

    for (idx, &val) in req.values.iter().enumerate() {
        let peer = &req.ceremony.peers[idx];
        let cfg = load_node_config(req.mesh_dir, &peer.name)?;
        let seed = hex_decode_32(&cfg.seed_hex)?;
        let kp = DaemonKeypair::from_seed(cfg.did, seed);

        let bound = bind_offline_endpoint(
            SecretKey::from_bytes(&seed),
            TransportMode::loopback_with(lookup.clone()),
            None,
        )
        .await
        .map_err(|e| format!("failed to bind oracle peer '{}': {e}", peer.name))?;
        let addr = bound.endpoint.addr();
        lookup.add_endpoint_info(addr.clone());

        let mut provider = StaticObservationProvider::new();
        provider.insert(req.feed_id, ObservationValue::ScaledInt(val));
        let handler = OracleHandler::new(kp, Arc::clone(&req.clock), Arc::new(provider));
        let router = Router::builder(bound.endpoint)
            .accept(DAEMON_ORACLE_ALPN, handler)
            .spawn();
        routers.push(router);
        peer_addrs.push(addr);
    }

    let client_seed = derive_seed(
        req.ceremony.seed,
        &format!("oracle-client:{}:{}", req.feed_id, req.round),
    );
    let client_bound = bind_offline_endpoint(
        SecretKey::from_bytes(&client_seed),
        TransportMode::loopback_with(lookup.clone()),
        None,
    )
    .await
    .map_err(|e| format!("failed to bind oracle client endpoint: {e}"))?;
    lookup.add_endpoint_info(client_bound.endpoint.addr());
    let client_router = Router::builder(client_bound.endpoint).spawn();

    let registry = req.manifest.build_key_registry();
    let (_, genesis_epoch) = build_genesis_epoch(req.ceremony.seed, req.ceremony.genesis_timestamp);
    let state = build_initial_state(genesis_epoch, req.clock.now_unix_secs());
    let pool = QuicConnectionPool::new();

    let outcome = collect_oracle_quorum_with_clock(
        client_router.endpoint(),
        &pool,
        &peer_addrs,
        req.feed_id,
        req.round,
        Duration::from_secs(5),
        &registry,
        &state,
        req.clock.as_ref(),
        req.policy,
    )
    .await
    .map_err(|e| format!("collect_oracle_quorum_with_clock failed: {e}"))?;

    let connects = pool.connect_count();
    let reuses = pool.reuse_count();
    pool.close_all(0, b"oracle-done");
    let _ = client_router.shutdown().await;
    for r in routers {
        let _ = r.shutdown().await;
    }

    let report = outcome
        .report
        .ok_or_else(|| format!("oracle quorum not reached for feed '{}'", req.feed_id))?;
    let verified_at = req.clock.now_unix_secs();
    report
        .verify(&registry, &state, verified_at, req.policy)
        .map_err(|e| format!("OracleQuorumReport verification failed: {e}"))?;
    let cbor_bytes = report
        .encode_dag_cbor()
        .map_err(|e| format!("OracleQuorumReport CBOR encode failed: {e}"))?
        .len();
    let outliers_filtered = req.values.len().saturating_sub(report.signer_dids.len());

    Ok(OracleRoundResult {
        report,
        cbor_bytes,
        connects,
        reuses,
        outliers_filtered,
    })
}

/// `daemon-mesh oracle --mesh-dir <dir> --feed <id> [--round <u64>] [--quorum <k>] [--values <v1,v2,v3>] [--max-dispersion <u64>]`
pub async fn cmd_oracle(args: OracleArgs) -> Result<(), String> {
    let manifest = load_verified_manifest(&args.mesh_dir)?;
    let ceremony = load_ceremony(&args.mesh_dir)?;
    let policy = OracleQuorumPolicy {
        quorum_k: args.quorum,
        max_age_sec: 60,
        max_dispersion: args.max_dispersion,
    };

    let res = Box::pin(run_oracle_consensus_round(OracleRoundRequest {
        mesh_dir: &args.mesh_dir,
        ceremony: &ceremony,
        manifest: &manifest,
        feed_id: &args.feed,
        round: args.round,
        values: &args.values,
        policy: &policy,
        clock: system_clock(),
    }))
    .await?;

    println!("=== Daemon Mesh Oracle Consensus (DAEMON_ORACLE_ALPN) ===");
    println!("feed_id:           {}", res.report.feed_id);
    println!("round:             {}", res.report.round);
    println!("input_values:      {:?}", args.values);
    println!(
        "quorum_policy:     k={} max_dispersion={}",
        policy.quorum_k, policy.max_dispersion
    );
    println!(
        "consensus_value:   {}",
        res.report.scaled_int_value().map_or_else(
            || format!("{:?}", res.report.consensus_value),
            |v| v.to_string()
        )
    );
    println!("signer_dids:       {:?}", res.report.signer_dids);
    println!("outliers_filtered: {}", res.outliers_filtered);
    println!("report_cbor_bytes: {} B", res.cbor_bytes);
    println!(
        "pool_stats:        connects={} reuses={}",
        res.connects, res.reuses
    );
    println!("verified:          true");
    Ok(())
}

/// Options for `daemon-mesh radio`.
pub struct RadioArgs {
    pub mesh_dir: PathBuf,
    pub node: String,
    pub profile: String,
    pub bind: String,
    pub peer: Option<String>,
    pub duration_ms: Option<u64>,
}

fn parse_radio_profile(raw: &str) -> Result<RadioMtuProfile, String> {
    match raw.to_ascii_lowercase().as_str() {
        "lora237" | "meshtastic" | "meshtastic-lora-237" => Ok(RadioMtuProfile::MeshtasticLoRa237),
        "reticulum500" | "reticulum" | "reticulum-500" => Ok(RadioMtuProfile::Reticulum500),
        "ble640" | "ble" | "ble-l2cap-640" => Ok(RadioMtuProfile::BleL2cap640),
        other => Err(format!(
            "invalid --profile '{other}' (expected lora237, reticulum500, or ble640)"
        )),
    }
}

/// `daemon-mesh radio --mesh-dir <dir> --node <name> [--profile lora237|reticulum500|ble640] [--bind <addr>] [--peer <addr>] [--duration-ms <ms>]`
pub async fn cmd_radio(args: RadioArgs) -> Result<(), String> {
    let profile = parse_radio_profile(&args.profile)?;
    let bind_addr = SocketAddr::from_str(&args.bind)
        .map_err(|e| format!("invalid --bind address '{}': {e}", args.bind))?;
    let manifest = load_verified_manifest(&args.mesh_dir)?;
    let ceremony = load_ceremony(&args.mesh_dir)?;
    let rx_cfg = load_node_config(&args.mesh_dir, &args.node)?;

    let rx_node = Arc::new(
        Box::pin(spawn_daemon_node(
            &rx_cfg,
            &ceremony,
            manifest.clone(),
            SpawnOptions {
                mdns: false,
                lookup: MemoryLookup::new(),
                uwb_cm: None,
                durable_dir: None,
                signer_backend: None,
                gossip_bootstrap: vec![],
                clock: system_clock(),
            },
        ))
        .await?,
    );
    let rx_link = UdpRadioLink::bind(bind_addr, profile)
        .await
        .map_err(|e| format!("failed to bind UDP radio link '{bind_addr}': {e}"))?;
    let local_addr = rx_link
        .local_addr()
        .map_err(|e| format!("failed to query UDP radio local_addr: {e}"))?;
    let rx_bridge = RadioMeshBridge::new(Arc::clone(&rx_node), profile);

    println!("=== Daemon Mesh Off-Grid Packet Radio Bridge ===");
    println!("node:             {} (did={})", rx_cfg.name, rx_cfg.did);
    println!(
        "profile:          {} (mtu={} B, max_frag_payload={} B)",
        profile.as_str(),
        profile.max_packet_bytes(),
        profile.max_fragment_payload_bytes()
    );
    println!("bind_addr:        {local_addr}");

    if args.peer.is_none() && args.duration_ms.is_some() {
        // Loopback off-grid self-test: deliver a 256 B RatchetStrict revocation over KISS UDP
        // from a second enrolled peer with zero QUIC!
        let tx_peer = ceremony
            .peers
            .iter()
            .find(|p| p.name != rx_cfg.name)
            .ok_or_else(|| {
                "mesh requires at least 2 enrolled peers for radio self-test".to_owned()
            })?;
        let tx_cfg = load_node_config(&args.mesh_dir, &tx_peer.name)?;
        let tx_node = Arc::new(
            Box::pin(spawn_daemon_node(
                &tx_cfg,
                &ceremony,
                manifest,
                SpawnOptions {
                    mdns: false,
                    lookup: MemoryLookup::new(),
                    uwb_cm: None,
                    durable_dir: None,
                    signer_backend: None,
                    gossip_bootstrap: vec![],
                    clock: system_clock(),
                },
            ))
            .await?,
        );
        let tx_link = UdpRadioLink::bind_loopback(profile)
            .await
            .map_err(|e| format!("failed to bind loopback tx radio link: {e}"))?;
        let tx_bridge = RadioMeshBridge::new(Arc::clone(&tx_node), profile);

        let target_cid = blake3_cid(b"daemon-mesh-cli/radio-self-test", b"revoked-capability");
        let rev = SignedRevocation::sign(
            tx_node.keypair(),
            RevocationBody {
                target_cid: Some(target_cid),
                target_did: None,
                issuer: tx_node.did(),
                timestamp: now_unix_secs(),
            },
        )
        .map_err(|e| format!("failed to sign radio revocation: {e}"))?;
        let envelope = tx_node
            .gossip()
            .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev))
            .map_err(|e| format!("failed to seal RatchetStrict envelope: {e}"))?;
        let env_len = envelope.to_bytes().len();

        let frags_sent = tx_bridge
            .send_gossip_256(&tx_link, local_addr, &envelope)
            .await
            .map_err(|e| format!("radio send_gossip_256 failed: {e}"))?;

        let mut applied = false;
        let deadline = Duration::from_millis(args.duration_ms.unwrap_or(2_000).max(500));
        for _ in 0..frags_sent {
            let res = timeout(deadline, rx_bridge.recv_and_ingest_one(&rx_link, None))
                .await
                .map_err(|_| "timed out waiting for radio fragment".to_owned())?
                .map_err(|e| format!("radio recv_and_ingest_one failed: {e}"))?;
            if let Some((RadioBridgeOutcome::GossipApplied(_), _)) = res {
                applied = true;
            }
        }
        if !applied || !rx_node.revoked_full_cids_snapshot().contains(&target_cid) {
            return Err(
                "off-grid radio revocation was not applied to target DaemonNode".to_owned(),
            );
        }

        let tx_stats = tx_link.stats();
        let rx_stats = rx_link.stats();
        println!("mode:             loopback self-test (zero QUIC)");
        println!("sender_node:      {} (did={})", tx_cfg.name, tx_cfg.did);
        println!("envelope_bytes:   {env_len} B (RatchetStrict)");
        println!(
            "kiss_telemetry:   tx_frames={} rx_frames={} dropped_crc={} deduped={}",
            tx_stats.tx_frames, rx_stats.rx_frames, rx_stats.dropped_crc, rx_stats.deduped_messages
        );
        println!(
            "revocation_cid:   {} (applied=true)",
            hex_encode(target_cid.as_bytes())
        );

        drop(tx_bridge);
        if let Ok(n) = Arc::try_unwrap(tx_node) {
            let _ = n.shutdown().await;
        }
    } else {
        println!(
            "mode:             bridge listen (peer={})",
            args.peer.as_deref().unwrap_or("any")
        );
        let listen_loop = async {
            loop {
                match rx_bridge.recv_and_ingest_one(&rx_link, None).await {
                    Ok(Some((outcome, src))) => {
                        println!("  radio rx from {src}: {outcome:?}");
                    }
                    Ok(None) => {}
                    Err(err) => {
                        eprintln!("  radio rx error: {err}");
                    }
                }
            }
        };
        if let Some(ms) = args.duration_ms {
            tokio::select! {
                _ = listen_loop => {}
                _ = sleep(Duration::from_millis(ms)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        } else {
            tokio::select! {
                _ = listen_loop => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        let rx_stats = rx_link.stats();
        println!(
            "kiss_telemetry:   tx_frames={} rx_frames={} dropped_crc={} deduped={}",
            rx_stats.tx_frames, rx_stats.rx_frames, rx_stats.dropped_crc, rx_stats.deduped_messages
        );
    }

    drop(rx_bridge);
    if let Ok(n) = Arc::try_unwrap(rx_node) {
        let _ = n.shutdown().await;
    }
    println!("radio '{}' stopped cleanly.", rx_cfg.name);
    Ok(())
}

/// `daemon-mesh demo [--mesh-dir <dir>]`
///
/// Self-contained 1-command local showcase running all 8 security, durability,
/// oracle consensus, off-grid packet-radio, and MCP guardrail stages live.
pub async fn cmd_demo(explicit_mesh_dir: Option<PathBuf>) -> Result<(), String> {
    let demo_start = Instant::now();
    let (mesh_dir, cleanup_temp) = match explicit_mesh_dir {
        Some(dir) => (dir, false),
        None => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos());
            let dir = std::env::temp_dir()
                .join(format!("daemon-mesh-demo-{}-{nanos}", std::process::id()));
            (dir, true)
        }
    };

    let result = Box::pin(run_demo_stages(&mesh_dir, demo_start)).await;
    if cleanup_temp {
        let _ = fs::remove_dir_all(&mesh_dir);
    }
    result
}

const DEMO_NOW: u64 = 1_750_000_000;
const DEMO_SEED: u64 = 2026;

struct DemoCoreContext {
    manifest: VerifiedTrustManifest,
    ceremony: MeshCeremonyConfig,
    hub_cfg: NodeBootstrapConfig,
    phone_cfg: NodeBootstrapConfig,
    watch_cfg: NodeBootstrapConfig,
    epoch_cid: Cid,
    clock: Arc<VirtualClock>,
}

async fn run_demo_stages(mesh_dir: &Path, demo_start: Instant) -> Result<(), String> {
    println!("==================================================================");
    println!("  Daemon Mesh Live 8-Stage Full-Suite Showcase (Zero Cloud Relays)");
    println!("==================================================================");

    let ctx = Box::pin(demo_stages_1_to_5(mesh_dir)).await?;
    let (oracle_report, oracle_policy) = Box::pin(demo_stage_6_oracle(mesh_dir, &ctx)).await?;
    Box::pin(demo_stage_7_radio(&ctx)).await?;
    Box::pin(demo_stage_8_guard(&ctx, &oracle_report, oracle_policy)).await?;

    println!("\n==================================================================");
    println!(
        "  ALL 8 STAGES PASSED in {:.2}s (zero cloud relays, RatchetStrict)",
        demo_start.elapsed().as_secs_f64()
    );
    println!("==================================================================");
    Ok(())
}

async fn demo_stages_1_to_5(mesh_dir: &Path) -> Result<DemoCoreContext, String> {
    const UWB_DISTANCE_CM: u32 = 35;
    let clock = Arc::new(VirtualClock::new(DEMO_NOW));

    // -----------------------------------------------------------------------
    // Stage 1: Enroll 3 daemons (hub, phone, watch) + guardians in RatchetStrict
    //          with rollback-sealed durable store on hub.
    // -----------------------------------------------------------------------
    println!("\n[Stage 1/8] Enrolling 3 daemons (hub, phone, watch) + mixed guardians...");
    let enrolled = run_enrollment_ceremony(mesh_dir, 3, DEMO_SEED, DEMO_NOW - 10)?;
    let manifest = enrolled.manifest;
    let ceremony = enrolled.ceremony;
    let hub_cfg = load_node_config(mesh_dir, "hub")?;
    let phone_cfg = load_node_config(mesh_dir, "phone")?;
    let watch_cfg = load_node_config(mesh_dir, "watch")?;

    let hub_seed = hex_decode_32(&hub_cfg.seed_hex)?;
    let phone_seed = hex_decode_32(&phone_cfg.seed_hex)?;

    let hub_data_dir = mesh_dir.join("data_hub");
    let _ = fs::remove_dir_all(&hub_data_dir);
    fs::create_dir_all(&hub_data_dir)
        .map_err(|e| format!("failed to create hub durable dir: {e}"))?;

    let hub_hsm = build_hardware_enclave_signer(hub_cfg.did, hub_seed, ceremony.seed, false)?;
    let phone_hsm = build_hardware_enclave_signer(phone_cfg.did, phone_seed, ceremony.seed, true)?;

    let lookup = MemoryLookup::new();
    let hub = spawn_daemon_node(
        &hub_cfg,
        &ceremony,
        manifest.clone(),
        SpawnOptions {
            mdns: false,
            lookup: lookup.clone(),
            uwb_cm: None,
            durable_dir: Some(hub_data_dir.clone()),
            signer_backend: Some(hub_hsm.clone() as Arc<dyn SignerBackend>),
            gossip_bootstrap: vec![],
            clock: clock.clone(),
        },
    )
    .await?;
    lookup.add_endpoint_info(hub.endpoint_addr());

    let phone = spawn_daemon_node(
        &phone_cfg,
        &ceremony,
        manifest.clone(),
        SpawnOptions {
            mdns: false,
            lookup: lookup.clone(),
            uwb_cm: None,
            durable_dir: None,
            signer_backend: None,
            gossip_bootstrap: vec![hub.endpoint_id()],
            clock: clock.clone(),
        },
    )
    .await?;
    lookup.add_endpoint_info(phone.endpoint_addr());

    let watch = spawn_daemon_node(
        &watch_cfg,
        &ceremony,
        manifest.clone(),
        SpawnOptions {
            mdns: false,
            lookup: lookup.clone(),
            uwb_cm: Some(UWB_DISTANCE_CM),
            durable_dir: None,
            signer_backend: None,
            gossip_bootstrap: vec![hub.endpoint_id()],
            clock: clock.clone(),
        },
    )
    .await?;
    lookup.add_endpoint_info(watch.endpoint_addr());

    wait_for_neighbor_up(&hub, Duration::from_secs(5)).await?;
    wait_for_neighbor_up(&phone, Duration::from_secs(5)).await?;
    wait_for_neighbor_up(&watch, Duration::from_secs(5)).await?;

    let hub_ring = hub.gossip_key_ring_snapshot();
    if hub_ring.has_static_key() {
        return Err("RatchetStrict must not retain static gossip key in RAM".to_owned());
    }
    println!(
        "  enrolled: hub={} phone={} watch={} | guardians=4 (2 Human + 2 Device)",
        hub.endpoint_id().fmt_short(),
        phone.endpoint_id().fmt_short(),
        watch.endpoint_id().fmt_short()
    );
    println!(
        "  gossip_key_mode={:?} static_key_in_ram={} durable_dir={}",
        hub.gossip_key_mode(),
        hub_ring.has_static_key(),
        hub_data_dir.display()
    );

    // -----------------------------------------------------------------------
    // Stage 2: Live 640 B Tier::High capability with UWB witness (35 cm) +
    //          MockHardwareEnclaveSigner presence latch -> Permit.
    // -----------------------------------------------------------------------
    println!(
        "\n[Stage 2/8] Live 640 B Tier::High invocation (UWB 35 cm witness + HSM presence)..."
    );
    let (epoch_cid, _) = build_genesis_epoch(ceremony.seed, ceremony.genesis_timestamp);
    let kp_root_e0 = DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_e0_hex)?);
    let scope = vec![ScopeEntry {
        action: 7,
        resource_mask: 0xFF,
    }];
    let delegation_e0 = SignedDelegation::sign(
        &kp_root_e0,
        DelegationBody {
            issuer: ROOT_DID,
            audience: phone_cfg.did,
            scope: scope.clone(),
            not_before: DEMO_NOW - 60,
            expiry: DEMO_NOW + 3_600,
            parent_cid: None,
        },
    )
    .map_err(|e| format!("sign delegation_e0 failed: {e}"))?;

    // Collect live UWB proximity witness receipt over DAEMON_WITNESS_ALPN from watch.
    let witness_start = Instant::now();
    let (wit_resp, _) = phone
        .request_witness_receipt(
            watch.endpoint_addr(),
            WitnessChallenge::new(phone_cfg.did, [0x42u8; 16], epoch_cid, DEMO_NOW - 1),
        )
        .await
        .map_err(|e| format!("live witness request failed: {e}"))?;
    let witness_rtt = witness_start.elapsed();
    let witness_receipt = match wit_resp {
        WitnessResponse::Receipt { receipt, .. } => receipt,
        other => return Err(format!("expected witness receipt, got {other:?}")),
    };
    if witness_receipt.body.distance_cm != u64::from(UWB_DISTANCE_CM) {
        return Err(format!(
            "unexpected UWB distance {} cm (expected {UWB_DISTANCE_CM} cm)",
            witness_receipt.body.distance_cm
        ));
    }

    // Exercise MockHardwareEnclaveSigner fail-closed presence latch.
    let meta_high_1 = InvokeMeta::new(1001, 1, Tier::High);
    let challenge_cid_1 = compute_intent_challenge_cid(
        meta_high_1.request_id,
        meta_high_1.target_resource_id,
        phone_cfg.did,
        meta_high_1.tier,
        &scope,
        Some(epoch_cid),
    )
    .map_err(|e| format!("challenge cid 1 failed: {e}"))?;
    let presence_body_1 = UserPresenceBody {
        authenticator: phone_cfg.did,
        subject: phone_cfg.did,
        challenge_cid: challenge_cid_1,
        attested_at: DEMO_NOW - 1,
        user_verified: true,
    };
    match SignedUserPresenceAttestation::sign_with_backend(phone_hsm.as_ref(), presence_body_1) {
        Err(CryptoError::UserPresenceRequired(_)) => {}
        other => {
            return Err(format!(
                "expected UserPresenceRequired when latch unset, got {other:?}"
            ));
        }
    }
    phone_hsm.authorize_user_presence(true);
    let presence_1 =
        SignedUserPresenceAttestation::sign_with_backend(phone_hsm.as_ref(), presence_body_1)
            .map_err(|e| format!("HSM presence sign failed: {e}"))?;
    phone_hsm.authorize_user_presence(false);

    let bundle_1 = CapabilityBundle {
        chain: vec![delegation_e0.clone()],
        witnesses: vec![witness_receipt.clone()],
        history_merkle_root: Some(epoch_cid),
        presence: Some(presence_1),
    };
    let registry_e0 = manifest.build_key_registry();
    let warm_1 = build_warm_cache_artifacts(&bundle_1, &registry_e0)
        .map_err(|e| format!("build warm artifacts failed: {e}"))?;
    let compact_1 = CompactCborBundle::from_capability_bundle(
        &bundle_1,
        warm_1.issuer_card_cid,
        warm_1.witness_set_cid,
    );

    let out_1 = phone
        .invoke_warm(hub.endpoint_addr(), meta_high_1, &compact_1, &warm_1.blobs)
        .await
        .map_err(|e| format!("Stage 2 invoke_warm failed: {e}"))?;
    if out_1.initial_wire_bytes != CELL_WARM_BYTES {
        return Err(format!(
            "expected {CELL_WARM_BYTES} B warm wire cell, got {} B",
            out_1.initial_wire_bytes
        ));
    }
    if out_1.receipt.decision != DecisionKind::Permit {
        return Err(format!(
            "Stage 2 expected Permit, got {:?} ({:?})",
            out_1.receipt.decision, out_1.receipt.deny_reason
        ));
    }
    println!(
        "  witness:  watch (did={}) distance={} cm rtt={:.2} ms",
        witness_receipt.body.witness,
        witness_receipt.body.distance_cm,
        witness_rtt.as_secs_f64() * 1_000.0
    );
    println!(
        "  presence: MockHardwareEnclaveSigner (unlatched=UserPresenceRequired -> latched=signed, counter={})",
        phone_hsm.sign_counter()
    );
    println!(
        "  invoke:   wire={} B hydrated_cids={} -> Decision={:?}",
        out_1.initial_wire_bytes,
        out_1.hydrated_cids.len(),
        out_1.receipt.decision
    );

    // -----------------------------------------------------------------------
    // Stage 3: 256 B forward-secret Sender-Key ratcheted revocation -> Deny(Revoked)
    // -----------------------------------------------------------------------
    println!("\n[Stage 3/8] Broadcasting 256 B forward-secret Sender-Key ratcheted revocation...");
    let mut hub_ver_rx = hub.gossip().subscribe_state_version();
    let revocation = SignedRevocation::sign(
        watch.keypair(),
        RevocationBody {
            target_cid: Some(delegation_e0.cid),
            target_did: None,
            issuer: watch.did(),
            timestamp: DEMO_NOW,
        },
    )
    .map_err(|e| format!("sign revocation failed: {e}"))?;
    let rev_env = watch
        .broadcast_ratcheted_revocation(revocation)
        .await
        .map_err(|e| format!("broadcast_ratcheted_revocation failed: {e}"))?;
    let rev_wire = rev_env.to_bytes();
    if rev_wire.len() != BLINDED_GOSSIP_WIRE_BYTES {
        return Err(format!(
            "expected {BLINDED_GOSSIP_WIRE_BYTES} B gossip envelope, got {} B",
            rev_wire.len()
        ));
    }

    timeout(Duration::from_secs(4), async {
        loop {
            if hub
                .revoked_full_cids_snapshot()
                .contains(&delegation_e0.cid)
                && hub.gossip_key_ring_snapshot().recv_floor_for(watch.did()) == Some(1)
            {
                break;
            }
            if hub_ver_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for hub to ingest ratcheted revocation".to_owned())?;

    let meta_high_2 = InvokeMeta::new(1002, 1, Tier::High);
    let challenge_cid_2 = compute_intent_challenge_cid(
        meta_high_2.request_id,
        meta_high_2.target_resource_id,
        phone_cfg.did,
        meta_high_2.tier,
        &scope,
        Some(epoch_cid),
    )
    .map_err(|e| format!("challenge cid 2 failed: {e}"))?;
    phone_hsm.authorize_user_presence(true);
    let presence_2 = SignedUserPresenceAttestation::sign_with_backend(
        phone_hsm.as_ref(),
        UserPresenceBody {
            authenticator: phone_cfg.did,
            subject: phone_cfg.did,
            challenge_cid: challenge_cid_2,
            attested_at: DEMO_NOW,
            user_verified: true,
        },
    )
    .map_err(|e| format!("HSM presence 2 sign failed: {e}"))?;
    phone_hsm.authorize_user_presence(false);

    let bundle_2 = CapabilityBundle {
        chain: vec![delegation_e0.clone()],
        witnesses: vec![witness_receipt.clone()],
        history_merkle_root: Some(epoch_cid),
        presence: Some(presence_2),
    };
    let compact_2 = CompactCborBundle::from_capability_bundle(
        &bundle_2,
        warm_1.issuer_card_cid,
        warm_1.witness_set_cid,
    );
    let out_2 = phone
        .invoke_warm(hub.endpoint_addr(), meta_high_2, &compact_2, &warm_1.blobs)
        .await
        .map_err(|e| format!("Stage 3 invoke_warm failed: {e}"))?;
    if out_2.receipt.decision != DecisionKind::Deny
        || out_2.receipt.deny_reason != Some(DenyReason::RevokedCid)
    {
        return Err(format!(
            "Stage 3 expected Deny(Revoked), got {:?} ({:?})",
            out_2.receipt.decision, out_2.receipt.deny_reason
        ));
    }
    println!(
        "  gossip:   envelope={} B sender=watch (did={}) recv_floor=1 revoked_cid={}",
        rev_wire.len(),
        watch.did(),
        hex_encode(delegation_e0.cid.as_bytes())
    );
    println!(
        "  reinvoke: wire={} B -> Decision={:?}({:?})",
        out_2.initial_wire_bytes,
        out_2.receipt.decision,
        out_2.receipt.deny_reason.unwrap_or(DenyReason::RevokedCid)
    );

    // -----------------------------------------------------------------------
    // Stage 4: Reboot hub from rollback-sealed durable store with torn-tail check
    // -----------------------------------------------------------------------
    println!("\n[Stage 4/8] Sealing hub checkpoint, injecting torn tail, and rebooting hub...");
    let seal_1 = hub
        .checkpoint_durable_state()
        .map_err(|e| format!("checkpoint_durable_state failed: {e}"))?
        .ok_or_else(|| "expected hardware-signed RollbackSeal".to_owned())?;
    hub.shutdown()
        .await
        .map_err(|e| format!("hub shutdown failed: {e}"))?;

    // Inject a synthetic partial-write torn tail at end of journal.cbor.
    let torn_tail = b"\x00\x00\x00\x55simulated-power-loss-tail";
    {
        let mut jf = OpenOptions::new()
            .append(true)
            .open(hub_data_dir.join(JOURNAL_FILENAME))
            .map_err(|e| format!("open journal for torn tail failed: {e}"))?;
        jf.write_all(torn_tail)
            .map_err(|e| format!("write torn tail failed: {e}"))?;
        jf.sync_data()
            .map_err(|e| format!("sync torn tail failed: {e}"))?;
    }

    let hub_rebooted = spawn_daemon_node(
        &hub_cfg,
        &ceremony,
        manifest.clone(),
        SpawnOptions {
            mdns: false,
            lookup: lookup.clone(),
            uwb_cm: None,
            durable_dir: Some(hub_data_dir.clone()),
            signer_backend: Some(hub_hsm.clone() as Arc<dyn SignerBackend>),
            gossip_bootstrap: vec![watch.endpoint_id()],
            clock: clock.clone(),
        },
    )
    .await?;
    lookup.add_endpoint_info(hub_rebooted.endpoint_addr());

    let stats = hub_rebooted
        .durable_recovery_stats()
        .ok_or_else(|| "missing durable_recovery_stats after reboot".to_owned())?;
    if !stats.loaded_checkpoint || stats.torn_tail_bytes_truncated != torn_tail.len() {
        return Err(format!("unexpected durable recovery stats: {stats:?}"));
    }
    if !hub_rebooted
        .revoked_full_cids_snapshot()
        .contains(&delegation_e0.cid)
        || !hub_rebooted
            .state_snapshot()
            .revoked_cids
            .contains(&Hash::from(delegation_e0.cid))
    {
        return Err("revoked CID did not survive hub reboot".to_owned());
    }
    let mut reboot_ring = hub_rebooted.gossip_key_ring_snapshot();
    if reboot_ring.recv_floor_for(watch.did()) != Some(1) {
        return Err("sender ratchet floor did not survive hub reboot".to_owned());
    }
    match reboot_ring.open_sender_ratcheted_envelope(&rev_wire) {
        Err(GossipError::RatchetReplayOrOutOfWindow { step: 0, .. }) => {}
        other => {
            return Err(format!(
                "expected RatchetReplayOrOutOfWindow for replayed step 0 after reboot, got {other:?}"
            ));
        }
    }

    // Confirm revoked capability is still denied live after reboot.
    let meta_high_3 = InvokeMeta::new(1003, 1, Tier::High);
    let challenge_cid_3 = compute_intent_challenge_cid(
        meta_high_3.request_id,
        meta_high_3.target_resource_id,
        phone_cfg.did,
        meta_high_3.tier,
        &scope,
        Some(epoch_cid),
    )
    .map_err(|e| format!("challenge cid 3 failed: {e}"))?;
    phone_hsm.authorize_user_presence(true);
    let presence_3 = SignedUserPresenceAttestation::sign_with_backend(
        phone_hsm.as_ref(),
        UserPresenceBody {
            authenticator: phone_cfg.did,
            subject: phone_cfg.did,
            challenge_cid: challenge_cid_3,
            attested_at: DEMO_NOW,
            user_verified: true,
        },
    )
    .map_err(|e| format!("HSM presence 3 sign failed: {e}"))?;
    phone_hsm.authorize_user_presence(false);
    let bundle_3 = CapabilityBundle {
        chain: vec![delegation_e0.clone()],
        witnesses: vec![witness_receipt.clone()],
        history_merkle_root: Some(epoch_cid),
        presence: Some(presence_3),
    };
    let compact_3 = CompactCborBundle::from_capability_bundle(
        &bundle_3,
        warm_1.issuer_card_cid,
        warm_1.witness_set_cid,
    );
    let out_3 = phone
        .invoke_warm(
            hub_rebooted.endpoint_addr(),
            meta_high_3,
            &compact_3,
            &warm_1.blobs,
        )
        .await
        .map_err(|e| format!("Stage 4 post-reboot invoke failed: {e}"))?;
    if out_3.receipt.decision != DecisionKind::Deny
        || out_3.receipt.deny_reason != Some(DenyReason::RevokedCid)
    {
        return Err(format!(
            "Stage 4 expected Deny(Revoked) after reboot, got {:?} ({:?})",
            out_3.receipt.decision, out_3.receipt.deny_reason
        ));
    }
    println!(
        "  recovery: checkpoint={} hw_counter={} (seal={}) torn_tail_truncated={} B",
        stats.loaded_checkpoint,
        stats.persisted_hw_counter,
        seal_1.hardware_sign_counter,
        stats.torn_tail_bytes_truncated
    );
    println!(
        "  verified: revoked_cid persisted=true | watch recv_floor=1 (step 0 replay rejected) | post-reboot={:?}({:?})",
        out_3.receipt.decision,
        out_3.receipt.deny_reason.unwrap_or(DenyReason::RevokedCid)
    );

    // -----------------------------------------------------------------------
    // Stage 5: Planned owner-root successor rotation (epoch 0 -> 1) + recovery verification
    // -----------------------------------------------------------------------
    println!("\n[Stage 5/8] Executing planned owner-root successor rotation (epoch 0 -> 1)...");
    let kp_root_e1 = DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_e1_hex)?);
    let kp_root_e2 = DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ceremony.root_seed_e2_hex)?);
    let keep_dids = all_enrolled_device_dids(&manifest);
    let gossip_key_e1 = RootTrustManifest::derive_epoch_gossip_key(
        ROOT_DID,
        1,
        ROOT_TOPIC_TAG,
        b"demo-epoch-1-rotation",
    );
    let next_comm = compute_successor_commitment(&kp_root_e2.public_key_bytes());
    let mut m1 = RootTrustManifest::new_for_epoch(
        &kp_root_e1,
        1,
        manifest.manifest_cid(),
        ROOT_TOPIC_TAG.to_vec(),
        gossip_key_e1,
        next_comm,
    );
    m1.carry_forward_devices(&kp_root_e1, &manifest, &keep_dids, DEMO_NOW)
        .map_err(|e| format!("carry_forward_devices failed: {e}"))?;
    m1.carry_forward_guardians(&kp_root_e1, &manifest, DEMO_NOW)
        .map_err(|e| format!("carry_forward_guardians failed: {e}"))?;

    let m1_verified = m1.verify().map_err(|e| format!("m1 verify failed: {e}"))?;
    let rot = RootSuccessorRotation::sign(&kp_root_e1, 0, manifest.manifest_cid(), m1)
        .map_err(|e| format!("sign RootSuccessorRotation failed: {e}"))?
        .with_prev_root_countersig(&kp_root_e0)
        .map_err(|e| format!("countersign RootSuccessorRotation failed: {e}"))?;

    let rot_out = hub_rebooted
        .apply_successor_rotation(&rot)
        .map_err(|e| format!("apply_successor_rotation failed: {e}"))?;
    match rot_out {
        RootTransitionOutcome::SuccessorRotated { new_epoch: 1, .. } => {}
        other => return Err(format!("expected SuccessorRotated(1), got {other:?}")),
    }

    let seal_2 = hub_rebooted
        .checkpoint_durable_state()
        .map_err(|e| format!("post-rotation checkpoint failed: {e}"))?
        .ok_or_else(|| "expected post-rotation RollbackSeal".to_owned())?;

    // Confirm a fresh epoch-1 Tier::High capability signed by the rotated root is immediately Permitted!
    let delegation_e1 = SignedDelegation::sign(
        &kp_root_e1,
        DelegationBody {
            issuer: ROOT_DID,
            audience: phone_cfg.did,
            scope: scope.clone(),
            not_before: DEMO_NOW - 10,
            expiry: DEMO_NOW + 3_600,
            parent_cid: None,
        },
    )
    .map_err(|e| format!("sign delegation_e1 failed: {e}"))?;
    let meta_high_4 = InvokeMeta::new(1004, 1, Tier::High);
    let challenge_cid_4 = compute_intent_challenge_cid(
        meta_high_4.request_id,
        meta_high_4.target_resource_id,
        phone_cfg.did,
        meta_high_4.tier,
        &scope,
        Some(epoch_cid),
    )
    .map_err(|e| format!("challenge cid 4 failed: {e}"))?;
    phone_hsm.authorize_user_presence(true);
    let presence_4 = SignedUserPresenceAttestation::sign_with_backend(
        phone_hsm.as_ref(),
        UserPresenceBody {
            authenticator: phone_cfg.did,
            subject: phone_cfg.did,
            challenge_cid: challenge_cid_4,
            attested_at: DEMO_NOW,
            user_verified: true,
        },
    )
    .map_err(|e| format!("HSM presence 4 sign failed: {e}"))?;
    phone_hsm.authorize_user_presence(false);

    let bundle_4 = CapabilityBundle {
        chain: vec![delegation_e1],
        witnesses: vec![witness_receipt],
        history_merkle_root: Some(epoch_cid),
        presence: Some(presence_4),
    };
    let registry_e1 = m1_verified.build_key_registry();
    let warm_4 = build_warm_cache_artifacts(&bundle_4, &registry_e1)
        .map_err(|e| format!("build warm_4 artifacts failed: {e}"))?;
    let compact_4 = CompactCborBundle::from_capability_bundle(
        &bundle_4,
        warm_4.issuer_card_cid,
        warm_4.witness_set_cid,
    );
    let out_4 = phone
        .invoke_warm(
            hub_rebooted.endpoint_addr(),
            meta_high_4,
            &compact_4,
            &warm_4.blobs,
        )
        .await
        .map_err(|e| format!("Stage 5 epoch-1 invoke failed: {e}"))?;
    if out_4.receipt.decision != DecisionKind::Permit {
        return Err(format!(
            "Stage 5 expected Permit under rotated epoch-1 root, got {:?} ({:?})",
            out_4.receipt.decision, out_4.receipt.deny_reason
        ));
    }

    println!(
        "  rotation: epoch 0 -> {} (0-epoch planned successor) | durable_seal hw_counter={}",
        hub_rebooted.active_root_epoch(),
        seal_2.hardware_sign_counter
    );
    println!(
        "  verify:   fresh epoch-1 Tier::High warm invoke ({} B) -> Decision={:?}",
        out_4.initial_wire_bytes, out_4.receipt.decision
    );

    watch
        .shutdown()
        .await
        .map_err(|e| format!("watch shutdown failed: {e}"))?;
    phone
        .shutdown()
        .await
        .map_err(|e| format!("phone shutdown failed: {e}"))?;
    hub_rebooted
        .shutdown()
        .await
        .map_err(|e| format!("hub_rebooted shutdown failed: {e}"))?;

    Ok(DemoCoreContext {
        manifest,
        ceremony,
        hub_cfg,
        phone_cfg,
        watch_cfg,
        epoch_cid,
        clock,
    })
}

async fn demo_stage_6_oracle(
    mesh_dir: &Path,
    ctx: &DemoCoreContext,
) -> Result<(OracleQuorumReport, OracleQuorumPolicy), String> {
    println!(
        "\n[Stage 6/8] Collecting 2-of-3 Byzantine-tolerant oracle quorum over pooled QUIC..."
    );
    let feed_id = "btc-usd-cents";
    let readings = [100_000_i64, 100_020_i64, 9_999_999_i64];
    let policy = OracleQuorumPolicy {
        quorum_k: 2,
        max_age_sec: 60,
        max_dispersion: 50,
    };

    let res = Box::pin(run_oracle_consensus_round(OracleRoundRequest {
        mesh_dir,
        ceremony: &ctx.ceremony,
        manifest: &ctx.manifest,
        feed_id,
        round: 1,
        values: &readings,
        policy: &policy,
        clock: ctx.clock.clone(),
    }))
    .await?;

    let consensus = res
        .report
        .scaled_int_value()
        .ok_or_else(|| "expected ScaledInt oracle consensus value".to_owned())?;
    if consensus != 100_010 || res.outliers_filtered != 1 {
        return Err(format!(
            "Stage 6 unexpected oracle consensus={consensus} outliers_filtered={}",
            res.outliers_filtered
        ));
    }

    println!(
        "  oracle:   feed={feed_id} readings={readings:?} -> median={consensus} signers={:?} outliers_filtered={}",
        res.report.signer_dids, res.outliers_filtered
    );
    println!(
        "  report:   cbor={} B pool_connects={} pool_reuses={} verified=true",
        res.cbor_bytes, res.connects, res.reuses
    );
    Ok((res.report, policy))
}

async fn demo_stage_7_radio(ctx: &DemoCoreContext) -> Result<(), String> {
    println!(
        "\n[Stage 7/8] Delivering 256 B RatchetStrict revocation over MeshtasticLoRa237 KISS radio (zero QUIC)..."
    );
    let profile = RadioMtuProfile::MeshtasticLoRa237;
    let hub_radio: Arc<DaemonNode> = Arc::new(
        Box::pin(spawn_daemon_node(
            &ctx.hub_cfg,
            &ctx.ceremony,
            ctx.manifest.clone(),
            SpawnOptions {
                mdns: false,
                lookup: MemoryLookup::new(),
                uwb_cm: None,
                durable_dir: None,
                signer_backend: None,
                gossip_bootstrap: vec![],
                clock: ctx.clock.clone(),
            },
        ))
        .await?,
    );
    let watch_radio: Arc<DaemonNode> = Arc::new(
        Box::pin(spawn_daemon_node(
            &ctx.watch_cfg,
            &ctx.ceremony,
            ctx.manifest.clone(),
            SpawnOptions {
                mdns: false,
                lookup: MemoryLookup::new(),
                uwb_cm: None,
                durable_dir: None,
                signer_backend: None,
                gossip_bootstrap: vec![],
                clock: ctx.clock.clone(),
            },
        ))
        .await?,
    );

    let rx_link = UdpRadioLink::bind_loopback(profile)
        .await
        .map_err(|e| format!("Stage 7 bind rx radio link failed: {e}"))?;
    let tx_link = UdpRadioLink::bind_loopback(profile)
        .await
        .map_err(|e| format!("Stage 7 bind tx radio link failed: {e}"))?;
    let rx_addr = rx_link
        .local_addr()
        .map_err(|e| format!("Stage 7 rx local_addr failed: {e}"))?;

    let rx_bridge = RadioMeshBridge::new(Arc::clone(&hub_radio), profile);
    let tx_bridge = RadioMeshBridge::new(Arc::clone(&watch_radio), profile);

    let revoked_cid = blake3_cid(b"daemon-mesh-demo/stage7-lora", b"offgrid-revoked-cap");
    let rev = SignedRevocation::sign(
        watch_radio.keypair(),
        RevocationBody {
            target_cid: Some(revoked_cid),
            target_did: None,
            issuer: watch_radio.did(),
            timestamp: DEMO_NOW,
        },
    )
    .map_err(|e| format!("Stage 7 sign radio revocation failed: {e}"))?;
    let envelope = watch_radio
        .gossip()
        .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev))
        .map_err(|e| format!("Stage 7 seal RatchetStrict envelope failed: {e}"))?;

    let frags_sent = tx_bridge
        .send_gossip_256(&tx_link, rx_addr, &envelope)
        .await
        .map_err(|e| format!("Stage 7 send_gossip_256 failed: {e}"))?;
    if frags_sent != 2 {
        return Err(format!(
            "Stage 7 expected 2 LoRa fragments for 256 B gossip, sent {frags_sent}"
        ));
    }

    let mut applied = false;
    for _ in 0..frags_sent {
        let res = timeout(
            Duration::from_secs(3),
            rx_bridge.recv_and_ingest_one(&rx_link, None),
        )
        .await
        .map_err(|_| "Stage 7 timed out receiving LoRa fragment".to_owned())?
        .map_err(|e| format!("Stage 7 recv_and_ingest_one failed: {e}"))?;
        if let Some((RadioBridgeOutcome::GossipApplied(_), _)) = res {
            applied = true;
        }
    }
    if !applied
        || !hub_radio
            .revoked_full_cids_snapshot()
            .contains(&revoked_cid)
    {
        return Err("Stage 7 off-grid LoRa revocation did not apply to hub".to_owned());
    }

    println!(
        "  radio:    profile={} (mtu={} B) envelope={} B fragments={} zero-QUIC=true",
        profile.as_str(),
        profile.max_packet_bytes(),
        envelope.to_bytes().len(),
        frags_sent
    );
    println!(
        "  ingested: hub revoked_cid={} (rx_frames={} dropped_crc={})",
        hex_encode(revoked_cid.as_bytes()),
        rx_link.stats().rx_frames,
        rx_link.stats().dropped_crc
    );

    drop(rx_bridge);
    drop(tx_bridge);
    if let Ok(n) = Arc::try_unwrap(watch_radio) {
        let _ = n.shutdown().await;
    }
    if let Ok(n) = Arc::try_unwrap(hub_radio) {
        let _ = n.shutdown().await;
    }
    Ok(())
}

async fn demo_stage_8_guard(
    ctx: &DemoCoreContext,
    oracle_report: &OracleQuorumReport,
    oracle_policy: OracleQuorumPolicy,
) -> Result<(), String> {
    println!(
        "\n[Stage 8/8] Enforcing local MCP tools/call guardrail (AppCedar spend cap + Stage 6 oracle)..."
    );
    let app_policy_src = r#"
@id("permit-treasury-oracle-gated")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "treasury.transfer" &&
  context.oracleVerified &&
  context.oracleFeedId == "btc-usd-cents" &&
  context.oracleSignerCount >= 2 &&
  context.oracleValue >= 100000
};

@id("forbid-over-500-usd")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.amountCents > 50000
};
"#;
    let app_engine = AppCedarEngine::from_cedar_str(app_policy_src)
        .map_err(|e| format!("Stage 8 AppCedarEngine compile failed: {e}"))?;

    let guard_node: Arc<DaemonNode> = Arc::new(
        Box::pin(spawn_daemon_node_with_policy_mode(
            &ctx.hub_cfg,
            &ctx.ceremony,
            ctx.manifest.clone(),
            SpawnOptions {
                mdns: false,
                lookup: MemoryLookup::new(),
                uwb_cm: None,
                durable_dir: None,
                signer_backend: None,
                gossip_bootstrap: vec![],
                clock: ctx.clock.clone(),
            },
            AuthPolicyMode::FastKernelWithAppCedar(Some(Arc::new(app_engine))),
        ))
        .await?,
    );

    let exec_calls = Arc::new(AtomicUsize::new(0));
    let guardrail = Arc::new(build_cli_guardrail(
        Some("btc-usd-cents".to_owned()),
        Some(oracle_policy),
        Some(Arc::clone(&exec_calls)),
    ));
    let server = Arc::new(McpGuardServer::new(Arc::clone(&guard_node), guardrail));

    let kp_root =
        DaemonKeypair::from_seed(ROOT_DID, hex_decode_32(&ctx.ceremony.root_seed_e0_hex)?);
    let phone_seed = hex_decode_32(&ctx.phone_cfg.seed_hex)?;
    let kp_phone = DaemonKeypair::from_seed(ctx.phone_cfg.did, phone_seed);
    let del = SignedDelegation::sign(
        &kp_root,
        DelegationBody {
            issuer: ROOT_DID,
            audience: ctx.phone_cfg.did,
            scope: vec![ScopeEntry {
                action: 7,
                resource_mask: 0xFF,
            }],
            not_before: DEMO_NOW - 60,
            expiry: DEMO_NOW + 3_600,
            parent_cid: None,
        },
    )
    .map_err(|e| format!("Stage 8 sign delegation failed: {e}"))?;
    let bundle = CapabilityBundle {
        chain: vec![del],
        witnesses: vec![],
        history_merkle_root: Some(ctx.epoch_cid),
        presence: None,
    };
    let bundle_hex = hex_encode(
        &bundle
            .encode_dag_cbor()
            .map_err(|e| format!("Stage 8 encode bundle failed: {e}"))?,
    );
    let oracle_hex = hex_encode(
        &oracle_report
            .encode_dag_cbor()
            .map_err(|e| format!("Stage 8 encode oracle report failed: {e}"))?,
    );
    let presenter_hex = hex_encode(&kp_phone.public_key_bytes());

    let (client_io, server_io) = duplex(64 * 1024);
    let (srv_read, srv_write) = tokio::io::split(server_io);
    let srv_task = {
        let srv = Arc::clone(&server);
        tokio::spawn(async move { srv.serve_io(BufReader::new(srv_read), srv_write).await })
    };

    let (cli_read, mut cli_write) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_read).lines();

    // 1) MCP initialize
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    });
    cli_write
        .write_all(format!("{init_req}\n").as_bytes())
        .await
        .map_err(|e| format!("Stage 8 MCP write init failed: {e}"))?;
    cli_write
        .flush()
        .await
        .map_err(|e| format!("Stage 8 MCP flush init failed: {e}"))?;
    let _init_line = cli_lines
        .next_line()
        .await
        .map_err(|e| format!("Stage 8 MCP read init failed: {e}"))?
        .ok_or_else(|| "Stage 8 MCP EOF on init".to_owned())?;

    // 2) MCP tools/call within spend cap (25000 cents <= 50000) + Stage 6 oracle -> Permit
    let permit_call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "treasury.transfer",
            "arguments": { "to": "did:peer:42", "amountCents": 25000 },
            "_mesh": {
                "bundleCborHex": bundle_hex,
                "meta": { "requestId": 8001, "targetResourceId": 1, "tier": "Medium" },
                "oracleReportCborHex": oracle_hex,
                "presenterEndpointHex": presenter_hex
            }
        }
    });
    cli_write
        .write_all(format!("{permit_call}\n").as_bytes())
        .await
        .map_err(|e| format!("Stage 8 MCP write permit failed: {e}"))?;
    cli_write
        .flush()
        .await
        .map_err(|e| format!("Stage 8 MCP flush permit failed: {e}"))?;
    let permit_line = cli_lines
        .next_line()
        .await
        .map_err(|e| format!("Stage 8 MCP read permit failed: {e}"))?
        .ok_or_else(|| "Stage 8 MCP EOF on permit".to_owned())?;
    let permit_resp: Value = serde_json::from_str(&permit_line)
        .map_err(|e| format!("Stage 8 parse permit JSON failed: {e}"))?;
    if permit_resp["result"]["isError"] != json!(false)
        || permit_resp["result"]["_meta"]["decision"] != json!("Permit")
    {
        return Err(format!("Stage 8 expected MCP Permit, got {permit_resp}"));
    }

    // 3) MCP tools/call over spend cap (75000 cents > 50000) -> Deny(PolicyForbid)
    let deny_call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "treasury.transfer",
            "arguments": { "to": "did:peer:42", "amountCents": 75000 },
            "_mesh": {
                "bundleCborHex": bundle_hex,
                "meta": { "requestId": 8002, "targetResourceId": 1, "tier": "Medium" },
                "oracleReportCborHex": oracle_hex,
                "presenterEndpointHex": presenter_hex
            }
        }
    });
    cli_write
        .write_all(format!("{deny_call}\n").as_bytes())
        .await
        .map_err(|e| format!("Stage 8 MCP write deny failed: {e}"))?;
    cli_write
        .flush()
        .await
        .map_err(|e| format!("Stage 8 MCP flush deny failed: {e}"))?;
    let deny_line = cli_lines
        .next_line()
        .await
        .map_err(|e| format!("Stage 8 MCP read deny failed: {e}"))?
        .ok_or_else(|| "Stage 8 MCP EOF on deny".to_owned())?;
    let deny_resp: Value = serde_json::from_str(&deny_line)
        .map_err(|e| format!("Stage 8 parse deny JSON failed: {e}"))?;
    if deny_resp["result"]["isError"] != json!(true)
        || deny_resp["result"]["_meta"]["decision"] != json!("Deny")
        || deny_resp["result"]["_meta"]["denyReason"] != json!("PolicyForbid")
    {
        return Err(format!(
            "Stage 8 expected MCP Deny(PolicyForbid), got {deny_resp}"
        ));
    }
    if exec_calls.load(Ordering::SeqCst) != 1 {
        return Err(format!(
            "Stage 8 expected exactly 1 tool execution, observed {}",
            exec_calls.load(Ordering::SeqCst)
        ));
    }

    let _ = cli_write.shutdown().await;
    drop(cli_write);
    drop(cli_lines);
    srv_task
        .await
        .map_err(|e| format!("Stage 8 MCP task join error: {e}"))?
        .map_err(|e| format!("Stage 8 MCP server error: {e}"))?;

    println!(
        "  mcp_ok:   treasury.transfer (25000 cents + oracle=100010) -> Decision=Permit (executed=1)"
    );
    println!(
        "  mcp_deny: treasury.transfer (75000 cents > 50000 cap) -> Decision=Deny(PolicyForbid) (forbid-over-500-usd, executed=1)"
    );

    drop(server);
    if let Ok(n) = Arc::try_unwrap(guard_node) {
        let _ = n.shutdown().await;
    }
    Ok(())
}
