//! Subcommand implementations for `daemon-mesh`:
//! `enroll`, `serve`, `witness`, `invoke`, `revoke`, `recover`, and `demo`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::address_lookup::MemoryLookup;
use mesh_iroh::cache::build_warm_cache_artifacts;
use mesh_iroh::enrollment::{DeviceRole, RootTrustManifest};
use mesh_iroh::gossip::{BLINDED_GOSSIP_WIRE_BYTES, GossipError};
use mesh_iroh::root_recovery::{
    GuardianRecoveryProposal, RootRecoveryError, RootSuccessorRotation, RootTransitionOutcome,
};
use mesh_iroh::wire::{InvokeMeta, compute_intent_challenge_cid};
use mesh_iroh::witness::{VirtualClock, WitnessChallenge, WitnessResponse};
use mesh_iroh::{CELL_WARM_BYTES, GossipKeyMode, JOURNAL_FILENAME};
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, CryptoError, DaemonKeypair, DecisionKind,
    DelegationBody, DenyReason, Did, GuardianApprovalBody, GuardianClass, Hash, RevocationBody,
    ScopeEntry, SignedDelegation, SignedGuardianApproval, SignedRevocation,
    SignedUserPresenceAttestation, SignerBackend, Tier, UserPresenceBody,
    compute_successor_commitment, to_dag_cbor,
};
use tokio::time::{sleep, timeout};

use crate::mesh::{
    ROOT_DID, ROOT_TOPIC_TAG, SpawnOptions, all_enrolled_device_dids, build_genesis_epoch,
    build_hardware_enclave_signer, derive_seed, hex_decode_32, hex_encode, load_ceremony,
    load_live_endpoints, load_node_config, load_verified_manifest, now_unix_secs,
    resolve_target_addr, run_enrollment_ceremony, spawn_daemon_node, system_clock,
    wait_for_neighbor_up, write_live_endpoint,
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
    pub mdns: bool,
    pub uwb_cm: Option<u32>,
    pub require_presence: bool,
    pub duration_ms: Option<u64>,
}

/// `daemon-mesh serve --mesh-dir <dir> --node <name> [--data-dir <dir>] [--mdns] [--uwb-cm <cm>] [--require-presence] [--duration-ms <ms>]`
pub async fn cmd_serve(args: ServeArgs) -> Result<(), String> {
    let manifest = load_verified_manifest(&args.mesh_dir)?;
    let ceremony = load_ceremony(&args.mesh_dir)?;
    let node_cfg = load_node_config(&args.mesh_dir, &args.node)?;
    let seed = hex_decode_32(&node_cfg.seed_hex)?;

    let lookup = MemoryLookup::new();
    let live_peers = load_live_endpoints(&args.mesh_dir, &lookup);
    let self_id = iroh::SecretKey::from_bytes(&seed).public();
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

    let node = spawn_daemon_node(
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
    )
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

/// `daemon-mesh demo [--mesh-dir <dir>]`
///
/// Self-contained 1-command local showcase running all 5 security & durability
/// stages live over real loopback QUIC + rollback-sealed durable journal.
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

async fn run_demo_stages(mesh_dir: &Path, demo_start: Instant) -> Result<(), String> {
    const DEMO_NOW: u64 = 1_750_000_000;
    const DEMO_SEED: u64 = 2026;
    const UWB_DISTANCE_CM: u32 = 35;

    let clock = Arc::new(VirtualClock::new(DEMO_NOW));

    println!("==================================================================");
    println!("  Daemon Mesh Live End-to-End Showcase (Offline Loopback QUIC)");
    println!("==================================================================");

    // -----------------------------------------------------------------------
    // Stage 1: Enroll 3 daemons (hub, phone, watch) + guardians in RatchetStrict
    //          with rollback-sealed durable store on hub.
    // -----------------------------------------------------------------------
    println!("\n[Stage 1/5] Enrolling 3 daemons (hub, phone, watch) + mixed guardians...");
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
        "\n[Stage 2/5] Live 640 B Tier::High invocation (UWB 35 cm witness + HSM presence)..."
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
    println!("\n[Stage 3/5] Broadcasting 256 B forward-secret Sender-Key ratcheted revocation...");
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
    println!("\n[Stage 4/5] Sealing hub checkpoint, injecting torn tail, and rebooting hub...");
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
    println!("\n[Stage 5/5] Executing planned owner-root successor rotation (epoch 0 -> 1)...");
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

    println!("\n==================================================================");
    println!(
        "  ALL 5 STAGES PASSED in {:.2}s (zero cloud relays, RatchetStrict)",
        demo_start.elapsed().as_secs_f64()
    );
    println!("==================================================================");
    Ok(())
}
