//! Deterministic enrollment ceremony, bootstrap configuration persistence,
//! hex encoding/decoding, and live `DaemonNode` helper utilities.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::address_lookup::MemoryLookup;
use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use mesh_iroh::enrollment::{DeviceRole, RootTrustManifest, VerifiedTrustManifest};
use mesh_iroh::transport::TransportMode;
use mesh_iroh::witness::{Clock, StaticRangingSensor, SystemClock};
use mesh_iroh::{AuthPolicyMode, DaemonNode, DaemonNodeConfig, GossipKeyMode, PqEnforcementPolicy};
use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, DEFAULT_RECOVERY_DELAY_EPOCHS, DEFAULT_VETO_COOLDOWN_EPOCHS, DOMAIN_EPOCH, DaemonKeypair,
    Did, EnclaveKind, EpochHeader, GuardianClass, Hash, MockHardwareEnclaveSigner, NodeState, Sig,
    SigAlg, SignerBackend, Timestamp, blake3_cid, compute_successor_commitment, epoch_payload_hash,
    from_dag_cbor, to_dag_cbor,
};
use tokio::time::timeout;

pub const ROOT_DID: Did = 1;
pub const ROOT_TOPIC_TAG: &[u8] = b"did:daemon-mesh:root:1";
pub const MANIFEST_FILENAME: &str = "mesh_manifest.cbor";
pub const CEREMONY_FILENAME: &str = "mesh_ceremony.json";

/// Peer summary embedded in each `node_<name>.json` bootstrap file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEntry {
    pub name: String,
    pub did: Did,
    pub endpoint_id: String,
    pub roles: Vec<DeviceRole>,
}

/// Per-peer bootstrap configuration written to `<mesh_dir>/node_<name>.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeBootstrapConfig {
    pub name: String,
    pub did: Did,
    pub seed_hex: String,
    pub endpoint_id: String,
    pub roles: Vec<DeviceRole>,
    pub root_did: Did,
    pub root_epoch: u64,
    pub genesis_epoch_cid_hex: String,
    pub genesis_timestamp: Timestamp,
    pub peers: Vec<PeerEntry>,
}

/// Guardian bootstrap entry stored in `mesh_ceremony.json` for recovery commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianBootstrap {
    pub name: String,
    pub did: Did,
    pub gclass: GuardianClass,
    pub seed_hex: String,
}

/// Ceremony metadata written to `<mesh_dir>/mesh_ceremony.json` during `enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshCeremonyConfig {
    pub seed: u64,
    pub root_did: Did,
    pub root_seed_e0_hex: String,
    pub root_seed_e1_hex: String,
    pub root_seed_e2_hex: String,
    pub root_seed_recovered_hex: String,
    pub genesis_timestamp: Timestamp,
    pub genesis_epoch_cid_hex: String,
    pub guardians: Vec<GuardianBootstrap>,
    pub peers: Vec<PeerEntry>,
}

/// Ephemeral runtime endpoint advertisement written by `serve` so local loopback
/// subcommands (`witness`, `invoke`, `revoke`) can dial a live peer by `EndpointId`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveEndpointRecord {
    pub name: String,
    pub did: Did,
    pub endpoint_id: String,
    pub addrs: Vec<String>,
}

/// Encode bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a lowercase/uppercase hexadecimal string into exact 32 bytes.
pub fn hex_decode_32(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.strip_prefix("0x").unwrap_or(input).trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "expected 64 hex characters (32 bytes), got {} characters",
            trimmed.len()
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(format!("invalid hex byte 0x{other:02x}")),
    }
}

/// Derive a deterministic 32-byte seed from `(master_seed, label)` via BLAKE3.
#[must_use]
pub fn derive_seed(master_seed: u64, label: &str) -> [u8; 32] {
    let mut material = Vec::with_capacity(8 + label.len());
    material.extend_from_slice(&master_seed.to_le_bytes());
    material.extend_from_slice(label.as_bytes());
    blake3_cid(b"daemon-mesh-cli/seed/v1", &material).0
}

/// Current wall-clock timestamp in Unix seconds.
#[must_use]
pub fn now_unix_secs() -> Timestamp {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_700_000_000, |d| d.as_secs())
}

/// Build the canonical genesis `EpochHeader` and its `Cid`.
#[must_use]
pub fn build_genesis_epoch(master_seed: u64, genesis_timestamp: Timestamp) -> (Cid, EpochHeader) {
    let mut epoch_input = Vec::with_capacity(32);
    epoch_input.extend_from_slice(b"daemon-mesh-cli-genesis-v1:");
    epoch_input.extend_from_slice(&master_seed.to_le_bytes());
    let epoch_cid = blake3_cid(DOMAIN_EPOCH, &epoch_input);
    let mut header = EpochHeader {
        author: ROOT_DID,
        seq: 0,
        parents: vec![],
        witness_countersigs: vec![],
        timestamp: genesis_timestamp,
        root_hash: Hash::from(epoch_cid),
        sig: Sig {
            signer: ROOT_DID,
            payload_hash: Hash::ZERO,
            tag: 1,
        },
    };
    header.sig.payload_hash = epoch_payload_hash(&header);
    (epoch_cid, header)
}

/// Build a canonical initial `NodeState` for a `DaemonNode` in this mesh.
#[must_use]
pub fn build_initial_state(genesis_epoch: EpochHeader, now: Timestamp) -> NodeState {
    NodeState {
        local_clock: now,
        revoked_cids: vec![],
        revoked_dids: vec![],
        trusted_witnesses: vec![],
        trusted_authenticators: vec![],
        known_epochs: vec![genesis_epoch],
        equivocators: vec![],
        quorum_k: 1,
        max_chain_depth: 10,
        radius_cm: 300,
        max_witness_age_sec: 60,
        max_presence_age_sec: 120,
        active_root_epoch: 0,
        active_manifest_hash: Hash::ZERO,
        active_successor_commitment: Hash::ONE,
        root_equivocated: false,
        recovery_pending: false,
        recovery_start_epoch: 0,
        recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
        current_checkpoint_epoch: 0,
        last_veto_epoch: None,
        veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
        known_root_manifests: vec![],
    }
}

/// Default peer names and roles for `N` enrolled daemons (`N >= 2`).
fn peer_spec(index: usize) -> (String, Did, Vec<DeviceRole>) {
    match index {
        0 => (
            "hub".to_owned(),
            10,
            vec![DeviceRole::Actuator, DeviceRole::Presenter],
        ),
        1 => (
            "phone".to_owned(),
            11,
            vec![
                DeviceRole::Presenter,
                DeviceRole::UserPresenceAuthenticator,
                DeviceRole::Actuator,
            ],
        ),
        2 => (
            "watch".to_owned(),
            12,
            vec![
                DeviceRole::ProximityWitness,
                DeviceRole::Presenter,
                DeviceRole::UserPresenceAuthenticator,
            ],
        ),
        other => (
            format!("peer-{}", other + 1),
            10 + other as Did,
            vec![
                DeviceRole::Presenter,
                DeviceRole::Actuator,
                DeviceRole::ProximityWitness,
            ],
        ),
    }
}

/// Outcome returned by [`run_enrollment_ceremony`].
pub struct EnrollmentSummary {
    pub manifest: VerifiedTrustManifest,
    pub ceremony: MeshCeremonyConfig,
    pub manifest_path: PathBuf,
    pub node_files: Vec<PathBuf>,
}

/// Execute the owner-root enrollment ceremony and write `mesh_manifest.cbor`,
/// `mesh_ceremony.json`, and per-peer `node_<name>.json` files into `mesh_dir`.
pub fn run_enrollment_ceremony(
    mesh_dir: &Path,
    peer_count: usize,
    master_seed: u64,
    genesis_timestamp: Timestamp,
) -> Result<EnrollmentSummary, String> {
    if peer_count < 2 {
        return Err("--peers must be at least 2".to_owned());
    }
    fs::create_dir_all(mesh_dir)
        .map_err(|e| format!("failed to create mesh dir '{}': {e}", mesh_dir.display()))?;

    let root_seed_e0 = derive_seed(master_seed, "root-e0");
    let root_seed_e1 = derive_seed(master_seed, "root-e1");
    let root_seed_e2 = derive_seed(master_seed, "root-e2");
    let root_seed_recovered = derive_seed(master_seed, "root-recovered-e1");

    let kp_root_e0 = DaemonKeypair::from_seed(ROOT_DID, root_seed_e0);
    let kp_root_e1 = DaemonKeypair::from_seed(ROOT_DID, root_seed_e1);
    let succ_comm = compute_successor_commitment(&kp_root_e1.public_key_bytes());

    let gossip_key = RootTrustManifest::derive_mesh_gossip_key(
        ROOT_DID,
        ROOT_TOPIC_TAG,
        &master_seed.to_le_bytes(),
    );
    let mut raw_manifest =
        RootTrustManifest::new(&kp_root_e0, ROOT_TOPIC_TAG.to_vec(), gossip_key, succ_comm);

    let mut peers = Vec::with_capacity(peer_count);
    let mut peer_seeds: BTreeMap<String, [u8; 32]> = BTreeMap::new();

    for idx in 0..peer_count {
        let (name, did, roles) = peer_spec(idx);
        let seed = derive_seed(master_seed, &format!("node:{name}:{did}"));
        let kp = DaemonKeypair::from_seed(did, seed);
        let endpoint_id = SecretKey::from_bytes(&seed).public().to_string();

        raw_manifest
            .enroll(
                &kp_root_e0,
                did,
                kp.public_key_bytes(),
                roles.iter().copied(),
                genesis_timestamp,
            )
            .map_err(|e| format!("failed to enroll peer '{name}': {e}"))?;

        peer_seeds.insert(name.clone(), seed);
        peers.push(PeerEntry {
            name,
            did,
            endpoint_id,
            roles,
        });
    }

    // Enroll 2 Human + 2 Device guardians with quorum threshold = 2.
    let guardian_specs = [
        ("guardian-human-1", 5001u64, GuardianClass::Human),
        ("guardian-human-2", 5002u64, GuardianClass::Human),
        ("guardian-device-1", 6001u64, GuardianClass::Device),
        ("guardian-device-2", 6002u64, GuardianClass::Device),
    ];
    let mut guardians = Vec::with_capacity(guardian_specs.len());
    for (gname, gdid, gclass) in guardian_specs {
        let gseed = derive_seed(master_seed, &format!("guardian:{gname}:{gdid}"));
        let gkp = DaemonKeypair::from_seed(gdid, gseed);
        raw_manifest
            .enroll_guardian(
                &kp_root_e0,
                gdid,
                gkp.public_key_bytes(),
                gclass,
                genesis_timestamp,
            )
            .map_err(|e| format!("failed to enroll guardian '{gname}': {e}"))?;
        guardians.push(GuardianBootstrap {
            name: gname.to_owned(),
            did: gdid,
            gclass,
            seed_hex: hex_encode(&gseed),
        });
    }

    raw_manifest
        .set_recovery_policy(
            &kp_root_e0,
            2,
            DEFAULT_RECOVERY_DELAY_EPOCHS,
            DEFAULT_VETO_COOLDOWN_EPOCHS,
        )
        .map_err(|e| format!("failed to configure recovery policy: {e}"))?;

    let verified = raw_manifest
        .verify()
        .map_err(|e| format!("manifest self-verification failed: {e}"))?;

    let manifest_cbor =
        to_dag_cbor(&raw_manifest).map_err(|e| format!("manifest DAG-CBOR encode failed: {e}"))?;
    let manifest_path = mesh_dir.join(MANIFEST_FILENAME);
    fs::write(&manifest_path, &manifest_cbor)
        .map_err(|e| format!("failed to write '{}': {e}", manifest_path.display()))?;

    let (epoch_cid, _) = build_genesis_epoch(master_seed, genesis_timestamp);
    let epoch_cid_hex = hex_encode(epoch_cid.as_bytes());

    let ceremony = MeshCeremonyConfig {
        seed: master_seed,
        root_did: ROOT_DID,
        root_seed_e0_hex: hex_encode(&root_seed_e0),
        root_seed_e1_hex: hex_encode(&root_seed_e1),
        root_seed_e2_hex: hex_encode(&root_seed_e2),
        root_seed_recovered_hex: hex_encode(&root_seed_recovered),
        genesis_timestamp,
        genesis_epoch_cid_hex: epoch_cid_hex.clone(),
        guardians,
        peers: peers.clone(),
    };

    let ceremony_path = mesh_dir.join(CEREMONY_FILENAME);
    let ceremony_json = serde_json::to_string_pretty(&ceremony)
        .map_err(|e| format!("failed to serialize ceremony config: {e}"))?;
    fs::write(&ceremony_path, ceremony_json)
        .map_err(|e| format!("failed to write '{}': {e}", ceremony_path.display()))?;

    let mut node_files = Vec::with_capacity(peers.len());
    for peer in &peers {
        let seed = peer_seeds
            .get(&peer.name)
            .ok_or_else(|| format!("missing derived seed for '{}'", peer.name))?;
        let cfg = NodeBootstrapConfig {
            name: peer.name.clone(),
            did: peer.did,
            seed_hex: hex_encode(seed),
            endpoint_id: peer.endpoint_id.clone(),
            roles: peer.roles.clone(),
            root_did: ROOT_DID,
            root_epoch: verified.root_epoch(),
            genesis_epoch_cid_hex: epoch_cid_hex.clone(),
            genesis_timestamp,
            peers: peers.clone(),
        };
        let node_path = mesh_dir.join(format!("node_{}.json", peer.name));
        let node_json = serde_json::to_string_pretty(&cfg)
            .map_err(|e| format!("failed to serialize node config '{}': {e}", peer.name))?;
        fs::write(&node_path, node_json)
            .map_err(|e| format!("failed to write '{}': {e}", node_path.display()))?;
        node_files.push(node_path);
    }

    Ok(EnrollmentSummary {
        manifest: verified,
        ceremony,
        manifest_path,
        node_files,
    })
}

/// Load and cryptographically verify `mesh_manifest.cbor` from `mesh_dir`.
pub fn load_verified_manifest(mesh_dir: &Path) -> Result<VerifiedTrustManifest, String> {
    let path = mesh_dir.join(MANIFEST_FILENAME);
    let bytes = fs::read(&path).map_err(|e| {
        format!(
            "failed to read manifest '{}' (run `daemon-mesh enroll` first): {e}",
            path.display()
        )
    })?;
    let raw: RootTrustManifest = from_dag_cbor(&bytes).map_err(|e| {
        format!(
            "failed to decode manifest DAG-CBOR '{}': {e}",
            path.display()
        )
    })?;
    raw.verify()
        .map_err(|e| format!("manifest signature/invariant verification failed: {e}"))
}

/// Load `mesh_ceremony.json` from `mesh_dir`.
pub fn load_ceremony(mesh_dir: &Path) -> Result<MeshCeremonyConfig, String> {
    let path = mesh_dir.join(CEREMONY_FILENAME);
    let text = fs::read_to_string(&path).map_err(|e| {
        format!(
            "failed to read ceremony config '{}' (run `daemon-mesh enroll` first): {e}",
            path.display()
        )
    })?;
    serde_json::from_str(&text)
        .map_err(|e| format!("failed to parse ceremony config '{}': {e}", path.display()))
}

/// Load `node_<name>.json` from `mesh_dir`.
pub fn load_node_config(mesh_dir: &Path, name: &str) -> Result<NodeBootstrapConfig, String> {
    let path = mesh_dir.join(format!("node_{name}.json"));
    let text = fs::read_to_string(&path).map_err(|e| {
        format!(
            "failed to read node bootstrap config '{}': {e}",
            path.display()
        )
    })?;
    serde_json::from_str(&text)
        .map_err(|e| format!("failed to parse node config '{}': {e}", path.display()))
}

/// Write a live runtime endpoint record (`live_<name>.json`) into `mesh_dir`.
pub fn write_live_endpoint(
    mesh_dir: &Path,
    name: &str,
    did: Did,
    addr: &EndpointAddr,
) -> Result<PathBuf, String> {
    let addrs: Vec<String> = addr.ip_addrs().map(ToString::to_string).collect();
    let rec = LiveEndpointRecord {
        name: name.to_owned(),
        did,
        endpoint_id: addr.id.to_string(),
        addrs,
    };
    let path = mesh_dir.join(format!("live_{name}.json"));
    let json = serde_json::to_string_pretty(&rec)
        .map_err(|e| format!("failed to serialize live endpoint record: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    Ok(path)
}

/// Scan `live_*.json` records in `mesh_dir` and register them into `lookup`,
/// returning all discovered peer `EndpointAddr`s keyed by `EndpointId`.
pub fn load_live_endpoints(
    mesh_dir: &Path,
    lookup: &MemoryLookup,
) -> BTreeMap<EndpointId, EndpointAddr> {
    let mut found = BTreeMap::new();
    let Ok(entries) = fs::read_dir(mesh_dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        if !name_str.starts_with("live_") || !name_str.ends_with(".json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let Ok(rec) = serde_json::from_str::<LiveEndpointRecord>(&text) else {
            continue;
        };
        let Ok(id) = EndpointId::from_str(&rec.endpoint_id) else {
            continue;
        };
        let transport_addrs: Vec<TransportAddr> = rec
            .addrs
            .iter()
            .filter_map(|s| SocketAddr::from_str(s).ok().map(TransportAddr::Ip))
            .collect();
        let addr = EndpointAddr::from_parts(id, transport_addrs);
        lookup.add_endpoint_info(addr.clone());
        found.insert(id, addr);
    }
    found
}

/// Resolve a `--target` / `--peer` / `--witness` argument which may be either:
/// - a canonical Iroh `EndpointId` string,
/// - a peer name from `mesh_ceremony.json` (e.g. `hub`, `watch`), or
/// - `<endpoint_id>@<ip:port>`.
pub fn resolve_target_addr(
    mesh_dir: &Path,
    ceremony: &MeshCeremonyConfig,
    raw: &str,
    live_map: &BTreeMap<EndpointId, EndpointAddr>,
) -> Result<EndpointAddr, String> {
    if let Some((id_part, sock_part)) = raw.split_once('@') {
        let id = parse_endpoint_id_or_name(ceremony, id_part)?;
        let sock = SocketAddr::from_str(sock_part)
            .map_err(|e| format!("invalid socket address '{sock_part}': {e}"))?;
        return Ok(EndpointAddr::from_parts(id, [TransportAddr::Ip(sock)]));
    }
    let id = parse_endpoint_id_or_name(ceremony, raw)?;
    if let Some(addr) = live_map.get(&id) {
        return Ok(addr.clone());
    }
    // Check if a live_<name>.json file exists for a matching peer name.
    if let Some(peer) = ceremony
        .peers
        .iter()
        .find(|p| p.endpoint_id == id.to_string())
    {
        let path = mesh_dir.join(format!("live_{}.json", peer.name));
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(rec) = serde_json::from_str::<LiveEndpointRecord>(&text)
        {
            let transport_addrs: Vec<TransportAddr> = rec
                .addrs
                .iter()
                .filter_map(|s| SocketAddr::from_str(s).ok().map(TransportAddr::Ip))
                .collect();
            if !transport_addrs.is_empty() {
                return Ok(EndpointAddr::from_parts(id, transport_addrs));
            }
        }
    }
    Ok(EndpointAddr::from(id))
}

fn parse_endpoint_id_or_name(
    ceremony: &MeshCeremonyConfig,
    raw: &str,
) -> Result<EndpointId, String> {
    if let Some(peer) = ceremony.peers.iter().find(|p| p.name == raw) {
        return EndpointId::from_str(&peer.endpoint_id)
            .map_err(|e| format!("invalid stored endpoint_id for '{}': {e}", peer.name));
    }
    EndpointId::from_str(raw).map_err(|e| format!("invalid EndpointId or peer name '{raw}': {e}"))
}

/// Provision a deterministic `MockHardwareEnclaveSigner` for a node.
pub fn build_hardware_enclave_signer(
    did: Did,
    seed: [u8; 32],
    master_seed: u64,
    require_user_presence: bool,
) -> Result<Arc<MockHardwareEnclaveSigner>, String> {
    let att_key = derive_seed(master_seed, &format!("hsm-attestation:{did}"));
    let signer = MockHardwareEnclaveSigner::from_seed(
        did,
        SigAlg::Ed25519,
        seed,
        EnclaveKind::SecureEnclave,
        att_key,
        require_user_presence,
    )
    .map_err(|e| format!("failed to provision MockHardwareEnclaveSigner: {e}"))?;
    Ok(Arc::new(signer))
}

/// Options for spawning a live `DaemonNode` from bootstrap configs.
pub struct SpawnOptions {
    pub mdns: bool,
    pub lookup: MemoryLookup,
    pub uwb_cm: Option<u32>,
    pub durable_dir: Option<PathBuf>,
    pub signer_backend: Option<Arc<dyn SignerBackend>>,
    pub gossip_bootstrap: Vec<EndpointId>,
    pub clock: Arc<dyn Clock>,
}

/// Spawn a live `DaemonNode` in `GossipKeyMode::RatchetStrict` with the default `AuthPolicyMode`.
pub async fn spawn_daemon_node(
    node_cfg: &NodeBootstrapConfig,
    ceremony: &MeshCeremonyConfig,
    manifest: VerifiedTrustManifest,
    opts: SpawnOptions,
) -> Result<DaemonNode, String> {
    spawn_daemon_node_with_policy_mode(
        node_cfg,
        ceremony,
        manifest,
        opts,
        AuthPolicyMode::default(),
    )
    .await
}

/// Spawn a live `DaemonNode` in `GossipKeyMode::RatchetStrict` with an explicit [`AuthPolicyMode`].
pub async fn spawn_daemon_node_with_policy_mode(
    node_cfg: &NodeBootstrapConfig,
    ceremony: &MeshCeremonyConfig,
    manifest: VerifiedTrustManifest,
    opts: SpawnOptions,
    policy_mode: AuthPolicyMode,
) -> Result<DaemonNode, String> {
    let seed = hex_decode_32(&node_cfg.seed_hex)?;
    let (_, genesis_epoch) = build_genesis_epoch(ceremony.seed, ceremony.genesis_timestamp);
    let now = opts.clock.now_unix_secs();
    let initial_state = build_initial_state(genesis_epoch, now);
    let transport_mode = if opts.mdns {
        TransportMode::lan_mdns()
    } else {
        TransportMode::loopback_with(opts.lookup)
    };
    let ranging_sensor = opts.uwb_cm.map(|cm| {
        Arc::new(StaticRangingSensor::new(cm)) as Arc<dyn mesh_iroh::witness::RangingSensor>
    });

    DaemonNode::spawn_with_policy_mode(
        DaemonNodeConfig {
            did: node_cfg.did,
            secret_seed: seed,
            trust_manifest: manifest,
            initial_state,
            transport_mode,
            transport_hook: None,
            clock: opts.clock,
            gossip_bootstrap: opts.gossip_bootstrap,
            policy_engine: None,
            ranging_sensor,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: opts.durable_dir,
            signer_backend: opts.signer_backend,
            gossip_key_mode: GossipKeyMode::RatchetStrict,
        },
        policy_mode,
    )
    .await
    .map_err(|e| format!("failed to spawn DaemonNode '{}': {e}", node_cfg.name))
}

/// Wait until a `DaemonNode`'s gossip swarm observes at least one live neighbor.
pub async fn wait_for_neighbor_up(node: &DaemonNode, max_wait: Duration) -> Result<(), String> {
    let mut rx = node.gossip().subscribe_state_version();
    timeout(max_wait, async {
        loop {
            if node.gossip().metrics().neighbor_up_events >= 1 {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for gossip neighbor convergence".to_owned())?;
    if node.gossip().metrics().neighbor_up_events >= 1 {
        Ok(())
    } else {
        Err("gossip worker terminated before neighbor convergence".to_owned())
    }
}

/// Helper returning a `BTreeSet<Did>` of all enrolled peers in `manifest`.
#[must_use]
pub fn all_enrolled_device_dids(manifest: &VerifiedTrustManifest) -> BTreeSet<Did> {
    manifest.enrollments().iter().map(|e| e.did).collect()
}

/// Construct a default `Arc<dyn Clock>` backed by wall-clock `SystemClock`.
#[must_use]
pub fn system_clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}
