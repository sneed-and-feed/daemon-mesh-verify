//! `mesh-iroh` — Live offline-first Iroh 1.7 + `iroh-gossip` + LAN mDNS transport shell
//! wired directly to the unmodified `sim-core` cryptographic/kernel mirror and `sim-policy`
//! Cedar 4.15 authorization engine.

#![forbid(unsafe_code)]

pub mod cache;
pub mod enrollment;
pub mod gossip;
pub mod handler;
pub mod root_recovery;
pub mod rotation;
pub mod transport;
pub mod wire;
pub mod witness;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::ConnectionError;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use iroh_gossip::Gossip;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, CryptoError, DaemonKeypair, Did, NodeState,
    RootFaultEvidence, SignedRecoveryVeto, SignedRevocation, SignedUserPresenceAttestation,
    Timestamp, UserPresenceBody,
};
use sim_policy::PolicyEngine;
use thiserror::Error;
use tokio::time::timeout;

pub use mesh_codec::session::{
    AuthSessionEvent, AuthSessionMachine, AuthSessionOutput, AuthSessionState, ByteCidAuthSession,
    WitnessOutcome, WitnessSessionEvent, WitnessSessionMachine, WitnessSessionState,
};
pub use mesh_codec::wire_cell::{CELL_COLD_BYTES, CELL_MAX_BYTES, CELL_WARM_BYTES};

use crate::cache::CidCache;
use crate::enrollment::{EnrollmentError, RootTrustManifest, VerifiedTrustManifest};
use crate::gossip::{
    GossipError, GossipHandle, GossipKeyRing, SignedFaultEvidence, SignedRootFaultEvidence,
    revocation_topic_id,
};
use crate::handler::{DaemonAuthHandler, SharedDaemonContext};
pub use crate::handler::{Ed25519SessionBindingVerifier, SessionBinding, SessionBindingVerifier};
use crate::root_recovery::{
    GuardianRecoveryProposal, RootRecoveryError, RootSuccessorRotation, RootTransitionBundle,
    RootTransitionOutcome, RootTrustLedger, advance_checkpoint_epoch, apply_recovery_veto,
    apply_successor_rotation, finalize_guardian_recovery, heal_partition_with_transitions,
    ingest_root_manifest, propose_guardian_recovery, sync_state_from_manifest,
};
use crate::rotation::{
    KeyRotationLedger, KeyRotationRecord, RotationError, RotationOutcome, apply_key_rotation,
};
use crate::transport::{
    TransportAdapterHook, TransportError, TransportMode, bind_offline_endpoint,
};
use crate::wire::{
    DAEMON_AUTH_ALPN, HydrateBlobs, InvokeMeta, PolicyReceiptFrame, WireFrame, WireFrameError,
    read_frame, write_frame,
};
use crate::witness::{
    Clock, DAEMON_WITNESS_ALPN, DEFAULT_MAX_BOUND_RTT_NS, RangingSensor, StaticRangingSensor,
    WitnessChallenge, WitnessError, WitnessHandler, WitnessResponse, request_witness_over_quic,
    request_witness_over_quic_with_echo_delay,
};

/// Errors surfaced by `DaemonNode` lifecycle and client invocation helpers.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("enrollment manifest error: {0}")]
    Enrollment(#[from] EnrollmentError),
    #[error("transport setup failed: {0}")]
    Transport(#[from] TransportError),
    #[error("policy engine initialization failed: {0}")]
    Policy(#[from] sim_policy::PolicyError),
    #[error("gossip initialization or broadcast failed: {0}")]
    Gossip(#[from] GossipError),
    #[error("key rotation failed: {0}")]
    Rotation(#[from] RotationError),
    #[error("owner-root recovery or rotation failed: {0}")]
    RootRecovery(#[from] RootRecoveryError),
    #[error("witness protocol failed: {0}")]
    Witness(#[from] WitnessError),
    #[error("wire framing error: {0}")]
    Wire(#[from] WireFrameError),
    #[error("DAG-CBOR encode error: {0}")]
    Cbor(#[from] sim_core::WireError),
    #[error("QUIC connect error: {0}")]
    Connect(String),
    #[error("QUIC stream open error: {0}")]
    StreamOpen(String),
    #[error("unexpected protocol frame from responder: tag 0x{0:02x}")]
    UnexpectedFrame(u8),
    #[error("router shutdown error: {0}")]
    Shutdown(String),
}

/// Outcome returned by `DaemonNode::invoke_cold` / `DaemonNode::invoke_warm`.
#[derive(Debug, Clone)]
pub struct InvokeOutcome {
    /// Terminal policy receipt returned by the responder.
    pub receipt: PolicyReceiptFrame,
    /// Exact serialized byte count of the initial `0x01` Warm or `0x02` Cold wire frame.
    pub initial_wire_bytes: usize,
    /// Exact serialized byte count of the blobs-only `0x05 HydrateBlobs` frame if hydration occurred.
    pub hydration_wire_bytes: Option<usize>,
    /// CIDs hydrated via 1-RTT `0x03 NeedCidResponse` -> `0x05 HydrateBlobs` (empty on hit).
    pub hydrated_cids: Vec<[u8; 32]>,
    /// Optional QUIC `ConnectionError` observed if the responder closed the connection
    /// (e.g. `ApplicationClosed` with code `403` and `b"channel-binding-mismatch"`).
    pub connection_close: Option<ConnectionError>,
}

/// Configuration for spawning a live offline-first `DaemonNode`.
///
/// Trust anchors (`KeyRegistry`, `trusted_witnesses`, `trusted_authenticators`, `root_did`,
/// gossip `TopicId`, and symmetric `mesh_gossip_key`) are bootstrapped exclusively from
/// `trust_manifest` (verified via [`crate::enrollment::RootTrustManifest::verify`]).
pub struct DaemonNodeConfig {
    pub did: Did,
    pub secret_seed: [u8; 32],
    /// Verified owner-root trust manifest bootstrapping keys, roles, and symmetric gossip key.
    pub trust_manifest: VerifiedTrustManifest,
    /// Initial `NodeState` parameters (`local_clock`, `known_epochs`, thresholds);
    /// `trusted_witnesses` and `trusted_authenticators` are overwritten from `trust_manifest`.
    pub initial_state: NodeState,
    pub transport_mode: TransportMode,
    pub transport_hook: Option<Arc<dyn TransportAdapterHook>>,
    pub clock: Arc<dyn Clock>,
    /// Initial peer `EndpointId`s to bootstrap gossip membership.
    pub gossip_bootstrap: Vec<EndpointId>,
    /// Optional pre-built `PolicyEngine` (defaults to `PolicyEngine::default_embedded()`).
    pub policy_engine: Option<Arc<PolicyEngine>>,
    /// Optional physical proximity `RangingSensor` for `DAEMON_WITNESS_ALPN` (fail-closed `Unavailable` if `None`).
    pub ranging_sensor: Option<Arc<dyn RangingSensor>>,
    /// Optional upper bound on timed nonce-echo distance-bounding RTT in nanoseconds
    /// (defaults to `DEFAULT_MAX_BOUND_RTT_NS`).
    pub max_bound_rtt_ns: Option<u64>,
}

impl fmt::Debug for DaemonNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonNodeConfig")
            .field("did", &self.did)
            .field("root_did", &self.trust_manifest.root_did())
            .field("transport_mode", &self.transport_mode)
            .field("gossip_bootstrap", &self.gossip_bootstrap)
            .field("has_ranging_sensor", &self.ranging_sensor.is_some())
            .field("max_bound_rtt_ns", &self.max_bound_rtt_ns)
            .finish_non_exhaustive()
    }
}

/// High-level facade owning an offline Iroh 1.7 `Endpoint`, single shared `Router`
/// (`DAEMON_AUTH_ALPN` + `DAEMON_WITNESS_ALPN` + `iroh_gossip::ALPN`), blinded CRDT
/// `GossipHandle`, `CidCache`, synchronized `KeyRotationLedger`, verified `VerifiedTrustManifest`,
/// and unmodified `sim-core` / `sim-policy` state.
#[derive(Debug)]
pub struct DaemonNode {
    did: Did,
    keypair: DaemonKeypair,
    trust_manifest: VerifiedTrustManifest,
    router: Router,
    gossip: GossipHandle,
    ctx: SharedDaemonContext,
    memory_lookup: Option<MemoryLookup>,
    mdns: Option<MdnsAddressLookup>,
    mdns_error: Option<String>,
}

impl DaemonNode {
    /// Bind an offline Iroh endpoint, bootstrap `KeyRegistry`, `trusted_witnesses`,
    /// `trusted_authenticators`, and `mesh_gossip_key` from `config.trust_manifest`, spawn
    /// `Gossip` + `DaemonAuthHandler` + `WitnessHandler` on one shared `Router`, and start
    /// the background blinded CRDT gossip & key-rotation worker.
    pub async fn spawn(config: DaemonNodeConfig) -> Result<Self, NodeError> {
        let keypair = DaemonKeypair::from_seed(config.did, config.secret_seed);
        let iroh_secret = SecretKey::from_bytes(&config.secret_seed);
        debug_assert_eq!(iroh_secret.public().as_bytes(), &keypair.public_key_bytes());

        let policy_engine = match config.policy_engine {
            Some(pe) => pe,
            None => Arc::new(PolicyEngine::default_embedded()?),
        };

        let ranging_sensor: Arc<dyn RangingSensor> = config
            .ranging_sensor
            .unwrap_or_else(|| Arc::new(StaticRangingSensor::unavailable()));

        let bound =
            bind_offline_endpoint(iroh_secret, config.transport_mode, config.transport_hook)
                .await?;

        // Bootstrap all cryptographic trust exclusively from the verified owner-root manifest.
        let registry = config.trust_manifest.build_key_registry();
        let mut initial_state = config.initial_state;
        sync_state_from_manifest(&mut initial_state, &config.trust_manifest);
        let root_did = Some(config.trust_manifest.root_did());
        let topic_id = revocation_topic_id(config.trust_manifest.root_did_bytes());
        let gossip_key_ring = Arc::new(RwLock::new(GossipKeyRing::new(
            config.trust_manifest.root_epoch(),
            *config.trust_manifest.mesh_gossip_key(),
        )));
        let root_ledger = Arc::new(RwLock::new(RootTrustLedger::new(
            config.trust_manifest.clone(),
        )));

        let ctx = SharedDaemonContext {
            state: Arc::new(RwLock::new(initial_state)),
            registry: Arc::new(RwLock::new(registry)),
            rotation_ledger: Arc::new(RwLock::new(KeyRotationLedger::new(root_did))),
            root_ledger: Arc::clone(&root_ledger),
            gossip_key_ring: Arc::clone(&gossip_key_ring),
            cache: Arc::new(RwLock::new(CidCache::new())),
            policy_engine,
            clock: config.clock,
            permitted_epochs: Arc::new(RwLock::new(BTreeSet::new())),
            revoked_full_cids: Arc::new(RwLock::new(BTreeSet::new())),
            session_binding_verifier: Arc::new(Ed25519SessionBindingVerifier),
        };

        let gossip_proto = Gossip::builder().spawn(bound.endpoint.clone());
        let auth_handler = DaemonAuthHandler::new(ctx.clone());
        let max_bound_rtt_ns = config.max_bound_rtt_ns.unwrap_or(DEFAULT_MAX_BOUND_RTT_NS);
        let witness_handler = WitnessHandler::with_max_bound_rtt_ns(
            keypair.clone(),
            ctx.clone(),
            ranging_sensor,
            max_bound_rtt_ns,
        );

        let router = Router::builder(bound.endpoint.clone())
            .accept(DAEMON_AUTH_ALPN, auth_handler)
            .accept(DAEMON_WITNESS_ALPN, witness_handler)
            .accept(iroh_gossip::ALPN, gossip_proto.clone())
            .spawn();

        let gossip = GossipHandle::subscribe_and_spawn(
            gossip_proto,
            topic_id,
            config.gossip_bootstrap,
            bound.endpoint.id(),
            gossip_key_ring,
            Arc::clone(&ctx.state),
            Arc::clone(&ctx.registry),
            Arc::clone(&ctx.rotation_ledger),
            root_ledger,
            Arc::clone(&ctx.cache),
            Arc::clone(&ctx.revoked_full_cids),
        )
        .await?;

        Ok(Self {
            did: config.did,
            keypair,
            trust_manifest: config.trust_manifest,
            router,
            gossip,
            ctx,
            memory_lookup: bound.memory_lookup,
            mdns: bound.mdns,
            mdns_error: bound.mdns_error,
        })
    }

    #[must_use]
    pub const fn did(&self) -> Did {
        self.did
    }

    #[must_use]
    pub const fn keypair(&self) -> &DaemonKeypair {
        &self.keypair
    }

    /// Return the currently active verified `VerifiedTrustManifest` (reflecting any root rotations).
    #[must_use]
    pub fn active_trust_manifest(&self) -> VerifiedTrustManifest {
        self.ctx
            .root_ledger
            .read()
            .expect("root_ledger lock")
            .active_manifest()
            .clone()
    }

    /// Return the currently active owner-root epoch.
    #[must_use]
    pub fn active_root_epoch(&self) -> u64 {
        self.ctx
            .root_ledger
            .read()
            .map_or(0, |rl| rl.active_epoch())
    }

    /// Return all recorded `sim_core::RootFaultEvidence` entries observed by this node.
    #[must_use]
    pub fn root_fault_evidence(&self) -> Vec<RootFaultEvidence> {
        self.ctx
            .root_ledger
            .read()
            .map_or_else(|_| Vec::new(), |rl| rl.root_fault_evidence().to_vec())
    }

    /// Return a cloned snapshot of this node's bounded `GossipKeyRing`.
    #[must_use]
    pub fn gossip_key_ring_snapshot(&self) -> GossipKeyRing {
        self.gossip.key_ring_snapshot()
    }

    /// Return the initial `VerifiedTrustManifest` used to boot this node.
    #[must_use]
    pub const fn trust_manifest(&self) -> &VerifiedTrustManifest {
        &self.trust_manifest
    }

    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }

    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.router.endpoint().id()
    }

    #[must_use]
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.router.endpoint().addr()
    }

    #[must_use]
    pub const fn memory_lookup(&self) -> Option<&MemoryLookup> {
        self.memory_lookup.as_ref()
    }

    #[must_use]
    pub const fn mdns(&self) -> Option<&MdnsAddressLookup> {
        self.mdns.as_ref()
    }

    #[must_use]
    pub fn mdns_error(&self) -> Option<&str> {
        self.mdns_error.as_deref()
    }

    #[must_use]
    pub const fn gossip(&self) -> &GossipHandle {
        &self.gossip
    }

    /// Register a peer's `EndpointAddr` in this node's loopback `MemoryLookup` (no-op in LAN mDNS mode).
    pub fn register_peer_addr(&self, addr: EndpointAddr) {
        if let Some(lookup) = &self.memory_lookup {
            lookup.add_endpoint_info(addr);
        }
    }

    /// Return the currently active Ed25519 verifying key for `did` from this node's `KeyRegistry`.
    #[must_use]
    pub fn registry_key(&self, did: Did) -> Option<VerifyingKey> {
        self.ctx
            .registry
            .read()
            .ok()
            .and_then(|r| r.get(did).copied())
    }

    /// Return the latest accepted key-rotation sequence number for `did` (`0` if unrotated).
    #[must_use]
    pub fn rotation_seq(&self, did: Did) -> u64 {
        self.ctx
            .rotation_ledger
            .read()
            .map_or(0, |l| l.current_seq(did))
    }

    /// Return the number of verified entries currently cached in `CidCache`.
    #[must_use]
    pub fn cid_cache_len(&self) -> usize {
        self.ctx.cid_cache_len()
    }

    /// Return a cloned snapshot of the current `NodeState`.
    #[must_use]
    pub fn state_snapshot(&self) -> NodeState {
        self.ctx.state_snapshot()
    }

    /// Return a cloned snapshot of all full 256-bit revoked delegation CIDs enforced by this node.
    #[must_use]
    pub fn revoked_full_cids_snapshot(&self) -> BTreeSet<Cid> {
        self.ctx.revoked_full_cids_snapshot()
    }

    /// Record a full 256-bit delegation `Cid` as revoked locally (without mutating `NodeState`'s
    /// 53-bit `revoked_cids` set), verifying full 256-bit defense-in-depth admission enforcement.
    pub fn record_revoked_full_cid(&self, cid: Cid) {
        if let Ok(mut set) = self.ctx.revoked_full_cids.write() {
            set.insert(cid);
        }
    }

    /// Sign a challenge-bound `SignedUserPresenceAttestation` at this node's current clock time.
    pub fn attest_user_presence(
        &self,
        subject: Did,
        challenge_cid: Cid,
        user_verified: bool,
    ) -> Result<SignedUserPresenceAttestation, CryptoError> {
        self.attest_user_presence_at(
            subject,
            challenge_cid,
            self.ctx.clock.now_unix_secs(),
            user_verified,
        )
    }

    /// Sign a challenge-bound `SignedUserPresenceAttestation` at an explicit `attested_at` timestamp.
    pub fn attest_user_presence_at(
        &self,
        subject: Did,
        challenge_cid: Cid,
        attested_at: Timestamp,
        user_verified: bool,
    ) -> Result<SignedUserPresenceAttestation, CryptoError> {
        SignedUserPresenceAttestation::sign(
            &self.keypair,
            UserPresenceBody {
                authenticator: self.did,
                subject,
                challenge_cid,
                attested_at,
                user_verified,
            },
        )
    }

    /// Broadcast a signed revocation notice via `iroh-gossip` (sealed in a 256 B blinded envelope).
    pub async fn broadcast_revocation(
        &self,
        revocation: SignedRevocation,
    ) -> Result<(), NodeError> {
        self.gossip.broadcast_revocation(revocation).await?;
        Ok(())
    }

    /// Broadcast signed equivocation `FaultEvidence` via `iroh-gossip` (sealed in a 256 B blinded envelope).
    pub async fn broadcast_fault_evidence(
        &self,
        evidence: SignedFaultEvidence,
    ) -> Result<(), NodeError> {
        self.gossip.broadcast_fault_evidence(evidence).await?;
        Ok(())
    }

    /// Broadcast an authenticated `KeyRotationRecord` via `iroh-gossip` (sealed in a 256 B blinded envelope).
    pub async fn broadcast_key_rotation(&self, record: KeyRotationRecord) -> Result<(), NodeError> {
        self.gossip.broadcast_key_rotation(record).await?;
        Ok(())
    }

    /// Broadcast signed `SignedRootFaultEvidence` via `iroh-gossip` (sealed in a 256 B blinded envelope).
    pub async fn broadcast_root_fault_evidence(
        &self,
        evidence: SignedRootFaultEvidence,
    ) -> Result<(), NodeError> {
        self.gossip.broadcast_root_fault_evidence(evidence).await?;
        Ok(())
    }

    /// Broadcast an active-root-signed `SignedRecoveryVeto` via `iroh-gossip` (sealed in a 256 B blinded envelope).
    pub async fn broadcast_recovery_veto(&self, veto: SignedRecoveryVeto) -> Result<(), NodeError> {
        self.gossip.broadcast_recovery_veto(veto).await?;
        Ok(())
    }

    /// Verify and instantly activate a pre-committed `RootSuccessorRotation` (`0` delay),
    /// rotating `mesh_gossip_key` with bounded overlap and immediately dropping omitted devices.
    pub fn apply_successor_rotation(
        &self,
        rotation: &RootSuccessorRotation,
    ) -> Result<RootTransitionOutcome, RootRecoveryError> {
        apply_successor_rotation(
            &self.ctx.state,
            &self.ctx.registry,
            &self.ctx.rotation_ledger,
            &self.ctx.root_ledger,
            &self.ctx.gossip_key_ring,
            &self.ctx.cache,
            rotation,
        )
    }

    /// Submit a mixed `Human` + `Device` guardian-quorum recovery proposal into the
    /// checkpoint-epoch challenge window (`recovery_delay_epochs`).
    pub fn propose_guardian_recovery(
        &self,
        proposal: &GuardianRecoveryProposal,
    ) -> Result<RootTransitionOutcome, RootRecoveryError> {
        propose_guardian_recovery(&self.ctx.state, &self.ctx.root_ledger, proposal)
    }

    /// Finalize and activate a pending unvetoed guardian recovery once `recovery_delay_epochs`
    /// checkpoint epochs have elapsed.
    pub fn finalize_guardian_recovery(&self) -> Result<RootTransitionOutcome, RootRecoveryError> {
        finalize_guardian_recovery(
            &self.ctx.state,
            &self.ctx.registry,
            &self.ctx.rotation_ledger,
            &self.ctx.root_ledger,
            &self.ctx.gossip_key_ring,
            &self.ctx.cache,
        )
    }

    /// Apply an active-root-signed `SignedRecoveryVeto` during the challenge window:
    /// burns the pending recovery attempt, enforces `veto_cooldown_epochs`, and emits `RootFaultEvidence`.
    pub fn apply_recovery_veto(
        &self,
        veto: &SignedRecoveryVeto,
    ) -> Result<RootFaultEvidence, RootRecoveryError> {
        apply_recovery_veto(&self.ctx.state, &self.ctx.root_ledger, veto)
    }

    /// Ingest a raw `RootTrustManifest` for same-epoch equivocation detection and rollback rejection.
    pub fn ingest_root_manifest(
        &self,
        candidate: &RootTrustManifest,
    ) -> Result<RootTransitionOutcome, RootRecoveryError> {
        ingest_root_manifest(&self.ctx.state, &self.ctx.root_ledger, candidate)
    }

    /// Heal a split-brain partition by verifying and applying an ordered chain of authenticated
    /// owner-root transitions to a higher verified `root_epoch`.
    pub fn heal_partition_with_transitions(
        &self,
        transitions: &[RootTransitionBundle],
    ) -> Result<RootTransitionOutcome, RootRecoveryError> {
        heal_partition_with_transitions(
            &self.ctx.state,
            &self.ctx.registry,
            &self.ctx.rotation_ledger,
            &self.ctx.root_ledger,
            &self.ctx.gossip_key_ring,
            &self.ctx.cache,
            transitions,
        )
    }

    /// Monotonically advance `NodeState.current_checkpoint_epoch` and prune expired keys
    /// from the bounded `GossipKeyRing`.
    pub fn advance_checkpoint_epoch(
        &self,
        new_checkpoint_epoch: u64,
    ) -> Result<u64, RootRecoveryError> {
        advance_checkpoint_epoch(
            &self.ctx.state,
            &self.ctx.gossip_key_ring,
            new_checkpoint_epoch,
        )
    }

    /// Verify and atomically apply a `KeyRotationRecord` to this node's synchronized
    /// `KeyRegistry`, `KeyRotationLedger`, `CidCache`, and `NodeState`.
    pub fn apply_key_rotation(
        &self,
        record: &KeyRotationRecord,
    ) -> Result<RotationOutcome, RotationError> {
        apply_key_rotation(
            &self.ctx.state,
            &self.ctx.registry,
            &self.ctx.rotation_ledger,
            &self.ctx.cache,
            record,
        )
    }

    /// Send a single `WitnessChallenge` to a peer witness `DaemonNode` over `DAEMON_WITNESS_ALPN`,
    /// completing the 2-step timed nonce-echo distance-bounding exchange.
    pub async fn request_witness_receipt(
        &self,
        target: impl Into<EndpointAddr>,
        challenge: WitnessChallenge,
    ) -> Result<(WitnessResponse, Option<ConnectionError>), WitnessError> {
        request_witness_over_quic(
            self.endpoint(),
            target.into(),
            challenge,
            Duration::from_secs(3),
        )
        .await
    }

    /// Send a single `WitnessChallenge` with an injected echo delay (for testing distance-bounding
    /// timeout enforcement on `DAEMON_WITNESS_ALPN`).
    pub async fn request_witness_receipt_with_echo_delay(
        &self,
        target: impl Into<EndpointAddr>,
        challenge: WitnessChallenge,
        echo_delay: Duration,
    ) -> Result<(WitnessResponse, Option<ConnectionError>), WitnessError> {
        request_witness_over_quic_with_echo_delay(
            self.endpoint(),
            target.into(),
            challenge,
            Duration::from_secs(3),
            echo_delay,
        )
        .await
    }

    /// Send a `0x02` Cold self-contained `CapabilityBundle` to `target`.
    pub async fn invoke_cold(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        bundle: &CapabilityBundle,
    ) -> Result<InvokeOutcome, NodeError> {
        let bundle_bytes = bundle.encode_dag_cbor()?;
        let frame = WireFrame::ColdBundle { meta, bundle_bytes };

        let conn = self
            .endpoint()
            .connect(target, DAEMON_AUTH_ALPN)
            .await
            .map_err(|e| NodeError::Connect(format!("{e:#}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NodeError::StreamOpen(format!("{e:#}")))?;

        let initial_wire_bytes = write_frame(&mut send, &frame).await?;
        let _ = send.finish();

        let (reply, _) = read_frame(&mut recv).await?;
        let receipt = match reply {
            WireFrame::PolicyReceipt(r) => r,
            other => return Err(NodeError::UnexpectedFrame(other.tag())),
        };

        let connection_close = if receipt
            .cedar_receipt
            .diagnostics
            .iter()
            .any(|d| d == "channel-binding-mismatch")
        {
            timeout(Duration::from_millis(500), conn.closed())
                .await
                .ok()
        } else {
            conn.close(0u32.into(), b"done");
            None
        };

        Ok(InvokeOutcome {
            receipt,
            initial_wire_bytes,
            hydration_wire_bytes: None,
            hydrated_cids: Vec::new(),
            connection_close,
        })
    }

    /// Send a `0x01` Warm `CompactCborBundle` to `target`, automatically completing
    /// 1-RTT blobs-only `0x03 NeedCidResponse` -> `0x05 HydrateBlobs` on the same bi-stream if needed.
    pub async fn invoke_warm(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        compact: &CompactCborBundle,
        local_blobs: &BTreeMap<[u8; 32], Vec<u8>>,
    ) -> Result<InvokeOutcome, NodeError> {
        self.invoke_warm_with_hydrator(target, meta, compact, |missing| {
            missing
                .iter()
                .filter_map(|cid| local_blobs.get(cid).cloned())
                .collect()
        })
        .await
    }

    /// Send a `0x01` Warm `CompactCborBundle` with a custom blobs-only hydration callback
    /// (useful for testing tampered or partial hydration payloads).
    pub async fn invoke_warm_with_hydrator<F>(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        compact: &CompactCborBundle,
        mut hydrate_fn: F,
    ) -> Result<InvokeOutcome, NodeError>
    where
        F: FnMut(&[[u8; 32]]) -> Vec<Vec<u8>>,
    {
        let compact_bundle_bytes = compact.encode_compact_cbor()?;
        let frame = WireFrame::WarmBundle {
            meta,
            compact_bundle_bytes,
        };

        let conn = self
            .endpoint()
            .connect(target, DAEMON_AUTH_ALPN)
            .await
            .map_err(|e| NodeError::Connect(format!("{e:#}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NodeError::StreamOpen(format!("{e:#}")))?;

        let initial_wire_bytes = write_frame(&mut send, &frame).await?;

        let (reply, _) = read_frame(&mut recv).await?;
        let (receipt, hydrated_cids, hydration_wire_bytes) = match reply {
            WireFrame::PolicyReceipt(r) => {
                let _ = send.finish();
                (r, Vec::new(), None)
            }
            WireFrame::NeedCidResponse(need) => {
                let blobs = hydrate_fn(&need.missing_cids);
                let hydrate_frame = WireFrame::HydrateBlobs(HydrateBlobs { blobs });
                let hydrate_bytes = write_frame(&mut send, &hydrate_frame).await?;
                let _ = send.finish();

                let (final_reply, _) = read_frame(&mut recv).await?;
                match final_reply {
                    WireFrame::PolicyReceipt(r) => (r, need.missing_cids, Some(hydrate_bytes)),
                    other => return Err(NodeError::UnexpectedFrame(other.tag())),
                }
            }
            other => return Err(NodeError::UnexpectedFrame(other.tag())),
        };

        let connection_close = if receipt
            .cedar_receipt
            .diagnostics
            .iter()
            .any(|d| d == "channel-binding-mismatch")
        {
            timeout(Duration::from_millis(500), conn.closed())
                .await
                .ok()
        } else {
            conn.close(0u32.into(), b"done");
            None
        };

        Ok(InvokeOutcome {
            receipt,
            initial_wire_bytes,
            hydration_wire_bytes,
            hydrated_cids,
            connection_close,
        })
    }

    /// Gracefully shut down the gossip worker and await `router.shutdown().await`.
    pub async fn shutdown(self) -> Result<(), NodeError> {
        self.gossip.abort_worker();
        self.router
            .shutdown()
            .await
            .map_err(|e| NodeError::Shutdown(format!("{e:#}")))
    }
}
