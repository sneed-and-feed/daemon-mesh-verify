//! `mesh-iroh` — Live offline-first Iroh 1.7 + `iroh-gossip` + LAN mDNS transport shell
//! wired directly to the unmodified `sim-core` cryptographic/kernel mirror and `sim-policy`
//! Cedar 4.15 authorization engine.

#![forbid(unsafe_code)]

pub mod app_policy;
pub mod cache;
pub mod chiral_dyadic;
pub mod enrollment;
pub mod gossip;
pub mod handler;
pub mod pool;
pub mod pq_transport;
pub mod root_recovery;
pub mod rotation;
pub mod store;
pub mod transport;
pub mod wire;
pub mod witness;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::ConnectionError;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use iroh_gossip::Gossip;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use sim_core::{
    AgileKeypair, CapabilityBundle, Cid, CompactCborBundle, CryptoError, DaemonKeypair, Did, Hash,
    NodeState, PublicKeyMaterial, RootFaultEvidence, SigAlg, SignatureMaterial, SignedRecoveryVeto,
    SignedRevocation, SignedUserPresenceAttestation, SignerBackend, Timestamp, UserPresenceBody,
    merge_equivocators, merge_revocations, to_dag_cbor,
};
use sim_policy::PolicyEngine;
use thiserror::Error;
use tokio::time::timeout;
#[cfg(feature = "pq-mldsa")]
use zeroize::Zeroizing;

pub use mesh_codec::session::{
    AuthSessionEvent, AuthSessionMachine, AuthSessionOutput, AuthSessionState, ByteCidAuthSession,
    WitnessOutcome, WitnessSessionEvent, WitnessSessionMachine, WitnessSessionState,
};
pub use mesh_codec::wire_cell::{
    CELL_COLD_BYTES, CELL_MAX_BYTES, CELL_PQ_COLD_BYTES, CELL_PQ_MAX_BYTES, CELL_PQ_WARM_BYTES,
    CELL_WARM_BYTES, WireProfile,
};

pub use crate::app_policy::{
    AppCedarEngine, AppPolicyContext, AppPolicyDecision, AppPolicyError, AuthPolicyMode,
    EMBEDDED_APP_SCHEMA,
};
use crate::cache::CidCache;
pub use crate::chiral_dyadic::{
    ChiralDyadicCell64, DYADIC_SHELLS, HelicalPhaseT2, HelicalTopologyError, HelicalTorusTopology,
    Q12_ONE, Q16_ONE, gcd_usize, helical_torus_neighbor_indices, select_optimal_coprime_chord,
};
use crate::enrollment::{EnrollmentError, RootTrustManifest, VerifiedTrustManifest};
use crate::gossip::{
    ArtifactFetchHandler, ArtifactStore, BlindedGossipEnvelope, CID_ANNOUNCE_KIND_REVOCATION,
    DAEMON_ARTIFACT_ALPN, GossipDelta, GossipError, GossipHandle, GossipKeyRing,
    MAX_ARTIFACT_BYTES, SignedFaultEvidence, SignedRootFaultEvidence, revocation_topic_id,
};
pub use crate::gossip::{
    BLINDED_GOSSIP_RATCHET_AAD_BYTES, BLINDED_GOSSIP_RATCHET_SALT_BYTES,
    BLINDED_GOSSIP_SENDER_SALT_BYTES, BLINDED_GOSSIP_SENDER_TAG_BYTES,
    CID_ANNOUNCE_KIND_GOSSIP_REKEY, DOMAIN_GOSSIP_PQ_REKEY, DOMAIN_GOSSIP_RATCHET,
    DOMAIN_GOSSIP_REKEY_CHAIN, DOMAIN_GOSSIP_SENDER_RATCHET, DOMAIN_GOSSIP_SENDER_TAG_KEY,
    DOMAIN_GOSSIP_STATIC_SUBROOT, GossipKeyMode, MAX_RATCHET_SKIP, PreparedSenderRatchetOpen,
    RecvRatchetState, ct_eq_4, derive_blinded_sender_tag, derive_sender_ratchet_root,
    derive_static_subroot, encode_ratchet_nonce, encode_sender_ratchet_nonce, epoch_step_aad_bytes,
    extract_ratchet_salt_from_nonce, extract_ratchet_step_from_nonce,
    extract_sender_salt_from_nonce, extract_sender_tag_from_nonce, fetch_artifact_over_quic_pooled,
};
#[cfg(feature = "pq-mldsa")]
pub use crate::gossip::{
    GossipKemKeypair, GossipRekeyBundle, GossipRekeyRecipient, MLKEM768_CIPHERTEXT_BYTES,
    MLKEM768_ENCAP_KEY_BYTES, MLKEM768_SEED_BYTES, MLKEM768_SHARED_SECRET_BYTES,
};
use crate::handler::{DaemonAuthHandler, SharedDaemonContext};
pub use crate::handler::{Ed25519SessionBindingVerifier, SessionBinding, SessionBindingVerifier};
pub use crate::pool::{MAX_POOLED_CONNECTIONS, QuicConnectionPool};
pub use crate::pq_transport::{
    DOMAIN_TLS_EXPORTER_BINDING, PqEnforcementPolicy, PqTransportError, TLS_EXPORTER_LABEL,
    TlsExporterSessionBindingVerifier, classical_only_crypto_provider,
    export_session_binding_token, is_pq_kem_negotiated, negotiated_kx_group,
    pq_only_crypto_provider, sign_tls_exporter_binding, sign_tls_exporter_binding_with_backend,
    verify_tls_exporter_binding,
};
use crate::root_recovery::{
    GuardianRecoveryProposal, RootRecoveryError, RootSuccessorRotation, RootTransitionBundle,
    RootTransitionOutcome, RootTrustLedger, advance_checkpoint_epoch, apply_recovery_veto,
    apply_successor_rotation, finalize_guardian_recovery, heal_partition_with_transitions,
    ingest_root_manifest, propose_guardian_recovery, sync_state_from_manifest,
};
use crate::rotation::{
    KeyRotationLedger, KeyRotationRecord, RotationError, RotationOutcome, apply_key_rotation,
};
pub use crate::store::{
    AsyncJournalFlusher, CHECKPOINT_FILENAME, CHECKPOINT_TMP_FILENAME,
    COMPACTED_JOURNAL_HEADER_BYTES, COMPACTED_JOURNAL_MAGIC, DOMAIN_DURABLE_JOURNAL_CHAIN,
    DOMAIN_DURABLE_ROLLBACK_SEAL, DOMAIN_DURABLE_SNAPSHOT_DIGEST, DurableGossipState,
    DurableJournalEntry, DurableNodeStore, DurableRecoveryStats, DurableRecvRatchetState,
    DurableSecuritySnapshot, JOURNAL_FILENAME, JOURNAL_TMP_FILENAME, MAX_JOURNAL_ENTRY_BYTES,
    RecoveredState, RollbackSeal, SealedCheckpoint, StoreError,
};
use crate::transport::{
    TransportAdapterHook, TransportError, TransportMode, bind_offline_endpoint_with_crypto_provider,
};
use crate::wire::{
    DAEMON_AUTH_ALPN, HydrateBlobs, InvokeMeta, PolicyReceiptFrame, PqWarmBundle, WireFrame,
    WireFrameError, read_frame_with_profile, write_frame_with_profile,
};
pub use crate::witness::request_witness_pooled;
use crate::witness::{
    Clock, DAEMON_WITNESS_ALPN, DEFAULT_MAX_BOUND_RTT_NS, RangingSensor, StaticRangingSensor,
    WitnessChallenge, WitnessError, WitnessHandler, WitnessResponse,
    request_witness_over_quic_with_echo_delay,
};

/// Errors surfaced by `DaemonNode` lifecycle and client invocation helpers.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("enrollment manifest error: {0}")]
    Enrollment(#[from] EnrollmentError),
    #[error("transport setup failed: {0}")]
    Transport(#[from] TransportError),
    #[error("post-quantum transport error: {0}")]
    PqTransport(#[from] PqTransportError),
    #[error("cryptographic signing or verification error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("policy engine initialization failed: {0}")]
    Policy(#[from] sim_policy::PolicyError),
    #[error("gossip initialization or broadcast failed: {0}")]
    Gossip(#[from] GossipError),
    #[error("key rotation failed: {0}")]
    Rotation(#[from] RotationError),
    #[error("owner-root recovery or rotation failed: {0}")]
    RootRecovery(#[from] RootRecoveryError),
    #[error("durable state store error: {0}")]
    Store(#[from] StoreError),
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
    /// Optional pluggable L7 channel-binding verifier (defaults to `Ed25519SessionBindingVerifier`).
    pub session_binding_verifier: Option<Arc<dyn SessionBindingVerifier>>,
    /// Opt-in post-quantum transport, root, signature-tier, and wire-framing enforcement policy
    /// (defaults to `PqEnforcementPolicy::default()` / `WireProfile::ClassicBle`).
    pub pq_policy: PqEnforcementPolicy,
    /// Optional custom `rustls::crypto::CryptoProvider`. When `None` and `pq_policy.require_pq_kem`
    /// is `true`, automatically configures `pq_only_crypto_provider()`.
    pub crypto_provider: Option<Arc<rustls::crypto::CryptoProvider>>,
    /// Optional directory for crash-safe durable state persistence (`journal.cbor` + `checkpoint.cbor`).
    pub durable_dir: Option<PathBuf>,
    /// Optional signing backend (e.g., `MockHardwareEnclaveSigner`) used to sign and verify
    /// monotonic hardware-counter [`RollbackSeal`]s on durable checkpoints.
    pub signer_backend: Option<Arc<dyn SignerBackend>>,
    /// Symmetric gossip key retention mode (`StaticCompat` default, or `RatchetStrict` with zero
    /// static key retained in RAM).
    pub gossip_key_mode: GossipKeyMode,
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
            .field(
                "has_session_binding_verifier",
                &self.session_binding_verifier.is_some(),
            )
            .field("pq_policy", &self.pq_policy)
            .field("has_crypto_provider", &self.crypto_provider.is_some())
            .field("durable_dir", &self.durable_dir)
            .field("has_signer_backend", &self.signer_backend.is_some())
            .field("gossip_key_mode", &self.gossip_key_mode)
            .finish_non_exhaustive()
    }
}

/// High-level facade owning an offline Iroh 1.7 `Endpoint`, single shared `Router`
/// (`DAEMON_AUTH_ALPN` + `DAEMON_WITNESS_ALPN` + `DAEMON_ARTIFACT_ALPN` + `iroh_gossip::ALPN`),
/// blinded CRDT `GossipHandle`, `CidCache`, synchronized `KeyRotationLedger`, verified
/// `VerifiedTrustManifest`, optional crash-safe `DurableNodeStore`, and unmodified
/// `sim-core` / `sim-policy` state.
pub struct DaemonNode {
    did: Did,
    keypair: DaemonKeypair,
    trust_manifest: VerifiedTrustManifest,
    router: Router,
    gossip: GossipHandle,
    ctx: SharedDaemonContext,
    conn_pool: Arc<QuicConnectionPool>,
    durable_store: Option<Arc<Mutex<DurableNodeStore>>>,
    signer_backend: Option<Arc<dyn SignerBackend>>,
    durable_recovery_stats: Option<DurableRecoveryStats>,
    memory_lookup: Option<MemoryLookup>,
    mdns: Option<MdnsAddressLookup>,
    mdns_error: Option<String>,
}

impl fmt::Debug for DaemonNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonNode")
            .field("did", &self.did)
            .field("has_durable_store", &self.durable_store.is_some())
            .field("has_signer_backend", &self.signer_backend.is_some())
            .field("durable_recovery_stats", &self.durable_recovery_stats)
            .field("mdns_error", &self.mdns_error)
            .finish_non_exhaustive()
    }
}

fn apply_durable_snapshot(
    state: &mut NodeState,
    revoked_full_cids: &mut BTreeSet<Cid>,
    rotation_ledger: &mut KeyRotationLedger,
    gossip_key_ring: &mut GossipKeyRing,
    snap: &DurableSecuritySnapshot,
) {
    if snap.root_epoch > state.active_root_epoch {
        state.active_root_epoch = snap.root_epoch;
    }
    if snap.current_checkpoint_epoch > state.current_checkpoint_epoch {
        state.current_checkpoint_epoch = snap.current_checkpoint_epoch;
    }
    if !snap.revoked_cids.is_empty() || !snap.revoked_dids.is_empty() {
        let mut hashes = Vec::with_capacity(snap.revoked_cids.len());
        for &cid in &snap.revoked_cids {
            revoked_full_cids.insert(cid);
            hashes.push(Hash::from(cid));
        }
        let dids: Vec<Did> = snap.revoked_dids.iter().copied().collect();
        *state = merge_revocations(state, &hashes, &dids);
    }
    if !snap.quarantined_dids.is_empty() {
        let q: Vec<Did> = snap.quarantined_dids.iter().copied().collect();
        *state = merge_equivocators(state, &q);
    }
    for (&did, &seq) in &snap.key_rotation_seqs {
        rotation_ledger.restore_seq(did, seq);
    }
    gossip_key_ring.restore_durable_state(&snap.gossip_state);
}

fn replay_durable_entry(
    state: &mut NodeState,
    revoked_full_cids: &mut BTreeSet<Cid>,
    rotation_ledger: &mut KeyRotationLedger,
    gossip_key_ring: &mut GossipKeyRing,
    entry: &DurableJournalEntry,
) {
    match entry {
        DurableJournalEntry::SetRootEpoch(epoch) => {
            if *epoch > state.active_root_epoch {
                state.active_root_epoch = *epoch;
            }
        }
        DurableJournalEntry::SetCheckpointEpoch(cp) => {
            if *cp > state.current_checkpoint_epoch {
                state.current_checkpoint_epoch = *cp;
            }
        }
        DurableJournalEntry::AddRevocation(cid) => {
            revoked_full_cids.insert(*cid);
            *state = merge_revocations(state, &[Hash::from(*cid)], &[]);
        }
        DurableJournalEntry::AddRevokedDid(did) => {
            *state = merge_revocations(state, &[], &[*did]);
        }
        DurableJournalEntry::QuarantineDid(did) => {
            *state = merge_equivocators(state, &[*did]);
        }
        DurableJournalEntry::AdvanceKeyRotation { did, seq } => {
            rotation_ledger.restore_seq(*did, *seq);
        }
        DurableJournalEntry::ConsumeRatchetStep { sender, step } => {
            gossip_key_ring.replay_consumed_ratchet_step(*sender, *step);
        }
        DurableJournalEntry::Checkpoint(snap) => {
            apply_durable_snapshot(
                state,
                revoked_full_cids,
                rotation_ledger,
                gossip_key_ring,
                snap,
            );
        }
    }
}

impl DaemonNode {
    /// Bind an offline Iroh endpoint, bootstrap `KeyRegistry`, `trusted_witnesses`,
    /// `trusted_authenticators`, enrolled peer sender-key chains, and `mesh_gossip_key` from
    /// `config.trust_manifest`, recover any crash-safe durable state (rejecting hardware-counter
    /// rollbacks fail-closed), spawn `Gossip` + `DaemonAuthHandler` + `WitnessHandler` +
    /// `ArtifactFetchHandler` on one shared `Router`, and start the background blinded CRDT
    /// gossip & key-rotation worker.
    pub async fn spawn(config: DaemonNodeConfig) -> Result<Self, NodeError> {
        Self::spawn_with_policy_mode(config, AuthPolicyMode::default()).await
    }

    /// Same as [`DaemonNode::spawn`] with an explicit [`AuthPolicyMode`] (for example,
    /// `AuthPolicyMode::FastKernelWithAppCedar(Some(app_engine))` or
    /// `AuthPolicyMode::FullProtocolCedar`).
    pub async fn spawn_with_policy_mode(
        config: DaemonNodeConfig,
        policy_mode: AuthPolicyMode,
    ) -> Result<Self, NodeError> {
        let keypair = DaemonKeypair::from_seed(config.did, config.secret_seed);
        let iroh_secret = SecretKey::from_bytes(&config.secret_seed);
        debug_assert_eq!(iroh_secret.public().as_bytes(), &keypair.public_key_bytes());

        // Bootstrap all cryptographic trust exclusively from the verified owner-root manifest.
        let registry = config.trust_manifest.build_key_registry();
        let mut initial_state = config.initial_state;
        sync_state_from_manifest(&mut initial_state, &config.trust_manifest);
        let root_did = Some(config.trust_manifest.root_did());
        let topic_id = revocation_topic_id(config.trust_manifest.root_did_bytes());

        // Populate enrolled peers (all enrolled devices + guardians + root) for N >= 3 per-sender Sender Keys.
        let mut enrolled_peers = config.trust_manifest.enrolled_dids();
        enrolled_peers.insert(config.trust_manifest.root_did());
        for g in config.trust_manifest.guardians() {
            enrolled_peers.insert(g.did);
        }
        let mut gossip_key_ring_val = GossipKeyRing::new_for_mesh(
            config.trust_manifest.root_epoch(),
            *config.trust_manifest.mesh_gossip_key(),
            config.did,
            enrolled_peers,
            config.gossip_key_mode,
        );
        let mut rotation_ledger_val = KeyRotationLedger::new(root_did);
        let mut revoked_full_cids_val: BTreeSet<Cid> = BTreeSet::new();

        // Open and verify crash-safe durable state BEFORE binding network endpoints so
        // rollback attacks fail closed immediately without exposing any socket.
        let (durable_store, durable_recovery_stats) = if let Some(dir) = config.durable_dir {
            let verify_pk = config.signer_backend.as_ref().map(|s| s.public_key());
            let min_hw_counter = config
                .signer_backend
                .as_ref()
                .and_then(|s| s.hardware_attestation())
                .map_or(0, |a| a.sign_counter);
            let (store, recovered) =
                DurableNodeStore::open(&dir, verify_pk.as_ref(), min_hw_counter)?;
            if let Some(ref snap) = recovered.checkpoint {
                apply_durable_snapshot(
                    &mut initial_state,
                    &mut revoked_full_cids_val,
                    &mut rotation_ledger_val,
                    &mut gossip_key_ring_val,
                    snap,
                );
            }
            for entry in &recovered.tail_entries {
                replay_durable_entry(
                    &mut initial_state,
                    &mut revoked_full_cids_val,
                    &mut rotation_ledger_val,
                    &mut gossip_key_ring_val,
                    entry,
                );
            }
            (Some(Arc::new(Mutex::new(store))), Some(recovered.stats))
        } else {
            (None, None)
        };

        let policy_engine = match config.policy_engine {
            Some(pe) => pe,
            None => Arc::new(PolicyEngine::default_embedded()?),
        };

        let ranging_sensor: Arc<dyn RangingSensor> = config
            .ranging_sensor
            .unwrap_or_else(|| Arc::new(StaticRangingSensor::unavailable()));

        let crypto_provider = config.crypto_provider.or_else(|| {
            config
                .pq_policy
                .require_pq_kem
                .then(pq_only_crypto_provider)
        });

        let bound = bind_offline_endpoint_with_crypto_provider(
            iroh_secret,
            config.transport_mode,
            config.transport_hook,
            crypto_provider,
        )
        .await?;

        let gossip_key_ring = Arc::new(RwLock::new(gossip_key_ring_val));
        let root_ledger = Arc::new(RwLock::new(RootTrustLedger::new(
            config.trust_manifest.clone(),
        )));
        let artifact_store = Arc::new(RwLock::new(ArtifactStore::new()));
        let session_binding_verifier = config
            .session_binding_verifier
            .unwrap_or_else(|| Arc::new(Ed25519SessionBindingVerifier));

        let ctx = SharedDaemonContext {
            state: Arc::new(RwLock::new(initial_state)),
            registry: Arc::new(RwLock::new(registry)),
            rotation_ledger: Arc::new(RwLock::new(rotation_ledger_val)),
            root_ledger: Arc::clone(&root_ledger),
            gossip_key_ring: Arc::clone(&gossip_key_ring),
            cache: Arc::new(RwLock::new(CidCache::new())),
            artifact_store: Arc::clone(&artifact_store),
            policy_engine,
            clock: config.clock,
            permitted_epochs: Arc::new(RwLock::new(BTreeSet::new())),
            revoked_full_cids: Arc::new(RwLock::new(revoked_full_cids_val)),
            session_binding_verifier,
            pq_policy: config.pq_policy,
            policy_mode,
            revoked_cid_expiries: Arc::new(RwLock::new(BTreeMap::new())),
        };

        let conn_pool = Arc::new(QuicConnectionPool::new());
        let gossip_proto = Gossip::builder().spawn(bound.endpoint.clone());
        let auth_handler = DaemonAuthHandler::new(ctx.clone());
        let max_bound_rtt_ns = config.max_bound_rtt_ns.unwrap_or(DEFAULT_MAX_BOUND_RTT_NS);
        let witness_handler = WitnessHandler::with_max_bound_rtt_ns(
            keypair.clone(),
            ctx.clone(),
            ranging_sensor,
            max_bound_rtt_ns,
        );
        let artifact_handler = ArtifactFetchHandler::new(
            Arc::clone(&ctx.artifact_store),
            config.pq_policy.require_pq_kem,
        );

        let router = Router::builder(bound.endpoint.clone())
            .accept(DAEMON_AUTH_ALPN, auth_handler)
            .accept(DAEMON_WITNESS_ALPN, witness_handler)
            .accept(DAEMON_ARTIFACT_ALPN, artifact_handler)
            .accept(iroh_gossip::ALPN, gossip_proto.clone())
            .spawn();

        let gossip = GossipHandle::subscribe_and_spawn_with_store_and_pool(
            gossip_proto,
            bound.endpoint.clone(),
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
            artifact_store,
            durable_store.clone(),
            Some(Arc::clone(&conn_pool)),
        )
        .await?;

        Ok(Self {
            did: config.did,
            keypair,
            trust_manifest: config.trust_manifest,
            router,
            gossip,
            ctx,
            conn_pool,
            durable_store,
            signer_backend: config.signer_backend,
            durable_recovery_stats,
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

    /// Return this node's shared bounded LRU [`QuicConnectionPool`].
    #[must_use]
    pub const fn connection_pool(&self) -> &Arc<QuicConnectionPool> {
        &self.conn_pool
    }

    /// Return a reference to this node's internal [`SharedDaemonContext`].
    #[must_use]
    pub const fn shared_context(&self) -> &SharedDaemonContext {
        &self.ctx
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

    /// Return the currently active owner-root signature algorithm (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`).
    #[must_use]
    pub fn active_root_alg(&self) -> SigAlg {
        self.ctx
            .root_ledger
            .read()
            .map_or(SigAlg::Ed25519, |rl| rl.active_root_alg())
    }

    /// Return this node's configured `PqEnforcementPolicy`.
    #[must_use]
    pub const fn pq_policy(&self) -> PqEnforcementPolicy {
        self.ctx.pq_policy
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

    /// Return the currently active crypto-agile `PublicKeyMaterial` for `did` from this node's `KeyRegistry`.
    #[must_use]
    pub fn registry_agile_key(&self, did: Did) -> Option<PublicKeyMaterial> {
        self.ctx
            .registry
            .read()
            .ok()
            .and_then(|r| r.get_agile(did).cloned())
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

    /// Return the configured [`GossipKeyMode`] (`StaticCompat` or `RatchetStrict`).
    #[must_use]
    pub fn gossip_key_mode(&self) -> GossipKeyMode {
        self.ctx
            .gossip_key_ring
            .read()
            .map_or(GossipKeyMode::StaticCompat, |kr| kr.mode())
    }

    /// Return durable recovery statistics recorded when this node booted, or `None` if in-memory.
    #[must_use]
    pub const fn durable_recovery_stats(&self) -> Option<DurableRecoveryStats> {
        self.durable_recovery_stats
    }

    /// Build a [`DurableSecuritySnapshot`] capturing this node's current monotonic security state
    /// and advanced forward-secret ratchet chains (strictly excluding any unratcheted `k_0`).
    #[must_use]
    pub fn durable_security_snapshot(&self) -> DurableSecuritySnapshot {
        let (root_epoch, current_checkpoint_epoch, state_revoked_dids, quarantined_dids) =
            match self.ctx.state.read() {
                Ok(st) => (
                    st.active_root_epoch,
                    st.current_checkpoint_epoch,
                    st.revoked_dids.iter().copied().collect::<BTreeSet<Did>>(),
                    st.equivocators.iter().copied().collect::<BTreeSet<Did>>(),
                ),
                Err(_) => (0, 0, BTreeSet::new(), BTreeSet::new()),
            };
        let key_rotation_seqs = self
            .ctx
            .rotation_ledger
            .read()
            .map_or_else(|_| BTreeMap::new(), |l| l.all_seqs());
        let gossip_state = self.ctx.gossip_key_ring.read().map_or_else(
            |_| DurableGossipState::default(),
            |kr| kr.to_durable_state(),
        );
        let revoked_cids = self.ctx.revoked_full_cids_snapshot();

        DurableSecuritySnapshot {
            root_epoch,
            current_checkpoint_epoch,
            revoked_cids,
            revoked_dids: state_revoked_dids,
            quarantined_dids,
            key_rotation_seqs,
            gossip_state,
        }
    }

    /// Atomically persist and rollback-seal (`checkpoint.cbor.tmp -> sync_all() -> rename`)
    /// the current [`DurableSecuritySnapshot`] via this node's configured [`SignerBackend`].
    ///
    /// Returns `Ok(Some(seal))` when signed, or `Ok(None)` when `durable_dir` or `signer_backend`
    /// is not configured.
    pub fn checkpoint_durable_state(&self) -> Result<Option<RollbackSeal>, NodeError> {
        let Some(ref store_lock) = self.durable_store else {
            return Ok(None);
        };
        let snapshot = self.durable_security_snapshot();
        let mut store = store_lock.lock().map_err(|_| {
            NodeError::Store(StoreError::Io(std::io::Error::other(
                "durable store lock poisoned",
            )))
        })?;
        let seal = store.write_checkpoint(&snapshot, self.signer_backend.as_deref())?;
        Ok(seal)
    }

    /// Atomically persist and rollback-seal (`checkpoint.cbor.tmp -> sync_all() -> rename`)
    /// the current [`DurableSecuritySnapshot`] via this node's configured [`SignerBackend`],
    /// then compact `journal.cbor` down to its 44-byte `DMJ1` anchor header.
    pub fn checkpoint_durable_state_and_compact(&self) -> Result<Option<RollbackSeal>, NodeError> {
        let Some(ref store_lock) = self.durable_store else {
            return Ok(None);
        };
        let snapshot = self.durable_security_snapshot();
        let mut store = store_lock.lock().map_err(|_| {
            NodeError::Store(StoreError::Io(std::io::Error::other(
                "durable store lock poisoned",
            )))
        })?;
        let seal = store.write_checkpoint_and_compact(&snapshot, self.signer_backend.as_deref())?;
        Ok(seal)
    }

    fn append_durable_entry(&self, entry: &DurableJournalEntry) {
        if let Some(ref store_lock) = self.durable_store
            && let Ok(mut store) = store_lock.lock()
        {
            let _ = store.append(entry);
        }
    }

    /// Record a full 256-bit delegation `Cid` as revoked locally (without mutating `NodeState`'s
    /// native 256-bit `Hash` `revoked_cids` set), verifying full 256-bit defense-in-depth admission enforcement.
    pub fn record_revoked_full_cid(&self, cid: Cid) {
        if let Ok(mut set) = self.ctx.revoked_full_cids.write() {
            set.insert(cid);
        }
        self.append_durable_entry(&DurableJournalEntry::AddRevocation(cid));
    }

    /// Record a full 256-bit delegation `Cid` as revoked locally with an explicit expiry
    /// timestamp (`expiry_unix_secs`) so expired revocations can later be reclaimed by
    /// [`DaemonNode::prune_expired_revocations`].
    pub fn record_revoked_full_cid_with_expiry(&self, cid: Cid, expiry_unix_secs: u64) {
        if let Ok(mut set) = self.ctx.revoked_full_cids.write() {
            set.insert(cid);
        }
        if let Ok(mut expiries) = self.ctx.revoked_cid_expiries.write() {
            expiries.insert(cid, expiry_unix_secs);
        }
        if let Ok(mut st) = self.ctx.state.write() {
            *st = merge_revocations(&st, &[Hash::from(cid)], &[]);
        }
        self.append_durable_entry(&DurableJournalEntry::AddRevocation(cid));
    }

    /// Reclaim revoked delegation CIDs whose recorded expiry timestamp is strictly less than
    /// `now_unix_secs`, returning the number of pruned entries.
    pub fn prune_expired_revocations(&self, now_unix_secs: u64) -> usize {
        self.ctx.prune_expired_revocations(now_unix_secs)
    }

    /// Synchronously evaluate a local [`CapabilityBundle`] against this node's
    /// [`SharedDaemonContext`], [`SessionBindingVerifier`], and configured [`AuthPolicyMode`]
    /// (with optional application-layer [`AppPolicyContext`]).
    ///
    /// Returns `(PolicyReceiptFrame, is_channel_binding_mismatch, permitted_epoch_cid)`.
    #[must_use]
    pub fn evaluate_local_bundle(
        &self,
        binding: &SessionBinding,
        meta: &InvokeMeta,
        bundle: &CapabilityBundle,
        app_ctx: Option<&AppPolicyContext>,
    ) -> (PolicyReceiptFrame, bool, Option<Cid>) {
        let handler = DaemonAuthHandler::new(self.ctx.clone());
        handler.evaluate_bundle_with_app_context(binding, meta, bundle, &[], app_ctx)
    }

    /// Authenticate and apply a raw 256-byte [`BlindedGossipEnvelope`] directly to this node's
    /// local security state, key registry, revocation set, and durable journal (without requiring
    /// `iroh-gossip` delivery — e.g. for off-grid radio / LoRa packet injection).
    pub fn ingest_raw_gossip_envelope(&self, raw: &[u8]) -> Result<GossipDelta, GossipError> {
        let current_cp = self
            .ctx
            .state
            .read()
            .map_err(|_| GossipError::Api("state lock poisoned".to_owned()))?
            .current_checkpoint_epoch;

        enum ReadOpenOutcome {
            Opened(GossipDelta),
            PreparedSender(PreparedSenderRatchetOpen),
            LegacyRatchetCandidate(GossipKeyRing),
            Rejected(GossipError),
        }

        let read_outcome = {
            let kr = self
                .ctx
                .gossip_key_ring
                .read()
                .map_err(|_| GossipError::Api("gossip_key_ring lock poisoned".to_owned()))?;
            let open_static_or_overlap = match kr.mode() {
                GossipKeyMode::StaticCompat => kr.open_envelope(raw, current_cp),
                GossipKeyMode::RatchetStrict => kr.open_overlap_envelope(raw, current_cp),
            };
            match open_static_or_overlap {
                Ok((d, _matched_epoch, _overlap)) => ReadOpenOutcome::Opened(d),
                Err(GossipError::AuthenticationFailed) => {
                    if kr.sender_keys_enabled() {
                        match kr.prepare_sender_ratchet_open(raw) {
                            Ok(prepared) => ReadOpenOutcome::PreparedSender(prepared),
                            Err(err) => ReadOpenOutcome::Rejected(err),
                        }
                    } else {
                        ReadOpenOutcome::LegacyRatchetCandidate(kr.clone())
                    }
                }
                Err(err) => ReadOpenOutcome::Rejected(err),
            }
        };

        let mut journal_entries: Vec<DurableJournalEntry> = Vec::new();
        let delta = match read_outcome {
            ReadOpenOutcome::Opened(d) => d,
            ReadOpenOutcome::PreparedSender(prepared) => {
                let mut kr =
                    self.ctx.gossip_key_ring.write().map_err(|_| {
                        GossipError::Api("gossip_key_ring lock poisoned".to_owned())
                    })?;
                let (d, _ep, sender_did, step) = match kr.commit_prepared_sender_ratchet(prepared) {
                    Ok(ok) => ok,
                    Err(GossipError::AuthenticationFailed) => {
                        kr.open_sender_ratcheted_envelope(raw)?
                    }
                    Err(err) => return Err(err),
                };
                journal_entries.push(DurableJournalEntry::ConsumeRatchetStep {
                    sender: sender_did,
                    step,
                });
                d
            }
            ReadOpenOutcome::LegacyRatchetCandidate(mut key_ring_snap) => {
                let _ = key_ring_snap.open_ratcheted_envelope(raw)?;
                let mut kr =
                    self.ctx.gossip_key_ring.write().map_err(|_| {
                        GossipError::Api("gossip_key_ring lock poisoned".to_owned())
                    })?;
                let (d, _ep, _step) = kr.open_ratcheted_envelope(raw)?;
                d
            }
            ReadOpenOutcome::Rejected(err) => return Err(err),
        };

        match &delta {
            GossipDelta::RevocationNotice(rev) => {
                let reg_snapshot = self
                    .ctx
                    .registry
                    .read()
                    .map_err(|_| GossipError::Api("registry lock poisoned".to_owned()))?
                    .clone();
                rev.verify_agile_with_registry(&reg_snapshot)?;
                if let Some(full_cid) = rev.body.target_cid {
                    self.ctx
                        .revoked_full_cids
                        .write()
                        .map_err(|_| {
                            GossipError::Api("revoked_full_cids lock poisoned".to_owned())
                        })?
                        .insert(full_cid);
                    journal_entries.push(DurableJournalEntry::AddRevocation(full_cid));
                }
                if let Some(target_did) = rev.body.target_did {
                    journal_entries.push(DurableJournalEntry::AddRevokedDid(target_did));
                }
                let cids: Vec<Hash> = rev.body.target_cid.into_iter().map(Hash::from).collect();
                let dids: Vec<Did> = rev.body.target_did.into_iter().collect();
                let mut st = self
                    .ctx
                    .state
                    .write()
                    .map_err(|_| GossipError::Api("state lock poisoned".to_owned()))?;
                *st = merge_revocations(&st, &cids, &dids);
            }
            GossipDelta::FaultEvidenceNotice(fault) => {
                let reg_snapshot = self
                    .ctx
                    .registry
                    .read()
                    .map_err(|_| GossipError::Api("registry lock poisoned".to_owned()))?
                    .clone();
                fault.verify_with_registry(&reg_snapshot)?;
                let mut st = self
                    .ctx
                    .state
                    .write()
                    .map_err(|_| GossipError::Api("state lock poisoned".to_owned()))?;
                *st = merge_equivocators(&st, &[fault.body.evidence.actor]);
                journal_entries.push(DurableJournalEntry::QuarantineDid(
                    fault.body.evidence.actor,
                ));
            }
            GossipDelta::KeyRotation(record) => {
                match apply_key_rotation(
                    &self.ctx.state,
                    &self.ctx.registry,
                    &self.ctx.rotation_ledger,
                    &self.ctx.cache,
                    record,
                )
                .map_err(|e| GossipError::Api(e.to_string()))?
                {
                    RotationOutcome::Applied { did, seq, .. } => {
                        journal_entries.push(DurableJournalEntry::AdvanceKeyRotation { did, seq });
                    }
                    RotationOutcome::EquivocationQuarantined { did, .. } => {
                        journal_entries.push(DurableJournalEntry::QuarantineDid(did));
                    }
                    RotationOutcome::Duplicate { .. } => {}
                }
            }
            GossipDelta::RootFaultEvidenceNotice(rf) => {
                let reg_snapshot = self
                    .ctx
                    .registry
                    .read()
                    .map_err(|_| GossipError::Api("registry lock poisoned".to_owned()))?
                    .clone();
                rf.verify_with_registry(&reg_snapshot)?;
                let mut st = self
                    .ctx
                    .state
                    .write()
                    .map_err(|_| GossipError::Api("state lock poisoned".to_owned()))?;
                let mut rl = self
                    .ctx
                    .root_ledger
                    .write()
                    .map_err(|_| GossipError::Api("root_ledger lock poisoned".to_owned()))?;
                if rf.body.is_equivocation {
                    st.root_equivocated = true;
                }
                rl.record_fault_evidence(rf.body.evidence);
            }
            GossipDelta::RecoveryVetoNotice(veto) => {
                let _ = apply_recovery_veto(&self.ctx.state, &self.ctx.root_ledger, veto)
                    .map_err(|e| GossipError::Api(e.to_string()))?;
            }
            GossipDelta::CidAnnounce { .. } => {}
        }

        if !journal_entries.is_empty()
            && let Some(ref store_lock) = self.durable_store
            && let Ok(mut store) = store_lock.lock()
        {
            let _ = store.append_batch(&journal_entries);
        }

        Ok(delta)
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
    ///
    /// Automatically routes PQ-signed revocations (`pq_signature.is_some()`) via `0x06 CidAnnounce`
    /// + bounded `DAEMON_ARTIFACT_ALPN` QUIC fetch.
    pub async fn broadcast_revocation(
        &self,
        revocation: SignedRevocation,
    ) -> Result<(), NodeError> {
        if revocation.pq_signature.is_some() {
            let _ = self.broadcast_pq_revocation(revocation).await?;
            return Ok(());
        }
        self.gossip.broadcast_revocation(revocation).await?;
        Ok(())
    }

    /// Publish a PQ-signed `SignedRevocation` into the local bounded `ArtifactStore` and broadcast
    /// a compact `0x06 CidAnnounce` inside an exact 256 B `BlindedGossipEnvelope`.
    pub async fn broadcast_pq_revocation(
        &self,
        revocation: SignedRevocation,
    ) -> Result<Cid, NodeError> {
        let raw = to_dag_cbor(&revocation)?;
        self.broadcast_cid_announce(CID_ANNOUNCE_KIND_REVOCATION, None, raw)
            .await
    }

    /// Store a raw CBOR artifact (`<= MAX_ARTIFACT_BYTES`) in the local `ArtifactStore` and
    /// broadcast its `0x06 CidAnnounce` notice inside an exact 256 B `BlindedGossipEnvelope`.
    pub async fn broadcast_cid_announce(
        &self,
        kind: u8,
        root_epoch: Option<u64>,
        raw_artifact: Vec<u8>,
    ) -> Result<Cid, NodeError> {
        if raw_artifact.is_empty() || raw_artifact.len() > MAX_ARTIFACT_BYTES {
            return Err(NodeError::Gossip(GossipError::PayloadTooLarge {
                size: raw_artifact.len(),
                limit: MAX_ARTIFACT_BYTES,
            }));
        }
        let cid = ArtifactStore::compute_cid(&raw_artifact);
        let byte_len = raw_artifact.len() as u32;
        if let Ok(mut store) = self.ctx.artifact_store.write() {
            store.insert_verified(cid, raw_artifact)?;
        }
        self.gossip
            .broadcast_cid_announce(kind, root_epoch, cid, byte_len)
            .await?;
        Ok(cid)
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

    /// Seal and broadcast a `GossipDelta` inside an exact 256-byte forward-secret Option A
    /// ratcheted envelope (`version = 0x01`, 12-byte `(epoch, step)` AAD).
    pub async fn broadcast_ratcheted_delta(
        &self,
        delta: &GossipDelta,
    ) -> Result<BlindedGossipEnvelope, NodeError> {
        Ok(self.gossip.broadcast_ratcheted_delta(delta).await?)
    }

    /// Seal and broadcast a signed revocation inside an exact 256-byte forward-secret Option A
    /// ratcheted envelope.
    pub async fn broadcast_ratcheted_revocation(
        &self,
        revocation: SignedRevocation,
    ) -> Result<BlindedGossipEnvelope, NodeError> {
        Ok(self
            .gossip
            .broadcast_ratcheted_revocation(revocation)
            .await?)
    }

    /// Install or rotate this node's local FIPS 203 `ML-KEM-768` keypair used to decapsulate
    /// incoming `CID_ANNOUNCE_KIND_GOSSIP_REKEY` post-compromise security re-key bundles.
    #[cfg(feature = "pq-mldsa")]
    pub fn set_gossip_kem_keypair(&self, keypair: GossipKemKeypair) {
        self.gossip.set_gossip_kem_keypair(keypair);
    }

    /// Publish a signed FIPS 203 `ML-KEM-768` [`GossipRekeyBundle`] into the local bounded
    /// `ArtifactStore`, announce it via `0x06 CidAnnounce` (`kind = CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7`)
    /// under the current gossip key so peers can fetch and decapsulate it, and immediately advance
    /// this node's own `GossipKeyRing` via `apply_mlkem_rekey`.
    #[cfg(feature = "pq-mldsa")]
    pub async fn broadcast_gossip_rekey(
        &self,
        bundle: GossipRekeyBundle,
        local_shared_secret: [u8; 32],
    ) -> Result<Cid, NodeError> {
        let local_shared_secret = Zeroizing::new(local_shared_secret);
        let raw = to_dag_cbor(&bundle)?;
        let cid = self
            .broadcast_cid_announce(CID_ANNOUNCE_KIND_GOSSIP_REKEY, Some(bundle.root_epoch), raw)
            .await?;
        self.ctx
            .gossip_key_ring
            .write()
            .map_err(|_| {
                NodeError::Gossip(GossipError::PqRekey("key_ring lock poisoned".to_owned()))
            })?
            .apply_mlkem_rekey(bundle.rekey_gen, *local_shared_secret)
            .map_err(NodeError::Gossip)?;
        Ok(cid)
    }

    /// Verify and instantly activate a pre-committed `RootSuccessorRotation` (`0` delay),
    /// rotating `mesh_gossip_key` with bounded overlap and immediately dropping omitted devices.
    pub fn apply_successor_rotation(
        &self,
        rotation: &RootSuccessorRotation,
    ) -> Result<RootTransitionOutcome, RootRecoveryError> {
        let outcome = apply_successor_rotation(
            &self.ctx.state,
            &self.ctx.registry,
            &self.ctx.rotation_ledger,
            &self.ctx.root_ledger,
            &self.ctx.gossip_key_ring,
            &self.ctx.cache,
            rotation,
        )?;
        if let RootTransitionOutcome::SuccessorRotated { new_epoch, .. } = outcome {
            self.append_durable_entry(&DurableJournalEntry::SetRootEpoch(new_epoch));
        }
        Ok(outcome)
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
        let outcome = finalize_guardian_recovery(
            &self.ctx.state,
            &self.ctx.registry,
            &self.ctx.rotation_ledger,
            &self.ctx.root_ledger,
            &self.ctx.gossip_key_ring,
            &self.ctx.cache,
        )?;
        if let RootTransitionOutcome::GuardianRecoveryActivated { new_epoch, .. } = outcome {
            self.append_durable_entry(&DurableJournalEntry::SetRootEpoch(new_epoch));
        }
        Ok(outcome)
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
        let outcome = heal_partition_with_transitions(
            &self.ctx.state,
            &self.ctx.registry,
            &self.ctx.rotation_ledger,
            &self.ctx.root_ledger,
            &self.ctx.gossip_key_ring,
            &self.ctx.cache,
            transitions,
        )?;
        if let RootTransitionOutcome::PartitionHealed { to_epoch, .. } = outcome {
            self.append_durable_entry(&DurableJournalEntry::SetRootEpoch(to_epoch));
        }
        Ok(outcome)
    }

    /// Monotonically advance `NodeState.current_checkpoint_epoch` and prune expired keys
    /// from the bounded `GossipKeyRing`.
    pub fn advance_checkpoint_epoch(
        &self,
        new_checkpoint_epoch: u64,
    ) -> Result<u64, RootRecoveryError> {
        let cp = advance_checkpoint_epoch(
            &self.ctx.state,
            &self.ctx.gossip_key_ring,
            new_checkpoint_epoch,
        )?;
        self.append_durable_entry(&DurableJournalEntry::SetCheckpointEpoch(cp));
        Ok(cp)
    }

    /// Verify and atomically apply a `KeyRotationRecord` to this node's synchronized
    /// `KeyRegistry`, `KeyRotationLedger`, `CidCache`, and `NodeState`.
    pub fn apply_key_rotation(
        &self,
        record: &KeyRotationRecord,
    ) -> Result<RotationOutcome, RotationError> {
        let outcome = apply_key_rotation(
            &self.ctx.state,
            &self.ctx.registry,
            &self.ctx.rotation_ledger,
            &self.ctx.cache,
            record,
        )?;
        match outcome {
            RotationOutcome::Applied { did, seq, .. } => {
                self.append_durable_entry(&DurableJournalEntry::AdvanceKeyRotation { did, seq });
            }
            RotationOutcome::EquivocationQuarantined { did, .. } => {
                self.append_durable_entry(&DurableJournalEntry::QuarantineDid(did));
            }
            RotationOutcome::Duplicate { .. } => {}
        }
        Ok(outcome)
    }

    async fn open_pooled_auth_bi(
        &self,
        target: EndpointAddr,
    ) -> Result<
        (
            iroh::endpoint::Connection,
            iroh::endpoint::SendStream,
            iroh::endpoint::RecvStream,
        ),
        NodeError,
    > {
        self.conn_pool
            .open_bi(self.endpoint(), target, DAEMON_AUTH_ALPN)
            .await
            .map_err(NodeError::Connect)
    }

    async fn finalize_pooled_auth_receipt(
        &self,
        target_id: EndpointId,
        conn: &iroh::endpoint::Connection,
        receipt: &PolicyReceiptFrame,
    ) -> Option<ConnectionError> {
        if receipt
            .cedar_receipt
            .diagnostics
            .iter()
            .any(|d| d == "channel-binding-mismatch")
        {
            self.conn_pool.evict(target_id, DAEMON_AUTH_ALPN);
            timeout(Duration::from_millis(500), conn.closed())
                .await
                .ok()
        } else {
            None
        }
    }

    /// Send a single `WitnessChallenge` to a peer witness `DaemonNode` over a pooled
    /// `DAEMON_WITNESS_ALPN` connection, completing the 2-step timed nonce-echo
    /// distance-bounding exchange.
    pub async fn request_witness_receipt(
        &self,
        target: impl Into<EndpointAddr>,
        challenge: WitnessChallenge,
    ) -> Result<(WitnessResponse, Option<ConnectionError>), WitnessError> {
        request_witness_pooled(
            self.endpoint(),
            &self.conn_pool,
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

    /// Send a `0x02` Cold self-contained `CapabilityBundle` to `target` using this node's
    /// configured `pq_policy.wire_profile` (`WireProfile::ClassicBle` by default).
    pub async fn invoke_cold(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        bundle: &CapabilityBundle,
    ) -> Result<InvokeOutcome, NodeError> {
        self.invoke_cold_with_profile(target, meta, bundle, self.ctx.pq_policy.wire_profile)
            .await
    }

    /// Send a `0x02` Cold self-contained `CapabilityBundle` to `target` under an explicit `WireProfile`.
    pub async fn invoke_cold_with_profile(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        bundle: &CapabilityBundle,
        profile: WireProfile,
    ) -> Result<InvokeOutcome, NodeError> {
        let bundle_bytes = bundle.encode_dag_cbor()?;
        let frame = WireFrame::ColdBundle { meta, bundle_bytes };

        let target_addr: EndpointAddr = target.into();
        let target_id = target_addr.id;
        let (conn, mut send, mut recv) = self.open_pooled_auth_bi(target_addr).await?;

        let res: Result<(PolicyReceiptFrame, usize), NodeError> = async {
            let initial_wire_bytes = write_frame_with_profile(&mut send, &frame, profile).await?;
            let _ = send.finish();

            let (reply, _) = read_frame_with_profile(&mut recv, profile).await?;
            let receipt = match reply {
                WireFrame::PolicyReceipt(r) => r,
                other => return Err(NodeError::UnexpectedFrame(other.tag())),
            };
            Ok((receipt, initial_wire_bytes))
        }
        .await;

        let (receipt, initial_wire_bytes) = match res {
            Ok(v) => v,
            Err(err) => {
                self.conn_pool.evict(target_id, DAEMON_AUTH_ALPN);
                return Err(err);
            }
        };

        let connection_close = self
            .finalize_pooled_auth_receipt(target_id, &conn, &receipt)
            .await;

        Ok(InvokeOutcome {
            receipt,
            initial_wire_bytes,
            hydration_wire_bytes: None,
            hydrated_cids: Vec::new(),
            connection_close,
        })
    }

    /// Send a `0x02` Cold `CapabilityBundle` preceded by a live QUIC `0x06 ExporterBindingProof`
    /// signed by `agile_keypair` over the connection's exported TLS keying material and ALPN.
    ///
    /// Authenticates any L7 crypto-agile identity (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`)
    /// against `TlsExporterSessionBindingVerifier` independently of the QUIC `EndpointId`.
    pub async fn invoke_cold_with_exporter_binding(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        bundle: &CapabilityBundle,
        agile_keypair: &AgileKeypair,
    ) -> Result<InvokeOutcome, NodeError> {
        let profile = self.ctx.pq_policy.wire_profile;
        let bundle_bytes = bundle.encode_dag_cbor()?;
        let cold_frame = WireFrame::ColdBundle { meta, bundle_bytes };

        let target_addr: EndpointAddr = target.into();
        let target_id = target_addr.id;
        let (conn, mut send, mut recv) = self.open_pooled_auth_bi(target_addr).await?;

        let res: Result<(PolicyReceiptFrame, usize), NodeError> = async {
            let exporter_token = export_session_binding_token(&conn)?;
            let proof = sign_tls_exporter_binding(agile_keypair, conn.alpn(), &exporter_token)?;

            let _binding_wire_bytes = write_frame_with_profile(
                &mut send,
                &WireFrame::ExporterBindingProof(proof),
                profile,
            )
            .await?;
            let initial_wire_bytes =
                write_frame_with_profile(&mut send, &cold_frame, profile).await?;
            let _ = send.finish();

            let (reply, _) = read_frame_with_profile(&mut recv, profile).await?;
            let receipt = match reply {
                WireFrame::PolicyReceipt(r) => r,
                other => return Err(NodeError::UnexpectedFrame(other.tag())),
            };
            Ok((receipt, initial_wire_bytes))
        }
        .await;

        let (receipt, initial_wire_bytes) = match res {
            Ok(v) => v,
            Err(err) => {
                self.conn_pool.evict(target_id, DAEMON_AUTH_ALPN);
                return Err(err);
            }
        };

        let connection_close = self
            .finalize_pooled_auth_receipt(target_id, &conn, &receipt)
            .await;

        Ok(InvokeOutcome {
            receipt,
            initial_wire_bytes,
            hydration_wire_bytes: None,
            hydrated_cids: Vec::new(),
            connection_close,
        })
    }

    /// Send a `0x02` Cold `CapabilityBundle` preceded by a live QUIC `0x06 ExporterBindingProof`
    /// signed via any [`SignerBackend`] (e.g., [`sim_core::MockHardwareEnclaveSigner`]) over
    /// the connection's exported TLS keying material and negotiated ALPN.
    pub async fn invoke_cold_with_exporter_backend(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        bundle: &CapabilityBundle,
        signer: &dyn SignerBackend,
    ) -> Result<InvokeOutcome, NodeError> {
        let profile = self.ctx.pq_policy.wire_profile;
        let bundle_bytes = bundle.encode_dag_cbor()?;
        let cold_frame = WireFrame::ColdBundle { meta, bundle_bytes };

        let target_addr: EndpointAddr = target.into();
        let target_id = target_addr.id;
        let (conn, mut send, mut recv) = self.open_pooled_auth_bi(target_addr).await?;

        let res: Result<(PolicyReceiptFrame, usize), NodeError> = async {
            let exporter_token = export_session_binding_token(&conn)?;
            let proof =
                sign_tls_exporter_binding_with_backend(signer, conn.alpn(), &exporter_token)?;

            let _binding_wire_bytes = write_frame_with_profile(
                &mut send,
                &WireFrame::ExporterBindingProof(proof),
                profile,
            )
            .await?;
            let initial_wire_bytes =
                write_frame_with_profile(&mut send, &cold_frame, profile).await?;
            let _ = send.finish();

            let (reply, _) = read_frame_with_profile(&mut recv, profile).await?;
            let receipt = match reply {
                WireFrame::PolicyReceipt(r) => r,
                other => return Err(NodeError::UnexpectedFrame(other.tag())),
            };
            Ok((receipt, initial_wire_bytes))
        }
        .await;

        let (receipt, initial_wire_bytes) = match res {
            Ok(v) => v,
            Err(err) => {
                self.conn_pool.evict(target_id, DAEMON_AUTH_ALPN);
                return Err(err);
            }
        };

        let connection_close = self
            .finalize_pooled_auth_receipt(target_id, &conn, &receipt)
            .await;

        Ok(InvokeOutcome {
            receipt,
            initial_wire_bytes,
            hydration_wire_bytes: None,
            hydrated_cids: Vec::new(),
            connection_close,
        })
    }

    /// Send a `0x02` Cold `CapabilityBundle` with a caller-supplied `0x06 ExporterBindingProof`
    /// (useful for negative tests submitting tampered or mismatched exporter proofs).
    pub async fn invoke_cold_with_custom_exporter_proof(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        bundle: &CapabilityBundle,
        proof: SignatureMaterial,
    ) -> Result<InvokeOutcome, NodeError> {
        let profile = self.ctx.pq_policy.wire_profile;
        let bundle_bytes = bundle.encode_dag_cbor()?;
        let cold_frame = WireFrame::ColdBundle { meta, bundle_bytes };

        let target_addr: EndpointAddr = target.into();
        let target_id = target_addr.id;
        let (conn, mut send, mut recv) = self.open_pooled_auth_bi(target_addr).await?;

        let res: Result<(PolicyReceiptFrame, usize), NodeError> = async {
            let _ = write_frame_with_profile(
                &mut send,
                &WireFrame::ExporterBindingProof(proof),
                profile,
            )
            .await?;
            let initial_wire_bytes =
                write_frame_with_profile(&mut send, &cold_frame, profile).await?;
            let _ = send.finish();

            let (reply, _) = read_frame_with_profile(&mut recv, profile).await?;
            let receipt = match reply {
                WireFrame::PolicyReceipt(r) => r,
                other => return Err(NodeError::UnexpectedFrame(other.tag())),
            };
            Ok((receipt, initial_wire_bytes))
        }
        .await;

        let (receipt, initial_wire_bytes) = match res {
            Ok(v) => v,
            Err(err) => {
                self.conn_pool.evict(target_id, DAEMON_AUTH_ALPN);
                return Err(err);
            }
        };

        let connection_close = self
            .finalize_pooled_auth_receipt(target_id, &conn, &receipt)
            .await;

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

    /// Send a `0x01` Warm `CompactCborBundle` to `target` under an explicit `WireProfile`.
    pub async fn invoke_warm_with_profile(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        compact: &CompactCborBundle,
        local_blobs: &BTreeMap<[u8; 32], Vec<u8>>,
        profile: WireProfile,
    ) -> Result<InvokeOutcome, NodeError> {
        self.invoke_warm_with_hydrator_and_profile(
            target,
            meta,
            compact,
            |missing| {
                missing
                    .iter()
                    .filter_map(|cid| local_blobs.get(cid).cloned())
                    .collect()
            },
            profile,
        )
        .await
    }

    /// Send a `0x01` Warm `CompactCborBundle` with a custom blobs-only hydration callback
    /// (useful for testing tampered or partial hydration payloads).
    pub async fn invoke_warm_with_hydrator<F>(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        compact: &CompactCborBundle,
        hydrate_fn: F,
    ) -> Result<InvokeOutcome, NodeError>
    where
        F: FnMut(&[[u8; 32]]) -> Vec<Vec<u8>>,
    {
        self.invoke_warm_with_hydrator_and_profile(
            target,
            meta,
            compact,
            hydrate_fn,
            self.ctx.pq_policy.wire_profile,
        )
        .await
    }

    /// Send a `0x01` Warm `CompactCborBundle` with a custom hydrator under an explicit `WireProfile`.
    pub async fn invoke_warm_with_hydrator_and_profile<F>(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        compact: &CompactCborBundle,
        mut hydrate_fn: F,
        profile: WireProfile,
    ) -> Result<InvokeOutcome, NodeError>
    where
        F: FnMut(&[[u8; 32]]) -> Vec<Vec<u8>>,
    {
        let compact_bundle_bytes = compact.encode_compact_cbor()?;
        let frame = WireFrame::WarmBundle {
            meta,
            compact_bundle_bytes,
        };

        let target_addr: EndpointAddr = target.into();
        let target_id = target_addr.id;
        let (conn, mut send, mut recv) = self.open_pooled_auth_bi(target_addr).await?;

        struct WarmExchangeResult {
            receipt: PolicyReceiptFrame,
            initial_wire_bytes: usize,
            hydrated_cids: Vec<[u8; 32]>,
            hydration_wire_bytes: Option<usize>,
        }

        let res: Result<WarmExchangeResult, NodeError> = async {
            let initial_wire_bytes = write_frame_with_profile(&mut send, &frame, profile).await?;

            let (reply, _) = read_frame_with_profile(&mut recv, profile).await?;
            let (receipt, hydrated_cids, hydration_wire_bytes) = match reply {
                WireFrame::PolicyReceipt(r) => {
                    let _ = send.finish();
                    (r, Vec::new(), None)
                }
                WireFrame::NeedCidResponse(need) => {
                    let blobs = hydrate_fn(&need.missing_cids);
                    let hydrate_frame = WireFrame::HydrateBlobs(HydrateBlobs { blobs });
                    let hydrate_bytes =
                        write_frame_with_profile(&mut send, &hydrate_frame, profile).await?;
                    let _ = send.finish();

                    let (final_reply, _) = read_frame_with_profile(&mut recv, profile).await?;
                    match final_reply {
                        WireFrame::PolicyReceipt(r) => (r, need.missing_cids, Some(hydrate_bytes)),
                        other => return Err(NodeError::UnexpectedFrame(other.tag())),
                    }
                }
                other => return Err(NodeError::UnexpectedFrame(other.tag())),
            };
            Ok(WarmExchangeResult {
                receipt,
                initial_wire_bytes,
                hydrated_cids,
                hydration_wire_bytes,
            })
        }
        .await;

        let WarmExchangeResult {
            receipt,
            initial_wire_bytes,
            hydrated_cids,
            hydration_wire_bytes,
        } = match res {
            Ok(v) => v,
            Err(err) => {
                self.conn_pool.evict(target_id, DAEMON_AUTH_ALPN);
                return Err(err);
            }
        };

        let connection_close = self
            .finalize_pooled_auth_receipt(target_id, &conn, &receipt)
            .await;

        Ok(InvokeOutcome {
            receipt,
            initial_wire_bytes,
            hydration_wire_bytes,
            hydrated_cids,
            connection_close,
        })
    }

    /// Send an opt-in Post-Quantum `0x01` Warm [`PqWarmBundle`] under `WireProfile::PostQuantum`
    /// (`8192 B` fixed cell), preserving full `pq_signature` fields and completing 1-RTT
    /// blobs-only `0x03 NeedCidResponse` -> `0x05 HydrateBlobs` hydration if needed.
    pub async fn invoke_warm_pq(
        &self,
        target: impl Into<EndpointAddr>,
        meta: InvokeMeta,
        pq_warm: &PqWarmBundle,
        local_blobs: &BTreeMap<[u8; 32], Vec<u8>>,
    ) -> Result<InvokeOutcome, NodeError> {
        let profile = WireProfile::PostQuantum;
        let compact_bundle_bytes = to_dag_cbor(pq_warm)?;
        let frame = WireFrame::WarmBundle {
            meta,
            compact_bundle_bytes,
        };

        let target_addr: EndpointAddr = target.into();
        let target_id = target_addr.id;
        let (conn, mut send, mut recv) = self.open_pooled_auth_bi(target_addr).await?;

        struct WarmExchangeResult {
            receipt: PolicyReceiptFrame,
            initial_wire_bytes: usize,
            hydrated_cids: Vec<[u8; 32]>,
            hydration_wire_bytes: Option<usize>,
        }

        let res: Result<WarmExchangeResult, NodeError> = async {
            let initial_wire_bytes = write_frame_with_profile(&mut send, &frame, profile).await?;

            let (reply, _) = read_frame_with_profile(&mut recv, profile).await?;
            let (receipt, hydrated_cids, hydration_wire_bytes) = match reply {
                WireFrame::PolicyReceipt(r) => {
                    let _ = send.finish();
                    (r, Vec::new(), None)
                }
                WireFrame::NeedCidResponse(need) => {
                    let blobs = need
                        .missing_cids
                        .iter()
                        .filter_map(|cid| local_blobs.get(cid).cloned())
                        .collect();
                    let hydrate_frame = WireFrame::HydrateBlobs(HydrateBlobs { blobs });
                    let hydrate_bytes =
                        write_frame_with_profile(&mut send, &hydrate_frame, profile).await?;
                    let _ = send.finish();

                    let (final_reply, _) = read_frame_with_profile(&mut recv, profile).await?;
                    match final_reply {
                        WireFrame::PolicyReceipt(r) => (r, need.missing_cids, Some(hydrate_bytes)),
                        other => return Err(NodeError::UnexpectedFrame(other.tag())),
                    }
                }
                other => return Err(NodeError::UnexpectedFrame(other.tag())),
            };
            Ok(WarmExchangeResult {
                receipt,
                initial_wire_bytes,
                hydrated_cids,
                hydration_wire_bytes,
            })
        }
        .await;

        let WarmExchangeResult {
            receipt,
            initial_wire_bytes,
            hydrated_cids,
            hydration_wire_bytes,
        } = match res {
            Ok(v) => v,
            Err(err) => {
                self.conn_pool.evict(target_id, DAEMON_AUTH_ALPN);
                return Err(err);
            }
        };

        let connection_close = self
            .finalize_pooled_auth_receipt(target_id, &conn, &receipt)
            .await;

        Ok(InvokeOutcome {
            receipt,
            initial_wire_bytes,
            hydration_wire_bytes,
            hydrated_cids,
            connection_close,
        })
    }

    /// Gracefully shut down the gossip worker, close pooled QUIC connections, and await
    /// `router.shutdown().await`.
    pub async fn shutdown(self) -> Result<(), NodeError> {
        self.gossip.abort_worker();
        self.conn_pool.close_all(0, b"shutdown");
        self.router
            .shutdown()
            .await
            .map_err(|e| NodeError::Shutdown(format!("{e:#}")))
    }
}
