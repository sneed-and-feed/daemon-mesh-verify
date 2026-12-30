//! Zero-QUIC off-grid packet-radio UDP virtual airlink (`UdpRadioLink`) and live
//! [`DaemonNode`] bridge (`RadioMeshBridge`).
//!
//! Bridges low-MTU packet-radio links (`MeshtasticLoRa237`, `Reticulum500`, `BleL2cap640`)
//! wrapped in KISS TNC framing directly into `DaemonNode::ingest_raw_gossip_envelope` (256 B
//! blinded revocations/faults/rotations), `DaemonNode::evaluate_local_bundle` (640 B classic
//! warm auth cells + 640 B receipts), and `mesh-oracle` K-of-N `OracleQuorumReport`s.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mesh_codec::wire_cell::WireProfile;
use mesh_iroh::chiral_dyadic::HelicalTorusTopology;
use mesh_iroh::gossip::{BlindedGossipEnvelope, GossipDelta};
use mesh_iroh::wire::{PolicyReceiptFrame, WireFrame};
use mesh_iroh::{AppPolicyContext, DaemonNode, SessionBinding};
use mesh_oracle::OracleQuorumReport;
use sim_core::{CapabilityBundle, Cid, CompactCborBundle};
use tokio::net::UdpSocket;
use tracing::{debug, warn};

use crate::RadioError;
use crate::frame::{
    RadioFragment, RadioMtuProfile, RadioPayloadKind, fragment_payload, parse_fragment,
};
use crate::kiss::{kiss_decode_frames, kiss_encode_frame};
use crate::reassembly::{ReassembledMessage, ReassemblyTable};
use crate::shaper::{
    ChiralAirtimeShaper, ChiralTrafficLane, ShaperPollOutcome, ShaperRoutingClass,
    select_route_peers,
};

/// Maximum single UDP KISS datagram receive buffer size (covers KISS-escaped 640 B MTU frames).
const UDP_KISS_RECV_BUF_BYTES: usize = 4096;

/// Airtime, framing, CRC, and flood-deduplication telemetry for [`UdpRadioLink`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RadioLinkStats {
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub dropped_tx: u64,
    pub dropped_crc: u64,
    pub deduped_messages: u64,
    pub tx_wire_bytes: u64,
    pub rx_wire_bytes: u64,
}

/// Async UDP virtual-airlink transport wrapping [`UdpSocket`] with KISS TNC framing,
/// configurable [`RadioMtuProfile`], deterministic packet-drop schedule, and telemetry counters.
#[derive(Debug)]
pub struct UdpRadioLink {
    socket: UdpSocket,
    profile: RadioMtuProfile,
    drop_schedule: BTreeSet<u64>,
    tx_seq: AtomicU64,
    tx_frames: AtomicU64,
    rx_frames: AtomicU64,
    dropped_tx: AtomicU64,
    dropped_crc: AtomicU64,
    deduped_messages: AtomicU64,
    tx_wire_bytes: AtomicU64,
    rx_wire_bytes: AtomicU64,
}

impl UdpRadioLink {
    /// Bind a KISS-framed UDP virtual radio link on `addr` for `profile`.
    pub async fn bind(addr: SocketAddr, profile: RadioMtuProfile) -> Result<Self, RadioError> {
        let socket = UdpSocket::bind(addr).await?;
        Ok(Self {
            socket,
            profile,
            drop_schedule: BTreeSet::new(),
            tx_seq: AtomicU64::new(0),
            tx_frames: AtomicU64::new(0),
            rx_frames: AtomicU64::new(0),
            dropped_tx: AtomicU64::new(0),
            dropped_crc: AtomicU64::new(0),
            deduped_messages: AtomicU64::new(0),
            tx_wire_bytes: AtomicU64::new(0),
            rx_wire_bytes: AtomicU64::new(0),
        })
    }

    /// Bind an ephemeral loopback (`127.0.0.1:0`) KISS-framed UDP virtual radio link.
    pub async fn bind_loopback(profile: RadioMtuProfile) -> Result<Self, RadioError> {
        let addr: SocketAddr = ([127, 0, 0, 1], 0).into();
        Self::bind(addr, profile).await
    }

    /// Attach a deterministic 0-indexed transmit drop schedule for packet-loss testing.
    #[must_use]
    pub fn with_drop_schedule(mut self, drop_indices: impl IntoIterator<Item = u64>) -> Self {
        self.drop_schedule = drop_indices.into_iter().collect();
        self
    }

    /// Return the bound local UDP [`SocketAddr`].
    pub fn local_addr(&self) -> Result<SocketAddr, RadioError> {
        Ok(self.socket.local_addr()?)
    }

    /// Return the configured [`RadioMtuProfile`].
    #[must_use]
    pub const fn profile(&self) -> RadioMtuProfile {
        self.profile
    }

    /// Snapshot current airtime, drop, CRC, and deduplication telemetry counters.
    #[must_use]
    pub fn stats(&self) -> RadioLinkStats {
        RadioLinkStats {
            tx_frames: self.tx_frames.load(Ordering::Relaxed),
            rx_frames: self.rx_frames.load(Ordering::Relaxed),
            dropped_tx: self.dropped_tx.load(Ordering::Relaxed),
            dropped_crc: self.dropped_crc.load(Ordering::Relaxed),
            deduped_messages: self.deduped_messages.load(Ordering::Relaxed),
            tx_wire_bytes: self.tx_wire_bytes.load(Ordering::Relaxed),
            rx_wire_bytes: self.rx_wire_bytes.load(Ordering::Relaxed),
        }
    }

    /// Record a flood-deduplicated completed message in link telemetry.
    pub fn record_deduped(&self) {
        self.deduped_messages.fetch_add(1, Ordering::Relaxed);
    }

    /// KISS-encode and transmit a single pre-framed packet-radio fragment to `peer`.
    ///
    /// Returns `Ok(true)` if transmitted on UDP or `Ok(false)` if dropped by the configured
    /// deterministic `drop_schedule`.
    pub async fn send_raw_fragment(
        &self,
        peer: SocketAddr,
        fragment: &[u8],
    ) -> Result<bool, RadioError> {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        if self.drop_schedule.contains(&seq) {
            self.dropped_tx.fetch_add(1, Ordering::Relaxed);
            debug!(seq, %peer, "deterministic radio drop schedule dropped tx fragment");
            return Ok(false);
        }
        let kiss = kiss_encode_frame(fragment);
        self.socket.send_to(&kiss, peer).await?;
        self.tx_frames.fetch_add(1, Ordering::Relaxed);
        self.tx_wire_bytes
            .fetch_add(kiss.len() as u64, Ordering::Relaxed);
        Ok(true)
    }

    /// Transmit raw KISS-encoded bytes directly over UDP (useful for testing channel corruption).
    pub async fn send_raw_datagram(
        &self,
        peer: SocketAddr,
        raw_kiss_bytes: &[u8],
    ) -> Result<usize, RadioError> {
        let sent = self.socket.send_to(raw_kiss_bytes, peer).await?;
        self.tx_frames.fetch_add(1, Ordering::Relaxed);
        self.tx_wire_bytes.fetch_add(sent as u64, Ordering::Relaxed);
        Ok(sent)
    }

    /// Fragment `payload` under `self.profile` and transmit each KISS-framed fragment to `peer`.
    ///
    /// Returns the number of fragments actually transmitted on the wire.
    pub async fn send_payload(
        &self,
        peer: SocketAddr,
        kind: RadioPayloadKind,
        msg_id: u16,
        payload: &[u8],
    ) -> Result<usize, RadioError> {
        let fragments = fragment_payload(self.profile, kind, msg_id, payload)?;
        let mut sent_count = 0usize;
        for frag in &fragments {
            if self.send_raw_fragment(peer, frag).await? {
                sent_count += 1;
            }
        }
        Ok(sent_count)
    }

    /// Receive a single UDP KISS datagram, unescape KISS framing, and verify header + CRC-16/CCITT.
    pub async fn recv_fragment(&self) -> Result<(RadioFragment, SocketAddr), RadioError> {
        let mut buf = [0u8; UDP_KISS_RECV_BUF_BYTES];
        let (n, src) = self.socket.recv_from(&mut buf).await?;
        self.rx_wire_bytes.fetch_add(n as u64, Ordering::Relaxed);

        let frames = kiss_decode_frames(&buf[..n])?;
        let Some(first) = frames.into_iter().next() else {
            return Err(RadioError::KissFraming(
                "UDP KISS datagram contained zero data frames".to_owned(),
            ));
        };

        match parse_fragment(&first, self.profile) {
            Ok(frag) => {
                self.rx_frames.fetch_add(1, Ordering::Relaxed);
                Ok((frag, src))
            }
            Err(err @ RadioError::CrcMismatch { .. }) => {
                self.dropped_crc.fetch_add(1, Ordering::Relaxed);
                warn!(%src, error = %err, "dropped corrupted radio fragment (CRC mismatch)");
                Err(err)
            }
            Err(err) => Err(err),
        }
    }
}

/// Terminal outcome produced by [`RadioMeshBridge::ingest_reassembled`].
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum RadioBridgeOutcome {
    /// Authenticated & applied 256-byte [`BlindedGossipEnvelope`] into the local [`DaemonNode`].
    GossipApplied(GossipDelta),
    /// Evaluated a classic 640 B (or 1280 B cold) auth cell via [`DaemonNode::evaluate_local_bundle`],
    /// returning the structured receipt plus its 640-byte encoded `PolicyReceipt` wire cell ready
    /// to fragment back over radio.
    AuthEvaluated {
        receipt: PolicyReceiptFrame,
        receipt_wire_640: Vec<u8>,
        channel_binding_mismatch: bool,
        permitted_epoch_cid: Option<Cid>,
    },
    /// Decoded a 640-byte `PolicyReceipt` response cell received over radio.
    AuthReceiptReceived(PolicyReceiptFrame),
    /// Decoded a DAG-CBOR K-of-N [`OracleQuorumReport`] received over radio.
    OracleReportReceived(OracleQuorumReport),
}

/// Outcome returned by [`RadioMeshBridge::send_shaped_next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapedSendOutcome {
    /// A packet was dequeued and transmitted to the selected helical-torus next-hop peers.
    Sent {
        kind: RadioPayloadKind,
        lane: ChiralTrafficLane,
        routing: ShaperRoutingClass,
        besov_airtime_norm: u64,
        fragments_sent: usize,
        peers_contacted: usize,
    },
    /// Heterochiral bulk traffic was deferred because the Besov duty-cycle collar is saturated.
    Paced {
        besov_airtime_norm: u64,
        pending_bulk: usize,
    },
    /// Both shaper queues were empty (zero fragments transmitted).
    Idle { besov_airtime_norm: u64 },
}

/// Bridge connecting a low-MTU packet-radio [`ReassemblyTable`] directly to a live [`DaemonNode`]
/// with zero QUIC transport required.
#[derive(Debug)]
pub struct RadioMeshBridge {
    node: Arc<DaemonNode>,
    profile: RadioMtuProfile,
    reassembly: Mutex<ReassemblyTable>,
    next_msg_id: AtomicU16,
}

impl RadioMeshBridge {
    /// Construct a [`RadioMeshBridge`] bound to `node` and `profile`.
    #[must_use]
    pub fn new(node: Arc<DaemonNode>, profile: RadioMtuProfile) -> Self {
        Self {
            node,
            profile,
            reassembly: Mutex::new(ReassemblyTable::new()),
            next_msg_id: AtomicU16::new(1),
        }
    }

    /// Return the configured [`RadioMtuProfile`].
    #[must_use]
    pub const fn profile(&self) -> RadioMtuProfile {
        self.profile
    }

    /// Return a reference to the underlying [`DaemonNode`].
    #[must_use]
    pub const fn node(&self) -> &Arc<DaemonNode> {
        &self.node
    }

    /// Total flood-duplicate messages suppressed by this bridge's [`ReassemblyTable`].
    #[must_use]
    pub fn deduped_messages(&self) -> u64 {
        self.reassembly
            .lock()
            .map_or(0, |table| table.deduped_count())
    }

    fn alloc_msg_id(&self) -> u16 {
        self.next_msg_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Push a single verified [`RadioFragment`] into the bridge's [`ReassemblyTable`].
    pub fn push_fragment(
        &self,
        frag: RadioFragment,
    ) -> Result<Option<ReassembledMessage>, RadioError> {
        let mut table = self
            .reassembly
            .lock()
            .map_err(|_| RadioError::Io(std::io::Error::other("radio reassembly lock poisoned")))?;
        table.push_fragment(frag)
    }

    /// Fragment and transmit a 256-byte [`BlindedGossipEnvelope`] to `peer` over `link`.
    ///
    /// Returns the number of radio fragments transmitted (`2` on `MeshtasticLoRa237`, `1` on
    /// `Reticulum500` / `BleL2cap640`).
    pub async fn send_gossip_256(
        &self,
        link: &UdpRadioLink,
        peer: SocketAddr,
        envelope: &BlindedGossipEnvelope,
    ) -> Result<usize, RadioError> {
        let raw = envelope.to_bytes();
        let msg_id = self.alloc_msg_id();
        link.send_payload(peer, RadioPayloadKind::Gossip256, msg_id, &raw)
            .await
    }

    /// Fragment and transmit a classic `640 B` warm (or `1280 B` cold) auth invocation cell to `peer`.
    ///
    /// Returns the number of radio fragments transmitted (`3` on `MeshtasticLoRa237` for `640 B`).
    pub async fn send_warm_auth_640(
        &self,
        link: &UdpRadioLink,
        peer: SocketAddr,
        wire_frame_bytes: &[u8],
    ) -> Result<usize, RadioError> {
        let msg_id = self.alloc_msg_id();
        link.send_payload(
            peer,
            RadioPayloadKind::AuthCell640,
            msg_id,
            wire_frame_bytes,
        )
        .await
    }

    /// Fragment and transmit a `640 B` `PolicyReceipt` wire cell back to `peer`.
    pub async fn send_auth_receipt_640(
        &self,
        link: &UdpRadioLink,
        peer: SocketAddr,
        receipt_wire_bytes: &[u8],
    ) -> Result<usize, RadioError> {
        let msg_id = self.alloc_msg_id();
        link.send_payload(
            peer,
            RadioPayloadKind::AuthReceipt640,
            msg_id,
            receipt_wire_bytes,
        )
        .await
    }

    /// DAG-CBOR encode, fragment, and transmit a K-of-N [`OracleQuorumReport`] to `peer`.
    pub async fn send_oracle_report(
        &self,
        link: &UdpRadioLink,
        peer: SocketAddr,
        report: &OracleQuorumReport,
    ) -> Result<usize, RadioError> {
        let cbor = report.encode_dag_cbor()?;
        let msg_id = self.alloc_msg_id();
        link.send_payload(peer, RadioPayloadKind::OracleReport, msg_id, &cbor)
            .await
    }

    /// Process a completed [`ReassembledMessage`] directly against the local [`DaemonNode`].
    pub fn ingest_reassembled(
        &self,
        msg: ReassembledMessage,
        presenter_binding: Option<&SessionBinding>,
    ) -> Result<RadioBridgeOutcome, RadioError> {
        match msg.kind {
            RadioPayloadKind::Gossip256 => {
                let delta = self.node.ingest_raw_gossip_envelope(&msg.payload)?;
                Ok(RadioBridgeOutcome::GossipApplied(delta))
            }
            RadioPayloadKind::AuthCell640 => {
                let frame = WireFrame::decode_with_profile(&msg.payload, WireProfile::ClassicBle)?;
                let (meta, bundle) = match frame {
                    WireFrame::WarmBundle {
                        meta,
                        compact_bundle_bytes,
                    } => {
                        let compact =
                            CompactCborBundle::decode_compact_cbor(&compact_bundle_bytes)?;
                        let bundle = compact.to_capability_bundle()?;
                        (meta, bundle)
                    }
                    WireFrame::ColdBundle { meta, bundle_bytes } => {
                        let bundle = CapabilityBundle::decode_dag_cbor(&bundle_bytes)?;
                        (meta, bundle)
                    }
                    other => return Err(RadioError::UnexpectedAuthFrame(other.tag())),
                };

                let binding = presenter_binding.ok_or(RadioError::MissingSessionBinding)?;
                let now = self.node.shared_context().clock.now_unix_secs();
                let app_ctx = AppPolicyContext {
                    transport_medium: self.profile.as_str().to_owned(),
                    hour_utc: ((now % 86_400) / 3_600) as i64,
                    ..AppPolicyContext::default()
                };

                let (receipt, channel_binding_mismatch, permitted_epoch_cid) = self
                    .node
                    .evaluate_local_bundle(binding, &meta, &bundle, Some(&app_ctx));
                let receipt_wire_640 = WireFrame::PolicyReceipt(receipt.clone())
                    .encode_with_profile(WireProfile::ClassicBle)?;

                Ok(RadioBridgeOutcome::AuthEvaluated {
                    receipt,
                    receipt_wire_640,
                    channel_binding_mismatch,
                    permitted_epoch_cid,
                })
            }
            RadioPayloadKind::AuthReceipt640 => {
                let frame = WireFrame::decode_with_profile(&msg.payload, WireProfile::ClassicBle)?;
                match frame {
                    WireFrame::PolicyReceipt(receipt) => {
                        Ok(RadioBridgeOutcome::AuthReceiptReceived(receipt))
                    }
                    other => Err(RadioError::UnexpectedAuthFrame(other.tag())),
                }
            }
            RadioPayloadKind::OracleReport => {
                let report = OracleQuorumReport::decode_dag_cbor(&msg.payload)?;
                Ok(RadioBridgeOutcome::OracleReportReceived(report))
            }
        }
    }

    /// Receive a single KISS-framed fragment from `link`, update [`ReassemblyTable`], and ingest
    /// the completed message if all fragments have arrived.
    pub async fn recv_and_ingest_one(
        &self,
        link: &UdpRadioLink,
        presenter_binding: Option<&SessionBinding>,
    ) -> Result<Option<(RadioBridgeOutcome, SocketAddr)>, RadioError> {
        let (frag, src) = link.recv_fragment().await?;
        let deduped_before = self.deduped_messages();
        let maybe_msg = self.push_fragment(frag)?;
        let deduped_after = self.deduped_messages();
        if deduped_after > deduped_before {
            link.record_deduped();
        }
        match maybe_msg {
            Some(msg) => {
                let outcome = self.ingest_reassembled(msg, presenter_binding)?;
                Ok(Some((outcome, src)))
            }
            None => Ok(None),
        }
    }

    /// Opt-in chiral airtime-shaped transmit helper: polls `shaper` under `link.profile()`,
    /// resolves the two helical-torus next-hop peers (`±q mod N` toroidal chords for `Gossip256`,
    /// `±1 mod N` poloidal local links for bulk), and transmits each KISS-framed fragment.
    ///
    /// Existing `send_*` methods are untouched to preserve Gate 6 `radio_link_budget.csv` parity.
    pub async fn send_shaped_next<Id: Ord + Copy>(
        &self,
        link: &UdpRadioLink,
        shaper: &mut ChiralAirtimeShaper<Vec<u8>>,
        topo: &HelicalTorusTopology<Id>,
        self_id: Id,
        peer_addrs: &BTreeMap<Id, SocketAddr>,
    ) -> Result<ShapedSendOutcome, RadioError> {
        match shaper.poll_outcome(link.profile()) {
            ShaperPollOutcome::Dispatched(pkt) => {
                let mut fragments_sent = 0usize;
                let mut peers_contacted = 0usize;
                if let Some(next_hops) = select_route_peers(topo, self_id, pkt.lane) {
                    let msg_id = self.alloc_msg_id();
                    for peer_id in next_hops {
                        if let Some(&addr) = peer_addrs.get(&peer_id) {
                            fragments_sent +=
                                link.send_payload(addr, pkt.kind, msg_id, &pkt.item).await?;
                            peers_contacted += 1;
                        }
                    }
                }
                Ok(ShapedSendOutcome::Sent {
                    kind: pkt.kind,
                    lane: pkt.lane,
                    routing: pkt.routing,
                    besov_airtime_norm: pkt.besov_airtime_norm,
                    fragments_sent,
                    peers_contacted,
                })
            }
            ShaperPollOutcome::Paced {
                besov_airtime_norm,
                pending_bulk,
            } => Ok(ShapedSendOutcome::Paced {
                besov_airtime_norm,
                pending_bulk,
            }),
            ShaperPollOutcome::Idle { besov_airtime_norm } => {
                Ok(ShapedSendOutcome::Idle { besov_airtime_norm })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::address_lookup::MemoryLookup;
    use mesh_iroh::enrollment::{DeviceRole, RootTrustManifest, VerifiedTrustManifest};
    use mesh_iroh::gossip::GossipKeyMode;
    use mesh_iroh::transport::TransportMode;
    use mesh_iroh::wire::InvokeMeta;
    use mesh_iroh::witness::VirtualClock;
    use mesh_iroh::{CELL_WARM_BYTES, DaemonNodeConfig, PqEnforcementPolicy};
    use mesh_oracle::{
        ObservationValue, OracleObservationBody, OracleQuorumPolicy, SignedOracleObservation,
        aggregate_quorum_report,
    };
    use sim_core::{
        DOMAIN_EPOCH, DaemonKeypair, DecisionKind, DelegationBody, Did, EpochHeader, Hash,
        NodeState, RevocationBody, ScopeEntry, Sig, SignedDelegation, SignedRevocation, Tier,
        blake3_cid, compute_successor_commitment, epoch_payload_hash,
    };
    use tokio::time::timeout;

    use super::*;

    const ROOT_DID: Did = 1;
    const PEER_A_DID: Did = 2;
    const PEER_B_DID: Did = 3;
    const NOW_TS: u64 = 1_700_000_000;

    fn test_seed(did: Did, salt: u8) -> [u8; 32] {
        let mut buf = [0u8; 9];
        buf[..8].copy_from_slice(&did.to_le_bytes());
        buf[8] = salt;
        *blake3::hash(&buf).as_bytes()
    }

    fn build_manifest_and_state(
        salt: u8,
    ) -> (
        DaemonKeypair,
        DaemonKeypair,
        DaemonKeypair,
        [u8; 32],
        [u8; 32],
        VerifiedTrustManifest,
        NodeState,
        Cid,
    ) {
        let seed_root = test_seed(ROOT_DID, salt);
        let seed_a = test_seed(PEER_A_DID, salt);
        let seed_b = test_seed(PEER_B_DID, salt);

        let kp_root = DaemonKeypair::from_seed(ROOT_DID, seed_root);
        let kp_a = DaemonKeypair::from_seed(PEER_A_DID, seed_a);
        let kp_b = DaemonKeypair::from_seed(PEER_B_DID, seed_b);

        let kp_succ = DaemonKeypair::from_seed(ROOT_DID, test_seed(ROOT_DID, salt + 100));
        let succ_comm = compute_successor_commitment(&kp_succ.public_key_bytes());
        let topic_tag = b"did:daemon-mesh:radio-test:1";
        let gossip_key = RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, topic_tag, &[salt]);

        let mut raw = RootTrustManifest::new(&kp_root, topic_tag.to_vec(), gossip_key, succ_comm);
        raw.enroll(
            &kp_root,
            PEER_A_DID,
            kp_a.public_key_bytes(),
            [DeviceRole::Presenter],
            NOW_TS - 100,
        )
        .expect("enroll peer A");
        raw.enroll(
            &kp_root,
            PEER_B_DID,
            kp_b.public_key_bytes(),
            [DeviceRole::Actuator],
            NOW_TS - 100,
        )
        .expect("enroll peer B");
        let manifest = raw.verify().expect("verify manifest");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"mesh-radio-genesis-epoch");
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

        let state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis],
            equivocators: vec![],
            quorum_k: 0,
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

        (
            kp_root, kp_a, kp_b, seed_a, seed_b, manifest, state, epoch_cid,
        )
    }

    async fn spawn_isolated_node(
        did: Did,
        secret_seed: [u8; 32],
        manifest: VerifiedTrustManifest,
        state: NodeState,
    ) -> Arc<DaemonNode> {
        let cfg = DaemonNodeConfig {
            did,
            secret_seed,
            trust_manifest: manifest,
            initial_state: state,
            transport_mode: TransportMode::Loopback {
                lookup: MemoryLookup::new(),
            },
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: Vec::new(),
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
        Arc::new(DaemonNode::spawn(cfg).await.expect("spawn isolated node"))
    }

    #[tokio::test]
    async fn udp_radio_link_delivers_ratchet_strict_256b_revocation_into_daemon_node_with_zero_quic()
     {
        let (kp_root, _kp_a, _kp_b, seed_a, seed_b, manifest, state, _epoch_cid) =
            build_manifest_and_state(11);

        // Two completely disconnected DaemonNodes (no gossip_bootstrap, no register_peer_addr -> zero QUIC!).
        let node_a = spawn_isolated_node(PEER_A_DID, seed_a, manifest.clone(), state.clone()).await;
        let node_b = spawn_isolated_node(PEER_B_DID, seed_b, manifest, state).await;

        let link_a = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind link A");
        let link_b = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind link B");
        let addr_b = link_b.local_addr().expect("addr B");

        let bridge_a =
            RadioMeshBridge::new(Arc::clone(&node_a), RadioMtuProfile::MeshtasticLoRa237);
        let bridge_b =
            RadioMeshBridge::new(Arc::clone(&node_b), RadioMtuProfile::MeshtasticLoRa237);

        let target_cid = blake3_cid(b"test/radio-rev", b"compromised-delegation");
        let rev = SignedRevocation::sign(
            &kp_root,
            RevocationBody {
                target_cid: Some(target_cid),
                target_did: None,
                issuer: ROOT_DID,
                timestamp: NOW_TS,
            },
        )
        .expect("sign revocation");

        assert!(!node_b.revoked_full_cids_snapshot().contains(&target_cid));

        // Seal 256 B RatchetStrict envelope on node_a without sending over QUIC gossip.
        let envelope = node_a
            .gossip()
            .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev))
            .expect("seal ratcheted delta");
        assert_eq!(envelope.to_bytes().len(), 256);

        // Transmit over MeshtasticLoRa237 UDP KISS link -> exact 2 fragments!
        let frags_sent = bridge_a
            .send_gossip_256(&link_a, addr_b, &envelope)
            .await
            .expect("send gossip 256");
        assert_eq!(frags_sent, 2);
        assert_eq!(link_a.stats().tx_frames, 2);

        // Receive fragment 1 (incomplete) then fragment 2 (complete -> applied directly into node_b!).
        let first = timeout(
            Duration::from_secs(3),
            bridge_b.recv_and_ingest_one(&link_b, None),
        )
        .await
        .expect("recv frag 1 timeout")
        .expect("recv frag 1 ok");
        assert!(first.is_none());

        let second = timeout(
            Duration::from_secs(3),
            bridge_b.recv_and_ingest_one(&link_b, None),
        )
        .await
        .expect("recv frag 2 timeout")
        .expect("recv frag 2 ok")
        .expect("reassembled gossip");
        assert!(matches!(
            second.0,
            RadioBridgeOutcome::GossipApplied(GossipDelta::RevocationNotice(applied))
                if applied.body.target_cid == Some(target_cid)
        ));

        // Verify node_b's live security state enforced the revocation with ZERO QUIC traffic!
        assert!(node_b.revoked_full_cids_snapshot().contains(&target_cid));
        assert!(
            node_b
                .state_snapshot()
                .revoked_cids
                .contains(&Hash::from(target_cid))
        );
        assert_eq!(link_b.stats().rx_frames, 2);

        // Retransmit the exact same msg_id + payload (simulated managed flood) -> suppressed by DedupeRing!
        let dup_sent = link_a
            .send_payload(addr_b, RadioPayloadKind::Gossip256, 1, &envelope.to_bytes())
            .await
            .expect("resend duplicate");
        assert_eq!(dup_sent, 2);
        assert!(
            timeout(
                Duration::from_secs(3),
                bridge_b.recv_and_ingest_one(&link_b, None)
            )
            .await
            .expect("dup 1 timeout")
            .expect("dup 1 ok")
            .is_none()
        );
        assert!(
            timeout(
                Duration::from_secs(3),
                bridge_b.recv_and_ingest_one(&link_b, None)
            )
            .await
            .expect("dup 2 timeout")
            .expect("dup 2 ok")
            .is_none()
        );
        assert_eq!(bridge_b.deduped_messages(), 1);
        assert_eq!(link_b.stats().deduped_messages, 1);

        drop(bridge_a);
        drop(bridge_b);
        Arc::try_unwrap(node_a)
            .expect("unwrap node A")
            .shutdown()
            .await
            .expect("shutdown node A");
        Arc::try_unwrap(node_b)
            .expect("unwrap node B")
            .shutdown()
            .await
            .expect("shutdown node B");
    }

    #[tokio::test]
    async fn radio_bridge_evaluates_640b_warm_auth_cell_over_lora_and_returns_640b_receipt() {
        let (kp_root, kp_a, _kp_b, seed_a, seed_b, manifest, state, epoch_cid) =
            build_manifest_and_state(22);

        let node_a = spawn_isolated_node(PEER_A_DID, seed_a, manifest.clone(), state.clone()).await;
        let node_b = spawn_isolated_node(PEER_B_DID, seed_b, manifest, state).await;

        let link_a = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind link A");
        let link_b = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind link B");
        let addr_a = link_a.local_addr().expect("addr A");
        let addr_b = link_b.local_addr().expect("addr B");

        let bridge_a =
            RadioMeshBridge::new(Arc::clone(&node_a), RadioMtuProfile::MeshtasticLoRa237);
        let bridge_b =
            RadioMeshBridge::new(Arc::clone(&node_b), RadioMtuProfile::MeshtasticLoRa237);

        let del = SignedDelegation::sign(
            &kp_root,
            DelegationBody {
                issuer: ROOT_DID,
                audience: PEER_A_DID,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0xFF,
                }],
                not_before: NOW_TS - 3_600,
                expiry: NOW_TS + 86_400,
                parent_cid: None,
            },
        )
        .expect("sign delegation");

        let bundle = CapabilityBundle {
            chain: vec![del],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let compact = CompactCborBundle::from_capability_bundle(&bundle, None, None);
        let compact_bundle_bytes = compact.encode_compact_cbor().expect("encode compact");
        let warm_frame = WireFrame::WarmBundle {
            meta: InvokeMeta::new(77, 1, Tier::Low),
            compact_bundle_bytes,
        };
        let warm_cell_640 = warm_frame
            .encode_with_profile(WireProfile::ClassicBle)
            .expect("encode 640 B warm cell");
        assert_eq!(warm_cell_640.len(), CELL_WARM_BYTES);

        // Transmit 640 B warm auth cell over MeshtasticLoRa237 -> exact 3 fragments!
        let frags = bridge_a
            .send_warm_auth_640(&link_a, addr_b, &warm_cell_640)
            .await
            .expect("send warm auth");
        assert_eq!(frags, 3);

        let presenter_binding = SessionBinding::Ed25519EndpointId(kp_a.public_key_bytes());
        let mut evaluated = None;
        for _ in 0..3 {
            if let Some((outcome, _)) = timeout(
                Duration::from_secs(3),
                bridge_b.recv_and_ingest_one(&link_b, Some(&presenter_binding)),
            )
            .await
            .expect("recv auth timeout")
            .expect("recv auth ok")
            {
                evaluated = Some(outcome);
            }
        }

        let receipt_wire_640 = match evaluated.expect("evaluated outcome") {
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

        // Fragment and return the 640 B PolicyReceipt cell back to presenter over LoRa.
        let reply_frags = bridge_b
            .send_auth_receipt_640(&link_b, addr_a, &receipt_wire_640)
            .await
            .expect("send receipt");
        assert_eq!(reply_frags, 3);

        let mut received_receipt = None;
        for _ in 0..3 {
            if let Some((outcome, _)) = timeout(
                Duration::from_secs(3),
                bridge_a.recv_and_ingest_one(&link_a, None),
            )
            .await
            .expect("recv receipt timeout")
            .expect("recv receipt ok")
            {
                received_receipt = Some(outcome);
            }
        }
        assert!(matches!(
            received_receipt,
            Some(RadioBridgeOutcome::AuthReceiptReceived(r)) if r.decision == DecisionKind::Permit
        ));

        drop(bridge_a);
        drop(bridge_b);
        Arc::try_unwrap(node_a)
            .expect("unwrap node A")
            .shutdown()
            .await
            .expect("shutdown node A");
        Arc::try_unwrap(node_b)
            .expect("unwrap node B")
            .shutdown()
            .await
            .expect("shutdown node B");
    }

    #[tokio::test]
    async fn udp_radio_link_tracks_deterministic_drops_crc_errors_and_oracle_reports() {
        let (_kp_root, kp_a, kp_b, seed_a, seed_b, manifest, state, _epoch_cid) =
            build_manifest_and_state(33);
        let registry = manifest.build_key_registry();

        // 1. Deterministic drop schedule drops TX seq 0 and delivers TX seq 1.
        let tx = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind tx")
            .with_drop_schedule([0]);
        let rx = UdpRadioLink::bind_loopback(RadioMtuProfile::MeshtasticLoRa237)
            .await
            .expect("bind rx");
        let rx_addr = rx.local_addr().expect("rx addr");

        let sent = tx
            .send_payload(rx_addr, RadioPayloadKind::Gossip256, 7, &[0xAB; 256])
            .await
            .expect("send with drop");
        assert_eq!(sent, 1);
        assert_eq!(tx.stats().dropped_tx, 1);
        assert_eq!(tx.stats().tx_frames, 1);

        let (frag, _) = timeout(Duration::from_secs(2), rx.recv_fragment())
            .await
            .expect("recv frag 1 timeout")
            .expect("recv frag 1 ok");
        assert_eq!(frag.frag_idx, 1);
        assert_eq!(frag.frag_total, 2);

        // 2. Corrupted KISS datagram increments dropped_crc on receiver.
        let mut raw_frag = fragment_payload(
            RadioMtuProfile::MeshtasticLoRa237,
            RadioPayloadKind::Gossip256,
            8,
            &[0xCD; 64],
        )
        .expect("fragment")[0]
            .clone();
        raw_frag[12] ^= 0x01;
        let bad_kiss = kiss_encode_frame(&raw_frag);
        tx.send_raw_datagram(rx_addr, &bad_kiss)
            .await
            .expect("send corrupted");
        let crc_err = timeout(Duration::from_secs(2), rx.recv_fragment())
            .await
            .expect("crc timeout")
            .expect_err("must reject crc mismatch");
        assert!(matches!(crc_err, RadioError::CrcMismatch { .. }));
        assert_eq!(rx.stats().dropped_crc, 1);

        // 3. OracleQuorumReport round-trip over Reticulum500 UDP KISS bridge.
        let node_a = spawn_isolated_node(PEER_A_DID, seed_a, manifest.clone(), state.clone()).await;
        let node_b = spawn_isolated_node(PEER_B_DID, seed_b, manifest, state.clone()).await;
        let ret_a = UdpRadioLink::bind_loopback(RadioMtuProfile::Reticulum500)
            .await
            .expect("bind ret A");
        let ret_b = UdpRadioLink::bind_loopback(RadioMtuProfile::Reticulum500)
            .await
            .expect("bind ret B");
        let ret_b_addr = ret_b.local_addr().expect("ret B addr");

        let bridge_a = RadioMeshBridge::new(Arc::clone(&node_a), RadioMtuProfile::Reticulum500);
        let bridge_b = RadioMeshBridge::new(Arc::clone(&node_b), RadioMtuProfile::Reticulum500);

        let obs1 = SignedOracleObservation::sign(
            &kp_a,
            OracleObservationBody {
                feed_id: "usd-eth-cents".to_owned(),
                round: 1,
                oracle_did: PEER_A_DID,
                observed_at: NOW_TS - 2,
                value: ObservationValue::ScaledInt(300_000),
            },
        )
        .expect("sign obs1");
        let obs2 = SignedOracleObservation::sign(
            &kp_b,
            OracleObservationBody {
                feed_id: "usd-eth-cents".to_owned(),
                round: 1,
                oracle_did: PEER_B_DID,
                observed_at: NOW_TS - 1,
                value: ObservationValue::ScaledInt(300_050),
            },
        )
        .expect("sign obs2");
        let policy = OracleQuorumPolicy {
            quorum_k: 2,
            max_age_sec: 30,
            max_dispersion: 100,
        };
        let agg = aggregate_quorum_report(
            "usd-eth-cents",
            1,
            &[obs1, obs2],
            &registry,
            &state,
            NOW_TS,
            &policy,
        )
        .expect("aggregate oracle report");
        let report = agg.report.expect("quorum report");

        let frags = bridge_a
            .send_oracle_report(&ret_a, ret_b_addr, &report)
            .await
            .expect("send oracle report");
        assert!(frags >= 1);

        let mut decoded_report = None;
        for _ in 0..frags {
            if let Some((outcome, _)) = timeout(
                Duration::from_secs(3),
                bridge_b.recv_and_ingest_one(&ret_b, None),
            )
            .await
            .expect("recv oracle timeout")
            .expect("recv oracle ok")
            {
                decoded_report = Some(outcome);
            }
        }
        assert!(matches!(
            decoded_report,
            Some(RadioBridgeOutcome::OracleReportReceived(r)) if r == report
        ));

        drop(bridge_a);
        drop(bridge_b);
        Arc::try_unwrap(node_a)
            .expect("unwrap node A")
            .shutdown()
            .await
            .expect("shutdown node A");
        Arc::try_unwrap(node_b)
            .expect("unwrap node B")
            .shutdown()
            .await
            .expect("shutdown node B");
    }

    #[tokio::test]
    async fn send_shaped_next_routes_i5_revocation_over_toroidal_chords_under_640b_congestion() {
        let (kp_root, _kp_a, _kp_b, seed_a, seed_b, manifest, state, _epoch_cid) =
            build_manifest_and_state(44);

        let node_a = spawn_isolated_node(PEER_A_DID, seed_a, manifest.clone(), state.clone()).await;
        let node_b = spawn_isolated_node(PEER_B_DID, seed_b, manifest, state).await;

        let profile = RadioMtuProfile::MeshtasticLoRa237;
        let link_a = UdpRadioLink::bind_loopback(profile)
            .await
            .expect("bind link A");
        let link_pol_plus = UdpRadioLink::bind_loopback(profile)
            .await
            .expect("bind pol +1");
        let link_pol_minus = UdpRadioLink::bind_loopback(profile)
            .await
            .expect("bind pol -1");
        let link_tor_plus = UdpRadioLink::bind_loopback(profile)
            .await
            .expect("bind tor +q");
        let link_tor_minus = UdpRadioLink::bind_loopback(profile)
            .await
            .expect("bind tor -q");

        // 5-node C_5(1, 2) helical torus:
        // ring = [10, 20, 30, 40, 50], self = 10 (idx 0):
        // poloidal (±1) -> [20, 50], toroidal (±2) -> [30, 40].
        let peers: BTreeSet<u64> = [10, 20, 30, 40, 50].into_iter().collect();
        let topo = HelicalTorusTopology::new(&peers, 2).expect("C_5(1, 2)");
        let mut peer_addrs = BTreeMap::new();
        peer_addrs.insert(10u64, link_a.local_addr().expect("addr 10"));
        peer_addrs.insert(20u64, link_pol_plus.local_addr().expect("addr 20"));
        peer_addrs.insert(30u64, link_tor_plus.local_addr().expect("addr 30"));
        peer_addrs.insert(40u64, link_tor_minus.local_addr().expect("addr 40"));
        peer_addrs.insert(50u64, link_pol_minus.local_addr().expect("addr 50"));

        let bridge_a = RadioMeshBridge::new(Arc::clone(&node_a), profile);
        let bridge_b = RadioMeshBridge::new(Arc::clone(&node_b), profile);

        let mut shaper: ChiralAirtimeShaper<Vec<u8>> =
            ChiralAirtimeShaper::with_default_config(profile);

        // Saturate heterochiral lane with 3 x 640 B bulk auth cells (9 frags -> above 6-frag collar).
        for idx in 0..3u8 {
            shaper
                .enqueue(RadioPayloadKind::AuthCell640, 640, vec![0x40 + idx; 640])
                .expect("enqueue 640B bulk");
        }
        let paced = bridge_a
            .send_shaped_next(&link_a, &mut shaper, &topo, 10, &peer_addrs)
            .await
            .expect("send shaped paced");
        assert!(matches!(
            paced,
            ShapedSendOutcome::Paced {
                pending_bulk: 3,
                ..
            }
        ));
        assert_eq!(link_a.stats().tx_frames, 0);

        // Enqueue 256 B RatchetStrict I5 revocation -> MUST bypass saturated bulk immediately over toroidal chords [30, 40]!
        let target_cid = blake3_cid(b"test/chiral-shaper-rev", b"urgent-i5-revocation");
        let rev = SignedRevocation::sign(
            &kp_root,
            RevocationBody {
                target_cid: Some(target_cid),
                target_did: None,
                issuer: ROOT_DID,
                timestamp: NOW_TS,
            },
        )
        .expect("sign revocation");
        let envelope = node_a
            .gossip()
            .seal_ratcheted_delta(&GossipDelta::RevocationNotice(rev))
            .expect("seal ratcheted delta");
        let raw_256 = envelope.to_bytes().to_vec();
        assert_eq!(raw_256.len(), 256);

        shaper
            .enqueue(RadioPayloadKind::Gossip256, raw_256.len(), raw_256)
            .expect("enqueue gossip 256");

        let sent = bridge_a
            .send_shaped_next(&link_a, &mut shaper, &topo, 10, &peer_addrs)
            .await
            .expect("send shaped urgent gossip");
        assert!(matches!(
            sent,
            ShapedSendOutcome::Sent {
                kind: RadioPayloadKind::Gossip256,
                lane: ChiralTrafficLane::HomochiralToroidal,
                routing: ShaperRoutingClass::ToroidalChord,
                fragments_sent: 4, // 2 frags x 2 toroidal chord peers (30 and 40)
                peers_contacted: 2,
                ..
            }
        ));

        // Receive 2 fragments on toroidal neighbor 30 and apply revocation into live node_b!
        let f1 = timeout(
            Duration::from_secs(3),
            bridge_b.recv_and_ingest_one(&link_tor_plus, None),
        )
        .await
        .expect("tor frag 1 timeout")
        .expect("tor frag 1 ok");
        assert!(f1.is_none());

        let f2 = timeout(
            Duration::from_secs(3),
            bridge_b.recv_and_ingest_one(&link_tor_plus, None),
        )
        .await
        .expect("tor frag 2 timeout")
        .expect("tor frag 2 ok")
        .expect("reassembled toroidal revocation");
        assert!(matches!(
            f2.0,
            RadioBridgeOutcome::GossipApplied(GossipDelta::RevocationNotice(applied))
                if applied.body.target_cid == Some(target_cid)
        ));
        assert!(node_b.revoked_full_cids_snapshot().contains(&target_cid));

        // Tick airtime until Besov norm subsides, then verify bulk routes over poloidal neighbors [20, 50].
        for _ in 0..16 {
            if shaper.besov_airtime_norm() <= shaper.config().duty_cycle_besov_collar {
                break;
            }
            shaper.tick_airtime();
        }
        let bulk_sent = bridge_a
            .send_shaped_next(&link_a, &mut shaper, &topo, 10, &peer_addrs)
            .await
            .expect("send shaped bulk");
        assert!(matches!(
            bulk_sent,
            ShapedSendOutcome::Sent {
                kind: RadioPayloadKind::AuthCell640,
                lane: ChiralTrafficLane::HeterochiralPoloidal,
                routing: ShaperRoutingClass::PoloidalLocal,
                fragments_sent: 6, // 3 frags x 2 poloidal local peers (20 and 50)
                peers_contacted: 2,
                ..
            }
        ));

        let (pol_frag, _) = timeout(Duration::from_secs(3), link_pol_plus.recv_fragment())
            .await
            .expect("pol frag timeout")
            .expect("pol frag ok");
        assert_eq!(pol_frag.kind, RadioPayloadKind::AuthCell640);
        assert_eq!(pol_frag.frag_total, 3);

        drop(bridge_a);
        drop(bridge_b);
        Arc::try_unwrap(node_a)
            .expect("unwrap node A")
            .shutdown()
            .await
            .expect("shutdown node A");
        Arc::try_unwrap(node_b)
            .expect("unwrap node B")
            .shutdown()
            .await
            .expect("shutdown node B");
    }
}
