//! `mesh-radio` — Zero-QUIC off-grid packet-radio framing, KISS TNC modem, deterministic
//! fragment reassembly with managed-flooding deduplication, and live [`mesh_iroh::DaemonNode`]
//! bridge for Meshtastic LoRa (`237 B`), Reticulum (`500 B`), and BLE L2CAP (`640 B`).

#![forbid(unsafe_code)]

pub mod bridge;
pub mod frame;
pub mod kiss;
pub mod reassembly;
pub mod shaper;

use thiserror::Error;

pub use mesh_iroh::chiral_dyadic::{
    ChiralDyadicCell64, HelicalPhaseT2, HelicalTopologyError, HelicalTorusTopology, gcd_usize,
    helical_torus_neighbor_indices, select_optimal_coprime_chord,
};

pub use crate::bridge::{
    RadioBridgeOutcome, RadioLinkStats, RadioMeshBridge, ShapedSendOutcome, UdpRadioLink,
};
pub use crate::frame::{
    MAX_RADIO_FRAGMENTS, MAX_RADIO_MESSAGE_BYTES, PQ_OVERSIZED_THRESHOLD_BYTES, RADIO_FRAME_MAGIC,
    RADIO_HEADER_BYTES, RadioFragment, RadioMtuProfile, RadioPayloadKind, crc16_ccitt,
    fragment_payload, parse_fragment,
};
pub use crate::kiss::{
    KISS_CMD_DATA, KISS_FEND, KISS_FESC, KISS_TFEND, KISS_TFESC, KissStreamDecoder,
    MAX_KISS_FRAME_BYTES, kiss_decode_frames, kiss_encode_frame,
};
pub use crate::reassembly::{
    DEDUPE_RING_CAPACITY, DedupeRing, MAX_INFLIGHT_MESSAGES, ReassembledMessage, ReassemblyTable,
};
pub use crate::shaper::{
    AIRTIME_FRAGMENT_IMPULSE_Q16, ChiralAirtimeCore, ChiralAirtimeShaper,
    ChiralAirtimeShaperConfig, ChiralTrafficLane, DEFAULT_BESOV_CAP,
    DEFAULT_DUTY_CYCLE_BESOV_COLLAR, DEFAULT_MAX_HETEROCHIRAL_QUEUE, DEFAULT_MAX_HOMOCHIRAL_QUEUE,
    DEFAULT_NU_BASE_Q12, DEFAULT_WINDING_P_TOR, DEFAULT_WINDING_Q_POL, ShapedPacket,
    ShaperDispatchDecision, ShaperEnqueueError, ShaperPollOutcome, ShaperRoutingClass,
    ShaperTelemetry, classify_kind, estimated_fragment_count, select_route_peers,
};

/// Errors surfaced by `mesh-radio` framing, KISS TNC decoding, reassembly, or `DaemonNode` bridging.
#[derive(Debug, Error)]
pub enum RadioError {
    #[error("radio payload is empty")]
    EmptyPayload,
    #[error(
        "post-quantum payload ({size} B) is unsupported on low-MTU radio profile {profile:?} (limit {limit} B)"
    )]
    PostQuantumUnsupportedOnLowMtu {
        profile: RadioMtuProfile,
        size: usize,
        limit: usize,
    },
    #[error("radio payload size {size} B exceeds profile {profile:?} limit ({limit} B)")]
    PayloadTooLarge {
        profile: RadioMtuProfile,
        size: usize,
        limit: usize,
    },
    #[error("fragment count {count} exceeds MAX_RADIO_FRAGMENTS ({MAX_RADIO_FRAGMENTS})")]
    TooManyFragments { count: usize },
    #[error("radio frame too short: got {len} B, minimum {min} B")]
    FrameTooShort { len: usize, min: usize },
    #[error("radio frame length {len} B exceeds profile {profile:?} MTU ({mtu} B)")]
    MtuExceeded {
        profile: RadioMtuProfile,
        len: usize,
        mtu: usize,
    },
    #[error("invalid radio frame magic 0x{0:02x} (expected 0x{RADIO_FRAME_MAGIC:02x})")]
    InvalidMagic(u8),
    #[error("unknown radio payload kind 0x{0:02x}")]
    UnknownPayloadKind(u8),
    #[error("invalid fragment header: index {frag_idx}, total {frag_total}")]
    InvalidFragmentHeader { frag_idx: u8, frag_total: u8 },
    #[error("declared payload length {declared} B does not match actual {actual} B")]
    PayloadLengthMismatch { declared: usize, actual: usize },
    #[error("CRC-16/CCITT mismatch: expected 0x{expected:04x}, computed 0x{computed:04x}")]
    CrcMismatch { expected: u16, computed: u16 },
    #[error("conflicting reassembly metadata for ({kind:?}, msg_id={msg_id}): {detail}")]
    ConflictingFragment {
        kind: RadioPayloadKind,
        msg_id: u16,
        detail: String,
    },
    #[error("malformed KISS framing: {0}")]
    KissFraming(String),
    #[error("radio link I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("gossip envelope ingestion error: {0}")]
    Gossip(#[from] mesh_iroh::gossip::GossipError),
    #[error("wire frame codec error: {0}")]
    Wire(#[from] mesh_iroh::wire::WireFrameError),
    #[error("DAG-CBOR codec error: {0}")]
    Cbor(#[from] sim_core::WireError),
    #[error("oracle report error: {0}")]
    Oracle(#[from] mesh_oracle::OracleError),
    #[error("unexpected auth wire frame tag 0x{0:02x} over radio")]
    UnexpectedAuthFrame(u8),
    #[error("missing presenter SessionBinding for radio AuthCell640 evaluation")]
    MissingSessionBinding,
}

#[cfg(kani)]
mod kani_proofs;
