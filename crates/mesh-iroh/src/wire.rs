//! Bounded binary wire framing for `DAEMON_AUTH_ALPN` and `DAEMON_WITNESS_ALPN`
//! bidirectional QUIC streams.
//!
//! - `DAEMON_AUTH_ALPN` frames (`WireFrame::{encode, decode}`, `write_frame`,
//!   `read_frame`) use uniform zero-padded fixed-cell framing (`CELL_WARM_BYTES = 640`,
//!   `CELL_COLD_BYTES = 1280`, `CELL_MAX_BYTES = 2048`) via `mesh_codec::wire_cell`
//!   so warm invocations across security tiers occupy identical 640-byte wire cells.
//! - `DAEMON_WITNESS_ALPN` frames (`0x10..=0x13`) use unpadded raw tagged framing
//!   (`encode_raw_tagged_frame`, `split_raw_tagged_frame`, `write_raw_tagged_frame`,
//!   `read_raw_tagged_frame`) bounded by `MAX_FRAME_BYTES = 2048`.

use iroh::endpoint::{RecvStream, SendStream};
use mesh_codec::wire_cell::{
    InvokeMetaWire, TierTag, WireCodecError, encode_padded_tagged_frame_with_profile,
    encode_raw_tagged_frame as codec_encode_raw_tagged_frame,
    expected_padded_frame_len_for_profile, split_padded_tagged_frame_with_profile,
    split_raw_tagged_frame as codec_split_raw_tagged_frame,
};
use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, Decision, DecisionKind, DenyReason, Did, Scope, ScopeEntry, SignatureMaterial, Tier,
    WireError, blake3_cid, from_dag_cbor, to_dag_cbor,
};
use sim_policy::CedarPolicyReceipt;
use thiserror::Error;

pub use mesh_codec::wire_cell::{
    CELL_COLD_BYTES, CELL_MAX_BYTES, CELL_PQ_COLD_BYTES, CELL_PQ_MAX_BYTES, CELL_PQ_WARM_BYTES,
    CELL_WARM_BYTES, FRAME_HEADER_BYTES, MAX_FRAME_BYTES, TAG_COLD_BUNDLE, TAG_HYDRATE_BLOBS,
    TAG_NEED_CID_RESPONSE, TAG_POLICY_RECEIPT, TAG_WARM_BUNDLE, WireProfile,
};

/// Leading 1-byte wire tag for an optional L7 TLS-exporter session-binding proof frame (`0x06`).
pub const TAG_EXPORTER_BINDING_PROOF: u8 = 0x06;

/// ALPN identifier for offline-first daemon capability admission over Iroh QUIC.
pub const DAEMON_AUTH_ALPN: &[u8] = b"/sneed-daemon/auth-cbor/1";

/// Domain separation prefix for deterministic intent challenge CIDs bound by
/// `SignedUserPresenceAttestation`.
pub const DOMAIN_INTENT_CHALLENGE: &[u8] = b"daemon-mesh/intent-challenge/v1";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IntentChallengeBody<'a> {
    request_id: u64,
    target_resource_id: u64,
    invoker: Did,
    tier: Tier,
    required_scope: &'a [ScopeEntry],
    history_merkle_root: Option<Cid>,
}

/// Compute the deterministic domain-separated BLAKE3 challenge CID binding an invocation
/// for `SignedUserPresenceAttestation` challenge-response verification.
pub fn compute_intent_challenge_cid(
    request_id: u64,
    target_resource_id: u64,
    invoker: Did,
    tier: Tier,
    required_scope: &[ScopeEntry],
    history_merkle_root: Option<Cid>,
) -> Result<Cid, WireError> {
    let body = IntentChallengeBody {
        request_id,
        target_resource_id,
        invoker,
        tier,
        required_scope,
        history_merkle_root,
    };
    let cbor = to_dag_cbor(&body)?;
    Ok(blake3_cid(DOMAIN_INTENT_CHALLENGE, &cbor))
}

/// Errors produced while framing, encoding, decoding, or reading/writing wire frames.
#[derive(Debug, Error)]
pub enum WireFrameError {
    #[error("wire frame size {size} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})")]
    FrameTooLarge { size: usize },
    #[error("wire frame too short: got {len} bytes, need at least {min}")]
    FrameTooShort { len: usize, min: usize },
    #[error("declared payload length {declared} does not match remaining buffer length {actual}")]
    LengthMismatch { declared: usize, actual: usize },
    #[error("padded cell size {actual} does not match minimal required cell {expected}")]
    CellSizeMismatch { expected: usize, actual: usize },
    #[error("non-zero padding byte 0x{byte:02x} at offset {offset}")]
    NonZeroPadding { offset: usize, byte: u8 },
    #[error("unknown wire frame tag 0x{0:02x}")]
    UnknownTag(u8),
    #[error("malformed invocation metadata header: {0}")]
    MalformedMeta(String),
    #[error("DAG-CBOR codec error: {0}")]
    Cbor(#[from] WireError),
    #[error("QUIC stream read error: {0}")]
    StreamRead(String),
    #[error("QUIC stream write error: {0}")]
    StreamWrite(String),
}

impl From<WireCodecError> for WireFrameError {
    fn from(err: WireCodecError) -> Self {
        match err {
            WireCodecError::FrameTooLarge { size } => Self::FrameTooLarge { size },
            WireCodecError::FrameTooShort { len, min } => Self::FrameTooShort { len, min },
            WireCodecError::LengthMismatch { declared, actual } => {
                Self::LengthMismatch { declared, actual }
            }
            WireCodecError::CellSizeMismatch { expected, actual } => {
                Self::CellSizeMismatch { expected, actual }
            }
            WireCodecError::NonZeroPadding { offset, byte } => {
                Self::NonZeroPadding { offset, byte }
            }
            other => Self::MalformedMeta(other.to_string()),
        }
    }
}

const fn tier_to_tag(tier: Tier) -> TierTag {
    match tier {
        Tier::Low => TierTag::Low,
        Tier::Medium => TierTag::Medium,
        Tier::High => TierTag::High,
    }
}

const fn tag_to_tier(tag: TierTag) -> Tier {
    match tag {
        TierTag::Low => Tier::Low,
        TierTag::Medium => Tier::Medium,
        TierTag::High => Tier::High,
    }
}

/// Compact invocation metadata accompanying `0x01` Warm and `0x02` Cold frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvokeMeta {
    pub request_id: u64,
    pub target_resource_id: u64,
    pub tier: Tier,
    pub policy_forbid_flag: bool,
    /// Optional explicit required scope. When `None`, defaults to the leaf delegation's scope.
    pub required_scope: Option<Scope>,
    /// Optional explicit owner-root manifest epoch presented by the caller (0 extra bytes when `None`).
    pub manifest_epoch: Option<u64>,
    /// Optional explicit owner-root epoch binding the capability chain (0 extra bytes when `None`).
    pub intent_root_epoch: Option<u64>,
}

impl InvokeMeta {
    /// Construct a default `InvokeMeta` with optional fields unset (3-byte compact wire prefix).
    #[must_use]
    pub const fn new(request_id: u64, target_resource_id: u64, tier: Tier) -> Self {
        Self {
            request_id,
            target_resource_id,
            tier,
            policy_forbid_flag: false,
            required_scope: None,
            manifest_epoch: None,
            intent_root_epoch: None,
        }
    }

    /// Encode metadata into a compact deterministic byte prefix (3 B for typical small IDs)
    /// using canonical LEB128 via `mesh_codec::wire_cell::InvokeMetaWire`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireFrameError> {
        let required_scope_cbor = match &self.required_scope {
            Some(scope) => Some(to_dag_cbor(scope)?),
            None => None,
        };
        let wire = InvokeMetaWire {
            request_id: self.request_id,
            target_resource_id: self.target_resource_id,
            tier: tier_to_tag(self.tier),
            policy_forbid_flag: self.policy_forbid_flag,
            required_scope_cbor,
            manifest_epoch: self.manifest_epoch,
            intent_root_epoch: self.intent_root_epoch,
        };
        wire.encode_into(out)?;
        Ok(())
    }

    /// Decode metadata from the beginning of `bytes`, strictly enforcing canonical LEB128
    /// via `mesh_codec::wire_cell::InvokeMetaWire` and returning `(meta, remaining_slice)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), WireFrameError> {
        let (wire, rest) = InvokeMetaWire::decode_prefix(bytes)?;
        let required_scope = match wire.required_scope_cbor {
            Some(scope_cbor) => Some(from_dag_cbor(&scope_cbor)?),
            None => None,
        };
        Ok((
            Self {
                request_id: wire.request_id,
                target_resource_id: wire.target_resource_id,
                tier: tag_to_tier(wire.tier),
                policy_forbid_flag: wire.policy_forbid_flag,
                required_scope,
                manifest_epoch: wire.manifest_epoch,
                intent_root_epoch: wire.intent_root_epoch,
            },
            rest,
        ))
    }
}

/// Server cache-miss response requesting missing content-addressed CBOR blobs on the same stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeedCidResponse {
    pub missing_cids: Vec<[u8; 32]>,
}

#[derive(Debug, Serialize, Deserialize)]
struct NeedCidWire {
    missing_cids: Vec<serde_bytes::ByteBuf>,
}

/// Terminal authorization receipt returned by the responder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyReceiptFrame {
    pub cedar_receipt: CedarPolicyReceipt,
    pub decision: DecisionKind,
    pub deny_reason: Option<DenyReason>,
}

impl PolicyReceiptFrame {
    /// Wrap a `CedarPolicyReceipt` preserving canonical `DecisionKind` and `DenyReason`.
    #[must_use]
    pub fn from_cedar(cedar_receipt: CedarPolicyReceipt) -> Self {
        let decision = cedar_receipt.receipt.decision;
        let deny_reason = cedar_receipt.receipt.deny_reason;
        Self {
            cedar_receipt,
            decision,
            deny_reason,
        }
    }

    /// Convert to `sim_core::Decision`.
    #[must_use]
    pub const fn to_decision(&self) -> Decision {
        match (self.decision, self.deny_reason) {
            (DecisionKind::Permit, _) => Decision::Permit,
            (DecisionKind::Deny, Some(reason)) => Decision::Deny(reason),
            (DecisionKind::Deny, None) => Decision::Deny(DenyReason::PolicyForbid),
        }
    }
}

/// Blobs-only 1-RTT cache hydration follow-up (`0x05`) carrying ONLY the missing raw CBOR blobs
/// requested by `0x03 NeedCidResponse`.
///
/// The responder already holds the initial `0x01` warm `CompactCborBundle` and `InvokeMeta`
/// in memory on the same bidirectional QUIC stream, eliminating both duplicate wire
/// transmission and mid-hydration bundle swapping by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydrateBlobs {
    /// Missing raw CBOR blobs verified against `blake3::hash(blob) == missing_cid`.
    pub blobs: Vec<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct HydrateBlobsWire {
    blobs: Vec<serde_bytes::ByteBuf>,
}

/// Opt-in Post-Quantum warm invocation payload carried inside `TAG_WARM_BUNDLE` (`0x01`)
/// under `WireProfile::PostQuantum` (`8192 B` fixed cell).
///
/// Elides recomputable domain-separated BLAKE3 CIDs and redundant 64-byte classic signature
/// copies so a PQ `Tier::High` warm bundle (Hybrid/ML-DSA-44 delegation + witness + presence)
/// fits cleanly inside `CELL_PQ_WARM_BYTES` (`8192 B`) alongside `Tier::Low` warm bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqWarmBundle {
    pub chain: Vec<(sim_core::DelegationBody, SignatureMaterial)>,
    pub witnesses: Vec<(sim_core::WitnessReceiptBody, SignatureMaterial)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_merkle_root: Option<Cid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence: Option<(sim_core::UserPresenceBody, SignatureMaterial)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_card_cid: Option<Cid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_set_cid: Option<Cid>,
}

impl PqWarmBundle {
    /// Compress a `CapabilityBundle` (preserving full `SignatureMaterial` on every artifact)
    /// into a `PqWarmBundle` referencing cached `issuer_card_cid` / `witness_set_cid` blobs.
    #[must_use]
    pub fn from_capability_bundle(
        bundle: &sim_core::CapabilityBundle,
        issuer_card_cid: Option<Cid>,
        witness_set_cid: Option<Cid>,
    ) -> Self {
        Self {
            chain: bundle
                .chain
                .iter()
                .map(|d| (d.body.clone(), d.signature_material()))
                .collect(),
            witnesses: bundle
                .witnesses
                .iter()
                .map(|w| (w.body, w.signature_material()))
                .collect(),
            history_merkle_root: bundle.history_merkle_root,
            presence: bundle
                .presence
                .as_ref()
                .map(|p| (p.body, p.signature_material())),
            issuer_card_cid,
            witness_set_cid,
        }
    }

    /// Reconstruct the full `CapabilityBundle` by recomputing canonical domain-separated BLAKE3
    /// CIDs and splitting each `SignatureMaterial` into `(signature, pq_signature)`.
    pub fn to_capability_bundle(&self) -> Result<sim_core::CapabilityBundle, WireError> {
        let mut chain = Vec::with_capacity(self.chain.len());
        for (body, sig_mat) in &self.chain {
            let body_cbor = to_dag_cbor(body)?;
            let cid = blake3_cid(sim_core::DOMAIN_DELEGATION, &body_cbor);
            let (signature, pq_signature) =
                crate::enrollment::split_agile_signature(sig_mat.clone());
            chain.push(sim_core::SignedDelegation {
                cid,
                body: body.clone(),
                signature,
                pq_signature,
            });
        }

        let mut witnesses = Vec::with_capacity(self.witnesses.len());
        for (body, sig_mat) in &self.witnesses {
            let body_cbor = to_dag_cbor(body)?;
            let cid = blake3_cid(sim_core::DOMAIN_WITNESS, &body_cbor);
            let (signature, pq_signature) =
                crate::enrollment::split_agile_signature(sig_mat.clone());
            witnesses.push(sim_core::SignedWitnessReceipt {
                cid,
                body: *body,
                signature,
                pq_signature,
            });
        }

        let presence = match &self.presence {
            Some((body, sig_mat)) => {
                let body_cbor = to_dag_cbor(body)?;
                let cid = blake3_cid(sim_core::DOMAIN_USER_PRESENCE, &body_cbor);
                let (signature, pq_signature) =
                    crate::enrollment::split_agile_signature(sig_mat.clone());
                Some(sim_core::SignedUserPresenceAttestation {
                    cid,
                    body: *body,
                    signature,
                    pq_signature,
                })
            }
            None => None,
        };

        Ok(sim_core::CapabilityBundle {
            chain,
            witnesses,
            history_merkle_root: self.history_merkle_root,
            presence,
        })
    }
}

/// Tagged bidirectional QUIC stream frame for `DAEMON_AUTH_ALPN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    /// `0x01`: Warm CID-referenced `CompactCborBundle` invocation (~452 B inner payload, padded to 640 B / 8192 B cell).
    WarmBundle {
        meta: InvokeMeta,
        compact_bundle_bytes: Vec<u8>,
    },
    /// `0x02`: Cold self-contained `CapabilityBundle` invocation (~944 B inner payload, padded to 1280 B / 16384 B cell).
    ColdBundle {
        meta: InvokeMeta,
        bundle_bytes: Vec<u8>,
    },
    /// `0x03`: Server request for missing content-addressed CBOR blobs (padded to warm cell).
    NeedCidResponse(NeedCidResponse),
    /// `0x04`: Terminal `CedarPolicyReceipt` + canonical `DecisionKind` / `DenyReason` (padded to fixed cell).
    PolicyReceipt(PolicyReceiptFrame),
    /// `0x05`: Client blobs-only 1-RTT hydration response carrying ONLY requested CID blobs (padded to warm cell).
    HydrateBlobs(HydrateBlobs),
    /// `0x06`: Optional client L7 TLS-exporter session-binding proof (`SignatureMaterial`) preceding an invocation.
    ExporterBindingProof(SignatureMaterial),
}

impl WireFrame {
    /// Return the 1-byte leading wire tag for this frame variant.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::WarmBundle { .. } => TAG_WARM_BUNDLE,
            Self::ColdBundle { .. } => TAG_COLD_BUNDLE,
            Self::NeedCidResponse(_) => TAG_NEED_CID_RESPONSE,
            Self::PolicyReceipt(_) => TAG_POLICY_RECEIPT,
            Self::HydrateBlobs(_) => TAG_HYDRATE_BLOBS,
            Self::ExporterBindingProof(_) => TAG_EXPORTER_BINDING_PROOF,
        }
    }

    /// Encode this frame into a uniform zero-padded fixed wire cell under `WireProfile::ClassicBle`
    /// (`640 B`, `1280 B`, or `2048 B`), enforcing `MAX_FRAME_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, WireFrameError> {
        self.encode_with_profile(WireProfile::ClassicBle)
    }

    /// Encode this frame into a uniform zero-padded fixed wire cell under `profile`
    /// (`ClassicBle`: `640/1280/2048 B`, `PostQuantum`: `8192/16384/32768 B`).
    pub fn encode_with_profile(&self, profile: WireProfile) -> Result<Vec<u8>, WireFrameError> {
        let mut payload = Vec::new();
        match self {
            Self::WarmBundle {
                meta,
                compact_bundle_bytes,
            } => {
                meta.encode_into(&mut payload)?;
                payload.extend_from_slice(compact_bundle_bytes);
            }
            Self::ColdBundle { meta, bundle_bytes } => {
                meta.encode_into(&mut payload)?;
                payload.extend_from_slice(bundle_bytes);
            }
            Self::NeedCidResponse(resp) => {
                let wire = NeedCidWire {
                    missing_cids: resp
                        .missing_cids
                        .iter()
                        .map(|c| serde_bytes::ByteBuf::from(c.to_vec()))
                        .collect(),
                };
                payload = to_dag_cbor(&wire)?;
            }
            Self::PolicyReceipt(receipt) => {
                payload = to_dag_cbor(receipt)?;
            }
            Self::HydrateBlobs(hydrate) => {
                let wire = HydrateBlobsWire {
                    blobs: hydrate
                        .blobs
                        .iter()
                        .map(|raw| serde_bytes::ByteBuf::from(raw.clone()))
                        .collect(),
                };
                payload = to_dag_cbor(&wire)?;
            }
            Self::ExporterBindingProof(proof) => {
                payload = to_dag_cbor(proof)?;
            }
        }

        encode_padded_tagged_frame_with_profile(profile, self.tag(), &payload).map_err(Into::into)
    }

    /// Decode a complete padded fixed-cell wire frame under `WireProfile::ClassicBle`,
    /// strictly enforcing `MAX_FRAME_BYTES`, minimal cell sizing, and all-zero padding
    /// BEFORE any CBOR decode.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireFrameError> {
        Self::decode_with_profile(bytes, WireProfile::ClassicBle)
    }

    /// Decode a complete padded fixed-cell wire frame under `profile`, strictly enforcing
    /// `profile.max_frame_bytes()`, minimal cell sizing, and all-zero padding BEFORE any CBOR decode.
    pub fn decode_with_profile(bytes: &[u8], profile: WireProfile) -> Result<Self, WireFrameError> {
        let (tag, payload) = split_padded_tagged_frame_with_profile(profile, bytes)?;
        Self::decode_payload_with_profile(tag, payload, profile)
    }

    fn decode_payload_with_profile(
        tag: u8,
        payload: &[u8],
        profile: WireProfile,
    ) -> Result<Self, WireFrameError> {
        if FRAME_HEADER_BYTES + payload.len() > profile.max_frame_bytes() {
            return Err(WireFrameError::FrameTooLarge {
                size: FRAME_HEADER_BYTES + payload.len(),
            });
        }
        match tag {
            TAG_WARM_BUNDLE => {
                let (meta, rest) = InvokeMeta::decode_prefix(payload)?;
                Ok(Self::WarmBundle {
                    meta,
                    compact_bundle_bytes: rest.to_vec(),
                })
            }
            TAG_COLD_BUNDLE => {
                let (meta, rest) = InvokeMeta::decode_prefix(payload)?;
                Ok(Self::ColdBundle {
                    meta,
                    bundle_bytes: rest.to_vec(),
                })
            }
            TAG_NEED_CID_RESPONSE => {
                let wire: NeedCidWire = from_dag_cbor(payload)?;
                let mut missing_cids = Vec::with_capacity(wire.missing_cids.len());
                for cid_buf in wire.missing_cids {
                    let cid: [u8; 32] = cid_buf.as_slice().try_into().map_err(|_| {
                        WireFrameError::MalformedMeta(format!(
                            "expected 32-byte CID in NeedCidResponse, got {}",
                            cid_buf.len()
                        ))
                    })?;
                    missing_cids.push(cid);
                }
                Ok(Self::NeedCidResponse(NeedCidResponse { missing_cids }))
            }
            TAG_POLICY_RECEIPT => {
                let receipt: PolicyReceiptFrame = from_dag_cbor(payload)?;
                Ok(Self::PolicyReceipt(receipt))
            }
            TAG_HYDRATE_BLOBS => {
                let wire: HydrateBlobsWire = from_dag_cbor(payload)?;
                let blobs = wire
                    .blobs
                    .into_iter()
                    .map(serde_bytes::ByteBuf::into_vec)
                    .collect();
                Ok(Self::HydrateBlobs(HydrateBlobs { blobs }))
            }
            TAG_EXPORTER_BINDING_PROOF => {
                let proof: SignatureMaterial = from_dag_cbor(payload)?;
                Ok(Self::ExporterBindingProof(proof))
            }
            other => Err(WireFrameError::UnknownTag(other)),
        }
    }
}

/// Encode an unpadded tagged payload into `[tag: u8][payload_len: u16 BE][payload]`,
/// enforcing `MAX_FRAME_BYTES` (used by `DAEMON_WITNESS_ALPN` `0x10..=0x13` frames).
pub fn encode_raw_tagged_frame(tag: u8, payload: &[u8]) -> Result<Vec<u8>, WireFrameError> {
    codec_encode_raw_tagged_frame(tag, payload).map_err(Into::into)
}

/// Validate unpadded frame bounds and split `[tag: u8][payload_len: u16 BE][payload]` before CBOR decode.
pub fn split_raw_tagged_frame(bytes: &[u8]) -> Result<(u8, &[u8]), WireFrameError> {
    codec_split_raw_tagged_frame(bytes).map_err(Into::into)
}

/// Write an unpadded raw tagged frame bounded by `MAX_FRAME_BYTES` to a QUIC `SendStream`.
pub async fn write_raw_tagged_frame(
    send: &mut SendStream,
    tag: u8,
    payload: &[u8],
) -> Result<usize, WireFrameError> {
    let encoded = encode_raw_tagged_frame(tag, payload)?;
    let len = encoded.len();
    send.write_all(&encoded)
        .await
        .map_err(|e| WireFrameError::StreamWrite(e.to_string()))?;
    Ok(len)
}

/// Read an unpadded raw tagged frame from a QUIC `RecvStream`, enforcing `MAX_FRAME_BYTES` BEFORE allocation.
pub async fn read_raw_tagged_frame(
    recv: &mut RecvStream,
) -> Result<(u8, Vec<u8>, usize), WireFrameError> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| WireFrameError::StreamRead(e.to_string()))?;

    let tag = header[0];
    let payload_len = u16::from_be_bytes([header[1], header[2]]) as usize;
    let total_len = FRAME_HEADER_BYTES + payload_len;
    if total_len > MAX_FRAME_BYTES {
        return Err(WireFrameError::FrameTooLarge { size: total_len });
    }

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| WireFrameError::StreamRead(e.to_string()))?;
    }
    Ok((tag, payload, total_len))
}

/// Write a uniform padded fixed-cell `WireFrame` under `WireProfile::ClassicBle` (`640/1280/2048 B`).
pub async fn write_frame(
    send: &mut SendStream,
    frame: &WireFrame,
) -> Result<usize, WireFrameError> {
    write_frame_with_profile(send, frame, WireProfile::ClassicBle).await
}

/// Write a uniform padded fixed-cell `WireFrame` under `profile` (`ClassicBle` or `PostQuantum`),
/// returning the exact padded cell byte count written.
pub async fn write_frame_with_profile(
    send: &mut SendStream,
    frame: &WireFrame,
    profile: WireProfile,
) -> Result<usize, WireFrameError> {
    let encoded = frame.encode_with_profile(profile)?;
    let len = encoded.len();
    send.write_all(&encoded)
        .await
        .map_err(|e| WireFrameError::StreamWrite(e.to_string()))?;
    Ok(len)
}

/// Read a single uniform padded fixed-cell `WireFrame` under `WireProfile::ClassicBle` (`640/1280/2048 B`).
pub async fn read_frame(recv: &mut RecvStream) -> Result<(WireFrame, usize), WireFrameError> {
    read_frame_with_profile(recv, WireProfile::ClassicBle).await
}

/// Read a single uniform padded fixed-cell `WireFrame` under `profile`, enforcing
/// `expected_padded_frame_len_for_profile(profile, header)` and `profile.max_frame_bytes()`
/// BEFORE allocating, then validating all-zero cell padding before decoding CBOR.
pub async fn read_frame_with_profile(
    recv: &mut RecvStream,
    profile: WireProfile,
) -> Result<(WireFrame, usize), WireFrameError> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| WireFrameError::StreamRead(e.to_string()))?;

    let (_tag, _payload_len, total_cell_len) =
        expected_padded_frame_len_for_profile(profile, header)?;
    if total_cell_len > profile.max_frame_bytes() {
        return Err(WireFrameError::FrameTooLarge {
            size: total_cell_len,
        });
    }

    let mut cell = vec![0u8; total_cell_len];
    cell[..FRAME_HEADER_BYTES].copy_from_slice(&header);
    if total_cell_len > FRAME_HEADER_BYTES {
        recv.read_exact(&mut cell[FRAME_HEADER_BYTES..])
            .await
            .map_err(|e| WireFrameError::StreamRead(e.to_string()))?;
    }

    let (tag, payload) = split_padded_tagged_frame_with_profile(profile, &cell)?;
    let frame = WireFrame::decode_payload_with_profile(tag, payload, profile)?;
    Ok((frame, total_cell_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversize_frame_rejected_before_decode() {
        let mut raw = vec![0u8; MAX_FRAME_BYTES + 1];
        raw[0] = TAG_WARM_BUNDLE;
        let err = WireFrame::decode(&raw).expect_err("must reject oversize frame");
        assert!(matches!(err, WireFrameError::FrameTooLarge { .. }));
    }

    #[test]
    fn need_cid_and_hydrate_blobs_roundtrip() {
        let cid_a = [0xAA; 32];
        let cid_b = [0xBB; 32];
        let frame = WireFrame::NeedCidResponse(NeedCidResponse {
            missing_cids: vec![cid_a, cid_b],
        });
        let encoded = frame.encode().expect("encode");
        assert_eq!(encoded.len(), CELL_WARM_BYTES);
        let decoded = WireFrame::decode(&encoded).expect("decode");
        assert_eq!(frame, decoded);

        let hydrate = WireFrame::HydrateBlobs(HydrateBlobs {
            blobs: vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8, 9]],
        });
        let h_encoded = hydrate.encode().expect("encode hydrate");
        assert_eq!(h_encoded.len(), CELL_WARM_BYTES);
        let h_decoded = WireFrame::decode(&h_encoded).expect("decode hydrate");
        assert_eq!(hydrate, h_decoded);
    }

    #[test]
    fn warm_low_and_warm_high_encode_to_identical_640b_cells() {
        let warm_low = WireFrame::WarmBundle {
            meta: InvokeMeta::new(10, 1, Tier::Low),
            compact_bundle_bytes: vec![0x11u8; 452],
        };
        let warm_high = WireFrame::WarmBundle {
            meta: InvokeMeta::new(11, 1, Tier::High),
            compact_bundle_bytes: vec![0x22u8; 568],
        };

        let low_wire = warm_low.encode().expect("encode warm_low");
        let high_wire = warm_high.encode().expect("encode warm_high");

        assert_eq!(low_wire.len(), CELL_WARM_BYTES);
        assert_eq!(high_wire.len(), CELL_WARM_BYTES);
        assert_eq!(low_wire.len(), 640);
        assert_eq!(low_wire.len(), high_wire.len());

        assert_eq!(WireFrame::decode(&low_wire).expect("decode low"), warm_low);
        assert_eq!(
            WireFrame::decode(&high_wire).expect("decode high"),
            warm_high
        );
    }

    #[test]
    fn cold_depth2_encodes_to_1280b_cell() {
        let cold_depth2 = WireFrame::ColdBundle {
            meta: InvokeMeta::new(20, 1, Tier::High),
            bundle_bytes: vec![0x33u8; 1170],
        };
        let cold_wire = cold_depth2.encode().expect("encode cold_depth2");
        assert_eq!(cold_wire.len(), CELL_COLD_BYTES);
        assert_eq!(cold_wire.len(), 1280);
        assert_eq!(
            WireFrame::decode(&cold_wire).expect("decode cold"),
            cold_depth2
        );
    }

    #[test]
    fn rejects_non_canonical_leb128_in_invoke_meta() {
        // Non-canonical 0 ([0x80, 0x00]) in request_id.
        let bad_zero = [0x00u8, 0x80, 0x00, 0x01];
        assert!(matches!(
            InvokeMeta::decode_prefix(&bad_zero),
            Err(WireFrameError::MalformedMeta(_))
        ));

        // Non-canonical 1 ([0x81, 0x00]) in target_resource_id.
        let bad_one = [0x00u8, 0x01, 0x81, 0x00];
        assert!(matches!(
            InvokeMeta::decode_prefix(&bad_one),
            Err(WireFrameError::MalformedMeta(_))
        ));
    }

    #[test]
    fn rejects_tampered_zero_padding_and_non_minimal_cell_inflation() {
        let warm = WireFrame::WarmBundle {
            meta: InvokeMeta::new(1, 2, Tier::Medium),
            compact_bundle_bytes: vec![0xABu8; 128],
        };
        let mut cell = warm.encode().expect("encode warm");
        assert_eq!(cell.len(), CELL_WARM_BYTES);

        // Flip a trailing zero-padding byte.
        let tamper_offset = CELL_WARM_BYTES - 1;
        cell[tamper_offset] = 0x42;
        assert!(matches!(
            WireFrame::decode(&cell),
            Err(WireFrameError::NonZeroPadding {
                offset,
                byte: 0x42
            }) if offset == tamper_offset
        ));

        // Inflate a warm frame that fits in 640 B into a 1280 B zero-padded buffer.
        let valid_cell = warm.encode().expect("encode warm");
        let mut inflated = vec![0u8; CELL_COLD_BYTES];
        inflated[..CELL_WARM_BYTES].copy_from_slice(&valid_cell);
        assert!(matches!(
            WireFrame::decode(&inflated),
            Err(WireFrameError::CellSizeMismatch {
                expected: CELL_WARM_BYTES,
                actual: CELL_COLD_BYTES
            })
        ));
    }
}
