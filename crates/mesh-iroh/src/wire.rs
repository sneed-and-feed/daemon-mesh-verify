//! Bounded binary wire framing for `DAEMON_AUTH_ALPN` and `DAEMON_WITNESS_ALPN`
//! bidirectional QUIC streams.
//!
//! Every frame on the wire uses a 3-byte header (`[tag: u8][payload_len: u16 BE]`)
//! followed by `payload_len` bytes, strictly enforcing `MAX_FRAME_BYTES = 2048`
//! BEFORE allocating payload buffers or decoding CBOR.

use iroh::endpoint::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, Decision, DecisionKind, DenyReason, Did, Scope, ScopeEntry, Tier, WireError, blake3_cid,
    from_dag_cbor, to_dag_cbor,
};
use sim_policy::CedarPolicyReceipt;
use thiserror::Error;

/// ALPN identifier for offline-first daemon capability admission over Iroh QUIC.
pub const DAEMON_AUTH_ALPN: &[u8] = b"/sneed-daemon/auth-cbor/1";

/// Domain separation prefix for deterministic intent challenge CIDs bound by
/// `SignedUserPresenceAttestation`.
pub const DOMAIN_INTENT_CHALLENGE: &[u8] = b"daemon-mesh/intent-challenge/v1";

/// Hard upper bound on any single wire frame (header + payload), enforced prior
/// to CBOR deserialization.
pub const MAX_FRAME_BYTES: usize = 2048;

/// Frame header byte length (`1-byte tag + 2-byte big-endian payload length`).
pub const FRAME_HEADER_BYTES: usize = 3;

/// Leading 1-byte tag for a warm `CompactCborBundle` invocation (~452 B payload).
pub const TAG_WARM_BUNDLE: u8 = 0x01;
/// Leading 1-byte tag for a cold self-contained `CapabilityBundle` invocation (~944 B payload).
pub const TAG_COLD_BUNDLE: u8 = 0x02;
/// Leading 1-byte tag for a 1-RTT `NeedCidResponse` cache-miss reply.
pub const TAG_NEED_CID_RESPONSE: u8 = 0x03;
/// Leading 1-byte tag for a terminal `PolicyReceiptFrame` reply.
pub const TAG_POLICY_RECEIPT: u8 = 0x04;
/// Leading 1-byte tag for a 1-RTT blobs-only `HydrateBlobs` follow-up carrying ONLY missing blobs.
pub const TAG_HYDRATE_BLOBS: u8 = 0x05;

const FLAG_TIER_MASK: u8 = 0b0000_0011;
const FLAG_POLICY_FORBID: u8 = 0b0000_1000;
const FLAG_EXPLICIT_SCOPE: u8 = 0b0001_0000;
const FLAG_MANIFEST_EPOCH: u8 = 0b0010_0000;
const FLAG_INTENT_ROOT_EPOCH: u8 = 0b0100_0000;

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

    /// Encode metadata into a compact deterministic byte prefix (3 B for typical small IDs).
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireFrameError> {
        let tier_bits: u8 = match self.tier {
            Tier::Low => 0,
            Tier::Medium => 1,
            Tier::High => 2,
        };
        let mut flags = tier_bits;
        if self.policy_forbid_flag {
            flags |= FLAG_POLICY_FORBID;
        }
        if self.required_scope.is_some() {
            flags |= FLAG_EXPLICIT_SCOPE;
        }
        if self.manifest_epoch.is_some() {
            flags |= FLAG_MANIFEST_EPOCH;
        }
        if self.intent_root_epoch.is_some() {
            flags |= FLAG_INTENT_ROOT_EPOCH;
        }
        out.push(flags);
        encode_u64_leb128(self.request_id, out);
        encode_u64_leb128(self.target_resource_id, out);
        if let Some(scope) = &self.required_scope {
            let scope_cbor = to_dag_cbor(scope)?;
            let len_u16 = u16::try_from(scope_cbor.len()).map_err(|_| {
                WireFrameError::MalformedMeta("required_scope exceeds u16 length".to_owned())
            })?;
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(&scope_cbor);
        }
        if let Some(manifest_epoch) = self.manifest_epoch {
            encode_u64_leb128(manifest_epoch, out);
        }
        if let Some(intent_root_epoch) = self.intent_root_epoch {
            encode_u64_leb128(intent_root_epoch, out);
        }
        Ok(())
    }

    /// Decode metadata from the beginning of `bytes`, returning `(meta, remaining_slice)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), WireFrameError> {
        if bytes.is_empty() {
            return Err(WireFrameError::MalformedMeta(
                "empty metadata prefix".to_owned(),
            ));
        }
        let flags = bytes[0];
        let tier = match flags & FLAG_TIER_MASK {
            0 => Tier::Low,
            1 => Tier::Medium,
            2 => Tier::High,
            other => {
                return Err(WireFrameError::MalformedMeta(format!(
                    "invalid tier bits {other}"
                )));
            }
        };
        let allowed_flags = FLAG_TIER_MASK
            | FLAG_POLICY_FORBID
            | FLAG_EXPLICIT_SCOPE
            | FLAG_MANIFEST_EPOCH
            | FLAG_INTENT_ROOT_EPOCH;
        if (flags & !allowed_flags) != 0 {
            return Err(WireFrameError::MalformedMeta(format!(
                "reserved flag bits set: 0x{flags:02x}"
            )));
        }
        let policy_forbid_flag = (flags & FLAG_POLICY_FORBID) != 0;
        let has_scope = (flags & FLAG_EXPLICIT_SCOPE) != 0;
        let has_manifest_epoch = (flags & FLAG_MANIFEST_EPOCH) != 0;
        let has_intent_root_epoch = (flags & FLAG_INTENT_ROOT_EPOCH) != 0;

        let mut cursor = &bytes[1..];
        let request_id = decode_u64_leb128(&mut cursor)?;
        let target_resource_id = decode_u64_leb128(&mut cursor)?;
        let required_scope = if has_scope {
            if cursor.len() < 2 {
                return Err(WireFrameError::MalformedMeta(
                    "truncated explicit scope length".to_owned(),
                ));
            }
            let scope_len = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
            cursor = &cursor[2..];
            if cursor.len() < scope_len {
                return Err(WireFrameError::MalformedMeta(
                    "truncated explicit scope payload".to_owned(),
                ));
            }
            let scope: Scope = from_dag_cbor(&cursor[..scope_len])?;
            cursor = &cursor[scope_len..];
            Some(scope)
        } else {
            None
        };
        let manifest_epoch = if has_manifest_epoch {
            Some(decode_u64_leb128(&mut cursor)?)
        } else {
            None
        };
        let intent_root_epoch = if has_intent_root_epoch {
            Some(decode_u64_leb128(&mut cursor)?)
        } else {
            None
        };

        Ok((
            Self {
                request_id,
                target_resource_id,
                tier,
                policy_forbid_flag,
                required_scope,
                manifest_epoch,
                intent_root_epoch,
            },
            cursor,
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
/// in memory on the same bidirectional QUIC stream, eliminating both duplicate ~458 B wire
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

/// Tagged bidirectional QUIC stream frame for `DAEMON_AUTH_ALPN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    /// `0x01`: Warm CID-referenced `CompactCborBundle` invocation (~452 B payload).
    WarmBundle {
        meta: InvokeMeta,
        compact_bundle_bytes: Vec<u8>,
    },
    /// `0x02`: Cold self-contained `CapabilityBundle` invocation (~944 B payload).
    ColdBundle {
        meta: InvokeMeta,
        bundle_bytes: Vec<u8>,
    },
    /// `0x03`: Server request for missing content-addressed CBOR blobs.
    NeedCidResponse(NeedCidResponse),
    /// `0x04`: Terminal `CedarPolicyReceipt` + canonical `DecisionKind` / `DenyReason`.
    PolicyReceipt(PolicyReceiptFrame),
    /// `0x05`: Client blobs-only 1-RTT hydration response carrying ONLY requested CID blobs.
    HydrateBlobs(HydrateBlobs),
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
        }
    }

    /// Encode this frame into `[tag: u8][payload_len: u16 BE][payload]`, enforcing `MAX_FRAME_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, WireFrameError> {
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
        }

        encode_raw_tagged_frame(self.tag(), &payload)
    }

    /// Decode a complete wire frame, strictly enforcing `MAX_FRAME_BYTES` BEFORE any CBOR decode.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireFrameError> {
        let (tag, payload) = split_raw_tagged_frame(bytes)?;
        Self::decode_payload(tag, payload)
    }

    fn decode_payload(tag: u8, payload: &[u8]) -> Result<Self, WireFrameError> {
        if FRAME_HEADER_BYTES + payload.len() > MAX_FRAME_BYTES {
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
            other => Err(WireFrameError::UnknownTag(other)),
        }
    }
}

/// Encode a tagged payload into `[tag: u8][payload_len: u16 BE][payload]`, enforcing `MAX_FRAME_BYTES`.
pub fn encode_raw_tagged_frame(tag: u8, payload: &[u8]) -> Result<Vec<u8>, WireFrameError> {
    let total_len = FRAME_HEADER_BYTES + payload.len();
    if total_len > MAX_FRAME_BYTES {
        return Err(WireFrameError::FrameTooLarge { size: total_len });
    }
    let payload_len_u16 = u16::try_from(payload.len())
        .map_err(|_| WireFrameError::FrameTooLarge { size: total_len })?;

    let mut frame = Vec::with_capacity(total_len);
    frame.push(tag);
    frame.extend_from_slice(&payload_len_u16.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Validate frame bounds and split `[tag: u8][payload_len: u16 BE][payload]` before CBOR decode.
pub fn split_raw_tagged_frame(bytes: &[u8]) -> Result<(u8, &[u8]), WireFrameError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(WireFrameError::FrameTooLarge { size: bytes.len() });
    }
    if bytes.len() < FRAME_HEADER_BYTES {
        return Err(WireFrameError::FrameTooShort {
            len: bytes.len(),
            min: FRAME_HEADER_BYTES,
        });
    }
    let tag = bytes[0];
    let declared_len = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
    let payload = &bytes[FRAME_HEADER_BYTES..];
    if payload.len() != declared_len {
        return Err(WireFrameError::LengthMismatch {
            declared: declared_len,
            actual: payload.len(),
        });
    }
    Ok((tag, payload))
}

/// Write a raw tagged frame bounded by `MAX_FRAME_BYTES` to a QUIC `SendStream`.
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

/// Read a raw tagged frame from a QUIC `RecvStream`, enforcing `MAX_FRAME_BYTES` BEFORE allocation.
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

/// Write a bounded `WireFrame` to a QUIC `SendStream`, returning the exact byte count written.
pub async fn write_frame(
    send: &mut SendStream,
    frame: &WireFrame,
) -> Result<usize, WireFrameError> {
    let encoded = frame.encode()?;
    let len = encoded.len();
    send.write_all(&encoded)
        .await
        .map_err(|e| WireFrameError::StreamWrite(e.to_string()))?;
    Ok(len)
}

/// Read a single bounded `WireFrame` from a QUIC `RecvStream`, enforcing `MAX_FRAME_BYTES`
/// BEFORE allocating the payload buffer or decoding CBOR.
pub async fn read_frame(recv: &mut RecvStream) -> Result<(WireFrame, usize), WireFrameError> {
    let (tag, payload, total_len) = read_raw_tagged_frame(recv).await?;
    let frame = WireFrame::decode_payload(tag, &payload)?;
    Ok((frame, total_len))
}

fn encode_u64_leb128(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn decode_u64_leb128(cursor: &mut &[u8]) -> Result<u64, WireFrameError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for i in 0..10 {
        if cursor.is_empty() {
            return Err(WireFrameError::MalformedMeta(
                "truncated LEB128 integer".to_owned(),
            ));
        }
        let byte = cursor[0];
        *cursor = &cursor[1..];
        if i == 9 && (byte & 0xFE) != 0 {
            return Err(WireFrameError::MalformedMeta(
                "LEB128 u64 overflow".to_owned(),
            ));
        }
        result |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(WireFrameError::MalformedMeta(
        "unterminated LEB128 integer".to_owned(),
    ))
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
        assert!(encoded.len() <= MAX_FRAME_BYTES);
        let decoded = WireFrame::decode(&encoded).expect("decode");
        assert_eq!(frame, decoded);

        let hydrate = WireFrame::HydrateBlobs(HydrateBlobs {
            blobs: vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8, 9]],
        });
        let h_encoded = hydrate.encode().expect("encode hydrate");
        assert!(h_encoded.len() <= MAX_FRAME_BYTES);
        let h_decoded = WireFrame::decode(&h_encoded).expect("decode hydrate");
        assert_eq!(hydrate, h_decoded);
    }
}
