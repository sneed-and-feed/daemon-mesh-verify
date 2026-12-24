//! Bounded binary wire framing, compact `InvokeMetaWire` binary header codec,
//! and uniform padded fixed-cell framing for `DAEMON_AUTH_ALPN` and
//! `DAEMON_WITNESS_ALPN` QUIC streams.
//!
//! Uniform fixed-cell framing pads payloads to deterministic length buckets
//! (`640 B`, `1280 B`, or `2048 B`) so that warm invocations across security
//! tiers (e.g., 458 B low-tier and 574 B high-tier) occupy identical 640-byte
//! wire cells while preserving exact length-prefix recovery and strict zero
//! padding validation.

use std::error::Error;
use std::fmt;

use crate::leb128::{Leb128Error, encode_u64_leb128};

/// Hard upper bound on any single wire frame (header + payload + padding).
pub const MAX_FRAME_BYTES: usize = 2048;

/// Frame header byte length (`1-byte tag + 2-byte big-endian payload length`).
pub const FRAME_HEADER_BYTES: usize = 3;

/// Fixed cell size for warm invocation and compact response frames (`<= 640 B`).
pub const CELL_WARM_BYTES: usize = 640;

/// Fixed cell size for cold self-contained bundles and medium frames (`<= 1280 B`).
pub const CELL_COLD_BYTES: usize = 1280;

/// Maximum fixed cell size (`2048 B`, equal to `MAX_FRAME_BYTES`).
pub const CELL_MAX_BYTES: usize = MAX_FRAME_BYTES;

/// Fixed cell size for opt-in Post-Quantum warm invocation and compact response frames (`<= 8192 B`).
pub const CELL_PQ_WARM_BYTES: usize = 8192;

/// Fixed cell size for opt-in Post-Quantum cold self-contained bundles and medium frames (`<= 16384 B`).
pub const CELL_PQ_COLD_BYTES: usize = 16384;

/// Maximum fixed cell size for the opt-in Post-Quantum wire profile (`32768 B`).
pub const CELL_PQ_MAX_BYTES: usize = 32768;

/// Wire framing profile selecting deterministic fixed-cell length buckets.
///
/// [`WireProfile::ClassicBle`] preserves the default BLE-friendly `640 / 1280 / 2048 B`
/// buckets; [`WireProfile::PostQuantum`] opts into `8192 / 16384 / 32768 B` buckets
/// sized for post-quantum (ML-DSA / hybrid) signature and key payloads.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum WireProfile {
    /// Default BLE-friendly fixed-cell profile (`640 / 1280 / 2048 B`).
    #[default]
    ClassicBle,
    /// Opt-in Post-Quantum fixed-cell profile (`8192 / 16384 / 32768 B`).
    PostQuantum,
}

impl WireProfile {
    /// Maximum wire frame size (header + payload + padding) permitted by this profile.
    #[must_use]
    pub const fn max_frame_bytes(self) -> usize {
        match self {
            Self::ClassicBle => MAX_FRAME_BYTES,
            Self::PostQuantum => CELL_PQ_MAX_BYTES,
        }
    }

    /// Warm fixed cell size for this profile (`640 B` for `ClassicBle`, `8192 B` for `PostQuantum`).
    #[must_use]
    pub const fn warm_cell_bytes(self) -> usize {
        match self {
            Self::ClassicBle => CELL_WARM_BYTES,
            Self::PostQuantum => CELL_PQ_WARM_BYTES,
        }
    }

    /// Cold fixed cell size for this profile (`1280 B` for `ClassicBle`, `16384 B` for `PostQuantum`).
    #[must_use]
    pub const fn cold_cell_bytes(self) -> usize {
        match self {
            Self::ClassicBle => CELL_COLD_BYTES,
            Self::PostQuantum => CELL_PQ_COLD_BYTES,
        }
    }
}

/// Leading 1-byte tag for a warm `CompactCborBundle` invocation.
pub const TAG_WARM_BUNDLE: u8 = 0x01;
/// Leading 1-byte tag for a cold self-contained `CapabilityBundle` invocation.
pub const TAG_COLD_BUNDLE: u8 = 0x02;
/// Leading 1-byte tag for a 1-RTT `NeedCidResponse` cache-miss reply.
pub const TAG_NEED_CID_RESPONSE: u8 = 0x03;
/// Leading 1-byte tag for a terminal `PolicyReceiptFrame` reply.
pub const TAG_POLICY_RECEIPT: u8 = 0x04;
/// Leading 1-byte tag for a 1-RTT blobs-only `HydrateBlobs` follow-up.
pub const TAG_HYDRATE_BLOBS: u8 = 0x05;

const FLAG_TIER_MASK: u8 = 0b0000_0011;
const FLAG_POLICY_FORBID: u8 = 0b0000_1000;
const FLAG_EXPLICIT_SCOPE: u8 = 0b0001_0000;
const FLAG_MANIFEST_EPOCH: u8 = 0b0010_0000;
const FLAG_INTENT_ROOT_EPOCH: u8 = 0b0100_0000;
const ALLOWED_META_FLAGS: u8 = FLAG_TIER_MASK
    | FLAG_POLICY_FORBID
    | FLAG_EXPLICIT_SCOPE
    | FLAG_MANIFEST_EPOCH
    | FLAG_INTENT_ROOT_EPOCH;

/// Errors produced while encoding or decoding wire cells and invocation metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireCodecError {
    /// Total frame size exceeds `MAX_FRAME_BYTES` (`2048 B`).
    FrameTooLarge { size: usize },
    /// Frame buffer is shorter than the required minimum length.
    FrameTooShort { len: usize, min: usize },
    /// Declared payload length does not match available payload bytes.
    LengthMismatch { declared: usize, actual: usize },
    /// Padded cell length does not equal the minimal cell size required for `(tag, declared_len)`.
    CellSizeMismatch { expected: usize, actual: usize },
    /// A trailing padding byte in a fixed-cell frame was non-zero.
    NonZeroPadding { offset: usize, byte: u8 },
    /// Invocation metadata prefix was empty.
    EmptyMetaPrefix,
    /// Two-bit tier field in `InvokeMetaWire` flags held an invalid value (`3`).
    InvalidTierBits(u8),
    /// Reserved flag bit(s) were set in `InvokeMetaWire` flags byte.
    ReservedFlagBits(u8),
    /// Explicit scope CBOR payload length field was truncated (`< 2 B`).
    TruncatedScopeLength,
    /// Explicit scope CBOR payload ended prematurely.
    TruncatedScopePayload { declared: usize, available: usize },
    /// Explicit scope CBOR payload exceeded `u16::MAX` bytes.
    ScopeTooLarge { len: usize },
    /// Underlying canonical LEB128 decoding failure.
    Leb128(Leb128Error),
}

impl From<Leb128Error> for WireCodecError {
    fn from(err: Leb128Error) -> Self {
        Self::Leb128(err)
    }
}

impl fmt::Display for WireCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { size } => {
                write!(
                    f,
                    "wire frame size {size} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})"
                )
            }
            Self::FrameTooShort { len, min } => {
                write!(
                    f,
                    "wire frame too short: got {len} bytes, need at least {min}"
                )
            }
            Self::LengthMismatch { declared, actual } => {
                write!(
                    f,
                    "declared payload length {declared} does not match remaining buffer length {actual}"
                )
            }
            Self::CellSizeMismatch { expected, actual } => {
                write!(
                    f,
                    "padded cell size {actual} does not match minimal required cell {expected}"
                )
            }
            Self::NonZeroPadding { offset, byte } => {
                write!(f, "non-zero padding byte 0x{byte:02x} at offset {offset}")
            }
            Self::EmptyMetaPrefix => f.write_str("empty invocation metadata prefix"),
            Self::InvalidTierBits(bits) => write!(f, "invalid tier bits {bits}"),
            Self::ReservedFlagBits(flags) => write!(f, "reserved flag bits set: 0x{flags:02x}"),
            Self::TruncatedScopeLength => f.write_str("truncated explicit scope length"),
            Self::TruncatedScopePayload {
                declared,
                available,
            } => write!(
                f,
                "truncated explicit scope payload: declared {declared} bytes, available {available}"
            ),
            Self::ScopeTooLarge { len } => {
                write!(f, "required_scope exceeds u16 length ({len} bytes)")
            }
            Self::Leb128(err) => write!(f, "LEB128 metadata error: {err}"),
        }
    }
}

impl Error for WireCodecError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Leb128(err) => Some(err),
            _ => None,
        }
    }
}

/// Wire-level security tier discriminator matching `sim_core::Tier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TierTag {
    Low = 0,
    Medium = 1,
    High = 2,
}

impl TierTag {
    /// Convert this tier tag to its 2-bit wire discriminant.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Parse a 2-bit wire discriminant into `TierTag`.
    pub const fn from_u8(value: u8) -> Result<Self, WireCodecError> {
        match value {
            0 => Ok(Self::Low),
            1 => Ok(Self::Medium),
            2 => Ok(Self::High),
            other => Err(WireCodecError::InvalidTierBits(other)),
        }
    }
}

/// Zero-dependency wire representation of `InvokeMeta` accompanying `0x01` Warm and `0x02` Cold frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvokeMetaWire {
    pub request_id: u64,
    pub target_resource_id: u64,
    pub tier: TierTag,
    pub policy_forbid_flag: bool,
    pub required_scope_cbor: Option<Vec<u8>>,
    pub manifest_epoch: Option<u64>,
    pub intent_root_epoch: Option<u64>,
}

impl InvokeMetaWire {
    /// Construct a default `InvokeMetaWire` with all optional fields unset.
    #[must_use]
    pub const fn new(request_id: u64, target_resource_id: u64, tier: TierTag) -> Self {
        Self {
            request_id,
            target_resource_id,
            tier,
            policy_forbid_flag: false,
            required_scope_cbor: None,
            manifest_epoch: None,
            intent_root_epoch: None,
        }
    }

    /// Encode this metadata header into `out` using canonical unsigned LEB128 fields.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireCodecError> {
        let scope_len_u16 = if let Some(scope_cbor) = &self.required_scope_cbor {
            let len =
                u16::try_from(scope_cbor.len()).map_err(|_| WireCodecError::ScopeTooLarge {
                    len: scope_cbor.len(),
                })?;
            Some(len)
        } else {
            None
        };

        let mut flags = self.tier.to_u8();
        if self.policy_forbid_flag {
            flags |= FLAG_POLICY_FORBID;
        }
        if self.required_scope_cbor.is_some() {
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
        if let (Some(scope_cbor), Some(len_u16)) = (&self.required_scope_cbor, scope_len_u16) {
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(scope_cbor);
        }
        if let Some(manifest_epoch) = self.manifest_epoch {
            encode_u64_leb128(manifest_epoch, out);
        }
        if let Some(intent_root_epoch) = self.intent_root_epoch {
            encode_u64_leb128(intent_root_epoch, out);
        }
        Ok(())
    }

    /// Zero-allocation stack-buffer encoder producing the exact same canonical bytes as
    /// [`Self::encode_into`], returning the number of bytes written into `dst`.
    pub fn encode_into_slice(&self, dst: &mut [u8]) -> Result<usize, WireCodecError> {
        let scope_len_u16 = if let Some(scope_cbor) = &self.required_scope_cbor {
            let len =
                u16::try_from(scope_cbor.len()).map_err(|_| WireCodecError::ScopeTooLarge {
                    len: scope_cbor.len(),
                })?;
            Some(len)
        } else {
            None
        };

        let mut flags = self.tier.to_u8();
        if self.policy_forbid_flag {
            flags |= FLAG_POLICY_FORBID;
        }
        if self.required_scope_cbor.is_some() {
            flags |= FLAG_EXPLICIT_SCOPE;
        }
        if self.manifest_epoch.is_some() {
            flags |= FLAG_MANIFEST_EPOCH;
        }
        if self.intent_root_epoch.is_some() {
            flags |= FLAG_INTENT_ROOT_EPOCH;
        }

        let mut pos = 0usize;
        let mut write_slice = |src: &[u8]| -> Result<(), WireCodecError> {
            let end = pos
                .checked_add(src.len())
                .ok_or(WireCodecError::FrameTooLarge { size: usize::MAX })?;
            if end > dst.len() {
                return Err(WireCodecError::FrameTooLarge { size: end });
            }
            dst[pos..end].copy_from_slice(src);
            pos = end;
            Ok(())
        };

        write_slice(&[flags])?;
        let (req_buf, req_len) = crate::leb128::encode_u64_leb128_array(self.request_id);
        write_slice(&req_buf[..req_len])?;
        let (res_buf, res_len) = crate::leb128::encode_u64_leb128_array(self.target_resource_id);
        write_slice(&res_buf[..res_len])?;
        if let (Some(scope_cbor), Some(len_u16)) = (&self.required_scope_cbor, scope_len_u16) {
            write_slice(&len_u16.to_be_bytes())?;
            write_slice(scope_cbor)?;
        }
        if let Some(manifest_epoch) = self.manifest_epoch {
            let (m_buf, m_len) = crate::leb128::encode_u64_leb128_array(manifest_epoch);
            write_slice(&m_buf[..m_len])?;
        }
        if let Some(intent_root_epoch) = self.intent_root_epoch {
            let (i_buf, i_len) = crate::leb128::encode_u64_leb128_array(intent_root_epoch);
            write_slice(&i_buf[..i_len])?;
        }
        Ok(pos)
    }
}

/// Zero-allocation borrowed view of [`InvokeMetaWire`] produced by [`InvokeMetaBorrowed::decode_prefix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvokeMetaBorrowed<'a> {
    pub request_id: u64,
    pub target_resource_id: u64,
    pub tier: TierTag,
    pub policy_forbid_flag: bool,
    pub required_scope_cbor: Option<&'a [u8]>,
    pub manifest_epoch: Option<u64>,
    pub intent_root_epoch: Option<u64>,
}

impl<'a> InvokeMetaBorrowed<'a> {
    /// Zero-allocation canonical prefix decoder returning `(meta, remaining_slice)`.
    pub fn decode_prefix(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), WireCodecError> {
        if bytes.is_empty() {
            return Err(WireCodecError::EmptyMetaPrefix);
        }
        let flags = bytes[0];
        let mut pos = 1usize;
        let tier = TierTag::from_u8(flags & FLAG_TIER_MASK)?;
        if (flags & !ALLOWED_META_FLAGS) != 0 {
            return Err(WireCodecError::ReservedFlagBits(flags));
        }

        let policy_forbid_flag = (flags & FLAG_POLICY_FORBID) != 0;
        let has_scope = (flags & FLAG_EXPLICIT_SCOPE) != 0;
        let has_manifest_epoch = (flags & FLAG_MANIFEST_EPOCH) != 0;
        let has_intent_root_epoch = (flags & FLAG_INTENT_ROOT_EPOCH) != 0;

        let request_id = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let target_resource_id = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let required_scope_cbor = if has_scope {
            if bytes.len().saturating_sub(pos) < 2 {
                return Err(WireCodecError::TruncatedScopeLength);
            }
            let scope_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
            let available = bytes.len().saturating_sub(pos);
            if available < scope_len {
                return Err(WireCodecError::TruncatedScopePayload {
                    declared: scope_len,
                    available,
                });
            }
            let scope_bytes = &bytes[pos..pos + scope_len];
            pos += scope_len;
            Some(scope_bytes)
        } else {
            None
        };
        let manifest_epoch = if has_manifest_epoch {
            Some(crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?)
        } else {
            None
        };
        let intent_root_epoch = if has_intent_root_epoch {
            Some(crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?)
        } else {
            None
        };

        Ok((
            Self {
                request_id,
                target_resource_id,
                tier,
                policy_forbid_flag,
                required_scope_cbor,
                manifest_epoch,
                intent_root_epoch,
            },
            &bytes[pos..],
        ))
    }

    /// Zero-allocation canonical stack-buffer encoder producing the exact bytes of [`InvokeMetaWire::encode_into`].
    pub fn encode_into_slice(&self, dst: &mut [u8]) -> Result<usize, WireCodecError> {
        let scope_len_u16 = if let Some(scope_cbor) = self.required_scope_cbor {
            let len =
                u16::try_from(scope_cbor.len()).map_err(|_| WireCodecError::ScopeTooLarge {
                    len: scope_cbor.len(),
                })?;
            Some(len)
        } else {
            None
        };

        let mut flags = self.tier.to_u8();
        if self.policy_forbid_flag {
            flags |= FLAG_POLICY_FORBID;
        }
        if self.required_scope_cbor.is_some() {
            flags |= FLAG_EXPLICIT_SCOPE;
        }
        if self.manifest_epoch.is_some() {
            flags |= FLAG_MANIFEST_EPOCH;
        }
        if self.intent_root_epoch.is_some() {
            flags |= FLAG_INTENT_ROOT_EPOCH;
        }

        fn write_leb(dst: &mut [u8], pos: &mut usize, v: u64) -> Result<(), WireCodecError> {
            if v < 0x80 {
                if *pos >= dst.len() {
                    return Err(WireCodecError::FrameTooLarge { size: *pos + 1 });
                }
                dst[*pos] = v as u8;
                *pos += 1;
                return Ok(());
            }
            let (buf, len) = crate::leb128::encode_u64_leb128_array(v);
            let end = pos
                .checked_add(len)
                .ok_or(WireCodecError::FrameTooLarge { size: usize::MAX })?;
            if end > dst.len() {
                return Err(WireCodecError::FrameTooLarge { size: end });
            }
            dst[*pos..end].copy_from_slice(&buf[..len]);
            *pos = end;
            Ok(())
        }

        if dst.is_empty() {
            return Err(WireCodecError::FrameTooLarge { size: 1 });
        }
        dst[0] = flags;
        let mut pos = 1usize;
        write_leb(dst, &mut pos, self.request_id)?;
        write_leb(dst, &mut pos, self.target_resource_id)?;
        if let (Some(scope_cbor), Some(len_u16)) = (self.required_scope_cbor, scope_len_u16) {
            let end = pos
                .checked_add(2 + scope_cbor.len())
                .ok_or(WireCodecError::FrameTooLarge { size: usize::MAX })?;
            if end > dst.len() {
                return Err(WireCodecError::FrameTooLarge { size: end });
            }
            dst[pos..pos + 2].copy_from_slice(&len_u16.to_be_bytes());
            dst[pos + 2..end].copy_from_slice(scope_cbor);
            pos = end;
        }
        if let Some(manifest_epoch) = self.manifest_epoch {
            write_leb(dst, &mut pos, manifest_epoch)?;
        }
        if let Some(intent_root_epoch) = self.intent_root_epoch {
            write_leb(dst, &mut pos, intent_root_epoch)?;
        }
        Ok(pos)
    }
}

impl InvokeMetaWire {
    /// Decode an `InvokeMetaWire` prefix from `bytes`, returning `(meta, remaining_slice)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), WireCodecError> {
        let (borrowed, cursor) = InvokeMetaBorrowed::decode_prefix(bytes)?;
        Ok((
            Self {
                request_id: borrowed.request_id,
                target_resource_id: borrowed.target_resource_id,
                tier: borrowed.tier,
                policy_forbid_flag: borrowed.policy_forbid_flag,
                required_scope_cbor: borrowed.required_scope_cbor.map(<[u8]>::to_vec),
                manifest_epoch: borrowed.manifest_epoch,
                intent_root_epoch: borrowed.intent_root_epoch,
            },
            cursor,
        ))
    }
}

/// Encode an unpadded tagged frame `[tag: u8][payload_len: u16 BE][payload]`,
/// strictly enforcing `MAX_FRAME_BYTES`.
pub fn encode_raw_tagged_frame(tag: u8, payload: &[u8]) -> Result<Vec<u8>, WireCodecError> {
    let total_len = FRAME_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(WireCodecError::FrameTooLarge { size: usize::MAX })?;
    if total_len > MAX_FRAME_BYTES {
        return Err(WireCodecError::FrameTooLarge { size: total_len });
    }
    let payload_len_u16 = u16::try_from(payload.len())
        .map_err(|_| WireCodecError::FrameTooLarge { size: total_len })?;

    let mut frame = Vec::with_capacity(total_len);
    frame.push(tag);
    frame.extend_from_slice(&payload_len_u16.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Validate bounds and split an unpadded tagged frame `[tag: u8][payload_len: u16 BE][payload]`.
pub fn split_raw_tagged_frame(bytes: &[u8]) -> Result<(u8, &[u8]), WireCodecError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(WireCodecError::FrameTooLarge { size: bytes.len() });
    }
    if bytes.len() < FRAME_HEADER_BYTES {
        return Err(WireCodecError::FrameTooShort {
            len: bytes.len(),
            min: FRAME_HEADER_BYTES,
        });
    }
    let tag = bytes[0];
    let declared_len = usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
    let payload = &bytes[FRAME_HEADER_BYTES..];
    if payload.len() != declared_len {
        return Err(WireCodecError::LengthMismatch {
            declared: declared_len,
            actual: payload.len(),
        });
    }
    Ok((tag, payload))
}

/// Select the deterministic minimal fixed cell size for `(tag, unpadded_len)`.
///
/// - Rejects `unpadded_len > MAX_FRAME_BYTES`.
/// - `TAG_COLD_BUNDLE` (`0x02`) uses `CELL_COLD_BYTES` (`1280 B`) when `unpadded_len <= 1280`,
///   and `CELL_MAX_BYTES` (`2048 B`) otherwise.
/// - All other tags use `CELL_WARM_BYTES` (`640 B`) for `<= 640`, `CELL_COLD_BYTES` (`1280 B`)
///   for `<= 1280`, and `CELL_MAX_BYTES` (`2048 B`) for `<= 2048`.
pub const fn select_cell_size(tag: u8, unpadded_len: usize) -> Result<usize, WireCodecError> {
    if unpadded_len > MAX_FRAME_BYTES {
        return Err(WireCodecError::FrameTooLarge { size: unpadded_len });
    }
    if tag == TAG_COLD_BUNDLE {
        if unpadded_len <= CELL_COLD_BYTES {
            Ok(CELL_COLD_BYTES)
        } else {
            Ok(CELL_MAX_BYTES)
        }
    } else if unpadded_len <= CELL_WARM_BYTES {
        Ok(CELL_WARM_BYTES)
    } else if unpadded_len <= CELL_COLD_BYTES {
        Ok(CELL_COLD_BYTES)
    } else {
        Ok(CELL_MAX_BYTES)
    }
}

/// Given the 3-byte frame header `[tag, len_hi, len_lo]`, return
/// `(tag, payload_len, total_cell_len)` so async QUIC stream readers can
/// `read_exact` the remaining `total_cell_len - FRAME_HEADER_BYTES` bytes.
pub const fn expected_padded_frame_len(
    header: [u8; FRAME_HEADER_BYTES],
) -> Result<(u8, usize, usize), WireCodecError> {
    let tag = header[0];
    let payload_len = u16::from_be_bytes([header[1], header[2]]) as usize;
    let unpadded_len = FRAME_HEADER_BYTES + payload_len;
    match select_cell_size(tag, unpadded_len) {
        Ok(total_cell_len) => Ok((tag, payload_len, total_cell_len)),
        Err(err) => Err(err),
    }
}

/// Encode a tagged payload into a minimal fixed-size zero-padded wire cell:
/// `[tag: u8][payload_len: u16 BE][payload][0x00 * (cell_size - 3 - payload_len)]`.
pub fn encode_padded_tagged_frame(tag: u8, payload: &[u8]) -> Result<Vec<u8>, WireCodecError> {
    let unpadded_len = FRAME_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(WireCodecError::FrameTooLarge { size: usize::MAX })?;
    let cell_size = select_cell_size(tag, unpadded_len)?;
    let payload_len_u16 = u16::try_from(payload.len())
        .map_err(|_| WireCodecError::FrameTooLarge { size: unpadded_len })?;

    let mut frame = vec![0u8; cell_size];
    frame[0] = tag;
    frame[1..FRAME_HEADER_BYTES].copy_from_slice(&payload_len_u16.to_be_bytes());
    frame[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload.len()].copy_from_slice(payload);
    Ok(frame)
}

/// Zero-allocation stack-buffer padded frame encoder writing exact `cell_size` bytes into `dst`.
pub fn encode_padded_into_slice(
    tag: u8,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, WireCodecError> {
    let unpadded_len = FRAME_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(WireCodecError::FrameTooLarge { size: usize::MAX })?;
    let cell_size = select_cell_size(tag, unpadded_len)?;
    if dst.len() < cell_size {
        return Err(WireCodecError::FrameTooLarge { size: cell_size });
    }
    let payload_len_u16 = u16::try_from(payload.len())
        .map_err(|_| WireCodecError::FrameTooLarge { size: unpadded_len })?;
    dst[..cell_size].fill(0);
    dst[0] = tag;
    dst[1..FRAME_HEADER_BYTES].copy_from_slice(&payload_len_u16.to_be_bytes());
    dst[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload.len()].copy_from_slice(payload);
    Ok(cell_size)
}

/// Validate a fixed-size zero-padded wire cell and return `(tag, payload)`.
///
/// Enforces:
/// - `FRAME_HEADER_BYTES <= bytes.len() <= MAX_FRAME_BYTES`
/// - `FRAME_HEADER_BYTES + declared_len <= bytes.len()`
/// - `bytes.len() == select_cell_size(tag, FRAME_HEADER_BYTES + declared_len)?`
///   (rejecting non-minimal cell inflation)
/// - Every trailing padding byte in `bytes[FRAME_HEADER_BYTES + declared_len..]` is `0x00`.
pub fn split_padded_tagged_frame(bytes: &[u8]) -> Result<(u8, &[u8]), WireCodecError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(WireCodecError::FrameTooLarge { size: bytes.len() });
    }
    if bytes.len() < FRAME_HEADER_BYTES {
        return Err(WireCodecError::FrameTooShort {
            len: bytes.len(),
            min: FRAME_HEADER_BYTES,
        });
    }

    let tag = bytes[0];
    let declared_len = usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
    let unpadded_len = FRAME_HEADER_BYTES + declared_len;
    if unpadded_len > bytes.len() {
        return Err(WireCodecError::LengthMismatch {
            declared: declared_len,
            actual: bytes.len() - FRAME_HEADER_BYTES,
        });
    }

    let expected_cell = select_cell_size(tag, unpadded_len)?;
    if bytes.len() != expected_cell {
        return Err(WireCodecError::CellSizeMismatch {
            expected: expected_cell,
            actual: bytes.len(),
        });
    }

    let mut bad_offset = 0usize;
    let mut bad_byte = 0u8;
    let mut offset = FRAME_HEADER_BYTES;
    while offset < bytes.len() {
        if offset >= unpadded_len && bytes[offset] != 0 && bad_offset == 0 {
            bad_offset = offset;
            bad_byte = bytes[offset];
        }
        offset += 1;
    }
    if bad_offset != 0 {
        return Err(WireCodecError::NonZeroPadding {
            offset: bad_offset,
            byte: bad_byte,
        });
    }

    Ok((tag, &bytes[FRAME_HEADER_BYTES..unpadded_len]))
}

/// Select the deterministic minimal fixed cell size for `(profile, tag, unpadded_len)`.
///
/// - For [`WireProfile::ClassicBle`], delegates directly to [`select_cell_size`].
/// - For [`WireProfile::PostQuantum`]:
///   - Rejects `unpadded_len < FRAME_HEADER_BYTES` with [`WireCodecError::FrameTooShort`].
///   - Rejects `unpadded_len > CELL_PQ_MAX_BYTES` (`32768 B`) with [`WireCodecError::FrameTooLarge`].
///   - `TAG_COLD_BUNDLE` (`0x02`) maps `<= 16384 -> 16384`, `<= 32768 -> 32768`.
///   - All other tags map `<= 8192 -> 8192`, `<= 16384 -> 16384`, `<= 32768 -> 32768`.
pub const fn select_cell_size_for_profile(
    profile: WireProfile,
    tag: u8,
    unpadded_len: usize,
) -> Result<usize, WireCodecError> {
    match profile {
        WireProfile::ClassicBle => select_cell_size(tag, unpadded_len),
        WireProfile::PostQuantum => {
            if unpadded_len < FRAME_HEADER_BYTES {
                return Err(WireCodecError::FrameTooShort {
                    len: unpadded_len,
                    min: FRAME_HEADER_BYTES,
                });
            }
            if unpadded_len > CELL_PQ_MAX_BYTES {
                return Err(WireCodecError::FrameTooLarge { size: unpadded_len });
            }
            if tag == TAG_COLD_BUNDLE {
                if unpadded_len <= CELL_PQ_COLD_BYTES {
                    Ok(CELL_PQ_COLD_BYTES)
                } else {
                    Ok(CELL_PQ_MAX_BYTES)
                }
            } else if unpadded_len <= CELL_PQ_WARM_BYTES {
                Ok(CELL_PQ_WARM_BYTES)
            } else if unpadded_len <= CELL_PQ_COLD_BYTES {
                Ok(CELL_PQ_COLD_BYTES)
            } else {
                Ok(CELL_PQ_MAX_BYTES)
            }
        }
    }
}

/// Given the 3-byte frame header `[tag, len_hi, len_lo]` and a [`WireProfile`], return
/// `(tag, payload_len, total_cell_len)` so async QUIC stream readers can `read_exact`
/// the remaining `total_cell_len - FRAME_HEADER_BYTES` bytes.
pub const fn expected_padded_frame_len_for_profile(
    profile: WireProfile,
    header: [u8; FRAME_HEADER_BYTES],
) -> Result<(u8, usize, usize), WireCodecError> {
    let tag = header[0];
    let payload_len = u16::from_be_bytes([header[1], header[2]]) as usize;
    let unpadded_len = FRAME_HEADER_BYTES + payload_len;
    match select_cell_size_for_profile(profile, tag, unpadded_len) {
        Ok(total_cell_len) => Ok((tag, payload_len, total_cell_len)),
        Err(err) => Err(err),
    }
}

/// Zero-allocation padded frame encoder writing exact minimal `cell_size` bytes for `profile`
/// into `out` and returning `cell_size`.
pub fn encode_padded_tagged_frame_into_with_profile(
    profile: WireProfile,
    tag: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, WireCodecError> {
    let unpadded_len = FRAME_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(WireCodecError::FrameTooLarge { size: usize::MAX })?;
    let cell_size = select_cell_size_for_profile(profile, tag, unpadded_len)?;
    if out.len() < cell_size {
        return Err(WireCodecError::FrameTooLarge { size: cell_size });
    }
    let payload_len_u16 = u16::try_from(payload.len())
        .map_err(|_| WireCodecError::FrameTooLarge { size: unpadded_len })?;
    out[..cell_size].fill(0);
    out[0] = tag;
    out[1..FRAME_HEADER_BYTES].copy_from_slice(&payload_len_u16.to_be_bytes());
    out[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload.len()].copy_from_slice(payload);
    Ok(cell_size)
}

/// Encode a tagged payload into a minimal fixed-size zero-padded wire cell under `profile`:
/// `[tag: u8][payload_len: u16 BE][payload][0x00 * (cell_size - 3 - payload_len)]`.
pub fn encode_padded_tagged_frame_with_profile(
    profile: WireProfile,
    tag: u8,
    payload: &[u8],
) -> Result<Vec<u8>, WireCodecError> {
    let unpadded_len = FRAME_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(WireCodecError::FrameTooLarge { size: usize::MAX })?;
    let cell_size = select_cell_size_for_profile(profile, tag, unpadded_len)?;
    let mut frame = vec![0u8; cell_size];
    let written = encode_padded_tagged_frame_into_with_profile(profile, tag, payload, &mut frame)?;
    debug_assert_eq!(written, cell_size);
    Ok(frame)
}

/// Validate a fixed-size zero-padded wire cell under `profile` and return `(tag, payload)`.
///
/// Enforces:
/// - `FRAME_HEADER_BYTES <= bytes.len() <= profile.max_frame_bytes()`
/// - `FRAME_HEADER_BYTES + declared_len <= bytes.len()`
/// - `bytes.len() == select_cell_size_for_profile(profile, tag, FRAME_HEADER_BYTES + declared_len)?`
///   (rejecting non-minimal cell inflation)
/// - Every trailing padding byte in `bytes[FRAME_HEADER_BYTES + declared_len..]` is `0x00`.
pub fn split_padded_tagged_frame_with_profile(
    profile: WireProfile,
    bytes: &[u8],
) -> Result<(u8, &[u8]), WireCodecError> {
    if bytes.len() > profile.max_frame_bytes() {
        return Err(WireCodecError::FrameTooLarge { size: bytes.len() });
    }
    if bytes.len() < FRAME_HEADER_BYTES {
        return Err(WireCodecError::FrameTooShort {
            len: bytes.len(),
            min: FRAME_HEADER_BYTES,
        });
    }

    let tag = bytes[0];
    let declared_len = usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
    let unpadded_len = FRAME_HEADER_BYTES + declared_len;
    if unpadded_len > bytes.len() {
        return Err(WireCodecError::LengthMismatch {
            declared: declared_len,
            actual: bytes.len() - FRAME_HEADER_BYTES,
        });
    }

    let expected_cell = select_cell_size_for_profile(profile, tag, unpadded_len)?;
    if bytes.len() != expected_cell {
        return Err(WireCodecError::CellSizeMismatch {
            expected: expected_cell,
            actual: bytes.len(),
        });
    }

    let mut bad_offset = 0usize;
    let mut bad_byte = 0u8;
    let mut offset = FRAME_HEADER_BYTES;
    while offset < bytes.len() {
        if offset >= unpadded_len && bytes[offset] != 0 && bad_offset == 0 {
            bad_offset = offset;
            bad_byte = bytes[offset];
        }
        offset += 1;
    }
    if bad_offset != 0 {
        return Err(WireCodecError::NonZeroPadding {
            offset: bad_offset,
            byte: bad_byte,
        });
    }

    Ok((tag, &bytes[FRAME_HEADER_BYTES..unpadded_len]))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn warm_low_and_warm_high_produce_identical_640b_cells() {
        let warm_low = vec![0x11u8; 458 - FRAME_HEADER_BYTES];
        let warm_high = vec![0x22u8; 574 - FRAME_HEADER_BYTES];

        let cell_low = encode_padded_tagged_frame(TAG_WARM_BUNDLE, &warm_low).expect("encode low");
        let cell_high =
            encode_padded_tagged_frame(TAG_WARM_BUNDLE, &warm_high).expect("encode high");

        assert_eq!(cell_low.len(), CELL_WARM_BYTES);
        assert_eq!(cell_high.len(), CELL_WARM_BYTES);
        assert_eq!(cell_low.len(), cell_high.len());

        let (tag_l, dec_l) = split_padded_tagged_frame(&cell_low).expect("decode low");
        let (tag_h, dec_h) = split_padded_tagged_frame(&cell_high).expect("decode high");
        assert_eq!(tag_l, TAG_WARM_BUNDLE);
        assert_eq!(dec_l, warm_low.as_slice());
        assert_eq!(tag_h, TAG_WARM_BUNDLE);
        assert_eq!(dec_h, warm_high.as_slice());
    }

    #[test]
    fn cold_1183b_produces_1280b_cell() {
        let cold_payload = vec![0x33u8; 1183 - FRAME_HEADER_BYTES];
        let cell = encode_padded_tagged_frame(TAG_COLD_BUNDLE, &cold_payload).expect("encode cold");
        assert_eq!(cell.len(), CELL_COLD_BYTES);

        let (tag, decoded) = split_padded_tagged_frame(&cell).expect("decode cold");
        assert_eq!(tag, TAG_COLD_BUNDLE);
        assert_eq!(decoded, cold_payload.as_slice());
    }

    #[test]
    fn rejects_non_zero_padding_and_non_minimal_cell_inflation() {
        let payload = vec![0xAAu8; 100];
        let mut cell = encode_padded_tagged_frame(TAG_WARM_BUNDLE, &payload).expect("encode");
        assert_eq!(cell.len(), CELL_WARM_BYTES);

        // Corrupt a single padding byte.
        let tamper_offset = FRAME_HEADER_BYTES + payload.len() + 5;
        cell[tamper_offset] = 0x01;
        assert_eq!(
            split_padded_tagged_frame(&cell),
            Err(WireCodecError::NonZeroPadding {
                offset: tamper_offset,
                byte: 0x01
            })
        );

        // Inflate a warm frame that fits in 640 B into a 1280 B zero-padded cell.
        let mut inflated = vec![0u8; CELL_COLD_BYTES];
        inflated[0] = TAG_WARM_BUNDLE;
        inflated[1..3].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        inflated[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload.len()].copy_from_slice(&payload);
        assert_eq!(
            split_padded_tagged_frame(&inflated),
            Err(WireCodecError::CellSizeMismatch {
                expected: CELL_WARM_BYTES,
                actual: CELL_COLD_BYTES
            })
        );
    }

    #[test]
    fn expected_padded_frame_len_matches_encoder() {
        let payload = vec![0x55u8; 455];
        let cell = encode_padded_tagged_frame(TAG_WARM_BUNDLE, &payload).expect("encode");
        let header = [cell[0], cell[1], cell[2]];
        let (tag, payload_len, total_len) = expected_padded_frame_len(header).expect("header");
        assert_eq!(tag, TAG_WARM_BUNDLE);
        assert_eq!(payload_len, payload.len());
        assert_eq!(total_len, cell.len());

        let oversize_header = [TAG_WARM_BUNDLE, 0x08, 0x00]; // 2048 + 3 = 2051 > 2048
        assert_eq!(
            expected_padded_frame_len(oversize_header),
            Err(WireCodecError::FrameTooLarge { size: 2051 })
        );
    }

    #[test]
    fn invoke_meta_wire_roundtrip_and_rejects_bad_flags() {
        let meta = InvokeMetaWire {
            request_id: 42,
            target_resource_id: 9001,
            tier: TierTag::High,
            policy_forbid_flag: true,
            required_scope_cbor: Some(vec![0xA1, 0x01, 0x02]),
            manifest_epoch: Some(7),
            intent_root_epoch: Some(3),
        };
        let mut buf = Vec::new();
        meta.encode_into(&mut buf).expect("encode meta");
        buf.extend_from_slice(b"tail");

        let (decoded, rest) = InvokeMetaWire::decode_prefix(&buf).expect("decode meta");
        assert_eq!(decoded, meta);
        assert_eq!(rest, b"tail");

        // Invalid tier bits (3).
        assert_eq!(
            InvokeMetaWire::decode_prefix(&[0x03, 0x00, 0x00]),
            Err(WireCodecError::InvalidTierBits(3))
        );
        // Reserved bit 2 (0x04) and bit 7 (0x80).
        assert_eq!(
            InvokeMetaWire::decode_prefix(&[0x04, 0x00, 0x00]),
            Err(WireCodecError::ReservedFlagBits(0x04))
        );
        assert_eq!(
            InvokeMetaWire::decode_prefix(&[0x80, 0x00, 0x00]),
            Err(WireCodecError::ReservedFlagBits(0x80))
        );
        // Non-canonical LEB128 in request_id must be rejected.
        assert_eq!(
            InvokeMetaWire::decode_prefix(&[0x00, 0x80, 0x00, 0x01]),
            Err(WireCodecError::Leb128(Leb128Error::NonCanonical))
        );
    }

    proptest! {
        #[test]
        fn prop_padded_cell_roundtrip(
            tag in any::<u8>(),
            payload in prop::collection::vec(any::<u8>(), 0..=(MAX_FRAME_BYTES - FRAME_HEADER_BYTES))
        ) {
            let encoded = encode_padded_tagged_frame(tag, &payload).expect("valid payload fits");
            let expected = select_cell_size(tag, FRAME_HEADER_BYTES + payload.len()).expect("cell");
            prop_assert_eq!(encoded.len(), expected);
            let (dec_tag, dec_payload) = split_padded_tagged_frame(&encoded).expect("split");
            prop_assert_eq!(dec_tag, tag);
            prop_assert_eq!(dec_payload, payload.as_slice());
        }

        #[test]
        fn prop_raw_frame_roundtrip(
            tag in any::<u8>(),
            payload in prop::collection::vec(any::<u8>(), 0..=(MAX_FRAME_BYTES - FRAME_HEADER_BYTES))
        ) {
            let encoded = encode_raw_tagged_frame(tag, &payload).expect("valid raw frame");
            let (dec_tag, dec_payload) = split_raw_tagged_frame(&encoded).expect("split raw");
            prop_assert_eq!(dec_tag, tag);
            prop_assert_eq!(dec_payload, payload.as_slice());
        }

        #[test]
        fn prop_invoke_meta_roundtrip(
            request_id in any::<u64>(),
            target_resource_id in any::<u64>(),
            tier_idx in 0u8..3u8,
            policy_forbid_flag in any::<bool>(),
            required_scope_cbor in prop::option::of(prop::collection::vec(any::<u8>(), 0..32)),
            manifest_epoch in prop::option::of(any::<u64>()),
            intent_root_epoch in prop::option::of(any::<u64>()),
            tail in prop::collection::vec(any::<u8>(), 0..16),
        ) {
            let meta = InvokeMetaWire {
                request_id,
                target_resource_id,
                tier: TierTag::from_u8(tier_idx).expect("tier"),
                policy_forbid_flag,
                required_scope_cbor,
                manifest_epoch,
                intent_root_epoch,
            };
            let mut buf = Vec::new();
            meta.encode_into(&mut buf).expect("encode");
            let meta_len = buf.len();
            buf.extend_from_slice(&tail);

            let (decoded, rest) = InvokeMetaWire::decode_prefix(&buf).expect("decode");
            prop_assert_eq!(decoded, meta);
            prop_assert_eq!(rest, tail.as_slice());
            prop_assert_eq!(buf.len() - rest.len(), meta_len);
        }

        #[test]
        fn prop_pq_padded_cell_roundtrip(
            tag in any::<u8>(),
            payload_len in 0usize..=(CELL_PQ_MAX_BYTES - FRAME_HEADER_BYTES),
            fill_byte in any::<u8>(),
        ) {
            let payload = vec![fill_byte; payload_len];
            let encoded = encode_padded_tagged_frame_with_profile(
                WireProfile::PostQuantum,
                tag,
                &payload,
            )
            .expect("valid PQ payload fits");
            let expected = select_cell_size_for_profile(
                WireProfile::PostQuantum,
                tag,
                FRAME_HEADER_BYTES + payload.len(),
            )
            .expect("PQ cell");
            prop_assert_eq!(encoded.len(), expected);
            let header = [encoded[0], encoded[1], encoded[2]];
            let (hdr_tag, hdr_payload_len, hdr_total) =
                expected_padded_frame_len_for_profile(WireProfile::PostQuantum, header)
                    .expect("PQ header");
            prop_assert_eq!(hdr_tag, tag);
            prop_assert_eq!(hdr_payload_len, payload.len());
            prop_assert_eq!(hdr_total, expected);
            let (dec_tag, dec_payload) =
                split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &encoded)
                    .expect("split PQ");
            prop_assert_eq!(dec_tag, tag);
            prop_assert_eq!(dec_payload, payload.as_slice());
        }
    }

    #[test]
    fn pq_wire_profile_buckets_equivalence_and_bounds() {
        assert_eq!(WireProfile::default(), WireProfile::ClassicBle);
        assert_eq!(WireProfile::ClassicBle.warm_cell_bytes(), CELL_WARM_BYTES);
        assert_eq!(WireProfile::ClassicBle.cold_cell_bytes(), CELL_COLD_BYTES);
        assert_eq!(WireProfile::ClassicBle.max_frame_bytes(), MAX_FRAME_BYTES);
        assert_eq!(
            WireProfile::PostQuantum.warm_cell_bytes(),
            CELL_PQ_WARM_BYTES
        );
        assert_eq!(
            WireProfile::PostQuantum.cold_cell_bytes(),
            CELL_PQ_COLD_BYTES
        );
        assert_eq!(
            WireProfile::PostQuantum.max_frame_bytes(),
            CELL_PQ_MAX_BYTES
        );

        // Warm low-tier vs high-tier hybrid/PQ payloads pad to identical 8192 B cells.
        let warm_low = vec![0x11u8; 3400];
        let warm_high = vec![0x22u8; 6900];
        let cell_low = encode_padded_tagged_frame_with_profile(
            WireProfile::PostQuantum,
            TAG_WARM_BUNDLE,
            &warm_low,
        )
        .expect("encode PQ warm low");
        let cell_high = encode_padded_tagged_frame_with_profile(
            WireProfile::PostQuantum,
            TAG_WARM_BUNDLE,
            &warm_high,
        )
        .expect("encode PQ warm high");
        assert_eq!(cell_low.len(), CELL_PQ_WARM_BYTES);
        assert_eq!(cell_high.len(), CELL_PQ_WARM_BYTES);
        assert_eq!(
            split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &cell_low),
            Ok((TAG_WARM_BUNDLE, warm_low.as_slice()))
        );
        assert_eq!(
            split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &cell_high),
            Ok((TAG_WARM_BUNDLE, warm_high.as_slice()))
        );

        // Cold bundle uses 16384 B when <= 16384 B and 32768 B when > 16384 B.
        let cold_small = vec![0x33u8; 4096];
        let cold_cell = encode_padded_tagged_frame_with_profile(
            WireProfile::PostQuantum,
            TAG_COLD_BUNDLE,
            &cold_small,
        )
        .expect("encode PQ cold");
        assert_eq!(cold_cell.len(), CELL_PQ_COLD_BYTES);
        assert_eq!(
            split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &cold_cell),
            Ok((TAG_COLD_BUNDLE, cold_small.as_slice()))
        );

        // Max PQ cell (32768 B) and oversize rejection (> 32768 B).
        let max_payload = vec![0x44u8; CELL_PQ_MAX_BYTES - FRAME_HEADER_BYTES];
        let mut out_buf = vec![0xFFu8; CELL_PQ_MAX_BYTES];
        let written = encode_padded_tagged_frame_into_with_profile(
            WireProfile::PostQuantum,
            TAG_COLD_BUNDLE,
            &max_payload,
            &mut out_buf,
        )
        .expect("encode PQ max");
        assert_eq!(written, CELL_PQ_MAX_BYTES);
        assert_eq!(
            split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &out_buf),
            Ok((TAG_COLD_BUNDLE, max_payload.as_slice()))
        );

        let oversize = vec![0x55u8; CELL_PQ_MAX_BYTES - FRAME_HEADER_BYTES + 1];
        assert_eq!(
            encode_padded_tagged_frame_with_profile(
                WireProfile::PostQuantum,
                TAG_WARM_BUNDLE,
                &oversize,
            ),
            Err(WireCodecError::FrameTooLarge {
                size: CELL_PQ_MAX_BYTES + 1
            })
        );
        assert_eq!(
            select_cell_size_for_profile(
                WireProfile::PostQuantum,
                TAG_WARM_BUNDLE,
                FRAME_HEADER_BYTES - 1
            ),
            Err(WireCodecError::FrameTooShort {
                len: FRAME_HEADER_BYTES - 1,
                min: FRAME_HEADER_BYTES,
            })
        );
    }

    #[test]
    fn pq_wire_profile_rejects_tamper_inflation_and_preserves_classic_ble() {
        let payload = vec![0xABu8; 500];
        let mut cell = encode_padded_tagged_frame_with_profile(
            WireProfile::PostQuantum,
            TAG_WARM_BUNDLE,
            &payload,
        )
        .expect("encode PQ");
        assert_eq!(cell.len(), CELL_PQ_WARM_BYTES);

        // Non-zero padding byte must fail closed.
        let tamper_idx = FRAME_HEADER_BYTES + payload.len() + 7;
        cell[tamper_idx] = 0x80;
        assert_eq!(
            split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &cell),
            Err(WireCodecError::NonZeroPadding {
                offset: tamper_idx,
                byte: 0x80,
            })
        );

        // Non-minimal inflation (500 B warm payload padded to 16384 B instead of 8192 B).
        let mut inflated = vec![0u8; CELL_PQ_COLD_BYTES];
        inflated[0] = TAG_WARM_BUNDLE;
        inflated[1..3].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        inflated[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload.len()].copy_from_slice(&payload);
        assert_eq!(
            split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &inflated),
            Err(WireCodecError::CellSizeMismatch {
                expected: CELL_PQ_WARM_BYTES,
                actual: CELL_PQ_COLD_BYTES,
            })
        );

        // ClassicBle profile must match legacy functions byte-for-byte.
        let classic_direct =
            encode_padded_tagged_frame(TAG_WARM_BUNDLE, &payload).expect("classic direct");
        let classic_profile = encode_padded_tagged_frame_with_profile(
            WireProfile::ClassicBle,
            TAG_WARM_BUNDLE,
            &payload,
        )
        .expect("classic profile");
        assert_eq!(classic_direct, classic_profile);
        assert_eq!(
            split_padded_tagged_frame(&classic_direct),
            split_padded_tagged_frame_with_profile(WireProfile::ClassicBle, &classic_profile)
        );
    }
}
