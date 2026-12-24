//! Zero-dependency canonical compact binary codec for all six CRDT gossip delta
//! variants (`Revocation`, `Fault`, `KeyRotation`, `RootFault`, `RecoveryVeto`,
//! `CidAnnounce`).
//!
//! Matches the exact wire layout of `mesh-iroh::gossip::GossipDelta::{encode_compact,
//! decode_compact}` while enforcing strict canonicality (canonical unsigned LEB128,
//! rejection of all-zero `sig_by_retiring` when flag `0x01` is set, strict 214-byte
//! blinded-envelope plaintext budget, and zero trailing bytes).

use std::error::Error;
use std::fmt;

use crate::envelope::BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES;
use crate::leb128::{Leb128Error, encode_u64_leb128_array};

/// Wire delta tag for `Revocation`.
pub const DELTA_TAG_REVOCATION: u8 = 0x01;
/// Wire delta tag for `Fault`.
pub const DELTA_TAG_FAULT: u8 = 0x02;
/// Wire delta tag for `KeyRotation`.
pub const DELTA_TAG_ROTATION: u8 = 0x03;
/// Wire delta tag for `RootFault`.
pub const DELTA_TAG_ROOT_FAULT: u8 = 0x04;
/// Wire delta tag for `RecoveryVeto`.
pub const DELTA_TAG_RECOVERY_VETO: u8 = 0x05;
/// Wire delta tag for `CidAnnounce`.
pub const DELTA_TAG_CID_ANNOUNCE: u8 = 0x06;

/// `CidAnnounce` kind discriminant for `Revocation` (`1`).
pub const CID_ANNOUNCE_KIND_REVOCATION: u8 = 1;
/// `CidAnnounce` kind discriminant for `Fault` (`2`).
pub const CID_ANNOUNCE_KIND_FAULT: u8 = 2;
/// `CidAnnounce` kind discriminant for `KeyRotation` (`3`).
pub const CID_ANNOUNCE_KIND_KEY_ROTATION: u8 = 3;
/// `CidAnnounce` kind discriminant for `RootFault` (`4`).
pub const CID_ANNOUNCE_KIND_ROOT_FAULT: u8 = 4;
/// `CidAnnounce` kind discriminant for `RecoveryVeto` (`5`).
pub const CID_ANNOUNCE_KIND_RECOVERY_VETO: u8 = 5;
/// `CidAnnounce` kind discriminant for `RootManifest` (`6`).
pub const CID_ANNOUNCE_KIND_ROOT_MANIFEST: u8 = 6;
/// `CidAnnounce` kind discriminant for `GossipRekey` (`7`).
pub const CID_ANNOUNCE_KIND_GOSSIP_REKEY: u8 = 7;
/// Minimum valid `CidAnnounce` kind discriminant (`1`).
pub const CID_ANNOUNCE_KIND_MIN: u8 = CID_ANNOUNCE_KIND_REVOCATION;
/// Maximum valid `CidAnnounce` kind discriminant (`7`).
pub const CID_ANNOUNCE_KIND_MAX: u8 = CID_ANNOUNCE_KIND_GOSSIP_REKEY;

/// Errors produced when compact-encoding or decoding gossip deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipCodecError {
    /// Encoded or input byte buffer exceeds `BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES` (`214 B`).
    PayloadTooLarge { size: usize, limit: usize },
    /// Input buffer ended before the expected field could be read.
    UnexpectedEof { needed: usize, remaining: usize },
    /// Leading delta tag byte is not one of `0x01..=0x06`.
    UnknownDeltaTag(u8),
    /// Reserved flag bits were set for `tag`.
    InvalidFlags { tag: u8, flags: u8 },
    /// Boolean flag byte in `RootFault` was outside `0..=1`.
    InvalidBoolFlag(u8),
    /// `CidAnnounce` kind byte was outside the valid domain `1..=7`.
    InvalidCidAnnounceKind(u8),
    /// `CidAnnounce` byte length was `0` or exceeded `u32::MAX`.
    InvalidCidAnnounceByteLen(u64),
    /// `KeyRotation` had flag `0x01` set (`has_retiring_sig`) but its 64-byte signature was all zeros.
    NonCanonicalRotationSignature,
    /// Input contained unconsumed trailing bytes after the delta payload.
    TrailingBytes(usize),
    /// Underlying canonical LEB128 decoding error.
    Leb128(Leb128Error),
}

impl From<Leb128Error> for GossipCodecError {
    fn from(err: Leb128Error) -> Self {
        Self::Leb128(err)
    }
}

impl fmt::Display for GossipCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { size, limit } => {
                write!(f, "gossip payload size {size} exceeds budget ({limit} B)")
            }
            Self::UnexpectedEof { needed, remaining } => {
                write!(
                    f,
                    "unexpected EOF: expected {needed} bytes, got {remaining}"
                )
            }
            Self::UnknownDeltaTag(tag) => {
                write!(f, "unknown compact gossip delta tag 0x{tag:02x}")
            }
            Self::InvalidFlags { tag, flags } => {
                write!(f, "invalid flags 0x{flags:02x} for delta tag 0x{tag:02x}")
            }
            Self::InvalidBoolFlag(v) => write!(f, "invalid root fault flag 0x{v:02x}"),
            Self::InvalidCidAnnounceKind(kind) => {
                write!(
                    f,
                    "invalid cid announce kind {kind} (expected {CID_ANNOUNCE_KIND_MIN}..={CID_ANNOUNCE_KIND_MAX})"
                )
            }
            Self::InvalidCidAnnounceByteLen(len) => {
                write!(
                    f,
                    "invalid cid announce byte_len {len} (expected 1..={})",
                    u32::MAX
                )
            }
            Self::NonCanonicalRotationSignature => f.write_str(
                "non-canonical key rotation: flag 0x01 set with all-zero retiring signature",
            ),
            Self::TrailingBytes(n) => {
                write!(f, "trailing {n} bytes in compact gossip delta")
            }
            Self::Leb128(err) => write!(f, "LEB128 gossip codec error: {err}"),
        }
    }
}

impl Error for GossipCodecError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Leb128(err) => Some(err),
            _ => None,
        }
    }
}

/// Zero-dependency compact wire representation of all six gossip delta variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompactGossipDelta {
    /// `0x01`: Signed CID/DID revocation notice.
    Revocation {
        cid: [u8; 32],
        target_cid: Option<[u8; 32]>,
        target_did: Option<u64>,
        issuer: u64,
        timestamp: u64,
        signature: [u8; 64],
    },
    /// `0x02`: Signed equivocation fault evidence notice (256-bit root hashes).
    Fault {
        cid: [u8; 32],
        reporter: u64,
        actor: u64,
        seq: u64,
        root_hash1: [u8; 32],
        root_hash2: [u8; 32],
        timestamp: u64,
        signature: [u8; 64],
    },
    /// `0x03`: Signed offline key rotation record.
    KeyRotation {
        did: u64,
        seq: u64,
        old_pubkey: [u8; 32],
        new_pubkey: [u8; 32],
        timestamp: u64,
        sig_by_retiring: [u8; 64],
        sig_by_root: Option<[u8; 64]>,
    },
    /// `0x04`: Signed owner-root equivocation or veto fault evidence notice (256-bit manifest hashes).
    RootFault {
        cid: [u8; 32],
        is_equivocation: bool,
        reporter: u64,
        epoch: u64,
        manifest_hash1: [u8; 32],
        manifest_hash2: [u8; 32],
        root_did: u64,
        timestamp: u64,
        signature: [u8; 64],
    },
    /// `0x05`: Signed active-root recovery veto notice.
    RecoveryVeto {
        cid: [u8; 32],
        root_did: u64,
        epoch: u64,
        target_manifest_cid: [u8; 32],
        veto_checkpoint_epoch: u64,
        signature: [u8; 64],
    },
    /// `0x06`: Compact CID announcement for out-of-band object hydration (e.g. PQ-signed gossip objects).
    CidAnnounce {
        kind: u8,
        root_epoch: Option<u64>,
        cid: [u8; 32],
        byte_len: u32,
    },
}

impl CompactGossipDelta {
    /// Return the leading 1-byte wire tag for this delta variant.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Revocation { .. } => DELTA_TAG_REVOCATION,
            Self::Fault { .. } => DELTA_TAG_FAULT,
            Self::KeyRotation { .. } => DELTA_TAG_ROTATION,
            Self::RootFault { .. } => DELTA_TAG_ROOT_FAULT,
            Self::RecoveryVeto { .. } => DELTA_TAG_RECOVERY_VETO,
            Self::CidAnnounce { .. } => DELTA_TAG_CID_ANNOUNCE,
        }
    }

    /// Return the owner-root epoch tag carried by root-level deltas (if any) for
    /// pre-rotation overlap enforcement.
    #[must_use]
    pub const fn root_epoch_tag(&self) -> Option<u64> {
        match self {
            Self::RootFault { epoch, .. } | Self::RecoveryVeto { epoch, .. } => Some(*epoch),
            Self::CidAnnounce { root_epoch, .. } => *root_epoch,
            Self::Revocation { .. } | Self::Fault { .. } | Self::KeyRotation { .. } => None,
        }
    }

    /// Zero-allocation stack-buffer encoder writing directly into `buf` and returning
    /// the encoded byte length (enforcing `BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES = 214 B`).
    pub fn encode_compact_into(&self, buf: &mut [u8; 256]) -> Result<usize, GossipCodecError> {
        struct StackBuf<'a> {
            buf: &'a mut [u8; 256],
            pos: usize,
        }
        impl StackBuf<'_> {
            fn push_u8(&mut self, b: u8) {
                self.buf[self.pos] = b;
                self.pos += 1;
            }
            fn push_slice(&mut self, s: &[u8]) {
                self.buf[self.pos..self.pos + s.len()].copy_from_slice(s);
                self.pos += s.len();
            }
            fn push_leb(&mut self, v: u64) {
                if v < 0x80 {
                    self.buf[self.pos] = v as u8;
                    self.pos += 1;
                    return;
                }
                let (enc, len) = encode_u64_leb128_array(v);
                for &b in &enc[..len] {
                    self.buf[self.pos] = b;
                    self.pos += 1;
                }
            }
        }

        let mut w = StackBuf { buf, pos: 0 };

        match self {
            Self::Revocation {
                cid,
                target_cid,
                target_did,
                issuer,
                timestamp,
                signature,
            } => {
                w.push_u8(DELTA_TAG_REVOCATION);
                w.push_slice(cid);
                let mut flags = 0u8;
                if target_cid.is_some() {
                    flags |= 0x01;
                }
                if target_did.is_some() {
                    flags |= 0x02;
                }
                w.push_u8(flags);
                if let Some(tcid) = target_cid {
                    w.push_slice(tcid);
                }
                if let Some(tdid) = target_did {
                    w.push_leb(*tdid);
                }
                w.push_leb(*issuer);
                w.push_leb(*timestamp);
                w.push_slice(signature);
            }
            Self::Fault {
                cid,
                reporter,
                actor,
                seq,
                root_hash1,
                root_hash2,
                timestamp,
                signature,
            } => {
                w.push_u8(DELTA_TAG_FAULT);
                w.push_slice(cid);
                w.push_leb(*reporter);
                w.push_leb(*actor);
                w.push_leb(*seq);
                w.push_slice(root_hash1);
                w.push_slice(root_hash2);
                w.push_leb(*timestamp);
                w.push_slice(signature);
            }
            Self::KeyRotation {
                did,
                seq,
                old_pubkey,
                new_pubkey,
                timestamp,
                sig_by_retiring,
                sig_by_root,
            } => {
                w.push_u8(DELTA_TAG_ROTATION);
                let has_retiring_sig = !is_all_zero_64(sig_by_retiring);
                let has_root_sig = sig_by_root.is_some();
                let mut flags = 0u8;
                if has_retiring_sig {
                    flags |= 0x01;
                }
                if has_root_sig {
                    flags |= 0x02;
                }
                w.push_u8(flags);
                w.push_leb(*did);
                w.push_leb(*seq);
                w.push_slice(old_pubkey);
                w.push_slice(new_pubkey);
                w.push_leb(*timestamp);
                if has_retiring_sig {
                    w.push_slice(sig_by_retiring);
                }
                if let Some(root_sig) = sig_by_root {
                    w.push_slice(root_sig);
                }
            }
            Self::RootFault {
                cid,
                is_equivocation,
                reporter,
                epoch,
                manifest_hash1,
                manifest_hash2,
                root_did,
                timestamp,
                signature,
            } => {
                w.push_u8(DELTA_TAG_ROOT_FAULT);
                w.push_slice(cid);
                w.push_u8(u8::from(*is_equivocation));
                w.push_leb(*reporter);
                w.push_leb(*epoch);
                w.push_slice(manifest_hash1);
                w.push_slice(manifest_hash2);
                w.push_leb(*root_did);
                w.push_leb(*timestamp);
                w.push_slice(signature);
            }
            Self::RecoveryVeto {
                cid,
                root_did,
                epoch,
                target_manifest_cid,
                veto_checkpoint_epoch,
                signature,
            } => {
                w.push_u8(DELTA_TAG_RECOVERY_VETO);
                w.push_slice(cid);
                w.push_leb(*root_did);
                w.push_leb(*epoch);
                w.push_slice(target_manifest_cid);
                w.push_leb(*veto_checkpoint_epoch);
                w.push_slice(signature);
            }
            Self::CidAnnounce {
                kind,
                root_epoch,
                cid,
                byte_len,
            } => {
                return encode_cid_announce_into_slice(*kind, *root_epoch, cid, *byte_len, buf);
            }
        }

        if w.pos > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
            return Err(GossipCodecError::PayloadTooLarge {
                size: w.pos,
                limit: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
            });
        }
        Ok(w.pos)
    }

    /// Zero-allocation stack-buffer encoder returning `(buf, len)`.
    pub fn encode_compact_array(&self) -> Result<([u8; 256], usize), GossipCodecError> {
        let mut buf = [0u8; 256];
        let len = self.encode_compact_into(&mut buf)?;
        Ok((buf, len))
    }

    /// Encode this delta into compact canonical binary form, enforcing the
    /// `BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES` (`214 B`) blinded-envelope plaintext budget.
    pub fn encode_compact(&self) -> Result<Vec<u8>, GossipCodecError> {
        let mut buf = [0u8; 256];
        let len = self.encode_compact_into(&mut buf)?;
        Ok(buf[..len].to_vec())
    }

    /// Decode a canonical compact binary delta, rejecting oversize buffers, non-canonical
    /// LEB128 integers, reserved flags, all-zero retiring signatures with flag `0x01`,
    /// and trailing bytes.
    pub fn decode_compact(bytes: &[u8]) -> Result<Self, GossipCodecError> {
        CompactGossipDeltaBorrowed::decode_compact(bytes)
            .map(CompactGossipDeltaBorrowed::into_owned)
    }
}

/// Zero-copy borrowed view of [`CompactGossipDelta`] parsed directly from wire bytes.
///
/// [`CompactGossipDelta::decode_compact`] delegates directly to
/// [`CompactGossipDeltaBorrowed::decode_compact`] so every Kani proof exercises the exact
/// production parser without symbolic-offset array copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactGossipDeltaBorrowed<'a> {
    Revocation {
        cid: &'a [u8],
        target_cid: Option<&'a [u8]>,
        target_did: Option<u64>,
        issuer: u64,
        timestamp: u64,
        signature: &'a [u8],
    },
    Fault {
        cid: &'a [u8],
        reporter: u64,
        actor: u64,
        seq: u64,
        root_hash1: &'a [u8],
        root_hash2: &'a [u8],
        timestamp: u64,
        signature: &'a [u8],
    },
    KeyRotation {
        did: u64,
        seq: u64,
        old_pubkey: &'a [u8],
        new_pubkey: &'a [u8],
        timestamp: u64,
        sig_by_retiring: Option<&'a [u8]>,
        sig_by_root: Option<&'a [u8]>,
    },
    RootFault {
        cid: &'a [u8],
        is_equivocation: bool,
        reporter: u64,
        epoch: u64,
        manifest_hash1: &'a [u8],
        manifest_hash2: &'a [u8],
        root_did: u64,
        timestamp: u64,
        signature: &'a [u8],
    },
    RecoveryVeto {
        cid: &'a [u8],
        root_did: u64,
        epoch: u64,
        target_manifest_cid: &'a [u8],
        veto_checkpoint_epoch: u64,
        signature: &'a [u8],
    },
    CidAnnounce {
        kind: u8,
        root_epoch: Option<u64>,
        cid: &'a [u8],
        byte_len: u32,
    },
}

impl<'a> CompactGossipDeltaBorrowed<'a> {
    /// Return the leading 1-byte wire tag for this delta variant.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Revocation { .. } => DELTA_TAG_REVOCATION,
            Self::Fault { .. } => DELTA_TAG_FAULT,
            Self::KeyRotation { .. } => DELTA_TAG_ROTATION,
            Self::RootFault { .. } => DELTA_TAG_ROOT_FAULT,
            Self::RecoveryVeto { .. } => DELTA_TAG_RECOVERY_VETO,
            Self::CidAnnounce { .. } => DELTA_TAG_CID_ANNOUNCE,
        }
    }

    /// Return the owner-root epoch tag carried by root-level deltas (if any).
    #[must_use]
    pub const fn root_epoch_tag(&self) -> Option<u64> {
        match self {
            Self::RootFault { epoch, .. } | Self::RecoveryVeto { epoch, .. } => Some(*epoch),
            Self::CidAnnounce { root_epoch, .. } => *root_epoch,
            Self::Revocation { .. } | Self::Fault { .. } | Self::KeyRotation { .. } => None,
        }
    }

    /// Parse a canonical compact binary delta without copying fixed-size byte payloads.
    pub fn decode_compact(bytes: &'a [u8]) -> Result<Self, GossipCodecError> {
        if bytes.len() > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
            return Err(GossipCodecError::PayloadTooLarge {
                size: bytes.len(),
                limit: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
            });
        }
        let mut pos = 0usize;
        let tag = take_u8_at(bytes, &mut pos)?;
        if !(DELTA_TAG_REVOCATION..=DELTA_TAG_CID_ANNOUNCE).contains(&tag) {
            return Err(GossipCodecError::UnknownDeltaTag(tag));
        }
        let body = &bytes[pos..];
        match tag {
            DELTA_TAG_REVOCATION => Self::decode_revocation_body(body),
            DELTA_TAG_FAULT => Self::decode_fault_body(body),
            DELTA_TAG_ROTATION => Self::decode_key_rotation_body(body),
            DELTA_TAG_ROOT_FAULT => Self::decode_root_fault_body(body),
            DELTA_TAG_RECOVERY_VETO => Self::decode_recovery_veto_body(body),
            DELTA_TAG_CID_ANNOUNCE => Self::decode_cid_announce_body(body),
            _ => unreachable!("range check guarantees 0x01..=0x06"),
        }
    }

    /// Decode `0x01 Revocation` body bytes (after the leading tag byte).
    pub fn decode_revocation_body(bytes: &'a [u8]) -> Result<Self, GossipCodecError> {
        let mut pos = 0usize;
        let cid = take_slice_at(bytes, &mut pos, 32)?;
        let flags = take_u8_at(bytes, &mut pos)?;
        if (flags & !0x03) != 0 {
            return Err(GossipCodecError::InvalidFlags {
                tag: DELTA_TAG_REVOCATION,
                flags,
            });
        }
        let target_cid = if (flags & 0x01) != 0 {
            Some(take_slice_at(bytes, &mut pos, 32)?)
        } else {
            None
        };
        let target_did = if (flags & 0x02) != 0 {
            Some(crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?)
        } else {
            None
        };
        let issuer = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let timestamp = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let signature = take_slice_at(bytes, &mut pos, 64)?;
        if pos != bytes.len() {
            return Err(GossipCodecError::TrailingBytes(bytes.len() - pos));
        }
        Ok(Self::Revocation {
            cid,
            target_cid,
            target_did,
            issuer,
            timestamp,
            signature,
        })
    }

    /// Decode `0x02 Fault` body bytes (after the leading tag byte).
    pub fn decode_fault_body(bytes: &'a [u8]) -> Result<Self, GossipCodecError> {
        let mut pos = 0usize;
        let cid = take_slice_at(bytes, &mut pos, 32)?;
        let reporter = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let actor = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let seq = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let root_hash1 = take_slice_at(bytes, &mut pos, 32)?;
        let root_hash2 = take_slice_at(bytes, &mut pos, 32)?;
        let timestamp = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let signature = take_slice_at(bytes, &mut pos, 64)?;
        if pos != bytes.len() {
            return Err(GossipCodecError::TrailingBytes(bytes.len() - pos));
        }
        Ok(Self::Fault {
            cid,
            reporter,
            actor,
            seq,
            root_hash1,
            root_hash2,
            timestamp,
            signature,
        })
    }

    /// Decode `0x03 KeyRotation` body bytes (after the leading tag byte).
    pub fn decode_key_rotation_body(bytes: &'a [u8]) -> Result<Self, GossipCodecError> {
        let mut pos = 0usize;
        let flags = take_u8_at(bytes, &mut pos)?;
        if (flags & !0x03) != 0 {
            return Err(GossipCodecError::InvalidFlags {
                tag: DELTA_TAG_ROTATION,
                flags,
            });
        }
        let did = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let seq = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let old_pubkey = take_slice_at(bytes, &mut pos, 32)?;
        let new_pubkey = take_slice_at(bytes, &mut pos, 32)?;
        let timestamp = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let sig_by_retiring = if (flags & 0x01) != 0 {
            let sig = take_slice_at(bytes, &mut pos, 64)?;
            if is_all_zero_64_slice(sig) {
                return Err(GossipCodecError::NonCanonicalRotationSignature);
            }
            Some(sig)
        } else {
            None
        };
        let sig_by_root = if (flags & 0x02) != 0 {
            Some(take_slice_at(bytes, &mut pos, 64)?)
        } else {
            None
        };
        if pos != bytes.len() {
            return Err(GossipCodecError::TrailingBytes(bytes.len() - pos));
        }
        Ok(Self::KeyRotation {
            did,
            seq,
            old_pubkey,
            new_pubkey,
            timestamp,
            sig_by_retiring,
            sig_by_root,
        })
    }

    /// Decode `0x04 RootFault` body bytes (after the leading tag byte).
    pub fn decode_root_fault_body(bytes: &'a [u8]) -> Result<Self, GossipCodecError> {
        let mut pos = 0usize;
        let cid = take_slice_at(bytes, &mut pos, 32)?;
        let is_eq_byte = take_u8_at(bytes, &mut pos)?;
        let is_equivocation = match is_eq_byte {
            0 => false,
            1 => true,
            other => return Err(GossipCodecError::InvalidBoolFlag(other)),
        };
        let reporter = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let epoch = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let manifest_hash1 = take_slice_at(bytes, &mut pos, 32)?;
        let manifest_hash2 = take_slice_at(bytes, &mut pos, 32)?;
        let root_did = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let timestamp = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let signature = take_slice_at(bytes, &mut pos, 64)?;
        if pos != bytes.len() {
            return Err(GossipCodecError::TrailingBytes(bytes.len() - pos));
        }
        Ok(Self::RootFault {
            cid,
            is_equivocation,
            reporter,
            epoch,
            manifest_hash1,
            manifest_hash2,
            root_did,
            timestamp,
            signature,
        })
    }

    /// Decode `0x05 RecoveryVeto` body bytes (after the leading tag byte).
    pub fn decode_recovery_veto_body(bytes: &'a [u8]) -> Result<Self, GossipCodecError> {
        let mut pos = 0usize;
        let cid = take_slice_at(bytes, &mut pos, 32)?;
        let root_did = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let epoch = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let target_manifest_cid = take_slice_at(bytes, &mut pos, 32)?;
        let veto_checkpoint_epoch = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        let signature = take_slice_at(bytes, &mut pos, 64)?;
        if pos != bytes.len() {
            return Err(GossipCodecError::TrailingBytes(bytes.len() - pos));
        }
        Ok(Self::RecoveryVeto {
            cid,
            root_did,
            epoch,
            target_manifest_cid,
            veto_checkpoint_epoch,
            signature,
        })
    }

    /// Decode `0x06 CidAnnounce` body bytes (after the leading tag byte).
    pub fn decode_cid_announce_body(bytes: &'a [u8]) -> Result<Self, GossipCodecError> {
        let mut pos = 0usize;
        let kind = take_u8_at(bytes, &mut pos)?;
        if !(CID_ANNOUNCE_KIND_MIN..=CID_ANNOUNCE_KIND_MAX).contains(&kind) {
            return Err(GossipCodecError::InvalidCidAnnounceKind(kind));
        }
        let epoch_flag = take_u8_at(bytes, &mut pos)?;
        let root_epoch = match epoch_flag {
            0x00 => None,
            0x01 => Some(crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?),
            other => {
                return Err(GossipCodecError::InvalidFlags {
                    tag: DELTA_TAG_CID_ANNOUNCE,
                    flags: other,
                });
            }
        };
        let cid = take_slice_at(bytes, &mut pos, 32)?;
        let byte_len_u64 = crate::leb128::decode_u64_leb128_at(bytes, &mut pos)?;
        if byte_len_u64 == 0 || byte_len_u64 > u64::from(u32::MAX) {
            return Err(GossipCodecError::InvalidCidAnnounceByteLen(byte_len_u64));
        }
        let byte_len = byte_len_u64 as u32;
        if pos != bytes.len() {
            return Err(GossipCodecError::TrailingBytes(bytes.len() - pos));
        }
        Ok(Self::CidAnnounce {
            kind,
            root_epoch,
            cid,
            byte_len,
        })
    }

    /// Materialize this borrowed delta into an owned [`CompactGossipDelta`].
    #[must_use]
    pub fn into_owned(self) -> CompactGossipDelta {
        match self {
            Self::Revocation {
                cid,
                target_cid,
                target_did,
                issuer,
                timestamp,
                signature,
            } => CompactGossipDelta::Revocation {
                cid: copy_fixed::<32>(cid),
                target_cid: target_cid.map(copy_fixed::<32>),
                target_did,
                issuer,
                timestamp,
                signature: copy_fixed::<64>(signature),
            },
            Self::Fault {
                cid,
                reporter,
                actor,
                seq,
                root_hash1,
                root_hash2,
                timestamp,
                signature,
            } => CompactGossipDelta::Fault {
                cid: copy_fixed::<32>(cid),
                reporter,
                actor,
                seq,
                root_hash1: copy_fixed::<32>(root_hash1),
                root_hash2: copy_fixed::<32>(root_hash2),
                timestamp,
                signature: copy_fixed::<64>(signature),
            },
            Self::KeyRotation {
                did,
                seq,
                old_pubkey,
                new_pubkey,
                timestamp,
                sig_by_retiring,
                sig_by_root,
            } => CompactGossipDelta::KeyRotation {
                did,
                seq,
                old_pubkey: copy_fixed::<32>(old_pubkey),
                new_pubkey: copy_fixed::<32>(new_pubkey),
                timestamp,
                sig_by_retiring: sig_by_retiring.map_or([0u8; 64], copy_fixed::<64>),
                sig_by_root: sig_by_root.map(copy_fixed::<64>),
            },
            Self::RootFault {
                cid,
                is_equivocation,
                reporter,
                epoch,
                manifest_hash1,
                manifest_hash2,
                root_did,
                timestamp,
                signature,
            } => CompactGossipDelta::RootFault {
                cid: copy_fixed::<32>(cid),
                is_equivocation,
                reporter,
                epoch,
                manifest_hash1: copy_fixed::<32>(manifest_hash1),
                manifest_hash2: copy_fixed::<32>(manifest_hash2),
                root_did,
                timestamp,
                signature: copy_fixed::<64>(signature),
            },
            Self::RecoveryVeto {
                cid,
                root_did,
                epoch,
                target_manifest_cid,
                veto_checkpoint_epoch,
                signature,
            } => CompactGossipDelta::RecoveryVeto {
                cid: copy_fixed::<32>(cid),
                root_did,
                epoch,
                target_manifest_cid: copy_fixed::<32>(target_manifest_cid),
                veto_checkpoint_epoch,
                signature: copy_fixed::<64>(signature),
            },
            Self::CidAnnounce {
                kind,
                root_epoch,
                cid,
                byte_len,
            } => CompactGossipDelta::CidAnnounce {
                kind,
                root_epoch,
                cid: copy_fixed::<32>(cid),
                byte_len,
            },
        }
    }
}

/// Zero-allocation canonical encoder for a `0x06 CidAnnounce` delta into `dst`.
///
/// Used directly by [`CompactGossipDelta::encode_compact_into`] and Kani proofs so
/// production encoding and formal partial-bijection verification share one exact code path.
pub fn encode_cid_announce_into_slice(
    kind: u8,
    root_epoch: Option<u64>,
    cid: &[u8],
    byte_len: u32,
    dst: &mut [u8],
) -> Result<usize, GossipCodecError> {
    if !(CID_ANNOUNCE_KIND_MIN..=CID_ANNOUNCE_KIND_MAX).contains(&kind) {
        return Err(GossipCodecError::InvalidCidAnnounceKind(kind));
    }
    if byte_len == 0 {
        return Err(GossipCodecError::InvalidCidAnnounceByteLen(0));
    }
    if cid.len() != 32 {
        return Err(GossipCodecError::UnexpectedEof {
            needed: 32,
            remaining: cid.len(),
        });
    }

    let limit = if dst.len() < BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
        dst.len()
    } else {
        BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES
    };
    if limit < 36 {
        return Err(GossipCodecError::PayloadTooLarge { size: 36, limit });
    }

    dst[0] = DELTA_TAG_CID_ANNOUNCE;
    dst[1] = kind;
    let mut pos = 3usize;
    if let Some(epoch) = root_epoch {
        dst[2] = 0x01;
        if epoch < 0x80 {
            if pos + 1 + 32 + 1 > limit {
                return Err(GossipCodecError::PayloadTooLarge {
                    size: pos + 34,
                    limit,
                });
            }
            dst[pos] = epoch as u8;
            pos += 1;
        } else {
            let (epoch_buf, epoch_len) = encode_u64_leb128_array(epoch);
            if pos + epoch_len + 32 + 1 > limit {
                return Err(GossipCodecError::PayloadTooLarge {
                    size: pos + epoch_len + 33,
                    limit,
                });
            }
            let mut i = 0usize;
            while i < epoch_len {
                dst[pos] = epoch_buf[i];
                pos += 1;
                i += 1;
            }
        }
    } else {
        dst[2] = 0x00;
    }

    dst[pos..pos + 32].copy_from_slice(cid);
    pos += 32;

    if byte_len < 0x80 {
        if pos + 1 > limit {
            return Err(GossipCodecError::PayloadTooLarge {
                size: pos + 1,
                limit,
            });
        }
        dst[pos] = byte_len as u8;
        pos += 1;
    } else {
        let (len_buf, len_bytes) = encode_u64_leb128_array(u64::from(byte_len));
        if pos + len_bytes > limit {
            return Err(GossipCodecError::PayloadTooLarge {
                size: pos + len_bytes,
                limit,
            });
        }
        let mut i = 0usize;
        while i < len_bytes {
            dst[pos] = len_buf[i];
            pos += 1;
            i += 1;
        }
    }
    Ok(pos)
}

fn copy_fixed<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    arr
}

fn is_all_zero_64(bytes: &[u8; 64]) -> bool {
    is_all_zero_64_slice(bytes)
}

fn is_all_zero_64_slice(bytes: &[u8]) -> bool {
    let w0 = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let w1 = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let w2 = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let w3 = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    let w4 = u64::from_le_bytes([
        bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
    ]);
    let w5 = u64::from_le_bytes([
        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
    ]);
    let w6 = u64::from_le_bytes([
        bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54], bytes[55],
    ]);
    let w7 = u64::from_le_bytes([
        bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62], bytes[63],
    ]);
    (w0 | w1 | w2 | w3 | w4 | w5 | w6 | w7) == 0
}

fn take_u8_at(bytes: &[u8], pos: &mut usize) -> Result<u8, GossipCodecError> {
    if *pos >= bytes.len() {
        return Err(GossipCodecError::UnexpectedEof {
            needed: 1,
            remaining: 0,
        });
    }
    let b = bytes[*pos];
    *pos += 1;
    Ok(b)
}

fn take_slice_at<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    n: usize,
) -> Result<&'a [u8], GossipCodecError> {
    let p = *pos;
    let remaining = bytes.len().saturating_sub(p);
    if remaining < n {
        return Err(GossipCodecError::UnexpectedEof {
            needed: n,
            remaining,
        });
    }
    let slice = &bytes[p..p + n];
    *pos = p + n;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::leb128::encode_u64_leb128;

    fn sample_deltas() -> Vec<CompactGossipDelta> {
        vec![
            CompactGossipDelta::Revocation {
                cid: [0x11; 32],
                target_cid: Some([0x22; 32]),
                target_did: Some(77),
                issuer: 1,
                timestamp: 1_700_000_000,
                signature: [0x33; 64],
            },
            CompactGossipDelta::Fault {
                cid: [0x44; 32],
                reporter: 2,
                actor: 9,
                seq: 12,
                root_hash1: [0x12; 32],
                root_hash2: [0x56; 32],
                timestamp: 1_700_000_001,
                signature: [0x55; 64],
            },
            CompactGossipDelta::KeyRotation {
                did: 4,
                seq: 3,
                old_pubkey: [0x66; 32],
                new_pubkey: [0x77; 32],
                timestamp: 1_700_000_002,
                sig_by_retiring: [0x88; 64],
                sig_by_root: Some([0x99; 64]),
            },
            CompactGossipDelta::KeyRotation {
                did: 5,
                seq: 1,
                old_pubkey: [0xAA; 32],
                new_pubkey: [0xBB; 32],
                timestamp: 1_700_000_003,
                sig_by_retiring: [0u8; 64],
                sig_by_root: None,
            },
            CompactGossipDelta::RootFault {
                cid: [0xCC; 32],
                is_equivocation: true,
                reporter: 3,
                epoch: 5,
                manifest_hash1: [0xA1; 32],
                manifest_hash2: [0xB2; 32],
                root_did: 1,
                timestamp: 1_700_000_004,
                signature: [0xDD; 64],
            },
            CompactGossipDelta::RecoveryVeto {
                cid: [0xEE; 32],
                root_did: 1,
                epoch: 6,
                target_manifest_cid: [0xEF; 32],
                veto_checkpoint_epoch: 9,
                signature: [0xFE; 64],
            },
            CompactGossipDelta::CidAnnounce {
                kind: CID_ANNOUNCE_KIND_ROOT_MANIFEST,
                root_epoch: Some(11),
                cid: [0x7A; 32],
                byte_len: 12_288,
            },
            CompactGossipDelta::CidAnnounce {
                kind: CID_ANNOUNCE_KIND_KEY_ROTATION,
                root_epoch: None,
                cid: [0x8B; 32],
                byte_len: 4_096,
            },
            CompactGossipDelta::CidAnnounce {
                kind: CID_ANNOUNCE_KIND_GOSSIP_REKEY,
                root_epoch: Some(12),
                cid: [0x9C; 32],
                byte_len: 1_024,
            },
        ]
    }

    #[test]
    fn all_six_variants_roundtrip_and_epoch_tags() {
        let deltas = sample_deltas();
        for delta in &deltas {
            let encoded = delta.encode_compact().expect("encode");
            assert!(encoded.len() <= BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES);
            assert_eq!(encoded[0], delta.tag());
            let decoded = CompactGossipDelta::decode_compact(&encoded).expect("decode");
            assert_eq!(&decoded, delta);
        }

        assert_eq!(deltas[0].root_epoch_tag(), None);
        assert_eq!(deltas[1].root_epoch_tag(), None);
        assert_eq!(deltas[2].root_epoch_tag(), None);
        assert_eq!(deltas[4].root_epoch_tag(), Some(5));
        assert_eq!(deltas[5].root_epoch_tag(), Some(6));
        assert_eq!(deltas[6].root_epoch_tag(), Some(11));
        assert_eq!(deltas[7].root_epoch_tag(), None);
        assert_eq!(deltas[8].root_epoch_tag(), Some(12));
    }

    #[test]
    fn fault_and_root_fault_256bit_worst_case_fit_blinded_budget() {
        let max_fault = CompactGossipDelta::Fault {
            cid: [0xFF; 32],
            reporter: u64::MAX,
            actor: u64::MAX,
            seq: u64::MAX,
            root_hash1: [0xAA; 32],
            root_hash2: [0xBB; 32],
            timestamp: u64::MAX,
            signature: [0xCC; 64],
        };
        let enc_fault = max_fault.encode_compact().expect("max fault fits");
        assert_eq!(enc_fault.len(), 201);
        assert!(enc_fault.len() <= BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES);
        assert_eq!(
            CompactGossipDelta::decode_compact(&enc_fault),
            Ok(max_fault)
        );

        let max_root_fault = CompactGossipDelta::RootFault {
            cid: [0xFF; 32],
            is_equivocation: true,
            reporter: u64::MAX,
            epoch: u64::MAX,
            manifest_hash1: [0x11; 32],
            manifest_hash2: [0x22; 32],
            root_did: u64::MAX,
            timestamp: u64::MAX,
            signature: [0xDD; 64],
        };
        let enc_rf = max_root_fault
            .encode_compact()
            .expect("max root fault fits");
        assert_eq!(enc_rf.len(), 202);
        assert!(enc_rf.len() <= BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES);
        assert_eq!(
            CompactGossipDelta::decode_compact(&enc_rf),
            Ok(max_root_fault)
        );
    }

    #[test]
    fn cid_announce_validation_and_worst_case_bounds() {
        assert_eq!(CID_ANNOUNCE_KIND_MIN, 1);
        assert_eq!(CID_ANNOUNCE_KIND_GOSSIP_REKEY, 7);
        assert_eq!(CID_ANNOUNCE_KIND_MAX, 7);

        for kind in CID_ANNOUNCE_KIND_MIN..=CID_ANNOUNCE_KIND_MAX {
            let delta = CompactGossipDelta::CidAnnounce {
                kind,
                root_epoch: Some(u64::MAX),
                cid: [kind; 32],
                byte_len: u32::MAX,
            };
            let enc = delta.encode_compact().expect("valid cid announce");
            assert_eq!(enc.len(), 50);
            assert!(enc.len() <= BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES);
            assert_eq!(CompactGossipDelta::decode_compact(&enc), Ok(delta));
        }

        // Invalid kind on encode and decode (0 or > 7).
        for bad_kind in [0u8, 8u8, 255u8] {
            let bad = CompactGossipDelta::CidAnnounce {
                kind: bad_kind,
                root_epoch: None,
                cid: [0x11; 32],
                byte_len: 128,
            };
            assert_eq!(
                bad.encode_compact(),
                Err(GossipCodecError::InvalidCidAnnounceKind(bad_kind))
            );
            let mut raw = vec![DELTA_TAG_CID_ANNOUNCE, bad_kind, 0x00];
            raw.extend_from_slice(&[0x11; 32]);
            raw.push(1);
            assert_eq!(
                CompactGossipDelta::decode_compact(&raw),
                Err(GossipCodecError::InvalidCidAnnounceKind(bad_kind))
            );
        }

        // Invalid root_epoch presence flag (> 1).
        let mut bad_flag = vec![DELTA_TAG_CID_ANNOUNCE, CID_ANNOUNCE_KIND_FAULT, 0x02];
        bad_flag.extend_from_slice(&[0x22; 32]);
        bad_flag.push(1);
        assert_eq!(
            CompactGossipDelta::decode_compact(&bad_flag),
            Err(GossipCodecError::InvalidFlags {
                tag: DELTA_TAG_CID_ANNOUNCE,
                flags: 0x02,
            })
        );

        // Invalid byte_len == 0 on encode and decode.
        let zero_len = CompactGossipDelta::CidAnnounce {
            kind: CID_ANNOUNCE_KIND_REVOCATION,
            root_epoch: None,
            cid: [0x33; 32],
            byte_len: 0,
        };
        assert_eq!(
            zero_len.encode_compact(),
            Err(GossipCodecError::InvalidCidAnnounceByteLen(0))
        );
        let mut raw_zero = vec![DELTA_TAG_CID_ANNOUNCE, CID_ANNOUNCE_KIND_REVOCATION, 0x00];
        raw_zero.extend_from_slice(&[0x33; 32]);
        encode_u64_leb128(0, &mut raw_zero);
        assert_eq!(
            CompactGossipDelta::decode_compact(&raw_zero),
            Err(GossipCodecError::InvalidCidAnnounceByteLen(0))
        );

        // Invalid byte_len > u32::MAX on decode.
        let over_u32 = u64::from(u32::MAX) + 1;
        let mut raw_over = vec![DELTA_TAG_CID_ANNOUNCE, CID_ANNOUNCE_KIND_REVOCATION, 0x00];
        raw_over.extend_from_slice(&[0x33; 32]);
        encode_u64_leb128(over_u32, &mut raw_over);
        assert_eq!(
            CompactGossipDelta::decode_compact(&raw_over),
            Err(GossipCodecError::InvalidCidAnnounceByteLen(over_u32))
        );

        // Non-canonical LEB128 in byte_len must be rejected.
        let mut raw_noncanon = vec![DELTA_TAG_CID_ANNOUNCE, CID_ANNOUNCE_KIND_REVOCATION, 0x00];
        raw_noncanon.extend_from_slice(&[0x33; 32]);
        raw_noncanon.extend_from_slice(&[0x81, 0x00]); // non-canonical encoding of 1
        assert_eq!(
            CompactGossipDelta::decode_compact(&raw_noncanon),
            Err(GossipCodecError::Leb128(Leb128Error::NonCanonical))
        );
    }

    #[test]
    fn rejects_non_canonical_all_zero_retiring_signature_when_flag_set() {
        let mut raw = Vec::new();
        raw.push(DELTA_TAG_ROTATION);
        raw.push(0x01); // has_retiring_sig = true
        encode_u64_leb128(7, &mut raw);
        encode_u64_leb128(1, &mut raw);
        raw.extend_from_slice(&[0x11; 32]);
        raw.extend_from_slice(&[0x22; 32]);
        encode_u64_leb128(100, &mut raw);
        raw.extend_from_slice(&[0u8; 64]); // illegal all-zero retiring signature with flag 0x01

        assert_eq!(
            CompactGossipDelta::decode_compact(&raw),
            Err(GossipCodecError::NonCanonicalRotationSignature)
        );
    }

    #[test]
    fn rejects_trailing_bytes_unknown_tag_and_oversize() {
        let mut encoded = sample_deltas()[0].encode_compact().expect("encode");
        encoded.push(0x00);
        assert_eq!(
            CompactGossipDelta::decode_compact(&encoded),
            Err(GossipCodecError::TrailingBytes(1))
        );

        assert_eq!(
            CompactGossipDelta::decode_compact(&[0x07]),
            Err(GossipCodecError::UnknownDeltaTag(0x07))
        );
        assert_eq!(
            CompactGossipDelta::decode_compact(&[0x99]),
            Err(GossipCodecError::UnknownDeltaTag(0x99))
        );

        let too_big = vec![0x01; BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES + 1];
        assert_eq!(
            CompactGossipDelta::decode_compact(&too_big),
            Err(GossipCodecError::PayloadTooLarge {
                size: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES + 1,
                limit: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES
            })
        );
    }

    proptest! {
        #[test]
        fn prop_decode_encode_partial_bijection(bytes in prop::collection::vec(any::<u8>(), 0..=220)) {
            if let Ok(delta) = CompactGossipDelta::decode_compact(&bytes) {
                let reencoded = delta.encode_compact().expect("decoded canonical delta must re-encode");
                prop_assert_eq!(reencoded, bytes);
            }
        }

        #[test]
        fn prop_cid_announce_roundtrip(
            kind in CID_ANNOUNCE_KIND_MIN..=CID_ANNOUNCE_KIND_MAX,
            root_epoch in prop::option::of(any::<u64>()),
            cid in any::<[u8; 32]>(),
            byte_len in 1u32..=u32::MAX,
        ) {
            let delta = CompactGossipDelta::CidAnnounce {
                kind,
                root_epoch,
                cid,
                byte_len,
            };
            let encoded = delta.encode_compact().expect("valid CidAnnounce encodes");
            prop_assert_eq!(encoded[0], DELTA_TAG_CID_ANNOUNCE);
            prop_assert!(encoded.len() <= 50);
            let decoded = CompactGossipDelta::decode_compact(&encoded).expect("decodes");
            prop_assert_eq!(decoded, delta);
        }

        #[test]
        fn prop_cid_announce_arbitrary_bytes_partial_bijection(
            body in prop::collection::vec(any::<u8>(), 0..=64)
        ) {
            let mut framed = Vec::with_capacity(1 + body.len());
            framed.push(DELTA_TAG_CID_ANNOUNCE);
            framed.extend_from_slice(&body);
            if let Ok(delta) = CompactGossipDelta::decode_compact(&framed) {
                let reencoded = delta.encode_compact().expect("re-encodes");
                prop_assert_eq!(reencoded, framed);
            }
        }
    }
}
