//! Fixed-size 256-byte blinded gossip envelope framing, canonical zero-padding,
//! epoch AAD binding, constant-time tag comparison, and abstract primitive
//! seal/open helpers matching `EnvelopeSpec.lean`.

use std::error::Error;
use std::fmt;

/// Current wire version byte for `BlindedEnvelopeFrame`.
pub const BLINDED_GOSSIP_VERSION: u8 = 0x01;

/// Nonce byte length in `BlindedEnvelopeFrame`.
pub const BLINDED_GOSSIP_NONCE_BYTES: usize = 24;

/// Fixed padded ciphertext length in `BlindedEnvelopeFrame`.
pub const BLINDED_GOSSIP_CIPHERTEXT_BYTES: usize = 215;

/// Truncated MAC tag length in `BlindedEnvelopeFrame` (128-bit security).
pub const BLINDED_GOSSIP_TAG_BYTES: usize = 16;

/// Exact fixed on-wire byte length of every blinded gossip envelope:
/// `1 B version + 24 B nonce + 215 B padded ciphertext + 16 B MAC tag = 256 B`.
pub const BLINDED_GOSSIP_WIRE_BYTES: usize =
    1 + BLINDED_GOSSIP_NONCE_BYTES + BLINDED_GOSSIP_CIPHERTEXT_BYTES + BLINDED_GOSSIP_TAG_BYTES;

/// Maximum compact plaintext bytes carried inside the 215 B padded block (`1 B len + <= 214 B`).
pub const BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES: usize = BLINDED_GOSSIP_CIPHERTEXT_BYTES - 1;

/// Random salt byte length in an Option A 24-byte ratchet nonce (`4 B BE step || 20 B salt`).
pub const BLINDED_GOSSIP_RATCHET_SALT_BYTES: usize = 20;

/// Canonical byte length of the Option A `(sealed_root_epoch, ratchet_step)` AAD (`8 B LE || 4 B LE`).
pub const BLINDED_GOSSIP_RATCHET_AAD_BYTES: usize = 12;

/// Blinded sender-key routing tag byte length in an Option A v2 24-byte sender-ratchet nonce
/// (`4 B BE step || 4 B blinded sender tag || 16 B salt`).
pub const BLINDED_GOSSIP_SENDER_TAG_BYTES: usize = 4;

/// Random salt byte length in an Option A v2 24-byte sender-ratchet nonce
/// (`4 B BE step || 4 B blinded sender tag || 16 B salt`).
pub const BLINDED_GOSSIP_SENDER_SALT_BYTES: usize = 16;

/// Optimization barrier preventing LLVM from converting constant-time bitwise masks
/// or accumulators into secret-dependent short-circuit branches. Disabled under Kani
/// so CBMC verifies pure bit-vector arithmetic directly.
#[inline(always)]
fn ct_barrier_u8(v: u8) -> u8 {
    #[cfg(not(kani))]
    {
        core::hint::black_box(v)
    }
    #[cfg(kani)]
    {
        v
    }
}

/// 32-bit optimization barrier paired with [`ct_barrier_u8`].
#[inline(always)]
fn ct_barrier_u32(v: u32) -> u32 {
    #[cfg(not(kani))]
    {
        core::hint::black_box(v)
    }
    #[cfg(kani)]
    {
        v
    }
}

/// Errors produced while framing, padding, or authenticating blinded gossip envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeCodecError {
    /// Wire buffer length does not equal `BLINDED_GOSSIP_WIRE_BYTES` (`256 B`).
    InvalidEnvelopeLength { len: usize },
    /// Wire version byte does not equal `BLINDED_GOSSIP_VERSION` (`0x01`).
    UnsupportedVersion(u8),
    /// Plaintext to pad was empty (`0 B`).
    EmptyPlaintext,
    /// Plaintext exceeded `BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES` (`214 B`).
    PlaintextTooLarge { len: usize },
    /// Leading length byte inside padded block was `0` or `> 214`.
    InvalidPaddedLength { len: usize },
    /// A trailing padding byte after `1 + plain_len` was non-zero.
    NonZeroPadding { offset: usize, byte: u8 },
    /// Constant-time MAC verification failed (wrong key, wrong epoch AAD, or tampered frame).
    AuthenticationFailed,
}

impl fmt::Display for EnvelopeCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEnvelopeLength { len } => write!(
                f,
                "blinded gossip envelope length {len} does not match fixed {BLINDED_GOSSIP_WIRE_BYTES} B"
            ),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported blinded gossip envelope version 0x{v:02x}")
            }
            Self::EmptyPlaintext => f.write_str("blinded gossip plaintext cannot be empty"),
            Self::PlaintextTooLarge { len } => write!(
                f,
                "blinded gossip plaintext length {len} exceeds {BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES} B"
            ),
            Self::InvalidPaddedLength { len } => {
                write!(f, "invalid padded plaintext length {len}")
            }
            Self::NonZeroPadding { offset, byte } => {
                write!(f, "non-zero padding byte 0x{byte:02x} at offset {offset}")
            }
            Self::AuthenticationFailed => {
                f.write_str("blinded gossip envelope MAC authentication failed")
            }
        }
    }
}

impl Error for EnvelopeCodecError {}

/// Structural wire layout of a fixed-size 256-byte blinded gossip envelope:
/// `[version: 1 B][nonce: 24 B][ciphertext: 215 B][tag: 16 B]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindedEnvelopeFrame {
    pub version: u8,
    pub nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
    pub ciphertext: [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    pub tag: [u8; BLINDED_GOSSIP_TAG_BYTES],
}

impl BlindedEnvelopeFrame {
    /// Serialize to the exact 256-byte on-wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; BLINDED_GOSSIP_WIRE_BYTES] {
        let mut out = [0u8; BLINDED_GOSSIP_WIRE_BYTES];
        out[0] = self.version;
        let ct_start = 1 + BLINDED_GOSSIP_NONCE_BYTES;
        let tag_start = ct_start + BLINDED_GOSSIP_CIPHERTEXT_BYTES;
        out[1..ct_start].copy_from_slice(&self.nonce);
        out[ct_start..tag_start].copy_from_slice(&self.ciphertext);
        out[tag_start..].copy_from_slice(&self.tag);
        out
    }

    /// Parse a raw 256-byte wire buffer into structural fields without authenticating.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, EnvelopeCodecError> {
        if raw.len() != BLINDED_GOSSIP_WIRE_BYTES {
            return Err(EnvelopeCodecError::InvalidEnvelopeLength { len: raw.len() });
        }
        let version = raw[0];
        if version != BLINDED_GOSSIP_VERSION {
            return Err(EnvelopeCodecError::UnsupportedVersion(version));
        }
        let mut nonce = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
        let mut ciphertext = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
        let ct_start = 1 + BLINDED_GOSSIP_NONCE_BYTES;
        let tag_start = ct_start + BLINDED_GOSSIP_CIPHERTEXT_BYTES;
        nonce.copy_from_slice(&raw[1..ct_start]);
        ciphertext.copy_from_slice(&raw[ct_start..tag_start]);
        tag.copy_from_slice(&raw[tag_start..]);
        Ok(Self {
            version,
            nonce,
            ciphertext,
            tag,
        })
    }
}

/// Canonical length-prefixed zero-padding into a fixed 215-byte plaintext block.
///
/// Rejects empty plaintexts and plaintexts longer than `BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES` (`214`).
pub fn pad_plaintext(
    plain: &[u8],
) -> Result<[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES], EnvelopeCodecError> {
    if plain.is_empty() {
        return Err(EnvelopeCodecError::EmptyPlaintext);
    }
    if plain.len() > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
        return Err(EnvelopeCodecError::PlaintextTooLarge { len: plain.len() });
    }
    let mut out = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    out[0] = plain.len() as u8;
    out[1..1 + plain.len()].copy_from_slice(plain);
    Ok(out)
}

/// Canonical unpadding of a 215-byte plaintext block.
///
/// Rejects `len == 0`, `len > 214`, and any non-zero byte in `padded[1 + len..]`.
/// Scans all 214 payload/padding positions (`offset = 1..215`) using pure branchless
/// bitwise arithmetic masks before branching on the final accumulated result.
pub fn unpad_plaintext(
    padded: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
) -> Result<&[u8], EnvelopeCodecError> {
    let plain_len = usize::from(padded[0]);
    if plain_len == 0 || plain_len > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
        return Err(EnvelopeCodecError::InvalidPaddedLength { len: plain_len });
    }
    let pad_start = 1 + plain_len;
    let pad_start_u32 = pad_start as u32;
    let mut bad_offset = 0u32;
    let mut bad_byte = 0u8;
    let mut offset = 1usize;
    while offset < BLINDED_GOSSIP_CIPHERTEXT_BYTES {
        let b = padded[offset];
        let offset_u32 = offset as u32;
        // Branchless `offset >= pad_start` (both <= 215 < 2^31): 1 if in padding, else 0.
        let in_pad = (((offset_u32.wrapping_sub(pad_start_u32)) >> 31) ^ 1) as u8;
        // Branchless `b != 0`: 1 if non-zero, else 0.
        let is_nz = (b | b.wrapping_neg()) >> 7;
        // Branchless `bad_offset == 0`: 1 if no bad padding byte recorded yet, else 0.
        let is_unset = (((bad_offset | bad_offset.wrapping_neg()) >> 31) ^ 1) as u8;
        let first_bad = ct_barrier_u8(in_pad & is_nz & is_unset);
        let mask_u8 = 0u8.wrapping_sub(first_bad);
        let mask_u32 = 0u32.wrapping_sub(u32::from(first_bad));
        bad_offset = (bad_offset & !mask_u32) | (offset_u32 & mask_u32);
        bad_byte = (bad_byte & !mask_u8) | (b & mask_u8);
        offset += 1;
    }
    let bad_offset = ct_barrier_u32(bad_offset);
    let bad_byte = ct_barrier_u8(bad_byte);
    if bad_offset != 0 {
        return Err(EnvelopeCodecError::NonZeroPadding {
            offset: bad_offset as usize,
            byte: bad_byte,
        });
    }
    Ok(&padded[1..pad_start])
}

/// Canonical 8-byte little-endian Associated Authenticated Data (AAD) binding `sealed_root_epoch`.
#[must_use]
pub const fn epoch_aad_bytes(sealed_root_epoch: u64) -> [u8; 8] {
    sealed_root_epoch.to_le_bytes()
}

/// Canonical 12-byte little-endian Associated Authenticated Data (AAD) binding
/// `(sealed_root_epoch: u64 LE || ratchet_step: u32 LE)`.
#[must_use]
pub const fn epoch_step_aad_bytes(
    sealed_root_epoch: u64,
    ratchet_step: u32,
) -> [u8; BLINDED_GOSSIP_RATCHET_AAD_BYTES] {
    let e = sealed_root_epoch.to_le_bytes();
    let s = ratchet_step.to_le_bytes();
    [
        e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], s[0], s[1], s[2], s[3],
    ]
}

/// Encode an Option A 24-byte ratchet nonce: 4-byte big-endian `ratchet_step` || 20-byte `salt`.
#[must_use]
pub const fn encode_ratchet_nonce(
    ratchet_step: u32,
    salt: [u8; BLINDED_GOSSIP_RATCHET_SALT_BYTES],
) -> [u8; BLINDED_GOSSIP_NONCE_BYTES] {
    let s = ratchet_step.to_be_bytes();
    [
        s[0], s[1], s[2], s[3], salt[0], salt[1], salt[2], salt[3], salt[4], salt[5], salt[6],
        salt[7], salt[8], salt[9], salt[10], salt[11], salt[12], salt[13], salt[14], salt[15],
        salt[16], salt[17], salt[18], salt[19],
    ]
}

/// Extract the leading 4-byte big-endian `ratchet_step` from an Option A 24-byte ratchet nonce.
#[must_use]
pub const fn extract_ratchet_step_from_nonce(nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES]) -> u32 {
    u32::from_be_bytes([nonce[0], nonce[1], nonce[2], nonce[3]])
}

/// Extract the trailing 20-byte `salt` from an Option A 24-byte ratchet nonce.
#[must_use]
pub const fn extract_ratchet_salt_from_nonce(
    nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
) -> [u8; BLINDED_GOSSIP_RATCHET_SALT_BYTES] {
    [
        nonce[4], nonce[5], nonce[6], nonce[7], nonce[8], nonce[9], nonce[10], nonce[11],
        nonce[12], nonce[13], nonce[14], nonce[15], nonce[16], nonce[17], nonce[18], nonce[19],
        nonce[20], nonce[21], nonce[22], nonce[23],
    ]
}

/// Encode an Option A v2 24-byte sender-ratchet nonce:
/// 4-byte big-endian `ratchet_step` || 4-byte blinded `sender_tag` || 16-byte `salt`.
///
/// Zero extra wire bytes relative to `encode_ratchet_nonce`, preserving exact compatibility
/// with [`extract_ratchet_step_from_nonce`] on `nonce[0..4]`.
#[must_use]
pub const fn encode_sender_ratchet_nonce(
    ratchet_step: u32,
    sender_tag: [u8; BLINDED_GOSSIP_SENDER_TAG_BYTES],
    salt: [u8; BLINDED_GOSSIP_SENDER_SALT_BYTES],
) -> [u8; BLINDED_GOSSIP_NONCE_BYTES] {
    let s = ratchet_step.to_be_bytes();
    [
        s[0],
        s[1],
        s[2],
        s[3],
        sender_tag[0],
        sender_tag[1],
        sender_tag[2],
        sender_tag[3],
        salt[0],
        salt[1],
        salt[2],
        salt[3],
        salt[4],
        salt[5],
        salt[6],
        salt[7],
        salt[8],
        salt[9],
        salt[10],
        salt[11],
        salt[12],
        salt[13],
        salt[14],
        salt[15],
    ]
}

/// Extract the 4-byte blinded `sender_tag` (`nonce[4..8]`) from an Option A v2 24-byte
/// sender-ratchet nonce.
#[must_use]
pub const fn extract_sender_tag_from_nonce(
    nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
) -> [u8; BLINDED_GOSSIP_SENDER_TAG_BYTES] {
    [nonce[4], nonce[5], nonce[6], nonce[7]]
}

/// Extract the trailing 16-byte `salt` (`nonce[8..24]`) from an Option A v2 24-byte
/// sender-ratchet nonce.
#[must_use]
pub const fn extract_sender_salt_from_nonce(
    nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
) -> [u8; BLINDED_GOSSIP_SENDER_SALT_BYTES] {
    [
        nonce[8], nonce[9], nonce[10], nonce[11], nonce[12], nonce[13], nonce[14], nonce[15],
        nonce[16], nonce[17], nonce[18], nonce[19], nonce[20], nonce[21], nonce[22], nonce[23],
    ]
}

/// Branchless constant-time equality comparison for 4-byte blinded sender tags.
#[must_use]
pub fn ct_eq_4(a: &[u8; 4], b: &[u8; 4]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 4 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    ct_barrier_u8(diff) == 0
}

/// Branchless constant-time equality comparison for 16-byte MAC tags.
#[must_use]
pub fn ct_eq_16(a: &[u8; BLINDED_GOSSIP_TAG_BYTES], b: &[u8; BLINDED_GOSSIP_TAG_BYTES]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < BLINDED_GOSSIP_TAG_BYTES {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    ct_barrier_u8(diff) == 0
}

/// Branchless constant-time equality comparison for 32-byte digests, keys, or tags.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    ct_barrier_u8(diff) == 0
}

/// Seal a pre-padded 215-byte block into a 256-byte `BlindedEnvelopeFrame` using
/// abstract stream-cipher and epoch-AAD-bound MAC primitives.
///
/// Useful for differential testing of corrupted padding blocks against `EnvelopeSpec.lean`.
#[must_use]
pub fn seal_padded_with_primitives<FStream, FMac>(
    nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
    sealed_root_epoch: u64,
    padded: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    keystream_fn: FStream,
    mac_fn: FMac,
) -> BlindedEnvelopeFrame
where
    FStream: FnOnce(u8, &[u8; BLINDED_GOSSIP_NONCE_BYTES]) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    FMac: FnOnce(
        u8,
        &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        &[u8; 8],
        &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES],
{
    let version = BLINDED_GOSSIP_VERSION;
    let stream = keystream_fn(version, &nonce);
    let mut ciphertext = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
        ciphertext[i] = padded[i] ^ stream[i];
    }
    let aad = epoch_aad_bytes(sealed_root_epoch);
    let tag = mac_fn(version, &nonce, &aad, &ciphertext);
    BlindedEnvelopeFrame {
        version,
        nonce,
        ciphertext,
        tag,
    }
}

/// Pad and seal `plain` into a 256-byte `BlindedEnvelopeFrame` using caller-supplied
/// stream-cipher and epoch-AAD-bound MAC primitives (Encrypt-then-MAC).
pub fn seal_with_primitives<FStream, FMac>(
    nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
    sealed_root_epoch: u64,
    plain: &[u8],
    keystream_fn: FStream,
    mac_fn: FMac,
) -> Result<BlindedEnvelopeFrame, EnvelopeCodecError>
where
    FStream: FnOnce(u8, &[u8; BLINDED_GOSSIP_NONCE_BYTES]) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    FMac: FnOnce(
        u8,
        &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        &[u8; 8],
        &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES],
{
    let padded = pad_plaintext(plain)?;
    Ok(seal_padded_with_primitives(
        nonce,
        sealed_root_epoch,
        &padded,
        keystream_fn,
        mac_fn,
    ))
}

/// Authenticate and open a raw 256-byte envelope using caller-supplied stream-cipher
/// and epoch-AAD-bound MAC primitives, verifying MAC in constant time BEFORE decrypting
/// and checking canonical zero padding.
pub fn open_with_primitives<FStream, FMac>(
    raw: &[u8],
    expected_root_epoch: u64,
    keystream_fn: FStream,
    mac_fn: FMac,
) -> Result<Vec<u8>, EnvelopeCodecError>
where
    FStream: FnOnce(u8, &[u8; BLINDED_GOSSIP_NONCE_BYTES]) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    FMac: FnOnce(
        u8,
        &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        &[u8; 8],
        &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES],
{
    let frame = BlindedEnvelopeFrame::from_bytes(raw)?;
    let aad = epoch_aad_bytes(expected_root_epoch);
    let expected_tag = mac_fn(frame.version, &frame.nonce, &aad, &frame.ciphertext);
    if !ct_eq_16(&expected_tag, &frame.tag) {
        return Err(EnvelopeCodecError::AuthenticationFailed);
    }

    let stream = keystream_fn(frame.version, &frame.nonce);
    let mut padded = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
        padded[i] = frame.ciphertext[i] ^ stream[i];
    }

    let plain = unpad_plaintext(&padded)?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn test_keystream(
        version: u8,
        nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
    ) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES] {
        let mut out = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = version
                .wrapping_add(nonce[i % BLINDED_GOSSIP_NONCE_BYTES])
                .wrapping_mul((i as u8).wrapping_add(1));
        }
        out
    }

    fn test_mac(
        version: u8,
        nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        aad: &[u8; 8],
        ct: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES] {
        let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
        for i in 0..BLINDED_GOSSIP_TAG_BYTES {
            let mut acc = version.wrapping_add(i as u8);
            acc ^= nonce[i % BLINDED_GOSSIP_NONCE_BYTES];
            acc ^= aad[i % 8];
            for (j, &b) in ct.iter().enumerate() {
                acc = acc.wrapping_add(b.rotate_left(((i + j) % 8) as u32));
            }
            tag[i] = acc;
        }
        tag
    }

    #[test]
    fn frame_roundtrip_and_validation() {
        let frame = BlindedEnvelopeFrame {
            version: BLINDED_GOSSIP_VERSION,
            nonce: [0x11; BLINDED_GOSSIP_NONCE_BYTES],
            ciphertext: [0x22; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
            tag: [0x33; BLINDED_GOSSIP_TAG_BYTES],
        };
        let wire = frame.to_bytes();
        assert_eq!(wire.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(BlindedEnvelopeFrame::from_bytes(&wire), Ok(frame));

        let mut bad_ver = wire;
        bad_ver[0] = 0x02;
        assert_eq!(
            BlindedEnvelopeFrame::from_bytes(&bad_ver),
            Err(EnvelopeCodecError::UnsupportedVersion(0x02))
        );
        assert_eq!(
            BlindedEnvelopeFrame::from_bytes(&wire[..255]),
            Err(EnvelopeCodecError::InvalidEnvelopeLength { len: 255 })
        );
    }

    #[test]
    fn pad_and_unpad_reject_invalid_cases() {
        assert_eq!(pad_plaintext(&[]), Err(EnvelopeCodecError::EmptyPlaintext));
        assert_eq!(
            pad_plaintext(&[0u8; BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES + 1]),
            Err(EnvelopeCodecError::PlaintextTooLarge {
                len: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES + 1
            })
        );

        let mut padded = pad_plaintext(b"hello").expect("pad");
        assert_eq!(unpad_plaintext(&padded), Ok(b"hello".as_slice()));

        padded[10] = 0xFF;
        assert_eq!(
            unpad_plaintext(&padded),
            Err(EnvelopeCodecError::NonZeroPadding {
                offset: 10,
                byte: 0xFF
            })
        );

        let zero_len = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        assert_eq!(
            unpad_plaintext(&zero_len),
            Err(EnvelopeCodecError::InvalidPaddedLength { len: 0 })
        );

        let mut oversize_len = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        oversize_len[0] = (BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES + 1) as u8;
        assert_eq!(
            unpad_plaintext(&oversize_len),
            Err(EnvelopeCodecError::InvalidPaddedLength {
                len: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES + 1
            })
        );

        // Multiple non-zero padding bytes must deterministically report the FIRST offset and byte.
        let mut multi_bad = pad_plaintext(b"ab").expect("pad");
        multi_bad[3] = 0x11;
        multi_bad[50] = 0x22;
        multi_bad[214] = 0x33;
        assert_eq!(
            unpad_plaintext(&multi_bad),
            Err(EnvelopeCodecError::NonZeroPadding {
                offset: 3,
                byte: 0x11
            })
        );

        // Last padding byte alone (offset 214) must be detected.
        let mut last_bad = pad_plaintext(b"x").expect("pad");
        last_bad[214] = 0x01;
        assert_eq!(
            unpad_plaintext(&last_bad),
            Err(EnvelopeCodecError::NonZeroPadding {
                offset: 214,
                byte: 0x01
            })
        );

        // Exact max plaintext (214 bytes, zero padding bytes) must succeed.
        let max_plain = [0xABu8; BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES];
        let max_padded = pad_plaintext(&max_plain).expect("max pad");
        assert_eq!(unpad_plaintext(&max_padded), Ok(max_plain.as_slice()));
    }

    #[test]
    fn ratchet_nonce_and_epoch_step_aad_layout_and_roundtrip() {
        assert_eq!(BLINDED_GOSSIP_RATCHET_SALT_BYTES, 20);
        assert_eq!(BLINDED_GOSSIP_RATCHET_AAD_BYTES, 12);

        let epoch: u64 = 0x0102_0304_0506_0708;
        let step: u32 = 0x1122_3344;
        let aad = epoch_step_aad_bytes(epoch, step);
        assert_eq!(
            aad,
            [
                0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // epoch LE
                0x44, 0x33, 0x22, 0x11, // step LE
            ]
        );
        assert_eq!(&aad[..8], &epoch_aad_bytes(epoch));

        let mut salt = [0u8; BLINDED_GOSSIP_RATCHET_SALT_BYTES];
        for (idx, slot) in salt.iter_mut().enumerate() {
            *slot = (idx as u8).wrapping_add(0xA0);
        }
        let nonce = encode_ratchet_nonce(step, salt);
        assert_eq!(&nonce[..4], &[0x11, 0x22, 0x33, 0x44]); // step BE
        assert_eq!(&nonce[4..], &salt);
        assert_eq!(extract_ratchet_step_from_nonce(&nonce), step);
        assert_eq!(extract_ratchet_salt_from_nonce(&nonce), salt);
    }

    #[test]
    fn ct_eq_16_and_ct_eq_32_detect_every_single_bit_flip() {
        let base16 = [0x5Au8; 16];
        assert!(ct_eq_16(&base16, &base16));
        for i in 0..16 {
            for bit in 0..8 {
                let mut flipped = base16;
                flipped[i] ^= 1u8 << bit;
                assert!(!ct_eq_16(&base16, &flipped));
            }
        }

        let base32 = [0xC3u8; 32];
        assert!(ct_eq_32(&base32, &base32));
        for i in 0..32 {
            for bit in 0..8 {
                let mut flipped = base32;
                flipped[i] ^= 1u8 << bit;
                assert!(!ct_eq_32(&base32, &flipped));
            }
        }
    }

    #[test]
    fn sender_ratchet_nonce_layout_roundtrip_and_v1_step_compatibility() {
        assert_eq!(BLINDED_GOSSIP_SENDER_TAG_BYTES, 4);
        assert_eq!(BLINDED_GOSSIP_SENDER_SALT_BYTES, 16);
        assert_eq!(
            4 + BLINDED_GOSSIP_SENDER_TAG_BYTES + BLINDED_GOSSIP_SENDER_SALT_BYTES,
            BLINDED_GOSSIP_NONCE_BYTES
        );

        let step: u32 = 0x1122_3344;
        let sender_tag = [0xAA, 0xBB, 0xCC, 0xDD];
        let mut salt = [0u8; BLINDED_GOSSIP_SENDER_SALT_BYTES];
        for (idx, slot) in salt.iter_mut().enumerate() {
            *slot = (idx as u8).wrapping_add(0x50);
        }

        let nonce = encode_sender_ratchet_nonce(step, sender_tag, salt);
        assert_eq!(nonce.len(), BLINDED_GOSSIP_NONCE_BYTES);
        assert_eq!(&nonce[0..4], &[0x11, 0x22, 0x33, 0x44]); // step BE
        assert_eq!(&nonce[4..8], &sender_tag); // 4 B blinded sender tag
        assert_eq!(&nonce[8..24], &salt); // 16 B salt

        assert_eq!(extract_ratchet_step_from_nonce(&nonce), step);
        assert_eq!(extract_sender_tag_from_nonce(&nonce), sender_tag);
        assert_eq!(extract_sender_salt_from_nonce(&nonce), salt);

        // Compatibility with v1 20-byte salt extraction: v1_salt = sender_tag || salt.
        let v1_salt = extract_ratchet_salt_from_nonce(&nonce);
        assert_eq!(&v1_salt[0..4], &sender_tag);
        assert_eq!(&v1_salt[4..20], &salt);
        assert_eq!(encode_ratchet_nonce(step, v1_salt), nonce);
    }

    #[test]
    fn ct_eq_4_detects_every_single_bit_flip() {
        let base4 = [0x3Cu8, 0xA5, 0x91, 0x6E];
        assert!(ct_eq_4(&base4, &base4));
        for i in 0..4 {
            for bit in 0..8 {
                let mut flipped = base4;
                flipped[i] ^= 1u8 << bit;
                assert!(!ct_eq_4(&base4, &flipped));
            }
        }
    }

    #[test]
    fn abstract_primitives_enforce_epoch_aad_and_padding() {
        let nonce = [0x42u8; BLINDED_GOSSIP_NONCE_BYTES];
        let env = seal_with_primitives(nonce, 5, b"delta-payload", test_keystream, test_mac)
            .expect("seal");
        let wire = env.to_bytes();
        assert_eq!(wire.len(), 256);

        let opened = open_with_primitives(&wire, 5, test_keystream, test_mac).expect("open");
        assert_eq!(opened, b"delta-payload");

        // Mismatched epoch AAD must fail authentication.
        assert_eq!(
            open_with_primitives(&wire, 6, test_keystream, test_mac),
            Err(EnvelopeCodecError::AuthenticationFailed)
        );

        // Corrupted padding byte sealed under valid MAC must fail unpadding.
        let mut padded = pad_plaintext(b"abc").expect("pad");
        padded[200] = 0x77;
        let bad_env = seal_padded_with_primitives(nonce, 5, &padded, test_keystream, test_mac);
        assert_eq!(
            open_with_primitives(&bad_env.to_bytes(), 5, test_keystream, test_mac),
            Err(EnvelopeCodecError::NonZeroPadding {
                offset: 200,
                byte: 0x77
            })
        );
    }

    proptest! {
        #[test]
        fn prop_pad_unpad_roundtrip(plain in prop::collection::vec(any::<u8>(), 1..=BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES)) {
            let padded = pad_plaintext(&plain).expect("pad");
            let recovered = unpad_plaintext(&padded).expect("unpad");
            prop_assert_eq!(recovered, plain.as_slice());
        }

        #[test]
        fn prop_unpad_pad_partial_bijection(
            raw in prop::collection::vec(any::<u8>(), BLINDED_GOSSIP_CIPHERTEXT_BYTES)
        ) {
            let padded: [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES] =
                raw.try_into().expect("exact length 215");
            if let Ok(plain) = unpad_plaintext(&padded) {
                let repadded = pad_plaintext(plain).expect("repad");
                prop_assert_eq!(repadded, padded);
            }
        }

        #[test]
        fn prop_ct_eq_4_matches_slice_eq(a in any::<[u8; 4]>(), b in any::<[u8; 4]>()) {
            prop_assert_eq!(ct_eq_4(&a, &b), a == b);
        }

        #[test]
        fn prop_ct_eq_16_matches_slice_eq(a in any::<[u8; 16]>(), b in any::<[u8; 16]>()) {
            prop_assert_eq!(ct_eq_16(&a, &b), a == b);
        }

        #[test]
        fn prop_ct_eq_32_matches_slice_eq(a in any::<[u8; 32]>(), b in any::<[u8; 32]>()) {
            prop_assert_eq!(ct_eq_32(&a, &b), a == b);
        }

        #[test]
        fn prop_ratchet_nonce_bijection(step in any::<u32>(), salt in any::<[u8; 20]>()) {
            let nonce = encode_ratchet_nonce(step, salt);
            prop_assert_eq!(extract_ratchet_step_from_nonce(&nonce), step);
            prop_assert_eq!(extract_ratchet_salt_from_nonce(&nonce), salt);
        }

        #[test]
        fn prop_sender_ratchet_nonce_bijection(
            step in any::<u32>(),
            sender_tag in any::<[u8; 4]>(),
            salt in any::<[u8; 16]>(),
            raw_nonce in any::<[u8; 24]>(),
        ) {
            let nonce = encode_sender_ratchet_nonce(step, sender_tag, salt);
            prop_assert_eq!(extract_ratchet_step_from_nonce(&nonce), step);
            prop_assert_eq!(extract_sender_tag_from_nonce(&nonce), sender_tag);
            prop_assert_eq!(extract_sender_salt_from_nonce(&nonce), salt);

            let reencoded = encode_sender_ratchet_nonce(
                extract_ratchet_step_from_nonce(&raw_nonce),
                extract_sender_tag_from_nonce(&raw_nonce),
                extract_sender_salt_from_nonce(&raw_nonce),
            );
            prop_assert_eq!(reencoded, raw_nonce);
        }

        #[test]
        fn prop_epoch_step_aad_injective(
            e1 in any::<u64>(),
            s1 in any::<u32>(),
            e2 in any::<u64>(),
            s2 in any::<u32>(),
        ) {
            prop_assert_eq!(
                epoch_step_aad_bytes(e1, s1) == epoch_step_aad_bytes(e2, s2),
                e1 == e2 && s1 == s2
            );
        }
    }
}
