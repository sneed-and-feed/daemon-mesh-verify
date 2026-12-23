//! Strict canonical unsigned 64-bit LEB128 codec.
//!
//! Enforces minimal-length canonical encoding so that `(encode, decode)` forms a
//! strict partial bijection: every valid byte prefix decodes to a unique `u64`,
//! and re-encoding that `u64` reproduces the exact consumed byte slice.

use std::error::Error;
use std::fmt;

/// Maximum byte length of a canonical unsigned 64-bit LEB128 integer (`ceil(64 / 7) = 10`).
pub const MAX_LEB128_U64_BYTES: usize = 10;

/// Errors returned when decoding canonical unsigned 64-bit LEB128 integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leb128Error {
    /// Input ended before a terminating byte (MSB clear) was encountered.
    Truncated,
    /// Decoded value exceeds `u64::MAX` (10th byte has bits above bit 0 set).
    Overflow,
    /// More than 10 continuation bytes were encountered without termination.
    Unterminated,
    /// Non-minimal encoding with redundant trailing zero continuation byte(s) (e.g., `[0x80, 0x00]`).
    NonCanonical,
}

impl fmt::Display for Leb128Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated LEB128 integer"),
            Self::Overflow => f.write_str("LEB128 u64 overflow"),
            Self::Unterminated => f.write_str("unterminated LEB128 integer"),
            Self::NonCanonical => f.write_str("non-canonical LEB128 integer"),
        }
    }
}

impl Error for Leb128Error {}

/// Encode `value` into a fixed stack buffer, returning `(bytes, len)` with `1 <= len <= 10`.
///
/// Zero-allocation helper suitable for Kani bit-vector verification and hot paths.
#[must_use]
pub const fn encode_u64_leb128_array(mut value: u64) -> ([u8; MAX_LEB128_U64_BYTES], usize) {
    let mut buf = [0u8; MAX_LEB128_U64_BYTES];
    if value < 0x80 {
        buf[0] = value as u8;
        return (buf, 1);
    }
    let mut len = 0usize;
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf[len] = byte;
        len += 1;
        if value == 0 {
            break;
        }
    }
    (buf, len)
}

/// Append the canonical unsigned LEB128 representation of `value` to `out`.
pub fn encode_u64_leb128(value: u64, out: &mut Vec<u8>) {
    let (buf, len) = encode_u64_leb128_array(value);
    out.extend_from_slice(&buf[..len]);
}

/// Decode a strict canonical unsigned 64-bit LEB128 integer at `bytes[*pos..]`,
/// advancing `*pos` past the consumed bytes while keeping a single constant base slice.
pub fn decode_u64_leb128_at(bytes: &[u8], pos: &mut usize) -> Result<u64, Leb128Error> {
    let len = bytes.len();
    if *pos >= len {
        return Err(Leb128Error::Truncated);
    }
    let first = bytes[*pos];
    *pos += 1;
    if (first & 0x80) == 0 {
        return Ok(u64::from(first));
    }
    let mut result: u64 = u64::from(first & 0x7F);
    let mut shift: u32 = 7;
    for i in 1..MAX_LEB128_U64_BYTES {
        if *pos >= len {
            return Err(Leb128Error::Truncated);
        }
        let byte = bytes[*pos];
        *pos += 1;
        if i == 9 && (byte & 0xFE) != 0 {
            return Err(Leb128Error::Overflow);
        }
        result |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            if byte == 0 {
                return Err(Leb128Error::NonCanonical);
            }
            return Ok(result);
        }
        shift += 7;
    }
    Err(Leb128Error::Unterminated)
}

/// Decode a strict canonical unsigned 64-bit LEB128 integer from `cursor`, advancing `cursor`
/// past the consumed bytes.
///
/// Rejects truncated inputs, values overflowing `u64`, unterminated sequences, and any
/// non-minimal representation containing redundant trailing zero bytes.
pub fn decode_u64_leb128(cursor: &mut &[u8]) -> Result<u64, Leb128Error> {
    let mut pos = 0usize;
    let val = decode_u64_leb128_at(cursor, &mut pos)?;
    *cursor = &cursor[pos..];
    Ok(val)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn boundary_values_roundtrip() {
        let cases = [
            0u64,
            1,
            127,
            128,
            16_383,
            16_384,
            (1u64 << 21) - 1,
            1u64 << 21,
            u64::from(u32::MAX),
            (1u64 << 63) - 1,
            1u64 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        for val in cases {
            let mut buf = Vec::new();
            encode_u64_leb128(val, &mut buf);
            let (arr, len) = encode_u64_leb128_array(val);
            assert_eq!(buf.as_slice(), &arr[..len]);

            let mut cursor = buf.as_slice();
            let decoded = decode_u64_leb128(&mut cursor).expect("decode boundary value");
            assert_eq!(decoded, val);
            assert!(cursor.is_empty());
        }
    }

    #[test]
    fn rejects_non_canonical_encodings() {
        assert_eq!(
            decode_u64_leb128(&mut [0x80u8, 0x00].as_slice()),
            Err(Leb128Error::NonCanonical)
        );
        assert_eq!(
            decode_u64_leb128(&mut [0x81u8, 0x00].as_slice()),
            Err(Leb128Error::NonCanonical)
        );
        assert_eq!(
            decode_u64_leb128(&mut [0x80u8, 0x80, 0x00].as_slice()),
            Err(Leb128Error::NonCanonical)
        );
        let ten_byte_non_canonical = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        assert_eq!(
            decode_u64_leb128(&mut ten_byte_non_canonical.as_slice()),
            Err(Leb128Error::NonCanonical)
        );
    }

    #[test]
    fn rejects_truncated_and_overflow() {
        assert_eq!(
            decode_u64_leb128(&mut [].as_slice()),
            Err(Leb128Error::Truncated)
        );
        assert_eq!(
            decode_u64_leb128(&mut [0x80u8].as_slice()),
            Err(Leb128Error::Truncated)
        );
        let overflow_10th = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        assert_eq!(
            decode_u64_leb128(&mut overflow_10th.as_slice()),
            Err(Leb128Error::Overflow)
        );
        let overflow_cont = [0x80u8; 10];
        assert_eq!(
            decode_u64_leb128(&mut overflow_cont.as_slice()),
            Err(Leb128Error::Overflow)
        );
    }

    proptest! {
        #[test]
        fn prop_encode_decode_roundtrip(val in any::<u64>(), tail in prop::collection::vec(any::<u8>(), 0..16)) {
            let mut buf = Vec::new();
            encode_u64_leb128(val, &mut buf);
            let encoded_len = buf.len();
            buf.extend_from_slice(&tail);

            let mut cursor = buf.as_slice();
            let decoded = decode_u64_leb128(&mut cursor).expect("must decode");
            prop_assert_eq!(decoded, val);
            prop_assert_eq!(cursor, tail.as_slice());
            prop_assert_eq!(buf.len() - cursor.len(), encoded_len);
        }

        #[test]
        fn prop_decode_encode_partial_bijection(bytes in prop::collection::vec(any::<u8>(), 0..16)) {
            let mut cursor = bytes.as_slice();
            if let Ok(decoded) = decode_u64_leb128(&mut cursor) {
                let consumed = bytes.len() - cursor.len();
                let mut reencoded = Vec::new();
                encode_u64_leb128(decoded, &mut reencoded);
                prop_assert_eq!(reencoded.as_slice(), &bytes[..consumed]);
            }
        }
    }
}
