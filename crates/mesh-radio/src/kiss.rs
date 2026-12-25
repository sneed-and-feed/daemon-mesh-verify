//! Standard KISS TNC byte-stream framing (`FEND`, `FESC`, `TFEND`, `TFESC`) for packet-radio
//! serial modems, TNC bridges, and UDP virtual airlinks.

use crate::RadioError;

/// KISS Frame End delimiter (`0xC0`).
pub const KISS_FEND: u8 = 0xC0;

/// KISS Frame Escape byte (`0xDB`).
pub const KISS_FESC: u8 = 0xDB;

/// KISS Transposed Frame End (`0xDC`, follows `FESC` to encode literal `0xC0`).
pub const KISS_TFEND: u8 = 0xDC;

/// KISS Transposed Frame Escape (`0xDD`, follows `FESC` to encode literal `0xDB`).
pub const KISS_TFESC: u8 = 0xDD;

/// KISS command byte for port 0 data frames (`0x00`).
pub const KISS_CMD_DATA: u8 = 0x00;

/// Strict upper bound on a single unescaped KISS frame payload to bound memory on noisy links.
pub const MAX_KISS_FRAME_BYTES: usize = 2048;

/// Zero-allocation KISS port-0 data frame encoder writing
/// `[FEND][0x00][escaped(payload)...][FEND]` into `out`, returning written length.
#[cfg(kani)]
pub(crate) fn kiss_encode_into_slice(payload: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    if out.len() < 3 {
        return None;
    }
    out[pos] = KISS_FEND;
    pos += 1;
    out[pos] = KISS_CMD_DATA;
    pos += 1;
    for &byte in payload {
        match byte {
            KISS_FEND => {
                if pos + 2 >= out.len() {
                    return None;
                }
                out[pos] = KISS_FESC;
                out[pos + 1] = KISS_TFEND;
                pos += 2;
            }
            KISS_FESC => {
                if pos + 2 >= out.len() {
                    return None;
                }
                out[pos] = KISS_FESC;
                out[pos + 1] = KISS_TFESC;
                pos += 2;
            }
            other => {
                if pos + 1 >= out.len() {
                    return None;
                }
                out[pos] = other;
                pos += 1;
            }
        }
    }
    out[pos] = KISS_FEND;
    pos += 1;
    Some(pos)
}

/// Zero-allocation `Copy` error enum for stack-based KISS decoding under Kani CBMC.
#[cfg(kani)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KissSliceError {
    TruncatedEscapeBeforeFend,
    InvalidEscapeOctet(u8),
    FrameTooLarge,
}

/// Zero-allocation stack-backed KISS byte-stream decoder mirroring [`KissStreamDecoder`]
/// state transitions 1-to-1 for exhaustive Kani CBMC bit-vector verification.
#[cfg(kani)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct KissSliceDecoder<const N: usize> {
    in_frame: bool,
    escaped: bool,
    len: usize,
    buf: [u8; N],
    max_frame_bytes: usize,
}

#[cfg(kani)]
impl<const N: usize> KissSliceDecoder<N> {
    pub(crate) fn with_max_frame_bytes(max_frame_bytes: usize) -> Self {
        let cap = max_frame_bytes.max(1);
        assert!(cap + 1 <= N);
        Self {
            in_frame: false,
            escaped: false,
            len: 0,
            buf: [0u8; N],
            max_frame_bytes: cap,
        }
    }

    pub(crate) const fn has_pending_partial(&self) -> bool {
        self.len > 0 || self.escaped
    }

    pub(crate) fn reset(&mut self) {
        self.in_frame = false;
        self.escaped = false;
        self.len = 0;
    }

    fn push_unescaped(&mut self, byte: u8) -> Result<(), KissSliceError> {
        if self.len >= self.max_frame_bytes.saturating_add(1) {
            self.reset();
            return Err(KissSliceError::FrameTooLarge);
        }
        self.buf[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    /// Feed a single byte; returns `Ok(Some(len))` and copies the emitted port-0 data frame into
    /// `out_frame[..len]` when a complete frame terminates on `KISS_FEND`.
    pub(crate) fn push_byte(
        &mut self,
        byte: u8,
        out_frame: &mut [u8],
    ) -> Result<Option<usize>, KissSliceError> {
        if byte == KISS_FEND {
            if self.escaped {
                self.reset();
                return Err(KissSliceError::TruncatedEscapeBeforeFend);
            }
            let mut emitted: Option<usize> = None;
            if self.in_frame && self.len > 0 {
                let cmd = self.buf[0];
                if (cmd & 0x0F) == KISS_CMD_DATA && self.len > 1 {
                    let payload_len = self.len - 1;
                    out_frame[..payload_len].copy_from_slice(&self.buf[1..self.len]);
                    emitted = Some(payload_len);
                }
                self.len = 0;
            }
            self.in_frame = true;
            return Ok(emitted);
        }

        if !self.in_frame {
            return Ok(None);
        }

        if self.escaped {
            self.escaped = false;
            let unescaped = match byte {
                KISS_TFEND => KISS_FEND,
                KISS_TFESC => KISS_FESC,
                other => {
                    self.reset();
                    return Err(KissSliceError::InvalidEscapeOctet(other));
                }
            };
            self.push_unescaped(unescaped)?;
        } else if byte == KISS_FESC {
            self.escaped = true;
        } else {
            self.push_unescaped(byte)?;
        }
        Ok(None)
    }
}

/// Encode `payload` as a standard KISS port-0 data frame:
/// `[FEND][0x00][escaped(payload)...][FEND]`.
#[must_use]
pub fn kiss_encode_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(16));
    out.push(KISS_FEND);
    out.push(KISS_CMD_DATA);
    for &byte in payload {
        match byte {
            KISS_FEND => {
                out.push(KISS_FESC);
                out.push(KISS_TFEND);
            }
            KISS_FESC => {
                out.push(KISS_FESC);
                out.push(KISS_TFESC);
            }
            other => out.push(other),
        }
    }
    out.push(KISS_FEND);
    out
}

/// Stateful KISS byte-stream decoder for incremental serial, TCP, or UDP TNC reads.
#[derive(Debug, Clone)]
pub struct KissStreamDecoder {
    in_frame: bool,
    escaped: bool,
    buf: Vec<u8>,
    max_frame_bytes: usize,
}

impl Default for KissStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl KissStreamDecoder {
    /// Construct a decoder bounded by [`MAX_KISS_FRAME_BYTES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_frame_bytes(MAX_KISS_FRAME_BYTES)
    }

    /// Construct a decoder with an explicit per-frame byte budget.
    #[must_use]
    pub fn with_max_frame_bytes(max_frame_bytes: usize) -> Self {
        Self {
            in_frame: false,
            escaped: false,
            buf: Vec::new(),
            max_frame_bytes: max_frame_bytes.max(1),
        }
    }

    /// Return `true` iff a partial frame or pending escape sequence is buffered.
    #[must_use]
    pub fn has_pending_partial(&self) -> bool {
        !self.buf.is_empty() || self.escaped
    }

    /// Reset all buffered partial state (e.g. after a framing error).
    pub fn reset(&mut self) {
        self.in_frame = false;
        self.escaped = false;
        self.buf.clear();
    }

    fn push_unescaped(&mut self, byte: u8) -> Result<(), RadioError> {
        // Reserve 1 byte for the leading KISS command octet plus `max_frame_bytes` of payload.
        if self.buf.len() >= self.max_frame_bytes.saturating_add(1) {
            self.reset();
            return Err(RadioError::KissFraming(format!(
                "KISS frame exceeds max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        self.buf.push(byte);
        Ok(())
    }

    /// Feed incremental bytes into the KISS decoder, returning every complete port-0 data frame.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, RadioError> {
        let mut frames = Vec::new();
        for &byte in bytes {
            if byte == KISS_FEND {
                if self.escaped {
                    self.reset();
                    return Err(RadioError::KissFraming(
                        "truncated KISS escape sequence before FEND".to_owned(),
                    ));
                }
                if self.in_frame && !self.buf.is_empty() {
                    let cmd = self.buf[0];
                    if (cmd & 0x0F) == KISS_CMD_DATA && self.buf.len() > 1 {
                        frames.push(self.buf[1..].to_vec());
                    }
                    self.buf.clear();
                }
                self.in_frame = true;
                continue;
            }

            if !self.in_frame {
                continue;
            }

            if self.escaped {
                self.escaped = false;
                let unescaped = match byte {
                    KISS_TFEND => KISS_FEND,
                    KISS_TFESC => KISS_FESC,
                    other => {
                        self.reset();
                        return Err(RadioError::KissFraming(format!(
                            "invalid KISS escape octet 0x{other:02x}"
                        )));
                    }
                };
                self.push_unescaped(unescaped)?;
            } else if byte == KISS_FESC {
                self.escaped = true;
            } else {
                self.push_unescaped(byte)?;
            }
        }
        Ok(frames)
    }
}

/// Decode one or more complete KISS data frames from a complete byte buffer.
///
/// Rejects invalid escape sequences, oversized frames, and unterminated trailing frames.
pub fn kiss_decode_frames(stream: &[u8]) -> Result<Vec<Vec<u8>>, RadioError> {
    let mut decoder = KissStreamDecoder::new();
    let frames = decoder.push_bytes(stream)?;
    if decoder.has_pending_partial() {
        return Err(RadioError::KissFraming(
            "unterminated KISS frame at end of stream".to_owned(),
        ));
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kiss_roundtrip_escapes_fend_and_fesc_and_streams_incrementally() {
        let tricky = vec![
            0x00, KISS_FEND, 0x11, KISS_FESC, KISS_TFEND, KISS_TFESC, KISS_FEND, KISS_FESC, 0xFF,
        ];
        let encoded = kiss_encode_frame(&tricky);
        assert_eq!(encoded.first().copied(), Some(KISS_FEND));
        assert_eq!(encoded.last().copied(), Some(KISS_FEND));
        // Inside delimiters, raw FEND must never appear.
        assert!(!encoded[1..encoded.len() - 1].contains(&KISS_FEND));

        let decoded = kiss_decode_frames(&encoded).expect("decode single");
        assert_eq!(decoded, vec![tricky.clone()]);

        // Back-to-back frames fed byte-by-byte through KissStreamDecoder.
        let second = vec![0xD1, 0x01, 0x02, KISS_FEND, KISS_FESC];
        let mut combined = encoded;
        combined.extend_from_slice(&kiss_encode_frame(&second));

        let mut dec = KissStreamDecoder::new();
        let mut out = Vec::new();
        for chunk in combined.chunks(3) {
            out.extend(dec.push_bytes(chunk).expect("incremental push"));
        }
        assert!(!dec.has_pending_partial());
        assert_eq!(out, vec![tricky, second]);
    }

    #[test]
    fn kiss_rejects_bad_escapes_and_unterminated_frames() {
        let bad_escape = [KISS_FEND, KISS_CMD_DATA, KISS_FESC, 0x99, KISS_FEND];
        assert!(matches!(
            kiss_decode_frames(&bad_escape),
            Err(RadioError::KissFraming(_))
        ));

        let unterminated = [KISS_FEND, KISS_CMD_DATA, 0x01, 0x02];
        assert!(matches!(
            kiss_decode_frames(&unterminated),
            Err(RadioError::KissFraming(_))
        ));
    }
}
