#![forbid(unsafe_code)]
//! Unbounded Verus proofs for `mesh-radio` KISS TNC framing and bounded fragment
//! reassembly + flood deduplication, mirroring `crates/mesh-radio/src/kiss.rs` and
//! `crates/mesh-radio/src/reassembly.rs`.
//!
//! Proves directly on executable Rust:
//! 1. `verify_kiss_escape_unescape_bijection`:
//!    - `kiss_encode_frame(payload)` never emits raw `KISS_FEND` in its interior.
//!    - `KissStreamDecoder::push_bytes` is strictly chunk-boundary invariant across any
//!      partition of an input byte stream.
//!    - For every `payload` with `1 <= payload.len() <= MAX_KISS_FRAME_BYTES`, decoding
//!      `kiss_encode_frame(payload)` across arbitrary chunk boundaries recovers the exact
//!      `payload` with zero pending partial bytes.
//! 2. `verify_reassembly_and_dedupe_bounds`:
//!    - `DedupeRing` preserves `len() <= capacity`, key uniqueness, and non-evicted replay
//!      suppression.
//!    - `ReassemblyTable` never exceeds `max_inflight` entries (with oldest-touch eviction),
//!      rejects conflicting `frag_total` and conflicting `(frag_idx, payload)` metadata for
//!      the same `(kind, msg_id)`, and accepts identical duplicate fragments idempotently.

use vstd::prelude::*;

verus! {

// ===========================================================================
// 1. KISS TNC Framing (`crates/mesh-radio/src/kiss.rs`)
// ===========================================================================

pub const KISS_FEND: u8 = 0xC0;
pub const KISS_FESC: u8 = 0xDB;
pub const KISS_TFEND: u8 = 0xDC;
pub const KISS_TFESC: u8 = 0xDD;
pub const KISS_CMD_DATA: u8 = 0x00;
pub const MAX_KISS_FRAME_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KissError {
    TruncatedEscapeBeforeFend,
    InvalidEscapeOctet(u8),
    FrameTooLarge,
}

/// Pure specification of escaping a single byte in KISS framing.
pub open spec fn spec_kiss_escape_byte(b: u8) -> Seq<u8> {
    if b == KISS_FEND {
        seq![KISS_FESC, KISS_TFEND]
    } else if b == KISS_FESC {
        seq![KISS_FESC, KISS_TFESC]
    } else {
        seq![b]
    }
}

/// Pure specification of escaping an arbitrary byte sequence in KISS framing.
pub open spec fn spec_kiss_escape_seq(payload: Seq<u8>) -> Seq<u8>
    decreases payload.len(),
{
    if payload.len() == 0 {
        Seq::empty()
    } else {
        spec_kiss_escape_seq(payload.subrange(0, payload.len() - 1))
            + spec_kiss_escape_byte(payload[payload.len() - 1])
    }
}

/// Pure specification of encoding a complete KISS port-0 data frame:
/// `[FEND][0x00][escaped(payload)...][FEND]`.
pub open spec fn spec_kiss_encode_frame(payload: Seq<u8>) -> Seq<u8> {
    seq![KISS_FEND, KISS_CMD_DATA] + spec_kiss_escape_seq(payload) + seq![KISS_FEND]
}

/// Pure mathematical view of [`KissStreamDecoder`].
pub struct SpecKissState {
    pub in_frame: bool,
    pub escaped: bool,
    pub buf: Seq<u8>,
    pub max_frame_bytes: usize,
}

/// Pure spec reset state matching `KissStreamDecoder::reset`.
pub open spec fn spec_kiss_reset(max_frame_bytes: usize) -> SpecKissState {
    SpecKissState {
        in_frame: false,
        escaped: false,
        buf: Seq::empty(),
        max_frame_bytes,
    }
}

/// Pure spec single-byte unescaped push matching `KissStreamDecoder::push_unescaped`.
pub open spec fn spec_kiss_push_unescaped(
    st: SpecKissState,
    byte: u8,
) -> Result<SpecKissState, KissError> {
    if st.buf.len() >= (st.max_frame_bytes as int) + 1 {
        Err(KissError::FrameTooLarge)
    } else {
        Ok(SpecKissState { buf: st.buf.push(byte), ..st })
    }
}

/// Pure spec single-byte state transition matching `KissStreamDecoder::push_bytes`.
pub open spec fn spec_kiss_step_byte(
    st: SpecKissState,
    byte: u8,
) -> Result<(SpecKissState, Seq<Seq<u8>>), KissError> {
    if byte == KISS_FEND {
        if st.escaped {
            Err(KissError::TruncatedEscapeBeforeFend)
        } else if st.in_frame && st.buf.len() > 0 {
            let cmd = st.buf[0];
            let emitted = if (cmd & 0x0Fu8) == KISS_CMD_DATA && st.buf.len() > 1 {
                seq![st.buf.subrange(1, st.buf.len() as int)]
            } else {
                Seq::empty()
            };
            Ok((
                SpecKissState {
                    in_frame: true,
                    escaped: false,
                    buf: Seq::empty(),
                    max_frame_bytes: st.max_frame_bytes,
                },
                emitted,
            ))
        } else {
            Ok((
                SpecKissState {
                    in_frame: true,
                    escaped: false,
                    buf: st.buf,
                    max_frame_bytes: st.max_frame_bytes,
                },
                Seq::empty(),
            ))
        }
    } else if !st.in_frame {
        Ok((st, Seq::empty()))
    } else if st.escaped {
        let st1 = SpecKissState { escaped: false, ..st };
        if byte == KISS_TFEND {
            match spec_kiss_push_unescaped(st1, KISS_FEND) {
                Ok(st2) => Ok((st2, Seq::empty())),
                Err(e) => Err(e),
            }
        } else if byte == KISS_TFESC {
            match spec_kiss_push_unescaped(st1, KISS_FESC) {
                Ok(st2) => Ok((st2, Seq::empty())),
                Err(e) => Err(e),
            }
        } else {
            Err(KissError::InvalidEscapeOctet(byte))
        }
    } else if byte == KISS_FESC {
        Ok((SpecKissState { escaped: true, ..st }, Seq::empty()))
    } else {
        match spec_kiss_push_unescaped(st, byte) {
            Ok(st2) => Ok((st2, Seq::empty())),
            Err(e) => Err(e),
        }
    }
}

/// Pure spec byte-slice folding over `spec_kiss_step_byte`.
pub open spec fn spec_kiss_step_bytes(
    st: SpecKissState,
    bytes: Seq<u8>,
) -> Result<(SpecKissState, Seq<Seq<u8>>), KissError>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        Ok((st, Seq::empty()))
    } else {
        match spec_kiss_step_byte(st, bytes[0]) {
            Err(e) => Err(e),
            Ok((st1, out1)) => match spec_kiss_step_bytes(st1, bytes.subrange(1, bytes.len() as int)) {
                Err(e) => Err(e),
                Ok((st2, out2)) => Ok((st2, out1 + out2)),
            },
        }
    }
}

/// Flatten a sequence of byte chunks into a single byte sequence.
pub open spec fn spec_flatten_chunks(chunks: Seq<Seq<u8>>) -> Seq<u8>
    decreases chunks.len(),
{
    if chunks.len() == 0 {
        Seq::empty()
    } else {
        chunks[0] + spec_flatten_chunks(chunks.subrange(1, chunks.len() as int))
    }
}

/// Fold `spec_kiss_step_bytes` across an arbitrary sequence of chunks.
pub open spec fn spec_kiss_step_chunks(
    st: SpecKissState,
    chunks: Seq<Seq<u8>>,
) -> Result<(SpecKissState, Seq<Seq<u8>>), KissError>
    decreases chunks.len(),
{
    if chunks.len() == 0 {
        Ok((st, Seq::empty()))
    } else {
        match spec_kiss_step_bytes(st, chunks[0]) {
            Err(e) => Err(e),
            Ok((st1, out1)) => match spec_kiss_step_chunks(st1, chunks.subrange(1, chunks.len() as int)) {
                Err(e) => Err(e),
                Ok((st2, out2)) => Ok((st2, out1 + out2)),
            },
        }
    }
}

/// Stateful KISS stream decoder mirroring `crates/mesh-radio/src/kiss.rs::KissStreamDecoder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KissStreamDecoder {
    pub in_frame: bool,
    pub escaped: bool,
    pub buf: Vec<u8>,
    pub max_frame_bytes: usize,
}

impl KissStreamDecoder {
    pub open spec fn view_spec(&self) -> SpecKissState {
        SpecKissState {
            in_frame: self.in_frame,
            escaped: self.escaped,
            buf: self.buf@,
            max_frame_bytes: self.max_frame_bytes,
        }
    }

    pub open spec fn wf(&self) -> bool {
        self.max_frame_bytes >= 1
            && self.max_frame_bytes < usize::MAX
            && self.buf@.len() <= (self.max_frame_bytes as int) + 1
    }

    pub fn new() -> (d: Self)
        ensures
            d.wf(),
            d.view_spec() == spec_kiss_reset(MAX_KISS_FRAME_BYTES),
            !d.in_frame && !d.escaped && d.buf@.len() == 0,
    {
        Self::with_max_frame_bytes(MAX_KISS_FRAME_BYTES)
    }

    pub fn with_max_frame_bytes(max_frame_bytes: usize) -> (d: Self)
        requires
            max_frame_bytes < usize::MAX,
        ensures
            d.wf(),
            d.max_frame_bytes == (if max_frame_bytes >= 1 { max_frame_bytes } else { 1 }),
            d.view_spec() == spec_kiss_reset(d.max_frame_bytes),
    {
        let cap = if max_frame_bytes >= 1 { max_frame_bytes } else { 1 };
        KissStreamDecoder {
            in_frame: false,
            escaped: false,
            buf: Vec::new(),
            max_frame_bytes: cap,
        }
    }

    pub fn has_pending_partial(&self) -> (res: bool)
        ensures
            res == (self.buf@.len() > 0 || self.escaped),
    {
        self.buf.len() > 0 || self.escaped
    }

    pub fn reset(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).max_frame_bytes == old(self).max_frame_bytes,
            final(self).view_spec() == spec_kiss_reset(final(self).max_frame_bytes),
    {
        self.in_frame = false;
        self.escaped = false;
        self.buf.clear();
    }

    fn push_unescaped(&mut self, byte: u8) -> (res: Result<(), KissError>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).max_frame_bytes == old(self).max_frame_bytes,
            match spec_kiss_push_unescaped(old(self).view_spec(), byte) {
                Ok(st_next) => res.is_ok() && final(self).view_spec() == st_next,
                Err(e) => res == Err(e) && final(self).view_spec() == spec_kiss_reset(final(self).max_frame_bytes),
            },
    {
        if self.buf.len() >= self.max_frame_bytes + 1 {
            self.reset();
            return Err(KissError::FrameTooLarge);
        }
        self.buf.push(byte);
        Ok(())
    }

    /// Feed incremental bytes into the KISS decoder, returning every complete port-0 data frame.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> (res: Result<Vec<Vec<u8>>, KissError>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).max_frame_bytes == old(self).max_frame_bytes,
            match spec_kiss_step_bytes(old(self).view_spec(), bytes@) {
                Err(e) => res == Err(e) && final(self).view_spec() == spec_kiss_reset(final(self).max_frame_bytes),
                Ok((st_next, frames_spec)) => {
                    res.is_ok()
                        && final(self).view_spec() == st_next
                        && res.unwrap()@.map(|_i: int, v: Vec<u8>| v@) == frames_spec
                },
            },
    {
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let n = bytes.len();
        let mut i: usize = 0;

        while i < n
            invariant
                0 <= i <= n,
                n == bytes@.len(),
                self.wf(),
                self.max_frame_bytes == old(self).max_frame_bytes,
                match spec_kiss_step_bytes(old(self).view_spec(), bytes@.subrange(0, i as int)) {
                    Err(_) => false,
                    Ok((st_cur, frames_cur)) => {
                        self.view_spec() == st_cur
                            && frames@.map(|_j: int, v: Vec<u8>| v@) == frames_cur
                    },
                },
            decreases n - i,
        {
            let byte = bytes[i];
            let ghost prev_prefix = bytes@.subrange(0, i as int);
            let ghost next_prefix = bytes@.subrange(0, (i + 1) as int);
            let ghost st_before = self.view_spec();
            let ghost frames_before = frames@.map(|_j: int, v: Vec<u8>| v@);

            proof {
                assert(next_prefix =~= prev_prefix + seq![byte]);
                lemma_kiss_step_bytes_concat(old(self).view_spec(), prev_prefix, seq![byte]);
                lemma_kiss_step_bytes_single(st_before, byte);
            }

            if byte == KISS_FEND {
                if self.escaped {
                    self.reset();
                    proof {
                        lemma_kiss_step_bytes_concat(
                            old(self).view_spec(),
                            next_prefix,
                            bytes@.subrange((i + 1) as int, n as int),
                        );
                        assert(bytes@ =~= next_prefix + bytes@.subrange((i + 1) as int, n as int));
                    }
                    return Err(KissError::TruncatedEscapeBeforeFend);
                }
                if self.in_frame && self.buf.len() > 0 {
                    let cmd = self.buf[0];
                    if (cmd & 0x0Fu8) == KISS_CMD_DATA && self.buf.len() > 1 {
                        let mut frame: Vec<u8> = Vec::new();
                        let blen = self.buf.len();
                        let mut k: usize = 1;
                        while k < blen
                            invariant
                                1 <= k <= blen,
                                blen == self.buf@.len(),
                                frame@ =~= self.buf@.subrange(1, k as int),
                            decreases blen - k,
                        {
                            frame.push(self.buf[k]);
                            k = k + 1;
                        }
                        frames.push(frame);
                    }
                    self.buf.clear();
                }
                self.in_frame = true;
            } else if !self.in_frame {
                // Ignore inter-frame idle bytes.
            } else if self.escaped {
                self.escaped = false;
                let unescaped = if byte == KISS_TFEND {
                    KISS_FEND
                } else if byte == KISS_TFESC {
                    KISS_FESC
                } else {
                    self.reset();
                    proof {
                        lemma_kiss_step_bytes_concat(
                            old(self).view_spec(),
                            next_prefix,
                            bytes@.subrange((i + 1) as int, n as int),
                        );
                        assert(bytes@ =~= next_prefix + bytes@.subrange((i + 1) as int, n as int));
                    }
                    return Err(KissError::InvalidEscapeOctet(byte));
                };
                if let Err(e) = self.push_unescaped(unescaped) {
                    proof {
                        lemma_kiss_step_bytes_concat(
                            old(self).view_spec(),
                            next_prefix,
                            bytes@.subrange((i + 1) as int, n as int),
                        );
                        assert(bytes@ =~= next_prefix + bytes@.subrange((i + 1) as int, n as int));
                    }
                    return Err(e);
                }
            } else if byte == KISS_FESC {
                self.escaped = true;
            } else if let Err(e) = self.push_unescaped(byte) {
                proof {
                    lemma_kiss_step_bytes_concat(
                        old(self).view_spec(),
                        next_prefix,
                        bytes@.subrange((i + 1) as int, n as int),
                    );
                    assert(bytes@ =~= next_prefix + bytes@.subrange((i + 1) as int, n as int));
                }
                return Err(e);
            }

            proof {
                match spec_kiss_step_byte(st_before, byte) {
                    Ok((_st_after, out_step)) => {
                        assert(frames@.map(|_j: int, v: Vec<u8>| v@) =~= frames_before + out_step);
                    },
                    Err(_) => {
                        assert(false);
                    },
                }
            }
            i = i + 1;
        }

        proof {
            assert(bytes@.subrange(0, n as int) =~= bytes@);
        }
        Ok(frames)
    }
}

/// Encode `payload` as a standard KISS port-0 data frame:
/// `[FEND][0x00][escaped(payload)...][FEND]`.
pub fn kiss_encode_frame(payload: &[u8]) -> (out: Vec<u8>)
    ensures
        out@ == spec_kiss_encode_frame(payload@),
        out@.len() >= 3,
        out@.len() <= 3 + 2 * payload@.len(),
        out@[0] == KISS_FEND,
        out@[out@.len() - 1] == KISS_FEND,
        forall|k: int| 1 <= k < out@.len() - 1 ==> (#[trigger] out@[k]) != KISS_FEND,
{
    let mut out: Vec<u8> = Vec::new();
    out.push(KISS_FEND);
    out.push(KISS_CMD_DATA);

    let n = payload.len();
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == payload@.len(),
            out@ =~= seq![KISS_FEND, KISS_CMD_DATA] + spec_kiss_escape_seq(payload@.subrange(0, i as int)),
            out@.len() >= 2,
            out@.len() <= 2 + 2 * i,
            forall|k: int| 1 <= k < out@.len() ==> (#[trigger] out@[k]) != KISS_FEND,
        decreases n - i,
    {
        let byte = payload[i];
        let ghost prev_sub = payload@.subrange(0, i as int);
        let ghost next_sub = payload@.subrange(0, (i + 1) as int);
        if byte == KISS_FEND {
            out.push(KISS_FESC);
            out.push(KISS_TFEND);
        } else if byte == KISS_FESC {
            out.push(KISS_FESC);
            out.push(KISS_TFESC);
        } else {
            out.push(byte);
        }
        proof {
            assert(next_sub.subrange(0, next_sub.len() - 1) =~= prev_sub);
            assert(next_sub[next_sub.len() - 1] == byte);
            assert(spec_kiss_escape_seq(next_sub) =~= spec_kiss_escape_seq(prev_sub) + spec_kiss_escape_byte(byte));
        }
        i = i + 1;
    }

    out.push(KISS_FEND);
    proof {
        assert(payload@.subrange(0, n as int) =~= payload@);
        assert(out@ =~= spec_kiss_encode_frame(payload@));
    }
    out
}

// ---------------------------------------------------------------------------
// KISS Chunk-Boundary & Bijection Proof Lemmas
// ---------------------------------------------------------------------------

proof fn lemma_kiss_step_bytes_single(st: SpecKissState, b: u8)
    ensures
        spec_kiss_step_bytes(st, seq![b]) == spec_kiss_step_byte(st, b),
{
    reveal_with_fuel(spec_kiss_step_bytes, 2);
    let s = seq![b];
    assert(s.len() == 1);
    assert(s[0] == b);
    assert(s.subrange(1, 1) =~= Seq::<u8>::empty());
    match spec_kiss_step_byte(st, b) {
        Err(_) => {},
        Ok((_st1, out1)) => {
            assert(out1 + Seq::<Seq<u8>>::empty() =~= out1);
        },
    }
}

proof fn lemma_flatten_single_chunk(c: Seq<u8>)
    ensures
        spec_flatten_chunks(seq![c]) == c,
{
    reveal_with_fuel(spec_flatten_chunks, 2);
    let cs = seq![c];
    assert(cs.subrange(1, 1) =~= Seq::<Seq<u8>>::empty());
    assert(c + Seq::<u8>::empty() =~= c);
}

/// Chunk-boundary invariance for binary concatenation: decoding `a + b` produces the
/// exact same state and concatenated frames as decoding `a` followed by `b`.
pub proof fn lemma_kiss_step_bytes_concat(
    st: SpecKissState,
    a: Seq<u8>,
    b: Seq<u8>,
)
    ensures
        spec_kiss_step_bytes(st, a + b) == match spec_kiss_step_bytes(st, a) {
            Err(e) => Err(e),
            Ok((st1, out1)) => match spec_kiss_step_bytes(st1, b) {
                Err(e) => Err(e),
                Ok((st2, out2)) => Ok((st2, out1 + out2)),
            },
        },
    decreases a.len(),
{
    if a.len() == 0 {
        assert(a + b =~= b);
        match spec_kiss_step_bytes(st, b) {
            Err(_) => {},
            Ok((_st2, out2)) => {
                assert(Seq::<Seq<u8>>::empty() + out2 =~= out2);
            },
        }
    } else {
        let a_tail = a.subrange(1, a.len() as int);
        assert((a + b)[0] == a[0]);
        assert((a + b).subrange(1, (a + b).len() as int) =~= a_tail + b);
        match spec_kiss_step_byte(st, a[0]) {
            Err(_) => {},
            Ok((st1, out1)) => {
                lemma_kiss_step_bytes_concat(st1, a_tail, b);
                match spec_kiss_step_bytes(st1, a_tail) {
                    Err(_) => {},
                    Ok((st2, out2)) => match spec_kiss_step_bytes(st2, b) {
                        Err(_) => {},
                        Ok((_st3, out3)) => {
                            assert(out1 + (out2 + out3) =~= (out1 + out2) + out3);
                        },
                    },
                }
            },
        }
    }
}

/// Chunk-boundary invariance across an arbitrary sequence of chunks `chunks`.
pub proof fn lemma_kiss_step_chunks_eq_flat(
    st: SpecKissState,
    chunks: Seq<Seq<u8>>,
)
    ensures
        spec_kiss_step_chunks(st, chunks) == spec_kiss_step_bytes(st, spec_flatten_chunks(chunks)),
    decreases chunks.len(),
{
    if chunks.len() == 0 {
        assert(spec_flatten_chunks(chunks) =~= Seq::<u8>::empty());
    } else {
        let rest = chunks.subrange(1, chunks.len() as int);
        lemma_kiss_step_bytes_concat(st, chunks[0], spec_flatten_chunks(rest));
        match spec_kiss_step_bytes(st, chunks[0]) {
            Err(_) => {},
            Ok((st1, _out1)) => {
                lemma_kiss_step_chunks_eq_flat(st1, rest);
            },
        }
    }
}

/// Single escaped byte inverts back to pushing the exact original byte `b`.
proof fn lemma_kiss_unescape_single_byte(st: SpecKissState, b: u8)
    requires
        st.in_frame,
        !st.escaped,
        st.buf.len() < (st.max_frame_bytes as int) + 1,
    ensures
        spec_kiss_step_bytes(st, spec_kiss_escape_byte(b)) == Ok((
            SpecKissState { buf: st.buf.push(b), ..st },
            Seq::<Seq<u8>>::empty(),
        )),
{
    if b == KISS_FEND {
        let s = seq![KISS_FESC, KISS_TFEND];
        assert(s[0] == KISS_FESC);
        assert(s.subrange(1, 2) =~= seq![KISS_TFEND]);
        let st1 = SpecKissState { escaped: true, ..st };
        lemma_kiss_step_bytes_single(st1, KISS_TFEND);
        assert(Seq::<Seq<u8>>::empty() + Seq::<Seq<u8>>::empty() =~= Seq::<Seq<u8>>::empty());
    } else if b == KISS_FESC {
        let s = seq![KISS_FESC, KISS_TFESC];
        assert(s[0] == KISS_FESC);
        assert(s.subrange(1, 2) =~= seq![KISS_TFESC]);
        let st1 = SpecKissState { escaped: true, ..st };
        lemma_kiss_step_bytes_single(st1, KISS_TFESC);
        assert(Seq::<Seq<u8>>::empty() + Seq::<Seq<u8>>::empty() =~= Seq::<Seq<u8>>::empty());
    } else {
        lemma_kiss_step_bytes_single(st, b);
    }
}

/// Inductive inversion: feeding `spec_kiss_escape_seq(payload)` appends `payload` verbatim.
proof fn lemma_kiss_unescape_seq(st: SpecKissState, payload: Seq<u8>)
    requires
        st.in_frame,
        !st.escaped,
        st.buf.len() + payload.len() <= (st.max_frame_bytes as int) + 1,
    ensures
        spec_kiss_step_bytes(st, spec_kiss_escape_seq(payload)) == Ok((
            SpecKissState { buf: st.buf + payload, ..st },
            Seq::<Seq<u8>>::empty(),
        )),
    decreases payload.len(),
{
    if payload.len() == 0 {
        assert(st.buf + payload =~= st.buf);
    } else {
        let prefix = payload.subrange(0, payload.len() - 1);
        let last = payload[payload.len() - 1];
        lemma_kiss_step_bytes_concat(
            st,
            spec_kiss_escape_seq(prefix),
            spec_kiss_escape_byte(last),
        );
        lemma_kiss_unescape_seq(st, prefix);
        let st_mid = SpecKissState { buf: st.buf + prefix, ..st };
        lemma_kiss_unescape_single_byte(st_mid, last);
        assert((st.buf + prefix).push(last) =~= st.buf + payload);
        assert(Seq::<Seq<u8>>::empty() + Seq::<Seq<u8>>::empty() =~= Seq::<Seq<u8>>::empty());
    }
}

/// Top-level KISS escape/unescape bijection lemma across arbitrary chunk boundaries.
pub proof fn verify_kiss_escape_unescape_bijection(
    payload: Seq<u8>,
    chunks: Seq<Seq<u8>>,
    max_frame_bytes: usize,
)
    requires
        1 <= payload.len() <= max_frame_bytes,
        max_frame_bytes <= MAX_KISS_FRAME_BYTES,
        spec_flatten_chunks(chunks) == spec_kiss_encode_frame(payload),
    ensures
        spec_kiss_step_chunks(spec_kiss_reset(max_frame_bytes), chunks) == Ok((
            SpecKissState {
                in_frame: true,
                escaped: false,
                buf: Seq::empty(),
                max_frame_bytes,
            },
            seq![payload],
        )),
{
    let st0 = spec_kiss_reset(max_frame_bytes);
    lemma_kiss_step_chunks_eq_flat(st0, chunks);

    let header = seq![KISS_FEND, KISS_CMD_DATA];
    let escaped = spec_kiss_escape_seq(payload);
    let trailer = seq![KISS_FEND];

    // Step 1: leading [FEND, CMD_DATA]
    lemma_kiss_step_bytes_concat(st0, header, escaped + trailer);
    assert(spec_kiss_encode_frame(payload) =~= header + (escaped + trailer));
    assert(header[0] == KISS_FEND);
    assert(header.subrange(1, 2) =~= seq![KISS_CMD_DATA]);
    let st_fend = SpecKissState {
        in_frame: true,
        escaped: false,
        buf: Seq::empty(),
        max_frame_bytes,
    };
    lemma_kiss_step_bytes_single(st_fend, KISS_CMD_DATA);
    let st_cmd = SpecKissState {
        in_frame: true,
        escaped: false,
        buf: seq![KISS_CMD_DATA],
        max_frame_bytes,
    };
    assert(Seq::<u8>::empty().push(KISS_CMD_DATA) =~= seq![KISS_CMD_DATA]);
    assert(Seq::<Seq<u8>>::empty() + Seq::<Seq<u8>>::empty() =~= Seq::<Seq<u8>>::empty());

    // Step 2: escaped(payload)
    lemma_kiss_step_bytes_concat(st_cmd, escaped, trailer);
    lemma_kiss_unescape_seq(st_cmd, payload);
    let st_body = SpecKissState {
        in_frame: true,
        escaped: false,
        buf: seq![KISS_CMD_DATA] + payload,
        max_frame_bytes,
    };

    // Step 3: trailing [FEND]
    lemma_kiss_step_bytes_single(st_body, KISS_FEND);
    assert(st_body.buf[0] == KISS_CMD_DATA);
    assert((KISS_CMD_DATA & 0x0Fu8) == KISS_CMD_DATA) by (bit_vector);
    assert(st_body.buf.len() == 1 + payload.len());
    assert(st_body.buf.subrange(1, st_body.buf.len() as int) =~= payload);
    assert(Seq::<Seq<u8>>::empty() + seq![payload] =~= seq![payload]);
}

/// Executable chunked KISS encode-then-decode roundtrip verifying exact recovery
/// across any chunk partition of `kiss_encode_frame(payload)`.
pub fn exec_kiss_chunked_roundtrip(
    payload: &[u8],
    chunk_size: usize,
) -> (decoded: Vec<u8>)
    requires
        1 <= payload@.len() <= MAX_KISS_FRAME_BYTES,
        chunk_size >= 1,
    ensures
        decoded@ == payload@,
{
    let encoded = kiss_encode_frame(payload);
    let mut decoder = KissStreamDecoder::new();
    let mut all_frames: Vec<Vec<u8>> = Vec::new();
    let total = encoded.len();
    let mut pos: usize = 0;

    while pos < total
        invariant
            0 <= pos <= total,
            total == encoded@.len(),
            encoded@ == spec_kiss_encode_frame(payload@),
            1 <= payload@.len() <= MAX_KISS_FRAME_BYTES,
            chunk_size >= 1,
            decoder.wf(),
            decoder.max_frame_bytes == MAX_KISS_FRAME_BYTES,
            match spec_kiss_step_bytes(
                spec_kiss_reset(MAX_KISS_FRAME_BYTES),
                encoded@.subrange(0, pos as int),
            ) {
                Err(_) => false,
                Ok((st_cur, frames_cur)) => {
                    decoder.view_spec() == st_cur
                        && all_frames@.map(|_j: int, v: Vec<u8>| v@) == frames_cur
                },
            },
        decreases total - pos,
    {
        let rem = total - pos;
        let step = if rem < chunk_size { rem } else { chunk_size };
        let mut chunk: Vec<u8> = Vec::new();
        let mut j: usize = 0;
        while j < step
            invariant
                0 <= j <= step,
                pos + step <= total,
                total == encoded@.len(),
                chunk@ =~= encoded@.subrange(pos as int, (pos + j) as int),
            decreases step - j,
        {
            chunk.push(encoded[pos + j]);
            j = j + 1;
        }

        let ghost prefix = encoded@.subrange(0, pos as int);
        let ghost next_prefix = encoded@.subrange(0, (pos + step) as int);
        let ghost suffix = encoded@.subrange((pos + step) as int, total as int);
        let ghost frames_before = all_frames@.map(|_k: int, v: Vec<u8>| v@);

        proof {
            lemma_flatten_single_chunk(encoded@);
            verify_kiss_escape_unescape_bijection(
                payload@,
                seq![encoded@],
                MAX_KISS_FRAME_BYTES,
            );
            lemma_kiss_step_chunks_eq_flat(spec_kiss_reset(MAX_KISS_FRAME_BYTES), seq![encoded@]);
            assert(encoded@ =~= next_prefix + suffix);
            assert(next_prefix =~= prefix + chunk@);
            lemma_kiss_step_bytes_concat(
                spec_kiss_reset(MAX_KISS_FRAME_BYTES),
                next_prefix,
                suffix,
            );
            lemma_kiss_step_bytes_concat(
                spec_kiss_reset(MAX_KISS_FRAME_BYTES),
                prefix,
                chunk@,
            );
        }

        let res = decoder.push_bytes(chunk.as_slice());
        assert(res.is_ok());
        let emitted = res.unwrap();
        let elen = emitted.len();
        let mut k: usize = 0;
        while k < elen
            invariant
                0 <= k <= elen,
                elen == emitted@.len(),
                all_frames@.map(|_m: int, v: Vec<u8>| v@)
                    =~= frames_before + emitted@.subrange(0, k as int).map(|_m: int, v: Vec<u8>| v@),
            decreases elen - k,
        {
            let ghost prev_all = all_frames@.map(|_m: int, v: Vec<u8>| v@);
            let copy_f = clone_vec_u8(&emitted[k]);
            all_frames.push(copy_f);
            proof {
                assert(emitted@.subrange(0, (k + 1) as int) =~= emitted@.subrange(0, k as int).push(emitted@[k as int]));
                assert(all_frames@.map(|_m: int, v: Vec<u8>| v@) =~= prev_all.push(emitted@[k as int]@));
                assert(
                    frames_before + emitted@.subrange(0, (k + 1) as int).map(|_m: int, v: Vec<u8>| v@)
                        =~= prev_all.push(emitted@[k as int]@)
                );
            }
            k = k + 1;
        }
        proof {
            assert(emitted@.subrange(0, elen as int) =~= emitted@);
        }
        pos = pos + step;
    }

    proof {
        assert(encoded@.subrange(0, total as int) =~= encoded@);
        lemma_flatten_single_chunk(encoded@);
        verify_kiss_escape_unescape_bijection(
            payload@,
            seq![encoded@],
            MAX_KISS_FRAME_BYTES,
        );
        lemma_kiss_step_chunks_eq_flat(spec_kiss_reset(MAX_KISS_FRAME_BYTES), seq![encoded@]);
        let mapped = all_frames@.map(|_j: int, v: Vec<u8>| v@);
        assert(mapped == seq![payload@]);
        assert(mapped.len() == 1);
        assert(all_frames@.len() == 1);
        assert(mapped[0] == all_frames@[0]@);
        assert(all_frames@[0]@ == payload@);
    }

    clone_vec_u8(&all_frames[0])
}

// ===========================================================================
// 2. Bounded ReassemblyTable & DedupeRing (`crates/mesh-radio/src/reassembly.rs`)
// ===========================================================================

pub const MAX_INFLIGHT_MESSAGES: usize = 64;
pub const DEDUPE_RING_CAPACITY: usize = 256;
pub const MAX_RADIO_FRAGMENTS: usize = 8;
pub const MAX_RADIO_MESSAGE_BYTES: usize = 1280;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioReassemblyError {
    InvalidFragmentHeader,
    ConflictingFragTotal,
    ConflictingPayload,
    ConflictingSize,
    MessageTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioFragment {
    pub kind: u8,
    pub msg_id: u16,
    pub frag_idx: u8,
    pub frag_total: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledMessage {
    pub kind: u8,
    pub msg_id: u16,
    pub payload: Vec<u8>,
    pub fragment_count: u8,
}

/// Deterministic key `(kind, msg_id, payload_digest64)` tracked in [`DedupeRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DedupeKey {
    pub kind: u8,
    pub msg_id: u16,
    pub digest64: u64,
}

pub open spec fn spec_dedupe_contains(s: Seq<DedupeKey>, key: DedupeKey) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]) == key
}

pub open spec fn spec_dedupe_distinct(s: Seq<DedupeKey>) -> bool {
    forall|i: int, j: int|
        0 <= i < s.len() && 0 <= j < s.len() && i != j ==> (#[trigger] s[i]) != (#[trigger] s[j])
}

/// Bounded FIFO deduplication ring mirroring `mesh_radio::reassembly::DedupeRing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupeRing {
    pub capacity: usize,
    pub order: Vec<DedupeKey>,
}

impl DedupeRing {
    pub open spec fn wf(&self) -> bool {
        self.order@.len() <= self.capacity && spec_dedupe_distinct(self.order@)
    }

    pub fn new(capacity: usize) -> (r: Self)
        ensures
            r.wf(),
            r.capacity == capacity,
            r.order@.len() == 0,
    {
        DedupeRing {
            capacity,
            order: Vec::new(),
        }
    }

    pub fn len(&self) -> (n: usize)
        ensures
            n == self.order@.len(),
    {
        self.order.len()
    }

    pub fn contains(&self, key: DedupeKey) -> (found: bool)
        ensures
            found == spec_dedupe_contains(self.order@, key),
    {
        let n = self.order.len();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == self.order@.len(),
                forall|j: int| 0 <= j < i ==> (#[trigger] self.order@[j]) != key,
            decreases n - i,
        {
            if self.order[i].kind == key.kind
                && self.order[i].msg_id == key.msg_id
                && self.order[i].digest64 == key.digest64
            {
                assert(self.order@[i as int] == key);
                return true;
            }
            i = i + 1;
        }
        false
    }

    /// Record `key`, returning `true` if newly inserted or `false` if already present.
    pub fn insert(&mut self, key: DedupeKey) -> (inserted: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).capacity == old(self).capacity,
            final(self).order@.len() <= final(self).capacity,
            old(self).capacity == 0 ==> inserted && final(self).order@ == old(self).order@,
            old(self).capacity > 0 && spec_dedupe_contains(old(self).order@, key) ==> (
                !inserted && final(self).order@ == old(self).order@
            ),
            old(self).capacity > 0 && !spec_dedupe_contains(old(self).order@, key) ==> (
                inserted && spec_dedupe_contains(final(self).order@, key)
            ),
    {
        if self.capacity == 0 {
            return true;
        }
        if self.contains(key) {
            return false;
        }
        if self.order.len() >= self.capacity {
            let _evicted = self.order.remove(0);
            proof {
                assert(forall|i: int, j: int|
                    0 <= i < self.order@.len() && 0 <= j < self.order@.len() && i != j
                        ==> self.order@[i] == old(self).order@[i + 1]
                            && self.order@[j] == old(self).order@[j + 1]
                            && (#[trigger] self.order@[i]) != (#[trigger] self.order@[j]));
                assert(!spec_dedupe_contains(self.order@, key));
            }
        }
        self.order.push(key);
        proof {
            let last = (self.order@.len() - 1) as int;
            assert(self.order@[last] == key);
        }
        true
    }
}

/// Stored fragment slot inside an [`InflightEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFragment {
    pub frag_idx: u8,
    pub payload: Vec<u8>,
}

/// Incomplete multi-fragment message held in [`ReassemblyTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InflightEntry {
    pub kind: u8,
    pub msg_id: u16,
    pub frag_total: u8,
    pub non_final_len: Option<usize>,
    pub fragments: Vec<StoredFragment>,
    pub last_touch_seq: u64,
}

impl InflightEntry {
    pub open spec fn wf(&self) -> bool {
        2 <= self.frag_total
            && (self.frag_total as usize) <= MAX_RADIO_FRAGMENTS
            && self.fragments@.len() <= (self.frag_total as int)
            && (forall|i: int|
                0 <= i < self.fragments@.len()
                    ==> (#[trigger] self.fragments@[i]).frag_idx < self.frag_total
                        && self.fragments@[i].payload@.len() > 0)
            && (forall|i: int, j: int|
                0 <= i < self.fragments@.len() && 0 <= j < self.fragments@.len() && i != j
                    ==> (#[trigger] self.fragments@[i]).frag_idx
                        != (#[trigger] self.fragments@[j]).frag_idx)
    }

    pub open spec fn has_frag_idx(&self, idx: u8) -> bool {
        exists|i: int| 0 <= i < self.fragments@.len() && (#[trigger] self.fragments@[i]).frag_idx == idx
    }

    pub open spec fn frag_payload_at(&self, idx: u8) -> Seq<u8> {
        let pos = choose|i: int| 0 <= i < self.fragments@.len() && (#[trigger] self.fragments@[i]).frag_idx == idx;
        self.fragments@[pos].payload@
    }
}

/// Deterministic 64-bit payload digest mirroring the `blake3_prefix64` key slot in `DedupeRing`.
pub fn payload_fingerprint64(payload: &[u8]) -> (h: u64) {
    let mut acc: u64 = 0xcbf29ce484222325u64;
    let n = payload.len();
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == payload@.len(),
        decreases n - i,
    {
        acc = (acc ^ (payload[i] as u64)).wrapping_mul(0x100000001b3u64);
        i = i + 1;
    }
    acc
}

fn vec_u8_eq(a: &Vec<u8>, b: &Vec<u8>) -> (eq: bool)
    ensures
        eq == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let n = a.len();
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == a@.len(),
            n == b@.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases n - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i = i + 1;
    }
    proof {
        assert(a@ =~= b@);
    }
    true
}

fn clone_vec_u8(src: &Vec<u8>) -> (dst: Vec<u8>)
    ensures
        dst@ == src@,
{
    let mut dst: Vec<u8> = Vec::new();
    let n = src.len();
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == src@.len(),
            dst@ =~= src@.subrange(0, i as int),
        decreases n - i,
    {
        dst.push(src[i]);
        i = i + 1;
    }
    proof {
        assert(src@.subrange(0, n as int) =~= src@);
    }
    dst
}

/// Bounded deterministic packet-radio fragment reassembly table mirroring
/// `crates/mesh-radio/src/reassembly.rs::ReassemblyTable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassemblyTable {
    pub max_inflight: usize,
    pub inflight: Vec<InflightEntry>,
    pub clock_seq: u64,
    pub dedupe: DedupeRing,
    pub deduped_count: u64,
}

impl ReassemblyTable {
    pub open spec fn wf(&self) -> bool {
        self.max_inflight >= 1
            && self.inflight@.len() <= self.max_inflight
            && self.dedupe.wf()
            && (forall|i: int| 0 <= i < self.inflight@.len() ==> (#[trigger] self.inflight@[i]).wf())
            && (forall|i: int, j: int|
                0 <= i < self.inflight@.len() && 0 <= j < self.inflight@.len() && i != j
                    ==> ((#[trigger] self.inflight@[i]).kind != (#[trigger] self.inflight@[j]).kind
                        || self.inflight@[i].msg_id != self.inflight@[j].msg_id))
    }

    pub open spec fn has_inflight_key(&self, kind: u8, msg_id: u16) -> bool {
        exists|i: int|
            0 <= i < self.inflight@.len()
                && (#[trigger] self.inflight@[i]).kind == kind
                && self.inflight@[i].msg_id == msg_id
    }

    pub open spec fn inflight_index(&self, kind: u8, msg_id: u16) -> int {
        choose|i: int|
            0 <= i < self.inflight@.len()
                && (#[trigger] self.inflight@[i]).kind == kind
                && self.inflight@[i].msg_id == msg_id
    }

    pub fn new() -> (t: Self)
        ensures
            t.wf(),
            t.max_inflight == MAX_INFLIGHT_MESSAGES,
            t.inflight@.len() == 0,
            t.dedupe.capacity == DEDUPE_RING_CAPACITY,
    {
        Self::with_limits(MAX_INFLIGHT_MESSAGES, DEDUPE_RING_CAPACITY)
    }

    pub fn with_limits(max_inflight: usize, dedupe_capacity: usize) -> (t: Self)
        ensures
            t.wf(),
            t.max_inflight == (if max_inflight >= 1 { max_inflight } else { 1 }),
            t.inflight@.len() == 0,
            t.dedupe.capacity == dedupe_capacity,
    {
        let cap = if max_inflight >= 1 { max_inflight } else { 1 };
        ReassemblyTable {
            max_inflight: cap,
            inflight: Vec::new(),
            clock_seq: 0,
            dedupe: DedupeRing::new(dedupe_capacity),
            deduped_count: 0,
        }
    }

    pub fn inflight_len(&self) -> (n: usize)
        ensures
            n == self.inflight@.len(),
    {
        self.inflight.len()
    }

    pub fn dedupe_len(&self) -> (n: usize)
        ensures
            n == self.dedupe.order@.len(),
    {
        self.dedupe.len()
    }

    fn find_inflight(&self, kind: u8, msg_id: u16) -> (pos: Option<usize>)
        requires
            self.wf(),
        ensures
            match pos {
                None => !self.has_inflight_key(kind, msg_id),
                Some(idx) => {
                    idx < self.inflight@.len()
                        && self.inflight@[idx as int].kind == kind
                        && self.inflight@[idx as int].msg_id == msg_id
                        && self.has_inflight_key(kind, msg_id)
                        && idx as int == self.inflight_index(kind, msg_id)
                },
            },
    {
        let n = self.inflight.len();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == self.inflight@.len(),
                self.wf(),
                forall|j: int|
                    0 <= j < i
                        ==> ((#[trigger] self.inflight@[j]).kind != kind
                            || self.inflight@[j].msg_id != msg_id),
            decreases n - i,
        {
            if self.inflight[i].kind == kind && self.inflight[i].msg_id == msg_id {
                proof {
                    assert(self.has_inflight_key(kind, msg_id));
                    let c = self.inflight_index(kind, msg_id);
                    if c != i as int {
                        assert(self.inflight@[c].kind == kind && self.inflight@[c].msg_id == msg_id);
                        assert(false);
                    }
                }
                return Some(i);
            }
            i = i + 1;
        }
        None
    }

    fn evict_oldest_inflight(&mut self)
        requires
            old(self).wf(),
            old(self).inflight@.len() > 0,
        ensures
            final(self).wf(),
            final(self).max_inflight == old(self).max_inflight,
            final(self).inflight@.len() == old(self).inflight@.len() - 1,
            final(self).dedupe == old(self).dedupe,
            forall|k: u8, m: u16|
                final(self).has_inflight_key(k, m) ==> old(self).has_inflight_key(k, m),
    {
        let n = self.inflight.len();
        let mut min_idx: usize = 0;
        let mut min_seq: u64 = self.inflight[0].last_touch_seq;
        let mut i: usize = 1;
        while i < n
            invariant
                1 <= i <= n,
                n == self.inflight@.len(),
                min_idx < i,
                min_seq == self.inflight@[min_idx as int].last_touch_seq,
            decreases n - i,
        {
            if self.inflight[i].last_touch_seq < min_seq {
                min_seq = self.inflight[i].last_touch_seq;
                min_idx = i;
            }
            i = i + 1;
        }
        let _removed = self.inflight.remove(min_idx);
        proof {
            assert forall|a: int| 0 <= a < self.inflight@.len() implies (#[trigger] self.inflight@[a]).wf() by {
                if a < min_idx as int {
                    assert(self.inflight@[a] == old(self).inflight@[a]);
                } else {
                    assert(self.inflight@[a] == old(self).inflight@[a + 1]);
                }
            };
            assert forall|a: int, b: int|
                0 <= a < self.inflight@.len() && 0 <= b < self.inflight@.len() && a != b
                implies ((#[trigger] self.inflight@[a]).kind != (#[trigger] self.inflight@[b]).kind
                    || self.inflight@[a].msg_id != self.inflight@[b].msg_id)
            by {
                let oa = if a < min_idx as int { a } else { a + 1 };
                let ob = if b < min_idx as int { b } else { b + 1 };
                assert(oa != ob);
                assert(self.inflight@[a] == old(self).inflight@[oa]);
                assert(self.inflight@[b] == old(self).inflight@[ob]);
            };
            assert forall|k: u8, m: u16| self.has_inflight_key(k, m) implies old(self).has_inflight_key(k, m) by {
                let idx = choose|j: int|
                    0 <= j < self.inflight@.len()
                        && (#[trigger] self.inflight@[j]).kind == k
                        && self.inflight@[j].msg_id == m;
                let oidx = if idx < min_idx as int { idx } else { idx + 1 };
                assert(old(self).inflight@[oidx] == self.inflight@[idx]);
            };
        }
    }

    fn find_stored_frag(frags: &Vec<StoredFragment>, frag_idx: u8) -> (pos: Option<usize>)
        requires
            forall|i: int, j: int|
                0 <= i < frags@.len() && 0 <= j < frags@.len() && i != j
                    ==> (#[trigger] frags@[i]).frag_idx != (#[trigger] frags@[j]).frag_idx,
        ensures
            match pos {
                None => forall|i: int| 0 <= i < frags@.len() ==> (#[trigger] frags@[i]).frag_idx != frag_idx,
                Some(idx) => {
                    idx < frags@.len()
                        && frags@[idx as int].frag_idx == frag_idx
                },
            },
    {
        let n = frags.len();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == frags@.len(),
                forall|j: int| 0 <= j < i ==> (#[trigger] frags@[j]).frag_idx != frag_idx,
            decreases n - i,
        {
            if frags[i].frag_idx == frag_idx {
                return Some(i);
            }
            i = i + 1;
        }
        None
    }

    fn ensure_inflight_entry(
        &mut self,
        kind: u8,
        msg_id: u16,
        frag_total: u8,
        touch: u64,
    ) -> (entry_idx: usize)
        requires
            old(self).wf(),
            2 <= frag_total,
            (frag_total as usize) <= MAX_RADIO_FRAGMENTS,
        ensures
            final(self).wf(),
            final(self).max_inflight == old(self).max_inflight,
            final(self).dedupe == old(self).dedupe,
            entry_idx < final(self).inflight@.len(),
            final(self).inflight@[entry_idx as int].kind == kind,
            final(self).inflight@[entry_idx as int].msg_id == msg_id,
            old(self).has_inflight_key(kind, msg_id) ==> (
                final(self).inflight@ == old(self).inflight@
                    && entry_idx as int == old(self).inflight_index(kind, msg_id)
            ),
    {
        match self.find_inflight(kind, msg_id) {
            Some(idx) => idx,
            None => {
                if self.inflight.len() >= self.max_inflight {
                    self.evict_oldest_inflight();
                }
                let new_entry = InflightEntry {
                    kind,
                    msg_id,
                    frag_total,
                    non_final_len: None,
                    fragments: Vec::new(),
                    last_touch_seq: touch,
                };
                let idx = self.inflight.len();
                self.inflight.push(new_entry);
                proof {
                    assert(self.inflight@[idx as int].wf());
                    assert forall|a: int, b: int|
                        0 <= a < self.inflight@.len() && 0 <= b < self.inflight@.len() && a != b
                        implies ((#[trigger] self.inflight@[a]).kind != (#[trigger] self.inflight@[b]).kind
                            || self.inflight@[a].msg_id != self.inflight@[b].msg_id)
                    by {
                        if a == idx as int {
                            assert(self.inflight@[b].kind != kind || self.inflight@[b].msg_id != msg_id);
                        } else if b == idx as int {
                            assert(self.inflight@[a].kind != kind || self.inflight@[a].msg_id != msg_id);
                        }
                    };
                }
                idx
            },
        }
    }

    fn touch_entry(&mut self, entry_idx: usize, touch: u64)
        requires
            old(self).wf(),
            entry_idx < old(self).inflight@.len(),
        ensures
            final(self).wf(),
            final(self).max_inflight == old(self).max_inflight,
            final(self).dedupe == old(self).dedupe,
            final(self).inflight@.len() == old(self).inflight@.len(),
    {
        let mut e = self.inflight.remove(entry_idx);
        e.last_touch_seq = touch;
        self.inflight.insert(entry_idx, e);
        proof {
            assert(self.inflight@.len() == old(self).inflight@.len());
            assert forall|a: int| 0 <= a < self.inflight@.len() implies (#[trigger] self.inflight@[a]).wf() by {
                if a != entry_idx as int {
                    assert(self.inflight@[a] == old(self).inflight@[a]);
                }
            };
            assert forall|a: int, b: int|
                0 <= a < self.inflight@.len() && 0 <= b < self.inflight@.len() && a != b
                implies ((#[trigger] self.inflight@[a]).kind != (#[trigger] self.inflight@[b]).kind
                    || self.inflight@[a].msg_id != self.inflight@[b].msg_id)
            by {
                assert(self.inflight@[a].kind == old(self).inflight@[a].kind);
                assert(self.inflight@[a].msg_id == old(self).inflight@[a].msg_id);
                assert(self.inflight@[b].kind == old(self).inflight@[b].kind);
                assert(self.inflight@[b].msg_id == old(self).inflight@[b].msg_id);
            };
        }
    }

    fn insert_fragment_or_complete(
        &mut self,
        entry_idx: usize,
        frag: RadioFragment,
        new_non_final_len: Option<usize>,
        touch: u64,
    ) -> (completed_entry: Option<InflightEntry>)
        requires
            old(self).wf(),
            entry_idx < old(self).inflight@.len(),
            frag.frag_idx < old(self).inflight@[entry_idx as int].frag_total,
            frag.payload@.len() > 0,
            forall|i: int|
                0 <= i < old(self).inflight@[entry_idx as int].fragments@.len()
                    ==> (#[trigger] old(self).inflight@[entry_idx as int].fragments@[i]).frag_idx != frag.frag_idx,
        ensures
            final(self).wf(),
            final(self).max_inflight == old(self).max_inflight,
            final(self).dedupe == old(self).dedupe,
            match completed_entry {
                None => true,
                Some(e) => e.wf(),
            },
    {
        let ghost inflight_before_remove = self.inflight@;
        let mut entry = self.inflight.remove(entry_idx);
        proof {
            assert(entry.wf());
            lemma_distinct_missing_lt_bound(entry.fragments@, entry.frag_total, frag.frag_idx);
        }
        entry.non_final_len = new_non_final_len;
        entry.last_touch_seq = touch;
        entry.fragments.push(StoredFragment {
            frag_idx: frag.frag_idx,
            payload: frag.payload,
        });
        proof {
            assert(entry.wf());
        }

        if entry.fragments.len() < (entry.frag_total as usize) {
            self.inflight.insert(entry_idx, entry);
            proof {
                assert(self.inflight@.len() == inflight_before_remove.len());
                assert forall|a: int| 0 <= a < self.inflight@.len() implies (#[trigger] self.inflight@[a]).wf() by {
                    if a != entry_idx as int {
                        assert(self.inflight@[a] == inflight_before_remove[a]);
                    }
                };
                assert forall|a: int, b: int|
                    0 <= a < self.inflight@.len() && 0 <= b < self.inflight@.len() && a != b
                    implies ((#[trigger] self.inflight@[a]).kind != (#[trigger] self.inflight@[b]).kind
                        || self.inflight@[a].msg_id != self.inflight@[b].msg_id)
                by {
                    assert(self.inflight@[a].kind == inflight_before_remove[a].kind);
                    assert(self.inflight@[a].msg_id == inflight_before_remove[a].msg_id);
                    assert(self.inflight@[b].kind == inflight_before_remove[b].kind);
                    assert(self.inflight@[b].msg_id == inflight_before_remove[b].msg_id);
                };
            }
            None
        } else {
            proof {
                assert forall|a: int| 0 <= a < self.inflight@.len() implies (#[trigger] self.inflight@[a]).wf() by {
                    if a < entry_idx as int {
                        assert(self.inflight@[a] == inflight_before_remove[a]);
                    } else {
                        assert(self.inflight@[a] == inflight_before_remove[a + 1]);
                    }
                };
                assert forall|a: int, b: int|
                    0 <= a < self.inflight@.len() && 0 <= b < self.inflight@.len() && a != b
                    implies ((#[trigger] self.inflight@[a]).kind != (#[trigger] self.inflight@[b]).kind
                        || self.inflight@[a].msg_id != self.inflight@[b].msg_id)
                by {
                    let oa = if a < entry_idx as int { a } else { a + 1 };
                    let ob = if b < entry_idx as int { b } else { b + 1 };
                    assert(oa != ob);
                    assert(self.inflight@[a] == inflight_before_remove[oa]);
                    assert(self.inflight@[b] == inflight_before_remove[ob]);
                };
            }
            Some(entry)
        }
    }

    /// Ingest a verified [`RadioFragment`], preserving `inflight.len() <= max_inflight`
    /// and failing closed on conflicting `frag_total`, duplicate `frag_idx` payload mismatch,
    /// or non-final/final size inconsistencies.
    pub fn push_fragment(
        &mut self,
        frag: RadioFragment,
    ) -> (res: Result<Option<ReassembledMessage>, RadioReassemblyError>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).max_inflight == old(self).max_inflight,
            final(self).inflight@.len() <= final(self).max_inflight,
            final(self).dedupe.order@.len() <= final(self).dedupe.capacity,
            // Invalid header always fails closed
            (frag.frag_total == 0
                || (frag.frag_total as usize) > MAX_RADIO_FRAGMENTS
                || frag.frag_idx >= frag.frag_total
                || frag.payload@.len() == 0) ==> res == Err(RadioReassemblyError::InvalidFragmentHeader),
            // Conflicting frag_total against an existing inflight entry always fails closed
            (frag.frag_total >= 2
                && (frag.frag_total as usize) <= MAX_RADIO_FRAGMENTS
                && frag.frag_idx < frag.frag_total
                && frag.payload@.len() > 0
                && old(self).has_inflight_key(frag.kind, frag.msg_id)
                && old(self).inflight@[old(self).inflight_index(frag.kind, frag.msg_id)].frag_total != frag.frag_total)
                ==> res == Err(RadioReassemblyError::ConflictingFragTotal),
            // Conflicting payload for an existing (kind, msg_id, frag_idx) always fails closed
            (frag.frag_total >= 2
                && (frag.frag_total as usize) <= MAX_RADIO_FRAGMENTS
                && frag.frag_idx < frag.frag_total
                && frag.payload@.len() > 0
                && old(self).has_inflight_key(frag.kind, frag.msg_id)
                && old(self).inflight@[old(self).inflight_index(frag.kind, frag.msg_id)].frag_total == frag.frag_total
                && old(self).inflight@[old(self).inflight_index(frag.kind, frag.msg_id)].has_frag_idx(frag.frag_idx)
                && old(self).inflight@[old(self).inflight_index(frag.kind, frag.msg_id)].frag_payload_at(frag.frag_idx) != frag.payload@)
                ==> res == Err(RadioReassemblyError::ConflictingPayload),
    {
        if frag.frag_total == 0
            || (frag.frag_total as usize) > MAX_RADIO_FRAGMENTS
            || frag.frag_idx >= frag.frag_total
            || frag.payload.len() == 0
        {
            return Err(RadioReassemblyError::InvalidFragmentHeader);
        }

        // Single-fragment fast path bypasses inflight table.
        if frag.frag_total == 1 {
            if frag.payload.len() > MAX_RADIO_MESSAGE_BYTES {
                return Err(RadioReassemblyError::MessageTooLarge);
            }
            let digest64 = payload_fingerprint64(frag.payload.as_slice());
            let key = DedupeKey {
                kind: frag.kind,
                msg_id: frag.msg_id,
                digest64,
            };
            if !self.dedupe.insert(key) {
                if self.deduped_count < u64::MAX {
                    self.deduped_count = self.deduped_count + 1;
                }
                return Ok(None);
            }
            return Ok(Some(ReassembledMessage {
                kind: frag.kind,
                msg_id: frag.msg_id,
                payload: frag.payload,
                fragment_count: 1,
            }));
        }

        if self.clock_seq < u64::MAX {
            self.clock_seq = self.clock_seq + 1;
        }
        let touch = self.clock_seq;

        let entry_idx = self.ensure_inflight_entry(frag.kind, frag.msg_id, frag.frag_total, touch);

        // Check frag_total conflict.
        if self.inflight[entry_idx].frag_total != frag.frag_total {
            return Err(RadioReassemblyError::ConflictingFragTotal);
        }

        // Check duplicate frag_idx (idempotent if identical bytes, conflict otherwise).
        let existing_pos = Self::find_stored_frag(&self.inflight[entry_idx].fragments, frag.frag_idx);
        if let Some(fpos) = existing_pos {
            let same = vec_u8_eq(&self.inflight[entry_idx].fragments[fpos].payload, &frag.payload);
            if same {
                self.touch_entry(entry_idx, touch);
                return Ok(None);
            } else {
                proof {
                    let e = self.inflight@[entry_idx as int];
                    assert(e.has_frag_idx(frag.frag_idx));
                    let c = choose|i: int| 0 <= i < e.fragments@.len() && (#[trigger] e.fragments@[i]).frag_idx == frag.frag_idx;
                    if c != fpos as int {
                        assert(e.fragments@[c].frag_idx == e.fragments@[fpos as int].frag_idx);
                        assert(false);
                    }
                    assert(e.frag_payload_at(frag.frag_idx) == e.fragments@[fpos as int].payload@);
                }
                return Err(RadioReassemblyError::ConflictingPayload);
            }
        }

        // Check non-final vs final fragment size consistency.
        let is_final = frag.frag_idx + 1 == frag.frag_total;
        let cur_non_final_len = self.inflight[entry_idx].non_final_len;
        let mut new_non_final_len = cur_non_final_len;
        if !is_final {
            match cur_non_final_len {
                Some(expected_len) => {
                    if frag.payload.len() != expected_len {
                        return Err(RadioReassemblyError::ConflictingSize);
                    }
                },
                None => {
                    let last_idx = self.inflight[entry_idx].frag_total - 1;
                    if let Some(lpos) = Self::find_stored_frag(&self.inflight[entry_idx].fragments, last_idx) {
                        if self.inflight[entry_idx].fragments[lpos].payload.len() > frag.payload.len() {
                            return Err(RadioReassemblyError::ConflictingSize);
                        }
                    }
                    new_non_final_len = Some(frag.payload.len());
                },
            }
        } else if let Some(expected_len) = cur_non_final_len {
            if frag.payload.len() > expected_len {
                return Err(RadioReassemblyError::ConflictingSize);
            }
        }

        let Some(entry) = self.insert_fragment_or_complete(entry_idx, frag, new_non_final_len, touch) else {
            return Ok(None);
        };

        let assembled = Self::assemble_completed_entry(&entry)?;
        let digest64 = payload_fingerprint64(assembled.as_slice());
        let dedupe_key = DedupeKey {
            kind: entry.kind,
            msg_id: entry.msg_id,
            digest64,
        };
        if !self.dedupe.insert(dedupe_key) {
            if self.deduped_count < u64::MAX {
                self.deduped_count = self.deduped_count + 1;
            }
            return Ok(None);
        }

        Ok(Some(ReassembledMessage {
            kind: entry.kind,
            msg_id: entry.msg_id,
            payload: assembled,
            fragment_count: entry.frag_total,
        }))
    }

    fn assemble_completed_entry(entry: &InflightEntry) -> (res: Result<Vec<u8>, RadioReassemblyError>)
        requires
            entry.wf(),
    {
        let mut total_len: usize = 0;
        let flen = entry.fragments.len();
        let mut i: usize = 0;
        while i < flen
            invariant
                0 <= i <= flen,
                flen == entry.fragments@.len(),
                total_len <= MAX_RADIO_MESSAGE_BYTES,
            decreases flen - i,
        {
            let chunk_len = entry.fragments[i].payload.len();
            if chunk_len > MAX_RADIO_MESSAGE_BYTES - total_len {
                return Err(RadioReassemblyError::MessageTooLarge);
            }
            total_len = total_len + chunk_len;
            i = i + 1;
        }

        let mut assembled: Vec<u8> = Vec::new();
        let mut idx_u8: u8 = 0;
        while idx_u8 < entry.frag_total
            invariant
                0 <= idx_u8 <= entry.frag_total,
                entry.wf(),
            decreases entry.frag_total - idx_u8,
        {
            if let Some(pos) = Self::find_stored_frag(&entry.fragments, idx_u8) {
                let chunk = clone_vec_u8(&entry.fragments[pos].payload);
                let clen = chunk.len();
                let mut k: usize = 0;
                while k < clen
                    invariant
                        0 <= k <= clen,
                        clen == chunk@.len(),
                    decreases clen - k,
                {
                    assembled.push(chunk[k]);
                    k = k + 1;
                }
            }
            idx_u8 = idx_u8 + 1;
        }
        Ok(assembled)
    }
}

pub open spec fn spec_frag_idx_set(frags: Seq<StoredFragment>) -> Set<u8>
    decreases frags.len(),
{
    if frags.len() == 0 {
        Set::<u8>::empty()
    } else {
        spec_frag_idx_set(frags.subrange(0, frags.len() - 1)).insert(frags[frags.len() - 1].frag_idx)
    }
}

pub open spec fn spec_lt_bound_set(bound: u8) -> Set<u8>
    decreases bound,
{
    if bound == 0 {
        Set::<u8>::empty()
    } else {
        let prev = (bound - 1) as u8;
        spec_lt_bound_set(prev).insert(prev)
    }
}

proof fn lemma_frag_idx_set_mem(frags: Seq<StoredFragment>, v: u8)
    ensures
        spec_frag_idx_set(frags).contains(v)
            <==> (exists|i: int| 0 <= i < frags.len() && (#[trigger] frags[i]).frag_idx == v),
    decreases frags.len(),
{
    if frags.len() > 0 {
        let prefix = frags.subrange(0, frags.len() - 1);
        lemma_frag_idx_set_mem(prefix, v);
        if exists|i: int| 0 <= i < frags.len() && (#[trigger] frags[i]).frag_idx == v {
            let idx = choose|i: int| 0 <= i < frags.len() && (#[trigger] frags[i]).frag_idx == v;
            if idx < prefix.len() {
                assert(prefix[idx].frag_idx == v);
            } else {
                assert(idx == frags.len() - 1);
            }
        }
        if spec_frag_idx_set(frags).contains(v) {
            if v == frags[frags.len() - 1].frag_idx {
                assert(frags[frags.len() - 1].frag_idx == v);
            } else {
                let idx = choose|i: int| 0 <= i < prefix.len() && (#[trigger] prefix[i]).frag_idx == v;
                assert(frags[idx].frag_idx == v);
            }
        }
    }
}

proof fn lemma_lt_bound_set_mem(bound: u8, v: u8)
    ensures
        spec_lt_bound_set(bound).contains(v) <==> v < bound,
    decreases bound,
{
    if bound > 0 {
        lemma_lt_bound_set_mem((bound - 1) as u8, v);
    }
}

/// Pigeonhole helper: a sequence of distinct `u8` indices strictly below `bound` that omits
/// some `missing < bound` must have length strictly less than `bound`.
proof fn lemma_distinct_missing_lt_bound(
    frags: Seq<StoredFragment>,
    bound: u8,
    missing: u8,
)
    requires
        missing < bound,
        forall|i: int| 0 <= i < frags.len() ==> (#[trigger] frags[i]).frag_idx < bound,
        forall|i: int, j: int|
            0 <= i < frags.len() && 0 <= j < frags.len() && i != j
                ==> (#[trigger] frags[i]).frag_idx != (#[trigger] frags[j]).frag_idx,
        forall|i: int| 0 <= i < frags.len() ==> (#[trigger] frags[i]).frag_idx != missing,
    ensures
        frags.len() < bound as int,
{
    let s_frags = spec_frag_idx_set(frags);
    let s_all = spec_lt_bound_set(bound);
    lemma_seq_frag_idx_card(frags);
    lemma_lt_bound_card(bound);
    lemma_lt_bound_set_mem(bound, missing);
    assert(s_frags.subset_of(s_all.remove(missing))) by {
        assert forall|v: u8| #[trigger] s_frags.contains(v) implies s_all.remove(missing).contains(v) by {
            lemma_frag_idx_set_mem(frags, v);
            lemma_lt_bound_set_mem(bound, v);
            let idx = choose|i: int| 0 <= i < frags.len() && (#[trigger] frags[i]).frag_idx == v;
            assert(frags[idx].frag_idx < bound);
            assert(frags[idx].frag_idx != missing);
        };
    };
    assert(s_all.contains(missing));
    vstd::set_lib::lemma_len_subset(s_frags, s_all.remove(missing));
}

proof fn lemma_seq_frag_idx_card(frags: Seq<StoredFragment>)
    requires
        forall|i: int, j: int|
            0 <= i < frags.len() && 0 <= j < frags.len() && i != j
                ==> (#[trigger] frags[i]).frag_idx != (#[trigger] frags[j]).frag_idx,
    ensures
        spec_frag_idx_set(frags).len() == frags.len(),
    decreases frags.len(),
{
    if frags.len() > 0 {
        let prefix = frags.subrange(0, frags.len() - 1);
        let last = frags[frags.len() - 1].frag_idx;
        lemma_seq_frag_idx_card(prefix);
        lemma_frag_idx_set_mem(prefix, last);
        assert(!spec_frag_idx_set(prefix).contains(last)) by {
            if spec_frag_idx_set(prefix).contains(last) {
                let idx = choose|i: int| 0 <= i < prefix.len() && (#[trigger] prefix[i]).frag_idx == last;
                assert(frags[idx].frag_idx == frags[frags.len() - 1].frag_idx);
                assert(idx != frags.len() - 1);
            }
        };
    }
}

proof fn lemma_lt_bound_card(bound: u8)
    ensures
        spec_lt_bound_set(bound).len() == bound as nat,
    decreases bound,
{
    if bound > 0 {
        let prev = (bound - 1) as u8;
        lemma_lt_bound_card(prev);
        lemma_lt_bound_set_mem(prev, prev);
        assert(!spec_lt_bound_set(prev).contains(prev));
    }
}

/// Top-level theorem required by Blueprint 4A:
/// Proves `ReassemblyTable` preserves `inflight_len <= max_inflight` and `dedupe_len <= capacity`,
/// and rejects conflicting `frag_total` and conflicting `(frag_idx, payload)` metadata for the
/// same `(kind, msg_id)`.
pub fn verify_reassembly_and_dedupe_bounds(
    table: &mut ReassemblyTable,
    frag: RadioFragment,
) -> (res: Result<Option<ReassembledMessage>, RadioReassemblyError>)
    requires
        old(table).wf(),
        ensures
            final(table).wf(),
            final(table).inflight@.len() <= final(table).max_inflight,
            final(table).dedupe.order@.len() <= final(table).dedupe.capacity,
        (frag.frag_total >= 2
            && (frag.frag_total as usize) <= MAX_RADIO_FRAGMENTS
            && frag.frag_idx < frag.frag_total
            && frag.payload@.len() > 0
            && old(table).has_inflight_key(frag.kind, frag.msg_id)
            && old(table).inflight@[old(table).inflight_index(frag.kind, frag.msg_id)].frag_total != frag.frag_total)
            ==> res == Err(RadioReassemblyError::ConflictingFragTotal),
        (frag.frag_total >= 2
            && (frag.frag_total as usize) <= MAX_RADIO_FRAGMENTS
            && frag.frag_idx < frag.frag_total
            && frag.payload@.len() > 0
            && old(table).has_inflight_key(frag.kind, frag.msg_id)
            && old(table).inflight@[old(table).inflight_index(frag.kind, frag.msg_id)].frag_total == frag.frag_total
            && old(table).inflight@[old(table).inflight_index(frag.kind, frag.msg_id)].has_frag_idx(frag.frag_idx)
            && old(table).inflight@[old(table).inflight_index(frag.kind, frag.msg_id)].frag_payload_at(frag.frag_idx) != frag.payload@)
            ==> res == Err(RadioReassemblyError::ConflictingPayload),
{
    table.push_fragment(frag)
}

} // verus!
