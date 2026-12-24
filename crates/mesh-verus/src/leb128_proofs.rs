#![forbid(unsafe_code)]
//! Unbounded Verus proofs for canonical unsigned 64-bit LEB128 encoding and decoding,
//! mirroring `crates/mesh-codec/src/leb128.rs`.
//!
//! Proves directly on executable Rust:
//! 1. Zero arithmetic overflow and zero out-of-bounds panics.
//! 2. Universal roundtrip: for ALL `v: u64`, `decode_u64_leb128(&encode_u64_leb128(v)) == Ok(v)`
//!    (and prefix roundtrip with any trailing byte sequence).
//! 3. Canonical wire injectivity: for ALL `bytes` and `v: u64`,
//!    `decode_u64_leb128(bytes) == Ok(v) ==> encode_u64_leb128(v) == bytes`
//!    (and prefix injectivity for consumed prefixes).

use vstd::prelude::*;

verus! {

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
    /// Non-minimal encoding with redundant trailing zero byte(s) (e.g., `[0x80, 0x00]`).
    NonCanonical,
    /// Trailing unconsumed bytes remained after decoding a complete LEB128 integer.
    TrailingBytes,
}

/// Pure mathematical power of 128 (`128^k = 2^(7*k)`).
pub open spec fn spec_pow128(k: nat) -> nat
    decreases k,
{
    if k == 0 {
        1
    } else {
        128 * spec_pow128((k - 1) as nat)
    }
}

/// Pure recursive specification of canonical unsigned LEB128 encoding.
pub open spec fn spec_encode_nat(v: nat) -> Seq<u8>
    decreases v,
{
    if v < 128 {
        seq![v as u8]
    } else {
        seq![((v % 128) + 128) as u8] + spec_encode_nat(v / 128)
    }
}

/// Pure recursive specification of the unsigned integer value of a LEB128 byte sequence.
pub open spec fn spec_leb_value(bs: Seq<u8>) -> nat
    decreases bs.len(),
{
    if bs.len() == 0 {
        0
    } else {
        ((bs[0] & 0x7Fu8) as nat) + 128 * spec_leb_value(bs.subrange(1, bs.len() as int))
    }
}

/// Canonical unsigned 64-bit LEB128 wire format predicate.
pub open spec fn is_canonical_leb128_u64(bs: Seq<u8>) -> bool {
    1 <= bs.len() <= 10
        && (forall|j: int| 0 <= j < bs.len() - 1 ==> ((#[trigger] bs[j]) & 0x80u8) != 0)
        && (bs[bs.len() - 1] & 0x80u8) == 0
        && (bs.len() > 1 ==> bs[bs.len() - 1] != 0)
        && (bs.len() == 10 ==> bs[9] == 1)
}

/// Prefix-slice value helper: `spec_leb_value(bs.subrange(0, k))` computed iteratively.
pub open spec fn spec_leb_prefix_val(bs: Seq<u8>, k: nat) -> nat
    decreases k,
{
    if k == 0 || bs.len() < k {
        0
    } else {
        spec_leb_prefix_val(bs, (k - 1) as nat)
            + ((bs[(k - 1) as int] & 0x7Fu8) as nat) * spec_pow128((k - 1) as nat)
    }
}

// ---------------------------------------------------------------------------
// Bit-vector isolation lemmas (discharged in QF_BV in microseconds)
// ---------------------------------------------------------------------------

proof fn lemma_u64_low7_and_shr7(v: u64)
    ensures
        (v & 0x7Fu64) == (v % 128u64),
        (v >> 7u64) == (v / 128u64),
        ((v & 0x7Fu64) as u8) < 128u8,
        v >= 128u64 ==> (((v & 0x7Fu64) as u8) | 0x80u8) == (((v % 128u64) as u8) + 128u8),
        v < 128u64 ==> (v as u8) < 128u8,
{
    assert((v & 0x7Fu64) == (v % 128u64)) by (bit_vector);
    assert((v >> 7u64) == (v / 128u64)) by (bit_vector);
    assert(((v & 0x7Fu64) as u8) < 128u8) by (bit_vector);
    assert(v >= 128u64 ==> (((v & 0x7Fu64) as u8) | 0x80u8) == (((v % 128u64) as u8) + 128u8))
        by (bit_vector);
}

proof fn lemma_u8_msb_properties(b: u8)
    ensures
        (b & 0x7Fu8) < 128u8,
        ((b & 0x80u8) == 0u8) <==> (b < 128u8),
        ((b & 0x80u8) == 0u8) ==> ((b & 0x7Fu8) == b),
        ((b & 0x80u8) != 0u8) ==> (b == (b & 0x7Fu8) + 128u8),
        ((b & 0xFEu8) == 0u8) <==> (b == 0u8 || b == 1u8),
        ((b & 0xFEu8) == 0u8) ==> ((b & 0x80u8) == 0u8),
{
    assert((b & 0x7Fu8) < 128u8) by (bit_vector);
    assert(((b & 0x80u8) == 0u8) <==> (b < 128u8)) by (bit_vector);
    assert(((b & 0x80u8) == 0u8) ==> ((b & 0x7Fu8) == b)) by (bit_vector);
    assert(((b & 0x80u8) != 0u8) ==> (b == (b & 0x7Fu8) + 128u8)) by (bit_vector);
    assert(((b & 0xFEu8) == 0u8) <==> (b == 0u8 || b == 1u8)) by (bit_vector);
    assert(((b & 0xFEu8) == 0u8) ==> ((b & 0x80u8) == 0u8)) by (bit_vector);
}

proof fn lemma_pow128_values()
    ensures
        spec_pow128(0) == 1,
        spec_pow128(1) == 128,
        spec_pow128(2) == 16384,
        spec_pow128(3) == 2097152,
        spec_pow128(4) == 268435456,
        spec_pow128(5) == 34359738368,
        spec_pow128(6) == 4398046511104,
        spec_pow128(7) == 562949953421312,
        spec_pow128(8) == 72057594037927936,
        spec_pow128(9) == 9223372036854775808,
        spec_pow128(10) == 1180591620717411303424,
{
    reveal_with_fuel(spec_pow128, 12);
}

proof fn lemma_u64_or_shift_eq_add(acc: u64, byte: u8, i: usize, shift: u32)
    requires
        i < 10,
        shift == (7 * i) as u32,
        (acc as nat) < spec_pow128(i as nat),
        i == 9 ==> (byte & 0xFEu8) == 0u8,
    ensures
        ((acc | (((byte & 0x7Fu8) as u64) << shift)) as nat)
            == (acc as nat) + ((byte & 0x7Fu8) as nat) * spec_pow128(i as nat),
        i < 9 ==> (((acc | (((byte & 0x7Fu8) as u64) << shift)) as nat) < spec_pow128((i + 1) as nat)),
{
    lemma_pow128_values();
    let low = (byte & 0x7Fu8) as u64;
    assert(low < 128u64) by (bit_vector)
        requires
            low == ((byte & 0x7Fu8) as u64),
    ;
    if i == 0 {
        assert(acc == 0u64);
        assert((acc | (low << 0u32)) == ((acc + low * 1u64) as u64)) by (bit_vector)
            requires
                acc == 0u64,
                low < 128u64,
        ;
    } else if i == 1 {
        assert((acc | (low << 7u32)) == ((acc + low * 128u64) as u64)) by (bit_vector)
            requires
                acc < 128u64,
                low < 128u64,
        ;
    } else if i == 2 {
        assert((acc | (low << 14u32)) == ((acc + low * 16384u64) as u64)) by (bit_vector)
            requires
                acc < 16384u64,
                low < 128u64,
        ;
    } else if i == 3 {
        assert((acc | (low << 21u32)) == ((acc + low * 2097152u64) as u64)) by (bit_vector)
            requires
                acc < 2097152u64,
                low < 128u64,
        ;
    } else if i == 4 {
        assert((acc | (low << 28u32)) == ((acc + low * 268435456u64) as u64)) by (bit_vector)
            requires
                acc < 268435456u64,
                low < 128u64,
        ;
    } else if i == 5 {
        assert((acc | (low << 35u32)) == ((acc + low * 34359738368u64) as u64)) by (bit_vector)
            requires
                acc < 34359738368u64,
                low < 128u64,
        ;
    } else if i == 6 {
        assert((acc | (low << 42u32)) == ((acc + low * 4398046511104u64) as u64)) by (bit_vector)
            requires
                acc < 4398046511104u64,
                low < 128u64,
        ;
    } else if i == 7 {
        assert((acc | (low << 49u32)) == ((acc + low * 562949953421312u64) as u64)) by (bit_vector)
            requires
                acc < 562949953421312u64,
                low < 128u64,
        ;
    } else if i == 8 {
        assert((acc | (low << 56u32)) == ((acc + low * 72057594037927936u64) as u64)) by (bit_vector)
            requires
                acc < 72057594037927936u64,
                low < 128u64,
        ;
    } else {
        assert(i == 9);
        lemma_u8_msb_properties(byte);
        assert((acc | (low << 63u32)) == ((acc + low * 9223372036854775808u64) as u64)) by (bit_vector)
            requires
                acc < 9223372036854775808u64,
                low <= 1u64,
        ;
    }
}

// ---------------------------------------------------------------------------
// Pure inductive algebraic lemmas on canonical LEB128 sequences
// ---------------------------------------------------------------------------

proof fn lemma_leb_value_push(bs: Seq<u8>, b: u8)
    ensures
        spec_leb_value(bs.push(b)) == spec_leb_value(bs) + ((b & 0x7Fu8) as nat) * spec_pow128(bs.len()),
    decreases bs.len(),
{
    if bs.len() == 0 {
        reveal_with_fuel(spec_leb_value, 2);
        assert(bs.push(b) =~= seq![b]);
        assert(bs.push(b).subrange(1, 1) =~= Seq::<u8>::empty());
        assert(spec_pow128(0) == 1);
        assert(spec_leb_value(bs) == 0);
        assert(spec_leb_value(bs.push(b)) == ((b & 0x7Fu8) as nat));
    } else {
        let tail = bs.subrange(1, bs.len() as int);
        let pushed = bs.push(b);
        assert(pushed.len() == bs.len() + 1);
        assert(pushed[0] == bs[0]);
        assert(pushed.subrange(1, pushed.len() as int) =~= tail.push(b));
        lemma_leb_value_push(tail, b);
        let x: nat = (b & 0x7Fu8) as nat;
        let p: nat = spec_pow128(tail.len());
        let t: nat = spec_leb_value(tail);
        assert(spec_pow128(bs.len()) == 128 * p);
        assert(spec_leb_value(tail.push(b)) == t + x * p);
        assert(128 * (t + x * p) == 128 * t + x * (128 * p)) by (nonlinear_arith);
        assert(spec_leb_value(pushed) == ((bs[0] & 0x7Fu8) as nat) + 128 * spec_leb_value(tail.push(b)));
        assert(spec_leb_value(bs) == ((bs[0] & 0x7Fu8) as nat) + 128 * t);
    }
}

proof fn lemma_prefix_val_eq_leb_value(bs: Seq<u8>, k: nat)
    requires
        k <= bs.len(),
    ensures
        spec_leb_prefix_val(bs, k) == spec_leb_value(bs.subrange(0, k as int)),
    decreases k,
{
    if k == 0 {
        assert(bs.subrange(0, 0) =~= Seq::<u8>::empty());
    } else {
        let prev = bs.subrange(0, (k - 1) as int);
        assert(bs.subrange(0, k as int) =~= prev.push(bs[(k - 1) as int]));
        lemma_prefix_val_eq_leb_value(bs, (k - 1) as nat);
        lemma_leb_value_push(prev, bs[(k - 1) as int]);
    }
}

proof fn lemma_encode_nat_len_bound(v: nat, k: nat)
    requires
        k >= 1,
        v < spec_pow128(k),
    ensures
        1 <= spec_encode_nat(v).len() <= k,
    decreases k,
{
    if v < 128 {
        assert(spec_encode_nat(v).len() == 1);
    } else {
        assert(k >= 2) by {
            if k == 1 {
                lemma_pow128_values();
                assert(spec_pow128(1) == 128);
            }
        };
        assert(spec_pow128(k) == 128 * spec_pow128((k - 1) as nat));
        assert(v / 128 < spec_pow128((k - 1) as nat));
        lemma_encode_nat_len_bound(v / 128, (k - 1) as nat);
    }
}

proof fn lemma_encode_nat_canonical_and_value(v: nat)
    requires
        v <= u64::MAX as nat,
    ensures
        is_canonical_leb128_u64(spec_encode_nat(v)),
        spec_leb_value(spec_encode_nat(v)) == v,
    decreases v,
{
    lemma_pow128_values();
    let bs = spec_encode_nat(v);
    if v < 128 {
        reveal_with_fuel(spec_leb_value, 2);
        assert(bs =~= seq![v as u8]);
        assert(bs.len() == 1);
        let b0 = v as u8;
        lemma_u8_msb_properties(b0);
        assert(bs.subrange(1, 1) =~= Seq::<u8>::empty());
    } else {
        let b0 = ((v % 128) + 128) as u8;
        lemma_u8_msb_properties(b0);
        assert((b0 & 0x80u8) != 0u8);
        assert((b0 & 0x7Fu8) as nat == v % 128);
        let rest = spec_encode_nat(v / 128);
        lemma_encode_nat_canonical_and_value(v / 128);
        assert(bs =~= seq![b0] + rest);
        assert(bs[0] == b0);
        assert(bs.subrange(1, bs.len() as int) =~= rest);
        assert(spec_leb_value(bs) == v % 128 + 128 * (v / 128));
        assert(spec_leb_value(bs) == v);

        // Prove length <= 10 and 10th byte == 1 for u64.
        lemma_encode_nat_len_bound(v, 10);
        assert(1 <= bs.len() <= 10);

        // Last byte comes from rest's last byte.
        assert(bs[bs.len() - 1] == rest[rest.len() - 1]);
        assert((bs[bs.len() - 1] & 0x80u8) == 0u8);
        // Non-zero last byte because v / 128 >= 1.
        assert(bs[bs.len() - 1] != 0u8) by {
            if rest.len() == 1 {
                if v / 128 >= 128 {
                    let rest2 = spec_encode_nat((v / 128) / 128);
                    lemma_encode_nat_canonical_and_value((v / 128) / 128);
                    assert(rest.len() == 1 + rest2.len());
                    assert(false);
                }
                assert(v / 128 < 128);
                assert(v / 128 >= 1);
                assert(rest[0] == (v / 128) as u8);
            } else {
                assert(rest[rest.len() - 1] != 0u8);
            }
        };
        // All bytes before last have MSB set.
        assert forall|j: int| 0 <= j < bs.len() - 1 implies ((#[trigger] bs[j]) & 0x80u8) != 0u8 by {
            if j == 0 {
                assert(bs[0] == b0);
            } else {
                assert(bs[j] == rest[j - 1]);
            }
        };
        // If bs.len() == 10, then v >= spec_pow128(9) and v <= u64::MAX < 2 * spec_pow128(9),
        // so the 10th byte MUST be 1.
        if bs.len() == 10 {
            assert(rest.len() == 9);
            lemma_u8_msb_properties(bs[9]);
            assert((bs[9] & 0x7Fu8) == bs[9]);
            lemma_leb_value_push(bs.subrange(0, 9), bs[9]);
            assert(bs.subrange(0, 9).push(bs[9]) =~= bs);
            assert(spec_leb_value(bs) >= (bs[9] as nat) * spec_pow128(9));
            if bs[9] >= 2 {
                assert((bs[9] as nat) * spec_pow128(9) >= 2 * 9223372036854775808)
                    by (nonlinear_arith)
                    requires
                        bs[9] >= 2u8,
                        spec_pow128(9) == 9223372036854775808,
                ;
                assert(false);
            }
            assert(bs[9] == 1u8);
        }
    }
}

proof fn lemma_canonical_tail_is_nonzero(bs: Seq<u8>)
    requires
        1 <= bs.len(),
        (bs[bs.len() - 1] & 0x80u8) == 0u8,
        bs[bs.len() - 1] != 0u8,
    ensures
        spec_leb_value(bs) >= 1,
    decreases bs.len(),
{
    let last = bs[bs.len() - 1];
    lemma_u8_msb_properties(last);
    if bs.len() == 1 {
        reveal_with_fuel(spec_leb_value, 2);
        assert((bs[0] & 0x7Fu8) == last);
        assert(bs.subrange(1, 1) =~= Seq::<u8>::empty());
    } else {
        let tail = bs.subrange(1, bs.len() as int);
        assert(tail[tail.len() - 1] == last);
        lemma_canonical_tail_is_nonzero(tail);
    }
}

proof fn lemma_canonical_encode_of_value_eq(bs: Seq<u8>)
    requires
        1 <= bs.len(),
        forall|j: int| 0 <= j < bs.len() - 1 ==> ((#[trigger] bs[j]) & 0x80u8) != 0u8,
        (bs[bs.len() - 1] & 0x80u8) == 0u8,
        bs.len() > 1 ==> bs[bs.len() - 1] != 0u8,
    ensures
        spec_encode_nat(spec_leb_value(bs)) =~= bs,
    decreases bs.len(),
{
    if bs.len() == 1 {
        reveal_with_fuel(spec_leb_value, 2);
        lemma_u8_msb_properties(bs[0]);
        assert(bs.subrange(1, 1) =~= Seq::<u8>::empty());
        assert(spec_leb_value(bs) == bs[0] as nat);
        assert(spec_encode_nat(bs[0] as nat) =~= seq![bs[0]]);
    } else {
        let b0 = bs[0];
        let tail = bs.subrange(1, bs.len() as int);
        lemma_u8_msb_properties(b0);
        assert((b0 & 0x80u8) != 0u8);
        assert(b0 == (b0 & 0x7Fu8) + 128u8);
        assert(tail[tail.len() - 1] == bs[bs.len() - 1]);
        assert forall|j: int| 0 <= j < tail.len() - 1 implies ((#[trigger] tail[j]) & 0x80u8) != 0u8 by {
            assert(tail[j] == bs[j + 1]);
        };
        lemma_canonical_tail_is_nonzero(tail);
        lemma_canonical_encode_of_value_eq(tail);

        let t = spec_leb_value(tail);
        let low = (b0 & 0x7Fu8) as nat;
        let v = low + 128 * t;
        assert(spec_leb_value(bs) == v);
        assert(t >= 1);
        assert(v >= 128);
        assert(v % 128 == low);
        assert(v / 128 == t);
        assert(((v % 128) + 128) as u8 == b0);
        assert(spec_encode_nat(v) =~= seq![b0] + spec_encode_nat(t));
        assert(seq![b0] + tail =~= bs);
    }
}

// ---------------------------------------------------------------------------
// Executable Canonical LEB128 Codec + Proofs
// ---------------------------------------------------------------------------

/// Encode `value` into its minimal canonical unsigned 64-bit LEB128 byte vector.
pub fn encode_u64_leb128(value: u64) -> (out: Vec<u8>)
    ensures
        out@ == spec_encode_nat(value as nat),
        is_canonical_leb128_u64(out@),
        spec_leb_value(out@) == value as nat,
        1 <= out@.len() <= MAX_LEB128_U64_BYTES,
{
    let mut out: Vec<u8> = Vec::new();
    let mut rem: u64 = value;
    proof {
        lemma_encode_nat_canonical_and_value(value as nat);
    }
    loop
        invariant_except_break
            spec_encode_nat(value as nat).len() <= MAX_LEB128_U64_BYTES,
            out@ + spec_encode_nat(rem as nat) =~= spec_encode_nat(value as nat),
            out@.len() < MAX_LEB128_U64_BYTES,
        ensures
            out@ == spec_encode_nat(value as nat),
        decreases rem,
    {
        proof {
            lemma_u64_low7_and_shr7(rem);
        }
        let mut byte: u8 = (rem & 0x7Fu64) as u8;
        let next_rem: u64 = rem >> 7u64;
        if next_rem != 0u64 {
            byte = byte | 0x80u8;
            proof {
                assert(rem >= 128u64);
                assert(byte == ((rem % 128u64) + 128u64) as u8);
                assert(spec_encode_nat(rem as nat) =~= seq![byte] + spec_encode_nat(next_rem as nat));
                assert((out@.push(byte)) + spec_encode_nat(next_rem as nat)
                    =~= out@ + (seq![byte] + spec_encode_nat(next_rem as nat)));
                lemma_encode_nat_canonical_and_value(next_rem as nat);
                assert(spec_encode_nat(next_rem as nat).len() >= 1);
            }
            out.push(byte);
            rem = next_rem;
        } else {
            proof {
                assert(rem < 128u64);
                assert(byte == rem as u8);
                assert(spec_encode_nat(rem as nat) =~= seq![byte]);
                assert(out@.push(byte) =~= out@ + seq![byte]);
            }
            out.push(byte);
            break;
        }
    }
    out
}

/// Decode a strict canonical unsigned 64-bit LEB128 prefix from `bytes`, returning
/// `(value, consumed_len)` with zero overflow, zero panics, and canonical `shift > 0 && byte == 0` guard.
pub fn decode_u64_leb128_prefix(bytes: &[u8]) -> (res: Result<(u64, usize), Leb128Error>)
    ensures
        match res {
            Ok((val, consumed)) => {
                1 <= consumed <= bytes@.len()
                    && consumed <= MAX_LEB128_U64_BYTES
                    && is_canonical_leb128_u64(bytes@.subrange(0, consumed as int))
                    && (val as nat) == spec_leb_value(bytes@.subrange(0, consumed as int))
                    && spec_encode_nat(val as nat) == bytes@.subrange(0, consumed as int)
            }
            Err(_) => {
                !(exists|k: int|
                    1 <= k <= bytes@.len()
                        && is_canonical_leb128_u64(#[trigger] bytes@.subrange(0, k)))
            }
        },
{
    let len = bytes.len();
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let mut i: usize = 0;

    while i < MAX_LEB128_U64_BYTES
        invariant
            len == bytes@.len(),
            0 <= i < MAX_LEB128_U64_BYTES,
            shift == (7 * i) as u32,
            i <= bytes@.len(),
            (result as nat) == spec_leb_prefix_val(bytes@, i as nat),
            (result as nat) < spec_pow128(i as nat),
            forall|j: int| 0 <= j < i ==> ((#[trigger] bytes@[j]) & 0x80u8) != 0u8,
        decreases MAX_LEB128_U64_BYTES - i,
    {
        if i >= len {
            proof {
                assert(i == bytes@.len());
                assert forall|k: int| 1 <= k <= bytes@.len() implies
                    !is_canonical_leb128_u64(#[trigger] bytes@.subrange(0, k)) by {
                    let sub = bytes@.subrange(0, k);
                    assert(sub[k - 1] == bytes@[k - 1]);
                    assert(0 <= k - 1 < i);
                };
            }
            return Err(Leb128Error::Truncated);
        }

        let byte = bytes[i];
        proof {
            lemma_u8_msb_properties(byte);
        }

        if i == 9 && (byte & 0xFEu8) != 0u8 {
            proof {
                assert forall|k: int| 1 <= k <= bytes@.len() implies
                    !is_canonical_leb128_u64(#[trigger] bytes@.subrange(0, k)) by {
                    let sub = bytes@.subrange(0, k);
                    if k <= 9 {
                        assert(sub[k - 1] == bytes@[k - 1]);
                        assert(0 <= k - 1 < 9);
                    } else if k == 10 {
                        assert(sub[9] == byte);
                    }
                };
            }
            return Err(Leb128Error::Overflow);
        }

        proof {
            lemma_u64_or_shift_eq_add(result, byte, i, shift);
        }
        let next_result: u64 = result | (((byte & 0x7Fu8) as u64) << shift);
        let next_i: usize = i + 1;

        if (byte & 0x80u8) == 0u8 {
            if shift > 0u32 && byte == 0u8 {
                proof {
                    assert(i >= 1);
                    assert forall|k: int| 1 <= k <= bytes@.len() implies
                        !is_canonical_leb128_u64(#[trigger] bytes@.subrange(0, k)) by {
                        let sub = bytes@.subrange(0, k);
                        if k <= i {
                            assert(sub[k - 1] == bytes@[k - 1]);
                        } else if k == next_i {
                            assert(sub[k - 1] == byte);
                            assert(sub.len() > 1);
                        } else {
                            assert(sub[i as int] == byte);
                            assert(0 <= (i as int) < sub.len() - 1);
                        }
                    };
                }
                return Err(Leb128Error::NonCanonical);
            }

            proof {
                let consumed_slice = bytes@.subrange(0, next_i as int);
                assert(spec_leb_prefix_val(bytes@, next_i as nat) == next_result as nat);
                lemma_prefix_val_eq_leb_value(bytes@, next_i as nat);
                assert((next_result as nat) == spec_leb_value(consumed_slice));
                assert forall|j: int| 0 <= j < consumed_slice.len() - 1 implies
                    ((#[trigger] consumed_slice[j]) & 0x80u8) != 0u8 by {
                    assert(consumed_slice[j] == bytes@[j]);
                };
                assert(consumed_slice[consumed_slice.len() - 1] == byte);
                assert((consumed_slice[consumed_slice.len() - 1] & 0x80u8) == 0u8);
                if next_i > 1 {
                    assert(shift > 0u32);
                    assert(byte != 0u8);
                }
                if next_i == 10 {
                    assert(i == 9);
                    assert((byte & 0xFEu8) == 0u8);
                    assert(byte != 0u8);
                    assert(byte == 1u8);
                }
                assert(is_canonical_leb128_u64(consumed_slice));
                lemma_canonical_encode_of_value_eq(consumed_slice);
            }
            return Ok((next_result, next_i));
        }

        // Continuing: i cannot be 9 because i == 9 with (byte & 0xFE) == 0 forces (byte & 0x80) == 0.
        assert(i < 9);
        result = next_result;
        shift = shift + 7u32;
        i = next_i;
    }

    // Unreachable because loop invariant maintains i < MAX_LEB128_U64_BYTES.
    proof {
        assert(false);
    }
    Err(Leb128Error::Unterminated)
}

/// Decode a complete buffer containing exactly one strict canonical unsigned 64-bit LEB128 integer.
pub fn decode_u64_leb128(bytes: &[u8]) -> (res: Result<u64, Leb128Error>)
    ensures
        match res {
            Ok(val) => {
                is_canonical_leb128_u64(bytes@)
                    && (val as nat) == spec_leb_value(bytes@)
                    && spec_encode_nat(val as nat) == bytes@
            }
            Err(_) => !is_canonical_leb128_u64(bytes@),
        },
{
    match decode_u64_leb128_prefix(bytes) {
        Ok((val, consumed)) => {
            if consumed != bytes.len() {
                proof {
                    // bytes[consumed - 1] has MSB clear while consumed - 1 < bytes.len() - 1,
                    // so bytes@ itself cannot be canonical.
                    let sub = bytes@.subrange(0, consumed as int);
                    assert((sub[consumed - 1] & 0x80u8) == 0u8);
                    assert(bytes@[consumed - 1] == sub[consumed - 1]);
                    assert(0 <= consumed - 1 < bytes@.len() - 1);
                }
                Err(Leb128Error::TrailingBytes)
            } else {
                proof {
                    assert(bytes@.subrange(0, consumed as int) =~= bytes@);
                }
                Ok(val)
            }
        }
        Err(e) => {
            proof {
                if is_canonical_leb128_u64(bytes@) {
                    let k = bytes@.len() as int;
                    assert(1 <= k <= bytes@.len());
                    assert(bytes@.subrange(0, k) =~= bytes@);
                }
            }
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Top-level unbounded executable verification theorems
// ---------------------------------------------------------------------------

/// Unbounded roundtrip theorem: for ALL `v: u64`, `decode_u64_leb128(&encode_u64_leb128(v)) == Ok(v)`.
pub fn verify_leb128_roundtrip_all_u64(v: u64) -> (decoded: Result<u64, Leb128Error>)
    ensures
        decoded == Ok::<u64, Leb128Error>(v),
{
    let encoded = encode_u64_leb128(v);
    let decoded = decode_u64_leb128(encoded.as_slice());
    proof {
        assert(is_canonical_leb128_u64(encoded@));
        assert(spec_leb_value(encoded@) == v as nat);
    }
    decoded
}

/// Unbounded prefix roundtrip theorem: for ALL `v: u64` and arbitrary trailing bytes `tail`,
/// `decode_u64_leb128_prefix(&(encode(v) ++ tail)) == Ok((v, encode(v).len()))`.
pub fn verify_leb128_prefix_roundtrip(v: u64, tail: &[u8]) -> (res: Result<(u64, usize), Leb128Error>)
    requires
        tail@.len() <= usize::MAX - MAX_LEB128_U64_BYTES,
    ensures
        res == Ok::<(u64, usize), Leb128Error>((v, spec_encode_nat(v as nat).len() as usize)),
{
    let mut buf = encode_u64_leb128(v);
    let enc_len = buf.len();
    let mut j: usize = 0;
    while j < tail.len()
        invariant
            0 <= j <= tail@.len(),
            buf@.len() == enc_len + j,
            buf@.subrange(0, enc_len as int) =~= spec_encode_nat(v as nat),
            enc_len <= MAX_LEB128_U64_BYTES,
            tail@.len() <= usize::MAX - MAX_LEB128_U64_BYTES,
        decreases tail@.len() - j,
    {
        buf.push(tail[j]);
        j = j + 1;
    }
    let res = decode_u64_leb128_prefix(buf.as_slice());
    proof {
        let enc = spec_encode_nat(v as nat);
        assert(buf@.subrange(0, enc_len as int) =~= enc);
        assert(is_canonical_leb128_u64(enc));
        assert(1 <= enc_len <= buf@.len());
        match res {
            Ok((val, consumed)) => {
                // Two canonical prefixes of the same buffer must have identical length,
                // since the first byte with MSB == 0 uniquely determines the terminating index.
                let c_slice = buf@.subrange(0, consumed as int);
                if consumed < enc_len {
                    assert((c_slice[consumed - 1] & 0x80u8) == 0u8);
                    assert(enc[consumed - 1] == c_slice[consumed - 1]);
                    assert(0 <= consumed - 1 < enc.len() - 1);
                    assert(false);
                }
                if consumed > enc_len {
                    assert((enc[enc_len - 1] & 0x80u8) == 0u8);
                    assert(c_slice[enc_len - 1] == enc[enc_len - 1]);
                    assert(0 <= enc_len - 1 < c_slice.len() - 1);
                    assert(false);
                }
                assert(consumed == enc_len);
                assert(c_slice =~= enc);
                assert(val == v);
            }
            Err(_) => {
                assert(false);
            }
        }
    }
    res
}

/// Unbounded canonical wire injectivity theorem:
/// for ALL byte slices `bytes` and ALL `v: u64`,
/// `decode_u64_leb128(bytes) == Ok(v) ==> encode_u64_leb128(v)@ == bytes@`.
pub fn verify_leb128_canonical_injectivity(bytes: &[u8])
    ensures
        forall|v: u64|
            (is_canonical_leb128_u64(bytes@) && (v as nat) == spec_leb_value(bytes@))
                ==> spec_encode_nat(v as nat) == bytes@,
{
    if let Ok(v) = decode_u64_leb128(bytes) {
        let reencoded = encode_u64_leb128(v);
        assert(reencoded@ == bytes@);
    }
    proof {
        assert forall|v: u64|
            (is_canonical_leb128_u64(bytes@) && (v as nat) == spec_leb_value(bytes@))
            implies spec_encode_nat(v as nat) == bytes@ by {
            lemma_canonical_encode_of_value_eq(bytes@);
        };
    }
}

} // verus!
