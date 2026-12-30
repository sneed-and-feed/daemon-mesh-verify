#![forbid(unsafe_code)]
//! Standalone Verus (`0.2026.12.20`) unbounded refinement verification crate
//! for `daemon-mesh-verify v0.2.0` pillars (`mesh-guard`, `mesh-oracle`, `mesh-radio`).
//!
//! Preserves Gate 0 immutability of `crates/mesh-verus/` while proving unbounded
//! invariants directly over executable Rust implementations:
//! - [`guard_proofs`]: Invariants `I2` (conservative top annotations), `I4`
//!   (sensitivity lattice monotonicity & absorption, checked-spend + bounded FIFO
//!   nonce ring), `I6` (`DMR1` causal receipt journal torn-tail recovery idempotence),
//!   and `I7` (cyclic zero-sink thrash detection soundness).
//! - [`oracle_proofs`]: Overflow-free bit-twiddling integer floor median
//!   `(a & b) + ((a ^ b) >> 1) == floor((a + b) / 2)` across `[i64::MIN, i64::MAX]`
//!   and `OracleQuorumReport` inlier cluster consensus bounding & dispersion safety.
//! - [`radio_proofs`]: `KissStreamDecoder` escape/unescape bijection across arbitrary
//!   chunk boundaries, and `ReassemblyTable` / `DedupeRing` capacity & conflict safety.
//! - [`chiral_proofs`]: Hardware-constant-time `ct_sdiv_q32` exact truncating division,
//!   single-octave Newton-Raphson `ct_recip_octave_q54` exact `floor(2^54 / d)` reciprocal,
//!   overflow-free Cayley `SO(2)` Q30 unit-disk rotor energy preservation and ring identity,
//!   strict Besov `B^0_{infty,1}` viscous decay, `step()` `L^2` monotonicity, and 4-regular
//!   twisted-torus `helical_torus_neighbors` distinctness.

pub mod chiral_proofs;
pub mod guard_proofs;
pub mod oracle_proofs;
pub mod radio_proofs;
