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

pub mod guard_proofs;
pub mod oracle_proofs;
pub mod radio_proofs;
