#![forbid(unsafe_code)]
//! Standalone Verus (`0.2026.12.20`) unbounded refinement verification crate
//! for `daemon-mesh-verify` (Gate 4e).
//!
//! Verifies unbounded mathematical invariants directly over executable Rust
//! implementations mirroring `mesh-codec` and `sim-core`:
//! - [`leb128_proofs`]: Canonical `u64` LEB128 codec roundtrip and wire injectivity
//!   for all `v: u64` and arbitrary byte sequences, with zero overflow and zero panics.
//! - [`session_proofs`]: `AuthSessionMachine` cache non-interference and terminal
//!   absorption across arbitrary step sequences; `WitnessSessionMachine` at-most-once
//!   receipt emission and strict RTT temporal bound enforcement.
//! - [`kernel_proofs`]: Unbounded delegation chain revocation fail-closed, monotonic
//!   scope attenuation across arbitrary depth `N`, root equivocation freeze on high-tier
//!   admission, and root transition non-zero successor commitment + strict epoch increase.
//! - [`crash_recovery_proofs`]: Crash-safe durable security-state journaling (`DurableState`),
//!   unbounded `recover_journal` monotonic security, and `recover_frames` torn-tail idempotence.

pub mod crash_recovery_proofs;
pub mod kernel_proofs;
pub mod leb128_proofs;
pub mod session_proofs;
