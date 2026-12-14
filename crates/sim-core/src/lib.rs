//! `sim-core` — Frozen Phase 0 Rust 1:1 mirror of Lean 4 `DaemonSpec`.
//!
//! Phase 1 (`rust-core-policy`) will expand cryptographic Ed25519/BLAKE3/DAG-CBOR
//! codecs, full A2A v1.0 validation, and `proptest` suites without breaking these
//! frozen public contract types and signatures.

pub mod a2a;
pub mod dolev_yao;
pub mod kernel;
pub mod types;

pub use a2a::{AgentCard, JsonRpcIntentFrame, MethodCapability};
pub use dolev_yao::{
    ListOracle, SignedPayload, VerifyOracle, delegation_payload_hash, epoch_payload_hash,
    payload_hash, verify_sig, witness_payload_hash,
};
pub use kernel::{
    admit, causal_anchor_resolved, detect_equivocation, evaluate_intent, has_known_epoch,
    ingest_epoch, merge_state, qualified_witness_dids, valid_epoch_checkpoint, validate_chain,
};
pub use types::{
    Action, Decision, DecisionKind, Delegation, DenyReason, Did, DistanceCm, EpochHeader,
    FaultEvidence, GoldenVector, GoldenVectorSuite, Hash, IntentRequest, NodeState, OracleEntry,
    PolicyReceipt, ResourceMask, Scope, ScopeEntry, SeqNo, Sig, Tier, Timestamp, WitnessReceipt,
    scope_entry_sub, scope_sub,
};
