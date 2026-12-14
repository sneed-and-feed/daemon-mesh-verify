//! `sim-core` — 1:1 Rust mirror of Lean 4 `DaemonSpec`, real Ed25519/BLAKE3/DAG-CBOR
//! wire cryptography, typed A2A v1.0 framing, and golden vector deserialization.

pub mod a2a;
pub mod cbor;
pub mod crypto;
pub mod dolev_yao;
pub mod kernel;
pub mod types;

pub use a2a::{
    A2A_PROTOCOL_VERSION, A2aError, AgentCard, JSONRPC_VERSION, JsonRpcIntentFrame,
    MethodCapability, NumericBound, ParamSchema,
};
pub use cbor::{WireError, from_dag_cbor, to_dag_cbor};
pub use crypto::{
    CapabilityBundle, Cid, CryptoError, DOMAIN_DELEGATION, DOMAIN_EPOCH, DOMAIN_REVOCATION,
    DOMAIN_WITNESS, DaemonKeypair, DelegationBody, EpochHeaderBody, KeyRegistry, RevocationBody,
    SignedDelegation, SignedEpochHeader, SignedRevocation, SignedWitnessReceipt,
    WitnessReceiptBody, blake3_cid, decode_hex, decode_hex_32, encode_hex, verify_cid,
    verify_ed25519, verifying_key_from_hex,
};
pub use dolev_yao::{
    ListOracle, SignedPayload, VerifyOracle, delegation_payload_hash, epoch_payload_hash,
    payload_hash, revocation_payload_hash, verify_sig, witness_payload_hash,
};
pub use kernel::{
    admit, advance_clock, causal_anchor_resolved, detect_equivocation, epoch_sig_valid,
    evaluate_intent, has_known_epoch, ingest_epoch, is_qualified_witness, list_set_eq,
    merge_equivocators, merge_revocations, merge_state, qualified_witness_dids, security_sets_eq,
    valid_chain, valid_epoch_checkpoint, validate_chain, validate_witnesses, witness_fresh,
    witness_in_range, witness_sig_valid,
};
pub use types::{
    Action, Decision, DecisionKind, Delegation, DenyReason, Did, DistanceCm,
    EXPECTED_LEAN_TOOLCHAIN, EpochHeader, FaultEvidence, GoldenVector, GoldenVectorSuite, Hash,
    IntentRequest, NodeState, OracleEntry, PolicyReceipt, ResourceMask, Scope, ScopeEntry, SeqNo,
    Sig, Tier, Timestamp, VECTOR_SCHEMA_VERSION, VectorError, WitnessReceipt, scope_entry_sub,
    scope_sub,
};
