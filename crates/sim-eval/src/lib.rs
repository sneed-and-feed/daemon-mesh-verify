//! `sim-eval` — Frozen Phase 0 protocol comparison traits, fault scenario enums,
//! and structured incident trace contracts.
//!
//! Phase 1 (`rust-sim-eval`) will implement all 4 protocol adapters, 6 deterministic
//! fault scenarios, multi-seed CI statistics, JSONL traces, Criterion benches, and
//! pure-Rust `plotters` SVG charts.

use serde::{Deserialize, Serialize};
use sim_channel::{RangingProfile, Vec3};
use sim_core::{DecisionKind, DenyReason, Did, Hash, PolicyReceipt, Tier, WitnessReceipt};

/// Four protocol stacks evaluated across identical seeded 30-day event streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolStack {
    CloudOAuthA2A,
    SpiffeMtls,
    LocalFabricFido,
    CandidateLocalMesh,
}

impl ProtocolStack {
    pub const ALL: [Self; 4] = [
        Self::CloudOAuthA2A,
        Self::SpiffeMtls,
        Self::LocalFabricFido,
        Self::CandidateLocalMesh,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudOAuthA2A => "CloudOAuthA2A",
            Self::SpiffeMtls => "SpiffeMtls",
            Self::LocalFabricFido => "LocalFabricFido",
            Self::CandidateLocalMesh => "CandidateLocalMesh",
        }
    }
}

/// Six deterministic fault-injection scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FaultScenario {
    WanOutage24h,
    RangingErrorSweep,
    CompromisedNodeIsolation,
    SyntheticHistoryCompression,
    OutOfBoundsIntent,
    DeviceLossRevocation,
}

impl FaultScenario {
    pub const ALL: [Self; 6] = [
        Self::WanOutage24h,
        Self::RangingErrorSweep,
        Self::CompromisedNodeIsolation,
        Self::SyntheticHistoryCompression,
        Self::OutOfBoundsIntent,
        Self::DeviceLossRevocation,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WanOutage24h => "WanOutage24h",
            Self::RangingErrorSweep => "RangingErrorSweep",
            Self::CompromisedNodeIsolation => "CompromisedNodeIsolation",
            Self::SyntheticHistoryCompression => "SyntheticHistoryCompression",
            Self::OutOfBoundsIntent => "OutOfBoundsIntent",
            Self::DeviceLossRevocation => "DeviceLossRevocation",
        }
    }
}

/// Input event delivered to a `ProtocolAdapter` during simulation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimEvalRequest {
    pub time_ns: u64,
    pub scenario: FaultScenario,
    pub actor: Did,
    pub target: Did,
    pub tier: Tier,
    pub actor_pos: Vec3,
    pub target_pos: Vec3,
    pub wan_connected: bool,
    pub ranging_profile: RangingProfile,
    pub is_legitimate: bool,
    pub is_out_of_bounds_params: bool,
    pub capability_cids: Vec<Hash>,
    pub witness_receipts: Vec<WitnessReceipt>,
}

/// Outcome returned by `ProtocolAdapter::evaluate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalOutcome {
    pub decision: DecisionKind,
    pub deny_reason: Option<DenyReason>,
    pub latency_us: u64,
    pub wire_bytes: usize,
    pub receipt: Option<PolicyReceipt>,
}

/// Common deterministic evaluation interface implemented by all 4 protocol stacks.
pub trait ProtocolAdapter {
    fn stack(&self) -> ProtocolStack;
    fn reset(&mut self, seed: u64);
    fn on_gossip_sync(&mut self, time_ns: u64, peer_a: Did, peer_b: Did);
    fn on_device_revoked(&mut self, time_ns: u64, did: Did, cid: Option<Hash>);
    fn evaluate(&mut self, req: &SimEvalRequest) -> EvalOutcome;
}

/// Structured incident record written to `results/incident_traces.jsonl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentTraceRecord {
    pub virtual_time_ns: u64,
    pub scenario: FaultScenario,
    pub stack: ProtocolStack,
    pub incident_kind: String,
    pub actor: Did,
    pub actor_pos: Vec3,
    pub target_pos: Vec3,
    pub capability_cids: Vec<Hash>,
    pub witness_receipts: Vec<WitnessReceipt>,
    pub policy_receipt: Option<PolicyReceipt>,
}
