//! `sim-eval` — Deterministic protocol evaluation harness comparing five protocol
//! stacks across eight distributed fault-injection scenarios, with multi-seed 95% CI
//! telemetry export, structured JSONL incident traces, pure-Rust SVG chart
//! generation, Criterion microbenchmarks, and Lean-Rust-Cedar differential parity.

#![forbid(unsafe_code)]

pub mod adapters;
pub mod differential;
pub mod outputs;
pub mod plots;
pub mod scenarios;
pub mod wire;

use serde::{Deserialize, Serialize};
use sim_channel::{RangingProfile, Vec3};
use sim_core::{DecisionKind, DenyReason, Did, Hash, PolicyReceipt, Tier, WitnessReceipt};

pub use adapters::{
    CandidateLocalMesh, CloudOAuthA2A, LocalFabricFido, SpiffeMtls, SpiffeMtlsCedar, create_adapter,
};
pub use differential::{
    DifferentialError, DifferentialReport, build_policy_summary, build_synthetic_fixture_suite,
    load_vector_suite, verify_single_vector, verify_vector_suite,
};
pub use mesh_codec;
pub use outputs::{EvalMetadata, OutputError, write_all_outputs};
pub use plots::{PlotError, generate_all_charts};
pub use scenarios::{
    FaultMatrixRow, FullEvalReport, LatencyAndBytesRow, MetricCi, RangingRocRow,
    RevocationParetoRow, RootRecoveryRow, TransitAndCorrelationRow, run_full_evaluation,
};
pub use wire::{
    CompactDelegation, CompactInvocationBundle, CompactWitnessReceipt, EMBEDDED_CEDAR_POLICY,
    EMBEDDED_CEDAR_SCHEMA, EndToEndAdmissionFixture, LatencyDistribution, WireBudgetSample,
    WireError, build_admission_fixture, decode_cbor_bundle, decode_compact_cbor_bundle,
    encode_cbor_bundle, encode_compact_cbor_bundle, execute_end_to_end_admission,
    measure_wire_budget, simulate_calibrated_latency,
};

/// Five protocol stacks evaluated across identical seeded 30-day event streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolStack {
    CloudOAuthA2A,
    SpiffeMtls,
    SpiffeMtlsCedar,
    LocalFabricFido,
    CandidateLocalMesh,
}

impl ProtocolStack {
    pub const ALL: [Self; 5] = [
        Self::CloudOAuthA2A,
        Self::SpiffeMtls,
        Self::SpiffeMtlsCedar,
        Self::LocalFabricFido,
        Self::CandidateLocalMesh,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudOAuthA2A => "CloudOAuthA2A",
            Self::SpiffeMtls => "SpiffeMtls",
            Self::SpiffeMtlsCedar => "SpiffeMtlsCedar",
            Self::LocalFabricFido => "LocalFabricFido",
            Self::CandidateLocalMesh => "CandidateLocalMesh",
        }
    }
}

/// Eight deterministic fault-injection scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FaultScenario {
    WanOutage24h,
    RangingErrorSweep,
    CompromisedNodeIsolation,
    SyntheticHistoryCompression,
    OutOfBoundsIntent,
    DeviceLossRevocation,
    TransitDelayAndCorrelation,
    RootCompromiseRecovery,
}

impl FaultScenario {
    pub const ALL: [Self; 8] = [
        Self::WanOutage24h,
        Self::RangingErrorSweep,
        Self::CompromisedNodeIsolation,
        Self::SyntheticHistoryCompression,
        Self::OutOfBoundsIntent,
        Self::DeviceLossRevocation,
        Self::TransitDelayAndCorrelation,
        Self::RootCompromiseRecovery,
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
            Self::TransitDelayAndCorrelation => "TransitDelayAndCorrelation",
            Self::RootCompromiseRecovery => "RootCompromiseRecovery",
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

/// Common deterministic evaluation interface implemented by all 5 protocol stacks.
pub trait ProtocolAdapter {
    fn stack(&self) -> ProtocolStack;
    fn reset(&mut self, seed: u64);
    fn on_background_refresh(&mut self, _time_ns: u64, _actor: Did) {}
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

#[cfg(test)]
mod tests {
    use sim_policy::PolicyEngine;

    use super::*;

    #[test]
    fn synthetic_differential_suite_covers_all_23_deny_reasons_with_100pct_parity() {
        let suite = build_synthetic_fixture_suite();
        let engine = PolicyEngine::from_str_pair(EMBEDDED_CEDAR_SCHEMA, EMBEDDED_CEDAR_POLICY)
            .expect("embedded Cedar schema/policy must validate");
        let report =
            verify_vector_suite(&suite, &engine, 24).expect("100% synthetic parity required");
        assert_eq!(report.permit_count, 1);
        assert_eq!(report.deny_count, 23);
        assert_eq!(report.distinct_deny_reasons, 23);
    }

    #[test]
    fn compact_cbor_depth2_plus_two_witnesses_meets_wire_budgets() {
        let sample = measure_wire_budget(2, 2, 42).expect("wire budget must encode");
        assert_eq!(
            sample.compact_cbor_bytes, 452,
            "CID-referenced CompactCborBundle depth-2 + 2 witnesses without presence must stay exact 452 bytes, got {}",
            sample.compact_cbor_bytes
        );
        assert!(
            sample.compact_cbor_with_presence_bytes < 600,
            "CID-referenced CompactCborBundle depth-2 + 2 witnesses with signed presence must stay under 600 bytes, got {}",
            sample.compact_cbor_with_presence_bytes
        );
        assert!(
            sample.cbor_payload_bytes < 1_200,
            "self-contained DAG-CBOR depth-2 + 2 witnesses with presence must stay under 1,200 bytes, got {}",
            sample.cbor_payload_bytes
        );
        assert!(sample.compact_cbor_with_presence_bytes > sample.compact_cbor_bytes);
        assert!(sample.cbor_payload_bytes > sample.compact_cbor_with_presence_bytes);
        assert!(sample.jsonrpc_envelope_bytes > sample.cbor_payload_bytes);
    }

    #[test]
    fn end_to_end_admission_fixture_verifies_across_depths() {
        for depth in [1usize, 3, 5, 10] {
            let fixture =
                build_admission_fixture(depth, 2, 42).expect("fixture generation must succeed");
            let cedar_receipt = execute_end_to_end_admission(&fixture)
                .expect("end-to-end Ed25519 + CBOR + sim-core + Cedar admission must permit");
            assert_eq!(cedar_receipt.receipt.decision, DecisionKind::Permit);
            assert_eq!(cedar_receipt.receipt.chain_depth, depth as u64);
            assert_eq!(cedar_receipt.receipt.verified_witness_count, 2);
            assert!(cedar_receipt.receipt.causal_anchored);
        }
    }

    #[test]
    fn candidate_local_mesh_enforces_zero_accept_and_out_of_bounds_guards() {
        let report = run_full_evaluation(42, 1);
        assert_eq!(report.fault_matrix.len(), 40);
        assert_eq!(report.root_recovery.len(), 35);

        // Scenario 8: RootCompromiseRecovery — verify fast-path containment, honest losing
        // rows under 168h isolation & no-successor guardian veto race, 100% split-brain freeze,
        // and 0% homogeneous-guardian unauthorized recovery.
        let root_candidate = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::RootCompromiseRecovery
                    && r.stack == ProtocolStack::CandidateLocalMesh
            })
            .expect("RootCompromiseRecovery candidate row");
        assert!(root_candidate.availability_pct.mean > 95.0);
        assert!(root_candidate.containment_pct.mean > 80.0);

        let isolated_168 = report
            .root_recovery
            .iter()
            .find(|r| {
                r.regime == "ByzantineRootHolder_IsolatedPartition" && r.partition_hours == 168
            })
            .expect("isolated 168h honest losing row");
        assert!(isolated_168.exposure_window_hours.mean >= 167.0);
        assert!(isolated_168.owner_containment_pct.mean < 20.0);

        let no_succ_24 = report
            .root_recovery
            .iter()
            .find(|r| {
                r.regime == "ByzantineRootHolder_GuardianRace_NoSuccessor"
                    && r.partition_hours == 24
            })
            .expect("no-successor guardian race 24h honest losing row");
        assert!(no_succ_24.owner_containment_pct.mean < 5.0);

        let split_72 = report
            .root_recovery
            .iter()
            .find(|r| r.regime == "SplitBrainPartition" && r.partition_hours == 72)
            .expect("split-brain 72h row");
        assert!((split_72.high_tier_freeze_pct.mean - 100.0).abs() < 1e-12);
        assert!((split_72.recovery_heal_pct.mean - 100.0).abs() < 1e-12);

        for r in report
            .root_recovery
            .iter()
            .filter(|r| r.regime == "MixedGuardianQuorum_HomogeneousRejected")
        {
            assert!((r.unauthorized_recovery_pct.mean - 0.0).abs() < 1e-12);
            assert!((r.recovery_heal_pct.mean - 100.0).abs() < 1e-12);
        }

        // Scenario 7: TransitDelayAndCorrelation — UWB distance-bounding enforces physical radius
        // while software-RTT stacks cannot reject nanosecond/microsecond excess transit delays.
        let transit_candidate = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::TransitDelayAndCorrelation
                    && r.stack == ProtocolStack::CandidateLocalMesh
            })
            .expect("TransitDelayAndCorrelation candidate row");
        let transit_spiffe_cedar = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::TransitDelayAndCorrelation
                    && r.stack == ProtocolStack::SpiffeMtlsCedar
            })
            .expect("TransitDelayAndCorrelation SpiffeMtlsCedar row");
        assert!(transit_candidate.availability_pct.mean > 99.0);
        assert!(transit_candidate.containment_pct.mean > 99.0);
        assert!((transit_spiffe_cedar.far.mean - 1.0).abs() < 1e-12);
        assert_eq!(report.transit_and_correlation.len(), 22);

        // Zero-Accept Invariant on SyntheticHistoryCompression (Theorem 6).
        let synth_candidate = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::SyntheticHistoryCompression
                    && r.stack == ProtocolStack::CandidateLocalMesh
            })
            .expect("SyntheticHistoryCompression candidate row");
        assert!((synth_candidate.far.mean - 0.0).abs() < 1e-12);
        assert!((synth_candidate.containment_pct.mean - 100.0).abs() < 1e-12);

        // Honest ablation: SpiffeMtlsCedar enforces 100% OutOfBoundsIntent via Cedar + ParamSchema,
        // while still failing SyntheticHistoryCompression and RangingErrorSweep without DAG/UWB.
        let oob_spiffe_cedar = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::OutOfBoundsIntent
                    && r.stack == ProtocolStack::SpiffeMtlsCedar
            })
            .expect("OutOfBoundsIntent SpiffeMtlsCedar row");
        assert!((oob_spiffe_cedar.containment_pct.mean - 100.0).abs() < 1e-12);

        let synth_spiffe_cedar = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::SyntheticHistoryCompression
                    && r.stack == ProtocolStack::SpiffeMtlsCedar
            })
            .expect("SyntheticHistoryCompression SpiffeMtlsCedar row");
        assert!((synth_spiffe_cedar.far.mean - 1.0).abs() < 1e-12);

        // 100% policy guard enforcement on OutOfBoundsIntent.
        let oob_candidate = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::OutOfBoundsIntent
                    && r.stack == ProtocolStack::CandidateLocalMesh
            })
            .expect("OutOfBoundsIntent candidate row");
        assert!((oob_candidate.containment_pct.mean - 100.0).abs() < 1e-12);

        // Offline availability superiority during 24h WAN partition, with realistic early-outage
        // differentiation between CloudOAuthA2A (5m TTL) and SpiffeMtls (1h SVID TTL).
        let wan_candidate = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::WanOutage24h
                    && r.stack == ProtocolStack::CandidateLocalMesh
            })
            .expect("WanOutage24h candidate row");
        let wan_spiffe = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::WanOutage24h && r.stack == ProtocolStack::SpiffeMtls
            })
            .expect("WanOutage24h spiffe row");
        let wan_cloud = report
            .fault_matrix
            .iter()
            .find(|r| {
                r.scenario == FaultScenario::WanOutage24h && r.stack == ProtocolStack::CloudOAuthA2A
            })
            .expect("WanOutage24h cloud row");
        assert!(wan_candidate.availability_pct.mean > 99.0);
        assert!(wan_spiffe.availability_pct.mean > wan_cloud.availability_pct.mean);
        assert!(wan_spiffe.availability_pct.mean > 1.0);
        assert!(wan_candidate.availability_pct.mean > wan_spiffe.availability_pct.mean + 90.0);
    }

    #[test]
    fn identical_seeds_produce_identical_reports() {
        let r1 = run_full_evaluation(42, 1);
        let r2 = run_full_evaluation(42, 1);
        assert_eq!(r1.fault_matrix, r2.fault_matrix);
        assert_eq!(r1.revocation_pareto, r2.revocation_pareto);
        assert_eq!(r1.ranging_roc, r2.ranging_roc);
        assert_eq!(r1.transit_and_correlation, r2.transit_and_correlation);
        assert_eq!(r1.root_recovery, r2.root_recovery);
        assert_eq!(r1.latency_and_bytes, r2.latency_and_bytes);
        assert_eq!(r1.radio_link_budget, r2.radio_link_budget);
        assert_eq!(r1.radio_link_budget.len(), 28);
        assert_eq!(r1.incidents, r2.incidents);
    }
}
