//! Gate 5a: Differential Verification Integration Test.
//!
//! Loads `vectors/lean_golden_vectors.json` (conforming to `vectors/vector_schema.json`)
//! exported by Lean 4 `DaemonSpec.ExportVectors` and asserts:
//! - `>= 500` golden test vectors present.
//! - **100% exact parity** on both `Decision` AND canonical `DenyReason` across BOTH
//!   Rust `sim-core` (`admit` / `evaluate_intent`) AND Cedar `sim-policy` (`PolicyEngine`).

use std::path::PathBuf;

use sim_eval::{
    EMBEDDED_CEDAR_POLICY, EMBEDDED_CEDAR_SCHEMA, load_vector_suite, verify_vector_suite,
};
use sim_policy::PolicyEngine;

fn resolve_golden_vectors_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest_dir.join("../../vectors/lean_golden_vectors.json"),
        PathBuf::from("../vectors/lean_golden_vectors.json"),
        PathBuf::from("vectors/lean_golden_vectors.json"),
    ];
    for p in &candidates {
        if p.exists() {
            return p.clone();
        }
    }
    candidates[0].clone()
}

#[test]
fn gate_5a_lean_rust_cedar_differential_parity() {
    let vectors_path = resolve_golden_vectors_path();
    let suite = load_vector_suite(&vectors_path).unwrap_or_else(|err| {
        panic!(
            "Gate 5a failed to load Lean golden vectors from `{}`: {err}\n\
             (Generate via `cd lean && lake exe export_vectors ../vectors/lean_golden_vectors.json`)",
            vectors_path.display()
        )
    });

    let engine = PolicyEngine::from_str_pair(EMBEDDED_CEDAR_SCHEMA, EMBEDDED_CEDAR_POLICY)
        .expect("policies/daemon.cedarschema and policies/daemon.cedar must validate strictly");

    let report = verify_vector_suite(&suite, &engine, 500).unwrap_or_else(|err| {
        panic!("Gate 5a differential parity check failed: {err}");
    });

    println!(
        "Gate 5a PASS: verified {} Lean golden vectors (permit={}, deny={}, distinct_deny_reasons={}) with 100% parity across sim-core and sim-policy",
        report.total_vectors, report.permit_count, report.deny_count, report.distinct_deny_reasons
    );
}
