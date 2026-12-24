//! Deterministic CSV and JSONL telemetry export with provenance metadata headers
//! (`seed_spec`, `git_sha`, `lean_toolchain`).

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::process::Command;

use thiserror::Error;

use crate::scenarios::FullEvalReport;

/// Provenance metadata embedded in every generated CSV artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalMetadata {
    pub seed_spec: String,
    pub git_sha: String,
    pub lean_toolchain: String,
}

impl EvalMetadata {
    /// Deterministically resolve `seed_spec`, `git_sha`, and `lean_toolchain` from the
    /// workspace without consulting any wall-clock source.
    #[must_use]
    pub fn resolve(base_seed: u64, seed_count: usize) -> Self {
        let seed_spec = if seed_count <= 1 {
            format!("seed={base_seed}")
        } else {
            format!("seeds={base_seed}..{}", base_seed + seed_count as u64)
        };

        let git_sha = Command::new("git")
            .args(["rev-parse", "--short=12", "HEAD"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());

        let lean_toolchain =
            read_lean_toolchain().unwrap_or_else(|| "leanprover/lean4:v4.36.0".to_owned());

        Self {
            seed_spec,
            git_sha,
            lean_toolchain,
        }
    }
}

fn read_lean_toolchain() -> Option<String> {
    let candidates = [
        Path::new("lean/lean-toolchain"),
        Path::new("../lean/lean-toolchain"),
        Path::new("../../lean/lean-toolchain"),
    ];
    for p in candidates {
        if let Ok(contents) = fs::read_to_string(p) {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Errors returned while writing CSV or JSONL evaluation artifacts.
#[derive(Debug, Error)]
pub enum OutputError {
    #[error("I/O error writing output artifact: {0}")]
    Io(#[from] std::io::Error),
    #[error("CSV serialization error: {0}")]
    Csv(#[from] csv::Error),
    #[error("JSONL serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

fn fmt6(v: f64) -> String {
    format!("{v:.6}")
}

/// Write all eight deterministic telemetry files into `out_dir`:
/// - `fault_matrix.csv`
/// - `revocation_pareto.csv`
/// - `ranging_roc.csv`
/// - `transit_and_correlation.csv`
/// - `root_recovery.csv`
/// - `latency_and_bytes.csv`
/// - `radio_link_budget.csv`
/// - `incident_traces.jsonl`
pub fn write_all_outputs(
    out_dir: &Path,
    meta: &EvalMetadata,
    report: &FullEvalReport,
) -> Result<(), OutputError> {
    fs::create_dir_all(out_dir)?;

    write_fault_matrix(&out_dir.join("fault_matrix.csv"), meta, report)?;
    write_revocation_pareto(&out_dir.join("revocation_pareto.csv"), meta, report)?;
    write_ranging_roc(&out_dir.join("ranging_roc.csv"), meta, report)?;
    write_transit_and_correlation(&out_dir.join("transit_and_correlation.csv"), meta, report)?;
    write_root_recovery(&out_dir.join("root_recovery.csv"), meta, report)?;
    write_latency_and_bytes(&out_dir.join("latency_and_bytes.csv"), meta, report)?;
    write_radio_link_budget(&out_dir.join("radio_link_budget.csv"), meta, report)?;
    write_incident_traces(&out_dir.join("incident_traces.jsonl"), report)?;

    Ok(())
}

fn write_fault_matrix(
    path: &Path,
    meta: &EvalMetadata,
    report: &FullEvalReport,
) -> Result<(), OutputError> {
    let mut wtr = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_path(path)?;
    wtr.write_record([
        "seed_spec",
        "git_sha",
        "lean_toolchain",
        "scenario",
        "stack",
        "availability_pct_mean",
        "availability_pct_ci95",
        "far_mean",
        "far_ci95",
        "containment_pct_mean",
        "containment_pct_ci95",
        "quarantine_latency_s_mean",
        "quarantine_latency_s_ci95",
        "incident_count",
    ])?;

    for row in &report.fault_matrix {
        wtr.write_record([
            meta.seed_spec.as_str(),
            meta.git_sha.as_str(),
            meta.lean_toolchain.as_str(),
            row.scenario.as_str(),
            row.stack.as_str(),
            &fmt6(row.availability_pct.mean),
            &fmt6(row.availability_pct.ci95),
            &fmt6(row.far.mean),
            &fmt6(row.far.ci95),
            &fmt6(row.containment_pct.mean),
            &fmt6(row.containment_pct.ci95),
            &fmt6(row.quarantine_latency_s.mean),
            &fmt6(row.quarantine_latency_s.ci95),
            &row.incident_count.to_string(),
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

fn write_revocation_pareto(
    path: &Path,
    meta: &EvalMetadata,
    report: &FullEvalReport,
) -> Result<(), OutputError> {
    let mut wtr = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_path(path)?;
    wtr.write_record([
        "seed_spec",
        "git_sha",
        "lean_toolchain",
        "stack",
        "ttl_sec",
        "encounter_density",
        "partition_hours",
        "revocation_half_life_s_mean",
        "revocation_half_life_s_ci95",
        "exposure_window_s_mean",
        "exposure_window_s_ci95",
        "availability_pct_mean",
    ])?;

    for row in &report.revocation_pareto {
        wtr.write_record([
            meta.seed_spec.as_str(),
            meta.git_sha.as_str(),
            meta.lean_toolchain.as_str(),
            row.stack.as_str(),
            &row.ttl_sec.to_string(),
            row.encounter_density.as_str(),
            &row.partition_hours.to_string(),
            &fmt6(row.revocation_half_life_s.mean),
            &fmt6(row.revocation_half_life_s.ci95),
            &fmt6(row.exposure_window_s.mean),
            &fmt6(row.exposure_window_s.ci95),
            &fmt6(row.availability_pct_mean),
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

fn write_ranging_roc(
    path: &Path,
    meta: &EvalMetadata,
    report: &FullEvalReport,
) -> Result<(), OutputError> {
    let mut wtr = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_path(path)?;
    wtr.write_record([
        "seed_spec",
        "git_sha",
        "lean_toolchain",
        "profile",
        "sweep_kind",
        "single_link_p_far",
        "nlos_attenuation_db",
        "leading_edge_threshold_db",
        "far_mean",
        "far_ci95",
        "frr_mean",
        "frr_ci95",
        "analytical_far",
        "analytical_frr",
    ])?;

    for row in &report.ranging_roc {
        let label = row.profile.label();
        let sweep_kind = if row.is_stratified_sweep {
            "stratified_pfar_sweep"
        } else {
            "nlos_threshold_roc"
        };
        wtr.write_record([
            meta.seed_spec.as_str(),
            meta.git_sha.as_str(),
            meta.lean_toolchain.as_str(),
            label.as_str(),
            sweep_kind,
            &fmt6(row.single_link_p_far),
            &fmt6(row.nlos_attenuation_db),
            &fmt6(row.leading_edge_threshold_db),
            &fmt6(row.far.mean),
            &fmt6(row.far.ci95),
            &fmt6(row.frr.mean),
            &fmt6(row.frr.ci95),
            &format!("{:.10}", row.analytical_far),
            &fmt6(row.analytical_frr),
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

fn write_transit_and_correlation(
    path: &Path,
    meta: &EvalMetadata,
    report: &FullEvalReport,
) -> Result<(), OutputError> {
    let mut wtr = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_path(path)?;
    wtr.write_record([
        "seed_spec",
        "git_sha",
        "lean_toolchain",
        "sweep_kind",
        "profile",
        "excess_delay_ns",
        "excess_path_m",
        "max_bound_rtt_ns",
        "correlation_rho",
        "acceptance_rate_mean",
        "acceptance_rate_ci95",
        "analytical_rate",
    ])?;

    for row in &report.transit_and_correlation {
        wtr.write_record([
            meta.seed_spec.as_str(),
            meta.git_sha.as_str(),
            meta.lean_toolchain.as_str(),
            row.sweep_kind.as_str(),
            row.profile.as_str(),
            &fmt6(row.excess_delay_ns),
            &fmt6(row.excess_path_m),
            &fmt6(row.max_bound_rtt_ns),
            &fmt6(row.correlation_rho),
            &fmt6(row.acceptance_rate.mean),
            &fmt6(row.acceptance_rate.ci95),
            &format!("{:.10}", row.analytical_rate),
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

fn write_root_recovery(
    path: &Path,
    meta: &EvalMetadata,
    report: &FullEvalReport,
) -> Result<(), OutputError> {
    let mut wtr = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_path(path)?;
    wtr.write_record([
        "seed_spec",
        "git_sha",
        "lean_toolchain",
        "regime",
        "recovery_path",
        "partition_hours",
        "challenge_window_epochs",
        "exposure_window_hours_mean",
        "exposure_window_hours_ci95",
        "owner_containment_pct_mean",
        "owner_containment_pct_ci95",
        "high_tier_freeze_pct_mean",
        "high_tier_freeze_pct_ci95",
        "unauthorized_recovery_pct_mean",
        "unauthorized_recovery_pct_ci95",
        "recovery_heal_pct_mean",
        "recovery_heal_pct_ci95",
    ])?;

    for row in &report.root_recovery {
        wtr.write_record([
            meta.seed_spec.as_str(),
            meta.git_sha.as_str(),
            meta.lean_toolchain.as_str(),
            row.regime.as_str(),
            row.recovery_path.as_str(),
            &row.partition_hours.to_string(),
            &row.challenge_window_epochs.to_string(),
            &fmt6(row.exposure_window_hours.mean),
            &fmt6(row.exposure_window_hours.ci95),
            &fmt6(row.owner_containment_pct.mean),
            &fmt6(row.owner_containment_pct.ci95),
            &fmt6(row.high_tier_freeze_pct.mean),
            &fmt6(row.high_tier_freeze_pct.ci95),
            &fmt6(row.unauthorized_recovery_pct.mean),
            &fmt6(row.unauthorized_recovery_pct.ci95),
            &fmt6(row.recovery_heal_pct.mean),
            &fmt6(row.recovery_heal_pct.ci95),
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

fn write_latency_and_bytes(
    path: &Path,
    meta: &EvalMetadata,
    report: &FullEvalReport,
) -> Result<(), OutputError> {
    let mut wtr = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_path(path)?;
    wtr.write_record([
        "seed_spec",
        "git_sha",
        "lean_toolchain",
        "delegation_depth",
        "witness_count",
        "p50_us_mean",
        "p50_us_ci95",
        "p95_us_mean",
        "p95_us_ci95",
        "p99_us_mean",
        "p99_us_ci95",
        "compact_cbor_bytes",
        "compact_cbor_with_presence_bytes",
        "cbor_payload_bytes",
        "jsonrpc_envelope_bytes",
    ])?;

    for row in &report.latency_and_bytes {
        wtr.write_record([
            meta.seed_spec.as_str(),
            meta.git_sha.as_str(),
            meta.lean_toolchain.as_str(),
            &row.delegation_depth.to_string(),
            &row.witness_count.to_string(),
            &fmt6(row.p50_us.mean),
            &fmt6(row.p50_us.ci95),
            &fmt6(row.p95_us.mean),
            &fmt6(row.p95_us.ci95),
            &fmt6(row.p99_us.mean),
            &fmt6(row.p99_us.ci95),
            &row.compact_cbor_bytes.to_string(),
            &row.compact_cbor_with_presence_bytes.to_string(),
            &row.cbor_payload_bytes.to_string(),
            &row.jsonrpc_envelope_bytes.to_string(),
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

fn write_radio_link_budget(
    path: &Path,
    meta: &EvalMetadata,
    report: &FullEvalReport,
) -> Result<(), OutputError> {
    let mut wtr = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_path(path)?;
    wtr.write_record([
        "seed_spec",
        "git_sha",
        "lean_toolchain",
        "profile",
        "workload",
        "frame_bytes",
        "pdu_count",
        "fits_single_frame",
        "expected_latency_us",
        "p95_latency_us",
        "energy_uj",
        "within_witness_rtt_budget",
    ])?;

    for row in &report.radio_link_budget {
        wtr.write_record([
            meta.seed_spec.as_str(),
            meta.git_sha.as_str(),
            meta.lean_toolchain.as_str(),
            row.profile_name.as_str(),
            row.workload_name.as_str(),
            &row.frame_bytes.to_string(),
            &row.pdu_count.to_string(),
            &row.fits_single_frame.to_string(),
            &row.expected_latency_us.to_string(),
            &row.p95_latency_us.to_string(),
            &row.energy_uj.to_string(),
            &row.within_witness_rtt_budget.to_string(),
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

fn write_incident_traces(path: &Path, report: &FullEvalReport) -> Result<(), OutputError> {
    let file = File::create(path)?;
    let mut wtr = BufWriter::new(file);
    for rec in &report.incidents {
        let line = serde_json::to_string(rec)?;
        wtr.write_all(line.as_bytes())?;
        wtr.write_all(b"\n")?;
    }
    wtr.flush()?;
    Ok(())
}
