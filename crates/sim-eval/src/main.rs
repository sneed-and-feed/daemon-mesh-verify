#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use sim_eval::{EvalMetadata, generate_all_charts, run_full_evaluation, write_all_outputs};

#[derive(Debug, Parser)]
#[command(
    name = "sim-eval",
    about = "Deterministic offline-first inter-daemon capability & co-presence evaluator"
)]
struct Cli {
    /// Starting deterministic seed for reproducible replay (Gate 6).
    #[arg(long, default_value_t = 42)]
    seed: u64,

    /// Optional number of consecutive seeds (`seed..seed+n`) for mean and 95% CI output.
    #[arg(long)]
    seeds: Option<usize>,

    /// Emit deterministic pure-Rust SVG charts under `<out>/charts/`.
    #[arg(long, default_value_t = false)]
    plots: bool,

    /// Output directory for CSVs, JSONL traces, and SVG charts.
    #[arg(long = "out", alias = "out-dir", default_value = "../results")]
    out: PathBuf,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let seed_count = cli.seeds.unwrap_or(1).max(1);
    let meta = EvalMetadata::resolve(cli.seed, seed_count);

    let report = run_full_evaluation(cli.seed, seed_count);

    if let Err(err) = write_all_outputs(&cli.out, &meta, &report) {
        eprintln!("sim-eval output error: {err}");
        return ExitCode::FAILURE;
    }

    if cli.plots
        && let Err(err) = generate_all_charts(&cli.out, &report)
    {
        eprintln!("sim-eval plot generation error: {err}");
        return ExitCode::FAILURE;
    }

    println!(
        "sim-eval complete: {} | git_sha={} | lean_toolchain={} | matrix_rows={} | pareto_rows={} | roc_rows={} | transit_rows={} | root_recovery_rows={} | radio_budget_rows={} | incidents={} | plots={} | out={}",
        meta.seed_spec,
        meta.git_sha,
        meta.lean_toolchain,
        report.fault_matrix.len(),
        report.revocation_pareto.len(),
        report.ranging_roc.len(),
        report.transit_and_correlation.len(),
        report.root_recovery.len(),
        report.radio_link_budget.len(),
        report.incidents.len(),
        cli.plots,
        cli.out.display()
    );

    ExitCode::SUCCESS
}
