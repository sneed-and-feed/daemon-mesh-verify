use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "sim-eval",
    about = "Deterministic offline-first inter-daemon capability & co-presence evaluator"
)]
struct Cli {
    /// Single deterministic seed for byte-identical replay (Gate 6).
    #[arg(long, default_value_t = 42)]
    seed: u64,

    /// Number of consecutive seeds for multi-seed mean ± 95% CI evaluation.
    #[arg(long)]
    seeds: Option<u64>,

    /// Emit deterministic pure-Rust SVG charts under `<out-dir>/charts/`.
    #[arg(long, default_value_t = false)]
    plots: bool,

    /// Output directory for CSVs, JSONL traces, and SVG charts.
    #[arg(long, default_value = "../results")]
    out_dir: PathBuf,
}

fn main() {
    let cli = Cli::parse();
    println!(
        "sim-eval Phase 0 stub (seed={}, seeds={:?}, plots={}, out_dir={})",
        cli.seed,
        cli.seeds,
        cli.plots,
        cli.out_dir.display()
    );
}
