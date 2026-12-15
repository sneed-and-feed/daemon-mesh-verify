//! Deterministic pure-Rust `plotters` SVG chart generation (`--plots`).
//!
//! Emits three byte-reproducible SVG charts under `<out_dir>/charts/`:
//! 1. `ranging_roc.svg`: Stochastic False-Proximity Rate (FAR) vs. Benign NLOS FRR
//!    across `BaselineHrp`, `TimeHoppedDsTwr`, and `MultiWitnessQuorum (2-of-3)`.
//! 2. `revocation_pareto.svg`: Capability TTL vs. Exposure Window & CRDT Revocation
//!    Convergence Half-Life under Sparse vs. Dense encounters (24h WAN partition).
//! 3. `latency_cdf.svg`: Empirical Admission Latency CDF across delegation depths 1–20.

use std::fs;
use std::path::Path;

use plotters::prelude::*;
use sim_channel::{EncounterDensity, RangingProfile};
use thiserror::Error;

use crate::ProtocolStack;
use crate::scenarios::FullEvalReport;

/// Errors returned while rendering SVG charts.
#[derive(Debug, Error)]
pub enum PlotError {
    #[error("I/O error writing SVG chart: {0}")]
    Io(#[from] std::io::Error),
    #[error("plotters rendering error: {0}")]
    Render(String),
}

/// Generate all three deterministic SVG charts into `<out_dir>/charts/`.
pub fn generate_all_charts(out_dir: &Path, report: &FullEvalReport) -> Result<(), PlotError> {
    let charts_dir = out_dir.join("charts");
    fs::create_dir_all(&charts_dir)?;

    let roc_svg = render_ranging_roc_svg(report)?;
    fs::write(charts_dir.join("ranging_roc.svg"), roc_svg.as_bytes())?;

    let pareto_svg = render_revocation_pareto_svg(report)?;
    fs::write(
        charts_dir.join("revocation_pareto.svg"),
        pareto_svg.as_bytes(),
    )?;

    let cdf_svg = render_latency_cdf_svg(report)?;
    fs::write(charts_dir.join("latency_cdf.svg"), cdf_svg.as_bytes())?;

    Ok(())
}

/// Render `ranging_roc.svg` (NLOS 12 dB ROC: `log10(FAR)` vs. Benign NLOS `FRR`).
fn render_ranging_roc_svg(report: &FullEvalReport) -> Result<String, PlotError> {
    let mut svg = String::new();
    {
        let root = SVGBackend::with_string(&mut svg, (920, 560)).into_drawing_area();
        root.fill(&WHITE)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let mut chart = ChartBuilder::on(&root)
            .caption(
                "UWB Leading-Edge ROC: False-Proximity Rate (FAR) vs. Benign NLOS FRR (12 dB)",
                ("sans-serif", 20),
            )
            .margin(20)
            .x_label_area_size(50)
            .y_label_area_size(70)
            .build_cartesian_2d(0.0_f64..1.0_f64, -9.0_f64..0.0_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        chart
            .configure_mesh()
            .x_desc("Benign NLOS Missed-Detection Rate (FRR)")
            .y_desc("log10(Stochastic False-Proximity Rate FAR)")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let series_specs = [
            (
                RangingProfile::BaselineHrp,
                "BaselineHrp (p_far=0.04)",
                RGBColor(214, 39, 40),
            ),
            (
                RangingProfile::TimeHoppedDsTwr,
                "TimeHoppedDsTwr (p_far=0.0001)",
                RGBColor(31, 119, 180),
            ),
            (
                RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
                "MultiWitnessQuorum (2-of-3)",
                RGBColor(44, 160, 44),
            ),
        ];

        for (profile, label, color) in series_specs {
            let mut pts: Vec<(f64, f64)> = report
                .ranging_roc
                .iter()
                .filter(|r| {
                    !r.is_stratified_sweep
                        && r.profile == profile
                        && (r.nlos_attenuation_db - 12.0).abs() < 1e-6
                })
                .map(|r| {
                    let y = r.analytical_far.max(1e-9).log10().clamp(-9.0, 0.0);
                    (r.analytical_frr.clamp(0.0, 1.0), y)
                })
                .collect();
            pts.sort_by(|a, b| a.0.total_cmp(&b.0));

            chart
                .draw_series(LineSeries::new(pts.clone(), color.stroke_width(3)))
                .map_err(|e| PlotError::Render(e.to_string()))?
                .label(label)
                .legend(move |(x, y)| {
                    PathElement::new(vec![(x, y), (x + 22, y)], color.stroke_width(3))
                });

            chart
                .draw_series(pts.into_iter().map(|p| Circle::new(p, 4, color.filled())))
                .map_err(|e| PlotError::Render(e.to_string()))?;
        }

        chart
            .configure_series_labels()
            .background_style(WHITE.mix(0.85))
            .border_style(BLACK)
            .position(SeriesLabelPosition::LowerLeft)
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        root.present()
            .map_err(|e| PlotError::Render(e.to_string()))?;
    }
    Ok(svg)
}

/// Render `revocation_pareto.svg` (Capability TTL vs. Exposure Window & CRDT Convergence Half-Life).
fn render_revocation_pareto_svg(report: &FullEvalReport) -> Result<String, PlotError> {
    let mut svg = String::new();
    {
        let root = SVGBackend::with_string(&mut svg, (920, 560)).into_drawing_area();
        root.fill(&WHITE)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        // X-axis: log10(TTL seconds) spanning 30s (1.477) to 86400s (4.936).
        // Y-axis: log10(Exposure Window / Half-Life + 1s) spanning 0 to 5.2.
        let mut chart = ChartBuilder::on(&root)
            .caption(
                "Revocation Convergence Pareto (24h WAN Partition): TTL vs. Exposure & CRDT Half-Life",
                ("sans-serif", 19),
            )
            .margin(20)
            .x_label_area_size(50)
            .y_label_area_size(70)
            .build_cartesian_2d(1.3_f64..5.1_f64, 0.0_f64..5.2_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        chart
            .configure_mesh()
            .x_desc("log10(Capability TTL in seconds) [30s, 5m, 1h, 24h]")
            .y_desc("log10(Time in seconds + 1)")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let curves = [
            (
                ProtocolStack::CandidateLocalMesh,
                EncounterDensity::Dense,
                false,
                "CandidateLocalMesh Exposure (Dense)",
                RGBColor(44, 160, 44),
            ),
            (
                ProtocolStack::CandidateLocalMesh,
                EncounterDensity::Sparse,
                false,
                "CandidateLocalMesh Exposure (Sparse)",
                RGBColor(31, 119, 180),
            ),
            (
                ProtocolStack::CandidateLocalMesh,
                EncounterDensity::Dense,
                true,
                "CandidateLocalMesh CRDT Half-Life (Dense)",
                RGBColor(148, 103, 189),
            ),
            (
                ProtocolStack::SpiffeMtls,
                EncounterDensity::Dense,
                false,
                "SpiffeMtls / SpiffeMtlsCedar (No CRDT Gossip)",
                RGBColor(255, 127, 14),
            ),
            (
                ProtocolStack::LocalFabricFido,
                EncounterDensity::Dense,
                false,
                "LocalFabricFido Exposure (Direct Admin Only)",
                RGBColor(214, 39, 40),
            ),
        ];

        for (stack, density, plot_half_life, label, color) in curves {
            let mut pts: Vec<(f64, f64)> = report
                .revocation_pareto
                .iter()
                .filter(|r| {
                    r.stack == stack && r.encounter_density == density && r.partition_hours == 24
                })
                .map(|r| {
                    let x = (r.ttl_sec as f64).log10();
                    let raw_y = if plot_half_life {
                        r.revocation_half_life_s.mean
                    } else {
                        r.exposure_window_s.mean
                    };
                    let y = (raw_y + 1.0).log10().clamp(0.0, 5.2);
                    (x, y)
                })
                .collect();
            pts.sort_by(|a, b| a.0.total_cmp(&b.0));

            chart
                .draw_series(LineSeries::new(pts.clone(), color.stroke_width(3)))
                .map_err(|e| PlotError::Render(e.to_string()))?
                .label(label)
                .legend(move |(x, y)| {
                    PathElement::new(vec![(x, y), (x + 22, y)], color.stroke_width(3))
                });

            chart
                .draw_series(pts.into_iter().map(|p| Circle::new(p, 4, color.filled())))
                .map_err(|e| PlotError::Render(e.to_string()))?;
        }

        chart
            .configure_series_labels()
            .background_style(WHITE.mix(0.85))
            .border_style(BLACK)
            .position(SeriesLabelPosition::UpperLeft)
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        root.present()
            .map_err(|e| PlotError::Render(e.to_string()))?;
    }
    Ok(svg)
}

/// Render `latency_cdf.svg` (Empirical Admission Latency CDF across depths 1, 3, 5, 10, 20).
fn render_latency_cdf_svg(report: &FullEvalReport) -> Result<String, PlotError> {
    let mut svg = String::new();
    {
        let root = SVGBackend::with_string(&mut svg, (920, 560)).into_drawing_area();
        root.fill(&WHITE)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let mut chart = ChartBuilder::on(&root)
            .caption(
                "End-to-End Admission Latency CDF by Delegation Depth (2-of-3 Witness Quorum)",
                ("sans-serif", 20),
            )
            .margin(20)
            .x_label_area_size(50)
            .y_label_area_size(65)
            .build_cartesian_2d(0.0_f64..4.5_f64, 0.0_f64..1.02_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        chart
            .configure_mesh()
            .x_desc("Admission Latency (ms)")
            .y_desc("Cumulative Probability (CDF)")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        // Target SLA threshold reference line at 3.0 ms for depth <= 10.
        chart
            .draw_series(LineSeries::new(
                vec![(3.0, 0.0), (3.0, 1.0)],
                RGBColor(120, 120, 120).stroke_width(2),
            ))
            .map_err(|e| PlotError::Render(e.to_string()))?
            .label("Target p99 <= 3.0 ms (depth <= 10)")
            .legend(|(x, y)| {
                PathElement::new(
                    vec![(x, y), (x + 22, y)],
                    RGBColor(120, 120, 120).stroke_width(2),
                )
            });

        let depth_colors = [
            (1usize, RGBColor(31, 119, 180)),
            (3usize, RGBColor(44, 160, 44)),
            (5usize, RGBColor(255, 127, 14)),
            (10usize, RGBColor(148, 103, 189)),
            (20usize, RGBColor(214, 39, 40)),
        ];

        for (depth, color) in depth_colors {
            if let Some(dist) = report
                .latency_cdfs
                .iter()
                .find(|d| d.delegation_depth == depth)
            {
                let n = dist.samples_us.len().max(1) as f64;
                // Subsample deterministically to ~50 smooth quantile points for crisp SVG.
                let mut pts = Vec::with_capacity(51);
                for q in 0..=50 {
                    let frac = q as f64 / 50.0;
                    let idx = ((n - 1.0) * frac).round() as usize;
                    let x_ms = (dist.samples_us[idx] / 1_000.0).clamp(0.0, 4.5);
                    pts.push((x_ms, frac));
                }
                let label = format!(
                    "Depth {depth} (p50={:.2}ms, p99={:.2}ms)",
                    dist.p50_us / 1_000.0,
                    dist.p99_us / 1_000.0
                );
                chart
                    .draw_series(LineSeries::new(pts, color.stroke_width(3)))
                    .map_err(|e| PlotError::Render(e.to_string()))?
                    .label(label)
                    .legend(move |(x, y)| {
                        PathElement::new(vec![(x, y), (x + 22, y)], color.stroke_width(3))
                    });
            }
        }

        chart
            .configure_series_labels()
            .background_style(WHITE.mix(0.85))
            .border_style(BLACK)
            .position(SeriesLabelPosition::LowerRight)
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        root.present()
            .map_err(|e| PlotError::Render(e.to_string()))?;
    }
    Ok(svg)
}
