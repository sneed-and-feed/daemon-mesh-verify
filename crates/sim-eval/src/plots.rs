//! Deterministic pure-Rust `plotters` SVG chart generation (`--plots`).
//!
//! Emits five byte-reproducible SVG charts under `<out_dir>/charts/`:
//! 1. `ranging_roc.svg`: Stochastic False-Proximity Rate (FAR) vs. Benign NLOS FRR
//!    across `BaselineHrp`, `TimeHoppedDsTwr`, and `MultiWitnessQuorum (2-of-3)`.
//! 2. `revocation_pareto.svg`: Capability TTL vs. Exposure Window & CRDT Revocation
//!    Convergence Half-Life under Sparse vs. Dense encounters (24h WAN partition).
//! 3. `latency_cdf.svg`: Empirical Admission Latency CDF across delegation depths 1–20.
//! 4. `transit_and_correlation.svg`: Nanosecond UWB Distance-Bounding vs. 5 ms Software RTT
//!    and Inter-Witness Correlated Multipath Quorum FAR Degradation (`rho ∈ [0, 0.95]`).
//! 5. `root_recovery.svg`: Owner-Root Compromise Recovery Exposure Window (hours) and
//!    Owner Containment / Split-Brain Freeze (%) across `partition_hours ∈ {0, 6, 24, 72, 168}`.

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

/// Generate all six deterministic SVG charts into `<out_dir>/charts/`.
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

    let transit_svg = render_transit_and_correlation_svg(report)?;
    fs::write(
        charts_dir.join("transit_and_correlation.svg"),
        transit_svg.as_bytes(),
    )?;

    let root_svg = render_root_recovery_svg(report)?;
    fs::write(charts_dir.join("root_recovery.svg"), root_svg.as_bytes())?;

    let radio_svg = render_radio_link_budget_svg(report)?;
    fs::write(
        charts_dir.join("radio_link_budget.svg"),
        radio_svg.as_bytes(),
    )?;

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

/// Render `transit_and_correlation.svg` (2-panel side-by-side chart):
/// - Left: Excess transit delay (`log10(dt_ns + 1)`) vs. acceptance rate comparing UWB 20 ns (`3 m`)
///   against software RTT (`5 ms` / `749.5 km`).
/// - Right: Inter-witness error correlation (`rho ∈ [0, 0.95]`) vs. `log10(Quorum FAR)` across
///   `BaselineHrp` and `TimeHoppedDsTwr` 2-of-3 witness quorums.
fn render_transit_and_correlation_svg(report: &FullEvalReport) -> Result<String, PlotError> {
    let mut svg = String::new();
    {
        let root = SVGBackend::with_string(&mut svg, (1_180, 520)).into_drawing_area();
        root.fill(&WHITE)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let (left, right) = root.split_horizontally(590);

        // Left panel: Transit-delay physical bound sweep.
        let mut left_chart = ChartBuilder::on(&left)
            .caption(
                "Physical Transit-Delay Bound: UWB (20 ns) vs. Software RTT (5 ms)",
                ("sans-serif", 16),
            )
            .margin(18)
            .x_label_area_size(48)
            .y_label_area_size(60)
            .build_cartesian_2d(0.0_f64..4.2_f64, -0.05_f64..1.08_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        left_chart
            .configure_mesh()
            .x_desc("log10(Excess Transit Delay ns + 1) [0 ns .. 10 us]")
            .y_desc("Bound Acceptance Rate")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let delay_series = [
            (
                "UwbDistanceBound_20ns_3m",
                "UWB Distance Bound (20 ns / 3 m)",
                RGBColor(44, 160, 44),
            ),
            (
                "SoftwareRtt_5ms",
                "Software RTT Ceiling (5 ms / 749 km)",
                RGBColor(214, 39, 40),
            ),
        ];

        for (profile, label, color) in delay_series {
            let mut pts: Vec<(f64, f64)> = report
                .transit_and_correlation
                .iter()
                .filter(|r| r.sweep_kind == "transit_delay_bound" && r.profile == profile)
                .map(|r| {
                    let x = (r.excess_delay_ns + 1.0).log10().clamp(0.0, 4.2);
                    let y = r.acceptance_rate.mean.clamp(0.0, 1.0);
                    (x, y)
                })
                .collect();
            pts.sort_by(|a, b| a.0.total_cmp(&b.0));

            left_chart
                .draw_series(LineSeries::new(pts.clone(), color.stroke_width(3)))
                .map_err(|e| PlotError::Render(e.to_string()))?
                .label(label)
                .legend(move |(x, y)| {
                    PathElement::new(vec![(x, y), (x + 20, y)], color.stroke_width(3))
                });

            left_chart
                .draw_series(pts.into_iter().map(|p| Circle::new(p, 4, color.filled())))
                .map_err(|e| PlotError::Render(e.to_string()))?;
        }

        left_chart
            .configure_series_labels()
            .background_style(WHITE.mix(0.85))
            .border_style(BLACK)
            .position(SeriesLabelPosition::LowerLeft)
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        // Right panel: Correlated multipath 2-of-3 quorum FAR degradation vs. rho.
        let mut right_chart = ChartBuilder::on(&right)
            .caption(
                "Correlated Multipath Quorum Degradation (2-of-3 Witnesses)",
                ("sans-serif", 16),
            )
            .margin(18)
            .x_label_area_size(48)
            .y_label_area_size(68)
            .build_cartesian_2d(0.0_f64..1.0_f64, -8.0_f64..-1.0_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        right_chart
            .configure_mesh()
            .x_desc("Inter-Witness Error Correlation (rho)")
            .y_desc("log10(2-of-3 Quorum FAR)")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let corr_series = [
            (
                "BaselineHrp_2of3",
                "BaselineHrp 2-of-3 (p_far=0.04)",
                RGBColor(255, 127, 14),
            ),
            (
                "TimeHoppedDsTwr_2of3",
                "TimeHoppedDsTwr 2-of-3 (p_far=1e-4)",
                RGBColor(31, 119, 180),
            ),
        ];

        for (profile, label, color) in corr_series {
            let mut pts: Vec<(f64, f64)> = report
                .transit_and_correlation
                .iter()
                .filter(|r| r.sweep_kind == "correlated_quorum_far" && r.profile == profile)
                .map(|r| {
                    let y = r.analytical_rate.max(1e-8).log10().clamp(-8.0, -1.0);
                    (r.correlation_rho.clamp(0.0, 1.0), y)
                })
                .collect();
            pts.sort_by(|a, b| a.0.total_cmp(&b.0));

            right_chart
                .draw_series(LineSeries::new(pts.clone(), color.stroke_width(3)))
                .map_err(|e| PlotError::Render(e.to_string()))?
                .label(label)
                .legend(move |(x, y)| {
                    PathElement::new(vec![(x, y), (x + 20, y)], color.stroke_width(3))
                });

            right_chart
                .draw_series(pts.into_iter().map(|p| Circle::new(p, 4, color.filled())))
                .map_err(|e| PlotError::Render(e.to_string()))?;
        }

        // Single-link asymptote reference lines (p_far = 0.04 and p_far = 1e-4).
        let asymp_color = RGBColor(120, 120, 120);
        right_chart
            .draw_series(LineSeries::new(
                vec![(0.0, 0.04_f64.log10()), (1.0, 0.04_f64.log10())],
                asymp_color.stroke_width(1),
            ))
            .map_err(|e| PlotError::Render(e.to_string()))?
            .label("Single-link asymptote (rho -> 1)")
            .legend(move |(x, y)| {
                PathElement::new(vec![(x, y), (x + 20, y)], asymp_color.stroke_width(1))
            });
        right_chart
            .draw_series(LineSeries::new(
                vec![(0.0, 1e-4_f64.log10()), (1.0, 1e-4_f64.log10())],
                asymp_color.stroke_width(1),
            ))
            .map_err(|e| PlotError::Render(e.to_string()))?;

        right_chart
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

/// Render `root_recovery.svg` (2-panel side-by-side chart):
/// - Left: Root fault exposure / recovery latency (hours) vs. partition duration (`0..168 h`),
///   contrasting 0-epoch `OwnerSuccessorFastPath` against 72-epoch `GuardianQuorumRecovery`
///   and the honest `ByzantineRootHolder_IsolatedPartition` losing curve.
/// - Right: Owner containment / race win rate (%) & deterministic `SplitBrainPartition`
///   `Tier::High` freeze rate (%) across `partition_hours ∈ {0, 6, 24, 72, 168}`.
fn render_root_recovery_svg(report: &FullEvalReport) -> Result<String, PlotError> {
    let mut svg = String::new();
    {
        let root = SVGBackend::with_string(&mut svg, (1_180, 520)).into_drawing_area();
        root.fill(&WHITE)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let (left, right) = root.split_horizontally(590);

        // Left panel: Exposure / Recovery Latency (hours) vs. Partition Duration (hours).
        let mut left_chart = ChartBuilder::on(&left)
            .caption(
                "Root Rotation Exposure Window vs. Partition Duration (0..168 h)",
                ("sans-serif", 16),
            )
            .margin(18)
            .x_label_area_size(48)
            .y_label_area_size(64)
            .build_cartesian_2d(0.0_f64..175.0_f64, 0.0_f64..260.0_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        left_chart
            .configure_mesh()
            .x_desc("Network / Isolation Partition Duration (hours)")
            .y_desc("Exposure / Recovery Latency (hours)")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let ref_color = RGBColor(120, 120, 120);
        left_chart
            .draw_series(LineSeries::new(
                vec![(0.0, 72.0), (175.0, 72.0)],
                ref_color.stroke_width(2),
            ))
            .map_err(|e| PlotError::Render(e.to_string()))?
            .label("72-epoch Guardian Challenge Window (72 h)")
            .legend(move |(x, y)| {
                PathElement::new(vec![(x, y), (x + 20, y)], ref_color.stroke_width(2))
            });

        let exposure_series = [
            (
                "OwnerSuccessorFastPath",
                "OwnerSuccessorFastPath (0-ep, Mesh Gossip)",
                RGBColor(44, 160, 44),
            ),
            (
                "ByzantineRootHolder_SuccessorRace",
                "ByzantineRootHolder Successor Race (0-ep)",
                RGBColor(31, 119, 180),
            ),
            (
                "GuardianQuorumRecovery_LostRoot",
                "GuardianQuorumRecovery Lost Root (72-ep)",
                RGBColor(255, 127, 14),
            ),
            (
                "ByzantineRootHolder_IsolatedPartition",
                "ByzantineRootHolder Isolated Device (No Gossip)",
                RGBColor(214, 39, 40),
            ),
        ];

        for (regime, label, color) in exposure_series {
            let mut pts: Vec<(f64, f64)> = report
                .root_recovery
                .iter()
                .filter(|r| r.regime == regime)
                .map(|r| {
                    (
                        r.partition_hours as f64,
                        r.exposure_window_hours.mean.clamp(0.0, 260.0),
                    )
                })
                .collect();
            pts.sort_by(|a, b| a.0.total_cmp(&b.0));

            left_chart
                .draw_series(LineSeries::new(pts.clone(), color.stroke_width(3)))
                .map_err(|e| PlotError::Render(e.to_string()))?
                .label(label)
                .legend(move |(x, y)| {
                    PathElement::new(vec![(x, y), (x + 20, y)], color.stroke_width(3))
                });

            left_chart
                .draw_series(pts.into_iter().map(|p| Circle::new(p, 4, color.filled())))
                .map_err(|e| PlotError::Render(e.to_string()))?;
        }

        left_chart
            .configure_series_labels()
            .background_style(WHITE.mix(0.85))
            .border_style(BLACK)
            .position(SeriesLabelPosition::UpperLeft)
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        // Right panel: Containment / Race Win Rate (%) & Split-Brain Freeze (%) vs. Partition Duration.
        let mut right_chart = ChartBuilder::on(&right)
            .caption(
                "Owner Containment, Race Win & Split-Brain Freeze (%) vs. Partition",
                ("sans-serif", 16),
            )
            .margin(18)
            .x_label_area_size(48)
            .y_label_area_size(64)
            .build_cartesian_2d(0.0_f64..175.0_f64, -5.0_f64..108.0_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        right_chart
            .configure_mesh()
            .x_desc("Network / Isolation Partition Duration (hours)")
            .y_desc("Containment / Freeze Rate (%)")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let containment_series = [
            (
                "OwnerSuccessorFastPath",
                false,
                "OwnerSuccessorFastPath Containment (%)",
                RGBColor(44, 160, 44),
            ),
            (
                "SplitBrainPartition",
                true,
                "SplitBrainPartition Tier::High Freeze (%)",
                RGBColor(148, 103, 189),
            ),
            (
                "ByzantineRootHolder_IsolatedPartition",
                false,
                "ByzantineRootHolder Isolated Partition (%)",
                RGBColor(255, 127, 14),
            ),
            (
                "ByzantineRootHolder_GuardianRace_NoSuccessor",
                false,
                "GuardianRace No-Successor Win (%) [Veto]",
                RGBColor(214, 39, 40),
            ),
        ];

        for (regime, plot_freeze, label, color) in containment_series {
            let mut pts: Vec<(f64, f64)> = report
                .root_recovery
                .iter()
                .filter(|r| r.regime == regime)
                .map(|r| {
                    let y = if plot_freeze {
                        r.high_tier_freeze_pct.mean
                    } else {
                        r.owner_containment_pct.mean
                    };
                    (r.partition_hours as f64, y.clamp(0.0, 100.0))
                })
                .collect();
            pts.sort_by(|a, b| a.0.total_cmp(&b.0));

            right_chart
                .draw_series(LineSeries::new(pts.clone(), color.stroke_width(3)))
                .map_err(|e| PlotError::Render(e.to_string()))?
                .label(label)
                .legend(move |(x, y)| {
                    PathElement::new(vec![(x, y), (x + 20, y)], color.stroke_width(3))
                });

            right_chart
                .draw_series(pts.into_iter().map(|p| Circle::new(p, 4, color.filled())))
                .map_err(|e| PlotError::Render(e.to_string()))?;
        }

        right_chart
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

/// Render `radio_link_budget.svg`: side-by-side BLE 5.x vs. IEEE 802.15.4z HPRF UWB
/// transfer latency (log10 us vs. 5 ms witness RTT budget) and PDU fragmentation across
/// the 7 standard v0.0.8 ClassicBle / PostQuantum / witness workloads.
fn render_radio_link_budget_svg(report: &FullEvalReport) -> Result<String, PlotError> {
    let mut svg = String::new();
    {
        let root = SVGBackend::with_string(&mut svg, (1280, 560)).into_drawing_area();
        root.fill(&WHITE)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        let (left, right) = root.split_horizontally(640);

        let workloads = [
            ("witness_echo_128b", "Wit 128B"),
            ("classic_ble_gossip_256b", "Gossip 256B"),
            ("classic_ble_warm_640b", "Warm 640B"),
            ("classic_ble_cold_1280b", "Cold 1280B"),
            ("pq_cid_announce_256b", "PQ-Ann 256B"),
            ("pq_warm_8192b", "PQ-W 8KiB"),
            ("pq_cold_16384b", "PQ-C 16KiB"),
        ];

        let profile_specs = [
            (
                "Ble5ExtAdv",
                "BLE 5 ExtAdv (255B, 1M)",
                RGBColor(214, 39, 40),
            ),
            (
                "Ble5Gatt244",
                "BLE 5 GATT-244 (15ms CI)",
                RGBColor(255, 127, 14),
            ),
            (
                "Ble5Gatt495",
                "BLE 5 GATT-495 (7.5ms CI)",
                RGBColor(31, 119, 180),
            ),
            (
                "Uwb802154zHprf",
                "802.15.4z HPRF UWB (1023B, 27.2M)",
                RGBColor(44, 160, 44),
            ),
        ];

        // Left panel: log10(Expected Latency in us) across the 7 workloads.
        let mut left_chart = ChartBuilder::on(&left)
            .caption(
                "BLE 5.x vs. 802.15.4z UWB Expected Transfer Latency (log10 us)",
                ("sans-serif", 16),
            )
            .margin(18)
            .x_label_area_size(52)
            .y_label_area_size(64)
            .build_cartesian_2d(-0.3_f64..6.3_f64, 1.5_f64..6.2_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        left_chart
            .configure_mesh()
            .x_labels(7)
            .x_label_formatter(&|x| {
                let idx = x.round() as isize;
                if (0..workloads.len() as isize).contains(&idx) && (x - idx as f64).abs() < 0.25 {
                    workloads[idx as usize].1.to_owned()
                } else {
                    String::new()
                }
            })
            .x_desc("Protocol Workload (ClassicBle vs. PostQuantum Fixed Cells)")
            .y_desc("log10(Expected Latency us)")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        // 5 ms (5,000 us) witness RTT ceiling reference line.
        let rtt_log10 = 5_000.0_f64.log10();
        left_chart
            .draw_series(LineSeries::new(
                vec![(-0.3, rtt_log10), (6.3, rtt_log10)],
                BLACK.mix(0.6).stroke_width(2),
            ))
            .map_err(|e| PlotError::Render(e.to_string()))?
            .label("5 ms Witness RTT Budget (3.70)")
            .legend(|(x, y)| {
                PathElement::new(vec![(x, y), (x + 20, y)], BLACK.mix(0.6).stroke_width(2))
            });

        for (profile, label, color) in profile_specs {
            let pts: Vec<(f64, f64)> = workloads
                .iter()
                .enumerate()
                .filter_map(|(idx, (wl, _))| {
                    report
                        .radio_link_budget
                        .iter()
                        .find(|r| r.profile_name == profile && r.workload_name == *wl)
                        .map(|r| {
                            let y = (r.expected_latency_us.max(1) as f64)
                                .log10()
                                .clamp(1.5, 6.2);
                            (idx as f64, y)
                        })
                })
                .collect();

            left_chart
                .draw_series(LineSeries::new(pts.clone(), color.stroke_width(3)))
                .map_err(|e| PlotError::Render(e.to_string()))?
                .label(label)
                .legend(move |(x, y)| {
                    PathElement::new(vec![(x, y), (x + 20, y)], color.stroke_width(3))
                });

            left_chart
                .draw_series(pts.into_iter().map(|p| Circle::new(p, 4, color.filled())))
                .map_err(|e| PlotError::Render(e.to_string()))?;
        }

        left_chart
            .configure_series_labels()
            .background_style(WHITE.mix(0.85))
            .border_style(BLACK)
            .position(SeriesLabelPosition::UpperLeft)
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        // Right panel: PDU Fragmentation Count across the 7 workloads.
        let mut right_chart = ChartBuilder::on(&right)
            .caption(
                "Link-Layer PDU Fragmentation Count per Frame (ClassicBle vs. PQ)",
                ("sans-serif", 16),
            )
            .margin(18)
            .x_label_area_size(52)
            .y_label_area_size(64)
            .build_cartesian_2d(-0.3_f64..6.3_f64, 0.0_f64..72.0_f64)
            .map_err(|e| PlotError::Render(e.to_string()))?;

        right_chart
            .configure_mesh()
            .x_labels(7)
            .x_label_formatter(&|x| {
                let idx = x.round() as isize;
                if (0..workloads.len() as isize).contains(&idx) && (x - idx as f64).abs() < 0.25 {
                    workloads[idx as usize].1.to_owned()
                } else {
                    String::new()
                }
            })
            .x_desc("Protocol Workload (ClassicBle vs. PostQuantum Fixed Cells)")
            .y_desc("Link-Layer PDU Count per Frame")
            .draw()
            .map_err(|e| PlotError::Render(e.to_string()))?;

        for (profile, label, color) in profile_specs {
            let pts: Vec<(f64, f64)> = workloads
                .iter()
                .enumerate()
                .filter_map(|(idx, (wl, _))| {
                    report
                        .radio_link_budget
                        .iter()
                        .find(|r| r.profile_name == profile && r.workload_name == *wl)
                        .map(|r| (idx as f64, (r.pdu_count as f64).clamp(0.0, 72.0)))
                })
                .collect();

            right_chart
                .draw_series(LineSeries::new(pts.clone(), color.stroke_width(3)))
                .map_err(|e| PlotError::Render(e.to_string()))?
                .label(label)
                .legend(move |(x, y)| {
                    PathElement::new(vec![(x, y), (x + 20, y)], color.stroke_width(3))
                });

            right_chart
                .draw_series(pts.into_iter().map(|p| Circle::new(p, 4, color.filled())))
                .map_err(|e| PlotError::Render(e.to_string()))?;
        }

        right_chart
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
