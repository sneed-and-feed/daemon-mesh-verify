//! Deterministic pure-integer BLE 5.x & IEEE 802.15.4z HPRF UWB link-budget simulator.
//!
//! All latency, fragmentation, retransmission, Time-of-Flight (ToF), and energy calculations
//! use pure `u64`/`u128` fixed-point integer arithmetic (nanoseconds, microseconds, microjoules,
//! and basis points) with zero floating-point operations, guaranteeing bit-identical outputs
//! across Linux, macOS, Windows, and Miri.

use serde::{Deserialize, Serialize};

/// Basis-points denominator (`10_000 bps = 100.00%`).
pub const BPS_SCALE: u64 = 10_000;
/// Maximum supported packet error rate in basis points (`95.00%`), preventing zero-denominator division.
pub const MAX_PER_BPS: u32 = 9_500;

/// Speed of light in vacuum (`299,792,458 m/s`).
const SPEED_OF_LIGHT_M_PER_S: u128 = 299_792_458;

/// Maximum payload bytes per Bluetooth 5.x Extended Advertising (`AUX_ADV_IND`/`AUX_CHAIN_IND`) PDU.
pub const BLE5_EXT_ADV_MAX_PAYLOAD_BYTES: u64 = 255;
/// Maximum ATT payload bytes per BLE 5.x GATT notification/write at 247-byte MTU (`247 - 3 = 244 B`).
pub const BLE5_GATT_244_MAX_PAYLOAD_BYTES: u64 = 244;
/// Maximum ATT payload bytes per BLE 5.x GATT notification/write at 498-byte MTU (`498 - 3 = 495 B`).
pub const BLE5_GATT_495_MAX_PAYLOAD_BYTES: u64 = 495;
/// Maximum IEEE 802.15.4z HPRF UWB PSDU payload bytes per frame.
pub const UWB_802154Z_HPRF_MAX_PAYLOAD_BYTES: u64 = 1023;

/// Default BLE 5.x GATT 244 connection interval (`15 ms` in nanoseconds).
pub const BLE5_GATT_244_CONN_INTERVAL_NS: u64 = 15_000_000;
/// Default BLE 5.x GATT 495 connection interval (`7.5 ms` in nanoseconds, BLE minimum).
pub const BLE5_GATT_495_CONN_INTERVAL_NS: u64 = 7_500_000;
/// Default BLE 5.x Extended Advertising retransmission event interval (`20 ms` in nanoseconds).
pub const BLE5_EXT_ADV_RETX_INTERVAL_NS: u64 = 20_000_000;

/// IEEE 802.15.4z HPRF nominal data rate (`27.24 Mbps` in bits/sec).
pub const UWB_HPRF_BITRATE_BPS: u64 = 27_240_000;
/// IEEE 802.15.4z HPRF SHR (SYNC + SFD) + STS + PHR duration (`128 us` in nanoseconds).
pub const UWB_HPRF_PREAMBLE_STS_NS: u64 = 128_000;
/// IEEE 802.15.4z HPRF inter-frame spacing (`20 us` in nanoseconds).
pub const UWB_HPRF_IFS_NS: u64 = 20_000;
/// IEEE 802.15.4z MAC header + security trailer + FCS per frame (bytes).
const UWB_HPRF_MAC_OVERHEAD_BYTES: u64 = 16;

/// BLE 5.x LE 1M PHY serialization time (`8 us/byte = 8,000 ns/byte`).
const BLE_1M_NS_PER_BYTE: u64 = 8_000;
/// BLE 5.x LE 2M PHY serialization time (`4 us/byte = 4,000 ns/byte`).
const BLE_2M_NS_PER_BYTE: u64 = 4_000;
/// BLE 5.x Extended Advertising per-PDU framing overhead (`10 B` preamble/AA/header/CRC + `150 us` T_IFS).
const BLE_EXT_ADV_PDU_OVERHEAD_NS: u64 = 10 * BLE_1M_NS_PER_BYTE + 150_000;
/// BLE 5.x Extended Advertising minimum auxiliary frame space (`T_MAFS = 300 us`).
const BLE_EXT_ADV_MAFS_NS: u64 = 300_000;
/// BLE 5.x GATT per-PDU framing + ACK overhead on 2M PHY (`14 B` LL/L2CAP/ATT/CRC + `2 * 150 us` T_IFS + `44 us` ACK).
const BLE_GATT_2M_PDU_OVERHEAD_NS: u64 = 14 * BLE_2M_NS_PER_BYTE + 300_000 + 44_000;
/// Maximum BLE 5.x GATT data PDUs transferred per connection event before waiting for the next interval.
const BLE_GATT_PDUS_PER_CONN_INTERVAL: u64 = 4;

/// Active BLE 5.x transceiver power (`18 mW`, representative nRF52/nRF53 class @ 3.0 V).
const BLE_ACTIVE_POWER_MW: u64 = 18;
/// BLE 5.x per-event radio wake/crystal-stabilization energy overhead (`10 uJ`).
const BLE_WAKE_ENERGY_UJ: u64 = 10;
/// Active IEEE 802.15.4z HPRF UWB transceiver power (`180 mW`, representative DW3000 class @ 3.0 V).
const UWB_ACTIVE_POWER_MW: u64 = 180;

/// Default witness RTT ceiling used for BLE vs UWB comparison (`5 ms = 5,000,000 ns`).
pub const DEFAULT_WITNESS_RTT_BUDGET_NS: u64 = 5_000_000;

/// Standard v0.0.8 frame workload sizes (bytes).
pub const WORKLOAD_WITNESS_ECHO_BYTES: u64 = 128;
pub const WORKLOAD_CLASSIC_GOSSIP_BYTES: u64 = 256;
pub const WORKLOAD_CLASSIC_WARM_BYTES: u64 = 640;
pub const WORKLOAD_CLASSIC_COLD_BYTES: u64 = 1_280;
pub const WORKLOAD_PQ_CID_ANNOUNCE_BYTES: u64 = 256;
pub const WORKLOAD_PQ_WARM_BYTES: u64 = 8_192;
pub const WORKLOAD_PQ_COLD_BYTES: u64 = 16_384;

/// Physical/link-layer radio profile for deterministic latency, fragmentation, and energy modeling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RadioLinkProfile {
    /// Bluetooth 5.x Extended Advertising (`255 B` adv PDU, `1 Mbps` LE 1M/Coded PHY).
    Ble5ExtAdv {
        /// Per-PDU packet error rate in basis points (`0..=9_500`; `100` = 1.00%).
        per_bps: u32,
    },
    /// Bluetooth 5.x GATT (`244 B` ATT payload, `15 ms` connection interval, `2 Mbps` PHY).
    Ble5Gatt244 {
        /// Per-PDU packet error rate in basis points (`0..=9_500`).
        per_bps: u32,
    },
    /// Bluetooth 5.x GATT large-MTU (`495 B` ATT payload, `7.5 ms` connection interval, `2 Mbps` PHY).
    Ble5Gatt495 {
        /// Per-PDU packet error rate in basis points (`0..=9_500`).
        per_bps: u32,
    },
    /// IEEE 802.15.4z HPRF UWB (`1023 B` HPRF frame payload, `27.24 Mbps`, ToF + serialization vs `max_bound_rtt_ns`).
    Uwb802154zHprf {
        /// Per-frame packet error rate in basis points (`0..=9_500`).
        per_bps: u32,
        /// Physical one-way peer distance in centimeters (e.g., `300` cm = 3.0 m).
        distance_cm: u64,
        /// Maximum permitted witness RTT budget in nanoseconds (compared against ToF + serialization latency).
        max_bound_rtt_ns: u64,
    },
}

impl RadioLinkProfile {
    /// Canonical human-readable profile identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ble5ExtAdv { .. } => "Ble5ExtAdv",
            Self::Ble5Gatt244 { .. } => "Ble5Gatt244",
            Self::Ble5Gatt495 { .. } => "Ble5Gatt495",
            Self::Uwb802154zHprf { .. } => "Uwb802154zHprf",
        }
    }

    /// Maximum single-PDU payload size in bytes for this radio profile.
    #[must_use]
    pub const fn max_payload_bytes(self) -> u64 {
        match self {
            Self::Ble5ExtAdv { .. } => BLE5_EXT_ADV_MAX_PAYLOAD_BYTES,
            Self::Ble5Gatt244 { .. } => BLE5_GATT_244_MAX_PAYLOAD_BYTES,
            Self::Ble5Gatt495 { .. } => BLE5_GATT_495_MAX_PAYLOAD_BYTES,
            Self::Uwb802154zHprf { .. } => UWB_802154Z_HPRF_MAX_PAYLOAD_BYTES,
        }
    }

    /// Clamped packet error rate in basis points (`0..=MAX_PER_BPS`).
    #[must_use]
    pub const fn clamped_per_bps(self) -> u64 {
        let raw = match self {
            Self::Ble5ExtAdv { per_bps }
            | Self::Ble5Gatt244 { per_bps }
            | Self::Ble5Gatt495 { per_bps }
            | Self::Uwb802154zHprf { per_bps, .. } => per_bps,
        };
        if raw > MAX_PER_BPS {
            MAX_PER_BPS as u64
        } else {
            raw as u64
        }
    }
}

/// Deterministic fixed-point metrics for transferring a single protocol frame over a radio link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameTransferMetrics {
    pub profile_name: String,
    pub workload_name: String,
    pub frame_bytes: u64,
    pub pdu_count: u64,
    pub fits_single_frame: bool,
    pub expected_latency_us: u64,
    pub p95_latency_us: u64,
    pub energy_uj: u64,
    pub within_witness_rtt_budget: bool,
}

#[inline]
const fn div_ceil_u128(num: u128, den: u128) -> u128 {
    if num == 0 { 0 } else { (num - 1) / den + 1 }
}

/// Pure-integer square root (`floor(sqrt(n))`) using binary restoring method.
#[inline]
const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// Exact integer round-trip Time-of-Flight (ToF) in nanoseconds for a given one-way distance in centimeters.
///
/// Computes `round(2 * distance_cm * 10^7 / 299_792_458)`:
/// - `distance_cm = 0` -> `0 ns`
/// - `distance_cm = 150` (1.5 m) -> `10 ns`
/// - `distance_cm = 300` (3.0 m) -> `20 ns`
#[must_use]
pub const fn uwb_round_trip_tof_ns(distance_cm: u64) -> u64 {
    let numerator = (distance_cm as u128) * 2 * 10_000_000 + (SPEED_OF_LIGHT_M_PER_S / 2);
    (numerator / SPEED_OF_LIGHT_M_PER_S) as u64
}

/// Deterministic, monotonic pure-integer 95th-percentile extra retransmission count
/// for `pdu_count` PDUs under independent per-PDU loss probability `per_bps / 10_000`.
///
/// Uses a closed-form Negative Binomial normal-tail bound (`mean + 1.645 * sigma`)
/// combined with the exact geometric tail check for `pdu_count >= 1`, ensuring:
/// - `0` when `per_bps == 0` or `pdu_count == 0`
/// - Monotonically non-decreasing in both `pdu_count` and `per_bps`
/// - Zero floating-point operations and O(1) execution under Miri.
#[must_use]
fn p95_retransmissions(pdu_count: u64, per_bps: u64) -> u64 {
    if pdu_count == 0 || per_bps == 0 {
        return 0;
    }
    let p = per_bps as u128;
    let q = (BPS_SCALE as u128) - p;
    let m = pdu_count as u128;

    // Mean retransmissions scaled by 10_000: E[R] * 10_000 = M * p * 10_000 / q
    let mean_scaled = div_ceil_u128(m * p * (BPS_SCALE as u128), q);

    // Variance scaled by 10_000^2: Var[R] * 10_000^2 = M * p * 10_000^3 / q^2
    let scale = BPS_SCALE as u128;
    let var_scaled = div_ceil_u128(m * p * scale * scale * scale, q * q);
    let sigma_scaled = isqrt_u128(var_scaled);

    // 1.645 * sigma (z_0.95 = 1645 / 1000) in 10_000-scaled fixed point.
    let tail_scaled = div_ceil_u128(sigma_scaled * 1_645, 1_000);
    let nb_p95 = div_ceil_u128(mean_scaled + tail_scaled, scale) as u64;

    // Exact geometric upper-tail floor for single-PDU worst case: smallest r such that p^(r+1) <= 0.05.
    let mut geom_r = 0u64;
    let mut fail_prob_bps = p;
    while fail_prob_bps > 500 && geom_r < 64 {
        geom_r += 1;
        fail_prob_bps = div_ceil_u128(fail_prob_bps * p, scale);
    }

    nb_p95.max(geom_r)
}

/// Evaluate deterministic fragmentation, latency, energy, and witness RTT compliance
/// for transferring `frame_bytes` under `profile`.
#[must_use]
pub fn evaluate_radio_link(
    profile: RadioLinkProfile,
    workload_name: &str,
    frame_bytes: u64,
) -> FrameTransferMetrics {
    let profile_name = profile.name().to_owned();
    let max_payload = profile.max_payload_bytes();

    if frame_bytes == 0 {
        return FrameTransferMetrics {
            profile_name,
            workload_name: workload_name.to_owned(),
            frame_bytes: 0,
            pdu_count: 0,
            fits_single_frame: true,
            expected_latency_us: 0,
            p95_latency_us: 0,
            energy_uj: 0,
            within_witness_rtt_budget: true,
        };
    }

    let pdu_count = frame_bytes.div_ceil(max_payload);
    let fits_single_frame = pdu_count <= 1;
    let p_bps = profile.clamped_per_bps() as u128;
    let q_bps = (BPS_SCALE as u128) - p_bps;
    let scale = BPS_SCALE as u128;
    let retx_p95 = p95_retransmissions(pdu_count, profile.clamped_per_bps()) as u128;

    let (expected_latency_ns, p95_latency_ns, energy_uj, rtt_budget_ns) = match profile {
        RadioLinkProfile::Ble5ExtAdv { .. } => {
            let base_air_ns = (frame_bytes as u128) * (BLE_1M_NS_PER_BYTE as u128)
                + (pdu_count as u128) * (BLE_EXT_ADV_PDU_OVERHEAD_NS as u128);
            let chain_mafs_ns =
                (pdu_count.saturating_sub(1) as u128) * (BLE_EXT_ADV_MAFS_NS as u128);
            let expected_air_ns = div_ceil_u128(base_air_ns * scale, q_bps);
            let expected_retx_wait_ns = div_ceil_u128(
                (pdu_count as u128) * p_bps * (BLE5_EXT_ADV_RETX_INTERVAL_NS as u128),
                q_bps,
            );
            let expected_ns = expected_air_ns + chain_mafs_ns + expected_retx_wait_ns;

            let max_pdu_air_ns = (BLE5_EXT_ADV_MAX_PAYLOAD_BYTES as u128)
                * (BLE_1M_NS_PER_BYTE as u128)
                + (BLE_EXT_ADV_PDU_OVERHEAD_NS as u128);
            let p95_ns = (base_air_ns
                + chain_mafs_ns
                + retx_p95 * (max_pdu_air_ns + BLE5_EXT_ADV_RETX_INTERVAL_NS as u128))
                .max(expected_ns);

            let expected_events = 1u128 + div_ceil_u128((pdu_count as u128) * p_bps, q_bps);
            let energy = div_ceil_u128(expected_air_ns * (BLE_ACTIVE_POWER_MW as u128), 1_000_000)
                + expected_events * (BLE_WAKE_ENERGY_UJ as u128);

            (expected_ns, p95_ns, energy, DEFAULT_WITNESS_RTT_BUDGET_NS)
        }
        RadioLinkProfile::Ble5Gatt244 { .. } | RadioLinkProfile::Ble5Gatt495 { .. } => {
            let conn_interval_ns = match profile {
                RadioLinkProfile::Ble5Gatt244 { .. } => BLE5_GATT_244_CONN_INTERVAL_NS as u128,
                RadioLinkProfile::Ble5Gatt495 { .. } => BLE5_GATT_495_CONN_INTERVAL_NS as u128,
                _ => unreachable!(),
            };
            let base_air_ns = (frame_bytes as u128) * (BLE_2M_NS_PER_BYTE as u128)
                + (pdu_count as u128) * (BLE_GATT_2M_PDU_OVERHEAD_NS as u128);
            let expected_air_ns = div_ceil_u128(base_air_ns * scale, q_bps);

            let base_cis = pdu_count.div_ceil(BLE_GATT_PDUS_PER_CONN_INTERVAL) as u128;
            let base_ci_wait_ns =
                conn_interval_ns / 2 + base_cis.saturating_sub(1) * conn_interval_ns;
            let expected_retx_ci_ns =
                div_ceil_u128((pdu_count as u128) * p_bps * conn_interval_ns, q_bps);
            let expected_ns = base_ci_wait_ns + expected_retx_ci_ns + expected_air_ns;

            let max_pdu_air_ns = (max_payload as u128) * (BLE_2M_NS_PER_BYTE as u128)
                + (BLE_GATT_2M_PDU_OVERHEAD_NS as u128);
            let p95_ci_wait_ns =
                conn_interval_ns + (base_cis.saturating_sub(1) + retx_p95) * conn_interval_ns;
            let p95_ns =
                (p95_ci_wait_ns + base_air_ns + retx_p95 * max_pdu_air_ns).max(expected_ns);

            let expected_events = base_cis + div_ceil_u128((pdu_count as u128) * p_bps, q_bps);
            let energy = div_ceil_u128(expected_air_ns * (BLE_ACTIVE_POWER_MW as u128), 1_000_000)
                + expected_events * (BLE_WAKE_ENERGY_UJ as u128);

            (expected_ns, p95_ns, energy, DEFAULT_WITNESS_RTT_BUDGET_NS)
        }
        RadioLinkProfile::Uwb802154zHprf {
            distance_cm,
            max_bound_rtt_ns,
            ..
        } => {
            let tof_rtt_ns = uwb_round_trip_tof_ns(distance_cm) as u128;
            let total_wire_bytes =
                (frame_bytes as u128) + (pdu_count as u128) * (UWB_HPRF_MAC_OVERHEAD_BYTES as u128);
            let ser_ns = div_ceil_u128(
                total_wire_bytes * 8 * 1_000_000_000,
                UWB_HPRF_BITRATE_BPS as u128,
            );
            let base_air_ns = ser_ns + (pdu_count as u128) * (UWB_HPRF_PREAMBLE_STS_NS as u128);
            let base_ifs_ns = (pdu_count.saturating_sub(1) as u128) * (UWB_HPRF_IFS_NS as u128);

            let expected_air_ns = div_ceil_u128(base_air_ns * scale, q_bps);
            let expected_retx_ifs_ns = div_ceil_u128(
                (pdu_count as u128) * p_bps * (UWB_HPRF_IFS_NS as u128),
                q_bps,
            );
            let expected_ns = tof_rtt_ns + expected_air_ns + base_ifs_ns + expected_retx_ifs_ns;

            let max_pdu_wire_bytes =
                (UWB_802154Z_HPRF_MAX_PAYLOAD_BYTES + UWB_HPRF_MAC_OVERHEAD_BYTES) as u128;
            let max_pdu_air_ns = div_ceil_u128(
                max_pdu_wire_bytes * 8 * 1_000_000_000,
                UWB_HPRF_BITRATE_BPS as u128,
            ) + (UWB_HPRF_PREAMBLE_STS_NS as u128);
            let p95_ns = (tof_rtt_ns
                + base_air_ns
                + base_ifs_ns
                + retx_p95 * (max_pdu_air_ns + UWB_HPRF_IFS_NS as u128))
                .max(expected_ns);

            let energy = div_ceil_u128(expected_air_ns * (UWB_ACTIVE_POWER_MW as u128), 1_000_000);

            (expected_ns, p95_ns, energy, max_bound_rtt_ns)
        }
    };

    let expected_latency_us = div_ceil_u128(expected_latency_ns, 1_000) as u64;
    let p95_latency_us = div_ceil_u128(p95_latency_ns, 1_000) as u64;
    let within_witness_rtt_budget = expected_latency_ns <= (rtt_budget_ns as u128);

    FrameTransferMetrics {
        profile_name,
        workload_name: workload_name.to_owned(),
        frame_bytes,
        pdu_count,
        fits_single_frame,
        expected_latency_us,
        p95_latency_us,
        energy_uj: energy_uj as u64,
        within_witness_rtt_budget,
    }
}

/// Default v0.0.8 link-budget comparison suite contrasting `ClassicBle` (`256 B` gossip,
/// `640 B` warm, `1280 B` cold) against `PostQuantum` (`256 B` `0x06 CidAnnounce`,
/// `8192 B` warm, `16384 B` cold) and witness echo frames across BLE 5.x and 802.15.4z HPRF UWB.
#[must_use]
pub fn default_v008_radio_budget_suite() -> Vec<FrameTransferMetrics> {
    let profiles = [
        RadioLinkProfile::Ble5ExtAdv { per_bps: 100 },
        RadioLinkProfile::Ble5Gatt244 { per_bps: 100 },
        RadioLinkProfile::Ble5Gatt495 { per_bps: 100 },
        RadioLinkProfile::Uwb802154zHprf {
            per_bps: 50,
            distance_cm: 300,
            max_bound_rtt_ns: DEFAULT_WITNESS_RTT_BUDGET_NS,
        },
    ];

    let workloads = [
        ("witness_echo_128b", WORKLOAD_WITNESS_ECHO_BYTES),
        ("classic_ble_gossip_256b", WORKLOAD_CLASSIC_GOSSIP_BYTES),
        ("classic_ble_warm_640b", WORKLOAD_CLASSIC_WARM_BYTES),
        ("classic_ble_cold_1280b", WORKLOAD_CLASSIC_COLD_BYTES),
        ("pq_cid_announce_256b", WORKLOAD_PQ_CID_ANNOUNCE_BYTES),
        ("pq_warm_8192b", WORKLOAD_PQ_WARM_BYTES),
        ("pq_cold_16384b", WORKLOAD_PQ_COLD_BYTES),
    ];

    let mut out = Vec::with_capacity(profiles.len() * workloads.len());
    for profile in profiles {
        for (name, bytes) in workloads {
            out.push(evaluate_radio_link(profile, name, bytes));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radio_link_pdu_fragmentation_counts_exact() {
        let ext_adv = RadioLinkProfile::Ble5ExtAdv { per_bps: 0 };
        let gatt244 = RadioLinkProfile::Ble5Gatt244 { per_bps: 0 };
        let gatt495 = RadioLinkProfile::Ble5Gatt495 { per_bps: 0 };
        let uwb = RadioLinkProfile::Uwb802154zHprf {
            per_bps: 0,
            distance_cm: 300,
            max_bound_rtt_ns: DEFAULT_WITNESS_RTT_BUDGET_NS,
        };

        // 255 B fits single Ble5ExtAdv PDU; 256 B gossip splits into 2 chained PDUs.
        let m255 = evaluate_radio_link(ext_adv, "edge_255b", 255);
        assert_eq!(m255.pdu_count, 1);
        assert!(m255.fits_single_frame);
        let m256 = evaluate_radio_link(ext_adv, "gossip_256b", 256);
        assert_eq!(m256.pdu_count, 2);
        assert!(!m256.fits_single_frame);

        // GATT 244 fragmentation counts.
        assert_eq!(evaluate_radio_link(gatt244, "echo", 128).pdu_count, 1);
        assert!(evaluate_radio_link(gatt244, "echo", 128).fits_single_frame);
        assert_eq!(evaluate_radio_link(gatt244, "gossip", 256).pdu_count, 2);
        assert_eq!(evaluate_radio_link(gatt244, "warm", 640).pdu_count, 3);
        assert_eq!(evaluate_radio_link(gatt244, "cold", 1280).pdu_count, 6);
        assert_eq!(evaluate_radio_link(gatt244, "pq_warm", 8192).pdu_count, 34);
        assert_eq!(evaluate_radio_link(gatt244, "pq_cold", 16384).pdu_count, 68);

        // GATT 495 fits 256 B gossip / 0x06 CidAnnounce in a single ATT frame!
        let g495_256 = evaluate_radio_link(gatt495, "pq_cid_announce", 256);
        assert_eq!(g495_256.pdu_count, 1);
        assert!(g495_256.fits_single_frame);
        assert_eq!(evaluate_radio_link(gatt495, "warm", 640).pdu_count, 2);
        assert_eq!(evaluate_radio_link(gatt495, "cold", 1280).pdu_count, 3);
        assert_eq!(evaluate_radio_link(gatt495, "pq_warm", 8192).pdu_count, 17);
        assert_eq!(evaluate_radio_link(gatt495, "pq_cold", 16384).pdu_count, 34);

        // UWB HPRF 1023 B fragmentation counts.
        assert_eq!(evaluate_radio_link(uwb, "echo", 128).pdu_count, 1);
        assert!(evaluate_radio_link(uwb, "warm", 640).fits_single_frame);
        assert_eq!(evaluate_radio_link(uwb, "cold", 1280).pdu_count, 2);
        assert_eq!(evaluate_radio_link(uwb, "pq_warm", 8192).pdu_count, 9);
        assert_eq!(evaluate_radio_link(uwb, "pq_cold", 16384).pdu_count, 17);
    }

    #[test]
    fn radio_link_latency_and_energy_monotonic_in_bytes_and_per() {
        let profiles = [
            RadioLinkProfile::Ble5ExtAdv { per_bps: 100 },
            RadioLinkProfile::Ble5Gatt244 { per_bps: 100 },
            RadioLinkProfile::Ble5Gatt495 { per_bps: 100 },
            RadioLinkProfile::Uwb802154zHprf {
                per_bps: 100,
                distance_cm: 300,
                max_bound_rtt_ns: DEFAULT_WITNESS_RTT_BUDGET_NS,
            },
        ];
        let sizes = [0u64, 64, 128, 256, 495, 640, 1023, 1280, 8192, 16384];

        for profile in profiles {
            let mut prev: Option<FrameTransferMetrics> = None;
            for &sz in &sizes {
                let m = evaluate_radio_link(profile, "sweep", sz);
                assert!(
                    m.p95_latency_us >= m.expected_latency_us,
                    "p95 must be >= expected for {} at {} B",
                    m.profile_name,
                    sz
                );
                if let Some(p) = &prev {
                    assert!(m.pdu_count >= p.pdu_count);
                    assert!(m.expected_latency_us >= p.expected_latency_us);
                    assert!(m.p95_latency_us >= p.p95_latency_us);
                    assert!(m.energy_uj >= p.energy_uj);
                }
                prev = Some(m);
            }
        }

        // Monotonicity in PER bps from 0% up to 50%.
        let pers = [0u32, 50, 100, 500, 1_000, 2_500, 5_000];
        for sz in [128u64, 1280, 8192] {
            let mut prev_gatt: Option<FrameTransferMetrics> = None;
            let mut prev_uwb: Option<FrameTransferMetrics> = None;
            for &per in &pers {
                let mg =
                    evaluate_radio_link(RadioLinkProfile::Ble5Gatt244 { per_bps: per }, "per", sz);
                let mu = evaluate_radio_link(
                    RadioLinkProfile::Uwb802154zHprf {
                        per_bps: per,
                        distance_cm: 300,
                        max_bound_rtt_ns: DEFAULT_WITNESS_RTT_BUDGET_NS,
                    },
                    "per",
                    sz,
                );
                assert!(mg.p95_latency_us >= mg.expected_latency_us);
                assert!(mu.p95_latency_us >= mu.expected_latency_us);
                if let Some(pg) = &prev_gatt {
                    assert!(mg.expected_latency_us >= pg.expected_latency_us);
                    assert!(mg.p95_latency_us >= pg.p95_latency_us);
                    assert!(mg.energy_uj >= pg.energy_uj);
                }
                if let Some(pu) = &prev_uwb {
                    assert!(mu.expected_latency_us >= pu.expected_latency_us);
                    assert!(mu.p95_latency_us >= pu.p95_latency_us);
                    assert!(mu.energy_uj >= pu.energy_uj);
                }
                prev_gatt = Some(mg);
                prev_uwb = Some(mu);
            }
        }
    }

    #[test]
    fn uwb_tof_and_default_v008_suite_deterministic_and_physically_consistent() {
        assert_eq!(uwb_round_trip_tof_ns(0), 0);
        assert_eq!(uwb_round_trip_tof_ns(150), 10);
        assert_eq!(uwb_round_trip_tof_ns(300), 20);

        // Tight 20 ns pure-ToF bound rejects frame serialization; 5 ms budget accepts witness echo & 256 B CidAnnounce.
        let tight = evaluate_radio_link(
            RadioLinkProfile::Uwb802154zHprf {
                per_bps: 0,
                distance_cm: 300,
                max_bound_rtt_ns: 20,
            },
            "witness_echo_128b",
            WORKLOAD_WITNESS_ECHO_BYTES,
        );
        assert!(!tight.within_witness_rtt_budget);

        let suite_a = default_v008_radio_budget_suite();
        let suite_b = default_v008_radio_budget_suite();
        assert_eq!(suite_a, suite_b);
        assert_eq!(suite_a.len(), 28);

        // UWB witness echo & 256 B PQ CidAnnounce fit within 5 ms budget and single frame,
        // while 16,384 B PQ cold exceeds 5 ms even on 27.24 Mbps UWB HPRF.
        let uwb_echo = suite_a
            .iter()
            .find(|m| m.profile_name == "Uwb802154zHprf" && m.workload_name == "witness_echo_128b")
            .expect("uwb echo");
        assert!(uwb_echo.fits_single_frame);
        assert!(uwb_echo.within_witness_rtt_budget);

        let uwb_pq_announce = suite_a
            .iter()
            .find(|m| {
                m.profile_name == "Uwb802154zHprf" && m.workload_name == "pq_cid_announce_256b"
            })
            .expect("uwb pq announce");
        assert!(uwb_pq_announce.fits_single_frame);
        assert!(uwb_pq_announce.within_witness_rtt_budget);

        let uwb_pq_cold = suite_a
            .iter()
            .find(|m| m.profile_name == "Uwb802154zHprf" && m.workload_name == "pq_cold_16384b")
            .expect("uwb pq cold");
        assert!(!uwb_pq_cold.fits_single_frame);
        assert!(!uwb_pq_cold.within_witness_rtt_budget);

        // BLE GATT 244 (15 ms CI) cannot satisfy 5 ms witness RTT budget even for 128 B echo.
        let ble244_echo = suite_a
            .iter()
            .find(|m| m.profile_name == "Ble5Gatt244" && m.workload_name == "witness_echo_128b")
            .expect("ble244 echo");
        assert!(!ble244_echo.within_witness_rtt_budget);
    }
}
