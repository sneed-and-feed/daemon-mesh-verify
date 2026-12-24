//! `sim-channel` — Deterministic discrete-event virtual clock, 3D daily-routine
//! mobility generator, IEEE 802.15.4z UWB stochastic ranging model, and
//! opportunistic BLE/UWB-range CRDT anti-entropy gossip engine.

#![forbid(unsafe_code)]

pub mod gossip;
pub mod mobility;
pub mod radio_link;
pub mod ranging;
pub mod scheduler;

pub use gossip::{GossipConfig, GossipExchangeOutcome, GossipNetwork, GossipNode};
pub use mobility::{
    EncounterDensity, LocationZone, MobilityModel, NodeRole, SimNode, Vec3, standard_dids,
};
pub use radio_link::{
    BLE5_EXT_ADV_MAX_PAYLOAD_BYTES, BLE5_EXT_ADV_RETX_INTERVAL_NS, BLE5_GATT_244_CONN_INTERVAL_NS,
    BLE5_GATT_244_MAX_PAYLOAD_BYTES, BLE5_GATT_495_CONN_INTERVAL_NS,
    BLE5_GATT_495_MAX_PAYLOAD_BYTES, BPS_SCALE, DEFAULT_WITNESS_RTT_BUDGET_NS,
    FrameTransferMetrics, MAX_PER_BPS, RadioLinkProfile, UWB_802154Z_HPRF_MAX_PAYLOAD_BYTES,
    UWB_HPRF_BITRATE_BPS, UWB_HPRF_IFS_NS, UWB_HPRF_PREAMBLE_STS_NS, WORKLOAD_CLASSIC_COLD_BYTES,
    WORKLOAD_CLASSIC_GOSSIP_BYTES, WORKLOAD_CLASSIC_WARM_BYTES, WORKLOAD_PQ_CID_ANNOUNCE_BYTES,
    WORKLOAD_PQ_COLD_BYTES, WORKLOAD_PQ_WARM_BYTES, WORKLOAD_WITNESS_ECHO_BYTES,
    default_v008_radio_budget_suite, evaluate_radio_link, uwb_round_trip_tof_ns,
};
pub use ranging::{
    BASELINE_HRP_NOMINAL_FAR, CorrelatedQuorumConfig, CorrelatedQuorumOutcome,
    INDOOR_SHADOWING_SIGMA_DB, NOMINAL_LEADING_EDGE_THRESHOLD_DB, NOMINAL_LOS_SNR_DB,
    RangingChannelConfig, RangingMeasurement, RangingProfile, SOFTWARE_RTT_CEILING_NS,
    SPEED_OF_LIGHT_M_PER_NS, TIME_HOPPED_DS_TWR_NOMINAL_FAR, TransitBoundConfig,
    TransitBoundOutcome, UWB_BOUND_RTT_3M_NS, analytical_correlated_quorum_far, analytical_far_frr,
    binomial_tail_at_least, effective_single_link_far, effective_single_link_frr,
    evaluate_transit_delay_bound, excess_path_meters, normal_inv_cdf, round_trip_flight_ns,
    sample_correlated_quorum, sample_single_link_measurement, sample_transit_delay_bound,
    sample_witness_receipts,
};
pub use scheduler::{
    EventKind, EventScheduler, NS_PER_DAY, NS_PER_HOUR, NS_PER_MIN, NS_PER_SEC, NodeFault,
    PartitionSchedule, PartitionWindow, SIM_DURATION_DAYS, SIM_DURATION_NS, ScheduledEvent,
};

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;
    use sim_core::{
        EpochHeader, Hash, NodeState, Sig, WitnessReceipt, epoch_payload_hash, witness_payload_hash,
    };

    use super::*;

    fn make_base_state(trusted_witnesses: Vec<u64>) -> NodeState {
        NodeState {
            local_clock: 0,
            revoked_cids: Vec::new(),
            revoked_dids: Vec::new(),
            trusted_witnesses,
            trusted_authenticators: Vec::new(),
            known_epochs: Vec::new(),
            equivocators: Vec::new(),
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: Vec::new(),
        }
    }

    #[test]
    fn scheduler_tie_breaks_deterministically_by_time_and_event_id() {
        let mut sched = EventScheduler::new();
        let id0 = sched.schedule(500, EventKind::MobilityTick);
        let id1 = sched.schedule(100, EventKind::WanPartitionToggle { wan_up: false });
        let id2 = sched.schedule(100, EventKind::MobilityTick);
        let id3 = sched.schedule(100, EventKind::WanPartitionToggle { wan_up: true });

        assert_eq!(sched.len(), 4);
        let e1 = sched.pop_next().expect("event 1");
        let e2 = sched.pop_next().expect("event 2");
        let e3 = sched.pop_next().expect("event 3");
        let e4 = sched.pop_next().expect("event 4");

        assert_eq!((e1.time_ns, e1.event_id), (100, id1));
        assert_eq!((e2.time_ns, e2.event_id), (100, id2));
        assert_eq!((e3.time_ns, e3.event_id), (100, id3));
        assert_eq!((e4.time_ns, e4.event_id), (500, id0));
        assert_eq!(sched.now_ns(), 500);
        assert!(sched.is_empty());
    }

    #[test]
    fn partition_schedule_models_24h_outage_accurately() {
        let sched = PartitionSchedule::single_outage_24h(5);
        assert!(sched.is_wan_up(4 * NS_PER_DAY + 23 * NS_PER_HOUR));
        assert!(!sched.is_wan_up(5 * NS_PER_DAY));
        assert!(!sched.is_wan_up(5 * NS_PER_DAY + 12 * NS_PER_HOUR));
        assert!(sched.is_wan_up(6 * NS_PER_DAY));

        let mut ev_sched = EventScheduler::new();
        sched.enqueue_transitions(&mut ev_sched);
        assert_eq!(ev_sched.len(), 2);
        let down = ev_sched.pop_next().expect("down event");
        let up = ev_sched.pop_next().expect("up event");
        assert_eq!(down.kind, EventKind::WanPartitionToggle { wan_up: false });
        assert_eq!(up.kind, EventKind::WanPartitionToggle { wan_up: true });
        assert_eq!(up.time_ns - down.time_ns, NS_PER_DAY);
    }

    #[test]
    fn mobility_model_visits_all_four_zones_deterministically_over_30_days() {
        let mut m1 = MobilityModel::standard_topology(EncounterDensity::Dense);
        let mut m2 = MobilityModel::standard_topology(EncounterDensity::Dense);
        let mut rng1 = ChaCha8Rng::seed_from_u64(42);
        let mut rng2 = ChaCha8Rng::seed_from_u64(42);

        let mut seen_home = false;
        let mut seen_garage = false;
        let mut seen_cafe = false;
        let mut seen_office = false;

        // Step across 30 days in 30-minute increments (1 full 24h cycle under Miri).
        let step_ns = 30 * NS_PER_MIN;
        let horizon_ns = if cfg!(miri) {
            NS_PER_DAY
        } else {
            SIM_DURATION_NS
        };
        let mut t = 0;
        while t <= horizon_ns {
            let p1 = m1.step(t, 10.0, &mut rng1);
            let p2 = m2.step(t, 10.0, &mut rng2);
            assert_eq!(p1, p2, "identical seeds must yield identical encounters");

            let wearable = m1.node(standard_dids::WEARABLE).expect("wearable");
            assert_eq!(
                wearable.position,
                m2.node(standard_dids::WEARABLE).expect("wearable").position
            );
            match wearable.zone {
                LocationZone::Home => seen_home = true,
                LocationZone::CommuteGarage => seen_garage = true,
                LocationZone::Cafe => seen_cafe = true,
                LocationZone::Office => seen_office = true,
            }
            t += step_ns;
        }

        assert!(seen_home && seen_garage && seen_cafe && seen_office);
    }

    #[test]
    fn ranging_model_separates_far_from_nlos_frr_and_quorum_reduces_far() {
        let hrp_cfg = RangingChannelConfig {
            profile: RangingProfile::BaselineHrp,
            nlos_attenuation_db: 0.0,
            leading_edge_threshold_db: NOMINAL_LEADING_EDGE_THRESHOLD_DB,
            radius_cm: 300,
            override_single_link_far: None,
        };
        let th_cfg = RangingChannelConfig {
            profile: RangingProfile::TimeHoppedDsTwr,
            ..hrp_cfg
        };
        let quorum_cfg = RangingChannelConfig {
            profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
            ..hrp_cfg
        };

        let (hrp_far, hrp_frr_los) = analytical_far_frr(&hrp_cfg);
        let (th_far, _) = analytical_far_frr(&th_cfg);
        let (q_far, _) = analytical_far_frr(&quorum_cfg);

        assert!((hrp_far - 0.04).abs() < 1e-12);
        assert!((th_far - 0.0001).abs() < 1e-12);
        assert!(q_far < 1e-7, "2-of-3 quorum must sharply suppress FAR");
        assert!(hrp_frr_los < 1e-4, "LOS FRR must be negligible");

        // NLOS 0 -> 20 dB monotonically raises FRR while FAR remains unchanged at fixed threshold.
        let mut prev_frr = -1.0_f64;
        for atten in [0.0, 5.0, 10.0, 15.0, 20.0] {
            let c = RangingChannelConfig {
                nlos_attenuation_db: atten,
                ..th_cfg
            };
            let (far, frr) = analytical_far_frr(&c);
            assert!((far - th_far).abs() < 1e-12);
            assert!(frr >= prev_frr);
            prev_frr = frr;
        }
        assert!(prev_frr > 0.9, "20 dB NLOS should induce high FRR");

        // Monte Carlo reproducibility with ChaCha8Rng.
        // Note: Miri intentionally perturbs transcendental `f64::ln`/`cos` by +-1 ULP,
        // so under Miri we verify exact equality on all discrete fields and <1e-12 on SNR.
        let mut rng_a = ChaCha8Rng::seed_from_u64(1337);
        let mut rng_b = ChaCha8Rng::seed_from_u64(1337);
        let draws = if cfg!(miri) { 10 } else { 100 };
        for _ in 0..draws {
            let a = sample_single_link_measurement(150, &hrp_cfg, &mut rng_a);
            let b = sample_single_link_measurement(150, &hrp_cfg, &mut rng_b);
            if cfg!(miri) {
                assert_eq!(a.measured_distance_cm, b.measured_distance_cm);
                assert_eq!(a.detected, b.detected);
                assert_eq!(a.is_false_proximity, b.is_false_proximity);
                assert_eq!(a.is_nlos_miss, b.is_nlos_miss);
                assert!((a.effective_snr_db - b.effective_snr_db).abs() < 1e-12);
            } else {
                assert_eq!(a, b);
            }
        }
    }

    #[test]
    fn opportunistic_gossip_propagates_revocation_and_detects_equivocation() {
        use standard_dids::*;
        let witnesses = vec![WITNESS_HOME, WITNESS_OFFICE, WITNESS_MOBILE_BADGE];
        let mut net = GossipNetwork::new(GossipConfig {
            gossip_radius_m: 10.0,
            sync_interval_ns: NS_PER_SEC,
            wan_connected: false,
        });

        let active = vec![WEARABLE, PHONE, HOME_HUB, OFFICE_WORKSTATION, PEER_RELAY_A];
        for &d in &active {
            net.insert_node(d, make_base_state(witnesses.clone()));
        }

        // Inject revocation at PHONE only, then propagate via local encounters.
        net.inject_revocation_at(
            PHONE,
            Some(WEARABLE),
            Some(Hash::from_u64(999)),
            10 * NS_PER_SEC,
        );
        assert!((net.revocation_coverage(&active, Some(WEARABLE), None) - 0.2).abs() < 1e-9);

        let _ = net.exchange_pair(15 * NS_PER_SEC, PHONE, HOME_HUB);
        let _ = net.exchange_pair(20 * NS_PER_SEC, HOME_HUB, PEER_RELAY_A);
        let _ = net.exchange_pair(25 * NS_PER_SEC, PEER_RELAY_A, OFFICE_WORKSTATION);
        let _ = net.exchange_pair(30 * NS_PER_SEC, PHONE, WEARABLE);

        assert!((net.revocation_coverage(&active, Some(WEARABLE), None) - 1.0).abs() < 1e-9);
        assert!(net.is_crdt_converged(&active));

        // Equivocation detection via epoch exchange for a non-revoked author (PEER_RELAY_B).
        net.insert_node(PEER_RELAY_B, make_base_state(witnesses));
        let mut g2 = EpochHeader {
            author: PEER_RELAY_B,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: 100,
            root_hash: Hash::from_u64(2000),
            sig: Sig {
                signer: PEER_RELAY_B,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        g2.sig.payload_hash = epoch_payload_hash(&g2);
        net.register_signature(PEER_RELAY_B, g2.sig.payload_hash);

        let make_branch = |net: &mut GossipNetwork, root_hash: Hash| {
            let mut w = WitnessReceipt {
                witness: WITNESS_HOME,
                subject: PEER_RELAY_B,
                epoch_hash: root_hash,
                distance_cm: 100,
                timestamp: 115,
                sig: Sig {
                    signer: WITNESS_HOME,
                    payload_hash: Hash::ZERO,
                    tag: 1,
                },
            };
            w.sig.payload_hash = witness_payload_hash(&w);
            net.register_signature(WITNESS_HOME, w.sig.payload_hash);

            let mut ep = EpochHeader {
                author: PEER_RELAY_B,
                seq: 1,
                parents: vec![Hash::from_u64(2000)],
                witness_countersigs: vec![w],
                timestamp: 115,
                root_hash,
                sig: Sig {
                    signer: PEER_RELAY_B,
                    payload_hash: Hash::ZERO,
                    tag: 1,
                },
            };
            ep.sig.payload_hash = epoch_payload_hash(&ep);
            net.register_signature(PEER_RELAY_B, ep.sig.payload_hash);
            ep
        };

        let branch_a = make_branch(&mut net, Hash::from_u64(2001));
        let branch_b = make_branch(&mut net, Hash::from_u64(2002));

        assert!(net.ingest_epoch_at(HOME_HUB, &g2).is_none());
        assert!(net.ingest_epoch_at(HOME_HUB, &branch_a).is_none());

        assert!(net.ingest_epoch_at(OFFICE_WORKSTATION, &g2).is_none());
        assert!(net.ingest_epoch_at(OFFICE_WORKSTATION, &branch_b).is_none());

        // When HOME_HUB and OFFICE_WORKSTATION gossip, conflicting seq=1 headers collide!
        let outcome = net
            .exchange_pair(100 * NS_PER_SEC, HOME_HUB, OFFICE_WORKSTATION)
            .expect("gossip outcome");
        assert!(!outcome.newly_detected_faults.is_empty());
        assert!(
            net.node(HOME_HUB)
                .expect("home hub")
                .state
                .equivocators
                .contains(&PEER_RELAY_B)
        );
        assert!(
            net.node(OFFICE_WORKSTATION)
                .expect("office")
                .state
                .equivocators
                .contains(&PEER_RELAY_B)
        );
    }

    #[test]
    fn miri_many_seeds_deterministic_channel_serialization() {
        // Exercises EventScheduler, MobilityModel, and GossipNetwork serialization under
        // `-Zmiri-many-seeds=0..16`, asserting a pinned BLAKE3 digest across all 16 entropy seeds.
        use sim_core::{DOMAIN_EPOCH, blake3_cid, to_dag_cbor};
        use standard_dids::*;

        let mut sched = EventScheduler::new();
        let part = PartitionSchedule::single_outage_24h(1);
        part.enqueue_transitions(&mut sched);
        for step in 0..2u64 {
            sched.schedule(step * 15 * NS_PER_MIN, EventKind::MobilityTick);
        }

        let mut mobility = MobilityModel::standard_topology(EncounterDensity::Dense);
        let mut rng = ChaCha8Rng::seed_from_u64(42);
        let witnesses = vec![WITNESS_HOME, WITNESS_OFFICE, WITNESS_MOBILE_BADGE];
        let mut net = GossipNetwork::new(GossipConfig {
            gossip_radius_m: 10.0,
            sync_interval_ns: NS_PER_SEC,
            wan_connected: false,
        });
        for did in mobility.all_dids() {
            net.insert_node(did, make_base_state(witnesses.clone()));
        }
        net.inject_revocation_at(PHONE, Some(WEARABLE), Some(Hash::from_u64(0xABCD)), 0);

        let mut events = Vec::new();
        let mut all_pairs = Vec::new();
        let mut exchanged_counts = Vec::new();
        while let Some(ev) = sched.pop_next() {
            events.push(ev.clone());
            if ev.kind == EventKind::MobilityTick {
                let pairs = mobility.step(ev.time_ns, 10.0, &mut rng);
                for &(a, b) in &pairs {
                    if let Some(outcome) = net.exchange_pair(ev.time_ns, a, b) {
                        exchanged_counts.push((
                            outcome.peer_a,
                            outcome.peer_b,
                            outcome.state_changed,
                        ));
                    }
                }
                all_pairs.push(pairs);
            }
        }
        let final_revocations: Vec<(u64, Vec<u64>, Vec<Hash>)> = net
            .nodes()
            .iter()
            .map(|(&did, n)| {
                (
                    did,
                    n.state.revoked_dids.clone(),
                    n.state.revoked_cids.clone(),
                )
            })
            .collect();

        let serialized_stream =
            to_dag_cbor(&(events, all_pairs, exchanged_counts, final_revocations))
                .expect("encode deterministic channel transcript");
        let digest_hex = blake3_cid(DOMAIN_EPOCH, &serialized_stream).to_hex();
        // Pinned digest verified identical across all 16 Miri entropy seeds (-Zmiri-many-seeds=0..16),
        // updated for 256-bit Hash (32-byte CBOR bstr) encoding.
        assert_eq!(
            digest_hex,
            "bcf5adaed37b905aec65bf6235aeb46613a317d99bdce74f27ecde3712f2553a",
            "sim-channel serialization diverged across Miri seeds (len={})",
            serialized_stream.len()
        );
    }

    #[test]
    fn correlated_multipath_and_transit_delay_bounds_are_monotone_and_deterministic() {
        // 1. Transit-delay physical bound verifier: UWB 20 ns (~3 m) vs software RTT 5 ms (~749.5 km).
        let uwb = TransitBoundConfig::uwb_distance_bound_3m();
        let sw = TransitBoundConfig::software_rtt_5ms();
        assert!((uwb.max_bound_radius_m() - 2.997_924_58).abs() < 1e-6);
        assert!(sw.max_bound_radius_m() > 749_000.0);

        let uwb_0 = evaluate_transit_delay_bound(0.0, &uwb);
        let uwb_10 = evaluate_transit_delay_bound(10.0, &uwb);
        let uwb_50 = evaluate_transit_delay_bound(50.0, &uwb);
        let uwb_10us = evaluate_transit_delay_bound(10_000.0, &uwb);
        assert!(uwb_0.accepted_within_bound);
        assert!(uwb_10.accepted_within_bound);
        assert!(!uwb_50.accepted_within_bound);
        assert!(!uwb_10us.accepted_within_bound);
        assert!((uwb_50.excess_path_m - 7.494_811_45).abs() < 1e-6);
        assert!((uwb_10us.excess_path_m - 1_498.962_29).abs() < 1e-4);

        for dt_ns in [0.0, 10.0, 50.0, 200.0, 1_000.0, 10_000.0] {
            let sw_out = evaluate_transit_delay_bound(dt_ns, &sw);
            assert!(
                sw_out.accepted_within_bound,
                "5 ms software RTT ceiling cannot bound {dt_ns} ns excess transit delay"
            );
        }

        // 2. Analytical correlated quorum FAR is strictly monotone in rho for both profiles.
        let rhos = [0.0, 0.25, 0.50, 0.75, 0.95];
        for p_far in [BASELINE_HRP_NOMINAL_FAR, TIME_HOPPED_DS_TWR_NOMINAL_FAR] {
            let indep = binomial_tail_at_least(2, 3, p_far);
            let mut prev = -1.0_f64;
            for &rho in &rhos {
                let far = analytical_correlated_quorum_far(2, 3, p_far, rho);
                if rho == 0.0 {
                    assert!((far - indep).abs() < 1e-12);
                }
                assert!(
                    far >= prev,
                    "correlated quorum FAR must be monotone in rho: p={p_far}, rho={rho}"
                );
                assert!(far <= p_far + 1e-12);
                prev = far;
            }
            assert!(
                prev > indep * 5.0,
                "high correlation rho=0.95 must materially degrade quorum FAR"
            );
        }

        // 3. Deterministic Monte Carlo reproducibility under ChaCha8Rng (and Miri-safe).
        let corr_cfg = CorrelatedQuorumConfig {
            channel: RangingChannelConfig {
                profile: RangingProfile::BaselineHrp,
                nlos_attenuation_db: 0.0,
                leading_edge_threshold_db: NOMINAL_LEADING_EDGE_THRESHOLD_DB,
                radius_cm: 300,
                override_single_link_far: None,
            },
            correlation_rho: 0.75,
            quorum_k: 2,
            quorum_n: 3,
        };
        let mut rng_a = ChaCha8Rng::seed_from_u64(4242);
        let mut rng_b = ChaCha8Rng::seed_from_u64(4242);
        let draws = if cfg!(miri) { 8 } else { 400 };
        let mut hits = 0usize;
        for _ in 0..draws {
            let a = sample_correlated_quorum(4_500, &corr_cfg, &mut rng_a);
            let b = sample_correlated_quorum(4_500, &corr_cfg, &mut rng_b);
            assert_eq!(a.accepted_witnesses, b.accepted_witnesses);
            assert_eq!(a.quorum_met, b.quorum_met);
            assert!((a.shared_factor_z - b.shared_factor_z).abs() < 1e-12);
            if a.quorum_met {
                hits += 1;
            }
        }
        if !cfg!(miri) {
            let emp = hits as f64 / draws as f64;
            let ana = analytical_correlated_quorum_far(2, 3, BASELINE_HRP_NOMINAL_FAR, 0.75);
            assert!(
                (emp - ana).abs() < 0.03,
                "empirical correlated FAR {emp:.4} diverged from analytical {ana:.4}"
            );
        }
    }

    #[test]
    fn root_manifest_gossip_propagates_rotation_equivocation_and_healing() {
        use sim_core::{
            GuardianClass, GuardianEntry, RecoveryVeto, RootManifest, recovery_veto_payload_hash,
            root_manifest_payload_hash,
        };
        use standard_dids::*;

        let witnesses = vec![WITNESS_HOME, WITNESS_OFFICE, WITNESS_MOBILE_BADGE];
        let mut net = GossipNetwork::new(GossipConfig {
            gossip_radius_m: 10.0,
            sync_interval_ns: NS_PER_SEC,
            wan_connected: false,
        });
        let peers = [PHONE, HOME_HUB, OFFICE_WORKSTATION];
        for did in peers {
            net.insert_node(did, make_base_state(witnesses.clone()));
        }

        let make_manifest = |net: &mut GossipNetwork,
                             epoch: u64,
                             root_did: u64,
                             manifest_hash: Hash,
                             prev_hash: Option<Hash>,
                             successor_commitment: Hash| {
            let mut m = RootManifest {
                epoch,
                root_did,
                manifest_hash,
                prev_manifest_hash: prev_hash,
                successor_commitment,
                guardians: vec![
                    GuardianEntry {
                        did: 401,
                        gclass: GuardianClass::Human,
                    },
                    GuardianEntry {
                        did: 402,
                        gclass: GuardianClass::Device,
                    },
                ],
                guardian_threshold: 2,
                carried_devices: vec![WEARABLE, PHONE],
                recovery_delay_epochs: 72,
                veto_cooldown_epochs: 24,
                sig: Sig {
                    signer: root_did,
                    payload_hash: Hash::ZERO,
                    tag: 1,
                },
            };
            m.sig.payload_hash = root_manifest_payload_hash(&m);
            net.register_signature(root_did, m.sig.payload_hash);
            m
        };

        let m0 = make_manifest(
            &mut net,
            0,
            100,
            Hash::from_u64(1_000),
            None,
            Hash::from_u64(9_001),
        );
        for did in peers {
            assert!(net.ingest_root_manifest_at(did, &m0).is_none());
        }

        // Recovery initiation and active-root veto propagation.
        assert!(net.start_recovery_at(HOME_HUB, 10));
        let mut veto = RecoveryVeto {
            root_did: 100,
            epoch: 0,
            target_manifest_hash: Hash::from_u64(1_001),
            veto_checkpoint_epoch: 15,
            sig: Sig {
                signer: 100,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        veto.sig.payload_hash = recovery_veto_payload_hash(&veto);
        net.register_signature(100, veto.sig.payload_hash);
        assert!(net.apply_recovery_veto_at(HOME_HUB, 100, &veto).is_some());
        assert!(!net.node(HOME_HUB).expect("hub").state.recovery_pending);
        assert_eq!(
            net.node(HOME_HUB).expect("hub").state.last_veto_epoch,
            Some(15)
        );

        // Split-brain conflicting equal-epoch manifests at epoch 1.
        let m1_a = make_manifest(
            &mut net,
            1,
            101,
            Hash::from_u64(1_001),
            Some(Hash::from_u64(1_000)),
            Hash::from_u64(9_002),
        );
        let m1_b = make_manifest(
            &mut net,
            1,
            101,
            Hash::from_u64(1_002),
            Some(Hash::from_u64(1_000)),
            Hash::from_u64(9_003),
        );
        assert!(net.ingest_root_manifest_at(HOME_HUB, &m1_a).is_none());
        assert!(
            net.ingest_root_manifest_at(OFFICE_WORKSTATION, &m1_b)
                .is_none()
        );
        assert!(!net.node(HOME_HUB).expect("hub").state.root_equivocated);

        // When HOME_HUB and OFFICE_WORKSTATION gossip, equal-epoch conflict freezes both!
        let _ = net.exchange_pair(10 * NS_PER_SEC, HOME_HUB, OFFICE_WORKSTATION);
        assert!(net.node(HOME_HUB).expect("hub").state.root_equivocated);
        assert!(
            net.node(OFFICE_WORKSTATION)
                .expect("office")
                .state
                .root_equivocated
        );
        assert!(net.root_equivocation_coverage(&[HOME_HUB, OFFICE_WORKSTATION]) >= 1.0 - 1e-9);

        // Higher verified epoch 2 heals the split-brain lock deterministically upon gossip.
        let m2 = make_manifest(
            &mut net,
            2,
            102,
            Hash::from_u64(2_001),
            Some(Hash::from_u64(1_001)),
            Hash::from_u64(9_004),
        );
        assert!(net.ingest_root_manifest_at(PHONE, &m2).is_none());
        let _ = net.exchange_pair(20 * NS_PER_SEC, PHONE, HOME_HUB);
        let _ = net.exchange_pair(25 * NS_PER_SEC, HOME_HUB, OFFICE_WORKSTATION);
        assert_eq!(net.node(HOME_HUB).expect("hub").state.active_root_epoch, 2);
        assert!(!net.node(HOME_HUB).expect("hub").state.root_equivocated);
        assert_eq!(
            net.node(OFFICE_WORKSTATION)
                .expect("office")
                .state
                .active_root_epoch,
            2
        );
        assert!(
            !net.node(OFFICE_WORKSTATION)
                .expect("office")
                .state
                .root_equivocated
        );
        assert!((net.root_epoch_coverage(&peers, 2) - 1.0).abs() < 1e-9);
    }
}
