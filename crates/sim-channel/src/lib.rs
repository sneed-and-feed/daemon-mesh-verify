//! `sim-channel` — Deterministic discrete-event virtual clock, 3D daily-routine
//! mobility generator, IEEE 802.15.4z UWB stochastic ranging model, and
//! opportunistic BLE/UWB-range CRDT anti-entropy gossip engine.

#![forbid(unsafe_code)]

pub mod gossip;
pub mod mobility;
pub mod ranging;
pub mod scheduler;

pub use gossip::{GossipConfig, GossipExchangeOutcome, GossipNetwork, GossipNode};
pub use mobility::{
    EncounterDensity, LocationZone, MobilityModel, NodeRole, SimNode, Vec3, standard_dids,
};
pub use ranging::{
    BASELINE_HRP_NOMINAL_FAR, INDOOR_SHADOWING_SIGMA_DB, NOMINAL_LEADING_EDGE_THRESHOLD_DB,
    NOMINAL_LOS_SNR_DB, RangingChannelConfig, RangingMeasurement, RangingProfile,
    TIME_HOPPED_DS_TWR_NOMINAL_FAR, analytical_far_frr, binomial_tail_at_least,
    effective_single_link_far, effective_single_link_frr, sample_single_link_measurement,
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
        EpochHeader, NodeState, Sig, WitnessReceipt, epoch_payload_hash, witness_payload_hash,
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
        net.inject_revocation_at(PHONE, Some(WEARABLE), Some(999), 10 * NS_PER_SEC);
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
            root_hash: 2000,
            sig: Sig {
                signer: PEER_RELAY_B,
                payload_hash: 0,
                tag: 1,
            },
        };
        g2.sig.payload_hash = epoch_payload_hash(&g2);
        net.register_signature(PEER_RELAY_B, g2.sig.payload_hash);

        let make_branch = |net: &mut GossipNetwork, root_hash: u64| {
            let mut w = WitnessReceipt {
                witness: WITNESS_HOME,
                subject: PEER_RELAY_B,
                epoch_hash: root_hash,
                distance_cm: 100,
                timestamp: 115,
                sig: Sig {
                    signer: WITNESS_HOME,
                    payload_hash: 0,
                    tag: 1,
                },
            };
            w.sig.payload_hash = witness_payload_hash(&w);
            net.register_signature(WITNESS_HOME, w.sig.payload_hash);

            let mut ep = EpochHeader {
                author: PEER_RELAY_B,
                seq: 1,
                parents: vec![2000],
                witness_countersigs: vec![w],
                timestamp: 115,
                root_hash,
                sig: Sig {
                    signer: PEER_RELAY_B,
                    payload_hash: 0,
                    tag: 1,
                },
            };
            ep.sig.payload_hash = epoch_payload_hash(&ep);
            net.register_signature(PEER_RELAY_B, ep.sig.payload_hash);
            ep
        };

        let branch_a = make_branch(&mut net, 2001);
        let branch_b = make_branch(&mut net, 2002);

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
        net.inject_revocation_at(PHONE, Some(WEARABLE), Some(0xABCD), 0);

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
        let final_revocations: Vec<(u64, Vec<u64>, Vec<u64>)> = net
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
        // Pinned digest verified identical across all 16 Miri entropy seeds (-Zmiri-many-seeds=0..16).
        assert_eq!(
            digest_hex,
            "2cda1632e862617ded1ad6f938ad789cea940f64becd96e4985c84ffc1c8ce28",
            "sim-channel serialization diverged across Miri seeds (len={})",
            serialized_stream.len()
        );
    }
}
