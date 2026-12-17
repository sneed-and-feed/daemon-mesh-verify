//! Criterion microbenchmark measuring full end-to-end admission latency:
//! A2A JSON-RPC decode, DAG-CBOR decode, BLAKE3 CID & Ed25519 signature verification
//! (delegation chain, proximity witnesses, and signed `UserPresenceAttestation`),
//! `sim-core` causal DAG & 2-of-3 witness quorum evaluation, and `cedar-policy` evaluation
//! across delegation depths `1, 3, 5, 10, 20`.
//!
//! Calibrated against `arXiv:2612.00103` (0.60–3.28 ms depths 1–20) and
//! `arXiv:2603.24775` (0.049 ms compact Rust verification).

use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use sim_eval::{build_admission_fixture, execute_end_to_end_admission};

fn bench_admission_latency(c: &mut Criterion) {
    let mut group = c.benchmark_group("end_to_end_admission_latency");
    let witness_count = 2usize;

    for depth in [1usize, 3, 5, 10, 20] {
        let fixture = build_admission_fixture(depth, witness_count, 42)
            .expect("deterministic admission fixture must build");

        group.bench_with_input(BenchmarkId::new("depth", depth), &fixture, |b, fx| {
            b.iter(|| {
                let receipt =
                    execute_end_to_end_admission(black_box(fx)).expect("valid fixture must permit");
                black_box(receipt)
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench_admission_latency);
criterion_main!(benches);
