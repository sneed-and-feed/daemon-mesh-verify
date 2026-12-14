//! Criterion microbenchmark measuring wire serialization throughput and byte budgets
//! for compact binary DAG-CBOR capability chains + 2-of-3 witness bundles + A2A JSON-RPC 2.0
//! envelopes at delegation depths `1, 2, 3, 5`.

use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use sim_eval::{
    build_admission_fixture, decode_cbor_bundle, encode_cbor_bundle, measure_wire_budget,
};

fn bench_wire_budget(c: &mut Criterion) {
    // Verify depth-2 compact DAG-CBOR + 2 witnesses stays strictly below 1,200 bytes.
    let depth2_budget = measure_wire_budget(2, 2, 42).expect("depth-2 wire budget");
    assert!(
        depth2_budget.cbor_payload_bytes < 1_200,
        "depth-2 DAG-CBOR budget exceeded: {} bytes",
        depth2_budget.cbor_payload_bytes
    );

    let mut group = c.benchmark_group("wire_budget_cbor_roundtrip_2of3_witnesses");

    for depth in [1usize, 3, 5] {
        let fixture =
            build_admission_fixture(depth, 2, 42).expect("deterministic wire fixture must build");
        let bundle =
            decode_cbor_bundle(&fixture.cbor_bundle_bytes).expect("fixture CBOR must decode");

        group.bench_with_input(
            BenchmarkId::new(
                format!(
                    "depth_{depth}_cbor_{}B_rpc_{}B",
                    fixture.cbor_bundle_bytes.len(),
                    fixture.jsonrpc_frame_bytes.len()
                ),
                depth,
            ),
            &bundle,
            |b, bdl| {
                b.iter(|| {
                    let encoded =
                        encode_cbor_bundle(black_box(bdl)).expect("CBOR encode must succeed");
                    let decoded =
                        decode_cbor_bundle(black_box(&encoded)).expect("CBOR decode must succeed");
                    black_box(decoded)
                });
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_wire_budget);
criterion_main!(benches);
