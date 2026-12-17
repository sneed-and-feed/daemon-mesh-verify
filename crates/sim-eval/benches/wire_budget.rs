//! Criterion microbenchmark measuring wire serialization throughput and byte budgets
//! across four wire encodings at delegation depths `1, 2, 3, 5` (+ 2 proximity witnesses):
//! 1. CID-referenced `CompactCborBundle` without presence (`452 B` at depth 2; `< 480 B`)
//! 2. CID-referenced `CompactCborBundle` with signed `UserPresenceAttestation` (`~568 B` at depth 2; `< 600 B`)
//! 3. Self-contained canonical RFC 8949 DAG-CBOR `CapabilityBundle` (`< 1,200 B` at depth 2)
//! 4. Full A2A v1.0 JSON-RPC 2.0 envelope (`JsonRpcIntentFrame`)

use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use sim_core::JsonRpcIntentFrame;
use sim_eval::{
    build_admission_fixture, decode_cbor_bundle, decode_compact_cbor_bundle, encode_cbor_bundle,
    encode_compact_cbor_bundle, measure_wire_budget,
};

fn bench_wire_budget(c: &mut Criterion) {
    // Verify depth-2 wire budgets:
    // - Warm CID-referenced CompactCborBundle without presence == 452 B (< 480 B, <= 2 BLE 5.4 DLE PDUs)
    // - Warm CID-referenced CompactCborBundle with signed presence < 600 B (~568 B)
    // - Self-contained DAG-CBOR CapabilityBundle (with signed presence) < 1,200 B
    let depth2_budget = measure_wire_budget(2, 2, 42).expect("depth-2 wire budget");
    assert_eq!(
        depth2_budget.compact_cbor_bytes, 452,
        "depth-2 CompactCborBundle without presence must stay exact 452 bytes, got {}",
        depth2_budget.compact_cbor_bytes
    );
    assert!(
        depth2_budget.compact_cbor_with_presence_bytes < 600,
        "depth-2 CompactCborBundle with signed presence exceeded 600 bytes: {} bytes",
        depth2_budget.compact_cbor_with_presence_bytes
    );
    assert!(
        depth2_budget.cbor_payload_bytes < 1_200,
        "depth-2 self-contained DAG-CBOR budget exceeded: {} bytes (limit < 1,200 B)",
        depth2_budget.cbor_payload_bytes
    );

    let mut group = c.benchmark_group("wire_budget_cbor_roundtrip_2of3_witnesses");

    for depth in [1usize, 2, 3, 5] {
        let fixture =
            build_admission_fixture(depth, 2, 42).expect("deterministic wire fixture must build");
        let compact = decode_compact_cbor_bundle(&fixture.compact_cbor_bundle_bytes)
            .expect("fixture compact CBOR must decode");
        let compact_with_presence =
            decode_compact_cbor_bundle(&fixture.compact_cbor_with_presence_bytes)
                .expect("fixture compact CBOR with presence must decode");
        let bundle =
            decode_cbor_bundle(&fixture.cbor_bundle_bytes).expect("fixture CBOR must decode");
        let jsonrpc: JsonRpcIntentFrame = serde_json::from_slice(&fixture.jsonrpc_frame_bytes)
            .expect("fixture JSON-RPC must decode");

        group.bench_with_input(
            BenchmarkId::new(
                format!(
                    "compact_cid_cbor_{}B",
                    fixture.compact_cbor_bundle_bytes.len()
                ),
                depth,
            ),
            &compact,
            |b, cbdl| {
                b.iter(|| {
                    let encoded = encode_compact_cbor_bundle(black_box(cbdl))
                        .expect("compact CBOR encode must succeed");
                    let decoded = decode_compact_cbor_bundle(black_box(&encoded))
                        .expect("compact CBOR decode must succeed");
                    black_box(decoded)
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new(
                format!(
                    "compact_cid_cbor_with_presence_{}B",
                    fixture.compact_cbor_with_presence_bytes.len()
                ),
                depth,
            ),
            &compact_with_presence,
            |b, cbdl| {
                b.iter(|| {
                    let encoded = encode_compact_cbor_bundle(black_box(cbdl))
                        .expect("compact CBOR with presence encode must succeed");
                    let decoded = decode_compact_cbor_bundle(black_box(&encoded))
                        .expect("compact CBOR with presence decode must succeed");
                    black_box(decoded)
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new(
                format!("self_contained_cbor_{}B", fixture.cbor_bundle_bytes.len()),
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

        group.bench_with_input(
            BenchmarkId::new(
                format!("a2a_jsonrpc_{}B", fixture.jsonrpc_frame_bytes.len()),
                depth,
            ),
            &jsonrpc,
            |b, frame| {
                b.iter(|| {
                    let encoded =
                        serde_json::to_vec(black_box(frame)).expect("JSON-RPC encode must succeed");
                    let decoded: JsonRpcIntentFrame = serde_json::from_slice(black_box(&encoded))
                        .expect("JSON-RPC decode must succeed");
                    black_box(decoded)
                });
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_wire_budget);
criterion_main!(benches);
