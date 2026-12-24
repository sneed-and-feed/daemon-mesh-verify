//! Criterion microbenchmark measuring wire serialization throughput and byte budgets
//! across four wire encodings at delegation depths `1, 2, 3, 5` (+ 2 proximity witnesses):
//! 1. CID-referenced `CompactCborBundle` without presence (`452 B` at depth 2; `< 480 B`)
//! 2. CID-referenced `CompactCborBundle` with signed `UserPresenceAttestation` (`~568 B` at depth 2; `< 600 B`)
//! 3. Self-contained canonical RFC 8949 DAG-CBOR `CapabilityBundle` (`< 1,200 B` at depth 2)
//! 4. Full A2A v1.0 JSON-RPC 2.0 envelope (`JsonRpcIntentFrame`)

use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use mesh_codec::wire_cell::{
    CELL_COLD_BYTES, CELL_PQ_WARM_BYTES, CELL_WARM_BYTES, FRAME_HEADER_BYTES, InvokeMetaWire,
    TAG_COLD_BUNDLE, TAG_WARM_BUNDLE, TierTag, WireProfile, encode_padded_tagged_frame,
    encode_padded_tagged_frame_with_profile, split_padded_tagged_frame,
    split_padded_tagged_frame_with_profile,
};
use sim_core::JsonRpcIntentFrame;
use sim_eval::{
    build_admission_fixture, decode_cbor_bundle, decode_compact_cbor_bundle, encode_cbor_bundle,
    encode_compact_cbor_bundle, measure_wire_budget,
};

fn build_invoke_payload(meta: &InvokeMetaWire, cbor_bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(16 + cbor_bytes.len());
    meta.encode_into(&mut payload)
        .expect("InvokeMetaWire encode must succeed");
    payload.extend_from_slice(cbor_bytes);
    payload
}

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

    // Gate 7 uniform padded fixed-cell observational equivalence & round-trip verification:
    // Depth-2 Tier::Low warm invocation (452 B CBOR + 3 B InvokeMetaWire + 3 B header = 458 B)
    // and Tier::High warm invocation (568 B CBOR + 3 B InvokeMetaWire + 3 B header = 574 B)
    // must project to identical 640 B fixed wire cells, and depth-2 cold self-contained
    // invocations must project to 1280 B fixed wire cells.
    let depth2_fixture =
        build_admission_fixture(2, 2, 42).expect("depth-2 deterministic wire fixture must build");
    let warm_low_meta = InvokeMetaWire::new(1, 1, TierTag::Low);
    let warm_high_meta = InvokeMetaWire::new(2, 1, TierTag::High);
    let cold_high_meta = InvokeMetaWire::new(3, 1, TierTag::High);

    let warm_low = build_invoke_payload(&warm_low_meta, &depth2_fixture.compact_cbor_bundle_bytes);
    let warm_high = build_invoke_payload(
        &warm_high_meta,
        &depth2_fixture.compact_cbor_with_presence_bytes,
    );
    let cold_high = build_invoke_payload(&cold_high_meta, &depth2_fixture.cbor_bundle_bytes);

    assert_eq!(
        FRAME_HEADER_BYTES + warm_low.len(),
        458,
        "unpadded depth-2 warm Tier::Low frame must be 458 B"
    );
    assert!(
        FRAME_HEADER_BYTES + warm_high.len() <= CELL_WARM_BYTES,
        "unpadded depth-2 warm Tier::High frame must fit within 640 B cell"
    );

    let warm_low_cell = encode_padded_tagged_frame(TAG_WARM_BUNDLE, &warm_low)
        .expect("encode padded warm Tier::Low cell");
    let warm_high_cell = encode_padded_tagged_frame(TAG_WARM_BUNDLE, &warm_high)
        .expect("encode padded warm Tier::High cell");
    let cold_high_cell = encode_padded_tagged_frame(TAG_COLD_BUNDLE, &cold_high)
        .expect("encode padded cold Tier::High cell");

    assert_eq!(
        warm_low_cell.len(),
        CELL_WARM_BYTES,
        "warm Tier::Low padded cell must equal CELL_WARM_BYTES (640)"
    );
    assert_eq!(
        warm_high_cell.len(),
        CELL_WARM_BYTES,
        "warm Tier::High padded cell must equal CELL_WARM_BYTES (640)"
    );
    assert_eq!(
        warm_low_cell.len(),
        warm_high_cell.len(),
        "warm Tier::Low and Tier::High cells must have identical wire length"
    );
    assert_eq!(
        cold_high_cell.len(),
        CELL_COLD_BYTES,
        "cold Tier::High padded cell must equal CELL_COLD_BYTES (1280)"
    );

    let (dec_wl_tag, dec_wl_payload) =
        split_padded_tagged_frame(&warm_low_cell).expect("split warm Tier::Low cell");
    assert_eq!(dec_wl_tag, TAG_WARM_BUNDLE);
    assert_eq!(dec_wl_payload, warm_low.as_slice());
    let (dec_wl_meta, dec_wl_cbor) =
        InvokeMetaWire::decode_prefix(dec_wl_payload).expect("decode warm Tier::Low meta");
    assert_eq!(dec_wl_meta, warm_low_meta);
    assert_eq!(
        dec_wl_cbor,
        depth2_fixture.compact_cbor_bundle_bytes.as_slice()
    );

    let (dec_wh_tag, dec_wh_payload) =
        split_padded_tagged_frame(&warm_high_cell).expect("split warm Tier::High cell");
    assert_eq!(dec_wh_tag, TAG_WARM_BUNDLE);
    assert_eq!(dec_wh_payload, warm_high.as_slice());
    let (dec_wh_meta, dec_wh_cbor) =
        InvokeMetaWire::decode_prefix(dec_wh_payload).expect("decode warm Tier::High meta");
    assert_eq!(dec_wh_meta, warm_high_meta);
    assert_eq!(
        dec_wh_cbor,
        depth2_fixture.compact_cbor_with_presence_bytes.as_slice()
    );

    let (dec_ch_tag, dec_ch_payload) =
        split_padded_tagged_frame(&cold_high_cell).expect("split cold Tier::High cell");
    assert_eq!(dec_ch_tag, TAG_COLD_BUNDLE);
    assert_eq!(dec_ch_payload, cold_high.as_slice());
    let (dec_ch_meta, dec_ch_cbor) =
        InvokeMetaWire::decode_prefix(dec_ch_payload).expect("decode cold Tier::High meta");
    assert_eq!(dec_ch_meta, cold_high_meta);
    assert_eq!(dec_ch_cbor, depth2_fixture.cbor_bundle_bytes.as_slice());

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

    group.bench_with_input(
        BenchmarkId::new(format!("padded_warm_cell_{CELL_WARM_BYTES}B"), 2usize),
        &warm_high,
        |b, payload| {
            b.iter(|| {
                let cell = encode_padded_tagged_frame(TAG_WARM_BUNDLE, black_box(payload))
                    .expect("padded warm cell encode must succeed");
                let (tag, decoded_payload) = split_padded_tagged_frame(black_box(&cell))
                    .expect("padded warm cell decode must succeed");
                black_box((tag, decoded_payload.len()))
            });
        },
    );

    // Opt-in PostQuantum 8192 B fixed warm cell benchmark (representative ~5.5 KiB PQ warm payload).
    let mut pq_warm_payload = warm_high.clone();
    pq_warm_payload.resize(5_600, 0xA5);
    let pq_warm_cell = encode_padded_tagged_frame_with_profile(
        WireProfile::PostQuantum,
        TAG_WARM_BUNDLE,
        &pq_warm_payload,
    )
    .expect("encode padded PQ warm cell");
    assert_eq!(
        pq_warm_cell.len(),
        CELL_PQ_WARM_BYTES,
        "opt-in PQ warm padded cell must equal CELL_PQ_WARM_BYTES (8192)"
    );
    let (dec_pq_tag, dec_pq_payload) =
        split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &pq_warm_cell)
            .expect("split PQ warm cell");
    assert_eq!(dec_pq_tag, TAG_WARM_BUNDLE);
    assert_eq!(dec_pq_payload, pq_warm_payload.as_slice());

    group.bench_with_input(
        BenchmarkId::new(format!("padded_pq_warm_cell_{CELL_PQ_WARM_BYTES}B"), 2usize),
        &pq_warm_payload,
        |b, payload| {
            b.iter(|| {
                let cell = encode_padded_tagged_frame_with_profile(
                    WireProfile::PostQuantum,
                    TAG_WARM_BUNDLE,
                    black_box(payload),
                )
                .expect("padded PQ warm cell encode must succeed");
                let (tag, decoded_payload) = split_padded_tagged_frame_with_profile(
                    WireProfile::PostQuantum,
                    black_box(&cell),
                )
                .expect("padded PQ warm cell decode must succeed");
                black_box((tag, decoded_payload.len()))
            });
        },
    );

    group.finish();
}

criterion_group!(benches, bench_wire_budget);
criterion_main!(benches);
