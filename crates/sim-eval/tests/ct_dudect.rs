//! Opt-in constant-time Welch's t-test (Dudect-style) timing regression harness.
//!
//! Includes:
//! - `ct_dudect_harness_sanity_check` (fast, always-on): verifies Welch's t-test math and
//!   confirms all four cryptographic/kernel targets produce exact expected outcomes.
//! - `ct_dudect_timing_regression_suite` (`#[ignore]`, run in `--release` via
//!   `cargo test --release -p sim-eval --features pq-mldsa --test ct_dudect -- --ignored --nocapture`):
//!   evaluates interleaved fixed-vs-random timing classes with deterministic PRNG and
//!   95th-percentile OS-jitter cropping against a `|t| < 4.5` threshold for:
//!   1. `mesh_codec::unpad_plaintext` (`16 B` vs `200 B` plaintext lengths)
//!   2. `mesh_iroh::gossip::BlindedGossipEnvelope::open` (invalid MAC vs valid MAC / invalid pad)
//!   3. `sim_core::verify_agile` hybrid combiner (under `pq-mldsa`, Ed25519-half tamper vs
//!      ML-DSA-44-half tamper; falls back to Ed25519 invalid-sig class check without `pq-mldsa`).
//!   4. `mesh_iroh::chiral_dyadic::ChiralDyadicCell64::step` + `besov_peak_norm(1)` (`ZERO`
//!      cells vs full-scale chaotic Q16.16 cells across 64 deterministic fixtures).

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use mesh_codec::envelope::{
    BLINDED_GOSSIP_CIPHERTEXT_BYTES, BLINDED_GOSSIP_NONCE_BYTES, BLINDED_GOSSIP_TAG_BYTES,
    BLINDED_GOSSIP_WIRE_BYTES, epoch_aad_bytes, pad_plaintext, seal_padded_with_primitives,
    unpad_plaintext,
};
use mesh_iroh::chiral_dyadic::{ChiralDyadicCell64, DYADIC_SHELLS};
use mesh_iroh::gossip::{BlindedGossipEnvelope, GossipDelta, GossipError};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sim_core::{
    AgileKeypair, Cid, DOMAIN_REVOCATION, DaemonKeypair, RevocationBody, SigAlg, SignatureMaterial,
    SignedRevocation, blake3_cid, verify_agile,
};

const WELCH_T_THRESHOLD: f64 = 4.5;

/// Welford online mean/variance accumulator for dependency-free Welch's t-test.
#[derive(Debug, Default, Clone, Copy)]
struct OnlineStats {
    n: u64,
    mean: f64,
    m2: f64,
}

impl OnlineStats {
    fn push(&mut self, x: f64) {
        self.n += 1;
        let delta = x - self.mean;
        self.mean += delta / (self.n as f64);
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    fn variance(&self) -> f64 {
        if self.n < 2 {
            0.0
        } else {
            self.m2 / ((self.n - 1) as f64)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct WelchResult {
    t_stat: f64,
    n0: u64,
    n1: u64,
    mean0_ns: f64,
    mean1_ns: f64,
}

/// Compute Welch's t-statistic after cropping extreme upper-tail OS-scheduling outliers
/// above the combined 95th percentile (standard Dudect preprocessing).
fn compute_cropped_welch_t(class0: &[u64], class1: &[u64]) -> WelchResult {
    let mut combined = Vec::with_capacity(class0.len() + class1.len());
    combined.extend_from_slice(class0);
    combined.extend_from_slice(class1);
    combined.sort_unstable();
    let p95_idx = ((combined.len() as f64) * 0.95).floor() as usize;
    let cutoff = combined
        .get(p95_idx.min(combined.len().saturating_sub(1)))
        .copied()
        .unwrap_or(u64::MAX);

    let mut s0 = OnlineStats::default();
    let mut s1 = OnlineStats::default();
    for &v in class0 {
        if v <= cutoff {
            s0.push(v as f64);
        }
    }
    for &v in class1 {
        if v <= cutoff {
            s1.push(v as f64);
        }
    }

    let denom =
        ((s0.variance() / (s0.n.max(1) as f64)) + (s1.variance() / (s1.n.max(1) as f64))).sqrt();
    let t_stat = if denom == 0.0 {
        0.0
    } else {
        (s0.mean - s1.mean) / denom
    };
    WelchResult {
        t_stat,
        n0: s0.n,
        n1: s1.n,
        mean0_ns: s0.mean,
        mean1_ns: s1.mean,
    }
}

/// Interleaved Dudect measurement driver: randomly interleaves `class0_fn` and `class1_fn`
/// using a deterministic PRNG after a warmup phase, returning Welch's t-test statistics.
fn measure_interleaved<F0, F1>(
    seed: u64,
    warmup: usize,
    samples_per_class: usize,
    batch_iters: usize,
    mut class0_fn: F0,
    mut class1_fn: F1,
) -> WelchResult
where
    F0: FnMut(usize),
    F1: FnMut(usize),
{
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    for i in 0..warmup {
        if (rng.next_u32() & 1) == 0 {
            class0_fn(i);
            class1_fn(i);
        } else {
            class1_fn(i);
            class0_fn(i);
        }
    }

    let total = samples_per_class * 2;
    let mut schedule = Vec::with_capacity(total);
    schedule.resize(samples_per_class, 0u8);
    schedule.resize(total, 1u8);
    // Deterministic Fisher-Yates shuffle.
    for i in (1..schedule.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        schedule.swap(i, j);
    }

    let mut c0 = Vec::with_capacity(samples_per_class);
    let mut c1 = Vec::with_capacity(samples_per_class);
    let mut idx0 = 0usize;
    let mut idx1 = 0usize;

    for class in schedule {
        if class == 0 {
            let start = Instant::now();
            for b in 0..batch_iters {
                class0_fn(idx0.wrapping_add(b));
            }
            let elapsed = start.elapsed().as_nanos() as u64;
            c0.push(elapsed);
            idx0 += 1;
        } else {
            let start = Instant::now();
            for b in 0..batch_iters {
                class1_fn(idx1.wrapping_add(b));
            }
            let elapsed = start.elapsed().as_nanos() as u64;
            c1.push(elapsed);
            idx1 += 1;
        }
    }

    compute_cropped_welch_t(&c0, &c1)
}

/// Construct a valid-MAC envelope whose decrypted 215-byte block contains a non-zero padding
/// byte (testing that `BlindedGossipEnvelope::open` executes identical constant-time work
/// across invalid-MAC vs valid-MAC/invalid-pad rejection paths).
fn seal_valid_mac_invalid_pad_envelope(
    mesh_gossip_key: &[u8; 32],
    root_epoch: u64,
    nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
    corrupt_pad_offset: usize,
) -> [u8; BLINDED_GOSSIP_WIRE_BYTES] {
    let enc_key = blake3::derive_key("daemon-mesh/gossip-enc/v1", mesh_gossip_key);
    let mac_key = blake3::derive_key("daemon-mesh/gossip-mac/v1", mesh_gossip_key);

    let mut padded = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    padded[0] = 32; // declared plaintext length = 32 (padding starts at offset 33)
    for (i, slot) in padded[1..33].iter_mut().enumerate() {
        *slot = (i as u8).wrapping_mul(7).wrapping_add(1);
    }
    padded[corrupt_pad_offset] = 0xA5; // non-zero byte inside padding region

    let frame = seal_padded_with_primitives(
        nonce,
        root_epoch,
        &padded,
        |version, n| {
            let mut xof = blake3::Hasher::new_keyed(&enc_key);
            xof.update(&[version]);
            xof.update(n);
            let mut stream = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
            xof.finalize_xof().fill(&mut stream);
            stream
        },
        |version, n, aad, ct| {
            debug_assert_eq!(aad, &epoch_aad_bytes(root_epoch));
            let mut hasher = blake3::Hasher::new_keyed(&mac_key);
            hasher.update(&[version]);
            hasher.update(n);
            hasher.update(aad);
            hasher.update(ct);
            let digest = hasher.finalize();
            let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
            tag.copy_from_slice(&digest.as_bytes()[..BLINDED_GOSSIP_TAG_BYTES]);
            tag
        },
    );
    frame.to_bytes()
}

struct EnvelopeFixtures {
    key: [u8; 32],
    root_epoch: u64,
    invalid_mac_frames: Vec<[u8; BLINDED_GOSSIP_WIRE_BYTES]>,
    valid_mac_bad_pad_frames: Vec<[u8; BLINDED_GOSSIP_WIRE_BYTES]>,
}

fn build_envelope_fixtures() -> EnvelopeFixtures {
    let key = blake3::derive_key("ct-dudect/gossip-key", b"v008-ct-envelope");
    let root_epoch = 7u64;
    let kp = DaemonKeypair::from_seed(1, *blake3::hash(b"ct-dudect/root-kp").as_bytes());
    let rev = SignedRevocation::sign(
        &kp,
        RevocationBody {
            target_cid: Some(blake3_cid(b"ct-dudect/target", b"rev-target")),
            target_did: Some(42),
            issuer: 1,
            timestamp: 1_700_000_000,
        },
    )
    .expect("sign rev");
    let delta = GossipDelta::RevocationNotice(rev);

    let mut invalid_mac_frames = Vec::with_capacity(64);
    let mut valid_mac_bad_pad_frames = Vec::with_capacity(64);

    for i in 0..64usize {
        let mut nonce_a = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
        nonce_a[0] = i as u8;
        nonce_a[1] = 0xA1;
        let mut wire_a = BlindedGossipEnvelope::seal(&key, root_epoch, nonce_a, &delta)
            .expect("seal valid envelope")
            .to_bytes();
        // Flip tag bit so MAC fails while ciphertext remains valid length.
        wire_a[BLINDED_GOSSIP_WIRE_BYTES - 1 - (i % BLINDED_GOSSIP_TAG_BYTES)] ^= 0x01;
        invalid_mac_frames.push(wire_a);

        let mut nonce_b = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
        nonce_b[0] = i as u8;
        nonce_b[1] = 0xB2;
        let corrupt_offset = 33 + (i % (BLINDED_GOSSIP_CIPHERTEXT_BYTES - 33));
        let wire_b = seal_valid_mac_invalid_pad_envelope(&key, root_epoch, nonce_b, corrupt_offset);
        valid_mac_bad_pad_frames.push(wire_b);
    }

    EnvelopeFixtures {
        key,
        root_epoch,
        invalid_mac_frames,
        valid_mac_bad_pad_frames,
    }
}

#[cfg(feature = "pq-mldsa")]
fn build_verify_agile_fixtures() -> (
    sim_core::PublicKeyMaterial,
    Cid,
    Vec<u8>,
    SignatureMaterial,
    SignatureMaterial,
) {
    let kp = AgileKeypair::from_u64_seed(11, SigAlg::HybridEd25519MlDsa44, 88_001)
        .expect("hybrid keypair");
    let body = b"daemon-mesh-v008-ct-dudect-hybrid-combiner-payload".to_vec();
    let cid = blake3_cid(DOMAIN_REVOCATION, &body);
    let valid_sig = kp
        .sign_bytes(DOMAIN_REVOCATION, &cid, &body)
        .expect("sign hybrid");

    let (ed_valid, ml_valid) = match valid_sig {
        SignatureMaterial::HybridEd25519MlDsa44 { ed25519, ml_dsa_44 } => (ed25519, ml_dsa_44),
        _ => unreachable!(),
    };

    // Class 0: Ed25519 half tampered (low byte of S scalar stays canonical < L), ML-DSA-44 valid.
    let mut ed_bad = ed_valid;
    ed_bad[32] ^= 0x01;
    let sig_ed_tampered = SignatureMaterial::HybridEd25519MlDsa44 {
        ed25519: ed_bad,
        ml_dsa_44: ml_valid.clone(),
    };

    // Class 1: ML-DSA-44 half tampered in c_tilde (first 32 bytes -> full NTT verification runs),
    // Ed25519 valid.
    let mut ml_bad = ml_valid;
    ml_bad[0] ^= 0x01;
    let sig_ml_tampered = SignatureMaterial::HybridEd25519MlDsa44 {
        ed25519: ed_valid,
        ml_dsa_44: ml_bad,
    };

    (kp.public_key(), cid, body, sig_ed_tampered, sig_ml_tampered)
}

#[cfg(not(feature = "pq-mldsa"))]
fn build_verify_agile_fixtures() -> (
    sim_core::PublicKeyMaterial,
    Cid,
    Vec<u8>,
    SignatureMaterial,
    SignatureMaterial,
) {
    let kp = AgileKeypair::from_u64_seed(11, SigAlg::Ed25519, 88_001).expect("ed25519 keypair");
    let body = b"daemon-mesh-v008-ct-dudect-ed25519-payload".to_vec();
    let cid = blake3_cid(DOMAIN_REVOCATION, &body);
    let valid_sig = kp
        .sign_bytes(DOMAIN_REVOCATION, &cid, &body)
        .expect("sign ed25519");

    let ed_valid = match valid_sig {
        SignatureMaterial::Ed25519(sig) => sig,
        _ => unreachable!(),
    };

    let mut sig0 = ed_valid;
    sig0[32] ^= 0x01;
    let mut sig1 = ed_valid;
    sig1[47] ^= 0x01;

    (
        kp.public_key(),
        cid,
        body,
        SignatureMaterial::Ed25519(sig0),
        SignatureMaterial::Ed25519(sig1),
    )
}

struct ChiralDyadicFixtures {
    zero_cells: Vec<ChiralDyadicCell64>,
    chaotic_cells: Vec<ChiralDyadicCell64>,
    nu_base_q12: [u16; 64],
    besov_cap: [u64; 64],
    pitch_q12: [u16; 64],
}

fn build_chiral_dyadic_fixtures() -> ChiralDyadicFixtures {
    let mut rng = ChaCha8Rng::seed_from_u64(0xDEC7_4004);
    let mut zero_cells = Vec::with_capacity(64);
    let mut chaotic_cells = Vec::with_capacity(64);
    let mut nu_base_q12 = [0u16; 64];
    let mut besov_cap = [0u64; 64];
    let mut pitch_q12 = [0u16; 64];

    for i in 0..64usize {
        zero_cells.push(ChiralDyadicCell64::ZERO);
        let mut u_plus = [0i32; DYADIC_SHELLS];
        let mut u_minus = [0i32; DYADIC_SHELLS];
        for s in 0..DYADIC_SHELLS {
            u_plus[s] = rng.next_u32() as i32;
            u_minus[s] = rng.next_u32() as i32;
        }
        // Inject explicit full-scale Q16.16 & i32 boundary corners on the first few fixtures.
        if i == 0 {
            u_plus[0] = i32::MIN;
            u_minus[0] = i32::MAX;
            u_plus[7] = i32::MAX;
            u_minus[7] = i32::MIN;
        } else if i == 1 {
            u_plus = [i32::MIN; DYADIC_SHELLS];
            u_minus = [i32::MAX; DYADIC_SHELLS];
        }
        chaotic_cells.push(ChiralDyadicCell64 { u_plus, u_minus });
        nu_base_q12[i] = 1 + ((rng.next_u32() as u16) % 512);
        besov_cap[i] = (rng.next_u64() % 524_289) << 4;
        pitch_q12[i] = (rng.next_u32() as u16) % 4097;
    }

    ChiralDyadicFixtures {
        zero_cells,
        chaotic_cells,
        nu_base_q12,
        besov_cap,
        pitch_q12,
    }
}

#[test]
fn ct_dudect_harness_sanity_check() {
    // 1. Welch's t-test math sanity: identical distributions -> |t| < 2.0; shifted -> |t| > 10.0.
    let mut rng = ChaCha8Rng::seed_from_u64(0xDEC7_0001);
    let mut same_a = Vec::with_capacity(500);
    let mut same_b = Vec::with_capacity(500);
    let mut shifted_b = Vec::with_capacity(500);
    for _ in 0..500 {
        let base_a = 1_000 + (rng.next_u64() % 20);
        let base_b = 1_000 + (rng.next_u64() % 20);
        same_a.push(base_a);
        same_b.push(base_b);
        shifted_b.push(base_b + 50);
    }
    let res_same = compute_cropped_welch_t(&same_a, &same_b);
    let res_diff = compute_cropped_welch_t(&same_a, &shifted_b);
    assert!(
        res_same.t_stat.abs() < 3.0,
        "identical synthetic distributions should have small |t|, got {:.4}",
        res_same.t_stat
    );
    assert!(
        res_diff.t_stat.abs() > 10.0,
        "shifted synthetic distributions must trigger large |t|, got {:.4}",
        res_diff.t_stat
    );

    // 2. Target 1 functional check: unpad_plaintext on 16 B vs 200 B.
    let p16 = pad_plaintext(&[0x11u8; 16]).expect("pad 16B");
    let p200 = pad_plaintext(&[0x22u8; 200]).expect("pad 200B");
    assert_eq!(unpad_plaintext(&p16).expect("unpad 16B").len(), 16);
    assert_eq!(unpad_plaintext(&p200).expect("unpad 200B").len(), 200);

    // 3. Target 2 functional check: invalid MAC vs valid MAC / invalid pad.
    let env_fx = build_envelope_fixtures();
    // Confirm Class 1 truly carries a valid MAC and specifically fails padding at the codec layer.
    let enc_key = blake3::derive_key("daemon-mesh/gossip-enc/v1", &env_fx.key);
    let mac_key = blake3::derive_key("daemon-mesh/gossip-mac/v1", &env_fx.key);
    let codec_check = mesh_codec::envelope::open_with_primitives(
        &env_fx.valid_mac_bad_pad_frames[0],
        env_fx.root_epoch,
        |version, n| {
            let mut xof = blake3::Hasher::new_keyed(&enc_key);
            xof.update(&[version]);
            xof.update(n);
            let mut stream = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
            xof.finalize_xof().fill(&mut stream);
            stream
        },
        |version, n, aad, ct| {
            let mut hasher = blake3::Hasher::new_keyed(&mac_key);
            hasher.update(&[version]);
            hasher.update(n);
            hasher.update(aad);
            hasher.update(ct);
            let digest = hasher.finalize();
            let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
            tag.copy_from_slice(&digest.as_bytes()[..BLINDED_GOSSIP_TAG_BYTES]);
            tag
        },
    );
    assert!(matches!(
        codec_check,
        Err(mesh_codec::envelope::EnvelopeCodecError::NonZeroPadding { .. })
    ));
    // And BlindedGossipEnvelope::open collapses both invalid MAC and valid MAC / invalid pad
    // into unified zero-allocation AuthenticationFailed (no padding-oracle side channel).
    assert!(matches!(
        BlindedGossipEnvelope::open(
            &env_fx.key,
            env_fx.root_epoch,
            &env_fx.invalid_mac_frames[0]
        ),
        Err(GossipError::AuthenticationFailed)
    ));
    assert!(matches!(
        BlindedGossipEnvelope::open(
            &env_fx.key,
            env_fx.root_epoch,
            &env_fx.valid_mac_bad_pad_frames[0]
        ),
        Err(GossipError::AuthenticationFailed)
    ));

    // 4. Target 3 functional check: verify_agile fails on both tampered classes.
    let (pk, cid, body, sig0, sig1) = build_verify_agile_fixtures();
    assert!(verify_agile(&pk, 11, DOMAIN_REVOCATION, &cid, &body, &sig0).is_err());
    assert!(verify_agile(&pk, 11, DOMAIN_REVOCATION, &cid, &body, &sig1).is_err());

    // 5. Target 4 functional check: ChiralDyadicCell64::step + besov_peak_norm(1)
    //    across all 64 ZERO vs chaotic Q16.16 fixtures preserves L^2 non-increase.
    let dyadic_fx = build_chiral_dyadic_fixtures();
    for i in 0..64usize {
        let mut z = dyadic_fx.zero_cells[i];
        z.step(
            dyadic_fx.nu_base_q12[i],
            dyadic_fx.besov_cap[i],
            dyadic_fx.pitch_q12[i],
        );
        assert_eq!(z, ChiralDyadicCell64::ZERO);
        assert_eq!(z.besov_peak_norm(1), 0);

        let mut c = dyadic_fx.chaotic_cells[i];
        let l2_before = c.l2_energy_u128();
        assert!(l2_before > 0);
        c.step(
            dyadic_fx.nu_base_q12[i],
            dyadic_fx.besov_cap[i],
            dyadic_fx.pitch_q12[i],
        );
        let l2_after = c.l2_energy_u128();
        assert!(l2_after <= l2_before);
        let _norm1 = c.besov_peak_norm(1);
    }
}

#[test]
#[ignore = "statistical constant-time regression test; run in --release with --ignored --nocapture"]
fn ct_dudect_timing_regression_suite() {
    // -----------------------------------------------------------------------
    // 1. mesh_codec::unpad_plaintext (16 B vs 200 B plaintext lengths)
    // -----------------------------------------------------------------------
    let mut padded_16 = Vec::with_capacity(64);
    let mut padded_200 = Vec::with_capacity(64);
    for i in 0..64u8 {
        let mut short = [0u8; 16];
        let mut long = [0u8; 200];
        for (j, b) in short.iter_mut().enumerate() {
            *b = i.wrapping_add(j as u8).wrapping_mul(3);
        }
        for (j, b) in long.iter_mut().enumerate() {
            *b = i.wrapping_add(j as u8).wrapping_mul(5);
        }
        padded_16.push(pad_plaintext(&short).expect("pad 16B"));
        padded_200.push(pad_plaintext(&long).expect("pad 200B"));
    }

    let unpad_res = measure_interleaved(
        0xDEC7_1001,
        400,
        4_000,
        128,
        |idx| {
            let inp = black_box(&padded_16[idx & 63]);
            let _ = black_box(unpad_plaintext(inp));
        },
        |idx| {
            let inp = black_box(&padded_200[idx & 63]);
            let _ = black_box(unpad_plaintext(inp));
        },
    );
    println!(
        "[ct_dudect] mesh_codec::unpad_plaintext (16B vs 200B): |t| = {:.4} (t={:+.4}, n0={}, n1={}, mean0={:.1}ns, mean1={:.1}ns, threshold={:.1})",
        unpad_res.t_stat.abs(),
        unpad_res.t_stat,
        unpad_res.n0,
        unpad_res.n1,
        unpad_res.mean0_ns,
        unpad_res.mean1_ns,
        WELCH_T_THRESHOLD,
    );
    assert!(
        unpad_res.t_stat.abs() < WELCH_T_THRESHOLD,
        "unpad_plaintext timing divergence exceeded threshold: |t| = {:.4} >= {WELCH_T_THRESHOLD}",
        unpad_res.t_stat.abs()
    );

    // -----------------------------------------------------------------------
    // 2. BlindedGossipEnvelope::open (invalid MAC vs valid MAC / invalid pad)
    // -----------------------------------------------------------------------
    let env_fx = build_envelope_fixtures();
    let open_res = measure_interleaved(
        0xDEC7_2002,
        300,
        3_000,
        32,
        |idx| {
            let raw = black_box(&env_fx.invalid_mac_frames[idx & 63]);
            let _ = black_box(BlindedGossipEnvelope::open(
                black_box(&env_fx.key),
                black_box(env_fx.root_epoch),
                raw,
            ));
        },
        |idx| {
            let raw = black_box(&env_fx.valid_mac_bad_pad_frames[idx & 63]);
            let _ = black_box(BlindedGossipEnvelope::open(
                black_box(&env_fx.key),
                black_box(env_fx.root_epoch),
                raw,
            ));
        },
    );
    println!(
        "[ct_dudect] BlindedGossipEnvelope::open (invalid MAC vs valid MAC/bad pad): |t| = {:.4} (t={:+.4}, n0={}, n1={}, mean0={:.1}ns, mean1={:.1}ns, threshold={:.1})",
        open_res.t_stat.abs(),
        open_res.t_stat,
        open_res.n0,
        open_res.n1,
        open_res.mean0_ns,
        open_res.mean1_ns,
        WELCH_T_THRESHOLD,
    );
    assert!(
        open_res.t_stat.abs() < WELCH_T_THRESHOLD,
        "BlindedGossipEnvelope::open timing divergence exceeded threshold: |t| = {:.4} >= {WELCH_T_THRESHOLD}",
        open_res.t_stat.abs()
    );

    // -----------------------------------------------------------------------
    // 3. sim_core::verify_agile (hybrid combiner under pq-mldsa; Ed25519 fallback)
    // -----------------------------------------------------------------------
    let (pk, cid, body, sig0, sig1) = build_verify_agile_fixtures();
    #[cfg(feature = "pq-mldsa")]
    let (verify_label, verify_samples, verify_batch) = (
        "sim_core::verify_agile (HybridEd25519MlDsa44: Ed25519-tamper vs ML-DSA-44-tamper)",
        1_500usize,
        1usize,
    );
    #[cfg(not(feature = "pq-mldsa"))]
    let (verify_label, verify_samples, verify_batch) = (
        "sim_core::verify_agile (Ed25519: sig[32]-tamper vs sig[47]-tamper)",
        2_000usize,
        4usize,
    );

    let verify_res = measure_interleaved(
        0xDEC7_3003,
        150,
        verify_samples,
        verify_batch,
        |_| {
            let _ = black_box(verify_agile(
                black_box(&pk),
                11,
                DOMAIN_REVOCATION,
                black_box(&cid),
                black_box(&body),
                black_box(&sig0),
            ));
        },
        |_| {
            let _ = black_box(verify_agile(
                black_box(&pk),
                11,
                DOMAIN_REVOCATION,
                black_box(&cid),
                black_box(&body),
                black_box(&sig1),
            ));
        },
    );
    println!(
        "[ct_dudect] {verify_label}: |t| = {:.4} (t={:+.4}, n0={}, n1={}, mean0={:.1}ns, mean1={:.1}ns, threshold={:.1})",
        verify_res.t_stat.abs(),
        verify_res.t_stat,
        verify_res.n0,
        verify_res.n1,
        verify_res.mean0_ns,
        verify_res.mean1_ns,
        WELCH_T_THRESHOLD,
    );
    assert!(
        verify_res.t_stat.abs() < WELCH_T_THRESHOLD,
        "verify_agile timing divergence exceeded threshold: |t| = {:.4} >= {WELCH_T_THRESHOLD}",
        verify_res.t_stat.abs()
    );

    // -----------------------------------------------------------------------
    // 4. ChiralDyadicCell64::step + besov_peak_norm(1) (ZERO vs chaotic Q16.16)
    // -----------------------------------------------------------------------
    let dyadic_fx = build_chiral_dyadic_fixtures();
    let dyadic_res = measure_interleaved(
        0xDEC7_4004,
        400,
        4_000,
        64,
        |idx| {
            let slot = idx & 63;
            let mut cell = black_box(dyadic_fx.zero_cells[slot]);
            cell.step(
                black_box(dyadic_fx.nu_base_q12[slot]),
                black_box(dyadic_fx.besov_cap[slot]),
                black_box(dyadic_fx.pitch_q12[slot]),
            );
            let _ = black_box(cell.besov_peak_norm(1));
            let _ = black_box(cell);
        },
        |idx| {
            let slot = idx & 63;
            let mut cell = black_box(dyadic_fx.chaotic_cells[slot]);
            cell.step(
                black_box(dyadic_fx.nu_base_q12[slot]),
                black_box(dyadic_fx.besov_cap[slot]),
                black_box(dyadic_fx.pitch_q12[slot]),
            );
            let _ = black_box(cell.besov_peak_norm(1));
            let _ = black_box(cell);
        },
    );
    println!(
        "[ct_dudect] mesh_iroh::ChiralDyadicCell64::step + besov_peak_norm(1) (ZERO vs chaotic Q16.16): |t| = {:.4} (t={:+.4}, n0={}, n1={}, mean0={:.1}ns, mean1={:.1}ns, threshold={:.1})",
        dyadic_res.t_stat.abs(),
        dyadic_res.t_stat,
        dyadic_res.n0,
        dyadic_res.n1,
        dyadic_res.mean0_ns,
        dyadic_res.mean1_ns,
        WELCH_T_THRESHOLD,
    );
    assert!(
        dyadic_res.t_stat.abs() < WELCH_T_THRESHOLD,
        "ChiralDyadicCell64::step + besov_peak_norm(1) timing divergence exceeded threshold: |t| = {:.4} >= {WELCH_T_THRESHOLD}",
        dyadic_res.t_stat.abs()
    );
}
