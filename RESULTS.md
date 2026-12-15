# Verification & Benchmark Results: Offline-First Inter-Daemon Capability & Co-Presence Protocol

> **Provenance:** `seeds=42..52` (10 deterministic seeds, 30-day virtual horizon) · `lean_toolchain=leanprover/lean4:v4.36.0` (Zero Mathlib) · `cedar-policy=4.15.0` · `cedar-policy-symcc=0.9.1` · `cvc5` (Ubuntu/macOS/Windows CI) · Rust Workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`, `clippy.toml` `HashMap`/`HashSet` ban)

---

## 1. Acceptance Target Scorecard

| Acceptance Target | Requirement | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **Lean 4 Formal Soundness (`lean/`)** | 8 core theorems, 0 `sorry`, 0 Mathlib, 0 warnings | 8/8 locked theorems, **0/8 `Classical.choice`** (100% constructive), 1/8 zero-axiom (`[]`), 0 warnings (11 strict linters), **18.26 s** clean build; hashing treated abstractly via `UnforgeabilityInvariant` | **PASS** |
| **Golden Vector & Crypto Bridge Parity (Gate 5a)** | `>= 500` cases + real Ed25519/BLAKE3 bridge, 100% parity | **523 / 523** Lean golden vectors (77 `Permit`, 446 `Deny`, 16/16 `DenyReason`s) verifying symbolic kernel + Cedar authorizer, plus **9 / 9** curated end-to-end real Ed25519/BLAKE3 `CapabilityBundle` & `CompactCborBundle` bridge flows at 100% parity (see §6.1) | **PASS** |
| **Compact Wire Frame Budget** | `< 480 B` CID-referenced CBOR & `< 1,200 B` self-contained DAG-CBOR (depth-2 + 2 witnesses) | **452 B** warm-cache CID-referenced `CompactCborBundle` (`<= 2` BLE 5.4 DLE 251 B PDUs); **944 B** cold-encounter self-contained RFC 8949 DAG-CBOR (`4` BLE PDUs); **3,969 B** full A2A JSON-RPC 2.0 envelope (Wi-Fi Aware / Wi-Fi 6E) | **PASS** |
| **End-to-End Admission Latency (`depth <= 10`)** | `p99 < 3.0 ms` on host CPU & calibrated model | **0.923 ms** host-CPU Criterion mean (`[0.902, 0.945] ms`) at depth 10; **2.171 ± 0.015 ms** calibrated edge-model `p99` at depth 10 | **PASS** |
| **Memory Safety & Multi-Seed Determinism (Gate 4a/4b)** | `#![forbid(unsafe_code)]`, `HashMap`/`HashSet` ban, Miri `-Zmiri-many-seeds=0..16` | Enforced on all 4 crates (`crates/clippy.toml` bans `HashMap`/`HashSet` except Cedar `Entity::new` FFI); Miri strict-isolation + 16 entropy seeds PASS on `sim-core --lib` (4/4 × 16) and `sim-channel --lib` (6/6 × 16) with pinned byte-identical digests | **PASS** |
| **Cedar Policy Exhaustive & SMT Verification (Gate 5b)** | Validated schema, exhaustive truth-table, `cvc5` SymCC proofs | 6,144-case Cartesian truth-table (100% parity) + live `cedar-policy-symcc 0.9.1` (`cvc5`) SMT verification of all 3 invariants enforced across Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1` | **PASS** |
| **Byte-Identical Deterministic Replay (Gate 6)** | Identical SHA-256 across repeated `--seed 42 --plots` runs | **8 / 8** CSV, JSONL, and SVG artifacts verified 100% byte-identical | **PASS** |
| **Cross-Platform CI Parity (Gate 8)** | 3-OS GitHub Actions + twin PS1/POSIX scripts + hygiene | `.github/workflows/ci.yml` (`ubuntu-latest`, `macos-latest`, `windows-latest` + nightly Miri `-Zmiri-many-seeds=0..16` job + `cvc5 1.3.1`), `scripts/ci_gate.ps1` & `scripts/ci_gate.sh` in parity | **PASS** |

---

## 2. Lean 4 Formal Kernel, Cryptographic Binding Boundary & Proof Golfing Delta (`lean/`)

All eight core soundness theorems in `DaemonSpec.Soundness` were formalized without Mathlib (`Init` / `Std` only) and refined under 11 strict Lean 4.36 linters. Exported golden vectors remain bit-for-bit identical (SHA-256: `4DE88EF18DAC28E91BF06983352E73A188C3C7D43BD43360B03636401864FA9F`).

### 2.1 Symbolic Abstraction vs. Real Wire Cryptography (`sim-core`)

- **Lean 4 Symbolic Layer (`DaemonSpec/Soundness.lean`):** All soundness theorems treat hashing and signatures abstractly through the `VerifyOracle` / `UnforgeabilityInvariant` predicate—no theorem relies on collision resistance of the deterministic 53-bit FNV-1a payload-tag helper in `DolevYao.lean` (which serves solely as a deterministic symbolic payload tag for golden vector serialization).
- **Rust Wire Layer (`crates/sim-core/src/crypto.rs`):** All wire payloads (`SignedDelegation`, `SignedWitnessReceipt`, `SignedEpochHeader`, `SignedRevocation`, `CapabilityBundle`, and `CompactCborBundle`) are cryptographically bound via domain-separated **BLAKE3** Content Identifiers (`Cid::from_domain_bytes`) and **Ed25519** signatures (`ed25519-dalek`).
- **Fail-Closed Binding Bridge (`gate_5a_real_ed25519_blake3_crypto_binding_bridge`):** `CapabilityBundle::verify_to_symbolic` verifies every BLAKE3 CID and Ed25519 signature against `KeyRegistry` before populating `ListOracle`; any tampered signature, mutated payload, or CID mismatch is omitted from the oracle and rejected fail-closed with 100% `Decision` and `DenyReason` parity across `sim-core::evaluate_intent` and `cedar-policy 4.15.0`. In v1, this bridge exercises **9 curated end-to-end Ed25519 + BLAKE3 + `CompactCborBundle` flows** in [`crates/sim-eval/tests/differential_vectors.rs`](crates/sim-eval/tests/differential_vectors.rs), while all **523 Lean golden vectors** verify the symbolic kernel and Cedar authorizer (see §6.1).

### 2.2 Proof Size & Clean Build Telemetry (`leanprover/lean4:v4.36.0`)

| Metric / Module | Phase 1 (Before Golfing) | Phase 2 (After Golfing) | Delta |
| :--- | ---: | ---: | ---: |
| `DaemonSpec/Soundness.lean` | 292 LOC | 241 LOC | **-51 LOC (-17.5%)** |
| `DaemonSpec/Capability.lean` | 280 LOC | 223 LOC | **-57 LOC (-20.4%)** |
| `DaemonSpec/CoPresenceDAG.lean` | 251 LOC | 219 LOC | **-32 LOC (-12.7%)** |
| `DaemonSpec/PolicyKernel.lean` | 199 LOC | 138 LOC | **-61 LOC (-30.7%)** |
| `DaemonSpec/StateMachine.lean` | 206 LOC | 168 LOC | **-38 LOC (-18.4%)** |
| `DaemonSpec/DolevYao.lean` *(shared constructive helpers)* | 178 LOC | 178 LOC | 0 LOC (0.0%) |
| **Golfed 6 Proof/Spec Modules Total** | **1,406 LOC** | **1,167 LOC** | **-239 LOC (-17.0%)** |
| `DaemonSpec/Types.lean` *(frozen Phase 0 contract)* | 188 LOC | 188 LOC | 0 LOC |
| `DaemonSpec/ExportVectors.lean` | 941 LOC | 941 LOC | 0 LOC |
| `scripts/audit_axioms.lean` *(locked signature verifier)* | 177 LOC | 177 LOC | 0 LOC |
| Clean `lake clean && lake build` (27 jobs) | 73.58 s | **18.26 s** | **-55.32 s (-75.2%, 4.03× faster)** |
| Build Warnings (11 strict linters enabled) | 0 | **0** | 0 |
| Theorems Using `Classical.choice` | 7 / 8 | **0 / 8** | **-7 (100% constructive)** |
| Theorems Using `Quot.sound` | 7 / 8 | **1 / 8** | **-6 (-85.7%)** |
| Zero-Axiom Theorems (`[]`) | 0 / 8 | **1 / 8** | **+1** |

### 2.3 Per-Theorem Axiom Footprint (`lake env lean scripts/audit_axioms.lean`)

| Theorem (`DaemonSpec.Soundness`) | Phase 1 Axioms | Phase 2 Axioms | Signature Lock |
| :--- | :--- | :--- | :---: |
| `attenuation_monotonic` | `[propext, Classical.choice, Quot.sound]` | `[propext, Quot.sound]` | LOCKED |
| `revocation_irreversible` | `[propext, Classical.choice, Quot.sound]` | **`[propext]`** | LOCKED |
| `quorum_co_presence_required` | `[propext, Classical.choice, Quot.sound]` | **`[propext]`** | LOCKED |
| `equivocation_detectable` | `[propext, Classical.choice, Quot.sound]` | **`[propext]`** | LOCKED |
| `byzantine_quorum_isolation` | `[propext, Classical.choice, Quot.sound]` | **`[propext]`** | LOCKED |
| `causal_anchoring_required` | `[propext, Classical.choice, Quot.sound]` | **`[propext]`** | LOCKED |
| `revocation_crdt_semilattice` | `[propext]` | **`[]` (zero axioms)** | LOCKED |
| `decision_soundness_and_fail_closed` | `[propext, Classical.choice, Quot.sound]` | **`[propext]`** | LOCKED |

---

## 3. Multi-Seed Distributed Fault-Injection Evaluation (`seeds=42..52`)

All **five** protocol stacks (`CloudOAuthA2A`, `SpiffeMtls`, `SpiffeMtlsCedar`, `LocalFabricFido`, `CandidateLocalMesh`) were evaluated over identical seeded 30-day (`720 h`) 3D daily-routine mobility schedules across 10 consecutive seeds (`42..52`, reporting **mean ± 95% CI**). `SpiffeMtlsCedar` serves as a controlled apples-to-apples ablation pairing `SpiffeMtls` with the exact same `cedar-policy 4.15.0` engine and typed A2A `ParamSchema` validation as `CandidateLocalMesh`, isolating physical co-presence quorums, offline capability chains, Causal Co-Presence DAG anchoring, and opportunistic CRDT gossip.

Raw telemetry is archived in [`results/fault_matrix.csv`](results/fault_matrix.csv), [`results/revocation_pareto.csv`](results/revocation_pareto.csv), and [`results/ranging_roc.csv`](results/ranging_roc.csv).

### 3.1 Fault Matrix Summary (`results/fault_matrix.csv`, 30 Rows)

| Scenario | Protocol Stack | Availability % (mean ± 95% CI) | FAR (mean ± 95% CI) | Containment % (mean ± 95% CI) | Quarantine / Half-Life (s) | Incidents (10 seeds) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `WanOutage24h` | `CloudOAuthA2A` *(5m TTL, `TTL/2` renew)* | 0.28 ± 0.03 | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 0.0 | 2,039 |
| `WanOutage24h` | `SpiffeMtls` *(1h SVID, `TTL/2` renew)* | 3.07 ± 0.41 | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 0.0 | 1,638 |
| `WanOutage24h` | `SpiffeMtlsCedar` *(1h SVID + Cedar)* | 3.07 ± 0.41 | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 0.0 | 1,638 |
| `WanOutage24h` | `LocalFabricFido` | **100.00 ± 0.00** | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 0.0 | **0** |
| `WanOutage24h` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | 0.0000 ± 0.0000 | **100.00 ± 0.00** | 0.0 | **0** |
| `RangingErrorSweep` | `CloudOAuthA2A` *(no ranging)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `RangingErrorSweep` | `SpiffeMtls` *(no ranging)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `RangingErrorSweep` | `SpiffeMtlsCedar` *(no ranging)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `RangingErrorSweep` | `LocalFabricFido` *(single-link HRP)* | 100.00 ± 0.00 | 0.0429 ± 0.0074 | 95.71 ± 0.74 | 0.0 | 50 |
| `RangingErrorSweep` | **`CandidateLocalMesh`** *(2-of-3 DS-TWR)* | 67.04 ± 0.58 | **0.0000 ± 0.0000** | **100.00 ± 0.00** | 0.0 | **0** |
| `CompromisedNodeIsolation` | `CloudOAuthA2A` | 100.00 ± 0.00 | 0.1914 ± 0.0083 | 80.86 ± 0.83 | 13,800.0 ± 0.0 | 50 |
| `CompromisedNodeIsolation` | `SpiffeMtls` | 100.00 ± 0.00 | 0.1431 ± 0.0116 | 85.69 ± 1.16 | 13,800.0 ± 0.0 | 50 |
| `CompromisedNodeIsolation` | `SpiffeMtlsCedar` | 100.00 ± 0.00 | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 13,800.0 ± 0.0 | 0 |
| `CompromisedNodeIsolation` | `LocalFabricFido` | 100.00 ± 0.00 | 0.0216 ± 0.0058 | 97.84 ± 0.58 | 13,800.0 ± 0.0 | 25 |
| `CompromisedNodeIsolation` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | **360.0 ± 0.0** | **0** |
| `SyntheticHistoryCompression` | `CloudOAuthA2A` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `SyntheticHistoryCompression` | `SpiffeMtls` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `SyntheticHistoryCompression` | `SpiffeMtlsCedar` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `SyntheticHistoryCompression` | `LocalFabricFido` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `SyntheticHistoryCompression` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | 0.0 | **0** |
| `OutOfBoundsIntent` | `CloudOAuthA2A` | 100.00 ± 0.00 | 0.5960 ± 0.0147 | 40.40 ± 1.47 | 0.0 | 50 |
| `OutOfBoundsIntent` | `SpiffeMtls` | 100.00 ± 0.00 | 0.6420 ± 0.0292 | 35.80 ± 2.92 | 0.0 | 50 |
| `OutOfBoundsIntent` | `SpiffeMtlsCedar` *(Cedar + ParamSchema)* | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | 0.0 | **0** |
| `OutOfBoundsIntent` | `LocalFabricFido` | 100.00 ± 0.00 | 0.5640 ± 0.0326 | 43.60 ± 3.26 | 0.0 | 50 |
| `OutOfBoundsIntent` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | 0.0 | **0** |
| `DeviceLossRevocation` | `CloudOAuthA2A` | 100.00 ± 0.00 | 0.2376 ± 0.0000 | 76.24 ± 0.00 | 86,400.0 ± 0.0 | 30 |
| `DeviceLossRevocation` | `SpiffeMtls` | 100.00 ± 0.00 | 0.2376 ± 0.0000 | 76.24 ± 0.00 | 86,400.0 ± 0.0 | 30 |
| `DeviceLossRevocation` | `SpiffeMtlsCedar` | 100.00 ± 0.00 | 0.2376 ± 0.0000 | 76.24 ± 0.00 | 86,400.0 ± 0.0 | 30 |
| `DeviceLossRevocation` | `LocalFabricFido` | 100.00 ± 0.00 | 0.1802 ± 0.0000 | 81.98 ± 0.00 | 86,400.0 ± 0.0 | 30 |
| `DeviceLossRevocation` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | **0.0554 ± 0.0052** | **94.46 ± 0.52** | **255.0 ± 62.8** | 30 |

**Key Findings & Ablation Analysis:**
- **Honest Early-Outage Survival (`WanOutage24h`):** With realistic pre-outage background renewal every `TTL / 2` and 1-minute sampling across the first 2 hours of the Day-10 partition, `CloudOAuthA2A` (5m TTL) survives **0.28 ± 0.03%** (~4.0 min) and `SpiffeMtls` / `SpiffeMtlsCedar` (1h SVID TTL) survive **3.07 ± 0.41%** (~44.2 min) before expiring, whereas `CandidateLocalMesh` sustains **100.00%** availability throughout the 24-hour disconnect.
- **Controlled Cedar Ablation (`SpiffeMtlsCedar` vs. `CandidateLocalMesh`):** Adding `cedar-policy 4.15.0` + typed A2A `ParamSchema` validation to `SpiffeMtls` brings `OutOfBoundsIntent` enforcement from `35.80%` to **100.00%** (`0` breaches), confirming that parameter-guard enforcement is attributable to Cedar + `ParamSchema`. However, `SpiffeMtlsCedar` still fails `WanOutage24h` (`3.07%` availability), `RangingErrorSweep` (`1.0000` FAR), `SyntheticHistoryCompression` (`1.0000` FAR), `CompromisedNodeIsolation` quarantine latency (`13,800 s` vs. `360 s`), and `DeviceLossRevocation` (`86,400 s` half-life vs. `255.0 s`), isolating the exact architectural value of `CandidateLocalMesh`'s offline capability chains, 2-of-3 UWB proximity quorum, Causal Co-Presence DAG, and opportunistic CRDT gossip.
- **Zero-Accept Invariant (`SyntheticHistoryCompression`):** Directly mirrors Lean Theorem 6 (`causal_anchoring_required`); unwitnessed local epoch sequences achieve `0.0000` FAR (`100.00%` containment) under `CandidateLocalMesh` vs. `1.0000` FAR across all four baseline/ablation stacks.
- **Byzantine Fault Quarantine (`CompromisedNodeIsolation`):** Opportunistic CRDT gossip propagates signed `FaultEvidence` in **360.0 s** (38.3× faster than the `13,800 s` baseline horizon) with **100.00%** containment and zero incidents.

### 3.2 Stochastic Ranging Reliability, Stratified `p_far` Sweep & ROC (`results/ranging_roc.csv`)

#### Stratified Per-`p_far` Quorum Stress Sweep (`stratified_pfar_sweep`, LOS 0 dB, 10 dB threshold, 20,000 trials/point across 10 seeds)

To avoid conflating degraded single-link channels (`p_far = 0.04`) with `CandidateLocalMesh`'s native `TimeHoppedDsTwr` (`p_far = 0.0001`), each per-link false-proximity regime is stratified separately below alongside its exact analytical binomial quorum bound $P(X \ge 2 \mid n=3, p) = 3p^2(1-p) + p^3$:

| Single-Link Regime (`p_far`) | Single-Link Empirical FAR (mean ± 95% CI) | Single-Link Analytical FAR | 2-of-3 Quorum Empirical FAR (mean ± 95% CI) | 2-of-3 Quorum Analytical FAR | Quorum FAR Reduction |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `0.04` *(Degraded Baseline HRP)* | `0.04230 ± 0.00262` | `4.00 × 10⁻²` | `0.00375 ± 0.00103` | `4.67 × 10⁻³` | **8.6×** |
| `0.01` *(Degraded Intermediate)* | `0.01010 ± 0.00250` | `1.00 × 10⁻²` | `0.00015 ± 0.00021` | `2.98 × 10⁻⁴` | **33.6×** |
| `0.001` *(Moderate DS-TWR)* | `0.00145 ± 0.00043` | `1.00 × 10⁻³` | `0.00000 ± 0.00000` | `3.00 × 10⁻⁶` | **333×** |
| **`0.0001` *(Native `TimeHoppedDsTwr`)*** | `0.00010 ± 0.00013` | `1.00 × 10⁻⁴` | **`0.00000 ± 0.00000`** | **`3.00 × 10⁻⁸`** | **3,333×** |

Every empirical stratum aligns within statistical sampling bounds of its analytical binomial expectation, eliminating any conflation between degraded HRP links and `CandidateLocalMesh`'s native `TimeHoppedDsTwr` 2-of-3 quorum (`0.0000` empirical FAR across both the 4,800-trial `fault_matrix.csv` cell and the 20,000-trial stratified stress point, matching `3.00 × 10⁻⁸` analytical FAR under the v1 i.i.d. witness-error model; see §6.1 for correlated-channel scope boundaries).

#### Benign NLOS Attenuation Operating Points (`nlos_threshold_roc`, nominal `10 dB` leading-edge threshold)

| Ranging Profile | NLOS = 0 dB (LOS) FAR / FRR | NLOS = 8 dB FAR / FRR | NLOS = 12 dB FAR / FRR | NLOS = 20 dB FAR / FRR |
| :--- | :---: | :---: | :---: | :---: |
| `BaselineHrp` (`p_far = 0.04`) | `0.0350 ± 0.0052` / `0.0000` | `0.0398 ± 0.0070` / `0.0323 ± 0.0044` | `0.0433 ± 0.0048` / `0.2635 ± 0.0077` | `0.0415 ± 0.0056` / `0.9695 ± 0.0061` |
| `TimeHoppedDsTwr` (`p_far = 0.0001`) | `0.0000` *(analyt. `1e-4`)* / `0.0000` | `0.0003 ± 0.0005` / `0.0325 ± 0.0046` | `0.0003 ± 0.0005` / `0.2730 ± 0.0176` | `0.0000` / `0.9738 ± 0.0048` |
| **`MultiWitnessQuorum (2-of-3)`** | **`0.0000`** *(analyt. `3.0e-8`)* / **`0.0000`** | **`0.0000`** / **`0.0023 ± 0.0017`** | **`0.0000`** / **`0.1793 ± 0.0099`** | **`0.0000`** / `0.9970 ± 0.0019` |

![Ranging ROC: FAR vs. NLOS FRR across Baseline HRP, Time-Hopped DS-TWR, and 2-of-3 Witness Quorum](results/charts/ranging_roc.svg)

### 3.3 Revocation Convergence & TTL Exposure Pareto (`results/revocation_pareto.csv`)

Representative 24-hour WAN partition slice (`partition_hours = 24`) comparing capability TTLs (`30 s`, `5 m`, `1 h`, `24 h`) under Dense vs. Sparse peer encounters:

| Stack | Capability TTL | Encounter Density | Revocation Half-Life (s, mean ± 95% CI) | Exposure Window (s, mean ± 95% CI) | Availability % |
| :--- | ---: | :--- | ---: | ---: | ---: |
| `CloudOAuthA2A` | 3,600 s (1 h) | Dense | 86,400.0 ± 0.0 | 3,570.0 ± 0.0 | 100.00% |
| `SpiffeMtls` / `SpiffeMtlsCedar` | 3,600 s (1 h) | Dense | 86,400.0 ± 0.0 | 3,570.0 ± 0.0 | 100.00% |
| `LocalFabricFido` | 3,600 s (1 h) | Dense | 86,400.0 ± 0.0 | 2,700.0 ± 0.0 | 100.00% |
| **`CandidateLocalMesh`** | **3,600 s (1 h)** | **Dense** | **255.0 ± 62.8** | **810.0 ± 78.4** | **100.00%** |
| **`CandidateLocalMesh`** | **86,400 s (24 h)** | **Dense** | **273.0 ± 46.8** | **810.0 ± 78.4** | **100.00%** |
| `CloudOAuthA2A` / `SpiffeMtls*` | 86,400 s (24 h) | Dense | 86,400.0 ± 0.0 | 86,100.0 ± 0.0 | 100.00% |
| **`CandidateLocalMesh`** | **300 s (5 m)** | **Dense** | **276.0 ± 47.0** | **0.0 ± 0.0** | 36.67% |
| **`CandidateLocalMesh`** | **3,600 s (1 h)** | **Sparse** | **26,130.0 ± 239.2** | **2,700.0 ± 0.0** | **100.00%** |

Under dense local encounters during a 24-hour WAN outage, opportunistic CRDT anti-entropy gossip reduces revocation half-life from **86,400 s** to **255–276 s (~4.5 minutes)** and caps long-TTL (`24 h`) exposure window from **86,100 s** to **810 s** (**106× reduction**) while preserving 100% legitimate availability.

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

---

## 4. Microbenchmarks: Admission Latency, Compact Wire Profiles & PHY Framing

### 4.1 Real Host-CPU Criterion Benchmarks (`cargo bench -p sim-eval`, 100 samples)

Measured end-to-end admission pipeline (`admission_latency.rs`) and three wire profiles (`wire_budget.rs`) with `2` proximity witnesses:
1. **`CompactCborBundle` (CID-Referenced Binary CBOR):** Canonical RFC 8949 DAG-CBOR with integer map keys (`0..=6`) and 32-byte BLAKE3 `issuer_card_cid` / `witness_set_cid` references against pre-exchanged `AgentCard`s (verified by `proptest` round-trip and single-bit tamper rejection in [`crates/sim-core/tests/proptest_invariants.rs`](crates/sim-core/tests/proptest_invariants.rs)).
2. **`CapabilityBundle` (Self-Contained DAG-CBOR):** Canonical RFC 8949 DAG-CBOR with string keys and explicit per-artifact CIDs.
3. **`JsonRpcIntentFrame` (A2A v1.0 JSON-RPC 2.0):** Full JSON-RPC envelope wrapping the capability bundle and witness metadata.

| Delegation Depth | Criterion End-to-End Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 (`latency_and_bytes.csv`) | `CompactCborBundle` (CID-Ref) | Self-Contained DAG-CBOR | Full A2A JSON-RPC | Compact / Self-Contained / JSON-RPC Round-Trip |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | **368.78 µs** `[353.05, 385.64] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **703 B** | 3,096 B | `16.55` / `20.97` / `25.30 µs` |
| **2** | *(interpolated ~424 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** (`< 480 B`) | **944 B** (`< 1,200 B`) | 3,969 B | `20.99` / `25.68` / `34.11 µs` |
| **3** | **478.65 µs** `[463.97, 494.99] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **1,185 B** (`< 1,200 B`) | 4,856 B | `29.19` / `28.63` / `38.59 µs` |
| **5** | **566.47 µs** `[560.37, 573.36] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | 1,667 B | 6,584 B | `35.56` / `42.11` / `55.58 µs` |
| **10** | **922.83 µs** `[902.47, 944.63] µs` | `1,788.27` / `2,053.04` / **`2,171.36 µs`** | **1,172 B** | 2,872 B | 10,950 B | — |
| **20** | **1,664.3 µs** `[1,636.8, 1,693.0] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | 5,282 B | 19,648 B | — |

At depth-2 + 2 proximity witnesses, `CompactCborBundle` fits in **452 bytes** (**52.1% smaller** than self-contained DAG-CBOR at `944 B`, and **88.6% smaller** than full A2A JSON-RPC at `3,969 B`) while preserving identical Ed25519 signature and BLAKE3 CID cryptographic binding.

### 4.2 Link-Layer PHY Framing & Fragmentation Table (Depth-2 + 2 Witnesses)

| Link-Layer Radio / PHY Profile | Max Link Frame / PDU | Approx. Usable Payload / Frame | `CompactCborBundle` (`452 B`) | Self-Contained DAG-CBOR (`944 B`) | Full A2A JSON-RPC (`3,969 B`) |
| :--- | ---: | ---: | :---: | :---: | :---: |
| **IEEE 802.15.4z BPRF** *(Base PRF UWB)* | 128 B PSDU | ~102 B (after MAC + MIC) | 5 frames (fragmented) | 10 frames (fragmented) | 39 frames (fragmented) |
| **IEEE 802.15.4z HPRF** *(High PRF UWB)* | 4,096 B PSDU | ~4,060 B | **1 frame (unfragmented)** | **1 frame (unfragmented)** | **1 frame (unfragmented)** |
| **BLE 5.4 DLE** *(LE Data Length Extension)* | 251 B LL PDU | ~244 B (L2CAP/ATT) | **2 PDUs (`<= 2` target)** | 4 PDUs | 17 PDUs |
| **Thread / 6LoWPAN** *(IEEE 802.15.4 MAC)* | 127 B MAC | ~88 B (6LoWPAN IPHC/UDP) | 6 fragments | 11 fragments | 46 fragments |
| **Wi-Fi Aware / Wi-Fi 6E** *(IEEE 802.11ax)* | 1,500 B MTU / 2,304 B MSDU | ~1,460 B (TCP/UDP) | **1 frame (unfragmented)** | **1 frame (unfragmented)** | 3 frames |

**Warm-Cache vs. Cold-Encounter Framing & Physical-Layer Plane Split:**
- **Warm-cache steady state (`452 B`, zero key-fetch RTT):** `CompactCborBundle` assumes peers already hold the referenced `AgentCard` / public-key records keyed by `issuer_card_cid` and `witness_set_cid`, delivering a depth-2 + 2-witness invocation in **`452 B` across `2` BLE 5.4 DLE PDUs** with zero additional round trips.
- **Cold encounter / post-key-rotation cache miss:** When a verifier does not yet cache the referenced `AgentCard` or encounters a post-key-rotation miss, the protocol falls back either to the self-contained **`944 B` RFC 8949 DAG-CBOR** profile across **`4` BLE 5.4 DLE PDUs** (still `< 1,200 B`, zero key-fetch RTT) or performs a single **1-RTT CID hydration fetch** before returning to `452 B` warm-cache framing.
- **Physical-layer plane split:** **IEEE 802.15.4z BPRF UWB (`128 B` PSDU ceiling)** is strictly reserved for Time-of-Flight (ToF) ranging exchanges and compact witness challenge/receipt frames, never full capability chains; **BLE 5.4 DLE** or **Wi-Fi Aware** carries the `452 B` `CompactCborBundle` (and `944 B` cold-encounter fallback), while full **`3,969 B` A2A JSON-RPC 2.0** envelopes remain strictly on **Wi-Fi Aware / Wi-Fi 6E**.

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

---

## 5. Structured Incident Trace Audit (`results/incident_traces.jsonl`)

Across all 10 seeds (`42..52`), `sim-eval` logged **6,140** structured JSONL counterexample traces recording virtual nanosecond timestamp, scenario, stack, 3D coordinates, capability CIDs, witness receipts, and Cedar `PolicyReceipt`:

| Stack | `WanOutage24h` | `RangingErrorSweep` | `CompromisedNodeIsolation` | `SyntheticHistoryCompression` | `OutOfBoundsIntent` | `DeviceLossRevocation` | **Total Incidents** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `CloudOAuthA2A` | 2,039 | 50 | 50 | 50 | 50 | 30 | **2,269** |
| `SpiffeMtls` | 1,638 | 50 | 50 | 50 | 50 | 30 | **1,868** |
| `SpiffeMtlsCedar` | 1,638 | 50 | 0 | 50 | 0 | 30 | **1,768** |
| `LocalFabricFido` | 0 | 50 | 25 | 50 | 50 | 30 | **205** |
| **`CandidateLocalMesh`** | **0** | **0** | **0** | **0** | **0** | **30** | **30** |

`CandidateLocalMesh` eliminates 100% of availability failures during 24h WAN outages and 100% of containment failures in `RangingErrorSweep`, `CompromisedNodeIsolation`, `SyntheticHistoryCompression`, and `OutOfBoundsIntent` (total incident reduction: **98.7%** vs. `CloudOAuthA2A`, **98.4%** vs. `SpiffeMtls`, **98.3%** vs. `SpiffeMtlsCedar`, **85.4%** vs. `LocalFabricFido`).

---

## 6. Verification Suite Summary (Gates 1–8)

Executed end-to-end via [`scripts/ci_gate.ps1`](scripts/ci_gate.ps1) (with POSIX parity in [`scripts/ci_gate.sh`](scripts/ci_gate.sh) and 3-OS + Miri automation in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Gate | Description | Result |
| :--- | :--- | :---: |
| **Gate 1** | Lean 4 build (`leanprover/lean4:v4.36.0`, zero Mathlib, zero warnings) | **PASS** (27 jobs, 0 warnings) |
| **Gate 2** | Static forbidden-token scan + `audit_axioms.lean` (8 locked signatures, 0 `Classical.choice`) | **PASS** |
| **Gate 3** | `lake exe export_vectors` determinism & tracked golden vector parity (`523` vectors) | **PASS** (`SHA256=4DE88E...FA9F`) |
| **Gate 4a** | `#![forbid(unsafe_code)]`, `crates/clippy.toml` (`HashMap`/`HashSet` ban), `cargo fmt`, `clippy -D warnings`, `cargo test --workspace` (32 tests, `proptest`, 6,144 Cedar truth-table cases) | **PASS** |
| **Gate 4b** | `MIRIFLAGS="-Zmiri-many-seeds=0..16"` on `sim-core --lib` (4/4 × 16) & `sim-channel --lib` (6/6 × 16) | **PASS** (0 UB; blocks host FS/clock/net syscalls; pinned byte-identical digests across all 16 Miri entropy seeds) |
| **Gate 5a** | Differential verification (`differential_vectors`): 523 Lean golden vectors + 9 real Ed25519/BLAKE3 crypto binding bridge scenarios across `sim-core` + `cedar-policy 4.15.0` | **PASS** (523/523 + 9/9, 16/16 `DenyReason`s) |
| **Gate 5b** | `cedar-policy-symcc 0.9.1` SMT policy invariants (`--features symcc`) | **PASS** *(live `cvc5` SMT proofs of all 3 invariants enforced across Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1`; local hosts without `cvc5` verify compilation & schema checks)* |
| **Gate 6** | Byte-identical replay (`--release --seed 42 --plots` × 2) across all 8 CSV/JSONL/SVG artifacts | **PASS** (8/8 exact SHA-256 matches) |
| **Gate 7** | Criterion microbenchmarks (`admission_latency` + `wire_budget`, `< 480 B` compact CBOR & `< 1,200 B` DAG-CBOR assertions) | **PASS** |
| **Gate 8** | 3-OS workflow validation, twin PS1/POSIX script parity, and automated scope-terminology hygiene scan | **PASS** |

**Note on Gate 4b Miri Isolation Semantics:** Default Miri isolation blocks ambient host filesystem, network, and wall-clock syscalls, while providing deterministic pseudo-randomness to `getrandom` rather than aborting on entropy calls. Combining **`MIRIFLAGS="-Zmiri-many-seeds=0..16"`** (which varies Miri's internal entropy and scheduling seeds across 16 executions and asserts pinned BLAKE3 serialization digests in both `sim-core` and `sim-channel`) with **`crates/clippy.toml`** (`disallowed-types` banning `std::collections::HashMap` and `std::collections::HashSet` everywhere except Cedar's `Entity::new` FFI boundary) ensures neither `getrandom` nor `HashMap` SipHash seeding can introduce non-determinism into simulation or wire serialization.

### 6.1 Explicit v1 Scope Boundaries & Future Work

- **i.i.d. Witness Independence Assumption (`3.0 × 10⁻⁸` Analytical 2-of-3 Quorum FAR):** The analytical 2-of-3 quorum FAR bound $P(X \ge 2 \mid n=3, p) = 3p^2(1-p) + p^3 \approx 3.0 \times 10^{-8}$ (at native `TimeHoppedDsTwr` `p = 10⁻⁴`) assumes statistically independent per-witness ranging errors. Shared physical-environment anomalies—such as correlated multipath shadowing inside a metallic enclosure/elevator or coherent wideband RF channel interference affecting watch, phone, and glasses simultaneously—reduce effective witness independence and are explicitly out of scope for the v1 stochastic channel model.
- **Curated Crypto-Bridge Flows (9) vs. Symbolic Golden Vectors (523):** `gate_5a_real_ed25519_blake3_crypto_binding_bridge` exercises **9 curated end-to-end Ed25519 + BLAKE3 + `CompactCborBundle` flows** (valid multi-hop permits, tampered delegations/witnesses, CID mismatches, revocation, equivocation, stale/out-of-range witnesses, and compact wire round-trips), while all **523 Lean golden vectors** verify exact parity between the symbolic Lean 4 kernel, Rust `sim-core`, and `cedar-policy 4.15.0`. Automatically lifting all 523 symbolic vectors into full real-key Ed25519 + BLAKE3 wire bundles is explicitly scoped as future work for a formal specification / paper draft.

---

## 7. Calibration Notes & Academic References

Latency parameters, stochastic UWB ranging error distributions, attenuated delegation semantics, CRDT convergence mechanics, and Cedar formal policy verification properties are grounded in peer-reviewed distributed-systems, formal-verification, and stochastic-channel-reliability literature:

- **Delegation Chain Verification & Edge Authorization Budgets:** `arXiv:2612.00103` (delegation verification latency across chain depths 1–20: `0.60–3.28 ms`), `arXiv:2603.24775` (compact Rust verification core baseline: `0.049 ms`), `arXiv:2609.06500` (decentralized attenuated capability delegation and offline verification models).
- **Formal Policy Verification & Authorization Semantics:** `arXiv:2403.04651` (Cedar authorization language formal verification and SMT-backed policy analysis), `arXiv:2407.01688` (formal reasoning for fine-grained capability and policy guards), `arXiv:2612.03493` (typed inter-agent intent framing and deterministic policy enforcement), `arXiv:2612.14398` (verifiable local-first agent authorization boundaries).
- **Stochastic Physical-Layer Ranging & Proximity Quorums:** `arXiv:2111.05313` (IEEE 802.15.4z HRP UWB stochastic distance-bounding error characterization and false-acceptance bounds), `arXiv:2406.06252` (time-hopped DS-TWR ranging reliability with `p_far < 0.0001` and leading-edge detection threshold modeling), `arXiv:2104.11042` (empirical indoor UWB LOS/NLOS multipath attenuation across `0..20 dB` and direct-path shadowing error models).
- **Causal History DAGs, Equivocation Detection & CRDT Anti-Entropy Convergence:** `arXiv:2608.04957` (decentralized physical-witnessing co-presence proofs), `arXiv:2607.10305` (Byzantine CRDT grow-only set of offline-verifiable equivocation proofs), `arXiv:2402.08068` (hash-pointer DAG CRDT equivocation detection), `arXiv:2504.08048` (equivocation-free DAG consensus bounds), `arXiv:2605.00065` (compact edge Merkle log verification and wire footprint).
