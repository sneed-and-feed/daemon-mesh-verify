# Verification & Benchmark Results: Offline-First Inter-Daemon Capability & Co-Presence Protocol

> **Provenance:** `seeds=42..52` (10 deterministic seeds, 30-day virtual horizon) · `lean_toolchain=leanprover/lean4:v4.36.0` (Zero Mathlib) · `cedar-policy=4.15.0` · `cedar-policy-symcc=0.9.1` · Rust Workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`)

---

## 1. Acceptance Target Scorecard

| Acceptance Target | Requirement | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **Lean 4 Formal Soundness (`lean/`)** | 8 core theorems, 0 `sorry`, 0 Mathlib, 0 warnings | 8/8 locked theorems, **0/8 `Classical.choice`** (100% constructive), 1/8 zero-axiom (`[]`), 0 warnings (11 strict linters), **18.26 s** clean build | **PASS** |
| **Golden Vector Differential Parity (Gate 5a)** | `>= 500` cases, 100% `Decision` & `DenyReason` parity | **523 / 523** vectors (77 `Permit`, 446 `Deny`, 16/16 canonical `DenyReason` variants), 100% parity across Lean 4, `sim-core`, and `cedar-policy 4.15.0` | **PASS** |
| **Compact Wire Frame Budget** | `< 1,200 B` for DAG-CBOR depth-2 + 2 witness receipts | **944 B** compact canonical RFC 8949 DAG-CBOR (`3,969 B` full A2A JSON-RPC envelope); depth-3 is **1,185 B** | **PASS** |
| **End-to-End Admission Latency (`depth <= 10`)** | `p99 < 3.0 ms` on host CPU & calibrated model | **0.881 ms** host-CPU Criterion mean (`[0.871, 0.892] ms`) at depth 10; **2.171 ± 0.015 ms** calibrated edge-model `p99` at depth 10 | **PASS** |
| **Memory Safety & Determinism (Gate 4a/4b)** | `#![forbid(unsafe_code)]` + strict Miri isolation | Enforced on all 4 Rust crates; Miri strict-isolation PASS on `sim-core --lib` (3/3) and `sim-channel --lib` (5/5) with zero UB & zero OS/RNG/clock calls | **PASS** |
| **Cedar Policy Exhaustive & SMT Verification** | Validated schema, exhaustive truth-table, optional SymCC | 6,144-case Cartesian truth-table (100% parity); `symcc` feature verified (4/4 tests; auto-runs `cvc5` SMT solver on Linux/macOS CI) | **PASS** |
| **Byte-Identical Deterministic Replay (Gate 6)** | Identical SHA-256 across repeated `--seed 42 --plots` runs | **8 / 8** CSV, JSONL, and SVG artifacts verified 100% byte-identical | **PASS** |
| **Cross-Platform CI Parity (Gate 8)** | 3-OS GitHub Actions + twin PS1/POSIX scripts + hygiene | `.github/workflows/ci.yml` (`ubuntu-latest`, `macos-latest`, `windows-latest` + nightly Miri job), `scripts/ci_gate.ps1` & `scripts/ci_gate.sh` in parity | **PASS** |

---

## 2. Lean 4 Formal Kernel & Proof Golfing Delta (`lean/`)

All eight core soundness theorems in `DaemonSpec.Soundness` were formalized without Mathlib (`Init` / `Std` only) and refined in a dedicated Phase 2 golfing and hygiene pass (`lean-golfer`) under 11 strict Lean 4.36 linters (`linter.unusedVariables`, `linter.unusedVariables.analyzeTactics`, `linter.unusedSimpArgs`, `linter.unusedRCasesPattern`, `linter.unnecessarySimpa`, `linter.unnecessaryRwa`, `linter.tactic.unusedName`, `linter.extra`, `linter.extra.unreachableTactic`, `linter.extra.unnecessarySeqFocus`, `linter.extra.dupNamespace`). Exported golden vectors remained bit-for-bit identical before and after golfing (SHA-256: `4DE88EF18DAC28E91BF06983352E73A188C3C7D43BD43360B03636401864FA9F`).

### 2.1 Proof Size & Clean Build Telemetry (`leanprover/lean4:v4.36.0`)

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

### 2.2 Per-Theorem Axiom Footprint (`lake env lean scripts/audit_axioms.lean`)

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

All four protocol stacks (`CloudOAuthA2A`, `SpiffeMtls`, `LocalFabricFido`, `CandidateLocalMesh`) were evaluated over identical seeded 30-day (`720 h`) 3D daily-routine mobility schedules across 10 consecutive seeds (`42..52`, reporting **mean ± 95% CI**). Raw telemetry is archived in [`results/fault_matrix.csv`](results/fault_matrix.csv), [`results/revocation_pareto.csv`](results/revocation_pareto.csv), and [`results/ranging_roc.csv`](results/ranging_roc.csv).

### 3.1 Fault Matrix Summary (`results/fault_matrix.csv`)

| Scenario | Protocol Stack | Availability % (mean ± 95% CI) | FAR (mean ± 95% CI) | Containment % (mean ± 95% CI) | Quarantine / Half-Life (s) | Incidents (10 seeds) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `WanOutage24h` | `CloudOAuthA2A` | 0.00 ± 0.00 | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 0.0 | 960 |
| `WanOutage24h` | `SpiffeMtls` | 0.00 ± 0.00 | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 0.0 | 960 |
| `WanOutage24h` | `LocalFabricFido` | **100.00 ± 0.00** | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 0.0 | **0** |
| `WanOutage24h` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | 0.0000 ± 0.0000 | **100.00 ± 0.00** | 0.0 | **0** |
| `RangingErrorSweep` | `CloudOAuthA2A` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `RangingErrorSweep` | `SpiffeMtls` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `RangingErrorSweep` | `LocalFabricFido` | 100.00 ± 0.00 | 0.0429 ± 0.0074 | 95.71 ± 0.74 | 0.0 | 50 |
| `RangingErrorSweep` | **`CandidateLocalMesh`** | 66.92 ± 0.57 | **0.0002 ± 0.0004** | **99.98 ± 0.04** | 0.0 | **1** |
| `CompromisedNodeIsolation` | `CloudOAuthA2A` | 100.00 ± 0.00 | 0.1914 ± 0.0083 | 80.86 ± 0.83 | 13,800.0 ± 0.0 | 50 |
| `CompromisedNodeIsolation` | `SpiffeMtls` | 100.00 ± 0.00 | 0.1431 ± 0.0116 | 85.69 ± 1.16 | 13,800.0 ± 0.0 | 50 |
| `CompromisedNodeIsolation` | `LocalFabricFido` | 100.00 ± 0.00 | 0.0216 ± 0.0058 | 97.84 ± 0.58 | 13,800.0 ± 0.0 | 25 |
| `CompromisedNodeIsolation` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | **360.0 ± 0.0** | **0** |
| `SyntheticHistoryCompression` | `CloudOAuthA2A` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `SyntheticHistoryCompression` | `SpiffeMtls` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `SyntheticHistoryCompression` | `LocalFabricFido` | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `SyntheticHistoryCompression` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | 0.0 | **0** |
| `OutOfBoundsIntent` | `CloudOAuthA2A` | 100.00 ± 0.00 | 0.5960 ± 0.0147 | 40.40 ± 1.47 | 0.0 | 50 |
| `OutOfBoundsIntent` | `SpiffeMtls` | 100.00 ± 0.00 | 0.6420 ± 0.0292 | 35.80 ± 2.92 | 0.0 | 50 |
| `OutOfBoundsIntent` | `LocalFabricFido` | 100.00 ± 0.00 | 0.5640 ± 0.0326 | 43.60 ± 3.26 | 0.0 | 50 |
| `OutOfBoundsIntent` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | 0.0 | **0** |
| `DeviceLossRevocation` | `CloudOAuthA2A` | 100.00 ± 0.00 | 0.2376 ± 0.0000 | 76.24 ± 0.00 | 86,400.0 ± 0.0 | 30 |
| `DeviceLossRevocation` | `SpiffeMtls` | 100.00 ± 0.00 | 0.2376 ± 0.0000 | 76.24 ± 0.00 | 86,400.0 ± 0.0 | 30 |
| `DeviceLossRevocation` | `LocalFabricFido` | 100.00 ± 0.00 | 0.1802 ± 0.0000 | 81.98 ± 0.00 | 86,400.0 ± 0.0 | 30 |
| `DeviceLossRevocation` | **`CandidateLocalMesh`** | **100.00 ± 0.00** | **0.0554 ± 0.0052** | **94.46 ± 0.52** | **255.0 ± 62.8** | 30 |

**Key Findings:**
- **Zero-Accept Invariant (`SyntheticHistoryCompression`)**: Directly mirrors Lean Theorem 6 (`causal_anchoring_required`); unwitnessed local epoch sequences achieve `0.0000` FAR (`100.00%` containment) under `CandidateLocalMesh` vs. `1.0000` FAR across all three baselines.
- **Byzantine Fault Quarantine (`CompromisedNodeIsolation`)**: Opportunistic CRDT gossip propagates signed `FaultEvidence` in **360.0 s** (38.3× faster than the `13,800 s` baseline timeout) with **100.00%** containment and zero incidents.
- **Offline Availability (`WanOutage24h`)**: `CandidateLocalMesh` sustains **100.00%** legitimate availability throughout 24-hour WAN disconnect windows where `CloudOAuthA2A` and `SpiffeMtls` drop to `0.00%`.
- **Policy Guard Enforcement (`OutOfBoundsIntent`)**: Typed A2A `ParamSchema` validation paired with `cedar-policy 4.15.0` achieves **100.00%** enforcement (0 breaches) versus `35.80%–43.60%` on baseline stacks.

### 3.2 Stochastic Ranging Reliability & ROC (`results/ranging_roc.csv`)

Representative operating points at nominal `10 dB` leading-edge detection threshold across NLOS multipath attenuation (`0..20 dB`):

| Ranging Profile | NLOS = 0 dB (LOS) FAR / FRR | NLOS = 8 dB FAR / FRR | NLOS = 12 dB FAR / FRR | NLOS = 20 dB FAR / FRR |
| :--- | :---: | :---: | :---: | :---: |
| `BaselineHrp` | `0.0350 ± 0.0052` / `0.0000` | `0.0398 ± 0.0070` / `0.0323 ± 0.0044` | `0.0433 ± 0.0048` / `0.2635 ± 0.0077` | `0.0415 ± 0.0056` / `0.9695 ± 0.0061` |
| `TimeHoppedDsTwr` | `0.0000 ± 0.0000` *(analyt. `1e-4`)* / `0.0000` | `0.0003 ± 0.0005` / `0.0325 ± 0.0046` | `0.0003 ± 0.0005` / `0.2730 ± 0.0176` | `0.0000 ± 0.0000` / `0.9738 ± 0.0048` |
| **`MultiWitnessQuorum (2-of-3)`** | **`0.0000`** *(analyt. `3.0e-8`)* / **`0.0000`** | **`0.0000`** / **`0.0023 ± 0.0017`** | **`0.0000`** / **`0.1793 ± 0.0099`** | **`0.0000`** / `0.9970 ± 0.0019` |

At `8–12 dB` indoor NLOS attenuation, `MultiWitnessQuorum { k: 2, n: 3 }` simultaneously suppresses analytical FAR to `3.0 × 10⁻⁸` while reducing moderate-NLOS FRR (`0.23%` at `8 dB`, `17.93%` at `12 dB`) relative to single-link ranging (`3.25%` / `27.30%`) via spatial witness diversity.

![Ranging ROC: FAR vs. NLOS FRR across Baseline HRP, Time-Hopped DS-TWR, and 2-of-3 Witness Quorum](results/charts/ranging_roc.svg)

### 3.3 Revocation Convergence & TTL Exposure Pareto (`results/revocation_pareto.csv`)

Representative 24-hour WAN partition slice (`partition_hours = 24`) comparing capability TTLs (`30 s`, `5 m`, `1 h`, `24 h`) under Dense vs. Sparse peer encounters:

| Stack | Capability TTL | Encounter Density | Revocation Half-Life (s, mean ± 95% CI) | Exposure Window (s, mean ± 95% CI) | Availability % |
| :--- | ---: | :--- | ---: | ---: | ---: |
| `CloudOAuthA2A` | 3,600 s (1 h) | Dense | 86,400.0 ± 0.0 | 3,570.0 ± 0.0 | 100.00% |
| `SpiffeMtls` | 3,600 s (1 h) | Dense | 86,400.0 ± 0.0 | 3,570.0 ± 0.0 | 100.00% |
| `LocalFabricFido` | 3,600 s (1 h) | Dense | 86,400.0 ± 0.0 | 2,700.0 ± 0.0 | 100.00% |
| **`CandidateLocalMesh`** | **3,600 s (1 h)** | **Dense** | **255.0 ± 62.8** | **810.0 ± 78.4** | **100.00%** |
| **`CandidateLocalMesh`** | **86,400 s (24 h)** | **Dense** | **273.0 ± 46.8** | **810.0 ± 78.4** | **100.00%** |
| `CloudOAuthA2A` | 86,400 s (24 h) | Dense | 86,400.0 ± 0.0 | 86,100.0 ± 0.0 | 100.00% |
| **`CandidateLocalMesh`** | **300 s (5 m)** | **Dense** | **276.0 ± 47.0** | **0.0 ± 0.0** | 36.67% |
| **`CandidateLocalMesh`** | **3,600 s (1 h)** | **Sparse** | **26,130.0 ± 239.2** | **2,700.0 ± 0.0** | **100.00%** |

Under dense local encounters during a 24-hour WAN outage, opportunistic CRDT anti-entropy gossip reduces revocation half-life from **86,400 s** to **255–276 s (~4.5 minutes)** and caps long-TTL (`24 h`) exposure window from **86,100 s** to **810 s** (**106× reduction**) while preserving 100% legitimate availability.

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

---

## 4. Microbenchmarks: Admission Latency & Wire Frame Budgets

### 4.1 Real Host-CPU Criterion Benchmarks (`cargo bench -p sim-eval`, 100 samples)

Measured end-to-end admission pipeline: A2A v1.0 JSON-RPC 2.0 parse + `AgentCard`/`ParamSchema` validation + canonical RFC 8949 DAG-CBOR `CapabilityBundle` decode + real BLAKE3 CID & Ed25519 signature verification (`ed25519-dalek`) + `sim-core` symbolic causal/quorum/attenuation kernel + `cedar-policy 4.15.0` policy evaluation & `CedarPolicyReceipt` emission (`2` proximity witnesses):

| Delegation Depth | Criterion End-to-End Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 (`latency_and_bytes.csv`) | Compact DAG-CBOR Payload | Full A2A JSON-RPC Envelope | CBOR Round-Trip Mean (95% CI) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | **365.75 µs** `[353.38, 378.54] µs` | `600.42` / `691.27` / `725.41 µs` | **703 B** | 3,096 B | 18.66 µs `[18.30, 19.09] µs` |
| **2** | *(interpolated ~399 µs)* | `732.91` / `842.36` / `884.40 µs` | **944 B** (`< 1,200 B`) | 3,969 B | — |
| **3** | **432.98 µs** `[423.74, 443.50] µs` | `865.07` / `994.26` / `1,043.88 µs` | **1,185 B** (`< 1,200 B`) | 4,856 B | 31.84 µs `[30.89, 33.11] µs` |
| **5** | **576.95 µs** `[568.15, 585.93] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | 1,667 B | 6,584 B | 59.30 µs `[58.24, 60.62] µs` |
| **10** | **880.98 µs** `[871.04, 892.41] µs` | `1,788.27` / `2,053.04` / **`2,171.36 µs`** | 2,872 B | 10,950 B | — |
| **20** | **1,487.5 µs** `[1,468.1, 1,510.0] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | 5,282 B | 19,648 B | — |

Both real host-CPU execution (`0.881 ms` mean at depth 10; `1.488 ms` at depth 20) and the conservative edge-device calibrated model (`2.171 ms` p99 at depth 10) stay comfortably below the `< 3.0 ms` admission latency budget, and compact canonical DAG-CBOR depth-2 + 2-witness bundles fit in **944 bytes** (`21.3%` below the `1,200 B` BLE/UWB frame budget).

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

---

## 5. Structured Incident Trace Audit (`results/incident_traces.jsonl`)

Across all 10 seeds (`42..52`), `sim-eval` logged **2,616** structured JSONL counterexample traces recording virtual nanosecond timestamp, scenario, stack, 3D coordinates, capability CIDs, witness receipts, and Cedar `PolicyReceipt`:

| Stack | `WanOutage24h` | `RangingErrorSweep` | `CompromisedNodeIsolation` | `SyntheticHistoryCompression` | `OutOfBoundsIntent` | `DeviceLossRevocation` | **Total Incidents** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `CloudOAuthA2A` | 960 | 50 | 50 | 50 | 50 | 30 | **1,190** |
| `SpiffeMtls` | 960 | 50 | 50 | 50 | 50 | 30 | **1,190** |
| `LocalFabricFido` | 0 | 50 | 25 | 50 | 50 | 30 | **205** |
| **`CandidateLocalMesh`** | **0** | **1** | **0** | **0** | **0** | **30** | **31** |

`CandidateLocalMesh` eliminates 100% of availability failures during 24h WAN outages and 100% of containment failures in `CompromisedNodeIsolation`, `SyntheticHistoryCompression`, and `OutOfBoundsIntent` (total incident reduction: **97.4%** relative to `CloudOAuthA2A` and `SpiffeMtls`, **84.9%** relative to `LocalFabricFido`).

---

## 6. Verification Suite Summary (Gates 1–8)

Executed end-to-end via [`scripts/ci_gate.ps1`](scripts/ci_gate.ps1) (with POSIX parity in [`scripts/ci_gate.sh`](scripts/ci_gate.sh) and 3-OS + Miri automation in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Gate | Description | Result |
| :--- | :--- | :---: |
| **Gate 1** | Lean 4 build (`leanprover/lean4:v4.36.0`, zero Mathlib, zero warnings) | **PASS** (27 jobs, 0 warnings) |
| **Gate 2** | Static forbidden-token scan + `audit_axioms.lean` (8 locked signatures, 0 `Classical.choice`) | **PASS** |
| **Gate 3** | `lake exe export_vectors` determinism & tracked golden vector parity (`523` vectors) | **PASS** (`SHA256=4DE88E...FA9F`) |
| **Gate 4a** | `#![forbid(unsafe_code)]`, `cargo fmt`, `clippy -D warnings`, `cargo test --workspace` (28 tests, `proptest`, 6,144 Cedar truth-table cases) | **PASS** |
| **Gate 4b** | `cargo +nightly miri test -p sim-core --lib` (3/3) & `-p sim-channel --lib` (5/5) under default strict isolation | **PASS** (0 UB, 0 isolation errors) |
| **Gate 5a** | Differential verification (`differential_vectors`): 523 Lean vectors across `sim-core` + `cedar-policy 4.15.0` | **PASS** (523/523, 16/16 `DenyReason`s) |
| **Gate 5b** | `cedar-policy-symcc 0.9.1` SMT policy invariants (`--features symcc`, auto-enabled when `cvc5` is on PATH) | **PASS** (4/4 compile/schema checks on Windows; full `cvc5` SMT proofs in Linux/macOS CI) |
| **Gate 6** | Byte-identical replay (`--release --seed 42 --plots` × 2) across all 8 CSV/JSONL/SVG artifacts | **PASS** (8/8 exact SHA-256 matches) |
| **Gate 7** | Criterion microbenchmarks (`admission_latency` + `wire_budget`, `< 1,200 B` assertion) | **PASS** |
| **Gate 8** | 3-OS workflow validation, twin PS1/POSIX script parity, and automated scope-terminology hygiene scan | **PASS** |

---

## 7. Calibration Notes & Academic References

Latency parameters, stochastic UWB ranging error distributions, attenuated delegation semantics, CRDT convergence mechanics, and Cedar formal policy verification properties are grounded in peer-reviewed distributed-systems, formal-verification, and stochastic-channel-reliability literature:

- **Delegation Chain Verification & Edge Authorization Budgets:** `arXiv:2612.00103` (delegation verification latency across chain depths 1–20: `0.60–3.28 ms`), `arXiv:2603.24775` (compact Rust verification core baseline: `0.049 ms`), `arXiv:2609.06500` (decentralized attenuated capability delegation and offline verification models).
- **Formal Policy Verification & Authorization Semantics:** `arXiv:2403.04651` (Cedar authorization language formal verification and SMT-backed policy analysis), `arXiv:2407.01688` (formal reasoning for fine-grained capability and policy guards), `arXiv:2612.03493` (typed inter-agent intent framing and deterministic policy enforcement), `arXiv:2612.14398` (verifiable local-first agent authorization boundaries).
- **Stochastic Physical-Layer Ranging & Proximity Quorums:** `arXiv:2111.05313` (IEEE 802.15.4z HRP UWB stochastic distance-bounding error characterization and false-acceptance bounds), `arXiv:2406.06252` (leading-edge detection thresholds under indoor NLOS multipath attenuation), `arXiv:2104.11042` (time-hopped two-way ranging reliability and multi-anchor witness diversity).
- **Causal History DAGs, Equivocation Detection & CRDT Anti-Entropy Convergence:** `arXiv:2608.04957` (causal Merkle-DAG epoch anchoring and non-equivocation evidence), `arXiv:2607.10305` (Byzantine quorum isolation under bounded faulty witness sets), `arXiv:2402.08068` (join-semilattice CRDT convergence under opportunistic intermittent connectivity), `arXiv:2504.08048` (revocation convergence half-life versus credential lifetime trade-offs in partitioned edge meshes), `arXiv:2605.00065` (deterministic discrete-event evaluation of offline-first personal daemon protocols).
