# daemon-mesh-verify

**Formally verified, offline-first inter-daemon capability & co-presence protocol (Lean 4.36 + Rust + Cedar 4.15).**

`daemon-mesh-verify` is a monorepo pairing a zero-Mathlib **Lean 4.36** symbolic Dolev-Yao formal kernel with a deterministic, `#![forbid(unsafe_code)]` **Rust** discrete-event simulator and `cedar-policy 4.15.0` authorization engine for personal edge daemons (wearables, vehicle head units, home hubs).

It combines four tightly coupled primitives verified end-to-end by differential golden vectors and cross-platform CI:
- **Typed local intent framing:** A2A v1.0 JSON-RPC 2.0 envelopes and `AgentCard` parameter schemas (cloud-optional).
- **Attenuated capability chains:** UCAN 1.0 delegation, invocation, and revocation semantics backed by Ed25519 signatures, BLAKE3 CIDs, and canonical RFC 8949 DAG-CBOR wire encoding.
- **Causal co-presence Merkle DAG & CRDT gossip:** Witness-countersigned epoch headers, equivocation `FaultEvidence`, and opportunistic join-semilattice anti-entropy gossip over intermittent peer encounters.
- **Deterministic policy evaluation:** Validated `cedar-policy 4.15.0` schemas and rules emitting structured `PolicyReceipt` records with 16 canonical `DenyReason` codes, verified via an exhaustive 6,144-case Cartesian truth table and optional `cedar-policy-symcc` (`cvc5`) SMT proofs.

---

## Architecture

```mermaid
flowchart LR
    L["Lean 4.36 Formal Kernel (8 Theorems, 0 Mathlib)"] -->|"lake exe export_vectors"| V["523 Golden Vectors (lean_golden_vectors.json)"]
    V -->|"Gate 5a: 100% Decision & DenyReason Parity"| C["Rust sim-core (Ed25519, BLAKE3, DAG-CBOR, A2A)"]
    C -->|"Verified Request Summary"| P["sim-policy (cedar-policy 4.15.0 + optional symcc)"]
    C -->|"CRDT Merge & Symbolic Kernel"| G["sim-channel (Virtual Clock, 3D Mobility, CRDT Gossip)"]
    P -->|"Structured PolicyReceipt"| E["sim-eval (4 Protocol Stacks x 6 Fault Scenarios)"]
    G -->|"Encounters & Stochastic Ranging"| E
    E -->|"Byte-Identical Replay"| R["results/ CSVs, JSONL Traces & Pure-Rust SVG Charts"]
```

---

## Verification & Golfing Highlights

| Pillar | Verified Outcome |
| :--- | :--- |
| **Lean 4.36 Formal Kernel (`lean/`)** | **8 / 8** locked theorems in [`DaemonSpec/Soundness.lean`](lean/DaemonSpec/Soundness.lean), zero Mathlib (`Init`/`Std` only), zero `sorry`/`admit`/`native_decide`/`unsafe`, **0 warnings** across 11 strict Lean 4.36 linters |
| **Phase 2 Proof Golfing Delta** | **0 / 8 `Classical.choice`** (100% constructive, down from 7/8), **1 / 8 zero-axiom (`[]`)**, **6 / 8 `[propext]`**, **-239 LOC (-17.0%)** across 6 proof/spec modules, **18.26 s** clean `lake clean && lake build` (down from 73.58 s, **4.03× faster**) |
| **Differential Parity (Gate 5a)** | **523 / 523** golden vectors (77 `Permit`, 446 `Deny`, 16/16 `DenyReason` variants) verified bit-for-bit across Lean 4, Rust `sim-core`, and `cedar-policy 4.15.0` (`SHA-256: 4DE88E...FA9F`) |
| **Memory Safety & Isolation (Gate 4a/4b)** | `#![forbid(unsafe_code)]` enforced across all 4 crates; **Miri default strict-isolation PASS** on `sim-core --lib` (3/3) and `sim-channel --lib` (5/5) proving zero UB and zero OS/wall-clock/RNG syscalls |
| **Cedar Policy Verification** | Schema-validated [`policies/daemon.cedar`](policies/daemon.cedar), **6,144-case** exhaustive Cartesian truth table (100% kernel parity), plus feature-gated `cedar-policy-symcc 0.9.1` SMT invariants auto-executed with `cvc5` on Linux/macOS CI |
| **Byte-Identical Replay (Gate 6)** | Repeated `--release --seed 42 --plots` runs produce **8 / 8** byte-identical CSV, JSONL, and SVG artifacts |

### Verified Theorems (`DaemonSpec.Soundness`)

All theorem types are statically locked and axiom-audited by [`lean/scripts/audit_axioms.lean`](lean/scripts/audit_axioms.lean):

| # | Theorem | Property Proven | Post-Golfing Axioms |
| :---: | :--- | :--- | :--- |
| 1 | `attenuation_monotonic` | Every delegation link in a valid chain satisfies scope subset containment and monotonic `notBefore` / `expiry` bounds relative to the root | `[propext, Quot.sound]` |
| 2 | `revocation_irreversible` | Once a CID or issuer DID is revoked, any state reachable via finite `StepStar` transitions denies requests referencing it | `[propext]` |
| 3 | `quorum_co_presence_required` | Any permitted `Tier.High` intent requires a valid causal anchor and at least `quorumK ≥ 1` distinct, trusted, non-revoked, non-equivocating witnesses within range and freshness bounds | `[propext]` |
| 4 | `equivocation_detectable` | Observing two validly signed `EpochHeader`s for `(author, seq)` with distinct `rootHash` deterministically emits `FaultEvidence` and quarantines `author` | `[propext]` |
| 5 | `byzantine_quorum_isolation` | Under the symbolic Dolev-Yao unforgeability invariant with fewer than `quorumK` Byzantine trusted witnesses and no honest witness receipt in `honestLog`, no synthesized bundle can obtain `Decision.Permit` for `Tier.High` | `[propext]` |
| 6 | `causal_anchoring_required` | Every accepted epoch checkpoint at depth `> 0` has non-empty known parents and at least one trusted non-equivocating peer witness counter-signature (`w ≠ author`) | `[propext]` |
| 7 | `revocation_crdt_semilattice` | `mergeState` over `(revokedCids, revokedDids, equivocators)` is commutative, associative, and idempotent up to canonical set equivalence | `[]` *(zero axioms)* |
| 8 | `decision_soundness_and_fail_closed` | `admit` is total, decidable, and fail-closed, returning the exact canonical `DenyReason` for malformed, cyclic, over-depth, zero-quorum, or invalid-signature inputs | `[propext]` |

---

## Headline Performance & 10-Seed Simulation Summary

Full benchmark tables, confidence intervals, proof golfing deltas, and incident breakdowns are published in **[`RESULTS.md`](RESULTS.md)**.

### Admission Latency & Wire Budget (`cargo bench -p sim-eval`)

End-to-end admission measures A2A JSON-RPC 2.0 parse, `AgentCard`/`ParamSchema` validation, RFC 8949 DAG-CBOR decode, real BLAKE3 CID + `ed25519-dalek` signature verification, `sim-core` causal/quorum/attenuation checks, and `cedar-policy 4.15.0` evaluation (`2` proximity witnesses):

| Delegation Depth | Host-CPU Criterion Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 | Compact DAG-CBOR Payload | Full A2A JSON-RPC Envelope |
| ---: | ---: | ---: | ---: | ---: |
| **1** | **365.75 µs** `[353.38, 378.54] µs` | `600.42` / `691.27` / `725.41 µs` | **703 B** | 3,096 B |
| **2** | *(interpolated ~399 µs)* | `732.91` / `842.36` / `884.40 µs` | **944 B** *(target `< 1,200 B`)* | 3,969 B |
| **3** | **432.98 µs** `[423.74, 443.50] µs` | `865.07` / `994.26` / `1,043.88 µs` | **1,185 B** *(target `< 1,200 B`)* | 4,856 B |
| **5** | **576.95 µs** `[568.15, 585.93] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | 1,667 B | 6,584 B |
| **10** | **880.98 µs** `[871.04, 892.41] µs` | `1,788.27` / `2,053.04` / **2,171.36 µs** *(target `< 3.0 ms`)* | 2,872 B | 10,950 B |
| **20** | **1,487.5 µs** `[1,468.1, 1,510.0] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | 5,282 B | 19,648 B |

### 10-Seed Fault Matrix Highlights (`seeds=42..52`, 30-Day Virtual Horizon)

Comparison of **`CandidateLocalMesh`** against three baseline protocol stacks (`CloudOAuthA2A`, `SpiffeMtls`, `LocalFabricFido`) over identical 720-hour 3D daily-routine mobility schedules (`mean ± 95% CI`; raw data in [`results/fault_matrix.csv`](results/fault_matrix.csv)):

| Fault Scenario | `CloudOAuthA2A` | `SpiffeMtls` | `LocalFabricFido` | **`CandidateLocalMesh`** |
| :--- | :--- | :--- | :--- | :--- |
| **`WanOutage24h`** *(Availability)* | 0.00% | 0.00% | 100.00% | **100.00%** *(0 incidents)* |
| **`RangingErrorSweep`** *(FAR / Containment)* | 1.0000 / 0.00% | 1.0000 / 0.00% | 0.0429 / 95.71% | **0.0002 ± 0.0004 / 99.98%** *(analyt. `3.0 × 10⁻⁸`)* |
| **`CompromisedNodeIsolation`** *(Containment / Quarantine)* | 80.86% / 13,800 s | 85.69% / 13,800 s | 97.84% / 13,800 s | **100.00% / 360.0 s** *(38.3× faster)* |
| **`SyntheticHistoryCompression`** *(Containment)* | 0.00% | 0.00% | 0.00% | **100.00%** *(Zero-Accept, mirrors Thm. 6)* |
| **`OutOfBoundsIntent`** *(Policy Enforcement)* | 40.40% | 35.80% | 43.60% | **100.00%** *(0 breaches)* |
| **`DeviceLossRevocation`** *(Containment / Half-Life)* | 76.24% / 86,400 s | 76.24% / 86,400 s | 81.98% / 86,400 s | **94.46% / 255.0 ± 62.8 s** *(106× smaller 24h exposure)* |
| **Total Logged Incidents (10 Seeds)** | 1,190 | 1,190 | 205 | **31** *(-97.4% vs. cloud/mTLS, -84.9% vs. local FIDO)* |

### Deterministic Telemetry Charts

Generated directly by `sim-eval --plots` via pure-Rust `plotters` SVG output (zero Python runtime dependency):

![Ranging ROC: FAR vs. NLOS FRR across Baseline HRP, Time-Hopped DS-TWR, and 2-of-3 Witness Quorum](results/charts/ranging_roc.svg)

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

See **[`RESULTS.md`](RESULTS.md)** for the complete 24-row fault matrix, NLOS attenuation table, dense vs. sparse revocation Pareto slices, proof golfing table, incident breakdown, and academic calibration references.

---

## Repository Layout

```text
daemon-mesh-verify/
├── LICENSE                          # CC0 1.0 Universal (CC0-1.0)
├── README.md                        # Project overview, verification summary, and quickstart
├── RESULTS.md                       # Full 10-seed benchmark report, Golfing Delta, and SVG charts
├── HANDOFF.md                       # Protocol specification, theorem requirements, and CI contract
├── .github/workflows/ci.yml         # 3-OS CI matrix (Ubuntu, macOS, Windows) + nightly Miri job
├── lean/
│   ├── lean-toolchain               # Pinned leanprover/lean4:v4.36.0
│   ├── lakefile.toml                # Zero Mathlib (Init/Std only) + 11 strict Lean 4.36 linters
│   ├── DaemonSpec/
│   │   ├── Types.lean               # DID, Hash, Sig, Scope, Tier, 16-variant DenyReason, DAG types
│   │   ├── DolevYao.lean            # Symbolic signing oracle, HonestLog, unforgeability invariant
│   │   ├── Capability.lean          # Attenuated delegation chains, cycle/depth/expiry guards
│   │   ├── CoPresenceDAG.lean       # Causal Merkle-DAG epoch headers, quorums, equivocation evidence
│   │   ├── PolicyKernel.lean        # Total fail-closed decision kernel (Permit | Deny DenyReason)
│   │   ├── StateMachine.lean        # NodeState, CRDT merge ops, deterministic Step/StepStar
│   │   ├── Soundness.lean           # 8 locked soundness theorems (0 Classical.choice, 0 sorry)
│   │   └── ExportVectors.lean       # Deterministic 523-vector golden JSON generator
│   └── scripts/audit_axioms.lean    # Automated theorem signature lock & axiom allowlist verifier
├── crates/
│   ├── Cargo.toml                   # Rust 2024 workspace (cedar-policy 4.15.0, symcc 0.9.1)
│   ├── sim-core/                    # 1:1 Lean mirror, Ed25519/BLAKE3/DAG-CBOR, A2A framing, proptest
│   ├── sim-policy/                  # Cedar 4.15 evaluator, 6,144-case truth table, feature-gated symcc
│   ├── sim-channel/                 # Virtual-clock heap, 3D mobility, UWB ranging, CRDT gossip
│   └── sim-eval/                    # 4 stacks, 6 fault scenarios, JSONL traces, Criterion, SVG plots
├── policies/
│   ├── daemon.cedarschema           # Cedar 4.15 typed entity & action schema
│   └── daemon.cedar                 # Explicit permit/forbid rules with quorum & equivocation guards
├── vectors/
│   ├── vector_schema.json           # JSON contract shared by Lean and Rust
│   └── lean_golden_vectors.json     # 523 deterministic Lean-exported golden vectors
├── results/                         # 10-seed CSV telemetry, JSONL traces, and deterministic SVGs
└── scripts/
    ├── ci_gate.ps1                  # Native Windows PowerShell 5.1 verification gate (Gates 1-8)
    └── ci_gate.sh                   # POSIX / Ubuntu / macOS verification gate (Gates 1-8)
```

---

## Quickstart & Reproducibility

### Prerequisites
- **Lean 4:** [`elan`](https://github.com/leanprover/elan) (automatically selects `leanprover/lean4:v4.36.0` from [`lean/lean-toolchain`](lean/lean-toolchain)).
- **Rust:** Stable toolchain with `rustfmt` and `clippy` (Rust `edition = "2024"`).
- **Optional (Gate 4b):** Rust `nightly` with `miri` and `rust-src` components.
- **Optional (Gate 5b):** [`cvc5`](https://cvc5.github.io/) on `PATH` for live SMT verification via `cedar-policy-symcc`.

### 1. Run the Full Verification Suite (Gates 1–8)

**Windows (PowerShell 5.1+):**
```powershell
powershell -ExecutionPolicy Bypass -File scripts\ci_gate.ps1
# Fast local iteration (compile benches without executing Criterion):
powershell -ExecutionPolicy Bypass -File scripts\ci_gate.ps1 -SkipBench
```

**Ubuntu / Linux & macOS:**
```bash
bash scripts/ci_gate.sh
# Fast local iteration (compile benches without executing Criterion):
bash scripts/ci_gate.sh --skip-bench
```

Both scripts execute identical Gates 1–8: Lean 4 zero-warning build (`Gate 1`), forbidden-token scan and `audit_axioms.lean` (`Gate 2`), deterministic 523-vector export parity (`Gate 3`), `#![forbid(unsafe_code)]` + `fmt` + `clippy -D warnings` + workspace/proptest/truth-table tests (`Gate 4a`), auto-detected Miri strict isolation (`Gate 4b`), 523/523 Lean ↔ `sim-core` ↔ Cedar differential test (`Gate 5a`), `cedar-policy-symcc` compilation & auto-detected `cvc5` SMT proofs (`Gate 5b`), dual-run byte-identical replay (`Gate 6`), Criterion smoke benches (`Gate 7`), and cross-platform CI parity & scope-hygiene checks (`Gate 8`).

### 2. Miri Strict-Isolation Determinism Check

Runs under Miri's default strict isolation (proving zero undefined behavior and zero ambient OS, wall-clock, or entropy syscalls in core/channel simulation logic):

```bash
cd crates
rustup toolchain install nightly --component miri,rust-src
cargo +nightly miri test -p sim-core --lib
cargo +nightly miri test -p sim-channel --lib
```

### 3. Optional `cvc5` / `cedar-policy-symcc` SMT Policy Verification

When `cvc5` is installed on `PATH`, enforce full SMT policy invariance checks (non-subsumed `forbid` rules, `TierHigh` quorum/equivocation/causal-anchor safety, and `forbid` dominance):

**Ubuntu / Linux & macOS:**
```bash
cd crates
SIM_POLICY_REQUIRE_CVC5=1 cargo test -p sim-policy --features symcc --test symcc_invariants -- --nocapture
```

**Windows (PowerShell):**
```powershell
cd crates
$env:SIM_POLICY_REQUIRE_CVC5 = "1"
cargo test -p sim-policy --features symcc --test symcc_invariants -- --nocapture
```

### 4. Custom `sim-eval` Sweeps & Microbenchmarks

```bash
cd crates

# Fast single-seed deterministic replay with SVG charts
cargo run --release -p sim-eval -- --seed 42 --plots --out ../results

# 10-seed statistical sweep (seeds 42..52, mean ± 95% CI) with SVG charts
cargo run --release -p sim-eval -- --seed 42 --seeds 10 --plots --out ../results

# Custom seed range and output directory
cargo run --release -p sim-eval -- --seed 100 --seeds 5 --plots --out ../results_custom

# Criterion admission-latency and wire-budget microbenchmarks
cargo bench -p sim-eval
```

### 5. Lean 4 Standalone Commands

```bash
cd lean
lake build
lake env lean scripts/audit_axioms.lean
lake exe export_vectors ../vectors/lean_golden_vectors.json
```

---

## Continuous Integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) triggers on `push` and `pull_request` to `main` and `master` (as well as `workflow_dispatch`), running:
1. **`verify-matrix` (`ubuntu-latest`, `macos-latest`, `windows-latest`):** Installs `leanprover/lean4:v4.36.0`, Rust stable, and `cvc5` (Linux/macOS), then executes `scripts/ci_gate.sh` or `scripts/ci_gate.ps1`.
2. **`miri-strict-isolation` (`ubuntu-latest`):** Installs Rust `nightly` with `miri` and `rust-src` and verifies `sim-core --lib` and `sim-channel --lib` under default strict isolation.

---

## Scope Discipline

All specifications, proofs, simulator models, policies, and telemetry strictly use distributed-systems, formal-verification, and stochastic-channel-reliability abstractions (`ByzantineFault`, `Equivocation`, `StochasticChannelError`, `RevocationConvergence`, `PartitionSchedule`, `CausalAnchoring`). No hardware radio drivers or live network tooling are included.

---

## License

Dedicated to the public domain under **CC0 1.0 Universal (`CC0-1.0`)** (see [`LICENSE`](LICENSE) and [`crates/Cargo.toml`](crates/Cargo.toml)).
