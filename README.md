# daemon-mesh-verify

Formally verified, offline-first, post-quantum-ready inter-daemon capability, co-presence, recovery, and agent-guardrail protocol in `#![forbid(unsafe_code)]` Rust and zero-Mathlib Lean 4.

`daemon-mesh-verify` pairs a frozen `v0.0.9` verified core (**7 mechanized verification engines**) with a zero-extra-dependency runtime suite: an offline **Iroh 1.7** (`X25519MLKEM768`) QUIC transport shell, a dual-era **MCP Reference Monitor sidecar (`I1–I7`)**, a **`K-of-N` Byzantine observation oracle**, an **off-grid packet-radio bridge** (`LoRa-237` / `Reticulum-500` / `BLE-640`), and the `daemon-mesh` CLI.

---

## Architecture

```mermaid
flowchart LR
    L["Lean 4.36 Kernel<br/>(34 Theorems, 0 Mathlib)"] -->|"Golden & Protocol Vectors"| C["sim-core + mesh-codec<br/>(SignerBackend, CT Codecs, Kani)"]
    T["Tamarin 1.12 Flow C<br/>(23 Verified + 4 Controls)"] --> M["mesh-iroh<br/>(Offline Iroh 1.7, RatchetStrict, ML-KEM-768, DMJ1, ChiralDyadic)"]
    V["Verus 0.2026.12.20<br/>(253 Core + 362 v2 Proofs)"] --> C
    C --> P["sim-policy<br/>(Frozen 19 Cedar Rules + cvc5)"]
    C --> M
    P --> M
    M --> G["mesh-guard (I1-I7 MCP Sidecar)<br/>mesh-oracle (K-of-N Quorum)<br/>mesh-radio (Zero-QUIC KISS + Chiral Shaper)"]
    G --> CLI["daemon-mesh CLI"]
    C --> S["sim-channel + sim-eval<br/>(10-Seed Replay & SVG Charts)"]
```

---

## Verification Summary (7 Mechanized Engines)

The `v0.0.9` verified core (`lean/`, `tamarin/`, `crates/sim-core/`, `crates/sim-policy/`, `crates/mesh-codec/`, `crates/mesh-verus/`, `policies/`, `vectors/`) is diff-locked by Gate 0. All `v0.2.1` protocol pillars carry companion proofs in `crates/mesh-verus-v2/` and `#[cfg(kani)]` harnesses.

| Engine | Scope | Verified Result |
| :--- | :--- | :--- |
| **Lean 4.36** | `lean/` (`Init`/`Std` only, 11 linters) | **34/34** signature-locked theorems (`0` `Classical.choice`, **11/34** zero-axiom `[]`, `0` `sorry`, `0` warnings) across soundness, non-vacuity, 2-safety envelopes, session automata, key rotation, and crash recovery |
| **Tamarin 1.12** | `tamarin/daemon_mesh*.spthy` | **23/23** concurrent Dolev-Yao lemmas verified + **4/4** negative controls falsified (`0` partial deconstructions) |
| **Verus `0.2026.12.20`** | `crates/mesh-verus` + `crates/mesh-verus-v2` | **615 verified, 0 errors** (`253` core + `362` v2 across `I2`/`I4`/`I6`/`I7`, floor-median oracle, KISS/reassembly, and `ChiralDyadicCell64`/`HelicalTorusTopology` at `4f3d8f5`); `0` `admit`/`assume`/`external_body`/`unsafe`; `verus --compile` vector parity PASS (`632+9+28+25+3` core + `347` v2 recorded at `4f3d8f5`, plus Q54 reciprocal sweep added in `fcedb6c`) |
| **Kani / CBMC `6.11`** | `mesh-codec` + `mesh-{guard,oracle,radio}` | **38/38** exhaustive bit-vector harnesses PASS (`15` `mesh-codec` + `23` v2: `10` `mesh-guard`, `4` `mesh-oracle`, `9` `mesh-radio` incl. production `I7` `DyadicBanachGuard`, floor-median & `ChiralAirtimeShaper`) |
| **Cedar 4.15 + `cvc5 1.3.1`** | `policies/daemon.cedar` + `AppCedarEngine` | **19** frozen schema-validated rules, **10,752-case** truth table, **5/5** `Invoke{Low,Medium,High}` SymCC SMT proofs, and live `symcc_refinement` monotonic narrowing checks (incl. `besovPeakQ16` / `cascadeChiralityQ16`) |
| **Miri + `ct_dudect`** | `sim-core`, `sim-channel`, `mesh-codec`, `sim-eval` | Strict-isolation `-Zmiri-many-seeds=0..16` + ML-DSA-44 / `MockHardwareEnclaveSigner` (`0` UB); **4** Welch's `ct_dudect` targets (`|t| < 4.5`) across padding, gossip open, hybrid verify, and `ChiralDyadicCell64::step` |
| **Differential & Live E2E** | `vectors/`, `sim-eval`, `mesh-iroh`, `mesh-guard`, `daemon-mesh-cli` | `632` golden + `28` protocol + `18` crypto-bridge vectors at 100% parity; **14/14** byte-identical Gate 6 artifacts; **210/210** `symcc`/`pq-mldsa` crate tests (recorded at `4f3d8f5`); **7** CLI smoke tests in `cli_smoke.rs` |

---

## Core Protocol & Agent Mesh Pillars

- **Verified Capability, Co-Presence & Recovery Core (`sim-core`, `mesh-codec`, `sim-policy`):** Full 256-bit `Hash`, UCAN 1.0 attenuated delegation chains, challenge-bound `SignedUserPresenceAttestation`, hardware/TEE `SignerBackend` seam (`MockHardwareEnclaveSigner` + `RollbackSeal`), branchless constant-time `640 B` `ClassicBle` / `8,192 B` `PostQuantum` length-class cells, owner-root cold-path PQ rotation (`Ed25519 -> HybridEd25519MlDsa44`), and mixed `Human` + `Device` guardian quorum recovery.
- **Offline-First PQ Transport Shell & Chiral Dyadic Kernel (`mesh-iroh`):** Always-on `X25519MLKEM768` transport KEM (`RelayMode::Disabled`, zero cloud relays), RFC 5705 TLS 1.3 EKM binding, bounded LRU `QuicConnectionPool`, `GossipKeyMode::RatchetStrict` exact `256 B` per-sender Sender Keys with `ML-KEM-768` PCS re-key, `DMJ1` crash-safe rollback-sealed durable journal, LAN mDNS discovery, pure-integer `MorseFilteredRangingSensor` (bounded LRU peer tracking + hardened 3-sample discrete Morse glitch quarantine), `mesh-iroh::chiral_dyadic` (`ChiralDyadicCell64` 64B-aligned `idiv`-free constant-time kernel with `ct_sdiv_q32` + single-octave exact Q54 Newton-Raphson reciprocal Cayley `SO(2)` rotor + LLVM `X86CmovConverterPass` hardening, `HelicalPhaseT2`, and 4-regular coprime `HelicalTorusTopology`), and `besovPeakQ16` / `cascadeChiralityQ16` attributes in `EMBEDDED_APP_SCHEMA` (`AppCedarEngine`).
- **Pillar 1 — Drop-In MCP Reference Monitor Sidecar (`mesh-guard`):** Dual-era (`2025-11-25` stdio + `2026-07-28` `server/discover` Streamable HTTP) transparent proxy enforcing seven invariants (**I1–I7**):
  - **I1** canonical DAG-CBOR/BLAKE3 tool descriptor pinning (`mcp-lock.json`, fail-closed quarantine on drift);
  - **I2** conservative-top effect annotations (`read_only=false, destructive=true, idempotent=false, open_world=true`) & bounded Draft-07/`2020-12` schema validation;
  - **I3** lossless structural projection into `AppCedarEngine` (`DaemonApp` v2, 26 context attributes incl. `besovPeakQ16` / `cascadeChiralityQ16`) + optional `cvc5` monotonic refinement;
  - **I4** affine `ExecutionLease` budgets, checked cumulative spend, FIFO nonce replay protection, and monotonic `Public <= Sensitive` taint egress confinement;
  - **I5** live `RatchetStrict` revocation preemption via `DaemonNode`;
  - **I6** crash-safe BLAKE3-chained `DMR1` causal receipt journal (`verify-log`);
  - **I7** behavioral continuity & impulse deferral (`CyclicThrashDetector` quarantining zero-sink periodic loops `k in 1..=4`, `IntegerMorseSpendGate` deferring unconfirmed spend impulses, and opt-in `DyadicBanachGuard` adding `BanachQuasiPeriodicQuarantined` & `BanachSpendImpulseDeferred` with zero `DMR1` wire drift).
- **Pillar 2 — `K-of-N` Observation Oracle (`mesh-oracle`):** Concurrent peer observation consensus (`DAEMON_ORACLE_ALPN`) with equivocation evidence, exact digest quorum, post-RPC clock sampling (`collect_oracle_quorum_with_clock`), and Verus-verified overflow-free bit-twiddling floor median + dispersion filtering.
- **Pillar 3 — Off-Grid Packet-Radio Bridge (`mesh-radio`):** Zero-QUIC framing of `256 B` revocations (2 LoRa frags), `640 B` warm cells/receipts (3 LoRa frags), and `OracleQuorumReport`s over `MeshtasticLoRa237`, `Reticulum500`, and `BleL2cap640` with CRC-16/CCITT-FALSE, KISS serial/UDP framing, out-of-order reassembly, managed-flood `DedupeRing` suppression, and `ChiralAirtimeShaper` (`256 B` `I5` revocation toroidal non-starvation over `640 B` poloidal pacing).

---

## Performance & 10-Seed Simulation Highlights

Full benchmark methodology, 35-row root-recovery sweeps, 28-row BLE/UWB radio budgets, and confidence intervals are published in [`RESULTS.md`](RESULTS.md).

### Admission Latency & Wire Footprint (`cargo bench -p sim-eval`)

| Depth | Host Criterion Mean (95% CI) | Edge Model p50 / p99 | Warm CBOR (+Pres.) | Cold DAG-CBOR (+Pres.) | Full A2A JSON-RPC |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | `481.08 µs` `[473.9, 488.9]` | `600.4 / 725.4 µs` | `478 B` | `936 B` | `4,185 B` |
| **2** | *(~`581 µs`)* | `732.9 / 884.4 µs` | `568 B` | `1,177 B` | `5,069 B` |
| **3** | `680.16 µs` `[666.4, 693.8]` | `865.1 / 1,043.9 µs` | `658 B` | `1,418 B` | `5,950 B` |
| **5** | `775.78 µs` `[765.7, 787.2]` | `1,128.2 / 1,355.0 µs` | `838 B` | `1,900 B` | `7,671 B` |
| **10** | `1,176.5 µs` `[1,154.6, 1,201.9]` | `1,788.3 / 2,171.4 µs` | `1,288 B` | `3,105 B` | `12,040 B` |

*(Padded fixed cells: `640 B` `ClassicBle` warm cell round-trip `763.5 ns`; `8,192 B` `PostQuantum` warm cell round-trip `10.78 µs`.)*

### 10-Seed Fault Matrix (`seeds=42..52`, 30-Day Virtual Horizon)

| Fault Scenario | `CloudOAuthA2A` | `SpiffeMtlsCedar` *(Ablation)* | `LocalFabricFido` | **`CandidateLocalMesh`** |
| :--- | :--- | :--- | :--- | :--- |
| **`WanOutage24h`** *(Availability)* | 0.28% | 3.07% | 100.00% | **100.00%** *(0 incidents)* |
| **`RangingErrorSweep`** *(FAR / Contain)* | 1.0000 / 0.00% | 1.0000 / 0.00% | 0.0429 / 95.71% | **0.0000 / 100.00%** |
| **`CompromisedNodeIsolation`** *(Contain / Quar.)* | 80.86% / 13,800 s | 100.00% / 13,800 s | 97.84% / 13,800 s | **100.00% / 360.0 s** |
| **`SyntheticHistoryCompression`** *(Contain)* | 0.00% | 0.00% | 0.00% | **100.00%** *(Zero-Accept)* |
| **`OutOfBoundsIntent`** *(Policy Guard)* | 40.40% | **100.00%** | 43.60% | **100.00%** *(0 breaches)* |
| **`DeviceLossRevocation`** *(Contain / Half-Life)* | 76.24% / 86,400 s | 76.24% / 86,400 s | 81.98% / 86,400 s | **94.46% / 255.0 s** |
| **`TransitDelayAndCorrelation`** *(Contain)* | 0.00% | 0.00% | 96.19% | **100.00%** *(0 incidents)* |
| **`RootCompromiseRecovery`** *(Avail / Contain)* | 17.95% / 100.00% | 21.37% / 17.95% | 100.00% / 73.93% | **100.00% / 99.15%** |
| **Total Logged Incidents (10 Seeds)** | 2,319 | 1,868 | 301 | **40** *(-97.9% vs. `SpiffeMtlsCedar`)* |

**Explicit Scope Boundaries:**
- **Physical UWB hardware:** Software QUIC RTT (`~5 ms`) filters coarse latency only; physical `20 ns` (`3 m`) ToF ranging sits behind `RangingSensor` / `MorseFilteredRangingSensor`.
- **Isolated partitions & guardian veto:** Offline gossip cannot outrun zero-encounter disconnects (`12.95%` containment under 168 h total isolation); mandatory BLAKE3 successor commitments enable `0`-epoch fast-path recovery (`96.89%–100.00%`).
- **Gossip metadata & PQ sizing:** `256 B` `RatchetStrict` envelopes hide cleartext payloads and erase `epoch_root` in RAM, while link-layer timing/mDNS remain outside the envelope boundary; ML-DSA-44 signatures use `WireProfile::PostQuantum` (`8,192 B`) or `0x06 CidAnnounce` + `DAEMON_ARTIFACT_ALPN`.

<details>
<summary>Deterministic Telemetry Charts (generated by <code>sim-eval --plots</code>)</summary>

![Root Rotation Exposure Window & Owner Containment](results/charts/root_recovery.svg)
![BLE 5.x & IEEE 802.15.4z HPRF UWB Radio-Link Budget](results/charts/radio_link_budget.svg)
![Transit-Delay Distance-Bounding & Correlated Multipath FAR](results/charts/transit_and_correlation.svg)
![Ranging ROC: FAR vs. NLOS FRR](results/charts/ranging_roc.svg)
![Revocation Convergence Pareto](results/charts/revocation_pareto.svg)
![Admission Latency CDF across Delegation Depths](results/charts/latency_cdf.svg)

</details>

---

## Quickstart

### 1. Live 8-Stage Full-Suite Demo

```bash
cargo run --manifest-path crates/Cargo.toml -p daemon-mesh-cli -- demo
```

Exercises enrollment, `640 B` `Tier::High` invocation, `256 B` `RatchetStrict` revocation, torn-tail crash recovery with `RollbackSeal`, `0`-epoch root rotation, `2-of-3` `mesh-oracle` quorum, zero-QUIC `MeshtasticLoRa237` KISS revocation, and local MCP `mesh-guard` enforcement.

### 2. Drop-In MCP Reference Monitor Sidecar (`guard`)

```bash
# Build CLI once (use daemon-mesh.exe on Windows)
cargo build --manifest-path crates/Cargo.toml -p daemon-mesh-cli
DM=./crates/target/debug/daemon-mesh

# Pin upstream tool descriptors (BLAKE3 lockfile + starter Cedar policy)
$DM guard pin --lock ./mcp-lock.json --policy-out ./mcp-policy.cedar -- \
  npx -y @modelcontextprotocol/server-filesystem ./workspace

# Wrap stdio or Streamable HTTP MCP server under I1-I7 enforcement + DMR1 logging
$DM guard wrap --lock ./mcp-lock.json --app-policy ./mcp-policy.cedar \
  --mode enforce --receipt-log ./mcp-receipts.dmr1 --lease-state ./mcp-leases.cbor -- \
  npx -y @modelcontextprotocol/server-filesystem ./workspace

# Generate host client config (claude-desktop | cursor | claude-code | vscode | zed)
$DM guard init --client claude-code --name filesystem \
  --lock ./mcp-lock.json --app-policy ./mcp-policy.cedar -- \
  npx -y @modelcontextprotocol/server-filesystem ./workspace

# Verify the BLAKE3-chained DMR1 causal receipt journal offline
$DM guard verify-log --receipt-log ./mcp-receipts.dmr1
```

### 3. Mesh, Oracle & Off-Grid Radio Subcommands

```bash
# Enroll & run offline LAN mDNS nodes
$DM enroll --mesh-dir ./.mesh --peers 3 --seed 42
$DM serve  --mesh-dir ./.mesh --node hub --data-dir ./.mesh/data_hub --mdns --require-presence
$DM invoke --mesh-dir ./.mesh --node phone --target hub --tier high --presence --witness watch --mdns
$DM revoke --mesh-dir ./.mesh --node phone --peer hub --cid <64-hex-cid> --mdns

# Collect K-of-N observation quorum (filters outlier -> floor median 1005)
$DM oracle --mesh-dir ./.mesh --feed btc-usd-cents --round 1 --quorum 2 --values 1000,1005,9999 --max-dispersion 50

# Off-grid KISS packet-radio self-test (lora237 | reticulum500 | ble640)
$DM radio  --mesh-dir ./.mesh --node hub --profile lora237 --duration-ms 2000
```

---

## Reproducing Verification Gates

**Prerequisites:** [`elan`](https://github.com/leanprover/elan) (`leanprover/lean4:v4.36.0`), Rust stable (edition `2024`). Optional full-engine tools: Rust `nightly` (`miri`, `rust-src`), `kani-verifier`, `tamarin-prover 1.12.0` + `maude`, `verus 0.2026.12.20` + Rust `1.100.1`, and `cvc5 1.3.1`.

```bash
# Full CI gate (Gates 0-9 + auto-detected 4b-4e incl. Kani & Verus v2; add --skip-bench for fast runs)
CVC5="$(command -v cvc5)" SIM_POLICY_REQUIRE_CVC5=1 bash scripts/ci_gate.sh --skip-bench
# Windows PowerShell: powershell -ExecutionPolicy Bypass -File scripts\ci_gate.ps1 -SkipBench

# Targeted single-engine formal suites (also enforced by Gate 4c/4d/4e & GitHub Actions)
bash scripts/run_tamarin.sh   # Gate 4d: Tamarin 1.12 (23 verified + 4 controls falsified)
bash scripts/run_verus.sh     # Gate 4e: Verus core (253 verified + compiled parity)
bash scripts/run_verus_v2.sh  # Gate 4e: Verus v2 (362 verified + 347/347 compiled parity)
bash scripts/run_kani_v2.sh   # Gate 4c: Kani v2 (23/23 harnesses across guard/oracle/radio)

# Full crate test suite with SymCC + post-quantum ML-DSA-44 / ML-KEM-768
(cd crates && CVC5="$(command -v cvc5)" SIM_POLICY_REQUIRE_CVC5=1 \
  cargo test -p mesh-guard -p mesh-iroh -p mesh-oracle -p mesh-radio \
  --features mesh-iroh/symcc,mesh-iroh/pq-mldsa,mesh-guard/pq-mldsa,mesh-oracle/pq-mldsa,mesh-radio/pq-mldsa)

# Constant-time Welch's t-test regression suite (4 targets, |t| < 4.5)
(cd crates && cargo test --release -p sim-eval --features pq-mldsa --test ct_dudect -- --ignored --nocapture)
```

---

## Repository Layout

```text
daemon-mesh-verify/
├── lean/                   # Frozen v0.0.9 Lean 4.36 kernel (34 theorems, 0 Mathlib, audit_axioms.lean)
├── tamarin/                # Frozen v0.0.9 Tamarin 1.12 Flow C model (23+4 lemmas)
├── policies/               # Frozen Cedar 4.15 protocol schema & 19-rule policy
├── vectors/                # 632 golden (v4.0.0) + 28 protocol (v1.0.0) Lean-exported JSON vectors
├── crates/
│   ├── sim-core/           # Frozen core kernel, 256-bit Hash, agile PQ sigs, SignerBackend/TEE
│   ├── sim-policy/         # Frozen Cedar 4.15 evaluator, 10,752-case truth table, cvc5 SymCC
│   ├── mesh-codec/         # Frozen zero-dep CT codecs, 640B/8192B cells, 15 Kani CBMC proofs
│   ├── mesh-verus/         # Frozen Verus refinement crate (253 verified + compiled parity)
│   ├── mesh-verus-v2/      # v0.2.1 Verus proofs for I2/I4/I6/I7, oracle median, KISS/reassembly, chiral dyadic & helical torus (362 verified)
│   ├── mesh-iroh/          # Offline Iroh 1.7 QUIC pool, AppCedarEngine, RatchetStrict, DMJ1, Morse ranging HAL, chiral_dyadic kernel
│   ├── mesh-guard/         # Dual-era MCP/A2A reference monitor sidecar (Invariants I1-I7 + DyadicBanachGuard) + 10 Kani harnesses
│   ├── mesh-oracle/        # K-of-N peer observation consensus (DAEMON_ORACLE_ALPN) + 4 Kani harnesses
│   ├── mesh-radio/         # Zero-QUIC LoRa-237 / Reticulum-500 / BLE-640 KISS radio bridge + ChiralAirtimeShaper + 9 Kani harnesses
│   ├── daemon-mesh-cli/    # Lean-stack reference CLI (enroll, serve, witness, invoke, revoke, recover, guard, oracle, radio, demo)
│   ├── sim-channel/        # Virtual-clock mobility, root gossip, pure-int BLE/UWB radio-link budget
│   └── sim-eval/           # 5-stack x 8-scenario harness, ct_dudect (4 targets), Criterion benches, SVG charts
├── results/                # 10-seed CSV/JSONL telemetry & 6 pure-Rust SVG charts
└── scripts/                # ci_gate.{sh,ps1}, run_tamarin.sh, run_verus.sh, run_verus_v2.sh, run_kani_v2.sh
```

---

## Scope Discipline & License

All specifications, proofs, simulator models, policies, transport tests, and telemetry strictly use distributed-systems, formal-verification, and stochastic-channel-reliability abstractions. No hardware radio drivers or external relay infrastructure are included.

Dedicated to the public domain under **CC0 1.0 Universal (`CC0-1.0`)** (see [`LICENSE`](LICENSE)).
