# daemon-mesh-verify

**Formally verified, offline-first inter-daemon capability, user-presence, co-presence & owner-root recovery protocol (Lean 4.36 + Rust + Cedar 4.15 + Iroh 1.7).**

`daemon-mesh-verify` is a monorepo pairing a zero-Mathlib **Lean 4.36** constructive formal kernel (**10** locked theorems, `0/10 Classical.choice`, **3/10 zero-axiom `[]`**) with a deterministic, `#![forbid(unsafe_code)]` **Rust** discrete-event simulator, a shrunk-TCB **`cedar-policy 4.15.0`** authorization engine (`cvc5` SymCC SMT-verified), and a strictly offline-first **Iroh 1.7** + **`iroh-gossip`** + **LAN mDNS** QUIC transport shell for personal edge daemons (wearables, vehicle head units, home hubs).

It combines six tightly coupled primitives verified end-to-end by **632** differential golden vectors, **18** real Ed25519/BLAKE3 cryptographic binding & root-recovery bridge flows, live QUIC E2E tests, and 3-OS CI:
- **Typed local intent framing:** A2A v1.0 JSON-RPC 2.0 envelopes and `AgentCard` parameter schemas (cloud-optional).
- **Attenuated capability chains & signed user-presence attestation:** UCAN 1.0 delegation, invocation, and revocation semantics plus challenge-bound `SignedUserPresenceAttestation` (`Tier::High`) backed by Ed25519 signatures, domain-separated BLAKE3 CIDs, canonical RFC 8949 DAG-CBOR, and compact CID-referenced binary CBOR (`CompactCborBundle`: **452 B** warm without presence / **568 B** warm with signed presence).
- **Owner-root enrollment, rotation & mixed guardian recovery (`RootTrustManifest` + `RootTrustLedger`):** Explicit owner-signed `EnrollmentRecord`s separating `ProximityWitness` from `UserPresenceAuthenticator`, mandatory non-zero BLAKE3 `successor_commitment` (`blake3(b"daemon-mesh/root-successor/v1" || successor_pubkey)`), instant `0`-epoch successor fast path with explicit carry-forward (dropping omitted devices), mixed `Human` + `Device` guardian quorum recovery over a `72`-epoch (~3-day) checkpoint challenge window (homogeneous subsets rejected), active-root veto burn + `24`-epoch cooldown + `RootFaultEvidence`, deterministic same-epoch root equivocation freeze + split-brain higher-epoch healing, bounded `GossipKeyRing` overlap (`MAX_GOSSIP_OVERLAP_KEYS = 1`), and `Tier::High` non-grandfathering vs. expiry-bounded `Tier::Low`/`Medium` grandfathering.
- **Causal co-presence Merkle DAG, timed witness echo & 256 B encrypted CRDT gossip:** Witness-countersigned epoch headers, 2-step timed nonce-echo distance-bounding on `DAEMON_WITNESS_ALPN`, equivocation `FaultEvidence`, and fixed-size **256 B** authenticated-encrypted `BlindedGossipEnvelope` anti-entropy over intermittent peer encounters (all 5 delta types incl. `RootFaultEvidenceNotice` and `RecoveryVetoNotice`).
- **Shrunk-TCB deterministic Cedar 4.15 policy evaluation:** **19** strictly validated rules (3 `permit` + 16 pairwise-disjoint `forbid`) enforcing raw numeric bounds (depth, expiry, quorum, distance, witness age, overflow-guarded user-presence freshness, root-epoch rollback/staleness, equivocation freeze, and recovery-window delay) directly inside Cedar with **23** canonical `DenyReason` codes, verified via a **10,752-case** Cartesian truth table and live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT proofs.

---

## Architecture

```mermaid
flowchart LR
    L["Lean 4.36 Formal Kernel (10 Constructive Theorems, 3/10 Zero-Axiom, 0 Mathlib)"] -->|"lake exe export_vectors"| V["632 Golden Vectors (schemaVersion 3.0.0)"]
    V -->|"Gate 5a: 632/632 Parity + 18-Flow Ed25519/BLAKE3 Bridge"| C["Rust sim-core (Ed25519, BLAKE3, UserPresence, RootRecovery, Compact/DAG-CBOR)"]
    C -->|"Raw Numeric & Root-Epoch Evidence"| P["sim-policy (19 Cedar 4.15 Rules + symcc/cvc5 1.3.1)"]
    C -->|"Verified Kernel"| M["mesh-iroh (Offline Iroh 1.7 QUIC, RootTrustLedger, Timed Echo, 256B Blinded Gossip)"]
    P -->|"Structured PolicyReceipt"| M
    C -->|"CRDT Merge & Symbolic Kernel"| G["sim-channel (Virtual Clock, 3D Mobility, Root-Manifest Gossip & Correlated Ranging)"]
    P -->|"PolicyReceipt"| E["sim-eval (5 Protocol Stacks x 8 Fault Scenarios + 7-Regime Root Recovery Sweep)"]
    G -->|"Encounters & Stochastic Ranging"| E
    E -->|"Gate 6: 12/12 Byte-Identical Replay"| R["results/ 6 CSVs, JSONL Traces & 5 Pure-Rust SVG Charts"]
```

---

## Verification & Hardening Highlights (`v0.0.5`)

| Pillar | Verified Outcome |
| :--- | :--- |
| **Lean 4.36 Formal Kernel (`lean/`)** | **10 / 10** locked constructive theorems in [`DaemonSpec/Soundness.lean`](lean/DaemonSpec/Soundness.lean) (**0 / 10 `Classical.choice`**, **3 / 10 zero-axiom `[]`**, 6 / 10 `[propext]`, 1 / 10 `[propext, Quot.sound]`), **2,103 LOC** core spec (`3,400 LOC` total across `lean/DaemonSpec/*.lean`, **-71 LOC** golfed), zero Mathlib (`Init`/`Std` only), zero `sorry`/`admit`/`native_decide`/`unsafe`, **0 warnings** across 11 strict Lean 4.36 linters (**24.31 s** clean build). Hashing and commitments are treated abstractly via `UnforgeabilityInvariant`, while `sim-core` binds wire payloads with BLAKE3 + Ed25519. |
| **Shrunk Cedar TCB & SMT Verification (Gate 5b)** | **19** schema-validated rules in [`policies/daemon.cedar`](policies/daemon.cedar) (3 `permit` + 16 pairwise-disjoint `forbid`) directly enforcing raw numeric inequalities (chain depth, validity window, witness quorum/distance/freshness, overflow-guarded user-presence freshness, root-epoch rollback/staleness, equivocation freeze, and recovery-window delay), verified by a **10,752-case** Cartesian truth table (100% parity) and live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT proofs across Ubuntu, macOS, and Windows CI (`SIM_POLICY_REQUIRE_CVC5=1`). |
| **Differential & Crypto Bridge Parity (Gate 5a)** | **632 / 632** Lean golden vectors (`103` `Permit`, `529` `Deny`, **23 / 23** `DenyReason`s, `SHA-256: 7127F6...A3CE`) verify the symbolic kernel + raw-numeric Cedar authorizer, **plus 18 / 18** real Ed25519 + BLAKE3 `CapabilityBundle`, `CompactCborBundle`, and signed root-recovery bridge flows at 100% parity. |
| **Memory Safety & Multi-Seed Determinism (Gate 4a/4b)** | `#![forbid(unsafe_code)]` on all 5 crates + workspace `crates/clippy.toml` banning `HashMap`/`HashSet` (narrow `#[allow]` only at Cedar `Entity::new` FFI); Miri strict isolation **plus `-Zmiri-many-seeds=0..16`** PASS on `sim-core --lib` (`5/5 × 16`) and `sim-channel --lib` (`8/8 × 16`) verifying pinned byte-identical digests across 16 entropy seeds. |
| **Byte-Identical Replay (Gate 6)** | Repeated `--release --seed 42 --plots` runs produce **12 / 12** byte-identical CSV, JSONL, and SVG artifacts (all 6 CSVs incl. `root_recovery.csv`, `incident_traces.jsonl`, and all 5 SVG charts incl. `charts/root_recovery.svg`). |
| **Live Offline Transport (`mesh-iroh`, Gate 9)** | **30 / 30** live tests (`12/12` unit, `17/17` `loopback_e2e`, `1/1` live `lan_mdns`), zero cloud relays (`presets::Minimal` + `RelayMode::Disabled`), zero AGPL dependencies, verified `RootTrustLedger` successor/guardian recovery, 2-step timed nonce-echo distance-bounding, bounded `GossipKeyRing` overlap, and exact **256 B** encrypted padded `BlindedGossipEnvelope`. |

### Verified Theorems (`DaemonSpec.Soundness`)

All 10 theorem types are statically locked and axiom-audited by [`lean/scripts/audit_axioms.lean`](lean/scripts/audit_axioms.lean):

| # | Theorem | Property Proven | Verified Axioms (`v0.0.5`) |
| :---: | :--- | :--- | :--- |
| 1 | `attenuation_monotonic` | Every delegation link in a valid chain satisfies scope subset containment and monotonic `notBefore` / `expiry` bounds relative to the root | `[propext, Quot.sound]` |
| 2 | `revocation_irreversible` | Once a CID or issuer DID is revoked, any state reachable via finite `StepStar` transitions denies requests referencing it | `[propext]` |
| 3 | `quorum_co_presence_required` | Any permitted `Tier.High` intent requires a valid causal anchor and at least `quorumK ≥ 1` distinct, trusted, non-revoked, non-equivocating witnesses within range and freshness bounds | `[propext]` |
| 4 | `equivocation_detectable` | Observing two validly signed `EpochHeader`s for `(author, seq)` with distinct `rootHash` deterministically emits `FaultEvidence` and quarantines `author` | **`[]` *(zero axioms)*** |
| 5 | `byzantine_quorum_isolation` | Under the symbolic Dolev-Yao `UnforgeabilityInvariant` with fewer than `quorumK` Byzantine trusted witnesses and no honest witness receipt in `honestLog`, no synthesized bundle can obtain `Decision.Permit` for `Tier.High` | `[propext]` |
| 6 | `causal_anchoring_required` | Every accepted epoch checkpoint at depth `> 0` has non-empty known parents and at least one trusted non-equivocating peer witness counter-signature (`w ≠ author`) | **`[]` *(zero axioms)*** |
| 7 | `revocation_crdt_semilattice` | `mergeState` over `(revokedCids, revokedDids, equivocators)` is commutative, associative, and idempotent up to canonical set equivalence | **`[]` *(zero axioms)*** |
| 8 | `decision_soundness_and_fail_closed` | `admit` is total, decidable, and fail-closed, returning the exact canonical `DenyReason` for malformed, cyclic, over-depth, zero-quorum, or invalid-signature inputs | `[propext]` |
| 9 | `user_presence_attested` | Any permitted `Tier.High` intent requires a fresh, challenge-bound, user-verified `UserPresenceAttestation` signed by an enrolled, non-revoked, non-equivocating `trustedAuthenticators` device; under `UnforgeabilityInvariant` without an honest authenticator signature, no synthesized attestation can obtain `Permit` | `[propext]` |
| 10 | `root_rotation_soundness` *(new in `v0.0.5`)* | Any permitted `Tier.High` intent requires active-root epoch binding, non-equivocation, and elapsed recovery window; every valid `RootManifest` chain has non-zero successor commitments and advances solely via pre-committed successor reveal or mixed `Human`+`Device` guardian quorum respecting veto cooldown and recovery delay; conflicting same-epoch manifests deterministically emit `RootFaultEvidence` and set `rootEquivocated = true` | `[propext]` |

---

## Headline Performance & 10-Seed Simulation Summary

Full benchmark tables, Lean golfing deltas, 35-row root-recovery regime tables (including honest losing rows), transit-delay & correlated-quorum sweeps, confidence intervals, incident breakdowns, and explicit scope boundaries are published in **[`RESULTS.md`](RESULTS.md)**.

### Admission Latency & Wire Profiles (`cargo bench -p sim-eval`)

End-to-end admission measures A2A JSON-RPC 2.0 parse, `AgentCard`/`ParamSchema` validation, RFC 8949 DAG-CBOR decode, real BLAKE3 CID + `ed25519-dalek` signature verification (delegation chain, `2` proximity witnesses, and signed `UserPresenceAttestation`), `sim-core` causal/quorum/attenuation/root-epoch checks, and 19-rule raw-numeric `cedar-policy 4.15.0` evaluation:

| Delegation Depth | Host-CPU Criterion Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 | Compact CBOR (No Pres.) | Compact CBOR (+ Pres.) | Cold DAG-CBOR (+ Pres.) | Full A2A JSON-RPC |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | **481.08 µs** `[473.86, 488.92] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **478 B** | **936 B** | 3,935 B |
| **2** | *(interpolated ~581 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** *(`< 480 B`)* | **568 B** *(`< 600 B`)* | **1,177 B** *(`< 1,200 B`)* | 4,819 B |
| **3** | **680.16 µs** `[666.42, 693.76] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **658 B** | 1,418 B | 5,699 B |
| **5** | **775.78 µs** `[765.72, 787.15] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | **838 B** | 1,900 B | 7,420 B |
| **10** | **1,176.5 µs** `[1,154.6, 1,201.9] µs` | `1,788.27` / `2,053.04` / **2,171.36 µs** *(`< 3.0 ms`)* | **1,172 B** | **1,288 B** | 3,105 B | 11,790 B |
| **20** | **1,967.8 µs** `[1,930.7, 2,012.3] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | **2,188 B** | 5,515 B | 20,486 B |

### Link-Layer PHY Framing & Fragmentation (Depth-2 + 2 Witnesses)

| Radio / PHY Profile | Max Link Frame / PDU | Warm CBOR No-Pres (`452 B`) | Warm CBOR +Pres (`568 B`) | Cold DAG-CBOR +Pres (`1,177 B`) | Full A2A JSON-RPC (`4,819 B`) |
| :--- | ---: | :---: | :---: | :---: | :---: |
| **IEEE 802.15.4z BPRF** | 128 B PSDU (~102 B payload) | 5 frames | 6 frames | 12 frames | 48 frames |
| **IEEE 802.15.4z HPRF** | 4,096 B PSDU | **1 frame** | **1 frame** | **1 frame** | 2 frames |
| **BLE 5.4 DLE** | 251 B LL PDU (~244 B payload) | **2 PDUs** | **3 PDUs** | 5 PDUs | 20 PDUs |
| **Thread / 6LoWPAN** | 127 B MAC (~88 B UDP payload) | 6 fragments | 7 fragments | 14 fragments | 55 fragments |
| **Wi-Fi Aware / Wi-Fi 6E** | 1,500 B MTU / 2,304 B MSDU | **1 frame** | **1 frame** | **1 frame** | 4 frames |

**Explicit Architectural & Honest Boundary Findings:**
- **Physical UWB radio hardware boundary:** Live `mesh-iroh` enforces a 2-step timed nonce-echo bound on `DAEMON_WITNESS_ALPN`, while physical sub-nanosecond UWB ToF hardware remains isolated behind `RangingSensor`. Software QUIC RTT (`~5 ms`) filters coarse WAN/proxy latency only and cannot substitute for physical `20 ns` (`3 m`) UWB hardware ranging.
- **Offline partition & guardian-veto boundaries:** Under total isolation (`ByzantineRootHolder_IsolatedPartition`), offline gossip cannot outrun zero-encounter disconnects (`167.0 h` exposure, `12.95%` containment at `168 h`); under `ByzantineRootHolder_GuardianRace_NoSuccessor` without a pre-committed successor key, an active Byzantine root holder vetoes guardian recovery before `72` epochs elapse (`0.00%` containment / `0.00%` heal across `0..72 h` partitions, recovering only when isolated `168 h > 72 h`). This motivates mandatory BLAKE3 successor commitments for `0`-epoch fast-path recovery (`96.89%–100.00%` containment).
- **Insider-vs-external gossip metadata boundary:** Exact **256 B** `BlindedGossipEnvelope` frames hide cleartext DIDs, sequence numbers, delta types, and revocation/veto targets from passive external observers and verify MAC before acquiring any internal lock; enrolled insiders holding `mesh_gossip_key` (or the 1-key rotation overlap ring) can decrypt deltas, and link-layer timing / mDNS announcements remain outside the envelope's confidentiality boundary (see [`RESULTS.md`](RESULTS.md) §6.1).

### 10-Seed Fault Matrix Highlights (`seeds=42..52`, 30-Day Virtual Horizon, 8 Scenarios × 5 Stacks)

Comparison of **`CandidateLocalMesh`** against three baselines (`CloudOAuthA2A`, `SpiffeMtls`, `LocalFabricFido`) and the **`SpiffeMtlsCedar`** controlled Cedar ablation (`mean ± 95% CI`; raw 40-row data in [`results/fault_matrix.csv`](results/fault_matrix.csv)):

| Fault Scenario | `CloudOAuthA2A` | `SpiffeMtls` | `SpiffeMtlsCedar` *(Ablation)* | `LocalFabricFido` | **`CandidateLocalMesh`** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`WanOutage24h`** *(Availability)* | 0.28% *(5m TTL)* | 3.07% *(1h SVID)* | 3.07% *(1h SVID)* | 100.00% | **100.00%** *(0 incidents)* |
| **`RangingErrorSweep`** *(Native FAR)* | 1.0000 / 0.00% | 1.0000 / 0.00% | 1.0000 / 0.00% | 0.0429 / 95.71% | **0.0000 / 100.00%** *(analyt. `3.0 × 10⁻⁸`)* |
| **`CompromisedNodeIsolation`** *(Contain / Quar.)* | 80.86% / 13,800 s | 85.69% / 13,800 s | 100.00% / 13,800 s | 97.84% / 13,800 s | **100.00% / 360.0 s** *(38.3× faster)* |
| **`SyntheticHistoryCompression`** *(Contain)* | 0.00% | 0.00% | 0.00% | 0.00% | **100.00%** *(Zero-Accept, Thm. 6)* |
| **`OutOfBoundsIntent`** *(Policy Guard)* | 40.40% | 35.80% | **100.00%** *(0 breaches)* | 43.60% | **100.00%** *(0 breaches)* |
| **`DeviceLossRevocation`** *(Contain / Half-Life)* | 76.24% / 86,400 s | 76.24% / 86,400 s | 76.24% / 86,400 s | 81.98% / 86,400 s | **94.46% / 255.0 ± 62.8 s** *(106× smaller 24h exp.)* |
| **`TransitDelayAndCorrelation`** *(Contain)* | 0.00% | 0.00% | 0.00% | 96.19% *(FAR `0.0381`)* | **100.00%** *(0 incidents; 100% reject `Δt ≥ 50 ns`)* |
| **`RootCompromiseRecovery`** *(Avail / Contain)* | 17.95% / 100.00% | 21.37% / 17.95% | 21.37% / 17.95% | 100.00% / 73.93% | **100.00% / 99.15%** *(`900 s` half-life, 10 lag inc.)* |
| **Total Logged Incidents (10 Seeds)** | 2,319 | 1,968 | 1,868 | 301 | **40** *(-97.9% vs. `SpiffeMtlsCedar`)* |

### Deterministic Telemetry Charts

Generated directly by `sim-eval --plots` via pure-Rust `plotters` SVG output (zero Python runtime dependency):

![Root Rotation Exposure Window & Owner Containment across Recovery Regimes](results/charts/root_recovery.svg)

![Transit-Delay Distance-Bounding Acceptance & Correlated Multipath 2-of-3 Quorum FAR](results/charts/transit_and_correlation.svg)

![Ranging ROC: FAR vs. NLOS FRR across Baseline HRP, Time-Hopped DS-TWR, and 2-of-3 Witness Quorum](results/charts/ranging_roc.svg)

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

See **[`RESULTS.md`](RESULTS.md)** for the complete 40-row fault matrix, 35-row root-recovery sweep (incl. losing rows), Lean golfing delta table, excess-RTT and correlated-multipath tables, stratified `p_far` quorum table, NLOS attenuation table, dense vs. sparse revocation Pareto slices, incident breakdown, and academic calibration references.

---

## Repository Layout

```text
daemon-mesh-verify/
├── LICENSE                          # CC0 1.0 Universal (CC0-1.0)
├── README.md                        # Project overview, verification summary, and quickstart
├── RESULTS.md                       # Full 10-seed benchmark report, Lean delta, PHY framing & 5 SVG charts
├── .github/workflows/ci.yml         # 3-OS CI matrix (Ubuntu, macOS, Windows) + cvc5 1.3.1 + Miri
├── lean/
│   ├── lean-toolchain               # Pinned leanprover/lean4:v4.36.0
│   ├── lakefile.toml                # Zero Mathlib (Init/Std only) + 11 strict Lean 4.36 linters
│   ├── DaemonSpec/
│   │   ├── Types.lean               # DID, Hash, Sig, Scope, Tier, 23-variant DenyReason, RootManifest/Recovery
│   │   ├── DolevYao.lean            # Symbolic signing oracle, zero-axiom xorBits 8, UnforgeabilityInvariant
│   │   ├── Capability.lean          # Attenuated delegation chains, cycle/depth/expiry guards
│   │   ├── CoPresenceDAG.lean       # Causal Merkle-DAG epoch headers, quorums, equivocation evidence
│   │   ├── PolicyKernel.lean        # Total fail-closed decision kernel (Permit | Deny DenyReason)
│   │   ├── StateMachine.lean        # NodeState, root-epoch state & CRDT merge ops, Step/StepStar
│   │   ├── Soundness.lean           # 10 locked constructive theorems (0 Classical.choice, 3/10 zero-axiom [])
│   │   └── ExportVectors.lean       # Deterministic 632-vector golden JSON generator (schemaVersion 3.0.0)
│   └── scripts/audit_axioms.lean    # Automated 10-theorem signature lock & constructive axiom verifier
├── crates/
│   ├── Cargo.toml                   # Rust 2024 workspace (cedar-policy 4.15.0, symcc 0.9.1, iroh 1.7.0)
│   ├── clippy.toml                  # Workspace-wide HashMap/HashSet ban for deterministic order
│   ├── sim-core/                    # 1:1 Lean mirror, Ed25519/BLAKE3, RootRecovery, UserPresence, Compact/DAG-CBOR
│   ├── sim-policy/                  # Raw-numeric 19-rule Cedar 4.15 evaluator, 10,752-case truth table, symcc/cvc5
│   ├── sim-channel/                 # Virtual-clock heap, 3D mobility, root-manifest gossip, correlated ranging
│   ├── sim-eval/                    # 5 stacks, 8 fault scenarios, 7-regime root sweep, Criterion, 5 pure-Rust SVGs
│   └── mesh-iroh/                   # Offline Iroh 1.7 QUIC, RootTrustLedger, timed echo, 256B blinded gossip
├── policies/
│   ├── daemon.cedarschema           # Cedar 4.15 typed entity & raw numeric + root-epoch evidence schema
│   └── daemon.cedar                 # 19 explicit permit/forbid rules enforcing numeric, presence & root-epoch bounds
├── vectors/
│   ├── vector_schema.json           # JSON contract shared by Lean and Rust (schemaVersion 3.0.0)
│   └── lean_golden_vectors.json     # 632 deterministic Lean-exported golden vectors
├── results/                         # 10-seed CSV telemetry (6 CSVs), JSONL traces, and 5 deterministic SVGs
└── scripts/
    ├── ci_gate.ps1                  # Native Windows PowerShell 5.1 verification gate (Gates 0-9)
    └── ci_gate.sh                   # POSIX / Ubuntu / macOS verification gate (Gates 0-9)
```

---

## Quickstart & Reproducibility

### Prerequisites
- **Lean 4:** [`elan`](https://github.com/leanprover/elan) (automatically selects `leanprover/lean4:v4.36.0` from [`lean/lean-toolchain`](lean/lean-toolchain)).
- **Rust:** Stable toolchain with `rustfmt` and `clippy` (Rust `edition = "2024"`).
- **Optional (Gate 4b):** Rust `nightly` with `miri` and `rust-src` components.
- **Optional (Gate 5b):** [`cvc5 1.3.1`](https://github.com/cvc5/cvc5/releases/tag/cvc5-1.3.1) on `PATH` (or via `$CVC5`) for live SMT verification via `cedar-policy-symcc`.

### 1. Run the Full Verification Suite (Gates 0–9)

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

Both scripts execute identical Gates 0–9: verified-core immutability check against working tree & `v0.0.5` tag (`Gate 0`), Lean 4 zero-warning build (`Gate 1`), forbidden-token scan and 10-theorem `audit_axioms.lean` (`Gate 2`), deterministic 632-vector `schemaVersion: "3.0.0"` export parity (`Gate 3`), `#![forbid(unsafe_code)]` + `clippy.toml` (`HashMap`/`HashSet` ban) + `fmt` + `clippy -D warnings` + workspace/proptest/10,752-case truth-table tests (`Gate 4a`), auto-detected Miri strict isolation with `-Zmiri-many-seeds=0..16` (`Gate 4b`), 632/632 Lean ↔ `sim-core` ↔ Cedar differential test + 18-flow real Ed25519/BLAKE3 crypto binding & root-recovery bridge (`Gate 5a`), `cedar-policy-symcc` compilation & auto-detected `cvc5` SMT proofs (`Gate 5b`), dual-run byte-identical replay across all 12 CSV/JSONL/SVG artifacts (`Gate 6`), Criterion smoke benches (`Gate 7`), cross-platform CI parity & scope-hygiene checks (`Gate 8`), and live offline Iroh 1.7 + encrypted `iroh-gossip` + LAN mDNS transport verification (`Gate 9`).

---

## Live Offline-First Transport Shell (`crates/mesh-iroh`)

`crates/mesh-iroh` wraps the verified `sim-core` kernel and 19-rule raw-numeric `sim-policy` Cedar 4.15 engine in a live, `#![forbid(unsafe_code)]`, strictly offline-first **Iroh 1.7** + **`iroh-gossip 0.101`** + **LAN mDNS (`iroh-mdns-address-lookup 0.6.1`)** QUIC transport shell:

- **Owner-root enrollment, successor commitment & recovery ledger (`enrollment.rs`, `root_recovery.rs`):** Every `DaemonNode` bootstraps from a cryptographically verified `VerifiedTrustManifest` carrying monotonic `root_epoch`, mandatory non-zero BLAKE3 `successor_commitment`, signed `GuardianEnrollment` (`Human` | `Device`), `guardian_threshold`, `recovery_delay_epochs` (default `72`), and `veto_cooldown_epochs` (default `24`). `RootTrustLedger` enforces instant `0`-epoch `RootSuccessorRotation` (with explicit carry-forward and immediate drop of omitted devices), mixed `Human`+`Device` `GuardianRecoveryProposal` (rejecting homogeneous subsets and freezing `Tier::High` with `Deny(RecoveryPending)` during the `72`-epoch window), active-root `apply_recovery_veto` (burning pending proposal + cooldown + `RootFaultEvidence`), same-epoch equivocation freeze (`Deny(RootEquivocation)`), rollback rejection (`Deny(RootEpochRollback)`), and split-brain partition healing (`heal_partition_with_transitions`).
- **Zero cloud relays & zero cloud DNS/Pkarr:** Every endpoint binds via `Endpoint::builder(presets::Minimal)` + `RelayMode::Disabled` + `AddrFilter::ip_only()`, with a clean `TransportAdapterHook` for future short-range link adapters (BLE 5.4 DLE / Wi-Fi Aware) using exclusively permissive dependencies.
- **Cryptographic channel binding & signed user presence:** Node `iroh::SecretKey` derives directly from the presenter's 32-byte Ed25519 signing seed; `DaemonAuthHandler` enforces `presenter_pubkey == conn.remote_id().as_bytes()` (`403` `channel-binding-mismatch` on failure), independently recomputes `compute_intent_challenge_cid` for `SignedUserPresenceAttestation` on `Tier::High`, and cryptographically binds old-root vs. active-root capability chains (`Tier::High` old-root → `Deny(StaleRootManifest)`, `Tier::Low`/`Medium` grandfathered until expiry).
- **Bounded binary framing (`DAEMON_AUTH_ALPN = b"/sneed-daemon/auth-cbor/1"`, `MAX_FRAME_BYTES = 2048`):**
  - `0x01` Warm `CompactCborBundle` without presence (**458 B** on wire, 452 B payload) or with signed `UserPresenceAttestation` (**574 B** on wire, 568 B payload)
  - `0x02` Cold self-contained `CapabilityBundle` with signed presence (**1,183 B** on wire, 1,177 B payload)
  - `0x03` `NeedCidResponse` + `0x05` blobs-only `HydrateBlobs` (**214 B** on wire, carrying ONLY missing CID blobs while the responder holds the initial `0x01` frame in memory)
  - `0x04` `PolicyReceiptFrame` carrying `CedarPolicyReceipt`, `DecisionKind`, and canonical 23-variant `DenyReason`
- **Zero-poisoning `CidCache` (`BTreeMap`, `MAX_CACHE_ENTRIES = 256`):** Incoming hydration blobs must match `blake3::hash(raw_blob) == requested_cid` prior to CBOR decode, are committed strictly after `sim-core` verification AND Cedar `Permit`, and are automatically evicted when any referenced key or root rotates.
- **2-step timed nonce-echo QUIC witness protocol (`DAEMON_WITNESS_ALPN = b"/sneed-daemon/witness-cbor/1"`):** Every witness enforces channel binding (`403` close on mismatch), runs a fresh 16-byte timed nonce-echo handshake (`0x10 WitnessChallenge` → `0x12 WitnessEchoChallenge` → `0x13 WitnessEchoResponse`) rejecting `rtt_ns > max_bound_rtt_ns` with `WitnessError::BoundTimeout`, queries `RangingSensor::measure_distance_cm`, and returns an Ed25519-signed `SignedWitnessReceipt` (`0x11`).
- **Metadata-minimized encrypted & padded CRDT gossip (`gossip.rs`) with bounded `GossipKeyRing` overlap:** Every `GossipDelta` (`RevocationNotice`, `FaultEvidenceNotice`, `KeyRotation`, `RootFaultEvidenceNotice`, `RecoveryVetoNotice`) is sealed into an exact **256 B** `BlindedGossipEnvelope` (`1 B version + 24 B nonce + 215 B padded ciphertext + 16 B keyed BLAKE3-MAC`). Constant-time MAC verification rejects wrong-key or tampered envelopes BEFORE acquiring any lock, and `GossipKeyRing` caps pre-rotation overlap at `MAX_GOSSIP_OVERLAP_KEYS = 1` over a bounded checkpoint-epoch window.

```bash
cd crates
# Loopback E2E suite (17 tests: cold/warm cache, 1-RTT hydration, tamper guard, channel binding,
# 256 B blinded gossip, device key rotation & equivocation, live 4-node QUIC witness & timed echo,
# signed user-presence guard, plus instant successor root rotation, mixed guardian quorum recovery,
# old-root veto burn + cooldown, root equivocation freeze + split-brain heal, and GossipKeyRing overlap)
cargo test -p mesh-iroh --test loopback_e2e -- --nocapture

# Live LAN mDNS zero-IP discovery test (passes ONLY 32-byte EndpointId; set SIM_REQUIRE_MDNS=1 on LAN hosts)
SIM_REQUIRE_MDNS=1 cargo test -p mesh-iroh --test lan_mdns -- --nocapture
```

### 2. Miri Strict-Isolation + Multi-Seed Determinism Check

```bash
cd crates
rustup toolchain install nightly --component miri,rust-src
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p sim-core --lib
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p sim-channel --lib
```

### 3. Optional `cvc5 1.3.1` / `cedar-policy-symcc` SMT Policy Verification

**Ubuntu / Linux & macOS:**
```bash
cd crates
CVC5="$(command -v cvc5)" SIM_POLICY_REQUIRE_CVC5=1 cargo test -p sim-policy --features symcc --test symcc_invariants -- --nocapture
```

**Windows (PowerShell):**
```powershell
cd crates
$env:CVC5 = (Get-Command cvc5).Source
$env:SIM_POLICY_REQUIRE_CVC5 = "1"
cargo test -p sim-policy --features symcc --test symcc_invariants -- --nocapture
```

### 4. Custom `sim-eval` Sweeps & Microbenchmarks

```bash
cd crates

# Fast single-seed deterministic replay with all 5 SVG charts
cargo run --release -p sim-eval -- --seed 42 --plots --out ../results

# 10-seed statistical sweep (seeds 42..52, mean ± 95% CI) with all 6 CSVs & 5 SVG charts
cargo run --release -p sim-eval -- --seed 42 --seeds 10 --plots --out ../results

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
1. **`verify-matrix` (`ubuntu-latest`, `macos-latest`, `windows-latest`):** Installs `leanprover/lean4:v4.36.0`, Rust stable, and `cvc5` (`cvc5 1.3.1` static releases on Ubuntu and Windows + Homebrew `cvc5` on macOS, exporting `CVC5` into `$GITHUB_ENV`), then executes `scripts/ci_gate.sh` or `scripts/ci_gate.ps1`.
2. **`miri-strict-isolation` (`ubuntu-latest`):** Installs Rust `nightly` with `miri` and `rust-src` and verifies `sim-core --lib` and `sim-channel --lib` under strict isolation with `MIRIFLAGS="-Zmiri-many-seeds=0..16"`.

---

## Scope Discipline

All specifications, proofs, simulator models, policies, transport tests, and telemetry strictly use distributed-systems, formal-verification, and stochastic-channel-reliability abstractions (`ByzantineFault`, `Equivocation`, `StochasticChannelError`, `RevocationConvergence`, `PartitionSchedule`, `CausalAnchoring`, `TransitDelayAndCorrelation`, `RootCompromiseRecovery`). No hardware radio drivers or external relay infrastructure are included.

---

## License

Dedicated to the public domain under **CC0 1.0 Universal (`CC0-1.0`)** (see [`LICENSE`](LICENSE) and [`crates/Cargo.toml`](crates/Cargo.toml)).
