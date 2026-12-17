# daemon-mesh-verify

**Formally verified, offline-first inter-daemon capability, user-presence & co-presence protocol (Lean 4.36 + Rust + Cedar 4.15 + Iroh 1.7).**

`daemon-mesh-verify` is a monorepo pairing a zero-Mathlib **Lean 4.36** constructive formal kernel (**9** locked theorems, `0/9 Classical.choice`) with a deterministic, `#![forbid(unsafe_code)]` **Rust** discrete-event simulator, a shrunk-TCB **`cedar-policy 4.15.0`** authorization engine (`cvc5` SymCC SMT-verified), and a strictly offline-first **Iroh 1.7** + **`iroh-gossip`** + **LAN mDNS** QUIC transport shell for personal edge daemons (wearables, vehicle head units, home hubs).

It combines five tightly coupled primitives verified end-to-end by **570** differential golden vectors, **13** real Ed25519/BLAKE3 cryptographic binding bridge flows, live QUIC E2E tests, and 3-OS CI:
- **Typed local intent framing:** A2A v1.0 JSON-RPC 2.0 envelopes and `AgentCard` parameter schemas (cloud-optional).
- **Attenuated capability chains & signed user-presence attestation:** UCAN 1.0 delegation, invocation, and revocation semantics plus challenge-bound `SignedUserPresenceAttestation` (`Tier::High`) backed by Ed25519 signatures, domain-separated BLAKE3 CIDs, canonical RFC 8949 DAG-CBOR, and compact CID-referenced binary CBOR (`CompactCborBundle`: **452 B** warm without presence / **568 B** warm with signed presence).
- **Owner-root device enrollment ceremony (`RootTrustManifest`):** Explicit owner-signed `EnrollmentRecord`s separating *device co-presence* (`DeviceRole::ProximityWitness`) from *owner presence* (`DeviceRole::UserPresenceAuthenticator`), eliminating implicit static key registration and unverified presence booleans.
- **Causal co-presence Merkle DAG, timed witness echo & 256 B encrypted CRDT gossip:** Witness-countersigned epoch headers, 2-step timed nonce-echo distance-bounding on `DAEMON_WITNESS_ALPN`, equivocation `FaultEvidence`, and fixed-size **256 B** authenticated-encrypted `BlindedGossipEnvelope` anti-entropy over intermittent peer encounters.
- **Shrunk-TCB deterministic Cedar 4.15 policy evaluation:** **14** strictly validated rules (3 `permit` + 11 pairwise-disjoint `forbid`) enforcing raw numeric bounds (depth, expiry, quorum, distance, witness age, and overflow-guarded user-presence freshness) directly inside Cedar with **19** canonical `DenyReason` codes, verified via a **10,752-case** Cartesian truth table and live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT proofs.

---

## Architecture

```mermaid
flowchart LR
    L["Lean 4.36 Formal Kernel (9 Constructive Theorems, 0 Mathlib)"] -->|"lake exe export_vectors"| V["570 Golden Vectors (schemaVersion 2.0.0)"]
    V -->|"Gate 5a: 570/570 Parity + 13-Flow Ed25519/BLAKE3 Bridge"| C["Rust sim-core (Ed25519, BLAKE3, UserPresence, Compact/DAG-CBOR)"]
    C -->|"Raw Numeric Evidence"| P["sim-policy (14 Cedar 4.15 Rules + symcc/cvc5 1.3.1)"]
    C -->|"Verified Kernel"| M["mesh-iroh (Offline Iroh 1.7 QUIC, RootTrustManifest, Timed Echo, 256B Blinded Gossip)"]
    P -->|"Structured PolicyReceipt"| M
    C -->|"CRDT Merge & Symbolic Kernel"| G["sim-channel (Virtual Clock, 3D Mobility, Correlated Ranging & Transit Bounds)"]
    P -->|"PolicyReceipt"| E["sim-eval (5 Protocol Stacks x 7 Fault Scenarios)"]
    G -->|"Encounters & Stochastic Ranging"| E
    E -->|"Gate 6: 10/10 Byte-Identical Replay"| R["results/ 5 CSVs, JSONL Traces & 4 Pure-Rust SVG Charts"]
```

---

## Verification & Hardening Highlights (`v0.0.4`)

| Pillar | Verified Outcome |
| :--- | :--- |
| **Lean 4.36 Formal Kernel (`lean/`)** | **9 / 9** locked constructive theorems in [`DaemonSpec/Soundness.lean`](lean/DaemonSpec/Soundness.lean) (**0 / 9 `Classical.choice`**, 1/9 zero-axiom `[]`, 7/9 `[propext]`, 1/9 `[propext, Quot.sound]`), **1,535 LOC** core spec, zero Mathlib (`Init`/`Std` only), zero `sorry`/`admit`/`native_decide`/`unsafe`, **0 warnings** across 11 strict Lean 4.36 linters (**21.15 s** clean build). Hashing is treated abstractly via `UnforgeabilityInvariant`, while `sim-core` binds wire payloads with BLAKE3 + Ed25519. |
| **Shrunk Cedar TCB & SMT Verification (Gate 5b)** | **14** schema-validated rules in [`policies/daemon.cedar`](policies/daemon.cedar) (3 `permit` + 11 pairwise-disjoint `forbid`) directly enforcing raw numeric inequalities (chain depth, validity window, witness quorum/distance/freshness, and overflow-guarded user-presence freshness), verified by a **10,752-case** Cartesian truth table (100% parity) and live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT proofs across Ubuntu, macOS, and Windows CI (`SIM_POLICY_REQUIRE_CVC5=1`). |
| **Differential & Crypto Bridge Parity (Gate 5a)** | **570 / 570** Lean golden vectors (`101` `Permit`, `469` `Deny`, **19 / 19** `DenyReason`s, `SHA-256: 6700D7...B394`) verify the symbolic kernel + raw-numeric Cedar authorizer, **plus 13 / 13** real Ed25519 + BLAKE3 `CapabilityBundle` / `CompactCborBundle` bridge flows (incl. valid, missing, stale, tampered, and unenrolled `SignedUserPresenceAttestation`) at 100% parity. |
| **Memory Safety & Multi-Seed Determinism (Gate 4a/4b)** | `#![forbid(unsafe_code)]` on all 5 crates + workspace `crates/clippy.toml` banning `HashMap`/`HashSet` (narrow `#[allow]` only at Cedar `Entity::new` FFI); Miri strict isolation **plus `-Zmiri-many-seeds=0..16`** PASS on `sim-core --lib` (4/4 × 16) and `sim-channel --lib` (7/7 × 16) verifying pinned byte-identical digests across 16 entropy seeds. |
| **Byte-Identical Replay (Gate 6)** | Repeated `--release --seed 42 --plots` runs produce **10 / 10** byte-identical CSV, JSONL, and SVG artifacts (including `transit_and_correlation.csv` and `charts/transit_and_correlation.svg`). |
| **Live Offline Transport (`mesh-iroh`, Gate 9)** | **24 / 24** live tests (`11/11` unit, `12/12` `loopback_e2e`, `1/1` live `lan_mdns`), zero cloud relays (`presets::Minimal` + `RelayMode::Disabled`), zero AGPL dependencies, verified `RootTrustManifest` enrollment, 2-step timed nonce-echo distance-bounding, and exact **256 B** encrypted padded `BlindedGossipEnvelope`. |

### Verified Theorems (`DaemonSpec.Soundness`)

All 9 theorem types are statically locked and axiom-audited by [`lean/scripts/audit_axioms.lean`](lean/scripts/audit_axioms.lean):

| # | Theorem | Property Proven | Verified Axioms |
| :---: | :--- | :--- | :--- |
| 1 | `attenuation_monotonic` | Every delegation link in a valid chain satisfies scope subset containment and monotonic `notBefore` / `expiry` bounds relative to the root | `[propext, Quot.sound]` |
| 2 | `revocation_irreversible` | Once a CID or issuer DID is revoked, any state reachable via finite `StepStar` transitions denies requests referencing it | `[propext]` |
| 3 | `quorum_co_presence_required` | Any permitted `Tier.High` intent requires a valid causal anchor and at least `quorumK ≥ 1` distinct, trusted, non-revoked, non-equivocating witnesses within range and freshness bounds | `[propext]` |
| 4 | `equivocation_detectable` | Observing two validly signed `EpochHeader`s for `(author, seq)` with distinct `rootHash` deterministically emits `FaultEvidence` and quarantines `author` | `[propext]` |
| 5 | `byzantine_quorum_isolation` | Under the symbolic Dolev-Yao `UnforgeabilityInvariant` with fewer than `quorumK` Byzantine trusted witnesses and no honest witness receipt in `honestLog`, no synthesized bundle can obtain `Decision.Permit` for `Tier.High` | `[propext]` |
| 6 | `causal_anchoring_required` | Every accepted epoch checkpoint at depth `> 0` has non-empty known parents and at least one trusted non-equivocating peer witness counter-signature (`w ≠ author`) | `[propext]` |
| 7 | `revocation_crdt_semilattice` | `mergeState` over `(revokedCids, revokedDids, equivocators)` is commutative, associative, and idempotent up to canonical set equivalence | `[]` *(zero axioms)* |
| 8 | `decision_soundness_and_fail_closed` | `admit` is total, decidable, and fail-closed, returning the exact canonical `DenyReason` for malformed, cyclic, over-depth, zero-quorum, or invalid-signature inputs | `[propext]` |
| 9 | `user_presence_attested` *(new)* | Any permitted `Tier.High` intent requires a fresh, challenge-bound, user-verified `UserPresenceAttestation` signed by an enrolled, non-revoked, non-equivocating `trustedAuthenticators` device; under `UnforgeabilityInvariant` without an honest authenticator signature, no synthesized attestation can obtain `Permit` | `[propext]` |

---

## Headline Performance & 10-Seed Simulation Summary

Full benchmark tables, transit-delay & correlated-quorum sweeps, confidence intervals, incident breakdowns, and explicit scope boundaries are published in **[`RESULTS.md`](RESULTS.md)**.

### Admission Latency & Wire Profiles (`cargo bench -p sim-eval`)

End-to-end admission measures A2A JSON-RPC 2.0 parse, `AgentCard`/`ParamSchema` validation, RFC 8949 DAG-CBOR decode, real BLAKE3 CID + `ed25519-dalek` signature verification (delegation chain, `2` proximity witnesses, and signed `UserPresenceAttestation`), `sim-core` causal/quorum/attenuation checks, and raw-numeric `cedar-policy 4.15.0` evaluation:

| Delegation Depth | Host-CPU Criterion Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 | Compact CBOR (No Pres.) | Compact CBOR (+ Pres.) | Cold DAG-CBOR (+ Pres.) | Full A2A JSON-RPC |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | **423.84 µs** `[414.79, 434.51] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **478 B** | **936 B** | 3,935 B |
| **2** | *(interpolated ~498 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** *(`< 480 B`)* | **568 B** *(`< 600 B`)* | **1,177 B** *(`< 1,200 B`)* | 4,819 B |
| **3** | **571.29 µs** `[552.64, 592.02] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **658 B** | 1,418 B | 5,699 B |
| **5** | **706.85 µs** `[692.93, 722.64] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | **838 B** | 1,900 B | 7,420 B |
| **10** | **1,021.8 µs** `[975.73, 1,076.9] µs` | `1,788.27` / `2,053.04` / **2,171.36 µs** *(`< 3.0 ms`)* | **1,172 B** | **1,288 B** | 3,105 B | 11,790 B |
| **20** | **1,646.1 µs** `[1,592.6, 1,710.8] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | **2,188 B** | 5,515 B | 20,486 B |

### Link-Layer PHY Framing & Fragmentation (Depth-2 + 2 Witnesses)

| Radio / PHY Profile | Max Link Frame / PDU | Warm CBOR No-Pres (`452 B`) | Warm CBOR +Pres (`568 B`) | Cold DAG-CBOR +Pres (`1,177 B`) | Full A2A JSON-RPC (`4,819 B`) |
| :--- | ---: | :---: | :---: | :---: | :---: |
| **IEEE 802.15.4z BPRF** | 128 B PSDU (~102 B payload) | 5 frames | 6 frames | 12 frames | 48 frames |
| **IEEE 802.15.4z HPRF** | 4,096 B PSDU | **1 frame** | **1 frame** | **1 frame** | 2 frames |
| **BLE 5.4 DLE** | 251 B LL PDU (~244 B payload) | **2 PDUs** | **3 PDUs** | 5 PDUs | 20 PDUs |
| **Thread / 6LoWPAN** | 127 B MAC (~88 B UDP payload) | 6 fragments | 7 fragments | 14 fragments | 55 fragments |
| **Wi-Fi Aware / Wi-Fi 6E** | 1,500 B MTU / 2,304 B MSDU | **1 frame** | **1 frame** | **1 frame** | 4 frames |

**Explicit Architectural & Privacy Boundaries:**
- **Physical UWB radio hardware boundary:** Live `mesh-iroh` enforces a 2-step timed nonce-echo bound on `DAEMON_WITNESS_ALPN`, while physical sub-nanosecond UWB ToF hardware remains isolated behind `RangingSensor`. As `results/transit_and_correlation.csv` shows, software QUIC RTT (`~5 ms`) filters coarse WAN/proxy latency only and cannot substitute for physical `20 ns` (`3 m`) UWB hardware ranging.
- **Capability-TTL partition bound:** Under a hard zero-encounter partition, offline revocation convergence cannot outrun peer encounters; residual exposure is bounded by capability TTL (`26,130 ± 239 s` half-life under sparse 24h encounters vs. `255 ± 63 s` under dense encounters).
- **Insider-vs-external gossip metadata boundary:** Exact **256 B** `BlindedGossipEnvelope` frames hide cleartext DIDs, sequence numbers, delta types, and revocation targets from passive external observers and verify MAC before acquiring any internal lock; enrolled mesh insiders holding `mesh_gossip_key` can decrypt deltas, and link-layer timing / mDNS presence traffic analysis remains outside the envelope's confidentiality boundary (see [`RESULTS.md`](RESULTS.md) §6.1).

### 10-Seed Fault Matrix Highlights (`seeds=42..52`, 30-Day Virtual Horizon, 7 Scenarios × 5 Stacks)

Comparison of **`CandidateLocalMesh`** against three baselines (`CloudOAuthA2A`, `SpiffeMtls`, `LocalFabricFido`) and the **`SpiffeMtlsCedar`** controlled Cedar ablation (`mean ± 95% CI`; raw 35-row data in [`results/fault_matrix.csv`](results/fault_matrix.csv)):

| Fault Scenario | `CloudOAuthA2A` | `SpiffeMtls` | `SpiffeMtlsCedar` *(Ablation)* | `LocalFabricFido` | **`CandidateLocalMesh`** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`WanOutage24h`** *(Availability)* | 0.28% *(5m TTL)* | 3.07% *(1h SVID)* | 3.07% *(1h SVID)* | 100.00% | **100.00%** *(0 incidents)* |
| **`RangingErrorSweep`** *(Native FAR)* | 1.0000 / 0.00% | 1.0000 / 0.00% | 1.0000 / 0.00% | 0.0429 / 95.71% | **0.0000 / 100.00%** *(analyt. `3.0 × 10⁻⁸`)* |
| **`CompromisedNodeIsolation`** *(Contain / Quar.)* | 80.86% / 13,800 s | 85.69% / 13,800 s | 100.00% / 13,800 s | 97.84% / 13,800 s | **100.00% / 360.0 s** *(38.3× faster)* |
| **`SyntheticHistoryCompression`** *(Contain)* | 0.00% | 0.00% | 0.00% | 0.00% | **100.00%** *(Zero-Accept, Thm. 6)* |
| **`OutOfBoundsIntent`** *(Policy Guard)* | 40.40% | 35.80% | **100.00%** *(0 breaches)* | 43.60% | **100.00%** *(0 breaches)* |
| **`DeviceLossRevocation`** *(Contain / Half-Life)* | 76.24% / 86,400 s | 76.24% / 86,400 s | 76.24% / 86,400 s | 81.98% / 86,400 s | **94.46% / 255.0 ± 62.8 s** *(106× smaller 24h exp.)* |
| **`TransitDelayAndCorrelation`** *(Contain)* | 0.00% | 0.00% | 0.00% | 96.19% *(FAR `0.0381`)* | **100.00%** *(0 incidents; 100% reject `Δt ≥ 50 ns`)* |
| **Total Logged Incidents (10 Seeds)** | 2,319 | 1,918 | 1,818 | 251 | **30** *(-98.3% vs. `SpiffeMtlsCedar`)* |

### Deterministic Telemetry Charts

Generated directly by `sim-eval --plots` via pure-Rust `plotters` SVG output (zero Python runtime dependency):

![Transit-Delay Distance-Bounding Acceptance & Correlated Multipath 2-of-3 Quorum FAR](results/charts/transit_and_correlation.svg)

![Ranging ROC: FAR vs. NLOS FRR across Baseline HRP, Time-Hopped DS-TWR, and 2-of-3 Witness Quorum](results/charts/ranging_roc.svg)

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

See **[`RESULTS.md`](RESULTS.md)** for the complete 35-row fault matrix, excess-RTT and correlated-multipath tables, stratified `p_far` quorum table, NLOS attenuation table, dense vs. sparse revocation Pareto slices, incident breakdown, and academic calibration references.

---

## Repository Layout

```text
daemon-mesh-verify/
├── LICENSE                          # CC0 1.0 Universal (CC0-1.0)
├── README.md                        # Project overview, verification summary, and quickstart
├── RESULTS.md                       # Full 10-seed benchmark report, PHY framing, and SVG charts
├── .github/workflows/ci.yml         # 3-OS CI matrix (Ubuntu, macOS, Windows) + cvc5 1.3.1 + Miri
├── lean/
│   ├── lean-toolchain               # Pinned leanprover/lean4:v4.36.0
│   ├── lakefile.toml                # Zero Mathlib (Init/Std only) + 11 strict Lean 4.36 linters
│   ├── DaemonSpec/
│   │   ├── Types.lean               # DID, Hash, Sig, Scope, Tier, 19-variant DenyReason, UserPresenceAttestation
│   │   ├── DolevYao.lean            # Symbolic signing oracle, HonestLog, UnforgeabilityInvariant
│   │   ├── Capability.lean          # Attenuated delegation chains, cycle/depth/expiry guards
│   │   ├── CoPresenceDAG.lean       # Causal Merkle-DAG epoch headers, quorums, equivocation evidence
│   │   ├── PolicyKernel.lean        # Total fail-closed decision kernel (Permit | Deny DenyReason)
│   │   ├── StateMachine.lean        # NodeState, CRDT merge ops, deterministic Step/StepStar
│   │   ├── Soundness.lean           # 9 locked constructive theorems (0 Classical.choice, 0 sorry)
│   │   └── ExportVectors.lean       # Deterministic 570-vector golden JSON generator (schemaVersion 2.0.0)
│   └── scripts/audit_axioms.lean    # Automated 9-theorem signature lock & axiom allowlist verifier
├── crates/
│   ├── Cargo.toml                   # Rust 2024 workspace (cedar-policy 4.15.0, symcc 0.9.1, iroh 1.7.0)
│   ├── clippy.toml                  # Workspace-wide HashMap/HashSet ban for deterministic order
│   ├── sim-core/                    # 1:1 Lean mirror, Ed25519/BLAKE3, SignedUserPresence, Compact/DAG-CBOR, A2A
│   ├── sim-policy/                  # Raw-numeric Cedar 4.15 evaluator, 10,752-case truth table, symcc/cvc5
│   ├── sim-channel/                 # Virtual-clock heap, 3D mobility, correlated ranging & transit bounds, gossip
│   ├── sim-eval/                    # 5 stacks, 7 fault scenarios, JSONL traces, Criterion, 4 pure-Rust SVGs
│   └── mesh-iroh/                   # Offline Iroh 1.7 QUIC, RootTrustManifest, timed witness echo, 256B blinded gossip
├── policies/
│   ├── daemon.cedarschema           # Cedar 4.15 typed entity & raw numeric evidence schema
│   └── daemon.cedar                 # 14 explicit permit/forbid rules enforcing raw numeric & presence bounds
├── vectors/
│   ├── vector_schema.json           # JSON contract shared by Lean and Rust (schemaVersion 2.0.0)
│   └── lean_golden_vectors.json     # 570 deterministic Lean-exported golden vectors
├── results/                         # 10-seed CSV telemetry (5 CSVs), JSONL traces, and 4 deterministic SVGs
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

Both scripts execute identical Gates 0–9: verified-core immutability check against working tree & `v0.0.4` tag (`Gate 0`), Lean 4 zero-warning build (`Gate 1`), forbidden-token scan and 9-theorem `audit_axioms.lean` (`Gate 2`), deterministic 570-vector `schemaVersion: "2.0.0"` export parity (`Gate 3`), `#![forbid(unsafe_code)]` + `clippy.toml` (`HashMap`/`HashSet` ban) + `fmt` + `clippy -D warnings` + workspace/proptest/10,752-case truth-table tests (`Gate 4a`), auto-detected Miri strict isolation with `-Zmiri-many-seeds=0..16` (`Gate 4b`), 570/570 Lean ↔ `sim-core` ↔ Cedar differential test + 13-flow real Ed25519/BLAKE3 crypto binding bridge (`Gate 5a`), `cedar-policy-symcc` compilation & auto-detected `cvc5` SMT proofs (`Gate 5b`), dual-run byte-identical replay across all 10 CSV/JSONL/SVG artifacts (`Gate 6`), Criterion smoke benches (`Gate 7`), cross-platform CI parity & scope-hygiene checks (`Gate 8`), and live offline Iroh 1.7 + encrypted `iroh-gossip` + LAN mDNS transport verification (`Gate 9`).

---

## Live Offline-First Transport Shell (`crates/mesh-iroh`)

`crates/mesh-iroh` wraps the verified `sim-core` kernel and raw-numeric `sim-policy` Cedar 4.15 engine in a live, `#![forbid(unsafe_code)]`, strictly offline-first **Iroh 1.7** + **`iroh-gossip 0.101`** + **LAN mDNS (`iroh-mdns-address-lookup 0.6.1`)** QUIC transport shell:

- **Owner-root enrollment ceremony (`enrollment.rs`):** Every `DaemonNode` bootstraps its `KeyRegistry`, `trusted_witnesses`, `trusted_authenticators`, `root_did`, gossip `TopicId`, and symmetric 32-byte `mesh_gossip_key` exclusively from a cryptographically verified `VerifiedTrustManifest` (`RootTrustManifest::verify()`). Each `EnrollmentRecord` (`DOMAIN_ENROLLMENT = b"daemon-mesh/enrollment/v1"`) assigns explicit `DeviceRole`s (`Actuator`, `Presenter`, `ProximityWitness`, `UserPresenceAuthenticator`), separating device co-presence witnesses from hardware user-presence authenticators.
- **Zero cloud relays & zero cloud DNS/Pkarr:** Every endpoint binds via `Endpoint::builder(presets::Minimal)` + `RelayMode::Disabled` + `AddrFilter::ip_only()`, with a clean `TransportAdapterHook` for future short-range link adapters (BLE 5.4 DLE / Wi-Fi Aware) using exclusively permissive dependencies.
- **Cryptographic channel binding & signed user presence:** Node `iroh::SecretKey` derives directly from the presenter's 32-byte Ed25519 signing seed; `DaemonAuthHandler` enforces `presenter_pubkey == conn.remote_id().as_bytes()` (`403` `channel-binding-mismatch` on failure) and independently recomputes `compute_intent_challenge_cid` (`b"daemon-mesh/intent-challenge/v1"`) to verify `SignedUserPresenceAttestation` on `Tier::High`.
- **Bounded binary framing (`DAEMON_AUTH_ALPN = b"/sneed-daemon/auth-cbor/1"`, `MAX_FRAME_BYTES = 2048`):**
  - `0x01` Warm `CompactCborBundle` without presence (**458 B** on wire, 452 B payload) or with signed `UserPresenceAttestation` (**574 B** on wire, 568 B payload)
  - `0x02` Cold self-contained `CapabilityBundle` with signed presence (**1,183 B** on wire, 1,177 B payload)
  - `0x03` `NeedCidResponse` + `0x05` blobs-only `HydrateBlobs` (**214 B** on wire, carrying ONLY missing CID blobs while the responder holds the initial `0x01` frame in memory)
  - `0x04` `PolicyReceiptFrame` carrying `CedarPolicyReceipt`, `DecisionKind`, and canonical 19-variant `DenyReason`
- **Zero-poisoning `CidCache` (`BTreeMap`, `MAX_CACHE_ENTRIES = 256`):** Incoming hydration blobs must match `blake3::hash(raw_blob) == requested_cid` prior to CBOR decode, are committed strictly after `sim-core` verification AND Cedar `Permit`, and are automatically evicted when any referenced key rotates.
- **Authenticated offline key rotation (`rotation.rs` + `iroh-gossip`):** `KeyRotationRecord` (`b"daemon-mesh/key-rotation/v1"`) supports monotonic retiring-key rotation (`seq == current_seq + 1`), trusted root recovery (`seq > current_seq`), strict rejection of unknown/revoked/quarantined DIDs, automatic `CidCache` eviction of retired keys, and deterministic equivocation quarantine into `NodeState.equivocators` (matching Lean Theorem 4).
- **2-step timed nonce-echo QUIC witness protocol (`DAEMON_WITNESS_ALPN = b"/sneed-daemon/witness-cbor/1"`):** Every witness enforces channel binding (`403` close on mismatch), runs a fresh 16-byte timed nonce-echo handshake (`0x10 WitnessChallenge` → `0x12 WitnessEchoChallenge` → `0x13 WitnessEchoResponse`) rejecting `rtt_ns > max_bound_rtt_ns` with `WitnessError::BoundTimeout`, queries `RangingSensor::measure_distance_cm`, and returns an Ed25519-signed `SignedWitnessReceipt` (`0x11`).
- **Metadata-minimized encrypted & padded CRDT gossip (`gossip.rs`):** Every `GossipDelta` (`RevocationNotice`, `FaultEvidenceNotice`, `KeyRotation`) is sealed into an exact **256 B** `BlindedGossipEnvelope` (`1 B version + 24 B nonce + 215 B padded ciphertext + 16 B keyed BLAKE3-MAC` using `blake3::derive_key` + BLAKE3 XOF stream cipher under `mesh_gossip_key`). Constant-time MAC verification rejects wrong-key or tampered envelopes BEFORE acquiring any state, registry, ledger, or cache lock.

```bash
cd crates
# Loopback E2E suite (12 tests: cold/warm cache, 1-RTT blobs-only hydration, tamper guard, channel binding,
# encrypted padded gossip revocation/equivocation/wrong-key rejection, offline key rotation & equivocation quarantine,
# live 4-node QUIC witness collection, timed distance-bounding timeout rejection, signed user-presence Tier::High guard)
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

# Fast single-seed deterministic replay with SVG charts
cargo run --release -p sim-eval -- --seed 42 --plots --out ../results

# 10-seed statistical sweep (seeds 42..52, mean ± 95% CI) with all 4 SVG charts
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

All specifications, proofs, simulator models, policies, transport tests, and telemetry strictly use distributed-systems, formal-verification, and stochastic-channel-reliability abstractions (`ByzantineFault`, `Equivocation`, `StochasticChannelError`, `RevocationConvergence`, `PartitionSchedule`, `CausalAnchoring`, `TransitDelayAndCorrelation`). No hardware radio drivers or external relay infrastructure are included.

---

## License

Dedicated to the public domain under **CC0 1.0 Universal (`CC0-1.0`)** (see [`LICENSE`](LICENSE) and [`crates/Cargo.toml`](crates/Cargo.toml)).
