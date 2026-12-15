# daemon-mesh-verify

**Formally verified, offline-first inter-daemon capability & co-presence protocol (Lean 4.36 + Rust + Cedar 4.15).**

`daemon-mesh-verify` is a monorepo pairing a zero-Mathlib **Lean 4.36** symbolic Dolev-Yao formal kernel with a deterministic, `#![forbid(unsafe_code)]` **Rust** discrete-event simulator and `cedar-policy 4.15.0` authorization engine for personal edge daemons (wearables, vehicle head units, home hubs).

It combines four tightly coupled primitives verified end-to-end by differential golden vectors, a real Ed25519/BLAKE3 cryptographic binding bridge, and cross-platform CI:
- **Typed local intent framing:** A2A v1.0 JSON-RPC 2.0 envelopes and `AgentCard` parameter schemas (cloud-optional).
- **Attenuated capability chains:** UCAN 1.0 delegation, invocation, and revocation semantics backed by Ed25519 signatures, domain-separated BLAKE3 CIDs, canonical RFC 8949 DAG-CBOR, and a `< 480 B` CID-referenced binary CBOR profile (`CompactCborBundle`) fitting in `<= 2` BLE 5.4 DLE PDUs.
- **Causal co-presence Merkle DAG & CRDT gossip:** Witness-countersigned epoch headers, equivocation `FaultEvidence`, and opportunistic join-semilattice anti-entropy gossip over intermittent peer encounters.
- **Deterministic policy evaluation:** Validated `cedar-policy 4.15.0` schemas and rules emitting structured `PolicyReceipt` records with 16 canonical `DenyReason` codes, verified via an exhaustive 6,144-case Cartesian truth table and `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT proofs.

---

## Architecture

```mermaid
flowchart LR
    L["Lean 4.36 Formal Kernel (8 Theorems, 0 Mathlib)"] -->|"lake exe export_vectors"| V["523 Golden Vectors (lean_golden_vectors.json)"]
    V -->|"Gate 5a: 100% Parity + Ed25519/BLAKE3 Bridge"| C["Rust sim-core (Ed25519, BLAKE3, Compact/DAG-CBOR, A2A)"]
    C -->|"Verified Request Summary"| P["sim-policy (cedar-policy 4.15.0 + symcc/cvc5 1.3.1)"]
    C -->|"CRDT Merge & Symbolic Kernel"| G["sim-channel (Virtual Clock, 3D Mobility, CRDT Gossip)"]
    P -->|"Structured PolicyReceipt"| E["sim-eval (5 Protocol Stacks x 6 Fault Scenarios)"]
    G -->|"Encounters & Stochastic Ranging"| E
    E -->|"Byte-Identical Replay"| R["results/ CSVs, JSONL Traces & Pure-Rust SVG Charts"]
```

---

## Verification & Hardening Highlights

| Pillar | Verified Outcome |
| :--- | :--- |
| **Lean 4.36 Formal Kernel (`lean/`)** | **8 / 8** locked theorems in [`DaemonSpec/Soundness.lean`](lean/DaemonSpec/Soundness.lean), zero Mathlib (`Init`/`Std` only), zero `sorry`/`admit`/`native_decide`/`unsafe`, **0 warnings** across 11 strict Lean 4.36 linters. Hashing is treated abstractly via `UnforgeabilityInvariant` (never relying on FNV-1a collision resistance), while `sim-core` binds wire payloads with BLAKE3 + Ed25519. |
| **Proof Golfing Delta** | **0 / 8 `Classical.choice`** (100% constructive, down from 7/8), **1 / 8 zero-axiom (`[]`)**, **6 / 8 `[propext]`**, **-239 LOC (-17.0%)** across 6 proof/spec modules, **18.26 s** clean `lake clean && lake build` (**4.03× faster**) |
| **Differential & Crypto Bridge Parity (Gate 5a)** | **523 / 523** Lean golden vectors (77 `Permit`, 446 `Deny`, 16/16 `DenyReason`s, `SHA-256: 4DE88E...FA9F`) verify the symbolic kernel + Cedar authorizer, **plus 9 / 9** curated end-to-end real Ed25519 + BLAKE3 `CapabilityBundle` / `CompactCborBundle` bridge flows at 100% parity (full 523-vector cryptographic lifting is scoped as future work) |
| **Memory Safety & Multi-Seed Determinism (Gate 4a/4b)** | `#![forbid(unsafe_code)]` on all 5 crates + workspace `crates/clippy.toml` banning `HashMap`/`HashSet` (narrow `#[allow]` only at Cedar `Entity::new` FFI); Miri strict isolation (blocking host FS/clock/net syscalls) **plus `-Zmiri-many-seeds=0..16`** PASS on `sim-core --lib` (4/4 × 16) and `sim-channel --lib` (6/6 × 16) verifying pinned byte-identical digests across 16 entropy seeds |
| **Cedar Policy Verification (Gate 5b)** | Schema-validated [`policies/daemon.cedar`](policies/daemon.cedar), **6,144-case** exhaustive Cartesian truth table (100% kernel parity), and live `cedar-policy-symcc 0.9.1` (`cvc5`) SMT proofs (all 3 security invariants) enforced across Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1` |
| **Byte-Identical Replay (Gate 6)** | Repeated `--release --seed 42 --plots` runs produce **8 / 8** byte-identical CSV, JSONL, and SVG artifacts |

### Verified Theorems (`DaemonSpec.Soundness`)

All theorem types are statically locked and axiom-audited by [`lean/scripts/audit_axioms.lean`](lean/scripts/audit_axioms.lean):

| # | Theorem | Property Proven | Post-Golfing Axioms |
| :---: | :--- | :--- | :--- |
| 1 | `attenuation_monotonic` | Every delegation link in a valid chain satisfies scope subset containment and monotonic `notBefore` / `expiry` bounds relative to the root | `[propext, Quot.sound]` |
| 2 | `revocation_irreversible` | Once a CID or issuer DID is revoked, any state reachable via finite `StepStar` transitions denies requests referencing it | `[propext]` |
| 3 | `quorum_co_presence_required` | Any permitted `Tier.High` intent requires a valid causal anchor and at least `quorumK ≥ 1` distinct, trusted, non-revoked, non-equivocating witnesses within range and freshness bounds | `[propext]` |
| 4 | `equivocation_detectable` | Observing two validly signed `EpochHeader`s for `(author, seq)` with distinct `rootHash` deterministically emits `FaultEvidence` and quarantines `author` | `[propext]` |
| 5 | `byzantine_quorum_isolation` | Under the symbolic Dolev-Yao `UnforgeabilityInvariant` with fewer than `quorumK` Byzantine trusted witnesses and no honest witness receipt in `honestLog`, no synthesized bundle can obtain `Decision.Permit` for `Tier.High` | `[propext]` |
| 6 | `causal_anchoring_required` | Every accepted epoch checkpoint at depth `> 0` has non-empty known parents and at least one trusted non-equivocating peer witness counter-signature (`w ≠ author`) | `[propext]` |
| 7 | `revocation_crdt_semilattice` | `mergeState` over `(revokedCids, revokedDids, equivocators)` is commutative, associative, and idempotent up to canonical set equivalence | `[]` *(zero axioms)* |
| 8 | `decision_soundness_and_fail_closed` | `admit` is total, decidable, and fail-closed, returning the exact canonical `DenyReason` for malformed, cyclic, over-depth, zero-quorum, or invalid-signature inputs | `[propext]` |

---

## Headline Performance & 10-Seed Simulation Summary

Full benchmark tables, stratified ranging tables, confidence intervals, proof golfing deltas, and incident breakdowns are published in **[`RESULTS.md`](RESULTS.md)**.

### Admission Latency & Wire Profiles (`cargo bench -p sim-eval`)

End-to-end admission measures A2A JSON-RPC 2.0 parse, `AgentCard`/`ParamSchema` validation, RFC 8949 DAG-CBOR decode, real BLAKE3 CID + `ed25519-dalek` signature verification, `sim-core` causal/quorum/attenuation checks, and `cedar-policy 4.15.0` evaluation (`2` proximity witnesses):

| Delegation Depth | Host-CPU Criterion Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 | `CompactCborBundle` (CID-Ref) | Self-Contained DAG-CBOR | Full A2A JSON-RPC |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | **368.78 µs** `[353.05, 385.64] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **703 B** | 3,096 B |
| **2** | *(interpolated ~424 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** *(target `< 480 B`)* | **944 B** *(target `< 1,200 B`)* | 3,969 B |
| **3** | **478.65 µs** `[463.97, 494.99] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **1,185 B** | 4,856 B |
| **5** | **566.47 µs** `[560.37, 573.36] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | 1,667 B | 6,584 B |
| **10** | **922.83 µs** `[902.47, 944.63] µs` | `1,788.27` / `2,053.04` / **2,171.36 µs** *(target `< 3.0 ms`)* | **1,172 B** | 2,872 B | 10,950 B |
| **20** | **1,664.3 µs** `[1,636.8, 1,693.0] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | 5,282 B | 19,648 B |

### Link-Layer PHY Framing & Fragmentation (Depth-2 + 2 Witnesses)

| Radio / PHY Profile | Max Link Frame / PDU | `CompactCborBundle` (`452 B`) | Self-Contained DAG-CBOR (`944 B`) | Full A2A JSON-RPC (`3,969 B`) |
| :--- | ---: | :---: | :---: | :---: |
| **IEEE 802.15.4z BPRF** | 128 B PSDU (~102 B payload) | 5 frames | 10 frames | 39 frames |
| **IEEE 802.15.4z HPRF** | 4,096 B PSDU | **1 frame** | **1 frame** | **1 frame** |
| **BLE 5.4 DLE** | 251 B LL PDU (~244 B payload) | **2 PDUs** | 4 PDUs | 17 PDUs |
| **Thread / 6LoWPAN** | 127 B MAC (~88 B UDP payload) | 6 fragments | 11 fragments | 46 fragments |
| **Wi-Fi Aware / Wi-Fi 6E** | 1,500 B MTU / 2,304 B MSDU | **1 frame** | **1 frame** | 3 frames |

**Warm-Cache vs. Cold-Encounter Framing & PHY Plane Split:**
- **Warm-cache steady state vs. cold encounter:** The `452 B` `CompactCborBundle` (`2` BLE 5.4 DLE PDUs, zero key-fetch RTT) represents the **warm-cache steady state** after peers have exchanged `AgentCard`s. On a **cold encounter or post-key-rotation cache miss**, the initiator falls back either to the self-contained `944 B` RFC 8949 DAG-CBOR profile (`4` BLE 5.4 DLE PDUs) or to a 1-RTT CID hydration fetch before steady-state framing resumes.
- **Physical-layer plane split:** **IEEE 802.15.4z BPRF UWB (`128 B` PSDU ceiling)** is dedicated strictly to Time-of-Flight (ToF) ranging exchanges and compact witness challenge/receipt frames, while **BLE 5.4 DLE** or **Wi-Fi Aware** carries the `452 B` capability bundle. Full `3,969 B` A2A JSON-RPC envelopes remain strictly on **Wi-Fi Aware / Wi-Fi 6E**.

**Explicit v1 Scope Boundaries:** The `3.0 × 10⁻⁸` analytical 2-of-3 quorum FAR assumes i.i.d. per-witness ranging errors (shared physical-environment anomalies such as correlated multipath shadowing in a metallic enclosure or coherent wideband RF channel interference across watch + phone + glasses simultaneously are out of scope for the v1 stochastic channel model), and the real Ed25519 + BLAKE3 cryptographic binding bridge currently covers 9 curated end-to-end flows while all 523 Lean golden vectors verify the symbolic kernel + Cedar authorizer (see [`RESULTS.md`](RESULTS.md) §6.1).

### 10-Seed Fault Matrix Highlights (`seeds=42..52`, 30-Day Virtual Horizon)

Comparison of **`CandidateLocalMesh`** against three baselines (`CloudOAuthA2A`, `SpiffeMtls`, `LocalFabricFido`) and the **`SpiffeMtlsCedar`** controlled Cedar ablation (`mean ± 95% CI`; raw 30-row data in [`results/fault_matrix.csv`](results/fault_matrix.csv)):

| Fault Scenario | `CloudOAuthA2A` | `SpiffeMtls` | `SpiffeMtlsCedar` *(Ablation)* | `LocalFabricFido` | **`CandidateLocalMesh`** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`WanOutage24h`** *(Availability)* | 0.28% *(5m TTL)* | 3.07% *(1h SVID)* | 3.07% *(1h SVID)* | 100.00% | **100.00%** *(0 incidents)* |
| **`RangingErrorSweep`** *(Native FAR)* | 1.0000 / 0.00% | 1.0000 / 0.00% | 1.0000 / 0.00% | 0.0429 / 95.71% | **0.0000 / 100.00%** *(analyt. `3.0 × 10⁻⁸`)* |
| **`CompromisedNodeIsolation`** *(Contain / Quar.)* | 80.86% / 13,800 s | 85.69% / 13,800 s | 100.00% / 13,800 s | 97.84% / 13,800 s | **100.00% / 360.0 s** *(38.3× faster)* |
| **`SyntheticHistoryCompression`** *(Contain)* | 0.00% | 0.00% | 0.00% | 0.00% | **100.00%** *(Zero-Accept, Thm. 6)* |
| **`OutOfBoundsIntent`** *(Policy Guard)* | 40.40% | 35.80% | **100.00%** *(0 breaches)* | 43.60% | **100.00%** *(0 breaches)* |
| **`DeviceLossRevocation`** *(Contain / Half-Life)* | 76.24% / 86,400 s | 76.24% / 86,400 s | 76.24% / 86,400 s | 81.98% / 86,400 s | **94.46% / 255.0 ± 62.8 s** *(106× smaller 24h exp.)* |
| **Total Logged Incidents (10 Seeds)** | 2,269 | 1,868 | 1,768 | 205 | **30** *(-98.3% vs. `SpiffeMtlsCedar`)* |

### Deterministic Telemetry Charts

Generated directly by `sim-eval --plots` via pure-Rust `plotters` SVG output (zero Python runtime dependency):

![Ranging ROC: FAR vs. NLOS FRR across Baseline HRP, Time-Hopped DS-TWR, and 2-of-3 Witness Quorum](results/charts/ranging_roc.svg)

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

See **[`RESULTS.md`](RESULTS.md)** for the complete 30-row fault matrix, stratified `p_far` quorum table, NLOS attenuation table, dense vs. sparse revocation Pareto slices, proof golfing table, incident breakdown, and academic calibration references.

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
│   │   ├── Types.lean               # DID, Hash, Sig, Scope, Tier, 16-variant DenyReason, DAG types
│   │   ├── DolevYao.lean            # Symbolic signing oracle, HonestLog, UnforgeabilityInvariant
│   │   ├── Capability.lean          # Attenuated delegation chains, cycle/depth/expiry guards
│   │   ├── CoPresenceDAG.lean       # Causal Merkle-DAG epoch headers, quorums, equivocation evidence
│   │   ├── PolicyKernel.lean        # Total fail-closed decision kernel (Permit | Deny DenyReason)
│   │   ├── StateMachine.lean        # NodeState, CRDT merge ops, deterministic Step/StepStar
│   │   ├── Soundness.lean           # 8 locked soundness theorems (0 Classical.choice, 0 sorry)
│   │   └── ExportVectors.lean       # Deterministic 523-vector golden JSON generator
│   └── scripts/audit_axioms.lean    # Automated theorem signature lock & axiom allowlist verifier
├── crates/
│   ├── Cargo.toml                   # Rust 2024 workspace (cedar-policy 4.15.0, symcc 0.9.1, iroh 1.7.0)
│   ├── clippy.toml                  # Workspace-wide HashMap/HashSet ban for deterministic order
│   ├── sim-core/                    # 1:1 Lean mirror, Ed25519/BLAKE3, Compact/DAG-CBOR, A2A, proptest
│   ├── sim-policy/                  # Cedar 4.15 evaluator, 6,144-case truth table, feature-gated symcc
│   ├── sim-channel/                 # Virtual-clock heap, 3D mobility, UWB ranging, CRDT gossip
│   ├── sim-eval/                    # 5 stacks, 6 fault scenarios, JSONL traces, Criterion, SVG plots
│   └── mesh-iroh/                   # Live offline-first Iroh 1.7 + iroh-gossip + LAN mDNS transport shell
├── policies/
│   ├── daemon.cedarschema           # Cedar 4.15 typed entity & action schema
│   └── daemon.cedar                 # Explicit permit/forbid rules with quorum & equivocation guards
├── vectors/
│   ├── vector_schema.json           # JSON contract shared by Lean and Rust
│   └── lean_golden_vectors.json     # 523 deterministic Lean-exported golden vectors
├── results/                         # 10-seed CSV telemetry, JSONL traces, and deterministic SVGs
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

Both scripts execute identical Gates 0–9: frozen verified-core immutability check against `v0.0.1` (`Gate 0`), Lean 4 zero-warning build (`Gate 1`), forbidden-token scan and `audit_axioms.lean` (`Gate 2`), deterministic 523-vector export parity (`Gate 3`), `#![forbid(unsafe_code)]` + `clippy.toml` (`HashMap`/`HashSet` ban) + `fmt` + `clippy -D warnings` + workspace/proptest/truth-table tests (`Gate 4a`), auto-detected Miri strict isolation with `-Zmiri-many-seeds=0..16` (`Gate 4b`), 523/523 Lean ↔ `sim-core` ↔ Cedar differential test + 9-case real Ed25519/BLAKE3 crypto binding bridge (`Gate 5a`), `cedar-policy-symcc` compilation & auto-detected `cvc5` SMT proofs (`Gate 5b`), dual-run byte-identical replay (`Gate 6`), Criterion smoke benches (`Gate 7`), cross-platform CI parity & scope-hygiene checks (`Gate 8`), and live offline Iroh 1.7 + `iroh-gossip` + LAN mDNS transport verification (`Gate 9`).

---

## Live Offline-First Transport Shell (`crates/mesh-iroh`)

`crates/mesh-iroh` wraps the frozen, unmodified `sim-core` kernel and `sim-policy` Cedar 4.15 engine in a live, `#![forbid(unsafe_code)]`, strictly offline-first **Iroh 1.7** + **`iroh-gossip 0.101`** + **LAN mDNS (`iroh-mdns-address-lookup 0.6.1`)** QUIC transport shell:

- **Zero cloud relays & zero cloud DNS/Pkarr:** Every endpoint binds via `Endpoint::builder(presets::Minimal)` + `RelayMode::Disabled` + `AddrFilter::ip_only()`, with a clean `TransportAdapterHook` for future short-range link adapters (BLE 5.4 DLE / Wi-Fi Aware) using exclusively permissive dependencies.
- **Cryptographic channel binding:** Node `iroh::SecretKey` derives directly from the presenter's 32-byte Ed25519 signing seed; `DaemonAuthHandler` enforces `presenter_pubkey == conn.remote_id().as_bytes()`, failing closed with a rejection receipt and QUIC close `403` (`channel-binding-mismatch`).
- **Bounded binary framing (`DAEMON_AUTH_ALPN = b"/sneed-daemon/auth-cbor/1"`, `MAX_FRAME_BYTES = 2048`):**
  - `0x01` Warm `CompactCborBundle` (**458 B** on wire, 452 B payload; `<= 480 B` target)
  - `0x02` Cold self-contained `CapabilityBundle` (**950 B** on wire, 944 B payload; `<= 1,000 B` target)
  - `0x03` `NeedCidResponse` + `0x05` blobs-only `HydrateBlobs` (**214 B** on wire, carrying ONLY missing CID blobs while the responder retains the initial `0x01` frame in memory — saving ~458 B and eliminating mid-hydration bundle swaps by construction)
  - `0x04` `PolicyReceiptFrame` carrying `CedarPolicyReceipt`, `DecisionKind`, and canonical `DenyReason`
- **Zero-poisoning `CidCache` (`BTreeMap`, `MAX_CACHE_ENTRIES = 256`):** Incoming hydration blobs must match `blake3::hash(raw_blob) == requested_cid` prior to CBOR decode, are committed strictly after `sim-core` verification AND Cedar `Permit`, and are automatically evicted when any referenced key rotates.
- **Authenticated offline key rotation (`rotation.rs` + `iroh-gossip`):** `KeyRotationRecord` (`b"daemon-mesh/key-rotation/v1"`) supports monotonic retiring-key rotation (`seq == current_seq + 1`), trusted root recovery (`seq > current_seq`), strict rejection of unknown/revoked/quarantined DIDs, automatic `CidCache` eviction of retired keys, and deterministic equivocation quarantine into `NodeState.equivocators` (matching Lean Theorem 4) upon conflicting validly signed rotations for the same `(did, seq)`.
- **Live multi-node QUIC witness protocol (`DAEMON_WITNESS_ALPN = b"/sneed-daemon/witness-cbor/1"`):** Every `DaemonNode` registers `WitnessHandler` alongside `DAEMON_AUTH_ALPN` and `iroh_gossip::ALPN`, enforcing channel binding (`403` close on mismatch) and signing `SignedWitnessReceipt`s with each witness's own private Ed25519 key while isolating ONLY the physical distance measurement behind `RangingSensor` (`StaticRangingSensor` in loopback; zero hardware RF drivers). `QuicWitnessProvider` collects `>= k` live receipts concurrently over QUIC.
- **Signed CRDT gossip (`iroh-gossip`):** Deterministic root-derived `TopicId` (`blake3(b"daemon-mesh-revocations/v1" || root_did_bytes)`) propagating Ed25519-signed `RevocationNotice`, `FaultEvidenceNotice`, and `KeyRotation` deltas directly into `sim-core::merge_revocations` / `merge_equivocators` and the synchronized key registry.

```bash
cd crates
# Loopback E2E suite (9 tests: cold/warm cache, 1-RTT blobs-only hydration, tamper guard, channel binding, gossip revocation & equivocation, offline key rotation & equivocation quarantine, live 4-node QUIC witness collection)
cargo test -p mesh-iroh --test loopback_e2e -- --nocapture

# Live LAN mDNS zero-IP discovery test (passes ONLY 32-byte EndpointId; set SIM_REQUIRE_MDNS=1 on LAN hosts)
SIM_REQUIRE_MDNS=1 cargo test -p mesh-iroh --test lan_mdns -- --nocapture
```

### 2. Miri Strict-Isolation + Multi-Seed Determinism Check

Default Miri isolation blocks ambient host filesystem, network, and wall-clock syscalls (while supplying deterministic pseudo-randomness to `getrandom`); adding `-Zmiri-many-seeds=0..16` varies Miri's internal entropy/scheduling seeds across 16 runs and verifies pinned byte-identical serialization digests in both `sim-core` and `sim-channel` alongside the workspace `clippy.toml` `HashMap`/`HashSet` ban:

```bash
cd crates
rustup toolchain install nightly --component miri,rust-src
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p sim-core --lib
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p sim-channel --lib
```

### 3. Optional `cvc5 1.3.1` / `cedar-policy-symcc` SMT Policy Verification

When `cvc5` is installed on `PATH` (or specified via `$CVC5`), enforce full SMT policy invariance checks (non-subsumed `forbid` rules, `TierHigh` quorum/equivocation/causal-anchor safety, and `forbid` dominance):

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

# 10-seed statistical sweep (seeds 42..52, mean ± 95% CI) with SVG charts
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

All specifications, proofs, simulator models, policies, transport tests, and telemetry strictly use distributed-systems, formal-verification, and stochastic-channel-reliability abstractions (`ByzantineFault`, `Equivocation`, `StochasticChannelError`, `RevocationConvergence`, `PartitionSchedule`, `CausalAnchoring`). No hardware radio drivers or external relay infrastructure are included.

---

## License

Dedicated to the public domain under **CC0 1.0 Universal (`CC0-1.0`)** (see [`LICENSE`](LICENSE) and [`crates/Cargo.toml`](crates/Cargo.toml)).
