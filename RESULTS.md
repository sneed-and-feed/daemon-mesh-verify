# Verification & Benchmark Results: Offline-First Inter-Daemon Capability & Co-Presence Protocol (`v0.0.4`)

> **Provenance:** `seeds=42..52` (10 deterministic seeds, 30-day virtual horizon) · `lean_toolchain=leanprover/lean4:v4.36.0` (Zero Mathlib) · `cedar-policy=4.15.0` · `cedar-policy-symcc=0.9.1` · `cvc5 1.3.1` (Ubuntu/macOS/Windows CI) · Rust Workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`, `clippy.toml` `HashMap`/`HashSet` ban) · `iroh=1.7.0` / `iroh-gossip=0.101` / `iroh-mdns-address-lookup=0.6.1`

---

## 1. Acceptance Target Scorecard (`v0.0.4`)

| Acceptance Target | Requirement | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **Lean 4 Formal Soundness (`lean/`)** | 9 core theorems (incl. `user_presence_attested`), 0 `sorry`, 0 Mathlib, 0 warnings | **9 / 9** locked theorems, **0 / 9 `Classical.choice`** (100% constructive), 1/9 zero-axiom (`[]`), 7/9 `[propext]`, 1/9 `[propext, Quot.sound]`, 0 warnings (11 strict linters), **21.15 s** clean build; hashing treated abstractly via `UnforgeabilityInvariant` | **PASS** |
| **Golden Vector & Crypto Bridge Parity (Gate 5a)** | `>= 560` cases (`schemaVersion: "2.0.0"`) + real Ed25519/BLAKE3 bridge, 100% parity | **570 / 570** Lean golden vectors (`101` `Permit`, `469` `Deny`, **19 / 19** `DenyReason`s, `SHA-256: 6700D7...B394`) verifying symbolic kernel + raw-numeric Cedar authorizer, plus **13 / 13** real Ed25519/BLAKE3 `CapabilityBundle` & `CompactCborBundle` bridge flows (incl. signed `UserPresenceAttestation`) at 100% parity | **PASS** |
| **Shrunk Cedar TCB & SMT Verification (Gate 5b)** | Raw numeric bounds enforced directly in Cedar + exhaustive truth-table + `cvc5` SymCC proofs | **14** strictly validated rules (3 `permit` + 11 pairwise-disjoint `forbid`) enforcing raw depth, expiry, quorum, distance, witness-age, and overflow-guarded user-presence freshness; **10,752-case** Cartesian truth-table (100% parity) + live `cedar-policy-symcc 0.9.1` (`cvc5`) proofs of all 3 invariants enforced on Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1` | **PASS** |
| **Compact Wire Frame Budget** | `< 480 B` warm CBOR (no presence), `< 600 B` warm CBOR (+ presence), `< 1,200 B` cold DAG-CBOR (depth-2 + 2 witnesses) | **452 B** warm CID-referenced `CompactCborBundle` without presence (`<= 2` BLE 5.4 DLE PDUs; **458 B** on Iroh wire); **568 B** warm `CompactCborBundle` with signed `UserPresenceAttestation` (`+116 B`; **574 B** on Iroh wire); **1,177 B** cold self-contained DAG-CBOR with presence (**1,183 B** on Iroh wire); **214 B** `0x05` blobs-only hydration; **256 B** fixed-size encrypted `BlindedGossipEnvelope`; **4,819 B** A2A JSON-RPC | **PASS** |
| **End-to-End Admission Latency (`depth <= 10`)** | `p99 < 3.0 ms` on host CPU & calibrated edge model (incl. signed user-presence + raw-numeric Cedar) | **1.022 ms** host-CPU Criterion mean (`[0.976, 1.077] ms`) at depth 10; **2.171 ± 0.015 ms** calibrated edge-model `p99` at depth 10 | **PASS** |
| **Memory Safety & Multi-Seed Determinism (Gate 4a/4b)** | `#![forbid(unsafe_code)]`, `HashMap`/`HashSet` ban, Miri `-Zmiri-many-seeds=0..16` | Enforced across all **5** workspace crates (`crates/clippy.toml` bans `HashMap`/`HashSet` except Cedar `Entity::new` FFI); Miri strict-isolation + 16 entropy seeds PASS on `sim-core --lib` (4/4 × 16 = 64 runs) and `sim-channel --lib` (7/7 × 16 = 112 runs) with pinned byte-identical digests | **PASS** |
| **Byte-Identical Deterministic Replay (Gate 6)** | Identical SHA-256 across repeated `--seed 42 --plots` runs | **10 / 10** CSV, JSONL, and SVG artifacts (incl. `transit_and_correlation.csv` and `charts/transit_and_correlation.svg`) verified 100% byte-identical | **PASS** |
| **Live Offline Transport & Cross-Platform CI (Gates 8–9)** | 3-OS CI + twin PS1/POSIX scripts + hygiene + live offline Iroh 1.7 (`mesh-iroh`) | `.github/workflows/ci.yml` (`ubuntu-latest`, `macos-latest`, `windows-latest` + Miri + `cvc5 1.3.1`), `mesh-iroh` 24/24 tests (`11/11` unit, `12/12` `loopback_e2e`, `1/1` live `lan_mdns`, 0 relays, 0 AGPL deps), 0 hygiene hits | **PASS** |

---

## 2. Four Closed Peer-Review Seams (`v0.0.4` Hardening Summary)

Wave 4 (`v0.0.4`) systematically closes four architectural and evaluation seams while maintaining 100% constructive proofs, zero `unsafe`, and full cross-platform reproducibility:

1. **Shrunk Cedar TCB + 9th Constructive Lean Theorem (`user_presence_attested`):** Moved raw numeric inequalities (`chainDepth` in `[1, maxDepth]`, `maxChainNotBefore <= nowSec <= minChainExpiry`, `quorumK >= 1 && distinctVerifiedWitnesses >= quorumK`, `0 <= maxWitnessDistanceCm <= radiusCm`, `0 <= oldestWitnessAgeSec <= maxWitnessAgeSec`, and overflow-guarded `0 <= presenceAttestedAt <= localClockSec && localClockSec - presenceAttestedAt <= maxPresenceAgeSec`) directly into **14** validated Cedar 4.15 rules (`policies/daemon.cedar`) verified by `cvc5` SymCC SMT proofs, backed by **570/570** Lean ↔ Rust ↔ Cedar parity and **13/13** real Ed25519/BLAKE3 crypto-bridge flows.
2. **Owner-Root Device Enrollment Ceremony (`RootTrustManifest`):** Replaced implicit static key registration and unverified presence booleans with cryptographically verified owner-root `EnrollmentRecord`s (`DOMAIN_ENROLLMENT = b"daemon-mesh/enrollment/v1"`), strictly separating *device co-presence* (`DeviceRole::ProximityWitness`) from *owner presence* (`DeviceRole::UserPresenceAuthenticator`) via `RootTrustManifest::verify() -> VerifiedTrustManifest`.
3. **Timed Nonce-Echo Distance-Bounding + 7th Fault Scenario (`TransitDelayAndCorrelation`):** Upgraded `DAEMON_WITNESS_ALPN` to a 2-step timed nonce-echo handshake (`0x10` → `0x12` → `0x13` → `rtt_ns <= max_bound_rtt_ns` → `0x11`) and added a dedicated stochastic evaluation sweeping physical excess transit delay (`0 ns` → `10 µs`) and Gaussian-copula correlated multipath quorums (`ρ ∈ {0.0 .. 0.95}`), while explicitly keeping physical sub-nanosecond UWB radio hardware isolated behind `RangingSensor`.
4. **Metadata-Minimized Encrypted Padded Gossip (`256 B` `BlindedGossipEnvelope`) + Honest Partition/Privacy Boundaries:** Replaced cleartext gossip deltas with exact **256 B** fixed-size authenticated-encrypted envelopes (`1 B version + 24 B nonce + 215 B padded ciphertext + 16 B keyed BLAKE3-MAC`, verified before acquiring any state/registry/ledger/cache lock), alongside explicit analysis of both the capability-TTL partition bound and the insider-vs-external metadata-privacy boundary (see §6.1).

---

## 3. Lean 4 Formal Kernel, Cryptographic Binding Boundary & Axiom Audit (`lean/`)

All **nine** soundness theorems in `DaemonSpec.Soundness` are formalized without Mathlib (`Init` / `Std` only) under 11 strict Lean 4.36 linters (`lake clean && lake build`: **21.15 s**, **0 warnings**). Exported golden vectors (`schemaVersion: "2.0.0"`, `570` cases) are deterministically byte-identical across repeated runs (`SHA-256: 6700D78DEF512505726B0F30E837B1201E2730969A1DEBED4C8053F996E6B394`).

### 3.1 Symbolic Abstraction vs. Real Wire Cryptography (`sim-core`)

- **Lean 4 Symbolic Layer (`DaemonSpec/Soundness.lean`):** All 9 soundness theorems treat hashing and signatures abstractly through the `VerifyOracle` / `UnforgeabilityInvariant` predicate—no theorem relies on collision resistance of the deterministic 53-bit FNV-1a payload-tag helper in `DolevYao.lean` (used solely as a deterministic symbolic tag for golden vector serialization).
- **Rust Wire Layer (`crates/sim-core/src/crypto.rs`):** All wire payloads (`SignedDelegation`, `SignedWitnessReceipt`, `SignedEpochHeader`, `SignedRevocation`, `SignedUserPresenceAttestation`, `CapabilityBundle`, and `CompactCborBundle`) are cryptographically bound via domain-separated **BLAKE3** Content Identifiers (`Cid::from_domain_bytes`) and **Ed25519** signatures (`ed25519-dalek`).
- **Fail-Closed Binding Bridge (`gate_5a_real_ed25519_blake3_crypto_binding_bridge`):** `CapabilityBundle::verify_to_symbolic` verifies every BLAKE3 CID and Ed25519 signature (delegations, witnesses, epoch headers, revocations, and `SignedUserPresenceAttestation` against `trusted_authenticators` and `intent_challenge_cid`) before populating `ListOracle`; any tampered signature, mutated payload, unenrolled authenticator, or CID mismatch is rejected fail-closed with 100% `Decision` and 19-variant `DenyReason` parity across `sim-core::evaluate_intent` and `cedar-policy 4.15.0`. In `v0.0.4`, this bridge exercises **13 real Ed25519 + BLAKE3 + `CompactCborBundle` flows** in [`crates/sim-eval/tests/differential_vectors.rs`](crates/sim-eval/tests/differential_vectors.rs), while all **570 Lean golden vectors** verify exact parity across the symbolic kernel and raw-numeric Cedar authorizer.

### 3.2 Module Footprint & Clean Build Telemetry (`leanprover/lean4:v4.36.0`)

| Module / Metric | `v0.0.4` Value | Notes |
| :--- | ---: | :--- |
| `DaemonSpec/Types.lean` | 207 LOC | 19 canonical `DenyReason`s, `UserPresenceAttestation`, DAG & capability types |
| `DaemonSpec/DolevYao.lean` | 194 LOC | Symbolic oracle, `HonestLog`, `CanSynthesizePresence`, `UnforgeabilityInvariant` |
| `DaemonSpec/Capability.lean` | 223 LOC | Attenuated delegation chains, cycle/depth/expiry guards |
| `DaemonSpec/CoPresenceDAG.lean` | 219 LOC | Causal Merkle-DAG epoch headers, quorums, equivocation evidence |
| `DaemonSpec/PolicyKernel.lean` | 225 LOC | Total fail-closed decision kernel (`Permit \| Deny DenyReason`, precedence 1–14) |
| `DaemonSpec/StateMachine.lean` | 168 LOC | `NodeState` (incl. `trustedAuthenticators`, `localClock`), CRDT merge, `StepStar` |
| `DaemonSpec/Soundness.lean` | 299 LOC | **9** locked soundness theorems (incl. `user_presence_attested`) |
| **Core Specification & Proof Modules Total** | **1,535 LOC** | Zero Mathlib (`Init` / `Std` only) |
| `DaemonSpec/ExportVectors.lean` | 1,096 LOC | Deterministic 570-vector generator (`schemaVersion: "2.0.0"`, seed `20261214`) |
| `scripts/audit_axioms.lean` | 208 LOC | Automated 9-theorem signature lock & constructive axiom audit |
| Clean `lake clean && lake build` | **21.15 s** | **0 warnings** across 11 strict Lean 4.36 linters |
| Theorems Using `Classical.choice` | **0 / 9** | **100% constructive** |

### 3.3 Per-Theorem Axiom Footprint (`lake env lean scripts/audit_axioms.lean`)

| # | Theorem (`DaemonSpec.Soundness`) | Verified Axioms (`v0.0.4`) | Signature Lock |
| :---: | :--- | :--- | :---: |
| 1 | `attenuation_monotonic` | `[propext, Quot.sound]` | LOCKED |
| 2 | `revocation_irreversible` | **`[propext]`** | LOCKED |
| 3 | `quorum_co_presence_required` | **`[propext]`** | LOCKED |
| 4 | `equivocation_detectable` | **`[propext]`** | LOCKED |
| 5 | `byzantine_quorum_isolation` | **`[propext]`** | LOCKED |
| 6 | `causal_anchoring_required` | **`[propext]`** | LOCKED |
| 7 | `revocation_crdt_semilattice` | **`[]` (zero axioms)** | LOCKED |
| 8 | `decision_soundness_and_fail_closed` | **`[propext]`** | LOCKED |
| 9 | `user_presence_attested` *(new in `v0.0.4`)* | **`[propext]`** | LOCKED |

---

## 4. Multi-Seed Distributed Fault-Injection Evaluation (`seeds=42..52`)

All **five** protocol stacks (`CloudOAuthA2A`, `SpiffeMtls`, `SpiffeMtlsCedar`, `LocalFabricFido`, `CandidateLocalMesh`) were evaluated over identical seeded 30-day (`720 h`) 3D daily-routine mobility schedules across 10 consecutive seeds (`42..52`, reporting **mean ± 95% CI**) spanning **seven** fault scenarios. `SpiffeMtlsCedar` serves as a controlled apples-to-apples ablation pairing `SpiffeMtls` with the exact same `cedar-policy 4.15.0` engine and typed A2A `ParamSchema` validation as `CandidateLocalMesh`.

Raw telemetry is archived in [`results/fault_matrix.csv`](results/fault_matrix.csv), [`results/revocation_pareto.csv`](results/revocation_pareto.csv), [`results/ranging_roc.csv`](results/ranging_roc.csv), and [`results/transit_and_correlation.csv`](results/transit_and_correlation.csv).

### 4.1 Fault Matrix Summary (`results/fault_matrix.csv`, 35 Rows = 7 Scenarios × 5 Stacks)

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
| `TransitDelayAndCorrelation` *(new)* | `CloudOAuthA2A` *(no distance-bound)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `TransitDelayAndCorrelation` *(new)* | `SpiffeMtls` *(no distance-bound)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `TransitDelayAndCorrelation` *(new)* | `SpiffeMtlsCedar` *(no distance-bound)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `TransitDelayAndCorrelation` *(new)* | `LocalFabricFido` *(single-link HRP)* | 100.00 ± 0.00 | 0.0381 ± 0.0069 | 96.19 ± 0.69 | 0.0 | 46 |
| `TransitDelayAndCorrelation` *(new)* | **`CandidateLocalMesh`** *(20 ns UWB + 2-of-3)* | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | 0.0 | **0** |

**Key Findings & Ablation Analysis:**
- **Honest Early-Outage Survival (`WanOutage24h`):** With pre-outage background renewal every `TTL / 2` and 1-minute sampling across the first 2 hours of the Day-10 partition, `CloudOAuthA2A` (5m TTL) survives **0.28 ± 0.03%** (~4.0 min) and `SpiffeMtls` / `SpiffeMtlsCedar` (1h SVID TTL) survive **3.07 ± 0.41%** (~44.2 min) before expiring, whereas `CandidateLocalMesh` sustains **100.00%** availability throughout the 24-hour disconnect.
- **Controlled Cedar Ablation (`SpiffeMtlsCedar` vs. `CandidateLocalMesh`):** Adding `cedar-policy 4.15.0` + typed A2A `ParamSchema` validation to `SpiffeMtls` brings `OutOfBoundsIntent` containment from `35.80%` to **100.00%** (`0` incidents), confirming parameter-guard enforcement comes from Cedar + `ParamSchema`. However, `SpiffeMtlsCedar` still fails `WanOutage24h` (`3.07%` availability), `RangingErrorSweep` (`1.0000` FAR), `SyntheticHistoryCompression` (`1.0000` FAR), `TransitDelayAndCorrelation` (`1.0000` FAR), `CompromisedNodeIsolation` quarantine latency (`13,800 s` vs. `360 s`), and `DeviceLossRevocation` (`86,400 s` half-life vs. `255.0 s`).
- **Zero-Accept Invariant (`SyntheticHistoryCompression`):** Directly mirrors Lean Theorem 6 (`causal_anchoring_required`); unwitnessed local epoch sequences achieve `0.0000` FAR (`100.00%` containment) under `CandidateLocalMesh` vs. `1.0000` FAR across all four baseline/ablation stacks.
- **Byzantine Fault Quarantine (`CompromisedNodeIsolation`):** Encrypted CRDT gossip propagates signed `FaultEvidence` in **360.0 s** (38.3× faster than the `13,800 s` baseline horizon) with **100.00%** containment and zero incidents.

### 4.2 Transit-Delay Distance-Bounding & Correlated Multipath Quorum (`results/transit_and_correlation.csv`)

To quantify physical transit-delay rejection ($d_{\text{excess}} = c \cdot \Delta t / 2$, $c = 0.299792458\text{ m/ns}$) and the impact of shared-environment multipath correlation $\rho$ (modeled via a deterministic Gaussian-copula shared latent factor across 3 co-located witnesses), `sim-eval` sweeps both regimes across all 10 seeds:

#### Excess Transit-Delay Distance-Bounding Sweep (`transit_delay_bound`)

| Excess RTT `Δt` | Implied Excess Path `c · Δt / 2` | `UwbDistanceBound_20ns_3m` (`20 ns` / `3 m`) Acceptance | `SoftwareRtt_5ms` (`5 ms` / `749.5 km`) Acceptance |
| ---: | ---: | ---: | ---: |
| `0 ns` | `0.00 m` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` |
| `10 ns` | `1.50 m` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` |
| `50 ns` | `7.49 m` | **`0.0000 ± 0.0000`** *(100% rejected)* | `1.0000 ± 0.0000` |
| `200 ns` | `29.98 m` | **`0.0000 ± 0.0000`** *(100% rejected)* | `1.0000 ± 0.0000` |
| `1,000 ns` (`1 µs`) | `149.90 m` | **`0.0000 ± 0.0000`** *(100% rejected)* | `1.0000 ± 0.0000` |
| `10,000 ns` (`10 µs`) | `1,498.96 m` | **`0.0000 ± 0.0000`** *(100% rejected)* | `1.0000 ± 0.0000` |

This contrast makes the physical-layer boundary explicit: while `mesh-iroh` enforces a live 2-step timed nonce-echo bound (`rtt_ns <= max_bound_rtt_ns`) on `DAEMON_WITNESS_ALPN` to reject coarse WAN/proxy latency, software QUIC RTT (`~5 ms`) cannot substitute for sub-nanosecond hardware UWB ToF ranging (`20 ns` / `3 m`), which remains cleanly isolated behind the `RangingSensor` HAL trait.

#### Correlated Multipath 2-of-3 Quorum Degradation (`correlated_quorum_far`)

| Latent Correlation `ρ` | `BaselineHrp_2of3` (`p=0.04`) Empirical FAR (mean ± 95% CI) | `BaselineHrp_2of3` Analytical FAR | `TimeHoppedDsTwr_2of3` (`p=1e-4`) Empirical FAR (mean ± 95% CI) | `TimeHoppedDsTwr_2of3` Analytical FAR |
| ---: | ---: | ---: | ---: | ---: |
| `0.00` *(i.i.d.)* | `0.004550 ± 0.000882` | `4.67 × 10⁻³` | `0.000000 ± 0.000000` | `3.00 × 10⁻⁸` |
| `0.25` *(low)* | `0.011050 ± 0.000826` | `1.12 × 10⁻²` | `0.000000 ± 0.000000` | `7.29 × 10⁻⁷` |
| `0.50` *(moderate)* | `0.019925 ± 0.000864` | `1.99 × 10⁻²` | `0.000010 ± 0.000020` | `6.48 × 10⁻⁶` |
| `0.75` *(high)* | `0.028625 ± 0.001987` | `2.97 × 10⁻²` | `0.000020 ± 0.000026` | `3.11 × 10⁻⁵` |
| `0.95` *(near-coherent)* | `0.039625 ± 0.002319` | `3.79 × 10⁻²` | `0.000030 ± 0.000030` | `8.12 × 10⁻⁵` |

As shared-environment correlation approaches $\rho \to 1$ (e.g., coherent multipath inside a metallic enclosure), 2-of-3 quorum FAR gracefully degrades toward the single-link floor (`0.04` for Baseline HRP, `1.0 × 10⁻⁴` for Time-Hopped DS-TWR). Even at $\rho = 0.95$, `TimeHoppedDsTwr_2of3` remains below `10⁻⁴` while `SignedUserPresenceAttestation` (Theorem 9) provides an independent hardware-authenticator factor on `Tier::High`.

![Transit-Delay Distance-Bounding Acceptance & Correlated Multipath 2-of-3 Quorum FAR](results/charts/transit_and_correlation.svg)

### 4.3 Stochastic Ranging Reliability, Stratified `p_far` Sweep & ROC (`results/ranging_roc.csv`)

#### Stratified Per-`p_far` Quorum Stress Sweep (`stratified_pfar_sweep`, LOS 0 dB, 10 dB threshold, 20,000 trials/point across 10 seeds)

| Single-Link Regime (`p_far`) | Single-Link Empirical FAR (mean ± 95% CI) | Single-Link Analytical FAR | 2-of-3 Quorum Empirical FAR (mean ± 95% CI) | 2-of-3 Quorum Analytical FAR | Quorum FAR Reduction |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `0.04` *(Degraded Baseline HRP)* | `0.04230 ± 0.00262` | `4.00 × 10⁻²` | `0.00375 ± 0.00103` | `4.67 × 10⁻³` | **8.6×** |
| `0.01` *(Degraded Intermediate)* | `0.01010 ± 0.00250` | `1.00 × 10⁻²` | `0.00015 ± 0.00021` | `2.98 × 10⁻⁴` | **33.6×** |
| `0.001` *(Moderate DS-TWR)* | `0.00145 ± 0.00043` | `1.00 × 10⁻³` | `0.00000 ± 0.00000` | `3.00 × 10⁻⁶` | **333×** |
| **`0.0001` *(Native `TimeHoppedDsTwr`)*** | `0.00010 ± 0.00013` | `1.00 × 10⁻⁴` | **`0.00000 ± 0.00000`** | **`3.00 × 10⁻⁸`** | **3,333×** |

#### Benign NLOS Attenuation Operating Points (`nlos_threshold_roc`, nominal `10 dB` leading-edge threshold)

| Ranging Profile | NLOS = 0 dB (LOS) FAR / FRR | NLOS = 8 dB FAR / FRR | NLOS = 12 dB FAR / FRR | NLOS = 20 dB FAR / FRR |
| :--- | :---: | :---: | :---: | :---: |
| `BaselineHrp` (`p_far = 0.04`) | `0.0350 ± 0.0052` / `0.0000` | `0.0398 ± 0.0070` / `0.0323 ± 0.0044` | `0.0433 ± 0.0048` / `0.2635 ± 0.0077` | `0.0415 ± 0.0056` / `0.9695 ± 0.0061` |
| `TimeHoppedDsTwr` (`p_far = 0.0001`) | `0.0000` *(analyt. `1e-4`)* / `0.0000` | `0.0003 ± 0.0005` / `0.0325 ± 0.0046` | `0.0003 ± 0.0005` / `0.2730 ± 0.0176` | `0.0000` / `0.9738 ± 0.0048` |
| **`MultiWitnessQuorum (2-of-3)`** | **`0.0000`** *(analyt. `3.0e-8`)* / **`0.0000`** | **`0.0000`** / **`0.0023 ± 0.0017`** | **`0.0000`** / **`0.1793 ± 0.0099`** | **`0.0000`** / `0.9970 ± 0.0019` |

![Ranging ROC: FAR vs. NLOS FRR across Baseline HRP, Time-Hopped DS-TWR, and 2-of-3 Witness Quorum](results/charts/ranging_roc.svg)

### 4.4 Revocation Convergence & TTL Exposure Pareto (`results/revocation_pareto.csv`)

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

Under dense local encounters during a 24-hour WAN outage, encrypted CRDT anti-entropy gossip reduces revocation half-life from **86,400 s** to **255–276 s (~4.5 minutes)** and caps long-TTL (`24 h`) exposure window from **86,100 s** to **810 s** (**106× reduction**) while preserving 100% legitimate availability. Under sparse encounters, residual exposure remains bounded by capability TTL (see §6.1).

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

---

## 5. Microbenchmarks: Admission Latency, Compact Wire Profiles & PHY Framing

### 5.1 Real Host-CPU Criterion Benchmarks (`cargo bench -p sim-eval`, 100 samples)

Measured full end-to-end admission (`admission_latency.rs`: A2A JSON-RPC decode, DAG-CBOR decode, BLAKE3 CID + `ed25519-dalek` signature verification over delegation chain, 2 proximity witnesses, and signed `UserPresenceAttestation`, `sim-core` causal/quorum/attenuation checks, and raw-numeric `cedar-policy 4.15.0` evaluation) alongside four wire profiles (`wire_budget.rs`, `2` proximity witnesses):
1. **`CompactCborBundle` (No Presence — `Tier::Low`/`Medium`):** Canonical RFC 8949 DAG-CBOR with integer map keys (`0..=6`) and 32-byte BLAKE3 CID references (**452 B** at depth 2).
2. **`CompactCborBundle` (+ Signed `UserPresenceAttestation` — `Tier::High`):** Identical compact profile carrying the challenge-bound Ed25519 user-presence attestation (`+116 B`, **568 B** at depth 2).
3. **`CapabilityBundle` (Cold Self-Contained DAG-CBOR + Presence):** Canonical RFC 8949 DAG-CBOR with explicit per-artifact CIDs (**1,177 B** at depth 2).
4. **`JsonRpcIntentFrame` (A2A v1.0 JSON-RPC 2.0 + Presence):** Full JSON-RPC envelope (**4,819 B** at depth 2).

| Delegation Depth | Criterion End-to-End Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 (`latency_and_bytes.csv`) | Compact CBOR (No Pres.) | Compact CBOR (+ Pres.) | Cold DAG-CBOR (+ Pres.) | Full A2A JSON-RPC | Codec Round-Trip (No-Pres / +Pres / DAG-CBOR / JSON-RPC) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **1** | **423.84 µs** `[414.79, 434.51] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **478 B** | **936 B** | 3,935 B | `16.27` / `29.85` / `26.56` / `32.83 µs` |
| **2** | *(interpolated ~498 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** (`< 480 B`) | **568 B** (`< 600 B`) | **1,177 B** (`< 1,200 B`) | 4,819 B | `27.05` / `34.17` / `37.11` / `46.59 µs` |
| **3** | **571.29 µs** `[552.64, 592.02] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **658 B** | 1,418 B | 5,699 B | `35.04` / `43.11` / `38.15` / `50.85 µs` |
| **5** | **706.85 µs** `[692.93, 722.64] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | **838 B** | 1,900 B | 7,420 B | `42.95` / `58.27` / `56.41` / `81.40 µs` |
| **10** | **1,021.8 µs** `[975.73, 1,076.9] µs` | `1,788.27` / `2,053.04` / **`2,171.36 µs`** | **1,172 B** | **1,288 B** | 3,105 B | 11,790 B | — |
| **20** | **1,646.1 µs** `[1,592.6, 1,710.8] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | **2,188 B** | 5,515 B | 20,486 B | — |

On the live `mesh-iroh` QUIC transport (`DAEMON_AUTH_ALPN`), adding the 3 B binary frame header + 3 B `InvokeMeta` yields **458 B** (warm `0x01`, no presence), **574 B** (warm `0x01`, with signed `UserPresenceAttestation`), **1,183 B** (cold `0x02`, with signed presence), **214 B** (`0x05 HydrateBlobs` 1-RTT blobs-only follow-up), and exact **256 B** fixed-size `BlindedGossipEnvelope` frames (blinded gossip convergence **12.85 ms** in loopback).

### 5.2 Link-Layer PHY Framing & Fragmentation Table (Depth-2 + 2 Witnesses)

| Link-Layer Radio / PHY Profile | Max Link Frame / PDU | Approx. Usable Payload / Frame | Warm CBOR No-Pres (`452 B`) | Warm CBOR +Pres (`568 B`) | Cold DAG-CBOR +Pres (`1,177 B`) | Full A2A JSON-RPC (`4,819 B`) |
| :--- | ---: | ---: | :---: | :---: | :---: | :---: |
| **IEEE 802.15.4z BPRF** *(Base PRF UWB)* | 128 B PSDU | ~102 B (after MAC + MIC) | 5 frames | 6 frames | 12 frames | 48 frames |
| **IEEE 802.15.4z HPRF** *(High PRF UWB)* | 4,096 B PSDU | ~4,060 B | **1 frame** | **1 frame** | **1 frame** | 2 frames |
| **BLE 5.4 DLE** *(LE Data Length Extension)* | 251 B LL PDU | ~244 B (L2CAP/ATT) | **2 PDUs** | **3 PDUs** | 5 PDUs | 20 PDUs |
| **Thread / 6LoWPAN** *(IEEE 802.15.4 MAC)* | 127 B MAC | ~88 B (6LoWPAN IPHC/UDP) | 6 fragments | 7 fragments | 14 fragments | 55 fragments |
| **Wi-Fi Aware / Wi-Fi 6E** *(IEEE 802.11ax)* | 1,500 B MTU / 2,304 B MSDU | ~1,460 B (TCP/UDP) | **1 frame** | **1 frame** | **1 frame** | 4 frames |

**Warm-Cache vs. Cold-Encounter Framing & Physical-Layer Plane Split:**
- **Warm-cache steady state (`452 B` no-presence / `568 B` with signed presence):** `CompactCborBundle` assumes peers hold referenced `AgentCard` / public-key records keyed by `issuer_card_cid` and `witness_set_cid`, fitting in **`2` BLE 5.4 DLE PDUs** (`Tier::Low`/`Medium`) or **`3` BLE 5.4 DLE PDUs** (`Tier::High` with Ed25519 user-presence proof) with zero extra round trips.
- **Cold encounter / post-key-rotation cache miss:** Falls back either to the self-contained **`1,177 B` RFC 8949 DAG-CBOR** profile (still `< 1,200 B`, single Wi-Fi Aware / HPRF UWB frame) or performs a **1-RTT `0x05 HydrateBlobs` (`214 B`)** fetch before returning to warm framing.
- **Physical-layer plane split:** **IEEE 802.15.4z BPRF UWB (`128 B` PSDU ceiling)** is reserved strictly for ToF ranging exchanges and compact witness challenge/receipt frames; **BLE 5.4 DLE** or **Wi-Fi Aware** carries capability bundles and **`256 B` `BlindedGossipEnvelope`** frames, while **`4,819 B` A2A JSON-RPC 2.0** envelopes remain strictly on **Wi-Fi Aware / Wi-Fi 6E**.

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

---

## 6. Structured Incident Trace Audit (`results/incident_traces.jsonl`)

Across all 10 seeds (`42..52`) and all 7 fault scenarios, `sim-eval` logged **6,336** structured JSONL counterexample traces recording virtual nanosecond timestamp, scenario, stack, 3D coordinates, capability CIDs, witness receipts, and Cedar `PolicyReceipt`:

| Stack | `WanOutage24h` | `RangingErrorSweep` | `CompromisedNodeIsolation` | `SyntheticHistoryCompression` | `OutOfBoundsIntent` | `DeviceLossRevocation` | `TransitDelayAndCorrelation` | **Total Incidents** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `CloudOAuthA2A` | 2,039 | 50 | 50 | 50 | 50 | 30 | 50 | **2,319** |
| `SpiffeMtls` | 1,638 | 50 | 50 | 50 | 50 | 30 | 50 | **1,918** |
| `SpiffeMtlsCedar` | 1,638 | 50 | 0 | 50 | 0 | 30 | 50 | **1,818** |
| `LocalFabricFido` | 0 | 50 | 25 | 50 | 50 | 30 | 46 | **251** |
| **`CandidateLocalMesh`** | **0** | **0** | **0** | **0** | **0** | **30** | **0** | **30** |

`CandidateLocalMesh` eliminates 100% of availability failures during 24h WAN outages and 100% of containment failures in `RangingErrorSweep`, `CompromisedNodeIsolation`, `SyntheticHistoryCompression`, `OutOfBoundsIntent`, and `TransitDelayAndCorrelation` (total incident reduction: **98.7%** vs. `CloudOAuthA2A`, **98.4%** vs. `SpiffeMtls`, **98.3%** vs. `SpiffeMtlsCedar`, **88.0%** vs. `LocalFabricFido`).

### 6.1 Explicit Architectural & Evaluation Boundaries (`v0.0.4`)

- **Physical UWB Radio Hardware Boundary (`RangingSensor` HAL):** Live `mesh-iroh` enforces real Ed25519 signing, QUIC channel binding, and a 2-step timed nonce-echo bound (`rtt_ns <= max_bound_rtt_ns`) over `DAEMON_WITNESS_ALPN`, but physical sub-nanosecond IEEE 802.15.4z UWB Time-of-Flight hardware measurement remains isolated behind the `RangingSensor` HAL trait. As quantified in §4.2, software QUIC RTT (`~5 ms`) filters coarse WAN/proxy latency only and cannot replace physical UWB distance-bounding hardware for `3 m` (`20 ns`) physical proximity guarantees.
- **Capability-TTL Partition Bound:** Under a hard, zero-encounter network partition, no offline-first protocol can propagate revocation deltas until either peer encounters resume or issued capabilities expire. Residual exposure during total isolation is therefore fundamentally bounded by capability TTL (and under sparse encounters over a 24 h WAN outage, `CandidateLocalMesh` revocation half-life is `26,130 ± 239 s` vs. `255 ± 63 s` under dense encounters).
- **Insider-vs-External Metadata-Privacy Boundary (`BlindedGossipEnvelope`):** Fixed-size **256 B** authenticated-encrypted gossip envelopes conceal cleartext DIDs, epoch sequence numbers, delta types, and revocation targets from passive external LAN/link observers, and reject unauthenticated traffic before acquiring any internal lock. However, enrolled mesh devices holding the manifest's `mesh_gossip_key` can decrypt gossip deltas (an insider compromise is handled by revocation/equivocation quarantine rather than hiding gossip contents from enrolled peers), and link-layer traffic-analysis metadata (UDP/QUIC packet timing, burst cadence, and mDNS presence announcements) remains outside the envelope's confidentiality boundary.
- **Curated Crypto-Bridge Flows (13) vs. Symbolic Golden Vectors (570):** `gate_5a_real_ed25519_blake3_crypto_binding_bridge` exercises **13** real Ed25519 + BLAKE3 + `CompactCborBundle` end-to-end flows (covering valid permits, tampered delegations/witnesses, CID mismatches, revocation, equivocation, stale/out-of-range witnesses, and valid/missing/stale/tampered/unenrolled `SignedUserPresenceAttestation`), while all **570 Lean golden vectors** verify 100% parity across the symbolic Lean 4 kernel, Rust `sim-core`, and raw-numeric `cedar-policy 4.15.0`.

---

## 7. Verification Suite Summary (Gates 0–9)

Executed end-to-end via [`scripts/ci_gate.ps1`](scripts/ci_gate.ps1) (with POSIX parity in [`scripts/ci_gate.sh`](scripts/ci_gate.sh) and 3-OS + Miri + live `cvc5` automation in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Gate | Description | Result |
| :--- | :--- | :---: |
| **Gate 0** | Verified-core clean working-tree & `v0.0.4` tag immutability check (`lean/`, `crates/sim-core/`, `crates/sim-policy/`, `policies/`, `vectors/`) | **PASS** |
| **Gate 1** | Lean 4 build (`leanprover/lean4:v4.36.0`, zero Mathlib, zero warnings) | **PASS** (0 warnings) |
| **Gate 2** | Static forbidden-token scan + `audit_axioms.lean` (**9** locked constructive theorem signatures, **0/9 `Classical.choice`**) | **PASS** |
| **Gate 3** | `lake exe export_vectors` determinism & tracked golden vector parity (`schemaVersion: "2.0.0"`, `570` vectors) | **PASS** (`SHA256=6700D7...B394`) |
| **Gate 4a** | `#![forbid(unsafe_code)]` on all 5 crates, `crates/clippy.toml` (`HashMap`/`HashSet` ban), `cargo fmt`, `clippy -D warnings`, `cargo test --workspace` (incl. `proptest` & 10,752-case Cedar truth table) | **PASS** |
| **Gate 4b** | `MIRIFLAGS="-Zmiri-many-seeds=0..16"` on `sim-core --lib` (4/4 × 16) & `sim-channel --lib` (7/7 × 16) | **PASS** (0 UB; pinned byte-identical digests across 16 entropy seeds) |
| **Gate 5a** | Differential verification (`differential_vectors`): **570/570** Lean golden vectors + **13/13** real Ed25519/BLAKE3 crypto-binding bridge flows across `sim-core` + `cedar-policy 4.15.0` | **PASS** (19/19 `DenyReason`s) |
| **Gate 5b** | `cedar-policy-symcc 0.9.1` SMT policy invariants (`--features symcc`) over raw numeric inequalities & 64-bit Long overflow guards | **PASS** *(live `cvc5` SMT proofs of all 3 invariants enforced on Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1`)* |
| **Gate 6** | Byte-identical replay (`--release --seed 42 --plots` × 2) across all **10** CSV/JSONL/SVG artifacts | **PASS** (10/10 exact SHA-256 matches) |
| **Gate 7** | Criterion microbenchmarks (`admission_latency` + `wire_budget`, asserting exact `452 B` no-presence, `< 600 B` with presence, `< 1,200 B` cold DAG-CBOR) | **PASS** |
| **Gate 8** | 3-OS workflow validation, twin PS1/POSIX script parity, and automated scope-terminology hygiene scan | **PASS** (0 hits) |
| **Gate 9** | Live offline Iroh 1.7 transport & encrypted gossip verification (`mesh-iroh`: offline posture check, `clippy -D warnings`, `12/12` `loopback_e2e`, `1/1` live `lan_mdns`) | **PASS** |

---

## 8. Calibration Notes & Academic References

Latency parameters, stochastic UWB ranging error distributions, correlated multipath quorum bounds, attenuated delegation semantics, CRDT convergence mechanics, and Cedar formal policy verification properties are grounded in peer-reviewed distributed-systems, formal-verification, and stochastic-channel-reliability literature:

- **Delegation Chain Verification & Edge Authorization Budgets:** `arXiv:2612.00103` (delegation verification latency across chain depths 1–20: `0.60–3.28 ms`), `arXiv:2603.24775` (compact Rust verification core baseline: `0.049 ms`), `arXiv:2609.06500` (decentralized attenuated capability delegation and offline verification models).
- **Formal Policy Verification & Authorization Semantics:** `arXiv:2403.04651` (Cedar authorization language formal verification and SMT-backed policy analysis), `arXiv:2407.01688` (formal reasoning for fine-grained capability and policy guards), `arXiv:2612.03493` (typed inter-agent intent framing and deterministic policy enforcement), `arXiv:2612.14398` (verifiable local-first agent authorization boundaries).
- **Stochastic Physical-Layer Ranging & Proximity Quorums:** `arXiv:2111.05313` (IEEE 802.15.4z HRP UWB stochastic distance-bounding error characterization and false-acceptance bounds), `arXiv:2406.06252` (time-hopped DS-TWR ranging reliability with `p_far < 0.0001` and leading-edge detection threshold modeling), `arXiv:2104.11042` (empirical indoor UWB LOS/NLOS multipath attenuation across `0..20 dB` and direct-path shadowing error models).
- **Causal History DAGs, Equivocation Detection & CRDT Anti-Entropy Convergence:** `arXiv:2608.04957` (decentralized physical-witnessing co-presence proofs), `arXiv:2607.10305` (Byzantine CRDT grow-only set of offline-verifiable equivocation proofs), `arXiv:2402.08068` (hash-pointer DAG CRDT equivocation detection), `arXiv:2504.08048` (equivocation-free DAG consensus bounds), `arXiv:2605.00065` (compact edge Merkle log verification and wire footprint).
