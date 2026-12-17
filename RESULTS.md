# Verification & Benchmark Results: Offline-First Inter-Daemon Capability, Co-Presence & Owner-Root Recovery Protocol (`v0.0.5`)

> **Provenance:** `seeds=42..52` (10 deterministic seeds, 30-day virtual horizon) · `lean_toolchain=leanprover/lean4:v4.36.0` (Zero Mathlib) · `cedar-policy=4.15.0` · `cedar-policy-symcc=0.9.1` · `cvc5 1.3.1` (Ubuntu/macOS/Windows CI) · Rust Workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`, `clippy.toml` `HashMap`/`HashSet` ban) · `iroh=1.7.0` / `iroh-gossip=0.101` / `iroh-mdns-address-lookup=0.6.1`

---

## 1. Acceptance Target Scorecard (`v0.0.5`)

| Acceptance Target | Requirement | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **Lean 4 Formal Soundness (`lean/`)** | 10 core theorems (incl. `root_rotation_soundness`), 0 `sorry`, 0 Mathlib, 0 warnings | **10 / 10** locked theorems, **0 / 10 `Classical.choice`** (100% constructive), **3 / 10 zero-axiom (`[]`)**, 6 / 10 `[propext]`, 1 / 10 `[propext, Quot.sound]`, **-71 LOC** golfed (`3,400` total LOC), 0 warnings (11 strict linters), **24.31 s** clean build; hashing treated abstractly via `UnforgeabilityInvariant` | **PASS** |
| **Golden Vector & Crypto Bridge Parity (Gate 5a)** | `>= 620` cases (`schemaVersion: "3.0.0"`) + real Ed25519/BLAKE3 bridge, 100% parity | **632 / 632** Lean golden vectors (`103` `Permit`, `529` `Deny`, **23 / 23** `DenyReason`s, `SHA-256: 7127F6...A3CE`) verifying symbolic kernel + raw-numeric Cedar authorizer, plus **18 / 18** real Ed25519/BLAKE3 `CapabilityBundle`, `CompactCborBundle`, and signed root-recovery bridge flows at 100% parity | **PASS** |
| **Shrunk Cedar TCB & SMT Verification (Gate 5b)** | Raw numeric & root-epoch bounds enforced directly in Cedar + exhaustive truth-table + `cvc5` SymCC proofs | **19** strictly validated rules (3 `permit` + 16 pairwise-disjoint `forbid`) enforcing raw depth, expiry, quorum, distance, witness-age, user-presence freshness, root-epoch rollback/staleness, equivocation freeze, recovery-window delay, and `Low`/`Medium` grandfathering; **10,752-case** Cartesian truth-table + 23/23 `DenyReason` parity + live `cedar-policy-symcc 0.9.1` (`cvc5`) proofs of all 3 invariants enforced on Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1` | **PASS** |
| **Compact Wire Frame Budget** | `< 480 B` warm CBOR (no presence), `< 600 B` warm CBOR (+ presence), `< 1,200 B` cold DAG-CBOR (depth-2 + 2 witnesses) | **452 B** warm CID-referenced `CompactCborBundle` without presence (`<= 2` BLE 5.4 DLE PDUs; **458 B** on Iroh wire); **568 B** warm `CompactCborBundle` with signed `UserPresenceAttestation` (`+116 B`; **574 B** on Iroh wire); **1,177 B** cold self-contained DAG-CBOR with presence (**1,183 B** on Iroh wire); **214 B** `0x05` blobs-only hydration; **256 B** fixed-size encrypted `BlindedGossipEnvelope` (all 5 delta types); **4,819 B** A2A JSON-RPC | **PASS** |
| **End-to-End Admission Latency (`depth <= 10`)** | `p99 < 3.0 ms` on host CPU & calibrated edge model (incl. signed user-presence + 19-rule raw-numeric Cedar) | **1.177 ms** host-CPU Criterion mean (`[1.155, 1.202] ms`) at depth 10; **2.171 ± 0.015 ms** calibrated edge-model `p99` at depth 10 | **PASS** |
| **Memory Safety & Multi-Seed Determinism (Gate 4a/4b)** | `#![forbid(unsafe_code)]`, `HashMap`/`HashSet` ban, Miri `-Zmiri-many-seeds=0..16` | Enforced across all **5** workspace crates (`crates/clippy.toml` bans `HashMap`/`HashSet` except Cedar `Entity::new` FFI); Miri strict-isolation + 16 entropy seeds PASS on `sim-core --lib` (`5/5 × 16 = 80` runs) and `sim-channel --lib` (`8/8 × 16 = 128` runs) with pinned byte-identical digests | **PASS** |
| **Byte-Identical Deterministic Replay (Gate 6)** | Identical SHA-256 across repeated `--seed 42 --plots` runs | **12 / 12** CSV, JSONL, and SVG artifacts (all 6 CSVs incl. `root_recovery.csv`, `incident_traces.jsonl`, and all 5 SVGs incl. `charts/root_recovery.svg`) verified 100% byte-identical | **PASS** |
| **Live Offline Transport & Cross-Platform CI (Gates 8–9)** | 3-OS CI + twin PS1/POSIX scripts + hygiene + live offline Iroh 1.7 (`mesh-iroh`) | `.github/workflows/ci.yml` (`ubuntu-latest`, `macos-latest`, `windows-latest` + Miri + `cvc5 1.3.1`), `mesh-iroh` **31 / 31** tests (`13/13` unit, `17/17` `loopback_e2e`, `1/1` live `lan_mdns`, 0 relays, 0 AGPL deps), 0 hygiene hits | **PASS** |

---

## 2. Owner-Root Recovery, Rotation & Proof Hardening (`v0.0.5` Summary)

Wave 5 (`v0.0.5`) closes the owner-root single-point-of-failure seam while strengthening the constructive proof base, Cedar policy kernel, live offline Iroh transport, and multi-seed fault evaluation:

1. **10th Constructive Lean Theorem (`root_rotation_soundness`) + Zero-Axiom Proof Golfing:** Extended the zero-Mathlib Lean 4.36 specification with `RootManifest`, `RootTransition`, `GuardianClass` (`Human` | `Device`), `RecoveryVeto`, `RootFaultEvidence`, **23** canonical `DenyReason` variants, and Theorem 10 (`DaemonSpec.root_rotation_soundness`). Subsequent proof golfing reduced `lean/DaemonSpec/*.lean` by **-71 LOC** (`3,471 → 3,400`), eliminated `propext` from Theorems 4 (`equivocation_detectable`) and 6 (`causal_anchoring_required`) to reach **3/10 completely axiom-free (`[]`) theorems** and **0/10 `Classical.choice`**, while preserving bit-identical **632** golden vectors (`schemaVersion: "3.0.0"`).
2. **Mandatory BLAKE3 Successor Commitment & Dual-Path Offline Root Recovery (`mesh-iroh` + `sim-core`):**
   - **Mandatory Non-Zero Successor Commitment:** Every genesis and rotated `RootTrustManifest` must commit to an offline pre-generated successor root key via `blake3(b"daemon-mesh/root-successor/v1" || successor_pubkey)`. Zero commitments are rejected fail-closed.
   - **Instant `0`-Epoch Successor Fast Path (`RootSuccessorRotation`):** Revealing the pre-committed successor public key (with optional retiring-root countersignature) advances `root_epoch -> root_epoch + 1` immediately with zero challenge delay and enforces explicit re-signed `EnrollmentRecord` carry-forward (`carry_forward_devices` / `carry_forward_guardians`), immediately dropping omitted devices from `KeyRegistry`, `trusted_witnesses`, `trusted_authenticators`, and `CidCache`.
   - **Mixed `Human` + `Device` Guardian Quorum Recovery (`GuardianRecoveryProposal`):** When the pre-committed successor key is unavailable (e.g., lost owner key), recovery requires a threshold quorum containing **at least one `Human` guardian AND at least one `Device` guardian** (homogeneous device-only or human-only subsets are rejected fail-closed) across a checkpoint-epoch challenge window (`recovery_delay_epochs = 72`, ~3 days at 1-hour checkpoints, zero wall-clock dependency). During the window, `Tier::High` intents are deterministically frozen with `Deny(RecoveryPending)`.
   - **Old-Root Veto Burn, Cooldown & Equivocation Freeze:** The active root can invoke `apply_recovery_veto` during the challenge window to burn the pending proposal and CID, emit `RootFaultEvidence`, and enforce `veto_cooldown_epochs = 24`. Observing two validly signed conflicting manifests at the same `root_epoch` deterministically sets `root_equivocated = true` and freezes `Tier::High` (`Deny(RootEquivocation)`), healing deterministically via `heal_partition_with_transitions` upon a valid higher-epoch transition.
   - **Bounded Gossip Overlap & Tier-Scoped Grandfathering:** `GossipKeyRing` maintains at most `MAX_GOSSIP_OVERLAP_KEYS = 1` prior symmetric key across a bounded checkpoint-epoch window while fixed-size **256 B** `BlindedGossipEnvelope` frames carry all 5 delta types (adding `0x04 RootFaultEvidenceNotice` and `0x05 RecoveryVetoNotice`). `Tier::High` never grandfathers across root epochs (`intent_root_epoch != active_root_epoch` → `Deny(StaleRootManifest)`), whereas `Tier::Low` and `Tier::Medium` chains issued under an earlier epoch (`intent_root_epoch <= active_root_epoch`) remain grandfathered strictly until their existing capability expiry.
3. **19-Rule Shrunk-TCB Cedar 4.15 Policies & Live `cvc5` SMT Verification:** Added 5 pairwise-disjoint `forbid` rules (`forbid-root-epoch-rollback`, `forbid-stale-root-manifest`, `forbid-high-stale-intent-root-epoch`, `forbid-high-root-equivocation`, `forbid-high-recovery-pending`) directly in `policies/daemon.cedar` (3 `permit` + 16 `forbid` = **19 rules**), verified by **632/632** Lean golden vector parity, **18/18** real Ed25519+BLAKE3 crypto-bridge flows, **10,752** Cartesian truth-table combinations, and live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) proofs across Ubuntu, macOS, and Windows CI.
4. **8th Fault Scenario (`RootCompromiseRecovery`) & Honest Losing-Row Boundary Analysis:** Evaluated all 5 protocol stacks under a 24-hour WAN partition during active root-key exposure (`fault_matrix.csv`: **40 rows** = 8 scenarios × 5 stacks) plus a 7-regime × 5-partition sweep (`root_recovery.csv`: **35 rows**, `charts/root_recovery.svg`), explicitly reporting both winning regimes and hard physical/protocol losing rows (§4.2).

---

## 3. Lean 4 Formal Kernel, Golfing Delta & Axiom Audit (`lean/`)

All **ten** soundness theorems in `DaemonSpec.Soundness` are formalized without Mathlib (`Init` / `Std` only) under 11 strict Lean 4.36 linters (`lake clean && lake build`: **24.31 s**, **0 warnings**). Exported golden vectors (`schemaVersion: "3.0.0"`, **632** cases: `362` boundary + `270` fuzz, seed `20261214`) are deterministically byte-identical across repeated runs (`SHA-256: 7127F65D708D65013B5920F3B08CC34654FF93D64098DBC9D9728C7B94C1A3CE`).

### 3.1 Symbolic Abstraction vs. Real Wire Cryptography (`sim-core`)

- **Lean 4 Symbolic Layer (`DaemonSpec/Soundness.lean`):** All 10 soundness theorems treat hashing, successor commitments (`commitFn : Did -> Hash`), and signatures abstractly through `VerifyOracle` and `UnforgeabilityInvariant`—no theorem relies on collision resistance of the deterministic 53-bit FNV-1a payload-tag helper in `DolevYao.lean` (now implemented with zero-axiom structural `xorBits 8` for golden-vector serialization).
- **Rust Wire Layer (`crates/sim-core/src/crypto.rs`):** All wire payloads (`SignedDelegation`, `SignedWitnessReceipt`, `SignedEpochHeader`, `SignedRevocation`, `SignedUserPresenceAttestation`, `SignedRootManifest`, `SignedGuardianApproval`, `SignedRecoveryVeto`, `CapabilityBundle`, and `CompactCborBundle`) are cryptographically bound via domain-separated **BLAKE3** Content Identifiers (`Cid::from_domain_bytes`, `compute_successor_commitment`) and **Ed25519** signatures (`ed25519-dalek`).
- **Fail-Closed Binding Bridge (`gate_5a_real_ed25519_blake3_crypto_binding_bridge`):** Exercises **18 real Ed25519 + BLAKE3 + `CompactCborBundle` flows** in [`crates/sim-eval/tests/differential_vectors.rs`](crates/sim-eval/tests/differential_vectors.rs) (including signed `SignedRootManifest`, `SignedGuardianApproval`, `SignedRecoveryVeto`, `compute_successor_commitment` / `verify_successor_commitment`, `RootEpochRollback`, `RootEquivocation`, `RecoveryPending`, old-root `Tier::High` denied `StaleRootManifest`, and old-root `Tier::Low` grandfathered `Permit`), while all **632 Lean golden vectors** verify 100% `Decision` and **23/23** `DenyReason` parity across `sim-core` and `cedar-policy 4.15.0`.

### 3.2 `v0.0.5` Lean Golfing Delta Table (`lean/DaemonSpec/*.lean`)

Replaced `Nat.xor` in `fnvMixU64` with zero-axiom structural `xorBits 8` (bit-identical), consolidated duplicate private proof helpers in `DolevYao.lean` with zero-axiom proofs, and compressed elimination lemmas across `PolicyKernel.lean`, `StateMachine.lean`, and `Soundness.lean` (**0 dead user-authored lemmas**, **0 forbidden tokens**, **0 warnings**):

| Module | Before LOC (Stage 1) | After LOC (`v0.0.5`) | Delta | `.olean` Elaboration (Baseline → After) |
| :--- | ---: | ---: | ---: | :---: |
| `Capability.lean` | 223 | 212 | -11 | 1.7 s → 1.3 s |
| `CoPresenceDAG.lean` | 219 | 204 | -15 | 1.6 s → 1.4 s |
| `DolevYao.lean` | 242 | 290 | +48 | 1.9 s → 1.0 s |
| `ExportVectors.lean` | 1,297 | 1,297 | 0 | 6.7 s → 6.2 s |
| `PolicyKernel.lean` | 301 | 251 | -50 | 1.8 s → 1.6 s |
| `Soundness.lean` | 381 | 366 | -15 | 1.2 s → 1.2 s |
| `StateMachine.lean` | 475 | 447 | -28 | 2.1 s → 1.6 s |
| `Types.lean` | 333 | 333 | 0 | 2.9 s → 2.9 s |
| **Total (`lean/DaemonSpec/*.lean`)** | **3,471** | **3,400** | **-71** | Clean `lake clean && lake build`: **24.31 s** (27 jobs, **0 warnings** across 11 strict linters) |

*(Core specification and proof modules excluding `ExportVectors.lean`: **2,103 LOC**; `lean/scripts/audit_axioms.lean`: **264 LOC**.)*

### 3.3 Per-Theorem Axiom Delta (`lake env lean scripts/audit_axioms.lean` — 10/10 Locked)

| # | Theorem (`DaemonSpec.Soundness`) | Before Axioms (Stage 1) | After Axioms (`v0.0.5`) | Delta | Signature Lock |
| :---: | :--- | :--- | :--- | :--- | :---: |
| 1 | `attenuation_monotonic` | `[propext, Quot.sound]` | `[propext, Quot.sound]` | unchanged (`Nat.land` / `Nat.bitwise`) | LOCKED |
| 2 | `revocation_irreversible` | `[propext]` | `[propext]` | unchanged (`admit` → `Scope.entrySub`) | LOCKED |
| 3 | `quorum_co_presence_required` | `[propext]` | `[propext]` | unchanged | LOCKED |
| 4 | `equivocation_detectable` | `[propext]` | **`[]` (zero axioms)** | **`-propext` (0 axioms)** | LOCKED |
| 5 | `byzantine_quorum_isolation` | `[propext]` | `[propext]` | unchanged | LOCKED |
| 6 | `causal_anchoring_required` | `[propext]` | **`[]` (zero axioms)** | **`-propext` (0 axioms)** | LOCKED |
| 7 | `revocation_crdt_semilattice` | `[]` | **`[]` (zero axioms)** | 0 axioms | LOCKED |
| 8 | `decision_soundness_and_fail_closed` | `[propext]` | `[propext]` | unchanged | LOCKED |
| 9 | `user_presence_attested` | `[propext]` | `[propext]` | unchanged | LOCKED |
| 10 | `root_rotation_soundness` *(new in `v0.0.5`)* | `[propext]` | `[propext]` | new locked theorem | LOCKED |

**Axiom Audit Summary:** **10 / 10** locked theorem signatures verified, **0 / 10 `Classical.choice`** (100% constructive), **3 / 10 completely axiom-free (`[]`)** (up from 1 / 9 in `v0.0.4`).

---

## 4. Multi-Seed Distributed Fault-Injection Evaluation (`seeds=42..52`)

All **five** protocol stacks (`CloudOAuthA2A`, `SpiffeMtls`, `SpiffeMtlsCedar`, `LocalFabricFido`, `CandidateLocalMesh`) were evaluated over identical seeded 30-day (`720 h`) 3D daily-routine mobility schedules across 10 consecutive seeds (`42..52`, reporting **mean ± 95% CI**) spanning **eight** fault scenarios. `SpiffeMtlsCedar` serves as a controlled apples-to-apples ablation pairing `SpiffeMtls` with the exact same `cedar-policy 4.15.0` engine and typed A2A `ParamSchema` validation as `CandidateLocalMesh`.

Raw telemetry is archived in [`results/fault_matrix.csv`](results/fault_matrix.csv), [`results/root_recovery.csv`](results/root_recovery.csv), [`results/revocation_pareto.csv`](results/revocation_pareto.csv), [`results/ranging_roc.csv`](results/ranging_roc.csv), and [`results/transit_and_correlation.csv`](results/transit_and_correlation.csv).

### 4.1 Fault Matrix Summary (`results/fault_matrix.csv`, 40 Rows = 8 Scenarios × 5 Stacks)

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
| `TransitDelayAndCorrelation` | `CloudOAuthA2A` *(no distance-bound)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `TransitDelayAndCorrelation` | `SpiffeMtls` *(no distance-bound)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `TransitDelayAndCorrelation` | `SpiffeMtlsCedar` *(no distance-bound)* | 100.00 ± 0.00 | 1.0000 ± 0.0000 | 0.00 ± 0.00 | 0.0 | 50 |
| `TransitDelayAndCorrelation` | `LocalFabricFido` *(single-link HRP)* | 100.00 ± 0.00 | 0.0381 ± 0.0069 | 96.19 ± 0.69 | 0.0 | 46 |
| `TransitDelayAndCorrelation` | **`CandidateLocalMesh`** *(20 ns UWB + 2-of-3)* | **100.00 ± 0.00** | **0.0000 ± 0.0000** | **100.00 ± 0.00** | 0.0 | **0** |
| `RootCompromiseRecovery` *(new)* | `CloudOAuthA2A` *(offline-blocked)* | 17.95 ± 0.00 | 0.0000 ± 0.0000 | 100.00 ± 0.00 | 86,400.0 ± 0.0 | 0 |
| `RootCompromiseRecovery` *(new)* | `SpiffeMtls` *(faulty root CA mints SVIDs)* | 21.37 ± 0.00 | 0.8205 ± 0.0000 | 17.95 ± 0.00 | 86,400.0 ± 0.0 | 50 |
| `RootCompromiseRecovery` *(new)* | `SpiffeMtlsCedar` *(faulty root CA + Cedar)* | 21.37 ± 0.00 | 0.8205 ± 0.0000 | 17.95 ± 0.00 | 86,400.0 ± 0.0 | 50 |
| `RootCompromiseRecovery` *(new)* | `LocalFabricFido` *(direct-admin sync only)* | 100.00 ± 0.00 | 0.2607 ± 0.0028 | 73.93 ± 0.28 | 900.0 ± 0.0 | 50 |
| `RootCompromiseRecovery` *(new)* | **`CandidateLocalMesh`** *(0-ep successor + gossip)* | **100.00 ± 0.00** | **0.0085 ± 0.0000** | **99.15 ± 0.00** | **900.0 ± 0.0** | **10** |

**Key Findings & Ablation Analysis:**
- **Owner-Root Rotation During a 24h WAN Partition (`RootCompromiseRecovery`):** `CandidateLocalMesh` maintains **100.00%** availability for valid grandfathered `Tier::Low` intents while propagating the epoch-1 successor rotation via encrypted mesh gossip (`900.0 s` half-life, **99.15%** containment, **10** logged physical gossip-lag incidents across 10 seeds — 1 per seed before epoch-1 reaches `OFFICE_WORKSTATION`). By contrast, `LocalFabricFido` relies on direct-admin sync (`73.93 ± 0.28%` containment, `0.2607` FAR), `SpiffeMtls` / `SpiffeMtlsCedar` suffer `0.8205` FAR (`17.95%` containment) because the faulty root CA continues minting SVIDs during the 24h WAN partition while legitimate workloads drop to `21.37%` availability, and `CloudOAuthA2A` achieves `100.00%` containment only by failing offline (`17.95%` availability).
- **Controlled Cedar Ablation (`SpiffeMtlsCedar` vs. `CandidateLocalMesh`):** Adding `cedar-policy 4.15.0` + typed A2A `ParamSchema` validation to `SpiffeMtls` brings `OutOfBoundsIntent` containment from `35.80%` to **100.00%** (`0` incidents), confirming parameter-guard enforcement comes from Cedar + `ParamSchema`. However, `SpiffeMtlsCedar` still fails `WanOutage24h` (`3.07%` availability), `RangingErrorSweep` (`1.0000` FAR), `SyntheticHistoryCompression` (`1.0000` FAR), `TransitDelayAndCorrelation` (`1.0000` FAR), `RootCompromiseRecovery` (`17.95%` containment, `86,400 s` half-life), `CompromisedNodeIsolation` quarantine latency (`13,800 s` vs. `360 s`), and `DeviceLossRevocation` (`86,400 s` half-life vs. `255.0 s`).
- **Zero-Accept Invariant (`SyntheticHistoryCompression`) & Byzantine Fault Quarantine (`CompromisedNodeIsolation`):** Directly mirror Lean Theorems 4 and 6; unwitnessed local epoch sequences achieve `0.0000` FAR (`100.00%` containment), and encrypted CRDT gossip propagates signed `FaultEvidence` in **360.0 s** (38.3× faster than the `13,800 s` baseline horizon) with **100.00%** containment and zero incidents.

### 4.2 Owner-Root Recovery Regime Sweep & Honest Losing Rows (`results/root_recovery.csv`, 35 Rows)

Across all 10 seeds (`42..52`), `sim-eval` sweeps **7 recovery regimes** across **5 partition durations** (`0, 6, 24, 72, 168 h`) to quantify both winning fast-path / guardian-quorum behavior and the exact physical and protocol boundaries where recovery loses or degrades:

| Regime | Path (`Window`) | Partition (h) | Exposure Window (h, mean ± 95% CI) | Owner Containment % (mean ± 95% CI) | `Tier::High` Freeze % | Unauthorized Recovery % | Recovery Heal % |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OwnerSuccessorFastPath` | `SuccessorReveal_0ep` (`0 ep`) | `0` | `0.00 ± 0.00` | **`100.00 ± 0.00`** | `0.00%` | `0.00%` | `100.00%` |
| `OwnerSuccessorFastPath` | `SuccessorReveal_0ep` (`0 ep`) | `6 / 24 / 72 / 168` | `0.00 ± 0.00` | **`99.56 ± 0.00`** | `0.00%` | `0.00%` | `100.00%` |
| `ByzantineRootHolder_SuccessorRace` | `SuccessorReveal_0ep` (`0 ep`) | `0` | `0.85 ± 0.28` | `98.17 ± 0.46` | `0.00%` | `0.00%` | `100.00%` |
| `ByzantineRootHolder_SuccessorRace` | `SuccessorReveal_0ep` (`0 ep`) | `6` | `1.35 ± 0.30` | `97.34 ± 0.50` | `0.00%` | `0.00%` | `100.00%` |
| `ByzantineRootHolder_SuccessorRace` | `SuccessorReveal_0ep` (`0 ep`) | `24` | `1.28 ± 0.29` | `97.47 ± 0.48` | `0.00%` | `0.00%` | `100.00%` |
| `ByzantineRootHolder_SuccessorRace` | `SuccessorReveal_0ep` (`0 ep`) | `72` | `1.30 ± 0.28` | `97.43 ± 0.47` | `0.00%` | `0.00%` | `100.00%` |
| `ByzantineRootHolder_SuccessorRace` | `SuccessorReveal_0ep` (`0 ep`) | `168` | `1.63 ± 0.25` | `96.89 ± 0.41` | `0.00%` | `0.00%` | `100.00%` |
| **`ByzantineRootHolder_IsolatedPartition`** *(Losing Row)* | `SuccessorReveal_0ep` (`0 ep`) | `0` | `0.70 ± 0.30` | `99.12 ± 0.16` | `0.00%` | `0.00%` | `100.00%` |
| **`ByzantineRootHolder_IsolatedPartition`** *(Losing Row)* | `SuccessorReveal_0ep` (`0 ep`) | `6` | `5.00 ± 0.00` | `96.89 ± 0.00` | `0.00%` | `0.00%` | `100.00%` |
| **`ByzantineRootHolder_IsolatedPartition`** *(Losing Row)* | `SuccessorReveal_0ep` (`0 ep`) | `24` | `23.00 ± 0.00` | `87.56 ± 0.00` | `0.00%` | `0.00%` | `100.00%` |
| **`ByzantineRootHolder_IsolatedPartition`** *(Losing Row)* | `SuccessorReveal_0ep` (`0 ep`) | `72` | `71.00 ± 0.00` | `62.69 ± 0.00` | `0.00%` | `0.00%` | `100.00%` |
| **`ByzantineRootHolder_IsolatedPartition`** *(Losing Row)* | `SuccessorReveal_0ep` (`0 ep`) | `168` | **`167.00 ± 0.00`** | **`12.95 ± 0.00`** | `0.00%` | `0.00%` | `100.00%` |
| **`ByzantineRootHolder_GuardianRace_NoSuccessor`** *(Losing Row)* | `GuardianQuorum_72ep` (`72 ep`) | `0` | **`192.00 ± 0.00`** | **`0.00 ± 0.00`** | `0.00%` | `0.00%` | **`0.00%`** |
| **`ByzantineRootHolder_GuardianRace_NoSuccessor`** *(Losing Row)* | `GuardianQuorum_72ep` (`72 ep`) | `6` | **`192.00 ± 0.00`** | **`0.00 ± 0.00`** | `40.00 ± 32.01%` | `0.00%` | **`0.00%`** |
| **`ByzantineRootHolder_GuardianRace_NoSuccessor`** *(Losing Row)* | `GuardianQuorum_72ep` (`72 ep`) | `24 / 72` | **`192.00 ± 0.00`** | **`0.00 ± 0.00`** | `100.00%` | `0.00%` | **`0.00%`** |
| **`ByzantineRootHolder_GuardianRace_NoSuccessor`** *(Losing Row)* | `GuardianQuorum_72ep` (`72 ep`) | `168` | `75.90 ± 1.19` | `60.16 ± 0.61` | `100.00%` | `0.00%` | `100.00%` |
| `GuardianQuorumRecovery_LostRoot` | `GuardianQuorum_72ep` (`72 ep`) | `0` | `75.70 ± 0.59` | `100.00 ± 0.00` | `100.00%` | `0.00%` | `100.00%` |
| `GuardianQuorumRecovery_LostRoot` | `GuardianQuorum_72ep` (`72 ep`) | `6 / 24 / 72 / 168` | `78 / 96 / 144 / 240` | `100.00 ± 0.00` | `100.00%` | `0.00%` | `100.00%` |
| `SplitBrainPartition` | `SplitBrainConflict_Heal` (`72 ep`) | `0 / 6 / 24 / 72 / 168` | `0 / 6 / 24 / 72 / 168` | `100.00 ± 0.00` | **`100.00%`** | `0.00%` | **`100.00%`** |
| `MixedGuardianQuorum_HomogeneousRejected` | `HomogeneousSubset_FailClosed` (`72 ep`) | `0 / 6 / 24 / 72 / 168` | `0.00 ± 0.00` | `100.00 ± 0.00` | `100.00%` | **`0.00%`** | **`100.00%`** |

*(All 35 exact per-partition rows with 6-decimal precision are stored in [`results/root_recovery.csv`](results/root_recovery.csv).)*

**Honest Losing-Row Interpretation:**
- **`ByzantineRootHolder_IsolatedPartition` (Physical Isolation Lower Bound):** Under total WAN + local-encounter isolation, no offline protocol can deliver an epoch-1 rotation to an unreachable device until connectivity resumes; exposure grows linearly (`5 → 23 → 71 → 167 h`) and containment falls to **`12.95%`** at `168 h` (healing `100.00%` once the partition ends).
- **`ByzantineRootHolder_GuardianRace_NoSuccessor` (Why Mandatory Successor Commitments Matter):** When the owner does not hold the pre-committed successor key while a Byzantine holder of the active root key remains reachable, the faulty root holder uses the legitimate `apply_recovery_veto` mechanism to burn guardian recovery attempts before `72` epochs elapse (**`0.00%`** containment, **`0.00%`** heal, **`192.00 h`** exposure at `0, 6, 24, 72 h`, though `Tier::High` freezes at `100.00%` during `24/72 h` prior to veto delivery). Only at `168 h > 72 h` isolation does the owner partition complete guardian recovery unvetoed (`75.90 ± 1.19 h` exposure, `60.16 ± 0.61%` containment, `100.00%` heal). This trade-off is fundamental to veto-protected guardian recovery and directly motivates `v0.0.5`'s mandatory offline BLAKE3 successor commitment (`0`-epoch fast path: `96.89%–98.17%` containment even under an active race).
- **`SplitBrainPartition` & `MixedGuardianQuorum_HomogeneousRejected`:** Conflicting same-epoch manifests deterministically trigger **`100.00%`** `Tier::High` freeze (`Deny(RootEquivocation)`) across all 5 partition durations and heal **`100.00%`** upon observing a verified epoch-2 transition (honest pre-heal exposure equals `partition_hours`). Homogeneous Device-only and Human-only guardian subsets achieve **`0.00%`** unauthorized recovery across all 5 partitions, while mixed `Human` + `Device` quorums succeed **`100.00%`** after `72` unvetoed epochs.

![Root Rotation Exposure Window & Owner Containment across Recovery Regimes](results/charts/root_recovery.svg)

### 4.3 Transit-Delay Distance-Bounding & Correlated Multipath Quorum (`results/transit_and_correlation.csv`)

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

#### Correlated Multipath 2-of-3 Quorum Degradation (`correlated_quorum_far`)

| Latent Correlation `ρ` | `BaselineHrp_2of3` (`p=0.04`) Empirical FAR (mean ± 95% CI) | `BaselineHrp_2of3` Analytical FAR | `TimeHoppedDsTwr_2of3` (`p=1e-4`) Empirical FAR (mean ± 95% CI) | `TimeHoppedDsTwr_2of3` Analytical FAR |
| ---: | ---: | ---: | ---: | ---: |
| `0.00` *(i.i.d.)* | `0.004550 ± 0.000882` | `4.67 × 10⁻³` | `0.000000 ± 0.000000` | `3.00 × 10⁻⁸` |
| `0.25` *(low)* | `0.011050 ± 0.000826` | `1.12 × 10⁻²` | `0.000000 ± 0.000000` | `7.29 × 10⁻⁷` |
| `0.50` *(moderate)* | `0.019925 ± 0.000864` | `1.99 × 10⁻²` | `0.000010 ± 0.000020` | `6.48 × 10⁻⁶` |
| `0.75` *(high)* | `0.028625 ± 0.001987` | `2.97 × 10⁻²` | `0.000020 ± 0.000026` | `3.11 × 10⁻⁵` |
| `0.95` *(near-coherent)* | `0.039625 ± 0.002319` | `3.79 × 10⁻²` | `0.000030 ± 0.000030` | `8.12 × 10⁻⁵` |

![Transit-Delay Distance-Bounding Acceptance & Correlated Multipath 2-of-3 Quorum FAR](results/charts/transit_and_correlation.svg)

### 4.4 Stochastic Ranging Reliability, Stratified `p_far` Sweep & ROC (`results/ranging_roc.csv`)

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

### 4.5 Revocation Convergence & TTL Exposure Pareto (`results/revocation_pareto.csv`)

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

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

---

## 5. Microbenchmarks: Admission Latency, Compact Wire Profiles & PHY Framing

### 5.1 Real Host-CPU Criterion Benchmarks (`cargo bench -p sim-eval`, 100 samples)

Measured full end-to-end admission (`admission_latency.rs`: A2A JSON-RPC decode, DAG-CBOR decode, BLAKE3 CID + `ed25519-dalek` signature verification over delegation chain, 2 proximity witnesses, and signed `UserPresenceAttestation`, `sim-core` causal/quorum/attenuation/root-epoch checks, and 19-rule raw-numeric `cedar-policy 4.15.0` evaluation) alongside four wire profiles (`wire_budget.rs`, `2` proximity witnesses):
1. **`CompactCborBundle` (No Presence — `Tier::Low`/`Medium`):** Canonical RFC 8949 DAG-CBOR with integer map keys (`0..=6`) and 32-byte BLAKE3 CID references (**452 B** at depth 2).
2. **`CompactCborBundle` (+ Signed `UserPresenceAttestation` — `Tier::High`):** Identical compact profile carrying the challenge-bound Ed25519 user-presence attestation (`+116 B`, **568 B** at depth 2).
3. **`CapabilityBundle` (Cold Self-Contained DAG-CBOR + Presence):** Canonical RFC 8949 DAG-CBOR with explicit per-artifact CIDs (**1,177 B** at depth 2).
4. **`JsonRpcIntentFrame` (A2A v1.0 JSON-RPC 2.0 + Presence):** Full JSON-RPC envelope (**4,819 B** at depth 2).

| Delegation Depth | Criterion End-to-End Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 (`latency_and_bytes.csv`) | Compact CBOR (No Pres.) | Compact CBOR (+ Pres.) | Cold DAG-CBOR (+ Pres.) | Full A2A JSON-RPC | Codec Round-Trip (No-Pres / +Pres / DAG-CBOR / JSON-RPC) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **1** | **481.08 µs** `[473.86, 488.92] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **478 B** | **936 B** | 3,935 B | `19.04` / `33.49` / `27.89` / `36.70 µs` |
| **2** | *(interpolated ~581 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** (`< 480 B`) | **568 B** (`< 600 B`) | **1,177 B** (`< 1,200 B`) | 4,819 B | `26.32` / `38.95` / `31.62` / `44.45 µs` |
| **3** | **680.16 µs** `[666.42, 693.76] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **658 B** | 1,418 B | 5,699 B | `37.02` / `43.76` / `39.43` / `52.60 µs` |
| **5** | **775.78 µs** `[765.72, 787.15] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | **838 B** | 1,900 B | 7,420 B | `41.91` / `59.61` / `57.25` / `73.02 µs` |
| **10** | **1,176.5 µs** `[1,154.6, 1,201.9] µs` | `1,788.27` / `2,053.04` / **`2,171.36 µs`** | **1,172 B** | **1,288 B** | 3,105 B | 11,790 B | — |
| **20** | **1,967.8 µs** `[1,930.7, 2,012.3] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | **2,188 B** | 5,515 B | 20,486 B | — |

On the live `mesh-iroh` QUIC transport (`DAEMON_AUTH_ALPN`), adding the 3 B binary frame header + 3 B `InvokeMeta` (optional root/manifest epoch fields add 0 bytes when unset) yields **458 B** (warm `0x01`, no presence), **574 B** (warm `0x01`, with signed `UserPresenceAttestation`), **1,183 B** (cold `0x02`, with signed presence), **214 B** (`0x05 HydrateBlobs` 1-RTT blobs-only follow-up), and exact **256 B** fixed-size `BlindedGossipEnvelope` frames across all 5 gossip delta variants (including `RootFaultEvidenceNotice` and `RecoveryVetoNotice`).

### 5.2 Link-Layer PHY Framing & Fragmentation Table (Depth-2 + 2 Witnesses)

| Link-Layer Radio / PHY Profile | Max Link Frame / PDU | Approx. Usable Payload / Frame | Warm CBOR No-Pres (`452 B`) | Warm CBOR +Pres (`568 B`) | Cold DAG-CBOR +Pres (`1,177 B`) | Full A2A JSON-RPC (`4,819 B`) |
| :--- | ---: | ---: | :---: | :---: | :---: | :---: |
| **IEEE 802.15.4z BPRF** *(Base PRF UWB)* | 128 B PSDU | ~102 B (after MAC + MIC) | 5 frames | 6 frames | 12 frames | 48 frames |
| **IEEE 802.15.4z HPRF** *(High PRF UWB)* | 4,096 B PSDU | ~4,060 B | **1 frame** | **1 frame** | **1 frame** | 2 frames |
| **BLE 5.4 DLE** *(LE Data Length Extension)* | 251 B LL PDU | ~244 B (L2CAP/ATT) | **2 PDUs** | **3 PDUs** | 5 PDUs | 20 PDUs |
| **Thread / 6LoWPAN** *(IEEE 802.15.4 MAC)* | 127 B MAC | ~88 B (6LoWPAN IPHC/UDP) | 6 fragments | 7 fragments | 14 fragments | 55 fragments |
| **Wi-Fi Aware / Wi-Fi 6E** *(IEEE 802.11ax)* | 1,500 B MTU / 2,304 B MSDU | ~1,460 B (TCP/UDP) | **1 frame** | **1 frame** | **1 frame** | 4 frames |

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

---

## 6. Structured Incident Trace Audit (`results/incident_traces.jsonl`)

Across all 10 seeds (`42..52`) and all **8** fault scenarios, `sim-eval` logged **6,496** structured JSONL counterexample traces recording virtual nanosecond timestamp, scenario, stack, 3D coordinates, capability CIDs, witness receipts, and Cedar `PolicyReceipt`:

| Stack | `WanOutage24h` | `RangingErrorSweep` | `CompromisedNodeIsolation` | `SyntheticHistoryCompression` | `OutOfBoundsIntent` | `DeviceLossRevocation` | `TransitDelayAndCorrelation` | `RootCompromiseRecovery` | **Total Incidents** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `CloudOAuthA2A` | 2,039 | 50 | 50 | 50 | 50 | 30 | 50 | 0 | **2,319** |
| `SpiffeMtls` | 1,638 | 50 | 50 | 50 | 50 | 30 | 50 | 50 | **1,968** |
| `SpiffeMtlsCedar` | 1,638 | 50 | 0 | 50 | 0 | 30 | 50 | 50 | **1,868** |
| `LocalFabricFido` | 0 | 50 | 25 | 50 | 50 | 30 | 46 | 50 | **301** |
| **`CandidateLocalMesh`** | **0** | **0** | **0** | **0** | **0** | **30** | **0** | **10** | **40** |

`CandidateLocalMesh` reduces total logged incidents across all 8 scenarios by **98.3%** vs. `CloudOAuthA2A`, **98.0%** vs. `SpiffeMtls`, **97.9%** vs. `SpiffeMtlsCedar`, and **86.7%** vs. `LocalFabricFido`, with residual incidents strictly bounded by physical encounter propagation lag during total WAN disconnect (`DeviceLossRevocation` and `RootCompromiseRecovery`).

### 6.1 Explicit Architectural & Evaluation Boundaries (`v0.0.5`)

- **Physical UWB Radio Hardware Boundary (`RangingSensor` HAL):** Live `mesh-iroh` enforces real Ed25519 signing, QUIC channel binding, and a 2-step timed nonce-echo bound (`rtt_ns <= max_bound_rtt_ns`) over `DAEMON_WITNESS_ALPN`, while physical sub-nanosecond IEEE 802.15.4z UWB Time-of-Flight hardware measurement remains isolated behind the `RangingSensor` HAL trait. Software QUIC RTT (`~5 ms`) filters coarse WAN/proxy latency only and cannot substitute for physical UWB distance-bounding hardware (`20 ns` / `3 m`).
- **Offline Partition & Guardian-Race Boundaries:** Under hard zero-encounter isolation, offline gossip cannot deliver revocations or root rotations until encounters resume (`ByzantineRootHolder_IsolatedPartition` drops to `12.95%` containment at `168 h`; sparse-encounter revocation half-life is `26,130 ± 239 s` vs. `255 ± 63 s` dense). Likewise, without a pre-committed offline successor key, an active Byzantine holder of the current root key can veto guardian recovery attempts before `72` epochs elapse (`ByzantineRootHolder_GuardianRace_NoSuccessor`: `0.00%` heal for `0..72 h` partitions), making the mandatory BLAKE3 successor commitment essential for fast-path recovery.
- **Insider-vs-External Metadata-Privacy Boundary (`BlindedGossipEnvelope`):** Fixed-size **256 B** authenticated-encrypted gossip envelopes conceal cleartext DIDs, epoch sequence numbers, delta types, and revocation/veto targets from passive external LAN/link observers, and reject unauthenticated traffic before acquiring any internal lock. Enrolled mesh devices holding `mesh_gossip_key` (or the bounded 1-key overlap ring during root rotation) can decrypt gossip deltas, and link-layer traffic-analysis metadata (UDP/QUIC packet timing, burst cadence, mDNS announcements) remains outside the envelope's confidentiality boundary.
- **Curated Crypto-Bridge Flows (18) vs. Symbolic Golden Vectors (632):** `gate_5a_real_ed25519_blake3_crypto_binding_bridge` exercises **18** real Ed25519 + BLAKE3 + `CompactCborBundle` + signed root-recovery flows, while all **632 Lean golden vectors** verify 100% parity across the symbolic Lean 4 kernel, Rust `sim-core`, and 19-rule raw-numeric `cedar-policy 4.15.0`.

---

## 7. Verification Suite Summary (Gates 0–9)

Executed end-to-end via [`scripts/ci_gate.ps1`](scripts/ci_gate.ps1) (with POSIX parity in [`scripts/ci_gate.sh`](scripts/ci_gate.sh) and 3-OS + Miri + live `cvc5` automation in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Gate | Description | Result |
| :--- | :--- | :---: |
| **Gate 0** | Verified-core clean working-tree & `v0.0.5` tag immutability check (`lean/`, `crates/sim-core/`, `crates/sim-policy/`, `policies/`, `vectors/`) | **PASS** |
| **Gate 1** | Lean 4 build (`leanprover/lean4:v4.36.0`, zero Mathlib, zero warnings) | **PASS** (0 warnings) |
| **Gate 2** | Static forbidden-token scan + `audit_axioms.lean` (**10** locked constructive theorem signatures, **0/10 `Classical.choice`**, **3/10 zero-axiom `[]`**) | **PASS** |
| **Gate 3** | `lake exe export_vectors` determinism & tracked golden vector parity (`schemaVersion: "3.0.0"`, `632` vectors) | **PASS** (`SHA256=7127F6...A3CE`) |
| **Gate 4a** | `#![forbid(unsafe_code)]` on all 5 crates, `crates/clippy.toml` (`HashMap`/`HashSet` ban), `cargo fmt`, `clippy -D warnings`, `cargo test --workspace` (incl. `proptest` & 10,752-case Cedar truth table) | **PASS** |
| **Gate 4b** | `MIRIFLAGS="-Zmiri-many-seeds=0..16"` on `sim-core --lib` (`5/5 × 16`) & `sim-channel --lib` (`8/8 × 16`) | **PASS** (0 UB; pinned byte-identical digests across 16 entropy seeds) |
| **Gate 5a** | Differential verification (`differential_vectors`): **632/632** Lean golden vectors + **18/18** real Ed25519/BLAKE3 crypto-binding & root-recovery bridge flows across `sim-core` + `cedar-policy 4.15.0` | **PASS** (23/23 `DenyReason`s) |
| **Gate 5b** | `cedar-policy-symcc 0.9.1` SMT policy invariants (`--features symcc`) over all **19** rules (raw numeric bounds, root-epoch guards, 64-bit Long overflow safety) | **PASS** *(live `cvc5` SMT proofs of all 3 invariants enforced on Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1`)* |
| **Gate 6** | Byte-identical replay (`--release --seed 42 --plots` × 2) across all **12** CSV/JSONL/SVG artifacts | **PASS** (12/12 exact SHA-256 matches) |
| **Gate 7** | Criterion microbenchmarks (`admission_latency` + `wire_budget`, asserting exact `452 B` no-presence, `< 600 B` with presence, `< 1,200 B` cold DAG-CBOR) | **PASS** |
| **Gate 8** | 3-OS workflow validation, twin PS1/POSIX script parity, and automated scope-terminology hygiene scan | **PASS** (0 hits) |
| **Gate 9** | Live offline Iroh 1.7 transport & encrypted gossip verification (`mesh-iroh`: offline posture check, `clippy -D warnings`, `17/17` `loopback_e2e`, `1/1` live `lan_mdns`) | **PASS** |

---

## 8. Calibration Notes & Academic References

Latency parameters, stochastic UWB ranging error distributions, correlated multipath quorum bounds, attenuated delegation semantics, CRDT convergence mechanics, and Cedar formal policy verification properties are grounded in peer-reviewed distributed-systems, formal-verification, and stochastic-channel-reliability literature:

- **Delegation Chain Verification & Edge Authorization Budgets:** `arXiv:2612.00103` (delegation verification latency across chain depths 1–20: `0.60–3.28 ms`), `arXiv:2603.24775` (compact Rust verification core baseline: `0.049 ms`), `arXiv:2609.06500` (decentralized attenuated capability delegation and offline verification models).
- **Formal Policy Verification & Authorization Semantics:** `arXiv:2403.04651` (Cedar authorization language formal verification and SMT-backed policy analysis), `arXiv:2407.01688` (formal reasoning for fine-grained capability and policy guards), `arXiv:2612.03493` (typed inter-agent intent framing and deterministic policy enforcement), `arXiv:2612.14398` (verifiable local-first agent authorization boundaries).
- **Stochastic Physical-Layer Ranging & Proximity Quorums:** `arXiv:2111.05313` (IEEE 802.15.4z HRP UWB stochastic distance-bounding error characterization and false-acceptance bounds), `arXiv:2406.06252` (time-hopped DS-TWR ranging reliability with `p_far < 0.0001` and leading-edge detection threshold modeling), `arXiv:2104.11042` (empirical indoor UWB LOS/NLOS multipath attenuation across `0..20 dB` and direct-path shadowing error models).
- **Causal History DAGs, Equivocation Detection & CRDT Anti-Entropy Convergence:** `arXiv:2608.04957` (decentralized physical-witnessing co-presence proofs), `arXiv:2607.10305` (Byzantine CRDT grow-only set of offline-verifiable equivocation proofs), `arXiv:2402.08068` (hash-pointer DAG CRDT equivocation detection), `arXiv:2504.08048` (equivocation-free DAG consensus bounds), `arXiv:2605.00065` (compact edge Merkle log verification and wire footprint).
