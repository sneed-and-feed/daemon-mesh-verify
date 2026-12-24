# Verification & Benchmark Results: Offline-First, Post-Quantum-Ready Inter-Daemon Capability, Co-Presence & Owner-Root Recovery Protocol (`v0.0.7`)

> **Provenance:** `seeds=42..52` (10 deterministic seeds, 30-day virtual horizon) · `lean_toolchain=leanprover/lean4:v4.36.0` (Zero Mathlib, full 256-bit `Hash`) · `cedar-policy=4.15.0` · `cedar-policy-symcc=0.9.1` · `cvc5 1.3.1` (Ubuntu/macOS/Windows CI) · `kani-verifier=0.69.0` / `CBMC 6.11.0` (CaDiCaL) · Rust Workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`, `clippy.toml` `HashMap`/`HashSet` ban, opt-in `fips204=0.5.2` ML-DSA-44) · `iroh=1.7.0` (`X25519MLKEM768` + RFC 5705 TLS 1.3 EKM) / `iroh-gossip=0.101` / `iroh-mdns-address-lookup=0.6.1`

---

## 1. Acceptance Target Scorecard (`v0.0.7`)

| Acceptance Target | Requirement | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **Lean 4 Formal Soundness & 256-Bit `Hash` (`lean/`)** | 30 locked constructive theorems (`Soundness`, `NonVacuity`, `EnvelopeSpec`, `SessionAutomata`, `KeyRotation`), full 256-bit `Hash`, 0 `sorry`, 0 Mathlib, 0 warnings | **30 / 30** signature-locked theorems with **0 proof changes**, **0 / 30 `Classical.choice`** (100% constructive), **8 / 30 zero-axiom (`[]`)**, 20 / 30 `[propext]`, 2 / 30 `[propext, Quot.sound]`; `HASH_MASK_53` / `% 0x20000000000000` removed; `5,186 LOC` across `lean/DaemonSpec/*.lean`, 0 warnings across 11 strict linters | **PASS** |
| **Golden, Protocol & Crypto Bridge Parity (Gate 5a)** | `>= 620` full-256-bit golden vectors (`v4.0.0`) + `>= 28` `v0.0.6` protocol vectors (`v1.0.0`) + 18 Ed25519/BLAKE3 flows | **632 / 632** Lean golden vectors (`schemaVersion: "4.0.0"`, `SHA-256: 446265...7583`, **23 / 23** `DenyReason`s), **28 / 28** `v0.0.6` protocol vectors (`SHA-256: 07D33A...7DA17`: 8 envelope + 10 auth hydration + 10 witness echo), and **18 / 18** real Ed25519/BLAKE3 bridge flows at 100% parity | **PASS** |
| **Frozen Cedar TCB & Multi-Tier SMT (Gate 5b)** | Frozen 19-rule Cedar policy + exhaustive truth-table + `cvc5` SymCC proofs for Low/Med/High + orthogonal `PqEnforcementPolicy` | **19** frozen schema-validated rules (3 `permit` + 16 pairwise-disjoint `forbid`), **10,752-case** Cartesian truth-table + 23/23 `DenyReason` parity, and **5 / 5** live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT suites proving exact equivalence & safety across **`InvokeLow`**, **`InvokeMedium`**, and **`InvokeHigh`** plus 16-rule minimality and 64-bit Long overflow safety (`SIM_POLICY_REQUIRE_CVC5=1`) | **PASS** |
| **Kani CBMC Bit-Vector Codec Proofs (Gate 4c)** | Exhaustive SAT/SMT bit-vector proofs for canonical LEB128, `InvokeMeta`, `ClassicBle` + `PostQuantum` cells, 256 B envelopes, 6 gossip deltas (`0x06 CidAnnounce`) & session automata | **13 / 13** Kani CBMC (`0.69.0` / `CBMC 6.11.0`, CaDiCaL) harnesses in zero-dependency `#![forbid(unsafe_code)]` `crates/mesh-codec` verified with **0 failures** | **PASS** |
| **Compact Wire Budget & Dual Length-Class Profiles** | `< 480 B` warm CBOR (no pres.), `< 600 B` warm CBOR (+ pres.), `< 1,200 B` cold DAG-CBOR; default `ClassicBle` & opt-in `PostQuantum` cells | Inner payloads: **452 B** warm no-presence, **568 B** warm + presence, **1,177 B** cold DAG-CBOR; default `WireProfile::ClassicBle`: **`640 B`** warm (`763.54 ns`), **`1,280 B`** cold, **`2,048 B`** max; opt-in `WireProfile::PostQuantum`: **`8,192 B`** warm (`10.781 µs`), **`16,384 B`** cold, **`32,768 B`** max; frozen **256 B** epoch-AAD `BlindedGossipEnvelope` across all **6** deltas (`0x06 CidAnnounce` + `DAEMON_ARTIFACT_ALPN`) | **PASS** |
| **End-to-End Admission Latency (`depth <= 10`)** | `p99 < 3.0 ms` on host CPU & calibrated edge model (incl. signed user-presence + 19-rule raw-numeric Cedar) | **1.177 ms** host-CPU Criterion mean (`[1.155, 1.202] ms`) at depth 10; **2.171 ± 0.015 ms** calibrated edge-model `p99` at depth 10 | **PASS** |
| **Crypto-Agility, Memory Safety & Miri (Gate 4a/4b)** | `#![forbid(unsafe_code)]`, `HashMap`/`HashSet` ban, `pq-mldsa` opt-in, Miri `-Zmiri-many-seeds=0..16` + single-seed ML-DSA-44 | Enforced across all **6** workspace crates; `SigAlg::{Ed25519, MlDsa44, HybridEd25519MlDsa44}` (`fips204 0.5.2`) with zero OS RNG syscalls; Miri `-Zmiri-many-seeds=0..16` PASS on `sim-core --lib`, `sim-channel --lib`, and `mesh-codec --lib -- --skip prop_`, plus single-seed `MIRIFLAGS="-Zmiri-seed=0"` Miri PASS on `miri_fast_pq_mldsa_single_sign_verify` (0 UB) | **PASS** |
| **Byte-Identical Deterministic Replay (Gate 6)** | Identical SHA-256 across repeated `--seed 42 --plots` runs | **12 / 12** CSV, JSONL, and SVG artifacts (all 6 CSVs incl. `root_recovery.csv`, `incident_traces.jsonl`, and all 5 SVGs incl. `charts/root_recovery.svg`) verified 100% byte-identical | **PASS** |
| **Live Offline PQ-Ready Transport & 3-OS CI (Gates 8–9)** | 3-OS CI + Miri + Kani + twin PS1/POSIX scripts + hygiene + live offline Iroh 1.7 (`mesh-iroh`) default & `--features pq-mldsa` | `.github/workflows/ci.yml` (`ubuntu-latest`, `macos-latest`, `windows-latest` + Miri 16-seed & pq-mldsa + Kani 13/13 + `cvc5 1.3.1`), `mesh-iroh` **44 / 44** default (`21` unit + `22` `loopback_e2e` + `1` `lan_mdns`) and **48 / 48** `pq-mldsa` (`21` unit + `26` `loopback_e2e` + `1` `lan_mdns`), always-on `X25519MLKEM768` + `pq_only_crypto_provider()`, 0 relays, 0 AGPL deps, 0 hygiene hits | **PASS** |

---

## 2. `v0.0.7` Post-Quantum Readiness & Full 256-Bit `Hash` Closure Summary

Wave 7 (`v0.0.7`) upgrades the symbolic/wire hash domain to full 256-bit `Hash([u8; 32])` and adds full post-quantum transport KEM, TLS 1.3 EKM session binding, opt-in FIPS 204 ML-DSA-44 crypto-agility, cold-path PQ root rotation, opt-in `WireProfile::PostQuantum` framing, and `0x06 CidAnnounce` gossip artifact fetch—while keeping all **30/30** locked Lean theorems (0 proof changes), frozen `policies/daemon.cedar` (**5/5** `cvc5` SymCC proofs), classic BLE `640 B` warm cells, and the `256 B` blinded gossip envelope intact:

1. **Full 256-Bit `Hash` Across Lean & Rust (`schemaVersion: "4.0.0"`, `0` Proof Changes):** Removes `HASH_MASK_53` (`% 0x20000000000000`) and `Cid::to_hash53()` across `lean/DaemonSpec/{DolevYao,KeyRotation,ExportVectors}.lean`, `vectors/vector_schema.json`, and all Rust crates (`pub struct Hash(pub [u8; 32])`, lossless `Hash::from(cid)`). Upgrades `payloadHash`, `successorCommitmentHash`, and `keyRotationPayloadHash` to 4-lane 256-bit FNV-1a packed big-endian into 64 lowercase hex chars (`Hash256Hex`) and regenerates all **632** golden vectors deterministically (`SHA-256: 4462656610b9a4dd8fed22fe322318d7330b5c7b0065f1781f3265028e287583`) with **0 edits** to `Types.lean` or any of the 30 locked theorem proofs.
2. **Always-On `X25519MLKEM768` Transport KEM & RFC 5705 TLS 1.3 EKM Session Binding (`mesh-iroh/src/pq_transport.rs`):** Adds `negotiated_kx_group` and `is_pq_kem_negotiated` introspection plus strict zero-downgrade `pq_only_crypto_provider()` (`X25519MLKEM768` only, rejecting `classical_only_crypto_provider()` at handshake and accept layers). Adds RFC 5705 / RFC 8446 keying-material export (`export_session_binding_token` using `EXPORTER-daemon-mesh-binding-v1` + ALPN), `sign_tls_exporter_binding` / `verify_tls_exporter_binding`, `TAG_EXPORTER_BINDING_PROOF = 0x06`, and fail-closed `TlsExporterSessionBindingVerifier`, decoupling L7 crypto-agile presenter keys from Iroh's static Ed25519 `EndpointId`.
3. **Crypto-Agile `SigAlg` & Opt-In FIPS 204 ML-DSA-44 (`sim-core/src/sig_alg.rs`, `pq-mldsa`):** Introduces `SigAlg::{Ed25519, MlDsa44, HybridEd25519MlDsa44}`, `PublicKeyMaterial`, `SignatureMaterial`, deterministic `AgileKeypair` (zero OS RNG syscalls), strict AND-combiner `verify_agile` / `verify_agile_raw` with cross-protocol domain separation, and `compute_successor_commitment_agile` / `verify_successor_commitment_agile` behind default-off `[features] pq-mldsa = ["dep:fips204"]` (`fips204 0.5.2`). Optional `pq_signature: Option<SignatureMaterial>` preserves classic Ed25519 DAG-CBOR digests (`559e00e66b74bf8418ba5a3660b52977e32da0f2918fc65d42d415b6b766c4b9`) and `452 B` warm `CompactCborBundle` byte-identically.
4. **Cold-Path PQ Root Rotation, Opt-In `WireProfile::PostQuantum` & Runtime `PqEnforcementPolicy` (`mesh-codec`, `mesh-iroh`):** Supports cold-path `Ed25519 -> HybridEd25519MlDsa44` owner-root rotation in `RootTrustLedger` (keeping `640 B` classic BLE warm-cell continuity), adds opt-in `WireProfile::PostQuantum` (`8,192 B` warm / `16,384 B` cold / `32,768 B` max, `PqWarmBundle`) alongside default `WireProfile::ClassicBle` (`640/1,280/2,048 B`), and enforces `PqEnforcementPolicy` (`require_pq_kem`, `require_pq_root`, `min_sig_alg_for_tier`) orthogonally to frozen `policies/daemon.cedar`.
5. **`0x06 CidAnnounce` Gossip + Bounded QUIC Fetch (`DAEMON_ARTIFACT_ALPN`) & 13/13 Kani CBMC Proofs (`mesh-codec`, Gate 4c):** Upgrades `CompactGossipDelta::{Fault, RootFault}` hashes to full 32-byte `[u8; 32]` (`201 B` / `202 B <= 214 B` plaintext budget), adds `0x06 CidAnnounce` (`<= 50 B`) inside the frozen `256 B` epoch-AAD `BlindedGossipEnvelope` backed by `DAEMON_ARTIFACT_ALPN = b"daemon-mesh/artifact/1"` (`MAX_ARTIFACT_BYTES = 32_768`, verified before `NodeState` merge), and expands `mesh-codec` to **13/13** Kani CBMC bit-vector harnesses (adding Harness 9 `proof_wire_profile_pq_length_equivalence_and_bounds` and Harness 10 `proof_gossip_delta_cid_announce_partial_bijection`) plus single-seed Miri verification of live ML-DSA-44 + Ed25519 sign/verify (`miri_fast_pq_mldsa_single_sign_verify`).

---

## 3. Lean 4 Formal Kernel, 256-Bit `Hash` Upgrade & Axiom Audit (`lean/`)

All **thirty** theorems across `DaemonSpec.{Soundness,NonVacuity,EnvelopeSpec,SessionAutomata,KeyRotation}` are formalized without Mathlib (`Init` / `Std` only) under 11 strict Lean 4.36 linters (**0 warnings**) and required **0 proof changes** under the `v0.0.7` 256-bit `Hash` upgrade. Exported golden vectors (`schemaVersion: "4.0.0"`, **632** cases, `SHA-256: 4462656610b9a4dd8fed22fe322318d7330b5c7b0065f1781f3265028e287583`) encode all 15 `Hash` fields as 64-character lowercase big-endian hex (`Hash256Hex`), paired with unchanged `v0.0.6` protocol vectors (`schemaVersion: "1.0.0"`, **28** cases, `SHA-256: 07D33AADEBF1CF09C65DE25394A64DECDB4C98CACAF63581EC680086ABE7DA17`).

### 3.1 Symbolic Abstraction vs. Real Wire Cryptography (`sim-core` & `mesh-iroh`)

- **Lean 4 Symbolic Layer (`DaemonSpec/*.lean`):** All soundness, non-vacuity, envelope, session-automata, and key-rotation theorems treat hashing, stream/MAC primitives (`StreamFn`, `MacFn`), successor commitments (`commitFn : Did -> Hash`), and signatures abstractly through `VerifyOracle` and `UnforgeabilityInvariant`—no theorem relies on collision resistance of the deterministic 256-bit 4-lane FNV-1a payload-tag helper in `DolevYao.lean`.
- **Rust Wire Layer (`crates/sim-core/src/{crypto,sig_alg}.rs` & `crates/mesh-iroh`):** All wire payloads are cryptographically bound via domain-separated **BLAKE3** Content Identifiers (`Cid::from_domain_bytes`, `compute_successor_commitment_agile`) mapped losslessly via `Hash::from(cid)` (`HASH_MASK_53` removed), paired with **Ed25519** (`ed25519-dalek`) and opt-in **FIPS 204 ML-DSA-44 / HybridEd25519MlDsa44** (`fips204 0.5.2`) signatures plus always-on `X25519MLKEM768` QUIC transport KEM and RFC 5705 TLS 1.3 EKM session binding.
- **Fail-Closed Differential & Crypto Bridge (`crates/sim-eval/tests/differential_vectors.rs`):** Exercises **632/632** full-256-bit Lean golden vectors (`schemaVersion: "4.0.0"`, `23/23` `DenyReason` parity), **28/28** `v0.0.6` envelope/auth/witness protocol vectors (`mesh-codec` parity), and **18/18** real Ed25519 + BLAKE3 `CapabilityBundle`, `CompactCborBundle`, and signed root-recovery flows.

### 3.2 Lean Codebase Breakdown (`lean/DaemonSpec/*.lean`, `v0.0.7`)

Building on `v0.0.6`'s **-50.7%** proof golfing (`2,748 → 1,356 LOC` across the four `v0.0.6` proof modules), `v0.0.7` added full 256-bit 4-lane FNV-1a encoding and 64-char hex export across only `DolevYao.lean` (+68 LOC), `KeyRotation.lean` (+2 LOC), and `ExportVectors.lean` (+6 LOC) with **0 changes** to `Types.lean` or any theorem proof:

| Module Group | `v0.0.6` Golfed LOC | `v0.0.7` LOC | Delta | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `Types`, `Capability`, `CoPresenceDAG`, `PolicyKernel`, `StateMachine`, `Soundness` (6 files) | 1,813 | **1,813** | 0 | Byte-identical across `v0.0.5` → `v0.0.7` |
| `DolevYao.lean` + `ExportVectors.lean` (2 files) | 1,587 | **1,661** | +74 | 256-bit 4-lane FNV-1a (`% 0x20000000000000` removed) + `Hash256Hex` `schemaVersion 4.0.0` |
| `NonVacuity`, `EnvelopeSpec`, `SessionAutomata` (3 files) | 1,131 | **1,131** | 0 | Byte-identical to `v0.0.6` (`-1,271 LOC` golfed in `v0.0.6`) |
| `KeyRotation.lean` (1 file) | 225 | **227** | +2 | `keyRotationPayloadHash` upgraded to `hash256FromWords`; **4/4 `[]`** proofs untouched |
| `ExportProtocolVectors.lean` (1 file) | 354 | **354** | 0 | Deterministic 28-vector JSON exporter (`schemaVersion 1.0.0`) |
| **Total (`lean/DaemonSpec/*.lean`, 13 files)** | **5,110** | **5,186** | **+76** | `lean/scripts/audit_axioms.lean`: **525 LOC** (30/30 locked, 0 proof changes) |

### 3.3 Per-Theorem Axiom Audit (`lake env lean scripts/audit_axioms.lean` — 30/30 Locked)

| # | Module / Theorem | Axioms (`v0.0.7`) | Signature Lock |
| :---: | :--- | :--- | :---: |
| 1 | `Soundness.attenuation_monotonic` | `[propext, Quot.sound]` | LOCKED |
| 2 | `Soundness.revocation_irreversible` | `[propext]` | LOCKED |
| 3 | `Soundness.quorum_co_presence_required` | `[propext]` | LOCKED |
| 4 | `Soundness.equivocation_detectable` | **`[]` (zero axioms)** | LOCKED |
| 5 | `Soundness.byzantine_quorum_isolation` | `[propext]` | LOCKED |
| 6 | `Soundness.causal_anchoring_required` | **`[]` (zero axioms)** | LOCKED |
| 7 | `Soundness.revocation_crdt_semilattice` | **`[]` (zero axioms)** | LOCKED |
| 8 | `Soundness.decision_soundness_and_fail_closed` | `[propext]` | LOCKED |
| 9 | `Soundness.user_presence_attested` | `[propext]` | LOCKED |
| 10 | `Soundness.root_rotation_soundness` | `[propext]` | LOCKED |
| 11 | `NonVacuity.high_tier_permit_reachable_genesis_stepstar` | `[propext]` | LOCKED |
| 12 | `NonVacuity.high_tier_permit_reachable_after_successor_reveal` | `[propext]` | LOCKED |
| 13 | `NonVacuity.high_tier_permit_reachable_after_guardian_recovery` | `[propext]` | LOCKED |
| 14 | `NonVacuity.byzantine_quorum_isolation_hypotheses_inhabited` | `[propext]` | LOCKED |
| 15 | `NonVacuity.guard_minimal_homogeneous_guardians` | **`[]` (zero axioms)** | LOCKED |
| 16 | `NonVacuity.all_23_deny_reasons_minimally_witnessed` | `[propext]` | LOCKED |
| 17 | `EnvelopeSpec.envelope_public_header_projection_equiv` | `[propext]` | LOCKED |
| 18 | `EnvelopeSpec.envelope_seal_open_roundtrip` | `[propext, Quot.sound]` | LOCKED |
| 19 | `EnvelopeSpec.envelope_nonzero_pad_rejected` | `[propext]` | LOCKED |
| 20 | `EnvelopeSpec.envelope_epoch_aad_binding` | `[propext]` | LOCKED |
| 21 | `EnvelopeSpec.keyring_overlap_strictly_pre_rotation` | `[propext]` | LOCKED |
| 22 | `SessionAutomata.auth_hydration_cache_non_interference_mismatch` | `[propext]` | LOCKED |
| 23 | `SessionAutomata.auth_hydration_cache_non_interference_deny` | `[propext]` | LOCKED |
| 24 | `SessionAutomata.auth_hydrated_cold_bisimulation` | `[propext]` | LOCKED |
| 25 | `SessionAutomata.witness_receipt_at_most_once` | `[propext]` | LOCKED |
| 26 | `SessionAutomata.witness_receipt_temporal_monotonicity` | `[propext]` | LOCKED |
| 27 | `KeyRotation.key_rotation_unknown_did_never_registered` | **`[]` (zero axioms)** | LOCKED |
| 28 | `KeyRotation.key_rotation_equivocation_quarantines` | **`[]` (zero axioms)** | LOCKED |
| 29 | `KeyRotation.key_rotation_evicts_retired_cache_entries` | **`[]` (zero axioms)** | LOCKED |
| 30 | `KeyRotation.key_rotation_monotonic_seq` | **`[]` (zero axioms)** | LOCKED |

**Axiom Audit Summary:** **30 / 30** locked theorem signatures verified, **0 / 30 `Classical.choice`** (100% constructive), **8 / 30 completely axiom-free (`[]`)**, only 2 / 30 using `Quot.sound`, **0 proof changes** in `v0.0.7`.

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

### 5.1 Real Host-CPU Criterion Benchmarks (`cargo bench -p sim-eval`)

Measured full end-to-end admission (`admission_latency.rs`: A2A JSON-RPC decode, DAG-CBOR decode, BLAKE3 CID + `ed25519-dalek` signature verification over delegation chain, 2 proximity witnesses, and signed `UserPresenceAttestation`, `sim-core` causal/quorum/attenuation/root-epoch checks, and frozen 19-rule raw-numeric `cedar-policy 4.15.0` evaluation) alongside four wire profiles (`wire_budget.rs`, `2` proximity witnesses) plus both `ClassicBle` (`640 B`) and opt-in `PostQuantum` (`8,192 B`) padded wire cells:
1. **`CompactCborBundle` (No Presence — `Tier::Low`/`Medium`):** Canonical RFC 8949 DAG-CBOR with integer map keys (`0..=6`) and 32-byte BLAKE3 CID references (**452 B** at depth 2).
2. **`CompactCborBundle` (+ Signed `UserPresenceAttestation` — `Tier::High`):** Identical compact profile carrying the challenge-bound Ed25519 user-presence attestation (`+116 B`, **568 B** at depth 2).
3. **`CapabilityBundle` (Cold Self-Contained DAG-CBOR + Presence):** Canonical RFC 8949 DAG-CBOR with explicit per-artifact CIDs (**1,177 B** at depth 2).
4. **`JsonRpcIntentFrame` (A2A v1.0 JSON-RPC 2.0 + Presence):** Full JSON-RPC envelope (**5,069 B** at depth 2 under `schemaVersion 4.0.0` 64-char hex 256-bit `Hash`; `4,819 B` in archived `v3` `results/latency_and_bytes.csv`).

| Delegation Depth | Criterion End-to-End Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 (`latency_and_bytes.csv`) | Compact CBOR (No Pres.) | Compact CBOR (+ Pres.) | Cold DAG-CBOR (+ Pres.) | Full A2A JSON-RPC *(v4.0.0 hex)* | `v0.0.7` `wire_budget --quick` Round-Trip (No-Pres / +Pres / DAG-CBOR / JSON-RPC) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **1** | **481.08 µs** `[473.86, 488.92] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **478 B** | **936 B** | 4,185 B | `11.64` / `20.97` / `16.45` / `40.23 µs` |
| **2** | *(interpolated ~581 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** (`< 480 B`) | **568 B** (`< 600 B`) | **1,177 B** (`< 1,200 B`) | 5,069 B | `16.20` / `24.74` / `21.53` / `49.70 µs` |
| **3** | **680.16 µs** `[666.42, 693.76] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **658 B** | 1,418 B | 5,950 B | `20.55` / `27.57` / `24.58` / `59.06 µs` |
| **5** | **775.78 µs** `[765.72, 787.15] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | **838 B** | 1,900 B | 7,671 B | `28.49` / `35.59` / `34.68` / `79.82 µs` |
| **10** | **1,176.5 µs** `[1,154.6, 1,201.9] µs` | `1,788.27` / `2,053.04` / **`2,171.36 µs`** | **1,172 B** | **1,288 B** | 3,105 B | 11,790 B *(v3 CSV)* | — |
| **20** | **1,967.8 µs** `[1,930.7, 2,012.3] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | **2,188 B** | 5,515 B | 20,486 B *(v3 CSV)* | — |

**Padded Length-Class Cell Benchmarks (`cargo bench -p sim-eval --bench wire_budget -- --quick`):**
- **`padded_warm_cell_640B/2`** (`WireProfile::ClassicBle`, `574 B` unpadded depth-2 warm + presence → `640 B` zero-padded cell encode + split): **`763.54 ns`** (`[756.79, 790.57] ns`).
- **`padded_pq_warm_cell_8192B/2`** (`WireProfile::PostQuantum`, `5,600 B` representative PQ warm payload → `8,192 B` zero-padded cell encode + split): **`10.781 µs`** (`[10.756, 10.787] µs`).

On the live `mesh-iroh` QUIC transport (`DAEMON_AUTH_ALPN`), adding the 3 B binary frame header + 3 B `InvokeMeta` (optional root/manifest epoch fields add 0 bytes when unset) yields unpadded sizes of **458 B** (warm `0x01`, no presence), **574 B** (warm `0x01`, with signed `UserPresenceAttestation`), **1,183 B** (cold `0x02`, with signed presence), and **214 B** (`0x05 HydrateBlobs` 1-RTT blobs-only follow-up). Default `WireProfile::ClassicBle` pads every frame with strict zero-padding into uniform length-equivalence cells (**`CELL_WARM_BYTES = 640 B`** for all warm `0x01`/`0x03`/`0x04`/`0x05` frames across `Tier::Low`/`Medium`/`High`, **`CELL_COLD_BYTES = 1,280 B`** for cold `0x02`, **`CELL_MAX_BYTES = 2,048 B`** overflow). Opt-in `WireProfile::PostQuantum` pads `PqWarmBundle` frames (e.g., `2,738 B` Tier::Low vs. `7,857 B` Tier::High ML-DSA-44/hybrid payloads in `loopback_e2e`) into uniform **`CELL_PQ_WARM_BYTES = 8,192 B`** cells (**`16,384 B`** cold / **`32,768 B`** max), alongside the frozen exact **256 B** epoch-AAD `BlindedGossipEnvelope` across all **6** gossip delta variants (`0x06 CidAnnounce` delivering `2,741 B` PQ-signed revocations via `DAEMON_ARTIFACT_ALPN` in ~74 ms over local QUIC).

### 5.2 Link-Layer PHY Framing & Fragmentation Table (Depth-2 + 2 Witnesses)

| Link-Layer Radio / PHY Profile | Max Link Frame / PDU | Approx. Usable Payload / Frame | Warm CBOR No-Pres (`452 B`) | Warm CBOR +Pres (`568 B`) | Cold DAG-CBOR +Pres (`1,177 B`) | Full A2A JSON-RPC (`5,069 B`) |
| :--- | ---: | ---: | :---: | :---: | :---: | :---: |
| **IEEE 802.15.4z BPRF** *(Base PRF UWB)* | 128 B PSDU | ~102 B (after MAC + MIC) | 5 frames | 6 frames | 12 frames | 50 frames |
| **IEEE 802.15.4z HPRF** *(High PRF UWB)* | 4,096 B PSDU | ~4,060 B | **1 frame** | **1 frame** | **1 frame** | 2 frames |
| **BLE 5.4 DLE** *(LE Data Length Extension)* | 251 B LL PDU | ~244 B (L2CAP/ATT) | **2 PDUs** | **3 PDUs** | 5 PDUs | 21 PDUs |
| **Thread / 6LoWPAN** *(IEEE 802.15.4 MAC)* | 127 B MAC | ~88 B (6LoWPAN IPHC/UDP) | 6 fragments | 7 fragments | 14 fragments | 58 fragments |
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

### 6.1 Explicit Architectural & Evaluation Boundaries (`v0.0.7`)

- **Physical UWB Radio Hardware Boundary (`RangingSensor` HAL):** Live `mesh-iroh` enforces real Ed25519 / opt-in ML-DSA-44 signing, always-on `X25519MLKEM768` transport KEM, `SessionBinding` decoupling (`Ed25519EndpointId` or `TlsExporter`), and a linear 2-step timed nonce-echo bound (`rtt_ns <= max_bound_rtt_ns`) over `DAEMON_WITNESS_ALPN`, while physical sub-nanosecond IEEE 802.15.4z UWB Time-of-Flight hardware measurement remains isolated behind the `RangingSensor` HAL trait. Software QUIC RTT (`~5 ms`) filters coarse WAN/proxy latency only and cannot substitute for physical UWB distance-bounding hardware (`20 ns` / `3 m`).
- **Offline Partition & Guardian-Race Boundaries:** Under hard zero-encounter isolation, offline gossip cannot deliver revocations or root rotations until encounters resume (`ByzantineRootHolder_IsolatedPartition` drops to `12.95%` containment at `168 h`; sparse-encounter revocation half-life is `26,130 ± 239 s` vs. `255 ± 63 s` dense). Likewise, without a pre-committed offline successor key, an active Byzantine holder of the current root key can veto guardian recovery attempts before `72` epochs elapse (`ByzantineRootHolder_GuardianRace_NoSuccessor`: `0.00%` heal for `0..72 h` partitions), making the mandatory BLAKE3 successor commitment essential for fast-path recovery.
- **Insider-vs-External Metadata-Privacy Boundary (`BlindedGossipEnvelope` & Padded QUIC Cells):** Fixed-size **256 B** epoch-AAD authenticated-encrypted gossip envelopes conceal cleartext DIDs, epoch sequence numbers, delta types (including `0x06 CidAnnounce`), and revocation/veto targets from passive external LAN/link observers and reject unauthenticated or wrong-epoch traffic before acquiring any internal lock; uniform **640 B** (`ClassicBle`) or **8,192 B** (`PostQuantum`) warm padded `DAEMON_AUTH_ALPN` cells eliminate warm tier-length distinguishability over QUIC. Enrolled mesh devices holding `mesh_gossip_key` (or the bounded 1-key overlap ring during root rotation) can decrypt gossip deltas, and link-layer traffic-analysis metadata (UDP/QUIC packet timing, burst cadence, `DAEMON_ARTIFACT_ALPN` follow-up fetches, mDNS announcements) remains outside the envelope's confidentiality boundary.
- **Post-Quantum Wire Footprint & Feature-Gate Boundary (`ClassicBle` vs. `PostQuantum`):** Full 256-bit `Hash` (`schemaVersion 4.0.0`) and `X25519MLKEM768` transport KEM are always enabled with zero BLE cell inflation, whereas FIPS 204 ML-DSA-44 (`1,312 B` pk / `2,420 B` sig) and hybrid (`1,344 B` pk / `2,484 B` sig) signatures require opt-in `--features pq-mldsa` and `WireProfile::PostQuantum` (`8,192/16,384/32,768 B`) when used on warm L7 bundles (cold-path `Ed25519 -> HybridEd25519MlDsa44` owner-root rotation preserves classic `640 B` warm cells for BLE 5.4 DLE devices).

---

## 7. Verification Suite Summary (Gates 0–9 + 4c)

Executed end-to-end via [`scripts/ci_gate.ps1`](scripts/ci_gate.ps1) (with POSIX parity in [`scripts/ci_gate.sh`](scripts/ci_gate.sh) and 3-OS + Miri + Kani + live `cvc5` automation in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Gate | Description | Result |
| :--- | :--- | :---: |
| **Gate 0** | Verified-core clean working-tree & `v0.0.7` tag immutability check (`lean/`, `crates/sim-core/`, `crates/sim-policy/`, `crates/mesh-codec/`, `policies/`, `vectors/`) | **PASS** |
| **Gate 1** | Lean 4 build (`leanprover/lean4:v4.36.0`, zero Mathlib, zero warnings) | **PASS** (0 warnings) |
| **Gate 2** | Static forbidden-token scan + `audit_axioms.lean` (**30** locked constructive theorem signatures, **0/30 `Classical.choice`**, **8/30 zero-axiom `[]`**, **0 proof changes**) | **PASS** |
| **Gate 3** | `lake exe export_vectors` (`schemaVersion: "4.0.0"`, `632` full-256-bit golden) + `lake exe export_protocol_vectors` (`schemaVersion: "1.0.0"`, `28` protocol) determinism & tracked parity | **PASS** (`446265...7583` / `07D33A...7DA17`) |
| **Gate 4a** | `#![forbid(unsafe_code)]` on all 6 crates, `crates/clippy.toml` (`HashMap`/`HashSet` ban), `cargo fmt`, `clippy -D warnings` (default + `--features sim-core/pq-mldsa,mesh-iroh/pq-mldsa`), `cargo test --workspace`, and `cargo test -p sim-core --features pq-mldsa` (incl. `proptest` & 10,752-case Cedar truth table) | **PASS** |
| **Gate 4b** | `MIRIFLAGS="-Zmiri-many-seeds=0..16"` on `sim-core --lib`, `sim-channel --lib`, & `mesh-codec --lib -- --skip prop_`, plus `MIRIFLAGS="-Zmiri-seed=0"` on `sim-core --features pq-mldsa --lib -- miri_fast_pq_mldsa_` | **PASS** (0 UB; deterministic across 16 seeds + live ML-DSA-44) |
| **Gate 4c** | Kani CBMC bit-vector verification (`cargo kani -p mesh-codec --output-format terse`, CaDiCaL) across all **13** codec, `WireProfile::PostQuantum`, `0x06 CidAnnounce` & session-automata harnesses | **PASS** (13/13 harnesses, 0 failures) |
| **Gate 5a** | Differential verification (`differential_vectors`): **632/632** full-256-bit golden + **28/28** `v0.0.6` protocol + **18/18** real Ed25519/BLAKE3 crypto-bridge flows | **PASS** (23/23 `DenyReason`s) |
| **Gate 5b** | `cedar-policy-symcc 0.9.1` SMT policy invariants (`--features symcc`) over all **19** frozen rules (`InvokeLow`, `InvokeMedium`, `InvokeHigh` equivalence & safety + 16-rule minimality + 64-bit overflow safety) | **PASS** *(5/5 live `cvc5 1.3.1` SMT suites enforced on Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1`)* |
| **Gate 6** | Byte-identical replay (`--release --seed 42 --plots` × 2) across all **12** CSV/JSONL/SVG artifacts | **PASS** (12/12 exact SHA-256 matches) |
| **Gate 7** | Criterion microbenchmarks (`admission_latency` + `wire_budget`, asserting `452 B`/`568 B`/`1,177 B` inner budgets + `640 B`/`1,280 B` `ClassicBle` & `8,192 B` `PostQuantum` padded cells) | **PASS** |
| **Gate 8** | 3-OS + Miri + Kani workflow validation, twin PS1/POSIX script parity, and automated scope-terminology hygiene scan | **PASS** (0 hits) |
| **Gate 9** | Live offline Iroh 1.7 PQ-ready transport & encrypted epoch-AAD gossip verification (`mesh-iroh`: offline posture check, `clippy -D warnings` default + `pq-mldsa`, default **44/44** [`21` unit + `22` `loopback_e2e` + `1` `lan_mdns`], `pq-mldsa` **48/48** [`21` unit + `26` `loopback_e2e` + `1` `lan_mdns`]) | **PASS** |

---

## 8. Calibration Notes & Academic References

Latency parameters, stochastic UWB ranging error distributions, correlated multipath quorum bounds, attenuated delegation semantics, CRDT convergence mechanics, and Cedar formal policy verification properties are grounded in peer-reviewed distributed-systems, formal-verification, and stochastic-channel-reliability literature:

- **Delegation Chain Verification & Edge Authorization Budgets:** `arXiv:2612.00103` (delegation verification latency across chain depths 1–20: `0.60–3.28 ms`), `arXiv:2603.24775` (compact Rust verification core baseline: `0.049 ms`), `arXiv:2609.06500` (decentralized attenuated capability delegation and offline verification models).
- **Formal Policy Verification & Authorization Semantics:** `arXiv:2403.04651` (Cedar authorization language formal verification and SMT-backed policy analysis), `arXiv:2407.01688` (formal reasoning for fine-grained capability and policy guards), `arXiv:2612.03493` (typed inter-agent intent framing and deterministic policy enforcement), `arXiv:2612.14398` (verifiable local-first agent authorization boundaries).
- **Stochastic Physical-Layer Ranging & Proximity Quorums:** `arXiv:2111.05313` (IEEE 802.15.4z HRP UWB stochastic distance-bounding error characterization and false-acceptance bounds), `arXiv:2406.06252` (time-hopped DS-TWR ranging reliability with `p_far < 0.0001` and leading-edge detection threshold modeling), `arXiv:2104.11042` (empirical indoor UWB LOS/NLOS multipath attenuation across `0..20 dB` and direct-path shadowing error models).
- **Causal History DAGs, Equivocation Detection & CRDT Anti-Entropy Convergence:** `arXiv:2608.04957` (decentralized physical-witnessing co-presence proofs), `arXiv:2607.10305` (Byzantine CRDT grow-only set of offline-verifiable equivocation proofs), `arXiv:2402.08068` (hash-pointer DAG CRDT equivocation detection), `arXiv:2504.08048` (equivocation-free DAG consensus bounds), `arXiv:2605.00065` (compact edge Merkle log verification and wire footprint).
