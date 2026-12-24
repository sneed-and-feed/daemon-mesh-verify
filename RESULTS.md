# Verification & Benchmark Results: Offline-First, Post-Quantum-Ready Inter-Daemon Capability, Co-Presence & Owner-Root Recovery Protocol (`v0.0.8`)

> **Provenance:** `seeds=42..52` (10 deterministic seeds, 30-day virtual horizon) · `lean_toolchain=leanprover/lean4:v4.36.0` (Zero Mathlib, 32/32 locked, full 256-bit `Hash`) · `tamarin-prover=1.12.0` (`maude 3.2`, 14/14 verified + 3/3 controls falsified) · `verus=0.2026.12.20.7c69201` (Rust `1.100.1`, 209 verified, 0 errors) · `cedar-policy=4.15.0` · `cedar-policy-symcc=0.9.1` · `cvc5 1.3.1` (Ubuntu/macOS/Windows CI) · `kani-verifier=0.69.0` / `CBMC 6.11.0` (CaDiCaL, 14/14 harnesses) · Rust Workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`, `clippy.toml` `HashMap`/`HashSet` ban, `subtle=2.6.1`, `zeroize=1.9.2`, opt-in `fips204=0.5.2` ML-DSA-44 + `ml-kem=0.3.8` ML-KEM-768) · `iroh=1.7.0` (`X25519MLKEM768` + RFC 5705 TLS 1.3 EKM) / `iroh-gossip=0.101` / `iroh-mdns-address-lookup=0.6.1`

---

## 1. Acceptance Target Scorecard (`v0.0.8` — 7 Mechanized Verification Engines)

| Acceptance Target | Requirement | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **1. Lean 4.36 Formal Soundness (`lean/`, Gates 1–2)** | 32 locked constructive theorems (`Soundness`, `NonVacuity`, `EnvelopeSpec` + Option A ratchet/rekey, `SessionAutomata`, `KeyRotation`), full 256-bit `Hash`, 0 `sorry`, 0 Mathlib, 0 warnings | **32 / 32** signature-locked theorems, **0 / 32 `Classical.choice`** (100% constructive), **9 / 32 zero-axiom (`[]`)**, 21 / 32 `[propext]`, 2 / 32 `[propext, Quot.sound]`; `5,350 LOC` across 13 `lean/DaemonSpec/*.lean` files + `564 LOC` in `audit_axioms.lean`; 0 warnings across 11 strict linters | **PASS** |
| **2. Tamarin 1.12 Concurrent Protocol Proof (`tamarin/`, Gate 4d)** | Concurrent Dolev-Yao proof of TLS EKM agreement, witness single-use receipt, forward-secret gossip ratchet erasure, authenticated `ML-KEM-768` PCS rekey, overlap isolation + negative controls | `daemon_mesh.spthy` (`483 LOC`): **14 / 14 `verified`** (`0` falsified, `0` incomplete, `0` partial deconstructions across 30 cases); `daemon_mesh_controls.spthy` (`193 LOC`): **3 / 3 `falsified`** (`0` partial deconstructions across 18 cases); `bash scripts/run_tamarin.sh` enforced in CI job `tamarin-protocol-verify` | **PASS** |
| **3. Verus Unbounded Rust Refinement (`crates/mesh-verus`, Gate 4e)** | Unbounded refinement over `∀ v: u64` LEB128, arbitrary-length session traces, and arbitrary chain/revocation sizes with 0 `admit`/`assume`/`external_body`/`unsafe` | `Verus 0.2026.12.20.7c69201` (Rust `1.100.1-x86_64-unknown-linux-gnu`, `2,992 LOC` incl. `scripts/run_verus.sh`, `#![forbid(unsafe_code)]`): **209 verified, 0 errors** (~26.3 s), enforced in CI job `verus-rust-refine` | **PASS** |
| **4. Kani CBMC Bit-Vector Codec Proofs (`crates/mesh-codec`, Gate 4c)** | Exhaustive SAT/SMT bit-vector proofs for LEB128, `InvokeMeta`, `ClassicBle` + `PostQuantum` cells, 256 B envelopes, 6 gossip deltas (`kind 1..=7`), Option A ratchet nonce/AAD & session automata | **14 / 14** Kani CBMC (`0.69.0` / `CBMC 6.11.0`, CaDiCaL) harnesses in zero-dependency `#![forbid(unsafe_code)]` `crates/mesh-codec` verified with **0 failures** (incl. Harness 11 `proof_ratchet_nonce_and_epoch_step_aad_bijection`) | **PASS** |
| **5. Frozen Cedar TCB & Multi-Tier SMT (`policies/`, Gate 5b)** | Frozen 19-rule Cedar policy + exhaustive truth-table + `cvc5` SymCC proofs for Low/Med/High + orthogonal `PqEnforcementPolicy` | **19** frozen schema-validated rules (3 `permit` + 16 pairwise-disjoint `forbid`), **10,752-case** Cartesian truth-table + 23/23 `DenyReason` parity, and **5 / 5** live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT suites across **`InvokeLow`**, **`InvokeMedium`**, and **`InvokeHigh`** + 16-rule minimality & 64-bit overflow safety (`SIM_POLICY_REQUIRE_CVC5=1`) | **PASS** |
| **6. Constant-Time Hardening, `SignerBackend` & Miri (Gates 4a–4b)** | `#![forbid(unsafe_code)]`, `ZeroizeOnDrop`, branchless CT codecs, non-short-circuiting hybrid verify, `SignerBackend` TEE seam, Miri 16-seed + `pq-mldsa`, Welch's t-test `ct_dudect` (`\|t\| < 4.5`) | Enforced on all **7** crates (`6` workspace + `mesh-verus`); Miri `-Zmiri-many-seeds=0..16` PASS on `sim-core` (10), `sim-channel` (11), `mesh-codec` (23) + `-Zmiri-seed=0` PASS on `miri_fast_pq_mldsa_` (ML-DSA-44 + `MockHardwareEnclaveSigner`); `ct_dudect` PASS (`\|t\| = 0.1965` / `1.4832` / `0.1658`, fixing a `167 ns` heap-alloc leak caught at `\|t\| = 31.99`) | **PASS** |
| **7. Golden, Protocol & Crypto Bridge Parity (Gate 5a)** | `>= 620` full-256-bit golden vectors (`v4.0.0`) + `>= 28` protocol vectors (`v1.0.0`) + 18 Ed25519/BLAKE3 flows | **632 / 632** Lean golden vectors (`schemaVersion: "4.0.0"`, `SHA-256: 446265...7583`, **23 / 23** `DenyReason`s), **28 / 28** protocol vectors (`SHA-256: 07D33A...7DA17`), and **18 / 18** real Ed25519/BLAKE3 bridge flows at 100% parity | **PASS** |
| **Compact Wire Budget, Dual Profiles & Radio Budget (Gates 6–7)** | `< 480 B` / `< 600 B` / `< 1,200 B` inner CBOR; `ClassicBle` (`640 B`) & `PostQuantum` (`8,192 B`) cells; frozen `256 B` ratcheted gossip; 28-row BLE 5.x & UWB pure-integer radio budget; byte-identical replay | **452 B** / **568 B** / **1,177 B** inner CBOR; `640 B` (`763.54 ns`) / `8,192 B` (`10.781 µs`) cells; **14 / 14** byte-identical Gate 6 artifacts (`7` CSV + `1` JSONL + `6` SVG incl. `radio_link_budget.{csv,svg}`); `1.177 ms` Criterion mean / `2.171 ms` edge `p99` at depth 10 | **PASS** |
| **Live Offline PQ Transport & 3-OS CI (Gates 8–9)** | 3-OS CI + Miri + Kani + Tamarin + Verus + twin PS1/POSIX scripts + hygiene + live offline `mesh-iroh` (default & `pq-mldsa`) | `.github/workflows/ci.yml` (`ubuntu-latest`, `macos-latest`, `windows-latest`, `miri`, `kani` 14/14, `tamarin` 14+3, `verus` 209, `cvc5 1.3.1`); `mesh-iroh` **47 / 47** default (`23` unit + `1` `lan_mdns` + `23` `loopback_e2e`) and **54 / 54** `pq-mldsa` (`24` unit + `1` `lan_mdns` + `29` `loopback_e2e`), 0 relays, 0 AGPL deps, 0 hygiene hits | **PASS** |

---

## 2. `v0.0.8` Verification, Ratcheting, Constant-Time & Radio-Budget Closure Summary

Wave 8 (`v0.0.8`) elevates `daemon-mesh-verify` to **7 independent mechanized verification engines** while closing forward-secret / post-compromise gossip security, constant-time side-channel resistance, hardware enclave readiness, and pure-integer BLE/UWB radio link-budget modeling—without breaking the frozen `256 B` gossip envelope, `640 B` classic BLE warm cells, or frozen `19`-rule `policies/daemon.cedar`:

1. **Tamarin Prover 1.12 Concurrent Dolev-Yao Protocol Verification (`tamarin/`, Gate 4d):** Adds [`tamarin/daemon_mesh.spthy`](tamarin/daemon_mesh.spthy) (`483 LOC`) with dynamic compromise rules (`Reveal_DeviceKey`, `Reveal_RootKey`, `Reveal_KemKey`, `Reveal_GossipKey`, `Reveal_OverlapKey`, `Reveal_ActiveKey`) and custom `pcs_ku_first` tactic proving **14/14 lemmas** (`0` partial deconstructions across 30 refined cases) spanning `DAEMON_AUTH_ALPN` + `TlsExporter` injective agreement, `DAEMON_WITNESS_ALPN` linear single-use receipts, forward-secret hash-ratchet erasure, authenticated `ML-KEM-768` PCS re-key, and pre-rotation overlap isolation. Paired with [`tamarin/daemon_mesh_controls.spthy`](tamarin/daemon_mesh_controls.spthy) (`193 LOC`) proving **3/3 single-guard relaxations falsified** (`0` partial deconstructions across 18 cases) via concrete Dolev-Yao counterexample traces (`scripts/run_tamarin.sh`, CI job `tamarin-protocol-verify`).
2. **Verus `0.2026.12.20` Unbounded Rust Refinement (`crates/mesh-verus/`, Gate 4e):** Adds a standalone `#![forbid(unsafe_code)]` refinement crate (`2,992 LOC` across 6 files, excluded from `crates/Cargo.toml` workspace so standard builds never require `verus`) verified with **209 verified, 0 errors** (`0` `admit()`/`assume()`/`external_body`/`unsafe`, Rust `1.100.1-x86_64-unknown-linux-gnu`) covering:
   - `leb128_proofs.rs` (`785 LOC`): unbounded `∀ v: u64` roundtrip (`verify_leb128_roundtrip_all_u64`), arbitrary trailing-slice prefix roundtrip (`verify_leb128_prefix_roundtrip`), and canonical injectivity (`verify_leb128_canonical_injectivity`).
   - `session_proofs.rs` (`896 LOC`): unbounded-length `AuthSessionMachine` cache non-interference & terminal absorption (`run_auth_trace_non_interference`, `run_auth_trace_from_terminal`) and `WitnessSessionMachine` inductive at-most-once receipt linearity (`receipt_count <= 1`) & strict RTT bound (`verify_witness_receipt_at_most_once`).
   - `kernel_proofs.rs` (`1,227 LOC`): unbounded chain depth `N` and revocation-list size `M` fail-closed revocation, monotonic scope attenuation (`leaf_scope ⊆ root_scope`), root equivocation & recovery-window freeze, non-zero successor commitment, and strictly increasing overflow-free root epoch (`new_manifest.epoch == prev.epoch + 1`).
3. **Continuous Forward-Secret Gossip Ratcheting & FIPS 203 `ML-KEM-768` PCS Re-Key (`EnvelopeSpec.lean`, `mesh-codec`, `mesh-iroh`):**
   - **Option A Ratchet inside Frozen `256 B` BLE Envelope:** `nonce[0..4]` carries big-endian `ratchet_step: u32`, `nonce[4..24]` carries a 20-byte salt (`BLINDED_GOSSIP_RATCHET_SALT_BYTES = 20`), and keyed BLAKE3-MAC authenticates 12-byte `(sealed_root_epoch || ratchet_step)` AAD (`epoch_step_aad_bytes`, `BLINDED_GOSSIP_RATCHET_AAD_BYTES = 12`) with `0` extra wire bytes. `GossipKeyRing` supports bounded out-of-order delivery (`MAX_RATCHET_SKIP = 32`), atomic post-MAC commit, replay/out-of-window rejection (`GossipError::RatchetReplayOrOutOfWindow`), and immediate `Zeroize` of consumed and skipped keys.
   - **Authenticated `ML-KEM-768` PCS Re-Key (`ml-kem 0.3.8`, `--features pq-mldsa`):** `GossipKemKeypair` (`ZeroizeOnDrop`), `GossipRekeyRecipient` (`1,088 B` `kem_ciphertext` + authenticated DEM wrap for multi-recipient convergence), canonical DAG-CBOR `GossipRekeyBundle` with agile signature verification, and monotonic `rekey_gen` healing (`GossipKeyRing::apply_mlkem_rekey`) delivered via `0x06 CidAnnounce` (`CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7`) + `DAEMON_ARTIFACT_ALPN` with strict root-scoped overlap enforcement (`PreRotationOverlapViolation`).
   - **Mechanized Across 4 Engines:** 2 new locked Lean 4 theorems (`ratchet_consumed_step_rejected` `[]`, `ratchet_rekey_epoch_projection_invariant` `[propext]`), Kani Harness 11 (`proof_ratchet_nonce_and_epoch_step_aad_bijection`, **14/14**), Tamarin FS & PCS lemmas, and live QUIC E2E Tests 27–28 (`mesh-iroh`).
4. **Constant-Time Hardening, Secret Zeroization & Welch's t-Test (`ct_dudect.rs`):**
   - Branchless `mesh_codec::{unpad_plaintext, ct_eq_16, ct_eq_32}` (`ct_barrier_u8`/`ct_barrier_u32`), `sim_core::ct_eq_bytes` (`subtle 2.6.1`), strictly non-short-circuiting `HybridEd25519MlDsa44` (`subtle::Choice` `ed_ok & ml_ok`), and `ZeroizeOnDrop` (`zeroize 1.9.2`) on `DaemonKeypair`, `AgileSecretKey`, `AgileKeypair`, `SoftwareSigner`, `MockHardwareEnclaveSigner`, `OverlapKeyEntry`, `GossipKeyRing`, `GossipKemKeypair`, and `Zeroizing<[u8; 32]>` on `export_session_binding_token`.
   - Zero-allocation constant-time `BlindedGossipEnvelope::open` (`open_frame_ct`) unified into `GossipError::AuthenticationFailed`: **`ct_dudect`** caught a real **167 ns heap-allocation padding-oracle leak at `|t| = 31.99`** during development; after fixing `open_frame_ct`, all 3 release Welch's t-test targets pass well below `|t| < 4.5` (`--release --features pq-mldsa --test ct_dudect -- --ignored --nocapture`):
     - `mesh_codec::unpad_plaintext` (`16 B` vs. `200 B`): **`|t| = 0.1965`** (`mean0 = 126,975.5 ns`, `mean1 = 126,933.2 ns`)
     - `BlindedGossipEnvelope::open` (invalid MAC vs. valid MAC + bad pad): **`|t| = 1.4832`** (`mean0 = 76,370.2 ns`, `mean1 = 76,128.7 ns`)
     - `sim_core::verify_agile` (`HybridEd25519MlDsa44`, Ed25519-tamper vs. ML-DSA-44-tamper): **`|t| = 0.1658`** (`mean0 = 291,828.9 ns`, `mean1 = 291,949.2 ns`)
5. **Hardware / TEE `SignerBackend` Seam (`crates/sim-core/src/signer.rs`, `460 LOC`):** Introduces `SignerBackend: Send + Sync`, `EnclaveKind::{Software, SimulatedTee, SecureEnclave, StrongBox, Tpm2}`, `HardwareAttestation` + `verify_hardware_attestation`, `SoftwareSigner`, and `MockHardwareEnclaveSigner` (non-exportable `AgileKeypair`, `AtomicU64` monotonic sign counter, optional `require_user_presence` latch returning `CryptoError::UserPresenceRequired`), wired into all 8 `Signed*` envelopes (`sign_with_backend`), `KeyRegistry::register_signer`, `sign_tls_exporter_binding_with_backend`, Miri (`miri_fast_pq_mldsa_`), and live QUIC E2E Test 29 (`mesh-iroh`).
6. **Deterministic Pure-Integer BLE 5.x & UWB Radio-Link Budget Simulator (`crates/sim-channel/src/radio_link.rs`, `585 LOC`):** Zero-float `u64`/`u128` fixed-point model evaluating `Ble5ExtAdv`, `Ble5Gatt244`, `Ble5Gatt495`, and `Uwb802154zHprf` across 7 frame workloads (`28` rows exported to `radio_link_budget.csv` + 2-panel `charts/radio_link_budget.svg`, verified under Miri 16-seed isolation and Gate 6 **14/14** byte-identical replay).

---

## 3. Formal Verification Breakdown: Lean 4.36, Tamarin 1.12 & Verus

### 3.1 Symbolic Abstraction vs. Real Wire Cryptography (`sim-core` & `mesh-iroh`)

- **Lean 4 Symbolic Layer (`DaemonSpec/*.lean`):** All 32 soundness, non-vacuity, envelope/ratchet, session-automata, and key-rotation theorems treat hashing, stream/MAC primitives (`StreamFn`, `MacFn`, `RatchetMacFn`), successor commitments (`commitFn : Did -> Hash`), and signatures abstractly through `VerifyOracle` and `UnforgeabilityInvariant`—no theorem relies on collision resistance of the deterministic 256-bit 4-lane FNV-1a payload-tag helper in `DolevYao.lean`.
- **Tamarin 1.12 Concurrent Protocol Layer (`tamarin/*.spthy`):** Models concurrent arbitrary interleavings of QUIC TLS EKM sessions, witness attestations, forward-secret hash-ratchet gossip, authenticated `ML-KEM-768` PCS re-keying, and root pre-rotation overlaps under an active Dolev-Yao network adversary with dynamic key-reveal compromise rules.
- **Verus `0.2026.12.20` Unbounded Rust Refinement (`crates/mesh-verus/src/*.rs`):** Proves functional correctness and safety directly over executable `#![forbid(unsafe_code)]` Rust code with unbounded `u64`, slice, `Vec`, and trace lengths (`209 verified, 0 errors`), closing the bounded-horizon gap of Kani CBMC bit-vector harnesses.
- **Rust Wire Layer (`crates/sim-core/src/{crypto,sig_alg,signer}.rs` & `crates/mesh-iroh`):** All wire payloads are cryptographically bound via domain-separated **BLAKE3** Content Identifiers (`Cid::from_domain_bytes`, `compute_successor_commitment_agile`) mapped losslessly via `Hash::from(cid)`, paired with **Ed25519** (`ed25519-dalek`), opt-in **FIPS 204 ML-DSA-44 / HybridEd25519MlDsa44** (`fips204 0.5.2`), opt-in **FIPS 203 ML-KEM-768** (`ml-kem 0.3.8`) gossip PCS re-key, always-on `X25519MLKEM768` QUIC transport KEM, RFC 5705 TLS 1.3 EKM session binding, and `SignerBackend` hardware/TEE delegation.
- **Fail-Closed Differential & Crypto Bridge (`crates/sim-eval/tests/differential_vectors.rs`):** Exercises **632/632** full-256-bit Lean golden vectors (`schemaVersion: "4.0.0"`, `SHA-256: 4462656610b9a4dd8fed22fe322318d7330b5c7b0065f1781f3265028e287583`, `23/23` `DenyReason` parity), **28/28** protocol vectors (`schemaVersion: "1.0.0"`, `SHA-256: 07D33AADEBF1CF09C65DE25394A64DECDB4C98CACAF63581EC680086ABE7DA17`), and **18/18** real Ed25519 + BLAKE3 bridge flows.

### 3.2 Lean 4.36 Codebase Breakdown (`lean/DaemonSpec/*.lean`, `v0.0.8`)

All 30 existing `v0.0.7` theorems remained 100% untouched while `EnvelopeSpec.lean` added +164 LOC for Option A gossip ratcheting & PQ rekey projection invariance (`audit_axioms.lean` +39 LOC):

| Module Group | `v0.0.7` LOC | `v0.0.8` LOC | Delta | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `Types`, `Capability`, `CoPresenceDAG`, `PolicyKernel`, `StateMachine`, `Soundness` (6 files) | 1,813 | **1,813** | 0 | Byte-identical across `v0.0.5` → `v0.0.8` |
| `DolevYao.lean` + `ExportVectors.lean` (2 files) | 1,661 | **1,661** | 0 | Full 256-bit 4-lane FNV-1a + `Hash256Hex` `schemaVersion 4.0.0` |
| `NonVacuity.lean` + `SessionAutomata.lean` (2 files) | 736 | **736** | 0 | Byte-identical to `v0.0.6`–`v0.0.7` |
| `EnvelopeSpec.lean` (1 file) | 395 | **559** | **+164** | Added Option A ratchet model + 2 locked theorems (`[]`, `[propext]`); 5 prior theorems untouched |
| `KeyRotation.lean` (1 file) | 227 | **227** | 0 | **4/4 `[]`** zero-axiom proofs untouched |
| `ExportProtocolVectors.lean` (1 file) | 354 | **354** | 0 | Deterministic 28-vector JSON exporter (`schemaVersion 1.0.0`) |
| **Total (`lean/DaemonSpec/*.lean`, 13 files)** | **5,186** | **5,350** | **+164** | `lean/scripts/audit_axioms.lean`: **564 LOC** (**32/32** locked, 0 warnings) |

### 3.3 Per-Theorem Lean Axiom Audit (`lake env lean scripts/audit_axioms.lean` — 32/32 Locked)

| # | Module / Theorem | Axioms (`v0.0.8`) | Signature Lock |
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
| 22 | `EnvelopeSpec.ratchet_consumed_step_rejected` *(new in `v0.0.8`)* | **`[]` (zero axioms)** | LOCKED |
| 23 | `EnvelopeSpec.ratchet_rekey_epoch_projection_invariant` *(new in `v0.0.8`)* | `[propext]` | LOCKED |
| 24 | `SessionAutomata.auth_hydration_cache_non_interference_mismatch` | `[propext]` | LOCKED |
| 25 | `SessionAutomata.auth_hydration_cache_non_interference_deny` | `[propext]` | LOCKED |
| 26 | `SessionAutomata.auth_hydrated_cold_bisimulation` | `[propext]` | LOCKED |
| 27 | `SessionAutomata.witness_receipt_at_most_once` | `[propext]` | LOCKED |
| 28 | `SessionAutomata.witness_receipt_temporal_monotonicity` | `[propext]` | LOCKED |
| 29 | `KeyRotation.key_rotation_unknown_did_never_registered` | **`[]` (zero axioms)** | LOCKED |
| 30 | `KeyRotation.key_rotation_equivocation_quarantines` | **`[]` (zero axioms)** | LOCKED |
| 31 | `KeyRotation.key_rotation_evicts_retired_cache_entries` | **`[]` (zero axioms)** | LOCKED |
| 32 | `KeyRotation.key_rotation_monotonic_seq` | **`[]` (zero axioms)** | LOCKED |

**Axiom Audit Summary:** **32 / 32** locked theorem signatures verified, **0 / 32 `Classical.choice`** (100% constructive), **9 / 32 completely axiom-free (`[]`)**, 21 / 32 `[propext]`, only 2 / 32 using `Quot.sound`.

### 3.4 Tamarin Prover 1.12 Concurrent Dolev-Yao Verification (`tamarin/`, Gate 4d)

Executed via `bash scripts/run_tamarin.sh` (`tamarin-prover 1.12.0` + `maude 3.2`, ~45.9 s end-to-end; `0` partial deconstructions across both models):

| Model / Lemma | Trace Quantifier | Proof Verdict | Steps |
| :--- | :---: | :---: | ---: |
| `daemon_mesh.spthy`: `auth_tls_exporter_reachable` | `exists-trace` | **verified** | 7 |
| `daemon_mesh.spthy`: `auth_tls_exporter_injective_agreement` | `all-traces` | **verified** | 15 |
| `daemon_mesh.spthy`: `witness_receipt_reachable` | `exists-trace` | **verified** | 7 |
| `daemon_mesh.spthy`: `witness_single_use_receipt` | `all-traces` | **verified** | 20 |
| `daemon_mesh.spthy`: `gossip_key_unique` *(reuse, induction)* | `all-traces` | **verified** | 51 |
| `daemon_mesh.spthy`: `gossip_reveal_before_use` *(reuse)* | `all-traces` | **verified** | 227 |
| `daemon_mesh.spthy`: `gossip_rekey_before_reveal` *(reuse, induction)* | `all-traces` | **verified** | 3 |
| `daemon_mesh.spthy`: `gossip_key_forward_secrecy_inductive` *(reuse, induction)* | `all-traces` | **verified** | 50 |
| `daemon_mesh.spthy`: `gossip_key_pcs_inductive` *(reuse, induction)* | `all-traces` | **verified** | 188 |
| `daemon_mesh.spthy`: `gossip_ratchet_and_rekey_reachable` | `exists-trace` | **verified** | 24 |
| `daemon_mesh.spthy`: `gossip_ratchet_forward_secrecy` | `all-traces` | **verified** | 4 |
| `daemon_mesh.spthy`: `gossip_mlkem_post_compromise_security` | `all-traces` | **verified** | 8 |
| `daemon_mesh.spthy`: `gossip_overlap_prerotation_reachable` | `exists-trace` | **verified** | 7 |
| `daemon_mesh.spthy`: `gossip_overlap_root_isolation` | `all-traces` | **verified** | 18 |
| `daemon_mesh_controls.spthy`: `ctrl_no_exporter_binding_falsified` | `all-traces` | **falsified (counterexample)** | 5 |
| `daemon_mesh_controls.spthy`: `ctrl_no_ratchet_erasure_falsified` | `all-traces` | **falsified (counterexample)** | 8 |
| `daemon_mesh_controls.spthy`: `ctrl_no_cid_announce_overlap_check_falsified` | `all-traces` | **falsified (counterexample)** | 7 |

### 3.5 Verus `0.2026.12.20` Unbounded Rust Refinement (`crates/mesh-verus`, Gate 4e)

Executed via `bash scripts/run_verus.sh` (`Verus 0.2026.12.20.7c69201`, commit `7c69201`, Rust `1.100.1-x86_64-unknown-linux-gnu`, **209 verified, 0 errors**, ~26.3 s, `0` `admit()`/`assume()`/`external_body`/`unsafe`, `#![forbid(unsafe_code)]`):

| Module (`crates/mesh-verus/src/`) | LOC | Unbounded Refinement Properties Proven |
| :--- | ---: | :--- |
| `leb128_proofs.rs` | 785 | `∀ v: u64` canonical LEB128 roundtrip (`verify_leb128_roundtrip_all_u64`), arbitrary-tail prefix roundtrip (`verify_leb128_prefix_roundtrip`), and canonical injectivity (`verify_leb128_canonical_injectivity`, zero overflow, zero panics) |
| `session_proofs.rs` | 896 | Unbounded trace-length `AuthSessionMachine` cache non-interference on abort/mismatch/deny & terminal absorption (`run_auth_trace_non_interference`, `run_auth_trace_from_terminal`); `WitnessSessionMachine` inductive at-most-once receipt emission (`receipt_count <= 1`) & strict RTT bound (`verify_witness_receipt_at_most_once`) |
| `kernel_proofs.rs` | 1,227 | Unbounded chain depth `N` and revocation-list size `M` fail-closed revocation (`admit_high_tier_guards`), monotonic scope & `[not_before, expiry]` attenuation (`valid_chain`), root equivocation & challenge-window freeze, non-zero successor commitment, and strictly increasing root epoch (`valid_root_transition`) |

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
4. **`JsonRpcIntentFrame` (A2A v1.0 JSON-RPC 2.0 + Presence):** Full JSON-RPC envelope (**5,069 B** at depth 2 under `schemaVersion 4.0.0` 64-char hex 256-bit `Hash` in `results/latency_and_bytes.csv`).

| Delegation Depth | Criterion End-to-End Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 (`latency_and_bytes.csv`) | Compact CBOR (No Pres.) | Compact CBOR (+ Pres.) | Cold DAG-CBOR (+ Pres.) | Full A2A JSON-RPC *(v4.0.0 hex)* | `v0.0.7` `wire_budget --quick` Round-Trip (No-Pres / +Pres / DAG-CBOR / JSON-RPC) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **1** | **481.08 µs** `[473.86, 488.92] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **478 B** | **936 B** | 4,185 B | `11.64` / `20.97` / `16.45` / `40.23 µs` |
| **2** | *(interpolated ~581 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** (`< 480 B`) | **568 B** (`< 600 B`) | **1,177 B** (`< 1,200 B`) | 5,069 B | `16.20` / `24.74` / `21.53` / `49.70 µs` |
| **3** | **680.16 µs** `[666.42, 693.76] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **658 B** | 1,418 B | 5,950 B | `20.55` / `27.57` / `24.58` / `59.06 µs` |
| **5** | **775.78 µs** `[765.72, 787.15] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | **838 B** | 1,900 B | 7,671 B | `28.49` / `35.59` / `34.68` / `79.82 µs` |
| **10** | **1,176.5 µs** `[1,154.6, 1,201.9] µs` | `1,788.27` / `2,053.04` / **`2,171.36 µs`** | **1,172 B** | **1,288 B** | 3,105 B | 12,040 B | — |
| **20** | **1,967.8 µs** `[1,930.7, 2,012.3] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | **2,188 B** | 5,515 B | 20,736 B | — |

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

### 5.3 Deterministic BLE 5.x & IEEE 802.15.4z HPRF UWB Radio-Link Budget (`results/radio_link_budget.csv`, 28 Rows)

`crates/sim-channel/src/radio_link.rs` (`585 LOC`, zero floating-point operations, Miri 16-seed verified) models fragmentation, expected / p95 retransmission latency, transceiver energy (`µJ`), and `5 ms` witness RTT budget compliance across **4** radio profiles (`Ble5ExtAdv`, `Ble5Gatt244`, `Ble5Gatt495`, `Uwb802154zHprf` @ `3.0 m` / `20 ns` ToF) and **7** protocol workloads (`28` deterministic rows):

| Radio Profile | `witness_echo_128b` (PDUs / Exp / p95 / µJ) | `gossip_256b` & `pq_cid_announce_256b` | `classic_ble_warm_640b` | `classic_ble_cold_1280b` | `pq_warm_8192b` | `pq_cold_16384b` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`Ble5ExtAdv`** *(255 B, 1M PHY)* | `1` / `1.47 ms` / `23.52 ms` / `43 µJ` | `2` / `3.24 ms` / `25.08 ms` / `66 µJ` | `3` / `7.08 ms` / `28.68 ms` / `126 µJ` | `6` / `14.45 ms` / `35.39 ms` / `232 µJ` | `33` / `90.13 ms` / `127.27 ms` / `1,350 µJ` | `65` / `179.83 ms` / `209.76 ms` / `2,675 µJ` |
| **`Ble5Gatt244`** *(244 B, 15 ms CI)* | `1` / `8.57 ms` / `32.29 ms` / `37 µJ` | `2` / `9.65 ms` / `33.20 ms` / `54 µJ` | `3` / `11.75 ms` / `35.14 ms` / `89 µJ` | `6` / `31.01 ms` / `53.90 ms` / `167 µJ` | `34` / `179.49 ms` / `214.12 ms` / `944 µJ` | `68` / `351.48 ms` / `396.86 ms` / `1,867 µJ` |
| **`Ble5Gatt495`** *(495 B, 7.5 ms CI)* | `1` / `4.75 ms` / `18.29 ms` / `37 µJ` | `1` / `5.27 ms` / `18.80 ms` / `46 µJ` | `2` / `7.30 ms` / `20.74 ms` / `82 µJ` | `3` / `10.36 ms` / `23.70 ms` / `135 µJ` | `17` / `75.01 ms` / `86.95 ms` / `780 µJ` | `34` / `146.26 ms` / `166.40 ms` / `1,539 µJ` |
| **`Uwb802154zHprf`** *(1,023 B, 27.24 Mbps)* | **`1` / `172 µs` / `624 µs` / `31 µJ`** | **`1` / `210 µs` / `662 µs` / `38 µJ`** | **`1` / `323 µs` / `774 µs` / `59 µJ`** | `2` / `665 µs` / `1.12 ms` / `117 µJ` | `9` / `3.78 ms` / `4.21 ms` / `652 µJ` | `17` / `7.43 ms` / `7.84 ms` / `1,279 µJ` |

*(Key insight: `pq_cid_announce_256b` keeps PQ gossip announcements identical to `classic_ble_gossip_256b` at `1–2` BLE PDUs / `46–66 µJ`, avoiding the `17–34` BLE PDU / `75–179 ms` penalty of pushing raw `8,192 B` PQ warm cells over BLE while offloading oversized PQ artifacts to `DAEMON_ARTIFACT_ALPN` or `Uwb802154zHprf`.)*

![Deterministic BLE 5.x & IEEE 802.15.4z HPRF UWB Radio-Link Budget across Protocol Workloads](results/charts/radio_link_budget.svg)

### 5.4 Statistical Constant-Time Timing Regression (`crates/sim-eval/tests/ct_dudect.rs`)

Executed in `--release` with deterministic PRNG interleaving and 95th-percentile OS-jitter cropping (Welch's t-test threshold `|t| < 4.5`):

| Target (`cargo test --release -p sim-eval --features pq-mldsa --test ct_dudect -- --ignored --nocapture`) | Class 0 vs. Class 1 | Measured `|t|` | Status |
| :--- | :--- | ---: | :---: |
| `mesh_codec::unpad_plaintext` | `16 B` vs. `200 B` padded payload | **`0.1965`** (`126,975.5` vs. `126,933.2 ns`) | **PASS** |
| `BlindedGossipEnvelope::open` (`open_frame_ct`) | Invalid MAC vs. valid MAC + bad pad *(fixed from `\|t\| = 31.99` heap-alloc leak)* | **`1.4832`** (`76,370.2` vs. `76,128.7 ns`) | **PASS** |
| `sim_core::verify_agile` (`HybridEd25519MlDsa44`) | Ed25519-tampered vs. ML-DSA-44-tampered | **`0.1658`** (`291,828.9` vs. `291,949.2 ns`) | **PASS** |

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

### 6.1 Explicit Architectural & Evaluation Boundaries (`v0.0.8`)

- **Physical UWB Radio Hardware & TEE Enclave Boundaries (`RangingSensor` & `SignerBackend` HALs):** Live `mesh-iroh` enforces real Ed25519 / opt-in ML-DSA-44 signing (including hardware-delegated signing via `SignerBackend` + `MockHardwareEnclaveSigner` presence gating and monotonic sign counters), always-on `X25519MLKEM768` transport KEM, `SessionBinding` decoupling, and a linear 2-step timed nonce-echo bound over `DAEMON_WITNESS_ALPN`, while physical sub-nanosecond IEEE 802.15.4z UWB Time-of-Flight radios and OS-specific hardware security modules (Apple Secure Enclave, Android StrongBox, TPM 2.0) remain isolated behind the `RangingSensor` and `SignerBackend` traits. Software QUIC RTT (`~5 ms`) filters coarse WAN/proxy latency only and cannot substitute for physical UWB distance-bounding hardware (`20 ns` / `3 m`).
- **Offline Partition & Guardian-Race Boundaries:** Under hard zero-encounter isolation, offline gossip cannot deliver revocations or root rotations until encounters resume (`ByzantineRootHolder_IsolatedPartition` drops to `12.95%` containment at `168 h`; sparse-encounter revocation half-life is `26,130 ± 239 s` vs. `255 ± 63 s` dense). Likewise, without a pre-committed offline successor key, an active Byzantine holder of the current root key can veto guardian recovery attempts before `72` epochs elapse (`ByzantineRootHolder_GuardianRace_NoSuccessor`: `0.00%` heal for `0..72 h` partitions), making the mandatory BLAKE3 successor commitment essential for fast-path recovery.
- **Insider-vs-External Metadata-Privacy & Forward-Secrecy / PCS Boundary (`BlindedGossipEnvelope`):** Fixed-size **256 B** epoch+step-AAD ratcheted gossip envelopes conceal cleartext DIDs, delta types, and revocation/veto targets from passive external LAN/link observers, reject unauthenticated or out-of-window frames in constant time (`open_frame_ct`, `|t| = 1.4832`) before acquiring any lock, erase consumed ratchet keys for forward secrecy, and heal post-compromise state via authenticated `ML-KEM-768` re-keying (`CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7`, verified by Tamarin 1.12). Uniform **640 B** (`ClassicBle`) or **8,192 B** (`PostQuantum`) warm padded `DAEMON_AUTH_ALPN` cells eliminate warm tier-length distinguishability over QUIC; link-layer traffic-analysis metadata (packet timing, burst cadence, `DAEMON_ARTIFACT_ALPN` follow-up fetches, mDNS announcements) remains outside the envelope's confidentiality boundary.
- **Post-Quantum Wire Footprint & Feature-Gate Boundary (`ClassicBle` vs. `PostQuantum`):** Full 256-bit `Hash` (`schemaVersion 4.0.0`), `X25519MLKEM768` transport KEM, and Option A forward-secret gossip ratcheting are always enabled with zero BLE cell inflation, whereas FIPS 204 ML-DSA-44 (`1,312 B` pk / `2,420 B` sig), hybrid (`1,344 B` pk / `2,484 B` sig), and FIPS 203 `ML-KEM-768` PCS re-key require opt-in `--features pq-mldsa` (and `WireProfile::PostQuantum` `8,192/16,384/32,768 B` when used on warm L7 bundles; cold-path `Ed25519 -> HybridEd25519MlDsa44` owner-root rotation and `256 B` `0x06 CidAnnounce` preserve classic BLE link budgets).

---

## 7. Verification Suite Summary (Gates 0–9 + 4b–4e)

Executed end-to-end via [`scripts/ci_gate.ps1`](scripts/ci_gate.ps1) (with POSIX parity in [`scripts/ci_gate.sh`](scripts/ci_gate.sh) and 3-OS + Miri + Kani + Tamarin + Verus + live `cvc5` automation in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Gate | Description | Result |
| :--- | :--- | :---: |
| **Gate 0** | Verified-core clean working-tree & `v0.0.8` tag immutability check (`lean/`, `tamarin/`, `crates/sim-core/`, `crates/sim-policy/`, `crates/mesh-codec/`, `crates/mesh-verus/`, `policies/`, `vectors/`) | **PASS** |
| **Gate 1** | Lean 4 build (`leanprover/lean4:v4.36.0`, zero Mathlib, zero warnings) | **PASS** (0 warnings) |
| **Gate 2** | Static forbidden-token scan + `audit_axioms.lean` (**32** locked constructive theorem signatures, **0/32 `Classical.choice`**, **9/32 zero-axiom `[]`**) | **PASS** |
| **Gate 3** | `lake exe export_vectors` (`schemaVersion: "4.0.0"`, `632` full-256-bit golden) + `lake exe export_protocol_vectors` (`schemaVersion: "1.0.0"`, `28` protocol) determinism & tracked parity | **PASS** (`446265...7583` / `07D33A...7DA17`) |
| **Gate 4a** | `#![forbid(unsafe_code)]` on all 7 crates (`6` workspace + `mesh-verus`), `crates/clippy.toml` (`HashMap`/`HashSet` ban), `cargo fmt`, `clippy -D warnings` (default + `--features sim-core/pq-mldsa,mesh-iroh/pq-mldsa,sim-eval/pq-mldsa`), `cargo test --workspace`, and `cargo test -p sim-core --features pq-mldsa` (incl. `proptest` & 10,752-case Cedar truth table) | **PASS** |
| **Gate 4b** | `MIRIFLAGS="-Zmiri-many-seeds=0..16"` on `sim-core --lib`, `sim-channel --lib` (incl. `radio_link`), & `mesh-codec --lib -- --skip prop_`, plus `MIRIFLAGS="-Zmiri-seed=0"` on `sim-core --features pq-mldsa --lib -- miri_fast_pq_mldsa_` (ML-DSA-44 + `MockHardwareEnclaveSigner`) | **PASS** (0 UB; deterministic across 16 seeds + live ML-DSA-44) |
| **Gate 4c** | Kani CBMC bit-vector verification (`cargo kani -p mesh-codec --output-format terse`, CaDiCaL) across all **14** codec, `WireProfile::PostQuantum`, `0x06 CidAnnounce` (`1..=7`), Option A ratchet nonce/AAD & session-automata harnesses | **PASS** (14/14 harnesses, 0 failures) |
| **Gate 4d** | Tamarin Prover `1.12.0` + `maude 3.2` concurrent Dolev-Yao verification (`bash scripts/run_tamarin.sh`, enforced in CI job `tamarin-protocol-verify`) | **PASS** (14/14 verified + 3/3 controls falsified, 0 partial deconstructions) |
| **Gate 4e** | Verus `0.2026.12.20.7c69201` (Rust `1.100.1-x86_64-unknown-linux-gnu`) unbounded Rust refinement (`bash scripts/run_verus.sh`, enforced in CI job `verus-rust-refine`) | **PASS** (209 verified, 0 errors, 0 bypass tokens) |
| **Gate 5a** | Differential verification (`differential_vectors`): **632/632** full-256-bit golden + **28/28** protocol + **18/18** real Ed25519/BLAKE3 crypto-bridge flows | **PASS** (23/23 `DenyReason`s) |
| **Gate 5b** | `cedar-policy-symcc 0.9.1` SMT policy invariants (`--features symcc`) over all **19** frozen rules (`InvokeLow`, `InvokeMedium`, `InvokeHigh` equivalence & safety + 16-rule minimality + 64-bit overflow safety) | **PASS** *(5/5 live `cvc5 1.3.1` SMT suites enforced on Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1`)* |
| **Gate 6** | Byte-identical replay (`--release --seed 42 --plots` × 2) across all **14** CSV/JSONL/SVG artifacts (`7` CSV + `1` JSONL + `6` SVG incl. `radio_link_budget.{csv,svg}`) | **PASS** (14/14 exact SHA-256 matches) |
| **Gate 7** | Criterion microbenchmarks (`admission_latency` + `wire_budget`, asserting `452 B`/`568 B`/`1,177 B` inner budgets + `640 B`/`1,280 B` `ClassicBle` & `8,192 B` `PostQuantum` padded cells) | **PASS** |
| **Gate 8** | 3-OS + Miri + Kani + Tamarin + Verus workflow validation, twin PS1/POSIX script parity (`Gate 0`–`Gate 9` incl. `4d`/`4e`), and automated scope-terminology hygiene scan (incl. `tamarin/*.spthy`) | **PASS** (0 hits) |
| **Gate 9** | Live offline Iroh 1.7 PQ-ready transport & ratcheted/rekeyed gossip verification (`mesh-iroh`: offline posture check, `clippy -D warnings` default + `pq-mldsa`, default **47/47** [`23` unit + `1` `lan_mdns` + `23` `loopback_e2e`], `pq-mldsa` **54/54** [`24` unit + `1` `lan_mdns` + `29` `loopback_e2e`]) | **PASS** |

---

## 8. Calibration Notes & Academic References

Latency parameters, stochastic UWB ranging error distributions, correlated multipath quorum bounds, attenuated delegation semantics, CRDT convergence mechanics, and Cedar formal policy verification properties are grounded in peer-reviewed distributed-systems, formal-verification, and stochastic-channel-reliability literature:

- **Delegation Chain Verification & Edge Authorization Budgets:** `arXiv:2612.00103` (delegation verification latency across chain depths 1–20: `0.60–3.28 ms`), `arXiv:2603.24775` (compact Rust verification core baseline: `0.049 ms`), `arXiv:2609.06500` (decentralized attenuated capability delegation and offline verification models).
- **Formal Policy Verification & Authorization Semantics:** `arXiv:2403.04651` (Cedar authorization language formal verification and SMT-backed policy analysis), `arXiv:2407.01688` (formal reasoning for fine-grained capability and policy guards), `arXiv:2612.03493` (typed inter-agent intent framing and deterministic policy enforcement), `arXiv:2612.14398` (verifiable local-first agent authorization boundaries).
- **Stochastic Physical-Layer Ranging & Proximity Quorums:** `arXiv:2111.05313` (IEEE 802.15.4z HRP UWB stochastic distance-bounding error characterization and false-acceptance bounds), `arXiv:2406.06252` (time-hopped DS-TWR ranging reliability with `p_far < 0.0001` and leading-edge detection threshold modeling), `arXiv:2104.11042` (empirical indoor UWB LOS/NLOS multipath attenuation across `0..20 dB` and direct-path shadowing error models).
- **Causal History DAGs, Equivocation Detection & CRDT Anti-Entropy Convergence:** `arXiv:2608.04957` (decentralized physical-witnessing co-presence proofs), `arXiv:2607.10305` (Byzantine CRDT grow-only set of offline-verifiable equivocation proofs), `arXiv:2402.08068` (hash-pointer DAG CRDT equivocation detection), `arXiv:2504.08048` (equivocation-free DAG consensus bounds), `arXiv:2605.00065` (compact edge Merkle log verification and wire footprint).
