# Verification & Benchmark Results: Offline-First, Post-Quantum-Ready Inter-Daemon Capability, Co-Presence, Recovery & Agent-Guardrail Protocol (`v0.0.9` Core + `v0.1.0`–`v0.2.1` Suite)

> **Provenance:** `seeds=42..52` (10 deterministic seeds, 30-day virtual horizon; `git_sha=dda3880f5ae1` in `results/*.csv`) · `lean_toolchain=leanprover/lean4:v4.36.0` (Zero Mathlib, 34/34 locked, 11/34 `[]`, full 256-bit `Hash`, `CrashRecovery.lean`) · `tamarin-prover=1.12.0` (`maude 3.2`, unified Flow C: 23/23 verified + 4/4 controls falsified) · `verus=0.2026.12.20.7c69201` (Rust `1.100.1`, **615 verified, 0 errors** = `253` core + `362` v2 as recorded at `4f3d8f5`; `verus --compile` parity over `632+9+28+25+3` core + `347` v2 vectors at `4f3d8f5`, plus Q54 reciprocal sweep added in `fcedb6c`) · `cedar-policy=4.15.0` · `cedar-policy-symcc=0.9.1` · `cvc5 1.3.1` (Ubuntu/macOS/Windows CI) · `kani-verifier=0.69.0` / `CBMC 6.11.0` (CaDiCaL, **38/38 harnesses** = `15` `mesh-codec` + `10` `mesh-guard` + `4` `mesh-oracle` + `9` `mesh-radio`) · Rust Workspace (`edition = "2024"`, workspace `version = "0.2.1"`, **12 crates** `#![forbid(unsafe_code)]`: **10** workspace + standalone `mesh-verus` `0.1.0` & `mesh-verus-v2` `0.2.1`, `clippy.toml` `HashMap`/`HashSet` ban, `subtle=2.6.1`, `zeroize=1.9.2`, opt-in `fips204=0.5.2` ML-DSA-44 + `ml-kem=0.3.8` ML-KEM-768) · `iroh=1.7.0` (`X25519MLKEM768` + RFC 5705 TLS 1.3 EKM) / `iroh-gossip=0.101.0` / `iroh-mdns-address-lookup=0.6.1`

---

## 1. Acceptance Target Scorecard (Frozen `v0.0.9` Core + `v0.1.0`–`v0.2.1` Agent Mesh, Guardrails & Chiral Dyadic Suite)

| Acceptance Target | Requirement | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **1. Lean 4.36 Formal Soundness (`lean/`, Gates 1–2)** | 34 locked constructive theorems (`Soundness`, `NonVacuity`, `EnvelopeSpec`, `SessionAutomata`, `KeyRotation`, `CrashRecovery`), full 256-bit `Hash`, 0 `sorry`, 0 Mathlib, 0 warnings | **34 / 34** signature-locked theorems, **0 / 34 `Classical.choice`** (100% constructive), **11 / 34 zero-axiom (`[]`)**, 21 / 34 `[propext]`, 2 / 34 `[propext, Quot.sound]`; `5,482 LOC` across 14 `lean/DaemonSpec/*.lean` files + `584 LOC` in `audit_axioms.lean`; 0 warnings across 11 strict linters | **PASS** |
| **2. Tamarin 1.12 Unified Flow C Proof (`tamarin/`, Gate 4d)** | Unified concurrent Dolev-Yao proof of TLS EKM agreement, witness single-use receipt, `RatchetStrict` domain-separated `k_rekey_chain` + per-sender `k_sender_0` erasure, authenticated `ML-KEM-768` PCS rekey, overlap isolation + 4 negative controls | `daemon_mesh.spthy` (`637 LOC`): **23 / 23 `verified`** (`0` falsified, `0` incomplete, `0` partial deconstructions across 34 refined cases); `daemon_mesh_controls.spthy` (`251 LOC`): **4 / 4 `falsified`** (`0` partial deconstructions across 22 cases, incl. `ctrl_unseparated_active_key_retention_falsified`); `bash scripts/run_tamarin.sh` enforced in CI job `tamarin-protocol-verify` | **PASS** |
| **3. Verus Unbounded Refinement & Compiled Parity (`mesh-verus` + `mesh-verus-v2`, Gate 4e)** | Zero-drift unbounded refinement over `∀ v: u64` LEB128, session traces, kernel/root invariants, crash recovery, plus `v0.2.1` pillars (`I2`/`I4`/`I6`/`I7`, floor-median oracle, KISS/reassembly, `ChiralDyadicCell64`/`HelicalTorusTopology`) + `verus --compile` parity with 0 `admit`/`assume`/`external_body`/`unsafe` | `Verus 0.2026.12.20.7c69201` (Rust `1.100.1-x86_64-unknown-linux-gnu`): **615 verified, 0 errors** (**253** core in `crates/mesh-verus/`, `5,222` `.rs` LOC + **362** v2 in `crates/mesh-verus-v2/`, `6,889` `.rs` LOC; `#![forbid(unsafe_code)]`); `verus --compile` parity PASS (**632/632** golden + **9/9** root + **28/28** protocol + **25/25** LEB128 + **3/3** crash-recovery + **347** v2 vectors at `4f3d8f5`, plus Q54 reciprocal sweep added in `fcedb6c`); enforced in CI job `verus-rust-refine` | **PASS** |
| **4. Kani CBMC Bit-Vector Proofs (`mesh-codec` + `mesh-{guard,oracle,radio}`, Gate 4c)** | Exhaustive SAT/SMT bit-vector proofs for core codecs/ratchets/sessions and `v0.2.1` guard (`I2`/`I4`/`I6`/`I7` + `DyadicBanachGuard`), oracle floor-median, and radio CRC-16/framing/KISS/`ChiralAirtimeShaper` | **38 / 38** Kani CBMC (`0.69.0` / `CBMC 6.11.0`, CaDiCaL) harnesses verified with **0 failures** (`15` `mesh-codec` + `10` `mesh-guard` + `4` `mesh-oracle` + `9` `mesh-radio`), enforced via `scripts/run_kani_v2.sh` and CI job `kani-codec-verify` | **PASS** |
| **5. Frozen Cedar TCB & Multi-Tier SMT (`policies/` + `app_policy`, Gate 5b)** | Frozen 19-rule Cedar policy + exhaustive truth-table + `cvc5` SymCC proofs for Low/Med/High + orthogonal `PqEnforcementPolicy` + `DaemonApp` v2 monotonic refinement | **19** frozen schema-validated rules (3 `permit` + 16 pairwise-disjoint `forbid`), **10,752-case** Cartesian truth-table + 23/23 `DenyReason` parity, and **5 / 5** live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT suites across `InvokeLow`, `InvokeMedium`, and `InvokeHigh` + 16-rule minimality & 64-bit overflow safety, plus `mesh-iroh::app_policy` `DaemonApp` v2 (**26** context attributes incl. `besovPeakQ16` / `cascadeChiralityQ16`) refinement checks | **PASS** |
| **6. Constant-Time Hardening, `SignerBackend`, `RatchetStrict` & Miri (Gates 4a–4b)** | `#![forbid(unsafe_code)]`, `ZeroizeOnDrop`, branchless CT codecs, non-short-circuiting hybrid verify, zero-static-key `RatchetStrict` RAM hygiene, `SignerBackend` + `RollbackSeal`, `ChiralDyadicCell64` `idiv`-free kernel, Miri 16-seed + `pq-mldsa`, Welch's t-test `ct_dudect` (`\|t\| < 4.5`) | Enforced on all **12** crates (**10** workspace incl. `mesh-guard`, `mesh-oracle`, `mesh-radio`, `daemon-mesh-cli` + `mesh-verus` + `mesh-verus-v2`); Miri `-Zmiri-many-seeds=0..16` PASS on `sim-core` (10), `sim-channel` (11), `mesh-codec` (25) + `-Zmiri-seed=0` PASS on `miri_fast_pq_mldsa_`; **4** `ct_dudect` targets PASS (`\|t\| = 0.1965` / `1.4832` / `0.1658` core + `ChiralDyadicCell64::step` Target 4) | **PASS** |
| **7. Golden, Protocol & Crypto Bridge Parity (Gate 5a)** | `>= 620` full-256-bit golden vectors (`v4.0.0`) + `>= 28` protocol vectors (`v1.0.0`) + 18 Ed25519/BLAKE3 flows | **632 / 632** Lean golden vectors (`schemaVersion: "4.0.0"`, `SHA-256: 446265...7583`, **23 / 23** `DenyReason`s), **28 / 28** protocol vectors (`SHA-256: 07D33A...7DA17`), and **18 / 18** real Ed25519/BLAKE3 bridge flows at 100% parity | **PASS** |
| **8. Compact Wire Budget, Dual Profiles & Radio Budget (Gates 6–7)** | `< 480 B` / `< 600 B` / `< 1,200 B` inner CBOR; `ClassicBle` (`640 B`) & `PostQuantum` (`8,192 B`) cells; frozen `256 B` Option A v2 Sender-Key gossip; 28-row BLE 5.x & UWB pure-integer radio budget; byte-identical replay | **452 B** / **568 B** / **1,177 B** inner CBOR; `640 B` (`763.54 ns`) / `8,192 B` (`10.781 µs`) cells; **14 / 14** byte-identical Gate 6 artifacts (`7` CSV + `1` JSONL + `6` SVG incl. `radio_link_budget.{csv,svg}`); `1.177 ms` Criterion mean / `2.171 ms` edge `p99` at depth 10 | **PASS** |
| **9. Live Offline PQ Transport, Durable Store, Agent Suite, CLI & 3-OS CI (Gates 8–9)** | 3-OS CI + Miri + Kani (core + v2) + Tamarin + Verus (core + v2) + twin PS1/POSIX scripts + hygiene + live offline `mesh-iroh`, `mesh-guard` (`I1–I7`), `mesh-oracle`, `mesh-radio`, `daemon-mesh-cli` | `.github/workflows/ci.yml` (`ubuntu-latest`, `macos-latest`, `windows-latest`, `miri`, `kani` 38/38, `tamarin` 23+4, `verus` 615+parity, `cvc5 1.3.1`); `mesh-iroh` (default + `pq-mldsa`) & `mesh-guard` `reference_monitor_invariants` (default + `pq-mldsa`) enforced in Gate 9; **210/210** `symcc`/`pq-mldsa` crate tests (recorded at `4f3d8f5`); `mesh-radio` `suite_composition_e2e` (5 E2E tests); `daemon-mesh-cli` **10** subcommands & **7** smoke tests; 0 relays, 0 AGPL deps, 0 hygiene hits | **PASS** |

---

## 2. `v0.0.9` Closure Summary ("Close the Composition Seams & Survive a Reboot")

Wave 9 (`v0.0.9`) closes the remaining formal-to-implementation composition seams identified after `v0.0.8`—eliminating RAM retention of unratcheted gossip epoch keys, scaling Option A ratcheting to concurrent $N \ge 3$ meshes via per-sender Sender Keys inside the frozen `256 B` BLE envelope, linking Verus's executable proofs directly against the full Lean golden/protocol test suites via `verus --compile`, adding crash-safe rollback-sealed reboot persistence backed by Lean + Verus proofs, and shipping an immediately runnable zero-extra-dependency `daemon-mesh` CLI—without modifying the frozen `19`-rule `policies/daemon.cedar` or inflating wire budgets:

1. **Tamarin 1.12 Unified Flow C & 4th Negative Control (`tamarin/`, Gate 4d):** Replaces `v0.0.8`'s split Flow C parts with a single cohesive `GossipKeyRing` in [`tamarin/daemon_mesh.spthy`](tamarin/daemon_mesh.spthy) (`637 LOC`, `RatchetStrict` mode: zero retained static active key), initialized from an immediately erased epoch root `~r` deriving domain-separated `k_rekey_chain = kdf_rekey_chain(~r)` (with dynamic compromise `Reveal_RekeyChainKey`) and per-sender `k_sender_0 = kdf_sender(~r, $A)` (erased on each step via linear single-use `GossipSendSlot`/`GossipRecvSlot`), plus separate retired overlap key `~k_old` strictly bounded to pre-rotation deltas (`delta_ep < e_active`). Verifies **23/23 lemmas** (`0` partial deconstructions across 34 refined cases, adding `gossip_rekey_chain_domain_separation`). Paired with [`tamarin/daemon_mesh_controls.spthy`](tamarin/daemon_mesh_controls.spthy) (`251 LOC`) proving **4/4 negative controls falsified** (`0` partial deconstructions across 22 cases), including new 4th control `ctrl_unseparated_active_key_retention_falsified` proving that retaining persistent `!Ctrl4GossipActiveKey(~gid, ~k0)` alongside ratcheted state (the `v0.0.8` RAM-retention bug) breaks `gossip_ratchet_forward_secrecy`.
2. **Forward-Secrecy RAM Retention Fix & Option A v2 Per-Sender Sender Keys** ($N \ge 3$, `mesh-codec`, `mesh-iroh`):
   - **Zero-Retention Domain-Separated Sub-Roots (`crates/mesh-iroh/src/gossip.rs`, `4,635 LOC` at `v0.0.9`; `5,067 LOC` at HEAD):** Introduces `GossipKeyMode::{StaticCompat, RatchetStrict}` (`Default = StaticCompat` for backward compatibility; `RatchetStrict` enforced by `daemon-mesh-cli` and Tests 30–31). On epoch initialization, `GossipKeyRing` derives domain-separated `static_key: Option<Zeroizing<[u8; 32]>>` (`DOMAIN_GOSSIP_STATIC_SUBROOT`, `None` in `RatchetStrict`), `epoch_tag_key` (`DOMAIN_GOSSIP_SENDER_TAG_KEY`), `rekey_chaining_key` (`DOMAIN_GOSSIP_REKEY_CHAIN`), and per-sender ratchet roots (`DOMAIN_GOSSIP_SENDER_RATCHET`), then immediately executes `epoch_root.zeroize()`.
   - **Option A v2 Sender Keys inside Frozen `256 B` BLE Envelope (`crates/mesh-codec/src/envelope.rs` & `kani_proofs.rs`):** Embeds big-endian `ratchet_step` in `nonce[0..4]`, a 4-byte blinded sender tag (`BLINDED_GOSSIP_SENDER_TAG_BYTES = 4`, `derive_blinded_sender_tag`, matched in constant time via `mesh_codec::ct_eq_4`) in `nonce[4..8]`, and a 16-byte salt (`BLINDED_GOSSIP_SENDER_SALT_BYTES = 16`) in `nonce[8..24]` (`encode_sender_ratchet_nonce`, `extract_sender_tag_from_nonce`, `extract_sender_salt_from_nonce`)—`0` extra wire bytes, preserving exact **256 B** envelope length and v1 `nonce[0..4]` step compatibility. Proven by new Kani **Harness 12** (`proof_sender_ratchet_nonce_and_ct_eq_4_bijection`, **15/15** harnesses, 0 failures) and verified live across a 5-node concurrent storm in always-on E2E **Test 30** (`test_five_node_concurrent_sender_key_ratchet_storm_and_zero_k0_retention`).
3. **Verus Zero-Drift Alignment & `verus --compile` Compiled Vector Parity (`crates/mesh-verus/`, Gate 4e):**
   - Eliminates all enum/signature drift between `mesh-verus` and production crates: `Leb128Error` matches `mesh-codec`'s exact 4 variants (`Truncated`, `Overflow`, `Unterminated`, `NonCanonical`), `WitnessOutcome` (6 variants) and `WitnessSessionState::Terminated(WitnessOutcome)` match `mesh-codec::session` 1:1, and `kernel_proofs.rs` adds `Tier::{Low, Medium, High}`, `validate_root_state`, and all-tier `admit_guards` mirroring `sim-core::kernel::admit` 1:1.
   - Adds [`crash_recovery_proofs.rs`](crates/mesh-verus/src/crash_recovery_proofs.rs) (`688 LOC`) proving unbounded monotonic security and torn-tail truncation idempotence (`verify_recover_frames_torn_tail_idempotent`), bringing Verus to **253 verified, 0 errors** (`0` bypass tokens).
   - Adds zero-dependency [`parity_check.rs`](crates/mesh-verus/parity_check.rs) (`1,455 LOC`, `#![forbid(unsafe_code)]`) compiled and linked directly against `verus --compile` `libmesh_verus.rlib` in `scripts/run_verus.sh`, proving exact compiled parity across **632/632** golden (`permit=103`, `deny=529`, `high=301`, `23/23 DenyReason`), **9/9** `valid_root_transition` boundary cases, **28/28** protocol (`envelope=8`, `auth=10`, `witness=10`), **25/25** LEB128, and **3/3** crash-recovery vectors.
4. **Crash-Safe Durable Journal/Checkpoint & Hardware-Counter `RollbackSeal` (`CrashRecovery.lean`, `mesh-iroh/src/store.rs`):**
   - **Lean 4.36 [`CrashRecovery.lean`](lean/DaemonSpec/CrashRecovery.lean) (`132 LOC`):** Proves `crash_recovery_monotonic_security` (`[]`) and `crash_recovery_torn_tail_idempotent` (`[]`), bringing Lean to **34/34** locked constructive theorems (`0/34 Classical.choice`, **11/34 zero-axiom `[]`**).
   - **Production Durable Store ([`crates/mesh-iroh/src/store.rs`](crates/mesh-iroh/src/store.rs), `882 LOC` at `v0.0.9`; `1,304 LOC` at HEAD with `DMJ1` compaction):** `DurableNodeStore` persists monotonic security state (root epoch, revocations, equivocators, device rotation sequences, and advanced per-sender ratchet floors—NEVER persisting unratcheted $k_0$) via append-only `[len: u32 BE][cbor][blake3_chain_hash: 32 B]` `journal.cbor` (`sync_data()`) and atomic `checkpoint.cbor.tmp -> sync_all() -> rename("checkpoint.cbor")` sealed via `&dyn SignerBackend` (`RollbackSeal` over `DOMAIN_DURABLE_ROLLBACK_SEAL` + hardware monotonic `sign_counter()`). Enforces idempotent torn-tail truncation, mid-file `JournalHashMismatch`, and fail-closed boot-time `RollbackDetected`, exercised live in always-on E2E **Test 31** (`test_crash_safe_durable_reboot_torn_tail_and_rollback_rejection`).
5. **Zero-Extra-Dependency Reference CLI (`crates/daemon-mesh-cli/`, `2,941 LOC` at `v0.0.9`; `5,989 LOC` at HEAD):** Initially shipped 7 subcommands (`enroll`, `serve`, `witness`, `invoke`, `revoke`, `recover`, `demo`) operating in `GossipKeyMode::RatchetStrict` with durable `RollbackSeal` persistence (`4/4` smoke tests at `v0.0.9`). Extended in `v0.1.0`–`v0.2.1` to **10** subcommands (+ `guard` [`wrap`, `pin`, `init`, `verify-log`], `oracle`, `radio`), an **8-stage** `demo`, `2 MiB` runtime stack, and **7** tests in `tests/cli_smoke.rs`.

### 2.1 `v0.1.0`–`v0.2.1` Suite Extension Summary (MCP Reference Monitor `I1–I7`, Oracle, Radio, Chiral Dyadic Kernel, Verus v2 & Kani v2)

All changes since tag `v0.0.9` preserve **Gate 0 immutability** (`0` modified lines across `lean/`, `tamarin/`, `crates/sim-core/`, `crates/sim-policy/`, `crates/mesh-codec/`, `crates/mesh-verus/`, `policies/`, and `vectors/`):

1. **`v0.1.0` (`4c00171`) — 1-2-3 Agent Mesh Suite & Hot-Path Optimizations:**
   - **`mesh-iroh`:** Added bounded LRU `QuicConnectionPool` (`src/pool.rs`, `582 LOC`, `MAX_POOLED_CONNECTIONS = 64`), two-tier `AuthPolicyMode::FastKernelWithAppCedar` + `AppCedarEngine` (`src/app_policy.rs`), `DMJ1` 44-byte journal compaction + `AsyncJournalFlusher` (`src/store.rs`), `Arc<CachedArtifact>` read-lock `CidCache`, and revocation expiry pruning.
   - **`mesh-guard`, `mesh-oracle` (`DAEMON_ORACLE_ALPN` K-of-N consensus), & `mesh-radio` (zero-QUIC `MeshtasticLoRa237` / `Reticulum500` / `BleL2cap640` KISS bridge):** Added cross-pillar `crates/mesh-radio/tests/suite_composition_e2e.rs` (**5** E2E tests covering pooled QUIC reuse & 403 eviction, `AppCedar` + oracle gating, lossy LoRa-237 KISS revocation/warm auth, `DMJ1` compaction/rollback seal, and expiry pruning).
2. **`v0.2.0` (`b6e8736`) — Horizon 1 Drop-In MCP Reference Monitor Sidecar (`I1–I6`):**
   - Extended `mesh-iroh/src/app_policy.rs` (`1,408 LOC` at `v0.2.1`) to the `DaemonApp` v2 schema with optional `--features symcc` `verify_monotonic_refinement`.
   - Added `descriptor_pin.rs` (`I1`/`I2`), `schema_guard.rs` (`I2`/`I3`), `lease_ledger.rs` (`2,774 LOC` at `v0.2.1`, `I4`/`I6`), `monitor.rs` (`3,978 LOC` at `v0.2.1`, dual-era `2024-11-05`/`2025-11-25` + `2026-07-28`), `upstream_stdio.rs`, `http_transport.rs`, and `tests/reference_monitor_invariants.rs` (`I1–I6` property/E2E suite).
   - Added turnkey CLI sub-modes `daemon-mesh guard {wrap, pin, init, verify-log}` (`init` supports `claude-desktop`, `cursor`, `claude-code`, `vscode`, `zed`).
3. **Post-`v0.2.0` (`e6068ef`–`c7a5e8b`) — Invariant `I7`, `MorseFilteredRangingSensor`, Verus v2, Kani v2 & Post-RPC Oracle Clock:**
   - Added `crates/mesh-guard/src/continuity_guard.rs` (`1,631 LOC` at `v0.2.1`: `CyclicThrashDetector` over `CONTINUITY_RING_CAPACITY = 16`, periods `k in 1..=4`, and pure-integer `IntegerMorseSpendGate` with hardened `PendingImpulse` deferral, wired into `SessionLeaseLedger::reserve`) and `MorseFilteredRangingSensor` in `crates/mesh-iroh/src/witness.rs` (`DEFAULT_MORSE_RANGE_MAX_TRACKED_PEERS = 256` bounded LRU peer table).
   - Added standalone `crates/mesh-verus-v2/` + Kani v2 suites enforced in Gates 4c/4e/8 and GitHub Actions (`f635bf3`), plus `collect_oracle_quorum_with_clock` in `crates/mesh-oracle/src/handler.rs` (`c7a5e8b`) sampling the clock post-RPC to prevent 1-second-boundary future-timestamp races.
4. **`v0.2.1` (`cee0501`–`fcedb6c`) — Chiral Dyadic Triad, Besov Banach Upgrades & Q54 NR Reciprocal Cayley Rotor:**
   - **`mesh-iroh::chiral_dyadic` (`1,393 LOC`):** 64B-aligned `ChiralDyadicCell64` kernel with `idiv`-free hardware-constant-time `ct_sdiv_q32` (`X86CmovConverterPass`-hardened barriers), clamped overflow-free `cayley_so2_q12` upgraded in `fcedb6c` to a single-octave exact Q54 Newton-Raphson reciprocal (`verify_ct_recip_octave_q54_exact`), truncating `viscous_damp`, Besov `B^s_{infty,1}` peak norm, `HelicalPhaseT2`, and 4-regular coprime `HelicalTorusTopology`.
   - **`DaemonApp` v2 (`app_policy.rs`), `DyadicBanachGuard` (`mesh-guard`), & `ChiralAirtimeShaper` (`mesh-radio`):** Added default-0 `besovPeakQ16` and `cascadeChiralityQ16` Cedar context attributes (**26** total attributes), opt-in `DyadicBanachGuard` (`BanachQuasiPeriodicQuarantined` & `BanachSpendImpulseDeferred` with zero `DMR1` wire drift when disabled), and `ChiralAirtimeShaper` (`shaper.rs`, `937 LOC`) guaranteeing `256 B` `I5` revocation toroidal non-starvation over `640 B` poloidal pacing.
   - **Expanded Verification:** Verus v2 expanded to **362 verified, 0 errors** (`615` total across core + v2; `347` v2 vectors at `4f3d8f5` + Q54 reciprocal sweep in `fcedb6c`), Kani CBMC expanded to **38/38** harnesses (`15` core + `23` v2), and `ct_dudect` added Target 4 (`ChiralDyadicCell64::step` + `besov_peak_norm(1)`).

---

## 3. Formal Verification Breakdown: Lean 4.36, Tamarin 1.12 & Verus

### 3.1 Symbolic Abstraction vs. Real Wire Cryptography (`sim-core` & `mesh-iroh`)

- **Lean 4 Symbolic Layer (`DaemonSpec/*.lean`):** All **34** soundness, non-vacuity, envelope/ratchet, session-automata, key-rotation, and crash-recovery theorems treat hashing, stream/MAC primitives (`StreamFn`, `MacFn`, `RatchetMacFn`), successor commitments (`commitFn : Did -> Hash`), and signatures abstractly through `VerifyOracle` and `UnforgeabilityInvariant`—no theorem relies on collision resistance of the deterministic 256-bit 4-lane FNV-1a payload-tag helper in `DolevYao.lean`.
- **Tamarin 1.12 Unified Concurrent Protocol Layer (`tamarin/*.spthy`):** Models concurrent arbitrary interleavings of QUIC TLS EKM sessions, witness attestations, unified `RatchetStrict` `GossipKeyRing` (erased epoch root `~r` → domain-separated `k_rekey_chain` + per-sender `k_sender_0`), authenticated `ML-KEM-768` PCS re-keying, and separate retired pre-rotation overlap keys under an active Dolev-Yao network adversary with dynamic key-reveal compromise rules (`23/23 verified` + `4/4 negative controls falsified`).
- **Verus `0.2026.12.20` Unbounded Rust Refinement & Compiled Parity (`crates/mesh-verus/` + `crates/mesh-verus-v2/`):** Proves functional correctness and safety directly over executable `#![forbid(unsafe_code)]` Rust code with unbounded `u64`, slice, `Vec`, journal, and trace lengths (**253** core + **362** v2 = **615 verified, 0 errors** as recorded at `4f3d8f5`; see Section 3.6 for `v0.2.1` pillars), AND compiles both verified libraries via `verus --compile` to verify exact execution parity against all **632** golden + **9** root-transition + **28** protocol + **25** LEB128 + **3** crash-recovery core vectors (`parity_check.rs`) and `347` v2 vectors at `4f3d8f5` (plus Q54 reciprocal sweep added in `fcedb6c`).
- **Rust Wire Layer (`crates/sim-core/src/{crypto,sig_alg,signer}.rs` & `crates/mesh-iroh`):** All wire payloads are cryptographically bound via domain-separated **BLAKE3** Content Identifiers (`Cid::from_domain_bytes`, `compute_successor_commitment_agile`) mapped losslessly via `Hash::from(cid)`, paired with **Ed25519** (`ed25519-dalek`), opt-in **FIPS 204 ML-DSA-44 / HybridEd25519MlDsa44** (`fips204 0.5.2`), opt-in **FIPS 203 ML-KEM-768** (`ml-kem 0.3.8`) gossip PCS re-key, always-on `X25519MLKEM768` QUIC transport KEM, RFC 5705 TLS 1.3 EKM session binding, `GossipKeyMode::RatchetStrict` Option A v2 Sender Keys, `SignerBackend` hardware/TEE delegation, and `DurableNodeStore` `RollbackSeal` persistence.
- **Fail-Closed Differential & Crypto Bridge (`crates/sim-eval/tests/differential_vectors.rs`):** Exercises **632/632** full-256-bit Lean golden vectors (`schemaVersion: "4.0.0"`, `SHA-256: 4462656610b9a4dd8fed22fe322318d7330b5c7b0065f1781f3265028e287583`, `23/23` `DenyReason` parity), **28/28** protocol vectors (`schemaVersion: "1.0.0"`, `SHA-256: 07D33AADEBF1CF09C65DE25394A64DECDB4C98CACAF63581EC680086ABE7DA17`), and **18/18** real Ed25519 + BLAKE3 bridge flows.

### 3.2 Lean 4.36 Codebase Breakdown (`lean/DaemonSpec/*.lean`, `v0.0.9`)

All 32 existing `v0.0.8` theorems remained 100% untouched while `CrashRecovery.lean` added +132 LOC for crash-recovery monotonic security and torn-tail idempotence (`audit_axioms.lean` +20 LOC):

| Module Group | `v0.0.8` LOC | `v0.0.9` LOC | Delta | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `Types`, `Capability`, `CoPresenceDAG`, `PolicyKernel`, `StateMachine`, `Soundness` (6 files) | 1,813 | **1,813** | 0 | Byte-identical across `v0.0.5` → `v0.0.9` |
| `DolevYao.lean` + `ExportVectors.lean` (2 files) | 1,661 | **1,661** | 0 | Full 256-bit 4-lane FNV-1a + `Hash256Hex` `schemaVersion 4.0.0` |
| `NonVacuity.lean` + `SessionAutomata.lean` (2 files) | 736 | **736** | 0 | Byte-identical across `v0.0.6` → `v0.0.9` |
| `EnvelopeSpec.lean` (1 file) | 559 | **559** | 0 | 7 locked theorems untouched from `v0.0.8` |
| `KeyRotation.lean` (1 file) | 227 | **227** | 0 | **4/4 `[]`** zero-axiom proofs untouched |
| `ExportProtocolVectors.lean` (1 file) | 354 | **354** | 0 | Deterministic 28-vector JSON exporter (`schemaVersion 1.0.0`) |
| `CrashRecovery.lean` (1 file, NEW) | — | **132** | **+132** | **2/2 `[]`** zero-axiom crash-recovery & torn-tail theorems |
| **Total (`lean/DaemonSpec/*.lean`, 14 files)** | **5,350** | **5,482** | **+132** | `lean/scripts/audit_axioms.lean`: **584 LOC** (**34/34** locked, 0 warnings) |

### 3.3 Per-Theorem Lean Axiom Audit (`lake env lean scripts/audit_axioms.lean` — 34/34 Locked)

| # | Module / Theorem | Axioms (`v0.0.9`) | Signature Lock |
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
| 22 | `EnvelopeSpec.ratchet_consumed_step_rejected` | **`[]` (zero axioms)** | LOCKED |
| 23 | `EnvelopeSpec.ratchet_rekey_epoch_projection_invariant` | `[propext]` | LOCKED |
| 24 | `SessionAutomata.auth_hydration_cache_non_interference_mismatch` | `[propext]` | LOCKED |
| 25 | `SessionAutomata.auth_hydration_cache_non_interference_deny` | `[propext]` | LOCKED |
| 26 | `SessionAutomata.auth_hydrated_cold_bisimulation` | `[propext]` | LOCKED |
| 27 | `SessionAutomata.witness_receipt_at_most_once` | `[propext]` | LOCKED |
| 28 | `SessionAutomata.witness_receipt_temporal_monotonicity` | `[propext]` | LOCKED |
| 29 | `KeyRotation.key_rotation_unknown_did_never_registered` | **`[]` (zero axioms)** | LOCKED |
| 30 | `KeyRotation.key_rotation_equivocation_quarantines` | **`[]` (zero axioms)** | LOCKED |
| 31 | `KeyRotation.key_rotation_evicts_retired_cache_entries` | **`[]` (zero axioms)** | LOCKED |
| 32 | `KeyRotation.key_rotation_monotonic_seq` | **`[]` (zero axioms)** | LOCKED |
| 33 | `CrashRecovery.crash_recovery_monotonic_security` *(new in `v0.0.9`)* | **`[]` (zero axioms)** | LOCKED |
| 34 | `CrashRecovery.crash_recovery_torn_tail_idempotent` *(new in `v0.0.9`)* | **`[]` (zero axioms)** | LOCKED |

**Axiom Audit Summary:** **34 / 34** locked theorem signatures verified, **0 / 34 `Classical.choice`** (100% constructive), **11 / 34 completely axiom-free (`[]`)**, 21 / 34 `[propext]`, only 2 / 34 using `Quot.sound`.

### 3.4 Tamarin Prover 1.12 Unified Concurrent Dolev-Yao Verification (`tamarin/`, Gate 4d)

Executed via `bash scripts/run_tamarin.sh` (`tamarin-prover 1.12.0` + `maude 3.2`, ~64.9 s end-to-end; `0` partial deconstructions across 34 + 22 refined cases):

| Model / Lemma | Trace Quantifier | Proof Verdict | Steps |
| :--- | :---: | :---: | ---: |
| `daemon_mesh.spthy`: `auth_tls_exporter_reachable` | `exists-trace` | **verified** | 7 |
| `daemon_mesh.spthy`: `auth_tls_exporter_injective_agreement` | `all-traces` | **verified** | 15 |
| `daemon_mesh.spthy`: `witness_receipt_reachable` | `exists-trace` | **verified** | 7 |
| `daemon_mesh.spthy`: `witness_single_use_receipt` | `all-traces` | **verified** | 20 |
| `daemon_mesh.spthy`: `gossip_rekey_key_unique` *(reuse, induction)* | `all-traces` | **verified** | 19 |
| `daemon_mesh.spthy`: `gossip_key_unique` *(reuse, induction)* | `all-traces` | **verified** | 51 |
| `daemon_mesh.spthy`: `gossip_rekey_key_reveal_before_use` *(reuse)* | `all-traces` | **verified** | 29 |
| `daemon_mesh.spthy`: `gossip_reveal_before_use` *(reuse)* | `all-traces` | **verified** | 29 |
| `daemon_mesh.spthy`: `gossip_rekey_before_reveal` *(reuse, induction)* | `all-traces` | **verified** | 3 |
| `daemon_mesh.spthy`: `gossip_rekey_key_secrecy_inductive` *(reuse, induction)* | `all-traces` | **verified** | 25 |
| `daemon_mesh.spthy`: `gossip_key_pcs_inductive` *(reuse, induction)* | `all-traces` | **verified** | 32 |
| `daemon_mesh.spthy`: `gossip_init_epoch_domain_separation_inductive` *(reuse, induction)* | `all-traces` | **verified** | 19 |
| `daemon_mesh.spthy`: `gossip_key_forward_secrecy_inductive` *(reuse, induction)* | `all-traces` | **verified** | 36 |
| `daemon_mesh.spthy`: `gossip_recv_rekey_gid_match` *(reuse, induction)* | `all-traces` | **verified** | 51 |
| `daemon_mesh.spthy`: `gossip_recv_key_gid_match` *(reuse, induction)* | `all-traces` | **verified** | 38 |
| `daemon_mesh.spthy`: `gossip_recv_rekey_key_secrecy` *(reuse, induction)* | `all-traces` | **verified** | 112 |
| `daemon_mesh.spthy`: `gossip_recv_key_secrecy` *(reuse, induction)* | `all-traces` | **verified** | 108 |
| `daemon_mesh.spthy`: `gossip_ratchet_and_rekey_reachable` | `exists-trace` | **verified** | 29 |
| `daemon_mesh.spthy`: `gossip_rekey_chain_domain_separation` *(new in `v0.0.9`)* | `all-traces` | **verified** | 3 |
| `daemon_mesh.spthy`: `gossip_ratchet_forward_secrecy` | `all-traces` | **verified** | 5 |
| `daemon_mesh.spthy`: `gossip_mlkem_post_compromise_security` | `all-traces` | **verified** | 6 |
| `daemon_mesh.spthy`: `gossip_overlap_prerotation_reachable` | `exists-trace` | **verified** | 7 |
| `daemon_mesh.spthy`: `gossip_overlap_root_isolation` | `all-traces` | **verified** | 22 |
| `daemon_mesh_controls.spthy`: `ctrl_no_exporter_binding_falsified` | `all-traces` | **falsified (counterexample)** | 5 |
| `daemon_mesh_controls.spthy`: `ctrl_no_ratchet_erasure_falsified` | `all-traces` | **falsified (counterexample)** | 8 |
| `daemon_mesh_controls.spthy`: `ctrl_no_cid_announce_overlap_check_falsified` | `all-traces` | **falsified (counterexample)** | 7 |
| `daemon_mesh_controls.spthy`: `ctrl_unseparated_active_key_retention_falsified` *(new in `v0.0.9`)* | `all-traces` | **falsified (counterexample)** | 6 |

### 3.5 Verus `0.2026.12.20` Unbounded Rust Refinement & Compiled Parity (`crates/mesh-verus`, Gate 4e)

Executed via `bash scripts/run_verus.sh` (`Verus 0.2026.12.20.7c69201`, commit `7c69201`, Rust `1.100.1-x86_64-unknown-linux-gnu`, **253 verified, 0 errors**, ~8.1 s verify+compile+parity, `0` `admit()`/`assume()`/`external_body`/`unsafe`, `#![forbid(unsafe_code)]`):

| Module (`crates/mesh-verus/`) | LOC | Unbounded Refinement & Compiled Parity Properties Proven |
| :--- | ---: | :--- |
| `src/leb128_proofs.rs` | 783 | Exact 4-variant `Leb128Error` (`Truncated`, `Overflow`, `Unterminated`, `NonCanonical`) matching `mesh-codec`; `∀ v: u64` canonical LEB128 roundtrip (`verify_leb128_roundtrip_all_u64`), arbitrary-tail prefix roundtrip (`verify_leb128_prefix_roundtrip`), and canonical injectivity (`verify_leb128_canonical_injectivity`) |
| `src/session_proofs.rs` | 937 | Exact 6-variant `WitnessOutcome` & `WitnessSessionState::Terminated(WitnessOutcome)` matching `mesh-codec::session`; unbounded trace-length `AuthSessionMachine` cache non-interference & terminal absorption; `WitnessSessionMachine` inductive at-most-once receipt emission (`receipt_count <= 1`) & strict RTT bound |
| `src/kernel_proofs.rs` | 1,338 | All-tier `Tier::{Low, Medium, High}`, `validate_root_state`, and `admit_guards` mirroring `sim-core::kernel::admit` 1:1; unbounded chain depth `N` and revocation-list size `M` fail-closed revocation, monotonic scope & `[not_before, expiry]` attenuation (`valid_chain`), root equivocation & challenge-window freeze, non-zero successor commitment, and strictly increasing root epoch (`valid_root_transition`) |
| `src/crash_recovery_proofs.rs` *(NEW)* | 688 | Executable `DurableState`, `JournalEntry` (`SetRootEpoch`, `AddRevocation`, `ConsumeRatchetStep`, `AdvanceHwCounter`), `JournalFrame` (`Valid` \| `TornTail`), `apply_entry`, `recover_journal`, `recover_frames`; unbounded proofs of monotonic security (`root_epoch`, `hw_sign_counter`, `revoked_cids`, `consumed_steps`) and torn-tail truncation idempotence (`verify_recover_frames_torn_tail_idempotent`) |
| `parity_check.rs` *(NEW)* | 1,455 | Zero-dependency `#![forbid(unsafe_code)]` compiled parity harness linked directly against `verus --compile` `libmesh_verus.rlib`: **632/632** golden (`permit=103`, `deny=529`, `high=301`, `23/23 DenyReason`) + **9/9** `valid_root_transition` + **28/28** protocol (`envelope=8`, `auth=10`, `witness=10`) + **25/25** LEB128 + **3/3** crash-recovery vectors |

### 3.6 Companion `v0.2.1` Unbounded Verus v2 & Kani v2 Suites (`mesh-verus-v2`, `mesh-{guard,oracle,radio}`)

To preserve Gate 0 immutability of `crates/mesh-verus/` and `crates/mesh-codec/`, all `v0.2.1` protocol pillars carry standalone unbounded Verus proofs in `crates/mesh-verus-v2/` (version `0.2.1`, excluded from workspace members, enforced by `bash scripts/run_verus_v2.sh` and Gate 4e) and bounded bit-vector Kani CBMC harnesses (enforced by `bash scripts/run_kani_v2.sh` and Gate 4c):

#### Verus `0.2026.12.20` v2 Proofs (`crates/mesh-verus-v2/`, **362 verified, 0 errors** at `4f3d8f5`, `6,889` `.rs` LOC)

| Module (`crates/mesh-verus-v2/`) | LOC | Verified Properties & Key Entrypoints |
| :--- | ---: | :--- |
| `src/lib.rs` | 24 | `#![forbid(unsafe_code)]` crate root exporting `chiral_proofs`, `guard_proofs`, `oracle_proofs`, and `radio_proofs` |
| `src/guard_proofs.rs` | 1,678 | `verify_sensitivity_lattice_monotonic` (`I4`), `verify_effective_annotations_conservative_top` (`I2`), `verify_lease_checked_spend_and_nonce_fifo` (`I4`), `verify_dmr1_journal_torn_tail_idempotent` (`I6`), and `verify_continuity_cyclic_thrash_soundness` (`I7`, periods `k in 1..=4`, ring cap `16`) |
| `src/oracle_proofs.rs` | 370 | Bit-twiddling floor midpoint `(a & b) + ((a ^ b) >> 1)` exactness across `[i64::MIN, i64::MAX]` (`midpoint_floor_i64`, `abs_diff_i64`, `median_floor_sorted_i64`), `select_inlier_quorum`, and `verify_integer_median_no_overflow_and_bounded` |
| `src/radio_proofs.rs` | 1,787 | `kiss_encode_frame`, `lemma_kiss_step_bytes_concat`, `lemma_kiss_step_chunks_eq_flat`, `verify_kiss_escape_unescape_bijection`, `exec_kiss_chunked_roundtrip`, and `verify_reassembly_and_dedupe_bounds` |
| `src/chiral_proofs.rs` | 2,364 | `verify_ct_sdiv_q32_exact`, `verify_ct_recip_octave_q54_exact` (`fcedb6c`), `verify_cayley_so2_q12_energy_and_identity`, `verify_viscous_damp_strict_besov_decay`, `verify_chiral_step_l2_monotone`, and `verify_helical_torus_coprime_neighbors` |
| `parity_check_v2.rs` | 672 | Zero-dependency compiled parity harness linked against `libmesh_verus_v2.rlib`: `347` golden vectors recorded at `4f3d8f5` + Q54 reciprocal boundary/sweep checks added in `fcedb6c` |

#### Kani CBMC v2 Harnesses (`23 / 23` harnesses; `38 / 38` total including `15` in `mesh-codec`)

| Crate (`src/kani_proofs.rs`) | Harnesses | Verified Harness Names |
| :--- | :---: | :--- |
| `crates/mesh-guard` (`705 LOC`) | **10** | `proof_sensitivity_lattice_laws_and_absorption`, `proof_effective_annotations_conservative_top_and_overrides`, `proof_lease_checked_spend_overflow_and_cap_enforced`, `proof_lease_confinement_and_nonce_fifo_replay`, `proof_dmr1_header_and_torn_tail_arithmetic`, `proof_continuity_morse_product_and_extremum_equivalence`, `proof_continuity_morse_spend_gate_panic_free_and_preauth`, `proof_continuity_cyclic_thrash_detector_soundness`, `proof_chiral_dyadic_cell_step_panic_free`, `proof_dyadic_banach_guard_staircase_and_quasi_thrash` |
| `crates/mesh-oracle` (`113 LOC`) | **4** | `proof_integer_midpoint_bit_twiddling_exact_floor`, `proof_exact_median_i64_bounded_and_overflow_free`, `proof_exact_median_u64_bounded_and_overflow_free`, `proof_scaled_int_dispersion_and_inlier_median_bounds` |
| `crates/mesh-radio` (`514 LOC`) | **9** | `proof_crc16_ccitt_check_vector_and_single_bit_flip`, `proof_fragment_parse_roundtrip_all_profiles`, `proof_fragment_payload_rejects_empty_and_mtu_bounds`, `proof_parse_fragment_arbitrary_bytes_panic_free`, `proof_kiss_encode_decode_chunked_roundtrip`, `proof_kiss_stream_decoder_arbitrary_bytes_panic_free`, `proof_payload_kind_bijection_and_dedupe_ring_bounds`, `proof_helical_torus_topology_coprime_regularity`, `proof_chiral_airtime_shaper_i5_non_starvation` |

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

### 6.1 Explicit Architectural & Evaluation Boundaries (`v0.0.9` Core & `v0.1.0`–`v0.2.1` Suite)

- **Physical UWB Radio Hardware & TEE Enclave Boundaries (`RangingSensor` & `SignerBackend` HALs):** Live `mesh-iroh` enforces real Ed25519 / opt-in ML-DSA-44 signing (including hardware-delegated signing via `SignerBackend` + `MockHardwareEnclaveSigner` presence gating, monotonic sign counters, and durable `RollbackSeal` signing), always-on `X25519MLKEM768` transport KEM, `SessionBinding` decoupling, and a linear 2-step timed nonce-echo bound over `DAEMON_WITNESS_ALPN`, while physical sub-nanosecond IEEE 802.15.4z UWB Time-of-Flight radios and OS-specific hardware security modules (Apple Secure Enclave, Android StrongBox, TPM 2.0) remain isolated behind the `RangingSensor` and `SignerBackend` traits. Software QUIC RTT (`~5 ms`) filters coarse WAN/proxy latency only and cannot substitute for physical UWB distance-bounding hardware (`20 ns` / `3 m`).
- **Offline Partition & Guardian-Race Boundaries:** Under hard zero-encounter isolation, offline gossip cannot deliver revocations or root rotations until encounters resume (`ByzantineRootHolder_IsolatedPartition` drops to `12.95%` containment at `168 h`; sparse-encounter revocation half-life is `26,130 ± 239 s` vs. `255 ± 63 s` dense). Likewise, without a pre-committed offline successor key, an active Byzantine holder of the current root key can veto guardian recovery attempts before `72` epochs elapse (`ByzantineRootHolder_GuardianRace_NoSuccessor`: `0.00%` heal for `0..72 h` partitions), making the mandatory BLAKE3 successor commitment essential for fast-path recovery.
- **Insider-vs-External Metadata-Privacy, Forward-Secrecy / PCS & Reboot Persistence Boundary (`BlindedGossipEnvelope` + `DurableNodeStore`):** Fixed-size **256 B** epoch+step-AAD Option A v2 Sender-Key gossip envelopes (`nonce[4..8]` = 4 B blinded sender tag, `ct_eq_4`) conceal cleartext DIDs, delta types, and revocation/veto targets from passive external LAN/link observers, reject unauthenticated or out-of-window frames in constant time (`open_frame_ct`, `|t| = 1.4832`) before acquiring any lock, erase consumed per-sender ratchet keys for forward secrecy, and heal post-compromise state via authenticated `ML-KEM-768` re-keying (`CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7`, verified by Tamarin 1.12 unified Flow C). Under `GossipKeyMode::RatchetStrict` (used by `daemon-mesh-cli`), `epoch_root` is zeroized immediately after deriving domain-separated `epoch_tag_key`, `rekey_chaining_key`, and per-sender ratchet roots (`static_key = None` in RAM), and `DurableGossipState` never writes unratcheted $k_0$ to disk while binding checkpoints to `&dyn SignerBackend` monotonic hardware counters (`RollbackSeal`). Uniform **640 B** (`ClassicBle`) or **8,192 B** (`PostQuantum`) warm padded `DAEMON_AUTH_ALPN` cells eliminate warm tier-length distinguishability over QUIC; link-layer traffic-analysis metadata (packet timing, burst cadence, `DAEMON_ARTIFACT_ALPN` follow-up fetches, mDNS announcements) remains outside the envelope's confidentiality boundary.
- **Post-Quantum Wire Footprint & Feature-Gate Boundary (`ClassicBle` vs. `PostQuantum`):** Full 256-bit `Hash` (`schemaVersion 4.0.0`), `X25519MLKEM768` transport KEM, and Option A v2 forward-secret Sender-Key gossip ratcheting are always enabled with zero BLE cell inflation, whereas FIPS 204 ML-DSA-44 (`1,312 B` pk / `2,420 B` sig), hybrid (`1,344 B` pk / `2,484 B` sig), and FIPS 203 `ML-KEM-768` PCS re-key require opt-in `--features pq-mldsa` (and `WireProfile::PostQuantum` `8,192/16,384/32,768 B` when used on warm L7 bundles; cold-path `Ed25519 -> HybridEd25519MlDsa44` owner-root rotation and `256 B` `0x06 CidAnnounce` preserve classic BLE link budgets).
- **Agent Mesh Suite & Chiral Dyadic Boundaries (`mesh-guard`, `mesh-oracle`, `mesh-radio`, `mesh-iroh`):** Invariant `I7` (`CyclicThrashDetector`, `IntegerMorseSpendGate`, and `DyadicBanachGuard`) is opt-in via `SessionBudgetPolicy` to preserve backward compatibility and byte-identical `DMR1` wire formats when disabled. `mesh-radio` enforces zero-QUIC classic framing up to `1,280 B`, fails closed with `RadioError::PostQuantumUnsupportedOnLowMtu` above `2,048 B`, and prioritizes `256 B` `I5` revocation traffic via `ChiralAirtimeShaper` over toroidal chords (`±q mod N`) while pacing `640 B` poloidal frames under Besov saturation. `mesh-oracle` assumes an honest quorum threshold `K` within `max_dispersion` and uses `collect_oracle_quorum_with_clock` for post-RPC clock sampling.

---

## 7. Verification Suite Summary (Gates 0–9 + 4b–4e)

Executed end-to-end via [`scripts/ci_gate.ps1`](scripts/ci_gate.ps1) (with POSIX parity in [`scripts/ci_gate.sh`](scripts/ci_gate.sh) and 3-OS + Miri + Kani + Tamarin + Verus + live `cvc5` automation in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Gate | Description | Result |
| :--- | :--- | :---: |
| **Gate 0** | Verified-core clean working-tree & `v0.0.9` tag immutability check (`lean/`, `tamarin/`, `crates/sim-core/`, `crates/sim-policy/`, `crates/mesh-codec/`, `crates/mesh-verus/`, `policies/`, `vectors/`) | **PASS** |
| **Gate 1** | Lean 4 build (`leanprover/lean4:v4.36.0`, zero Mathlib, zero warnings) | **PASS** (0 warnings) |
| **Gate 2** | Static forbidden-token scan + `audit_axioms.lean` (**34** locked constructive theorem signatures, **0/34 `Classical.choice`**, **11/34 zero-axiom `[]`** incl. `CrashRecovery.lean`) | **PASS** |
| **Gate 3** | `lake exe export_vectors` (`schemaVersion: "4.0.0"`, `632` full-256-bit golden) + `lake exe export_protocol_vectors` (`schemaVersion: "1.0.0"`, `28` protocol) determinism & tracked parity | **PASS** (`446265...7583` / `07D33A...7DA17`) |
| **Gate 4a** | `#![forbid(unsafe_code)]` on all **12** crates (**10** workspace incl. `mesh-guard`, `mesh-oracle`, `mesh-radio`, `daemon-mesh-cli` + `mesh-verus` + `mesh-verus-v2`), `crates/clippy.toml` (`HashMap`/`HashSet` ban), `cargo fmt`, `clippy -D warnings` (default + `pq-mldsa` across `sim-core`, `mesh-iroh`, `mesh-oracle`, `mesh-guard`, `mesh-radio`, `sim-eval`, `daemon-mesh-cli`), `cargo test --workspace` (incl. `daemon-mesh-cli` `7` smoke tests), and `cargo test -p sim-core --features pq-mldsa` | **PASS** |
| **Gate 4b** | `MIRIFLAGS="-Zmiri-many-seeds=0..16"` on `sim-core --lib`, `sim-channel --lib` (incl. `radio_link`), & `mesh-codec --lib -- --skip prop_` (25 tests), plus `MIRIFLAGS="-Zmiri-seed=0"` on `sim-core --features pq-mldsa --lib -- miri_fast_pq_mldsa_` (ML-DSA-44 + `MockHardwareEnclaveSigner`) | **PASS** (0 UB; deterministic across 16 seeds + live ML-DSA-44) |
| **Gate 4c** | Kani CBMC bit-vector verification (`cargo kani -p mesh-codec` + `bash scripts/run_kani_v2.sh`, CaDiCaL) across **15** core codec/ratchet/session harnesses + **23** v2 harnesses (`mesh-guard` `10`, `mesh-oracle` `4`, `mesh-radio` `9`) | **PASS** (38/38 harnesses, 0 failures) |
| **Gate 4d** | Tamarin Prover `1.12.0` + `maude 3.2` unified Flow C concurrent Dolev-Yao verification (`bash scripts/run_tamarin.sh`, enforced in CI job `tamarin-protocol-verify`) | **PASS** (23/23 verified + 4/4 controls falsified, 0 partial deconstructions) |
| **Gate 4e** | Verus `0.2026.12.20.7c69201` (Rust `1.100.1-x86_64-unknown-linux-gnu`) unbounded Rust refinement + `verus --compile` compiled vector parity (`bash scripts/run_verus.sh` + `bash scripts/run_verus_v2.sh`, enforced in CI job `verus-rust-refine`) | **PASS** (615 verified, 0 errors: 253 core + 362 v2; 632+9+28+25+3 core + 347 v2 parity at `4f3d8f5`, + Q54 sweep in `fcedb6c`) |
| **Gate 5a** | Differential verification (`differential_vectors`): **632/632** full-256-bit golden + **28/28** protocol + **18/18** real Ed25519/BLAKE3 crypto-bridge flows | **PASS** (23/23 `DenyReason`s) |
| **Gate 5b** | `cedar-policy-symcc 0.9.1` SMT policy invariants (`--features symcc`) over all **19** frozen rules (`sim-policy` `symcc_invariants`) and `DaemonApp` v2 monotonic refinement (`mesh-iroh` `app_policy`, incl. `besovPeakQ16` / `cascadeChiralityQ16`) | **PASS** *(5/5 live `cvc5 1.3.1` SMT suites enforced on Ubuntu, macOS, and Windows CI via `SIM_POLICY_REQUIRE_CVC5=1`)* |
| **Gate 6** | Byte-identical replay (`--release --seed 42 --plots` × 2) across all **14** CSV/JSONL/SVG artifacts (`7` CSV + `1` JSONL + `6` SVG incl. `radio_link_budget.{csv,svg}`) | **PASS** (14/14 exact SHA-256 matches) |
| **Gate 7** | Criterion microbenchmarks (`admission_latency` + `wire_budget`, asserting `452 B`/`568 B`/`1,177 B` inner budgets + `640 B`/`1,280 B` `ClassicBle` & `8,192 B` `PostQuantum` padded cells) | **PASS** |
| **Gate 8** | 3-OS + Miri + Kani (core + v2) + Tamarin + Verus (core + v2) workflow validation, twin PS1/POSIX script parity (`Gate 0`–`Gate 9`, `run_tamarin.sh`, `run_verus.sh`, `run_verus_v2.sh`, `run_kani_v2.sh`), and automated scope-terminology hygiene scan | **PASS** (0 hits) |
| **Gate 9** | Live offline Iroh 1.7 PQ-ready transport, `RatchetStrict` Option A v2 Sender Keys, durable `RollbackSeal`, and MCP reference monitor verification (`mesh-iroh` offline posture check, `clippy -D warnings` default + `pq-mldsa`, `mesh-iroh` tests default + `pq-mldsa`, and `mesh-guard` `reference_monitor_invariants` default + `pq-mldsa`) | **PASS** |

---

## 8. Calibration Notes & Academic References

Latency parameters, stochastic UWB ranging error distributions, correlated multipath quorum bounds, attenuated delegation semantics, CRDT convergence mechanics, and Cedar formal policy verification properties are grounded in peer-reviewed distributed-systems, formal-verification, and stochastic-channel-reliability literature:

- **Delegation Chain Verification & Edge Authorization Budgets:** `arXiv:2612.00103` (delegation verification latency across chain depths 1–20: `0.60–3.28 ms`), `arXiv:2603.24775` (compact Rust verification core baseline: `0.049 ms`), `arXiv:2609.06500` (decentralized attenuated capability delegation and offline verification models).
- **Formal Policy Verification & Authorization Semantics:** `arXiv:2403.04651` (Cedar authorization language formal verification and SMT-backed policy analysis), `arXiv:2407.01688` (formal reasoning for fine-grained capability and policy guards), `arXiv:2612.03493` (typed inter-agent intent framing and deterministic policy enforcement), `arXiv:2612.14398` (verifiable local-first agent authorization boundaries).
- **Stochastic Physical-Layer Ranging & Proximity Quorums:** `arXiv:2111.05313` (IEEE 802.15.4z HRP UWB stochastic distance-bounding error characterization and false-acceptance bounds), `arXiv:2406.06252` (time-hopped DS-TWR ranging reliability with `p_far < 0.0001` and leading-edge detection threshold modeling), `arXiv:2104.11042` (empirical indoor UWB LOS/NLOS multipath attenuation across `0..20 dB` and direct-path shadowing error models).
- **Causal History DAGs, Equivocation Detection & CRDT Anti-Entropy Convergence:** `arXiv:2608.04957` (decentralized physical-witnessing co-presence proofs), `arXiv:2607.10305` (Byzantine CRDT grow-only set of offline-verifiable equivocation proofs), `arXiv:2402.08068` (hash-pointer DAG CRDT equivocation detection), `arXiv:2504.08048` (equivocation-free DAG consensus bounds), `arXiv:2605.00065` (compact edge Merkle log verification and wire footprint).
