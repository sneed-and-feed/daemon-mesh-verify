# daemon-mesh-verify

**Formally verified, offline-first, post-quantum-ready inter-daemon capability, user-presence, co-presence & owner-root recovery protocol (Lean 4.36 + Tamarin 1.12 + Verus + Kani CBMC + Miri + Cedar 4.15 / cvc5 1.3.1 + Iroh 1.7 + FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-44).**

`daemon-mesh-verify` is a monorepo backed by **7 mechanized verification engines**—pairing a zero-Mathlib **Lean 4.36** constructive formal kernel (**32/32** locked theorems, `0/32 Classical.choice`, **9/32 zero-axiom `[]`**, full **256-bit `Hash`**), a **Tamarin Prover 1.12** concurrent Dolev-Yao protocol model (**14/14 verified** + **3/3 negative controls falsified**, `0` partial deconstructions), a standalone **Verus `0.2026.12.20`** unbounded Rust refinement crate (`crates/mesh-verus`, **209 verified, 0 errors**), a zero-dependency **Kani CBMC**-verified wire/protocol codec crate (`crates/mesh-codec`, **14/14** bit-vector proofs), **Miri** strict-isolation testing (`16` entropy seeds + live FIPS 204 ML-DSA-44 / `MockHardwareEnclaveSigner`), a frozen shrunk-TCB **`cedar-policy 4.15.0`** authorization engine (**5/5** live `cvc5 1.3.1` SymCC SMT proofs across `InvokeLow`, `InvokeMedium`, and `InvokeHigh`), and differential vector & crypto-bridge testing (**632** golden `4.0.0` + **28** protocol `1.0.0` + **18** Ed25519/BLAKE3 bridge flows)—around a strictly offline-first `#![forbid(unsafe_code)]` **Iroh 1.7** (`X25519MLKEM768` transport KEM + RFC 5705 TLS 1.3 EKM binding) + **`iroh-gossip`** + **LAN mDNS** QUIC transport shell for personal edge daemons (wearables, vehicle head units, home hubs).

It combines seven tightly coupled primitives verified end-to-end across **7 mechanized engines**, live QUIC E2E tests (**47/47** default / **54/54** `pq-mldsa`), statistical constant-time regression testing (`ct_dudect`), pure-integer BLE 5.x & UWB radio-link budget modeling, and 3-OS CI:
- **Typed local intent framing & full 256-bit `Hash`:** A2A v1.0 JSON-RPC 2.0 envelopes and `AgentCard` parameter schemas (cloud-optional), with full 256-bit `Hash([u8; 32])` across Lean and Rust (`HASH_MASK_53` removed, lossless `Hash::from(cid)` everywhere).
- **Crypto-agile attenuated capability chains, signed user-presence & hardware/TEE `SignerBackend` seam:** UCAN 1.0 delegation, invocation, and revocation semantics plus challenge-bound `SignedUserPresenceAttestation` (`Tier::High`), compact CID-referenced binary CBOR (`CompactCborBundle`: **452 B** warm without presence / **568 B** warm with signed presence), strictly non-short-circuiting `SigAlg::{Ed25519, MlDsa44, HybridEd25519MlDsa44}` (`fips204 0.5.2`, opt-in `pq-mldsa`), and the `SignerBackend` hardware/TEE abstraction (`SoftwareSigner` + `MockHardwareEnclaveSigner` with non-exportable keys, `ZeroizeOnDrop`, `AtomicU64` monotonic sign counter, `require_user_presence` latch, and keyed BLAKE3 `HardwareAttestation` quotes across all 8 `Signed*` envelopes and TLS EKM bindings).
- **Uniform length-class framing, branchless constant-time codecs & unbounded refinement (`mesh-codec` + `mesh-verus`):** `DAEMON_AUTH_ALPN` frames default to `WireProfile::ClassicBle` strict zero-padded fixed cells (**640 B** warm across `Tier::Low`/`Medium`/`High`; **1,280 B** cold `0x02`; **2,048 B** max) plus opt-in `WireProfile::PostQuantum` (**8,192 B** warm / **16,384 B** cold / **32,768 B** max), backed by branchless `unpad_plaintext`/`ct_eq_16`/`ct_eq_32`, **14/14** Kani CBMC bit-vector proofs (Gate 4c), and **209** Verus unbounded Rust refinement proofs over `∀ v: u64` LEB128 and arbitrary-length session/kernel traces (Gate 4e).
- **Owner-root enrollment, cold-path PQ rotation & mixed guardian recovery (`RootTrustManifest` + `RootTrustLedger`) + verified device key rotation (`KeyRotation.lean`):** Explicit owner-signed `EnrollmentRecord`s separating `ProximityWitness` from `UserPresenceAuthenticator`, mandatory non-zero BLAKE3 `successor_commitment` (`compute_successor_commitment_agile` supporting cold-path `Ed25519 -> HybridEd25519MlDsa44` root rotation while keeping classic `640 B` warm-cell continuity), instant `0`-epoch successor fast path, mixed `Human` + `Device` guardian quorum recovery over a `72`-epoch (~3-day) challenge window, active-root veto burn + `24`-epoch cooldown, deterministic same-epoch equivocation freeze + split-brain healing, and device-level `(did, seq)` key-rotation monotonicity & cache-eviction proofs.
- **Always-on PQ transport KEM, TLS 1.3 EKM binding, continuous PQ gossip ratcheting & `ML-KEM-768` PCS re-key:** Always-on `X25519MLKEM768` transport KEM + `pq_only_crypto_provider()`, RFC 5705 TLS 1.3 EKM `TlsExporterSessionBindingVerifier` (`Zeroizing<[u8; 32]>`), Mealy-machine `AuthSessionMachine` & `WitnessSessionMachine`, constant-time zero-allocation `BlindedGossipEnvelope::open` (`open_frame_ct`, eliminating a `167 ns` heap-allocation padding-oracle leak caught at `|t| = 31.99` down to `|t| = 1.4832`), **Option A forward-secret hash-chain gossip ratcheting** (`nonce[0..4]` = `ratchet_step`, `12 B` `(epoch, step)` AAD inside the frozen **256 B** BLE envelope, `MAX_RATCHET_SKIP = 32`, `ZeroizeOnDrop`), and authenticated **FIPS 203 `ML-KEM-768` (`ml-kem 0.3.8`) PCS re-key** delivered via `0x06 CidAnnounce` (`CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7`) + `DAEMON_ARTIFACT_ALPN`—all concurrently Dolev-Yao verified by Tamarin 1.12 (**14/14 verified**, **3/3 negative controls falsified**).
- **Frozen shrunk-TCB deterministic Cedar 4.15 policy evaluation + runtime `PqEnforcementPolicy`:** **19** frozen schema-validated rules in `policies/daemon.cedar` (3 `permit` + 16 pairwise-disjoint `forbid`) with **23** canonical `DenyReason` codes, verified via a **10,752-case** Cartesian truth table and **5/5** live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT proofs across `InvokeLow`, `InvokeMedium`, and `InvokeHigh`, complemented orthogonally by runtime `PqEnforcementPolicy`.
- **Deterministic pure-integer BLE 5.x & UWB radio-link budget simulator (`sim-channel::radio_link`):** Zero-float `u64`/`u128` fixed-point link-budget model comparing `Ble5ExtAdv`, `Ble5Gatt244`, `Ble5Gatt495`, and `Uwb802154zHprf` across 7 protocol workloads (`28` rows exported to `radio_link_budget.csv` + `charts/radio_link_budget.svg`, **14/14** Gate 6 replay artifacts).

---

## Architecture

```mermaid
flowchart LR
    L["Lean 4.36 Kernel (32 Constructive Theorems, 9/32 Zero-Axiom, 0 Mathlib)"] -->|"export_vectors + export_protocol_vectors"| V["632 Golden Vectors (v4.0.0) + 28 Protocol Vectors (v1.0.0)"]
    T["Tamarin 1.12 Concurrent Dolev-Yao (14/14 Verified + 3/3 Controls Falsified)"] -->|"Gate 4d Protocol Proof"| M["mesh-iroh (Offline Iroh 1.7 X25519MLKEM768, TLS EKM, Option A Ratchet + ML-KEM-768 Rekey)"]
    VR["Verus 0.2026.12.20 Unbounded Refinement (crates/mesh-verus: 209 Verified, 0 Errors)"] -->|"Gate 4e Unbounded Rust Proof"| C["Rust sim-core + mesh-codec (SignerBackend/HSM, CT Codecs, Kani 14/14 CBMC, Miri 16-Seed)"]
    V -->|"Gate 5a: 632+28+18 Parity"| C
    C -->|"Raw Numeric & Root-Epoch Evidence"| P["sim-policy (Frozen 19 Cedar 4.15 Rules + cvc5 1.3.1 Low/Med/High SMT)"]
    C -->|"Verified Kernel + 640B/8192B Cells"| M
    P -->|"Structured PolicyReceipt"| M
    C -->|"CRDT Merge & Symbolic Kernel"| G["sim-channel (Virtual Clock, 3D Mobility, Pure-Int BLE 5.x / UWB Radio Budget)"]
    P -->|"PolicyReceipt"| E["sim-eval (5 Stacks x 8 Scenarios, 7-Regime Root Sweep, ct_dudect, 28-Row Radio Budget)"]
    G -->|"Encounters, Ranging & Radio Metrics"| E
    E -->|"Gate 6: 14/14 Byte-Identical Replay"| R["results/ 7 CSVs, JSONL Traces & 6 Pure-Rust SVG Charts"]
```

---

## Verification & Hardening Highlights (`v0.0.8` — 7 Mechanized Engines)

| Verification Engine / Pillar | Verified Outcome (`v0.0.8`) |
| :--- | :--- |
| **1. Lean 4.36 Formal Kernel (`lean/`, Gates 1–2)** | **32 / 32** locked constructive theorems across [`Soundness.lean`](lean/DaemonSpec/Soundness.lean) (10), [`NonVacuity.lean`](lean/DaemonSpec/NonVacuity.lean) (6), [`EnvelopeSpec.lean`](lean/DaemonSpec/EnvelopeSpec.lean) (**7**, +2 Option A ratchet & PQ rekey theorems), [`SessionAutomata.lean`](lean/DaemonSpec/SessionAutomata.lean) (5), and [`KeyRotation.lean`](lean/DaemonSpec/KeyRotation.lean) (4): **0 / 32 `Classical.choice`**, **9 / 32 zero-axiom `[]`**, 21 / 32 `[propext]`, 2 / 32 `[propext, Quot.sound]`; `5,350 LOC` across `lean/DaemonSpec/*.lean`, zero Mathlib (`Init`/`Std` only), zero `sorry`/`admit`/`native_decide`/`unsafe`, and **0 warnings** across 11 strict linters. |
| **2. Tamarin Prover 1.12 Concurrent Dolev-Yao (`tamarin/`, Gate 4d)** | Concurrent multi-session protocol model [`daemon_mesh.spthy`](tamarin/daemon_mesh.spthy) (`483 LOC`, dynamic key-compromise rules + `pcs_ku_first` tactic): **14 / 14 `verified`** (`0` falsified, `0` incomplete, `0` partial deconstructions across 30 refined cases) proving TLS EKM injective agreement, single-use witness receipts, forward-secret hash-ratchet erasure, authenticated `ML-KEM-768` PCS healing, and pre-rotation overlap root isolation; paired with [`daemon_mesh_controls.spthy`](tamarin/daemon_mesh_controls.spthy) (`193 LOC`): **3 / 3 negative controls `falsified`** (`0` partial deconstructions) proving every guard bites. |
| **3. Verus `0.2026.12.20` Unbounded Rust Refinement (`crates/mesh-verus`, Gate 4e)** | Standalone `#![forbid(unsafe_code)]` refinement crate (`2,992 LOC` incl. `scripts/run_verus.sh`, Rust `1.100.1-x86_64-unknown-linux-gnu`): **209 verified, 0 errors** (`0` `admit()`/`assume()`/`external_body`/`unsafe`) proving unbounded `∀ v: u64` LEB128 roundtrip & canonical injectivity (`leb128_proofs.rs`), arbitrary-length `AuthSessionMachine` cache non-interference & `WitnessSessionMachine` at-most-once linearity (`session_proofs.rs`), and unbounded chain-depth `N` / revocation-set size `M` fail-closed kernel & root-epoch invariants (`kernel_proofs.rs`). |
| **4. Kani CBMC Bit-Vector Codec Proofs (`crates/mesh-codec`, Gate 4c)** | Zero-dependency `#![forbid(unsafe_code)]` [`crates/mesh-codec`](crates/mesh-codec) verified by **14 / 14** exhaustive Kani CBMC (`0.69.0` / `CBMC 6.11.0`, CaDiCaL) bit-vector harnesses (`0` failures), including branchless CT `unpad_plaintext` / `ct_eq_{16,32}`, Harness 10 updated to `1..=7` (`CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7`), and new **Harness 11** (`proof_ratchet_nonce_and_epoch_step_aad_bijection`). |
| **5. Frozen Cedar TCB & Multi-Tier SMT (`policies/`, Gate 5b)** | **19** frozen schema-validated rules in [`policies/daemon.cedar`](policies/daemon.cedar) (3 `permit` + 16 pairwise-disjoint `forbid`), verified by a **10,752-case** Cartesian truth table (100% parity) and **5 / 5** live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT suites proving exact equivalence & safety across **`InvokeLow`**, **`InvokeMedium`**, and **`InvokeHigh`** plus 16-rule minimality and 64-bit overflow safety on Ubuntu, macOS, and Windows CI (`SIM_POLICY_REQUIRE_CVC5=1`). |
| **6. Miri Strict Isolation, CT Hardening & `SignerBackend` (Gates 4a–4b)** | `#![forbid(unsafe_code)]` across all **7** crates (`6` workspace + `mesh-verus`), `HashMap`/`HashSet` ban, `ZeroizeOnDrop` (`zeroize 1.9.2`), `subtle 2.6.1` non-short-circuiting hybrid verification & zero-alloc `open_frame_ct`, `SignerBackend` + `MockHardwareEnclaveSigner`; Miri `-Zmiri-many-seeds=0..16` PASS on `sim-core --lib`, `sim-channel --lib` (incl. `radio_link`), and `mesh-codec --lib -- --skip prop_` + `-Zmiri-seed=0` PASS on `miri_fast_pq_mldsa_` (ML-DSA-44 + `MockHardwareEnclaveSigner`); Welch's t-test `ct_dudect` PASS (`|t| = 0.1965` / `1.4832` / `0.1658 < 4.5` after eliminating the `|t| = 31.99` heap-alloc leak). |
| **7. Differential Parity, Radio Budget & Live Offline Transport (Gates 5a, 6, 9)** | **632 / 632** full-256-bit golden (`v4.0.0`, `SHA-256: 446265...7583`) + **28 / 28** protocol (`v1.0.0`, `SHA-256: 07D33A...7DA17`) + **18 / 18** Ed25519/BLAKE3 flows at 100% parity; **14 / 14** byte-identical Gate 6 replay artifacts (`7` CSV + `1` JSONL + `6` SVG incl. `radio_link_budget.{csv,svg}`, `28` pure-integer BLE 5.x & UWB rows); live offline `mesh-iroh` **47 / 47** default (`23` unit + `1` `lan_mdns` + `23` `loopback_e2e`) and **54 / 54** `--features pq-mldsa` (`24` unit + `1` `lan_mdns` + `29` `loopback_e2e`), 0 cloud relays, 0 AGPL deps. |

### Verified Theorems (`DaemonSpec.*` — 32 / 32 Signature-Locked & Axiom-Audited)

All **32** theorem types are statically locked and axiom-audited by [`lean/scripts/audit_axioms.lean`](lean/scripts/audit_axioms.lean) (`0 / 32 Classical.choice`, **9 / 32 zero-axiom `[]`**):

| # | Module / Theorem | Property Proven | Verified Axioms (`v0.0.8`) |
| :---: | :--- | :--- | :--- |
| 1 | `Soundness.attenuation_monotonic` | Every delegation link in a valid chain satisfies scope subset containment and monotonic `notBefore` / `expiry` bounds relative to the root | `[propext, Quot.sound]` |
| 2 | `Soundness.revocation_irreversible` | Once a CID or issuer DID is revoked, any state reachable via finite `StepStar` transitions denies requests referencing it | `[propext]` |
| 3 | `Soundness.quorum_co_presence_required` | Any permitted `Tier.High` intent requires a valid causal anchor and at least `quorumK ≥ 1` distinct, trusted, non-revoked, non-equivocating witnesses within range and freshness bounds | `[propext]` |
| 4 | `Soundness.equivocation_detectable` | Observing two validly signed `EpochHeader`s for `(author, seq)` with distinct `rootHash` deterministically emits `FaultEvidence` and quarantines `author` | **`[]` *(zero axioms)*** |
| 5 | `Soundness.byzantine_quorum_isolation` | Under the symbolic Dolev-Yao `UnforgeabilityInvariant` with fewer than `quorumK` Byzantine trusted witnesses and no honest witness receipt in `honestLog`, no synthesized bundle can obtain `Decision.Permit` for `Tier.High` | `[propext]` |
| 6 | `Soundness.causal_anchoring_required` | Every accepted epoch checkpoint at depth `> 0` has non-empty known parents and at least one trusted non-equivocating peer witness counter-signature (`w ≠ author`) | **`[]` *(zero axioms)*** |
| 7 | `Soundness.revocation_crdt_semilattice` | `mergeState` over `(revokedCids, revokedDids, equivocators)` is commutative, associative, and idempotent up to canonical set equivalence | **`[]` *(zero axioms)*** |
| 8 | `Soundness.decision_soundness_and_fail_closed` | `admit` is total, decidable, and fail-closed, returning the exact canonical `DenyReason` for malformed, cyclic, over-depth, zero-quorum, or invalid-signature inputs | `[propext]` |
| 9 | `Soundness.user_presence_attested` | Any permitted `Tier.High` intent requires a fresh, challenge-bound, user-verified `UserPresenceAttestation` signed by an enrolled, non-revoked, non-equivocating `trustedAuthenticators` device; unforgeable under `UnforgeabilityInvariant` | `[propext]` |
| 10 | `Soundness.root_rotation_soundness` | `Tier.High` requires active-root epoch binding, non-equivocation, and elapsed recovery window; valid `RootManifest` chains have non-zero successor commitments and advance solely via pre-committed successor reveal or mixed `Human`+`Device` guardian quorum; same-epoch conflicts set `rootEquivocated = true` | `[propext]` |
| 11–16 | `NonVacuity.*` *(6 locked theorems)* | Constructive `StepStar` & `ValidRootChain` inhabitance witnesses for `Tier.High` `Permit` (genesis, `0`-epoch `successorReveal`, post-window mixed `guardianRecovery`), Theorem 5 hypothesis inhabitance, homogeneous-guardian relaxation counterexample (**`[]`**), and exhaustive single-guard minimality across all **23** `DenyReason`s | **1 × `[]`**, 5 × `[propext]` |
| 17–23 | `EnvelopeSpec.*` *(7 locked theorems)* | 2-safety relational public-header projection equivalence (`version = 0x01`, `wireLen = 256`), zero-padding seal/open round-trip, non-zero padding rejection, epoch-AAD MAC binding, strictly pre-rotation overlap, **plus `v0.0.8` Option A ratchet replay rejection (`ratchet_consumed_step_rejected`, `[]`) and PQ rekey structural/header projection invariance (`ratchet_rekey_epoch_projection_invariant`, `[propext]`)** | **1 × `[]`**, 5 × `[propext]`, 1 × `[propext, Quot.sound]` |
| 24–28 | `SessionAutomata.*` *(5 locked theorems)* | Mealy-machine `DAEMON_AUTH_ALPN` `CidCache` non-interference on digest mismatch and on `Deny`, warm-hydrated ↔ cold evaluation bisimulation, `DAEMON_WITNESS_ALPN` at-most-once receipt linearity (`receiptCount ≤ 1` + absorbing termination), and strict RTT monotonicity (`t0 ≤ t1 ∧ t1 - t0 ≤ maxRtt`) | 5 × `[propext]` |
| 29–32 | `KeyRotation.*` *(4 locked theorems)* | Device-level `(did, seq)` `KeyRotationLedger` unknown-DID rejection, same-`(did, seq)` conflicting-key equivocation quarantine, full retired-key `CidCache` eviction, and strict sequence monotonicity | **4 / 4 × `[]` *(zero axioms)*** |

---

## Headline Performance & 10-Seed Simulation Summary

Full benchmark tables, Lean golfing deltas, 35-row root-recovery regime tables (including honest losing rows), transit-delay & correlated-quorum sweeps, confidence intervals, incident breakdowns, and explicit scope boundaries are published in **[`RESULTS.md`](RESULTS.md)**.

### Admission Latency & Wire Profiles (`cargo bench -p sim-eval`)

End-to-end admission measures A2A JSON-RPC 2.0 parse, `AgentCard`/`ParamSchema` validation, RFC 8949 DAG-CBOR decode, real BLAKE3 CID + `ed25519-dalek` signature verification (delegation chain, `2` proximity witnesses, and signed `UserPresenceAttestation`), `sim-core` causal/quorum/attenuation/root-epoch checks, and frozen 19-rule raw-numeric `cedar-policy 4.15.0` evaluation (with 10-seed calibrated edge model archived in `results/latency_and_bytes.csv`, and live `v0.0.7` Criterion `wire_budget -- --quick` padded cell round-trips: **`padded_warm_cell_640B/2 = 763.54 ns`** `[756.79, 790.57] ns` and **`padded_pq_warm_cell_8192B/2 = 10.781 µs`** `[10.756, 10.787] µs`):

| Delegation Depth | Host-CPU Criterion Mean (95% CI) | Calibrated Edge Model p50 / p95 / p99 | Compact CBOR (No Pres.) | Compact CBOR (+ Pres.) | Cold DAG-CBOR (+ Pres.) | Full A2A JSON-RPC *(v4.0.0 256-bit hex)* |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | **481.08 µs** `[473.86, 488.92] µs` | `600.42` / `691.27` / `725.41 µs` | **362 B** | **478 B** | **936 B** | 4,185 B *(3,935 B v3)* |
| **2** | *(interpolated ~581 µs)* | `732.91` / `842.36` / `884.40 µs` | **452 B** *(`< 480 B`)* | **568 B** *(`< 600 B`)* | **1,177 B** *(`< 1,200 B`)* | 5,069 B *(4,819 B v3)* |
| **3** | **680.16 µs** `[666.42, 693.76] µs` | `865.07` / `994.26` / `1,043.88 µs` | **542 B** | **658 B** | 1,418 B | 5,950 B *(5,699 B v3)* |
| **5** | **775.78 µs** `[765.72, 787.15] µs` | `1,128.21` / `1,296.28` / `1,354.99 µs` | **722 B** | **838 B** | 1,900 B | 7,671 B *(7,420 B v3)* |
| **10** | **1,176.5 µs** `[1,154.6, 1,201.9] µs` | `1,788.27` / `2,053.04` / **2,171.36 µs** *(`< 3.0 ms`)* | **1,172 B** | **1,288 B** | 3,105 B | 12,040 B |
| **20** | **1,967.8 µs** `[1,930.7, 2,012.3] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | **2,188 B** | 5,515 B | 20,736 B |

### Link-Layer PHY Framing & Fragmentation (Depth-2 + 2 Witnesses)

| Radio / PHY Profile | Max Link Frame / PDU | Warm CBOR No-Pres (`452 B`) | Warm CBOR +Pres (`568 B`) | Cold DAG-CBOR +Pres (`1,177 B`) | Full A2A JSON-RPC (`5,069 B`) |
| :--- | ---: | :---: | :---: | :---: | :---: |
| **IEEE 802.15.4z BPRF** | 128 B PSDU (~102 B payload) | 5 frames | 6 frames | 12 frames | 50 frames |
| **IEEE 802.15.4z HPRF** | 4,096 B PSDU | **1 frame** | **1 frame** | **1 frame** | 2 frames |
| **BLE 5.4 DLE** | 251 B LL PDU (~244 B payload) | **2 PDUs** | **3 PDUs** | 5 PDUs | 21 PDUs |
| **Thread / 6LoWPAN** | 127 B MAC (~88 B UDP payload) | 6 fragments | 7 fragments | 14 fragments | 58 fragments |
| **Wi-Fi Aware / Wi-Fi 6E** | 1,500 B MTU / 2,304 B MSDU | **1 frame** | **1 frame** | **1 frame** | 4 frames |

**Explicit Architectural & Honest Boundary Findings:**
- **Physical UWB radio hardware boundary:** Live `mesh-iroh` enforces a 2-step timed nonce-echo bound on `DAEMON_WITNESS_ALPN`, while physical sub-nanosecond UWB ToF hardware remains isolated behind `RangingSensor`. Software QUIC RTT (`~5 ms`) filters coarse WAN/proxy latency only and cannot substitute for physical `20 ns` (`3 m`) UWB hardware ranging.
- **Offline partition & guardian-veto boundaries:** Under total isolation (`ByzantineRootHolder_IsolatedPartition`), offline gossip cannot outrun zero-encounter disconnects (`167.0 h` exposure, `12.95%` containment at `168 h`); under `ByzantineRootHolder_GuardianRace_NoSuccessor` without a pre-committed successor key, an active Byzantine root holder vetoes guardian recovery before `72` epochs elapse (`0.00%` containment / `0.00%` heal across `0..72 h` partitions, recovering only when isolated `168 h > 72 h`). This motivates mandatory BLAKE3 successor commitments for `0`-epoch fast-path recovery (`96.89%–100.00%` containment).
- **Insider-vs-external gossip metadata boundary:** Exact **256 B** `BlindedGossipEnvelope` frames hide cleartext DIDs, sequence numbers, delta types, and revocation/veto targets from passive external observers and verify MAC before acquiring any internal lock; enrolled insiders holding `mesh_gossip_key` (or the 1-key rotation overlap ring) can decrypt deltas, and link-layer timing / mDNS announcements remain outside the envelope's confidentiality boundary (see [`RESULTS.md`](RESULTS.md) §6.1).
- **PQ wire profile trade-off (`ClassicBle` vs. `PostQuantum`):** FIPS 204 ML-DSA-44 (`1,312 B` pk / `2,420 B` sig) and hybrid (`1,344 B` pk / `2,484 B` sig) signatures cannot fit inside `640 B` BLE 5.4 DLE cells; therefore `v0.0.8` keeps `WireProfile::ClassicBle` (`640/1,280/2,048 B`) as the default for constrained links while supporting always-on `X25519MLKEM768` transport KEM, cold-path PQ root rotation (`Ed25519 -> HybridEd25519MlDsa44`), opt-in `WireProfile::PostQuantum` (`8,192/16,384/32,768 B`), and `0x06 CidAnnounce` (`kind 1..=7`, incl. `ML-KEM-768` PCS re-key) + bounded `DAEMON_ARTIFACT_ALPN` fetch for oversized PQ gossip artifacts.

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

![Deterministic BLE 5.x & IEEE 802.15.4z HPRF UWB Radio-Link Budget across Protocol Workloads](results/charts/radio_link_budget.svg)

![Transit-Delay Distance-Bounding Acceptance & Correlated Multipath 2-of-3 Quorum FAR](results/charts/transit_and_correlation.svg)

![Ranging ROC: FAR vs. NLOS FRR across Baseline HRP, Time-Hopped DS-TWR, and 2-of-3 Witness Quorum](results/charts/ranging_roc.svg)

![Revocation Convergence Pareto: Capability TTL vs. Exposure Window & CRDT Half-Life](results/charts/revocation_pareto.svg)

![Admission Latency CDF across Delegation Depths 1 to 20](results/charts/latency_cdf.svg)

See **[`RESULTS.md`](RESULTS.md)** for the complete 40-row fault matrix, 35-row root-recovery sweep (incl. losing rows), 28-row BLE 5.x & UWB radio-link budget, Tamarin 1.12 lemma breakdown, Verus 209-item refinement summary, `ct_dudect` Welch's t-test results, excess-RTT and correlated-multipath tables, stratified `p_far` quorum table, NLOS attenuation table, dense vs. sparse revocation Pareto slices, incident breakdown, and academic calibration references.

---

## Repository Layout

```text
daemon-mesh-verify/
├── LICENSE                          # CC0 1.0 Universal (CC0-1.0)
├── README.md                        # Project overview, 7-engine verification summary, and quickstart
├── RESULTS.md                       # Full 10-seed benchmark report, v0.0.8 closure, Tamarin/Verus/ct_dudect & 6 SVG charts
├── .github/workflows/ci.yml         # 3-OS CI matrix + cvc5 1.3.1 + Miri (16-seed + pq-mldsa) + Kani (14/14) + Tamarin (14+3) + Verus (209)
├── lean/
│   ├── lean-toolchain               # Pinned leanprover/lean4:v4.36.0
│   ├── lakefile.toml                # Zero Mathlib (Init/Std only) + 11 strict Lean 4.36 linters
│   ├── DaemonSpec/
│   │   ├── Types.lean               # DID, Hash, Sig, Scope, Tier, 23-variant DenyReason, RootManifest/Recovery
│   │   ├── DolevYao.lean            # Symbolic signing oracle, 256-bit 4-lane FNV-1a payloadHash, UnforgeabilityInvariant
│   │   ├── Capability.lean          # Attenuated delegation chains, cycle/depth/expiry guards
│   │   ├── CoPresenceDAG.lean       # Causal Merkle-DAG epoch headers, quorums, equivocation evidence
│   │   ├── PolicyKernel.lean        # Total fail-closed decision kernel (Permit | Deny DenyReason)
│   │   ├── StateMachine.lean        # NodeState, root-epoch state & CRDT merge ops, Step/StepStar
│   │   ├── Soundness.lean           # 10 locked constructive theorems (0 Classical.choice, 3/10 zero-axiom [])
│   │   ├── NonVacuity.lean          # 6 locked constructive inhabitance & 23-DenyReason minimality theorems
│   │   ├── EnvelopeSpec.lean        # 7 locked 2-safety header projection, zero-pad, epoch-AAD & Option A ratchet/rekey theorems
│   │   ├── SessionAutomata.lean     # 5 locked DAEMON_AUTH_ALPN hydration & DAEMON_WITNESS_ALPN linearity theorems
│   │   ├── KeyRotation.lean         # 4 locked zero-axiom [] device key-rotation & cache-eviction theorems (256-bit hash)
│   │   ├── ExportVectors.lean       # Deterministic 632-vector golden JSON generator (schemaVersion 4.0.0, 64-char hex)
│   │   └── ExportProtocolVectors.lean # Deterministic 28-vector protocol JSON generator (schemaVersion 1.0.0)
│   └── scripts/audit_axioms.lean    # Automated 32-theorem signature lock & constructive axiom verifier (0 Classical.choice, 9/32 [])
├── tamarin/
│   ├── daemon_mesh.spthy            # Concurrent Dolev-Yao model (14/14 verified, 0 partial deconstructions)
│   └── daemon_mesh_controls.spthy   # Negative-control suite (3/3 falsified, 0 partial deconstructions)
├── crates/
│   ├── Cargo.toml                   # Rust 2024 workspace (cedar 4.15.0, symcc 0.9.1, iroh 1.7.0, fips204 0.5.2, ml-kem 0.3.8, subtle, zeroize)
│   ├── clippy.toml                  # Workspace-wide HashMap/HashSet ban for deterministic order
│   ├── mesh-codec/                  # Zero-dep CT codecs, ClassicBle/PostQuantum cells, Option A ratchet helpers, 6 deltas + 14 Kani proofs
│   ├── mesh-verus/                  # Standalone #![forbid(unsafe_code)] Verus unbounded refinement crate (209 verified, 0 errors)
│   ├── sim-core/                    # 1:1 Lean mirror, 256-bit Hash, non-short-circuiting agile sigs, ZeroizeOnDrop, SignerBackend/TEE seam
│   ├── sim-policy/                  # Frozen raw-numeric 19-rule Cedar 4.15 evaluator, 10,752-case truth table, symcc/cvc5 (Low/Med/High)
│   ├── sim-channel/                 # Virtual-clock heap, 3D mobility, root-manifest gossip, correlated ranging, pure-int BLE/UWB radio_link
│   ├── sim-eval/                    # 5 stacks, 8 fault scenarios, 7-regime root sweep, 28-row radio budget, ct_dudect, Criterion, 6 SVGs
│   └── mesh-iroh/                   # Offline Iroh 1.7 X25519MLKEM768, TLS EKM, Option A ratchet + ML-KEM-768 PCS rekey, CT open_frame_ct
├── policies/
│   ├── daemon.cedarschema           # Frozen Cedar 4.15 typed entity & raw numeric + root-epoch evidence schema
│   └── daemon.cedar                 # Frozen 19 explicit permit/forbid rules enforcing numeric, presence & root-epoch bounds
├── vectors/
│   ├── vector_schema.json           # JSON contract shared by Lean and Rust (schemaVersion 4.0.0, Hash256Hex)
│   ├── lean_golden_vectors.json     # 632 deterministic Lean-exported full-256-bit golden vectors
│   ├── v006_protocol_schema.json    # JSON contract for envelope & session-automata vectors
│   └── v006_protocol_vectors.json   # 28 deterministic Lean-exported protocol vectors (schemaVersion 1.0.0)
├── results/                         # 10-seed CSV telemetry (7 CSVs incl. radio_link_budget.csv), JSONL traces, and 6 deterministic SVGs
└── scripts/
    ├── ci_gate.ps1                  # Native Windows PowerShell 5.1 verification gate (Gates 0-9 + 4b-4e)
    ├── ci_gate.sh                   # POSIX / Ubuntu / macOS verification gate (Gates 0-9 + 4b-4e)
    ├── run_tamarin.sh               # Gate 4d Tamarin Prover 1.12 runner (14/14 verified + 3/3 controls falsified)
    └── run_verus.sh                 # Gate 4e Verus 0.2026.12.20 runner (209 verified, 0 errors, 0 bypass tokens)
```

---

## Quickstart & Reproducibility

### Prerequisites
- **Lean 4:** [`elan`](https://github.com/leanprover/elan) (automatically selects `leanprover/lean4:v4.36.0` from [`lean/lean-toolchain`](lean/lean-toolchain)).
- **Rust:** Stable toolchain with `rustfmt` and `clippy` (Rust `edition = "2024"`).
- **Optional (Gate 4b):** Rust `nightly` with `miri` and `rust-src` components.
- **Optional (Gate 4c):** [`kani-verifier`](https://github.com/model-checking/kani) (`cargo install --locked kani-verifier && cargo kani setup`) for **14/14** CBMC bit-vector proofs over `crates/mesh-codec`.
- **Optional (Gate 4d):** [`tamarin-prover 1.12.0`](https://github.com/tamarin-prover/tamarin-prover/releases/tag/1.12.0) + `maude` (`sudo apt-get install -y maude`) for concurrent Dolev-Yao protocol verification (`scripts/run_tamarin.sh`).
- **Optional (Gate 4e):** [`verus 0.2026.12.20.7c69201`](https://github.com/verus-lang/verus/releases/tag/release%2F0.2026.12.20.7c69201) + Rust toolchain `1.100.1-x86_64-unknown-linux-gnu` (`rustup toolchain install 1.100.1-x86_64-unknown-linux-gnu --profile minimal --component rustc-dev`) for unbounded Rust refinement (`scripts/run_verus.sh`).
- **Optional (Gate 5b):** [`cvc5 1.3.1`](https://github.com/cvc5/cvc5/releases/tag/cvc5-1.3.1) on `PATH` (or via `$CVC5`) for live SMT verification via `cedar-policy-symcc`.

### 1. Run the Full Verification Suite (Gates 0–9 + 4b–4e)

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

Both scripts execute identical Gates 0–9 + 4b–4e: verified-core immutability check against working tree & `v0.0.8` tag (`Gate 0`), Lean 4 zero-warning build (`Gate 1`), forbidden-token scan and **32-theorem** `audit_axioms.lean` (`Gate 2`), deterministic 632-vector `schemaVersion: "4.0.0"` + 28-vector `schemaVersion: "1.0.0"` export parity (`Gate 3`), `#![forbid(unsafe_code)]` on all 7 crates + `clippy.toml` (`HashMap`/`HashSet` ban) + `fmt` + `clippy -D warnings` (both default and `--features sim-core/pq-mldsa,mesh-iroh/pq-mldsa,sim-eval/pq-mldsa`) + workspace tests + `sim-core --features pq-mldsa` + proptest + 10,752-case truth-table tests (`Gate 4a`), auto-detected Miri strict isolation with `-Zmiri-many-seeds=0..16` across `sim-core`, `sim-channel`, and `mesh-codec` plus single-seed `-Zmiri-seed=0` ML-DSA-44 & `MockHardwareEnclaveSigner` verification (`Gate 4b`), auto-detected Kani CBMC bit-vector verification (`14/14` harnesses) on `mesh-codec` (`Gate 4c`), auto-detected Tamarin Prover 1.12 concurrent Dolev-Yao verification (`14/14 verified` + `3/3 controls falsified`, `Gate 4d`), auto-detected Verus unbounded Rust refinement (`209 verified, 0 errors`, `Gate 4e`), 632/632 golden + 28/28 protocol + 18-flow real Ed25519/BLAKE3 differential tests (`Gate 5a`), `cedar-policy-symcc` compilation & auto-detected `cvc5` SMT proofs across `InvokeLow`, `InvokeMedium`, and `InvokeHigh` (`Gate 5b`), dual-run byte-identical replay across all **14** CSV/JSONL/SVG artifacts incl. `radio_link_budget.{csv,svg}` (`Gate 6`), Criterion smoke benches (`Gate 7`), cross-platform CI parity & scope-hygiene checks (`Gate 8`), and live offline Iroh 1.7 + ratcheted & ML-KEM-768 rekeyed `iroh-gossip` + LAN mDNS transport verification across both default (`47/47`) and `--features pq-mldsa` (`54/54`) (`Gate 9`).

---

## Live Offline-First PQ-Ready Transport Shell (`crates/mesh-iroh`)

`crates/mesh-iroh` wraps the verified `sim-core` kernel, Kani-verified `mesh-codec` CT wire framing & session automata, and frozen 19-rule raw-numeric `sim-policy` Cedar 4.15 engine in a live, `#![forbid(unsafe_code)]`, strictly offline-first **Iroh 1.7** + **`iroh-gossip 0.101`** + **LAN mDNS (`iroh-mdns-address-lookup 0.6.1`)** QUIC transport shell:

- **Always-on `X25519MLKEM768` PQ transport KEM & zero-downgrade enforcement (`pq_transport.rs`, `transport.rs`):** `negotiated_kx_group` and `is_pq_kem_negotiated` inspect live TLS 1.3 handshake data (`NamedGroup::X25519MLKEM768`); `pq_only_crypto_provider()` restricts `*ring*` `rustls` exclusively to `X25519MLKEM768` so classical-only peers fail closed at both TLS handshake and handler accept layers.
- **RFC 5705 TLS 1.3 EKM session binding & hardware/TEE `SignerBackend` (`pq_transport.rs`, `handler.rs`, `sim-core/src/signer.rs`):** `export_session_binding_token` returns `Zeroizing<[u8; 32]>` connection-unique keying material (`EXPORTER-daemon-mesh-binding-v1` + ALPN), signed via `sign_tls_exporter_binding` or hardware/TEE `sign_tls_exporter_binding_with_backend` (`DaemonNode::invoke_cold_with_exporter_backend`, exercised with `MockHardwareEnclaveSigner` presence gating in E2E Test 29).
- **Owner-root enrollment, cold-path PQ rotation & recovery ledger (`enrollment.rs`, `root_recovery.rs`):** Every `DaemonNode` bootstraps from a cryptographically verified `VerifiedTrustManifest` carrying monotonic `root_epoch`, mandatory non-zero BLAKE3 `successor_commitment` (`compute_successor_commitment_agile`), signed `GuardianEnrollment` (`Human` | `Device`), `recovery_delay_epochs` (default `72`), and `veto_cooldown_epochs` (default `24`), supporting cold-path `Ed25519 -> HybridEd25519MlDsa44` root rotation while keeping classic `640 B` BLE warm-cell continuity.
- **Zero cloud relays & zero cloud DNS/Pkarr:** Every endpoint binds via `Endpoint::builder(presets::Minimal)` + `RelayMode::Disabled` + `AddrFilter::ip_only()`, with a clean `TransportAdapterHook` for future short-range link adapters using exclusively permissive dependencies.
- **Uniform length-class padded binary framing (`DAEMON_AUTH_ALPN`) & runtime `PqEnforcementPolicy`:** Default `WireProfile::ClassicBle` (`640 B` warm / `1,280 B` cold / `2,048 B` max) eliminates warm tier-length distinguishability (`warm_low == warm_high == 640 B`); opt-in `WireProfile::PostQuantum` (`8,192 B` warm / `16,384 B` cold / `32,768 B` max) pairs with orthogonal `PqEnforcementPolicy` while keeping `policies/daemon.cedar` frozen.
- **Zero-poisoning `CidCache` (`BTreeMap`, `MAX_CACHE_ENTRIES = 256`) + `AuthSessionMachine` & `WitnessSessionMachine`:** Mirrors Lean `SessionAutomata.lean` and Verus `session_proofs.rs` unbounded non-interference, bisimulation, and at-most-once timed nonce-echo receipt linearity (`DAEMON_WITNESS_ALPN`).
- **Continuous PQ-ratcheted, constant-time 256 B encrypted CRDT gossip (`gossip.rs`) + `ML-KEM-768` PCS re-key:** Every `GossipDelta` is sealed into the frozen exact **256 B** `BlindedGossipEnvelope` (`1 B version + 24 B nonce + 215 B padded ciphertext + 16 B keyed BLAKE3-MAC`) using zero-allocation constant-time `open_frame_ct` (`subtle::Choice` unifying MAC, length, and branchless `unpad_plaintext` into `GossipError::AuthenticationFailed`). Option A hash-chain ratcheting embeds big-endian `ratchet_step` in `nonce[0..4]` + `12 B` `(epoch, step)` AAD (`MAX_RATCHET_SKIP = 32`, `ZeroizeOnDrop`, atomic post-MAC commit); under `--features pq-mldsa`, authenticated FIPS 203 `ML-KEM-768` (`ml-kem 0.3.8`) `GossipRekeyBundle`s heal post-compromise state via `0x06 CidAnnounce` (`CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7`) + `DAEMON_ARTIFACT_ALPN` (`MAX_ARTIFACT_BYTES = 32_768`) with strict root-scoped overlap enforcement (`MAX_GOSSIP_OVERLAP_KEYS = 1`).

```bash
cd crates
# Default offline transport suite (47 tests: 23 unit + 1 lan_mdns + 23 loopback_e2e incl. Test 27 ratcheted FS/replay)
cargo test -p mesh-iroh -- --nocapture

# Post-quantum ML-DSA-44 + ML-KEM-768 transport suite (54 tests: 24 unit + 1 lan_mdns + 29 loopback_e2e)
# Includes Test 28 (ML-KEM-768 PCS gossip re-key healing via CidAnnounce kind=7) & Test 29 (MockHardwareEnclaveSigner hybrid PQ)
cargo test -p mesh-iroh --features pq-mldsa -- --nocapture

# Live LAN mDNS zero-IP discovery test (passes ONLY 32-byte EndpointId; set SIM_REQUIRE_MDNS=1 on LAN hosts)
SIM_REQUIRE_MDNS=1 cargo test -p mesh-iroh --test lan_mdns -- --nocapture
```

### 2. Tamarin Prover 1.12 (Gate 4d) & Verus Unbounded Refinement (Gate 4e)

```bash
# Gate 4d: Tamarin Prover 1.12 concurrent Dolev-Yao model (14/14 verified) + negative controls (3/3 falsified)
bash scripts/run_tamarin.sh

# Gate 4e: Verus 0.2026.12.20 unbounded Rust refinement in crates/mesh-verus (209 verified, 0 errors)
bash scripts/run_verus.sh
```

### 3. Miri Strict-Isolation (Gate 4b), Kani CBMC (Gate 4c) & Statistical Constant-Time Suite (`ct_dudect`)

```bash
cd crates
# Gate 4b: Miri strict isolation (-Zmiri-many-seeds=0..16 + single-seed ML-DSA-44 & MockHardwareEnclaveSigner)
rustup toolchain install nightly --component miri,rust-src
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p sim-core --lib
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p sim-channel --lib
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p mesh-codec --lib -- --skip prop_
MIRIFLAGS="-Zmiri-seed=0" cargo +nightly miri test -p sim-core --features pq-mldsa --lib -- miri_fast_pq_mldsa_

# Gate 4c: Kani CBMC exhaustive bit-vector verification (14/14 harnesses)
cargo install --locked kani-verifier && cargo kani setup
cargo kani -p mesh-codec --output-format terse

# Opt-in Welch's t-test constant-time timing regression suite (|t| < 4.5)
cargo test --release -p sim-eval --features pq-mldsa --test ct_dudect -- --ignored --nocapture
```

### 4. Optional `cvc5 1.3.1` / `cedar-policy-symcc` SMT Policy Verification (Gate 5b)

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

### 5. Custom `sim-eval` Sweeps & Microbenchmarks

```bash
cd crates

# Fast single-seed deterministic replay with all 7 CSVs, JSONL & 6 SVG charts (incl. radio_link_budget)
cargo run --release -p sim-eval -- --seed 42 --plots --out ../results

# 10-seed statistical sweep (seeds 42..52, mean ± 95% CI) with all 7 CSVs & 6 SVG charts
cargo run --release -p sim-eval -- --seed 42 --seeds 10 --plots --out ../results

# Criterion admission-latency and wire-budget microbenchmarks (incl. 640 B ClassicBle & 8,192 B PostQuantum cells)
cargo bench -p sim-eval
```

### 6. Lean 4 Standalone Commands

```bash
cd lean
lake build
lake env lean scripts/audit_axioms.lean
lake exe export_vectors ../vectors/lean_golden_vectors.json
lake exe export_protocol_vectors ../vectors/v006_protocol_vectors.json
```

---

## Continuous Integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) triggers on `push` and `pull_request` to `main` and `master` (as well as `workflow_dispatch`), running **5 jobs**:
1. **`verify-matrix` (`ubuntu-latest`, `macos-latest`, `windows-latest`):** Installs `leanprover/lean4:v4.36.0`, Rust stable, and `cvc5` (`cvc5 1.3.1` static releases on Ubuntu and Windows + Homebrew `cvc5` on macOS, exporting `CVC5` into `$GITHUB_ENV`), then executes `scripts/ci_gate.sh` or `scripts/ci_gate.ps1` (including default + `pq-mldsa` clippy across `sim-core`, `mesh-iroh`, and `sim-eval`, 14/14 Gate 6 replay, and 47/54 Gate 9 live transport tests).
2. **`miri-strict-isolation` (`ubuntu-latest`):** Installs Rust `nightly` with `miri` and `rust-src`, verifies `sim-core --lib`, `sim-channel --lib` (incl. `radio_link`), and `mesh-codec --lib -- --skip prop_` under strict isolation with `MIRIFLAGS="-Zmiri-many-seeds=0..16"`, and verifies live FIPS 204 ML-DSA-44 + `MockHardwareEnclaveSigner` under `MIRIFLAGS="-Zmiri-seed=0" cargo +nightly miri test -p sim-core --features pq-mldsa --lib -- miri_fast_pq_mldsa_`.
3. **`kani-codec-verify` (`ubuntu-latest`):** Installs `kani-verifier` (`CBMC`) and exhaustively verifies all **14** `mesh-codec` canonical codec, `WireProfile::PostQuantum`, `0x06 CidAnnounce`, Option A ratchet nonce/AAD, and session-automata bit-vector harnesses via `cargo kani -p mesh-codec --output-format terse`.
4. **`tamarin-protocol-verify` (`ubuntu-latest`):** Installs `maude` and `tamarin-prover 1.12.0` and runs `bash scripts/run_tamarin.sh` asserting **14/14 verified** on `tamarin/daemon_mesh.spthy`, **3/3 falsified** on `tamarin/daemon_mesh_controls.spthy`, and `0` partial deconstructions.
5. **`verus-rust-refine` (`ubuntu-latest`):** Installs Rust `1.100.1-x86_64-unknown-linux-gnu` (`--component rustc-dev`) and `verus 0.2026.12.20.7c69201` and runs `bash scripts/run_verus.sh` asserting **209 verified, 0 errors** and `0` bypass tokens across `crates/mesh-verus/`.

---

## Scope Discipline

All specifications, proofs, simulator models, policies, transport tests, and telemetry strictly use distributed-systems, formal-verification, and stochastic-channel-reliability abstractions (`ByzantineFault`, `Equivocation`, `StochasticChannelError`, `RevocationConvergence`, `PartitionSchedule`, `CausalAnchoring`, `TransitDelayAndCorrelation`, `RootCompromiseRecovery`). No hardware radio drivers or external relay infrastructure are included.

---

## License

Dedicated to the public domain under **CC0 1.0 Universal (`CC0-1.0`)** (see [`LICENSE`](LICENSE) and [`crates/Cargo.toml`](crates/Cargo.toml)).
