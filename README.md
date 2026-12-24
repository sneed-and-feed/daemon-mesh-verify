# daemon-mesh-verify

**Formally verified, offline-first, post-quantum-ready inter-daemon capability, user-presence, co-presence & owner-root recovery protocol (Lean 4.36 + Rust + Cedar 4.15 + Kani CBMC + Iroh 1.7 + FIPS 204 ML-DSA-44 / X25519MLKEM768).**

`daemon-mesh-verify` is a monorepo pairing a zero-Mathlib **Lean 4.36** constructive formal kernel (**30** locked theorems, `0/30 Classical.choice`, **8/30 zero-axiom `[]`**, full **256-bit `Hash`**) with a deterministic, `#![forbid(unsafe_code)]` **Rust** discrete-event simulator (`sim-core` with opt-in `pq-mldsa` via `fips204 0.5.2`), a zero-dependency **Kani CBMC**-verified wire/protocol codec crate (`mesh-codec`, **13/13** bit-vector proofs), a frozen shrunk-TCB **`cedar-policy 4.15.0`** authorization engine (`cvc5 1.3.1` SymCC SMT-verified across `InvokeLow`, `InvokeMedium`, and `InvokeHigh`), and a strictly offline-first **Iroh 1.7** (`X25519MLKEM768` transport KEM + RFC 5705 TLS 1.3 EKM session binding) + **`iroh-gossip`** + **LAN mDNS** QUIC transport shell for personal edge daemons (wearables, vehicle head units, home hubs).

It combines seven tightly coupled primitives verified end-to-end by **632** full-256-bit differential golden vectors (`schemaVersion: "4.0.0"`), **28** `v0.0.6` envelope & session-automata differential protocol vectors (`schemaVersion: "1.0.0"`), **18** real Ed25519/BLAKE3 cryptographic binding & root-recovery bridge flows, **13** Kani CBMC bit-vector proofs, live QUIC E2E tests (`22` default / `26` `pq-mldsa`), and 3-OS CI:
- **Typed local intent framing & full 256-bit `Hash`:** A2A v1.0 JSON-RPC 2.0 envelopes and `AgentCard` parameter schemas (cloud-optional), with full 256-bit `Hash([u8; 32])` across Lean and Rust (`HASH_MASK_53` removed, lossless `Hash::from(cid)` everywhere, `0` proof changes across all `30/30` locked Lean theorems).
- **Crypto-agile attenuated capability chains & signed user-presence attestation:** UCAN 1.0 delegation, invocation, and revocation semantics plus challenge-bound `SignedUserPresenceAttestation` (`Tier::High`) backed by domain-separated BLAKE3 CIDs, canonical RFC 8949 DAG-CBOR, compact CID-referenced binary CBOR (`CompactCborBundle`: **452 B** warm without presence / **568 B** warm with signed presence), and crypto-agile `SigAlg::{Ed25519, MlDsa44, HybridEd25519MlDsa44}` (opt-in `pq-mldsa` via `fips204 0.5.2`, default-off for zero overhead on classic BLE builds).
- **Uniform length-class framing & canonical wire codecs (`crates/mesh-codec`):** `DAEMON_AUTH_ALPN` frames default to `WireProfile::ClassicBle` strict zero-padded fixed cells (**640 B** for all warm `0x01`/`0x03`/`0x04`/`0x05` frames across `Tier::Low`, `Tier::Medium`, and `Tier::High`; **1,280 B** for cold `0x02`; **2,048 B** max overflow) eliminating warm tier-length distinguishability (`warm_low == warm_high == 640 B`), plus opt-in `WireProfile::PostQuantum` (**8,192 B** warm / **16,384 B** cold / **32,768 B** max) for ML-DSA-44 / hybrid bundles, backed by strict canonical unsigned LEB128 and **13/13** Kani CBMC bit-vector proofs (Gate 4c).
- **Owner-root enrollment, cold-path PQ rotation & mixed guardian recovery (`RootTrustManifest` + `RootTrustLedger`) + verified device key rotation (`KeyRotation.lean`):** Explicit owner-signed `EnrollmentRecord`s separating `ProximityWitness` from `UserPresenceAuthenticator`, mandatory non-zero BLAKE3 `successor_commitment` (`compute_successor_commitment_agile` supporting cold-path `Ed25519 -> HybridEd25519MlDsa44` root rotation while keeping classic `640 B` warm-cell continuity), instant `0`-epoch successor fast path with explicit carry-forward (dropping omitted devices), mixed `Human` + `Device` guardian quorum recovery over a `72`-epoch (~3-day) checkpoint challenge window (homogeneous subsets rejected), active-root veto burn + `24`-epoch cooldown + `RootFaultEvidence`, deterministic same-epoch root equivocation freeze + split-brain higher-epoch healing, device-level `(did, seq)` key-rotation monotonicity & cache-eviction proofs, and `Tier::High` non-grandfathering vs. expiry-bounded `Tier::Low`/`Medium` grandfathering.
- **Always-on PQ transport KEM, RFC 5705 TLS 1.3 EKM session binding, verified session automata & 256 B epoch-AAD encrypted CRDT gossip:** Always-on `X25519MLKEM768` transport KEM verification + strict zero-downgrade `pq_only_crypto_provider()`, RFC 5705 / RFC 8446 TLS 1.3 EKM `TlsExporterSessionBindingVerifier` (`EXPORTER-daemon-mesh-binding-v1`) decoupling L7 PQ presenter identities from Iroh's Ed25519 `EndpointId`, Mealy-machine verified 1-RTT `CidCache` hydration non-interference (`AuthSessionMachine`) and single-use timed nonce-echo distance-bounding (`WitnessSessionMachine` on `DAEMON_WITNESS_ALPN`), equivocation `FaultEvidence`, and fixed-size **256 B** authenticated-encrypted `BlindedGossipEnvelope` anti-entropy binding `sealed_root_epoch` as 8-byte little-endian AAD inside the keyed BLAKE3 MAC across **all 6** delta variants (including `0x06 CidAnnounce` + bounded `32 KiB` QUIC fetch over `DAEMON_ARTIFACT_ALPN`) with bounded `GossipKeyRing` overlap (`MAX_GOSSIP_OVERLAP_KEYS = 1`).
- **Frozen shrunk-TCB deterministic Cedar 4.15 policy evaluation + runtime `PqEnforcementPolicy`:** **19** strictly validated rules in frozen `policies/daemon.cedar` (3 `permit` + 16 pairwise-disjoint `forbid`) enforcing raw numeric bounds (depth, expiry, quorum, distance, witness age, overflow-guarded user-presence freshness, root-epoch rollback/staleness, equivocation freeze, and recovery-window delay) directly inside Cedar with **23** canonical `DenyReason` codes, verified via a **10,752-case** Cartesian truth table and **5/5** live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT equivalence & safety proofs across all three tiers (`InvokeLow`, `InvokeMedium`, `InvokeHigh`), complemented orthogonally by runtime `PqEnforcementPolicy` (`require_pq_kem`, `require_pq_root`, `min_sig_alg_for_tier`).

---

## Architecture

```mermaid
flowchart LR
    L["Lean 4.36 Formal Kernel (30 Constructive Theorems, 256-bit Hash, 8/30 Zero-Axiom, 0 Mathlib)"] -->|"export_vectors + export_protocol_vectors"| V["632 Golden Vectors (v4.0.0) + 28 Protocol Vectors (v1.0.0)"]
    V -->|"Gate 5a: 632+28+18 Parity"| C["Rust sim-core + mesh-codec (Ed25519 / opt-in ML-DSA-44, BLAKE3, Kani 13/13 CBMC)"]
    C -->|"Raw Numeric & Root-Epoch Evidence"| P["sim-policy (Frozen 19 Cedar 4.15 Rules + cvc5 1.3.1 Low/Med/High SMT)"]
    C -->|"Verified Kernel + 640B/8192B Cells"| M["mesh-iroh (Offline Iroh 1.7 X25519MLKEM768, TLS EKM Binding, 256B Epoch-AAD Gossip + CidAnnounce)"]
    P -->|"Structured PolicyReceipt"| M
    C -->|"CRDT Merge & Symbolic Kernel"| G["sim-channel (Virtual Clock, 3D Mobility, Root-Manifest Gossip & Correlated Ranging)"]
    P -->|"PolicyReceipt"| E["sim-eval (5 Protocol Stacks x 8 Fault Scenarios + 7-Regime Root Recovery Sweep)"]
    G -->|"Encounters & Stochastic Ranging"| E
    E -->|"Gate 6: 12/12 Byte-Identical Replay"| R["results/ 6 CSVs, JSONL Traces & 5 Pure-Rust SVG Charts"]
```

---

## Verification & Hardening Highlights (`v0.0.7`)

| Pillar | Verified Outcome |
| :--- | :--- |
| **Lean 4.36 Formal Kernel (`lean/`)** | **30 / 30** locked constructive theorems across [`Soundness.lean`](lean/DaemonSpec/Soundness.lean) (10), [`NonVacuity.lean`](lean/DaemonSpec/NonVacuity.lean) (6), [`EnvelopeSpec.lean`](lean/DaemonSpec/EnvelopeSpec.lean) (5), [`SessionAutomata.lean`](lean/DaemonSpec/SessionAutomata.lean) (5), and [`KeyRotation.lean`](lean/DaemonSpec/KeyRotation.lean) (4): **0 / 30 `Classical.choice`**, **8 / 30 zero-axiom `[]`**, 20 / 30 `[propext]`, 2 / 30 `[propext, Quot.sound]`; upgraded to full **256-bit `Hash`** (`HASH_MASK_53` / `% 0x20000000000000` removed) with **0 proof changes** across all 30 theorems, zero Mathlib (`Init`/`Std` only), zero `sorry`/`admit`/`native_decide`/`unsafe`, and **0 warnings** across 11 strict Lean 4.36 linters. |
| **Kani CBMC Bit-Vector Codec Proofs (Gate 4c)** | Zero-dependency `#![forbid(unsafe_code)]` [`crates/mesh-codec`](crates/mesh-codec) verified by **13 / 13** exhaustive Kani CBMC (`0.69.0` / `CBMC 6.11.0`, CaDiCaL) bit-vector harnesses proving strict canonical LEB128 partial bijectivity, `InvokeMeta` canonicality, uniform `WireProfile::ClassicBle` (`640 B`/`1,280 B`/`2,048 B`) AND opt-in `WireProfile::PostQuantum` (`8,192 B`/`16,384 B`/`32,768 B`) length-equivalence & zero-padding rejection, 256 B `BlindedEnvelopeFrame` + 215 B padding bijection, all **6** `CompactGossipDelta` tag codecs (32-byte `Fault`/`RootFault` hashes + `0x06 CidAnnounce`), and `WitnessSessionMachine` receipt linearity (`<= 1`) + hydration digest soundness. |
| **Frozen Cedar TCB & Multi-Tier SMT (Gate 5b)** | **19** frozen schema-validated rules in [`policies/daemon.cedar`](policies/daemon.cedar) (3 `permit` + 16 pairwise-disjoint `forbid`), verified by a **10,752-case** Cartesian truth table (100% parity) and **5 / 5** live `cedar-policy-symcc 0.9.1` (`cvc5 1.3.1`) SMT test suites proving exact equivalence & safety for **`InvokeLow`**, **`InvokeMedium`**, and **`InvokeHigh`** plus 16-rule forbid minimality and 64-bit Long overflow safety across Ubuntu, macOS, and Windows CI (`SIM_POLICY_REQUIRE_CVC5=1`). |
| **Differential & Crypto Bridge Parity (Gate 5a)** | **632 / 632** full-256-bit Lean golden vectors (`schemaVersion: "4.0.0"`, `SHA-256: 446265...7583`, **23 / 23** `DenyReason`s), **plus 28 / 28** `v0.0.6` protocol vectors (`schemaVersion: "1.0.0"`, `SHA-256: 07D33A...7DA17`: 8 envelope + 10 auth hydration + 10 witness echo), **plus 18 / 18** real Ed25519 + BLAKE3 `CapabilityBundle`, `CompactCborBundle`, and signed root-recovery bridge flows at 100% parity. |
| **Crypto-Agility, Memory Safety & Miri (Gate 4a/4b)** | `#![forbid(unsafe_code)]` on all **6** workspace crates + `crates/clippy.toml` banning `HashMap`/`HashSet` (narrow `#[allow]` only at Cedar `Entity::new` FFI); opt-in `pq-mldsa` (`fips204 0.5.2`) `SigAlg::{Ed25519, MlDsa44, HybridEd25519MlDsa44}` with zero OS RNG syscalls; Miri strict isolation **plus `-Zmiri-many-seeds=0..16`** PASS on `sim-core --lib`, `sim-channel --lib`, and `mesh-codec --lib -- --skip prop_`, plus single-seed `MIRIFLAGS="-Zmiri-seed=0"` Miri PASS on real FIPS 204 ML-DSA-44 + Ed25519 hybrid sign/verify (`miri_fast_pq_mldsa_single_sign_verify`). |
| **Byte-Identical Replay (Gate 6)** | Repeated `--release --seed 42 --plots` runs produce **12 / 12** byte-identical CSV, JSONL, and SVG artifacts (all 6 CSVs incl. `root_recovery.csv`, `incident_traces.jsonl`, and all 5 SVG charts incl. `charts/root_recovery.svg`). |
| **Live Offline PQ-Ready Transport (`mesh-iroh`, Gate 9)** | **44 / 44** default tests (`21/21` unit, `22/22` `loopback_e2e`, `1/1` live `lan_mdns`) and **48 / 48** `--features pq-mldsa` tests (`21/21` unit, `26/26` `loopback_e2e`, `1/1` live `lan_mdns`), zero cloud relays (`presets::Minimal` + `RelayMode::Disabled`), zero AGPL dependencies, always-on `X25519MLKEM768` verification + `pq_only_crypto_provider()`, RFC 5705 TLS 1.3 EKM `TlsExporterSessionBindingVerifier`, cold-path `Ed25519 -> HybridEd25519MlDsa44` root rotation, default `640 B` / opt-in `8,192 B` padded QUIC framing, and 8-byte epoch-AAD **256 B** `BlindedGossipEnvelope` across all **6** deltas (`0x06 CidAnnounce` + `DAEMON_ARTIFACT_ALPN` bounded fetch). |

### Verified Theorems (`DaemonSpec.*` — 30 / 30 Signature-Locked & Axiom-Audited)

All **30** theorem types are statically locked and axiom-audited by [`lean/scripts/audit_axioms.lean`](lean/scripts/audit_axioms.lean) (`0 / 30 Classical.choice`, **8 / 30 zero-axiom `[]`**, **0 proof changes** in `v0.0.7`):

| # | Module / Theorem | Property Proven | Verified Axioms (`v0.0.7`) |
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
| 17–21 | `EnvelopeSpec.*` *(5 locked theorems)* | 2-safety relational public-header projection equivalence (`version = 0x01`, `wireLen = 256`) for any plaintexts `1 ≤ |p1|, |p2| ≤ 214`, zero-padding seal/open round-trip, strict non-zero padding rejection, epoch-AAD MAC binding (`e2 ≠ e1 → open = none`), and `GossipKeyRing` strictly pre-rotation bounded overlap | 4 × `[propext]`, 1 × `[propext, Quot.sound]` |
| 22–26 | `SessionAutomata.*` *(5 locked theorems)* | Mealy-machine `DAEMON_AUTH_ALPN` `CidCache` non-interference on digest mismatch and on `Deny`, warm-hydrated ↔ cold evaluation bisimulation, `DAEMON_WITNESS_ALPN` at-most-once receipt linearity (`receiptCount ≤ 1` + absorbing termination), and strict RTT monotonicity (`t0 ≤ t1 ∧ t1 - t0 ≤ maxRtt`) | 5 × `[propext]` |
| 27–30 | `KeyRotation.*` *(4 locked theorems)* | Device-level `(did, seq)` `KeyRotationLedger` unknown-DID rejection, same-`(did, seq)` conflicting-key equivocation quarantine, full retired-key `CidCache` eviction, and strict sequence monotonicity | **4 / 4 × `[]` *(zero axioms)*** |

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
| **10** | **1,176.5 µs** `[1,154.6, 1,201.9] µs` | `1,788.27` / `2,053.04` / **2,171.36 µs** *(`< 3.0 ms`)* | **1,172 B** | **1,288 B** | 3,105 B | 11,790 B *(v3 CSV)* |
| **20** | **1,967.8 µs** `[1,930.7, 2,012.3] µs` | `3,106.73` / `3,564.88` / `3,781.05 µs` | **2,072 B** | **2,188 B** | 5,515 B | 20,486 B *(v3 CSV)* |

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
- **PQ wire profile trade-off (`ClassicBle` vs. `PostQuantum`):** FIPS 204 ML-DSA-44 (`1,312 B` pk / `2,420 B` sig) and hybrid (`1,344 B` pk / `2,484 B` sig) signatures cannot fit inside `640 B` BLE 5.4 DLE cells; therefore `v0.0.7` keeps `WireProfile::ClassicBle` (`640/1,280/2,048 B`) as the default for constrained links while supporting always-on `X25519MLKEM768` transport KEM, cold-path PQ root rotation (`Ed25519 -> HybridEd25519MlDsa44`), opt-in `WireProfile::PostQuantum` (`8,192/16,384/32,768 B`), and `0x06 CidAnnounce` + bounded `DAEMON_ARTIFACT_ALPN` fetch for oversized PQ gossip artifacts.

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

See **[`RESULTS.md`](RESULTS.md)** for the complete 40-row fault matrix, 35-row root-recovery sweep (incl. losing rows), Lean 256-bit & golfing details, excess-RTT and correlated-multipath tables, stratified `p_far` quorum table, NLOS attenuation table, dense vs. sparse revocation Pareto slices, incident breakdown, and academic calibration references.

---

## Repository Layout

```text
daemon-mesh-verify/
├── LICENSE                          # CC0 1.0 Universal (CC0-1.0)
├── README.md                        # Project overview, verification summary, and quickstart
├── RESULTS.md                       # Full 10-seed benchmark report, v0.0.7 PQ closure, PHY framing & 5 SVG charts
├── .github/workflows/ci.yml         # 3-OS CI matrix (Ubuntu, macOS, Windows) + cvc5 1.3.1 + Miri (16-seed + pq-mldsa) + Kani (13/13)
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
│   │   ├── EnvelopeSpec.lean        # 5 locked 2-safety header projection, zero-pad & epoch-AAD theorems
│   │   ├── SessionAutomata.lean     # 5 locked DAEMON_AUTH_ALPN hydration & DAEMON_WITNESS_ALPN linearity theorems
│   │   ├── KeyRotation.lean         # 4 locked zero-axiom [] device key-rotation & cache-eviction theorems (256-bit hash)
│   │   ├── ExportVectors.lean       # Deterministic 632-vector golden JSON generator (schemaVersion 4.0.0, 64-char hex)
│   │   └── ExportProtocolVectors.lean # Deterministic 28-vector protocol JSON generator (schemaVersion 1.0.0)
│   └── scripts/audit_axioms.lean    # Automated 30-theorem signature lock & constructive axiom verifier
├── crates/
│   ├── Cargo.toml                   # Rust 2024 workspace (cedar-policy 4.15.0, symcc 0.9.1, iroh 1.7.0, fips204 0.5.2)
│   ├── clippy.toml                  # Workspace-wide HashMap/HashSet ban for deterministic order
│   ├── mesh-codec/                  # Zero-dep canonical LEB128, ClassicBle 640B/1280B + PostQuantum 8192B/16384B, 6 gossip deltas + 13 Kani proofs
│   ├── sim-core/                    # 1:1 Lean mirror, 256-bit Hash, Ed25519/opt-in ML-DSA-44 (sig_alg.rs), BLAKE3, RootRecovery, Compact/DAG-CBOR
│   ├── sim-policy/                  # Frozen raw-numeric 19-rule Cedar 4.15 evaluator, 10,752-case truth table, symcc/cvc5 (Low/Med/High)
│   ├── sim-channel/                 # Virtual-clock heap, 3D mobility, root-manifest gossip, correlated ranging
│   ├── sim-eval/                    # 5 stacks, 8 fault scenarios, 7-regime root sweep, Criterion (incl. 8192B PQ cell), 5 pure-Rust SVGs
│   └── mesh-iroh/                   # Offline Iroh 1.7 X25519MLKEM768, TLS EKM binding (pq_transport.rs), PQ root rotation, 256B gossip + CidAnnounce
├── policies/
│   ├── daemon.cedarschema           # Frozen Cedar 4.15 typed entity & raw numeric + root-epoch evidence schema
│   └── daemon.cedar                 # Frozen 19 explicit permit/forbid rules enforcing numeric, presence & root-epoch bounds
├── vectors/
│   ├── vector_schema.json           # JSON contract shared by Lean and Rust (schemaVersion 4.0.0, Hash256Hex)
│   ├── lean_golden_vectors.json     # 632 deterministic Lean-exported full-256-bit golden vectors
│   ├── v006_protocol_schema.json    # JSON contract for v0.0.6 envelope & session-automata vectors
│   └── v006_protocol_vectors.json   # 28 deterministic Lean-exported protocol vectors (schemaVersion 1.0.0)
├── results/                         # 10-seed CSV telemetry (6 CSVs), JSONL traces, and 5 deterministic SVGs
└── scripts/
    ├── ci_gate.ps1                  # Native Windows PowerShell 5.1 verification gate (Gates 0-9 + 4c)
    └── ci_gate.sh                   # POSIX / Ubuntu / macOS verification gate (Gates 0-9 + 4c)
```

---

## Quickstart & Reproducibility

### Prerequisites
- **Lean 4:** [`elan`](https://github.com/leanprover/elan) (automatically selects `leanprover/lean4:v4.36.0` from [`lean/lean-toolchain`](lean/lean-toolchain)).
- **Rust:** Stable toolchain with `rustfmt` and `clippy` (Rust `edition = "2024"`).
- **Optional (Gate 4b):** Rust `nightly` with `miri` and `rust-src` components.
- **Optional (Gate 4c):** [`kani-verifier`](https://github.com/model-checking/kani) (`cargo install --locked kani-verifier && cargo kani setup`) for CBMC bit-vector proofs over `crates/mesh-codec`.
- **Optional (Gate 5b):** [`cvc5 1.3.1`](https://github.com/cvc5/cvc5/releases/tag/cvc5-1.3.1) on `PATH` (or via `$CVC5`) for live SMT verification via `cedar-policy-symcc`.

### 1. Run the Full Verification Suite (Gates 0–9 + 4c)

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

Both scripts execute identical Gates 0–9 + 4c: verified-core immutability check against working tree & `v0.0.7` tag (`Gate 0`), Lean 4 zero-warning build (`Gate 1`), forbidden-token scan and 30-theorem `audit_axioms.lean` (`Gate 2`), deterministic 632-vector `schemaVersion: "4.0.0"` + 28-vector `schemaVersion: "1.0.0"` export parity (`Gate 3`), `#![forbid(unsafe_code)]` on all 6 crates + `clippy.toml` (`HashMap`/`HashSet` ban) + `fmt` + `clippy -D warnings` (both default and `--features sim-core/pq-mldsa,mesh-iroh/pq-mldsa`) + workspace tests + `sim-core --features pq-mldsa` + proptest + 10,752-case truth-table tests (`Gate 4a`), auto-detected Miri strict isolation with `-Zmiri-many-seeds=0..16` across `sim-core`, `sim-channel`, and `mesh-codec` plus single-seed `-Zmiri-seed=0` ML-DSA-44 verification (`Gate 4b`), auto-detected Kani CBMC bit-vector verification (`13/13` harnesses) on `mesh-codec` (`Gate 4c`), 632/632 golden + 28/28 protocol + 18-flow real Ed25519/BLAKE3 differential tests (`Gate 5a`), `cedar-policy-symcc` compilation & auto-detected `cvc5` SMT proofs across `InvokeLow`, `InvokeMedium`, and `InvokeHigh` (`Gate 5b`), dual-run byte-identical replay across all 12 CSV/JSONL/SVG artifacts (`Gate 6`), Criterion smoke benches incl. `640 B`/`1,280 B` ClassicBle & `8,192 B` PostQuantum padded cell assertions (`Gate 7`), cross-platform CI parity & scope-hygiene checks (`Gate 8`), and live offline Iroh 1.7 + encrypted epoch-AAD `iroh-gossip` + LAN mDNS transport verification across both default and `--features pq-mldsa` (`Gate 9`).

---

## Live Offline-First PQ-Ready Transport Shell (`crates/mesh-iroh`)

`crates/mesh-iroh` wraps the verified `sim-core` kernel, Kani-verified `mesh-codec` wire framing & session automata, and frozen 19-rule raw-numeric `sim-policy` Cedar 4.15 engine in a live, `#![forbid(unsafe_code)]`, strictly offline-first **Iroh 1.7** + **`iroh-gossip 0.101`** + **LAN mDNS (`iroh-mdns-address-lookup 0.6.1`)** QUIC transport shell:

- **Always-on `X25519MLKEM768` PQ transport KEM & zero-downgrade enforcement (`pq_transport.rs`, `transport.rs`):** `negotiated_kx_group` and `is_pq_kem_negotiated` inspect live TLS 1.3 handshake data (`NamedGroup::X25519MLKEM768`); `pq_only_crypto_provider()` restricts `*ring*` `rustls` exclusively to `X25519MLKEM768` so classical-only peers (`classical_only_crypto_provider()`) fail closed at both TLS handshake and handler accept layers (`DaemonAuthHandler`, `WitnessHandler`, `ArtifactFetchHandler`).
- **RFC 5705 / RFC 8446 TLS 1.3 EKM session binding (`pq_transport.rs`, `handler.rs`, `wire.rs`):** `export_session_binding_token` exports 32-byte connection-unique keying material (`EXPORTER-daemon-mesh-binding-v1` + negotiated ALPN), signed via `sign_tls_exporter_binding` (`TAG_EXPORTER_BINDING_PROOF = 0x06`, `SessionBinding::TlsExporter`) and enforced fail-closed by `TlsExporterSessionBindingVerifier`, decoupling crypto-agile L7 presenter identities (`Ed25519`, `MlDsa44`, `HybridEd25519MlDsa44`) from Iroh's Ed25519 `EndpointId`.
- **Owner-root enrollment, cold-path PQ rotation & recovery ledger (`enrollment.rs`, `root_recovery.rs`):** Every `DaemonNode` bootstraps from a cryptographically verified `VerifiedTrustManifest` carrying monotonic `root_epoch`, mandatory non-zero BLAKE3 `successor_commitment` (`compute_successor_commitment_agile`), signed `GuardianEnrollment` (`Human` | `Device`), `guardian_threshold`, `recovery_delay_epochs` (default `72`), and `veto_cooldown_epochs` (default `24`). `RootTrustLedger` tracks `active_root_alg` and `historical_root_pks`, verifies cold-path `Ed25519 -> HybridEd25519MlDsa44` successor transitions via `verify_successor_commitment_agile` (preserving `640 B` classic BLE warm-cell continuity), enforces mixed `Human`+`Device` `GuardianRecoveryProposal`, active-root `apply_recovery_veto` + `RootFaultEvidence`, same-epoch equivocation freeze (`Deny(RootEquivocation)`), rollback rejection (`Deny(RootEpochRollback)`), and split-brain partition healing (`heal_partition_with_transitions`).
- **Zero cloud relays & zero cloud DNS/Pkarr:** Every endpoint binds via `Endpoint::builder(presets::Minimal)` + `RelayMode::Disabled` + `AddrFilter::ip_only()`, with a clean `TransportAdapterHook` for future short-range link adapters (BLE 5.4 DLE / Wi-Fi Aware) using exclusively permissive dependencies.
- **Uniform length-class padded binary framing (`DAEMON_AUTH_ALPN = b"/sneed-daemon/auth-cbor/1"`) & runtime `PqEnforcementPolicy`:**
  - Default `WireProfile::ClassicBle` (`MAX_FRAME_BYTES = 2,048`) pads every frame with strict zero-padding into fixed equivalence classes so warm `Tier::Low` and `Tier::High` frames are byte-length indistinguishable over QUIC:
    - **`CELL_WARM_BYTES = 640 B`** for all warm `0x01` (`CompactCborBundle` without presence `458 B` unpadded or with signed `UserPresenceAttestation` `574 B` unpadded), `0x03` (`NeedCidResponse`), `0x04` (`PolicyReceiptFrame`), and `0x05` (`HydrateBlobs`, `214 B` unpadded)
    - **`CELL_COLD_BYTES = 1,280 B`** for `0x02` Cold self-contained `CapabilityBundle` (`1,183 B` unpadded)
    - **`CELL_MAX_BYTES = 2,048 B`** overflow cell; non-zero trailing padding or non-minimal cell inflation fails closed before decode
  - Opt-in **`WireProfile::PostQuantum`** (`CELL_PQ_WARM_BYTES = 8,192 B` for `PqWarmBundle` carrying `pq_signature` fields, `CELL_PQ_COLD_BYTES = 16,384 B`, `CELL_PQ_MAX_BYTES = 32,768 B`) paired with runtime `PqEnforcementPolicy` (`require_pq_kem`, `require_pq_root`, `min_sig_alg_for_tier`) keeps `policies/daemon.cedar` completely frozen (`5/5` `cvc5` SymCC proofs intact).
- **Zero-poisoning `CidCache` (`BTreeMap`, `MAX_CACHE_ENTRIES = 256`) + `AuthSessionMachine`:** Incoming hydration blobs must match `blake3::hash(raw_blob) == requested_cid` prior to CBOR decode, are committed strictly after `sim-core` verification AND Cedar `Permit` (mirroring `SessionAutomata.lean` non-interference & bisimulation), and are automatically evicted when any referenced agile key or root rotates.
- **2-step timed nonce-echo QUIC witness protocol (`DAEMON_WITNESS_ALPN = b"/sneed-daemon/witness-cbor/1"`) + `WitnessSessionMachine`:** Every witness enforces `SessionBinding` (`403` close on mismatch) and `require_pq_kem`, steps through the linear `WitnessSessionMachine` (`Idle → ChallengeVerified → EchoIssued → Terminated`, at-most-once receipt per session), runs a fresh 16-byte timed nonce-echo handshake (`0x10 WitnessChallenge` → `0x12 WitnessEchoChallenge` → `0x13 WitnessEchoResponse`) rejecting `rtt_ns > max_bound_rtt_ns` with `WitnessError::BoundTimeout`, queries `RangingSensor::measure_distance_cm`, and returns an Ed25519-signed `SignedWitnessReceipt` (`0x11`).
- **Metadata-minimized 256 B epoch-AAD encrypted CRDT gossip (`gossip.rs`) + `0x06 CidAnnounce` & `DAEMON_ARTIFACT_ALPN`:** Every `GossipDelta` (`RevocationNotice`, `FaultEvidenceNotice`, `KeyRotation`, `RootFaultEvidenceNotice`, `RecoveryVetoNotice`, and `0x06 CidAnnounce`) is sealed into the frozen exact **256 B** `BlindedGossipEnvelope` (`1 B version + 24 B nonce + 215 B padded ciphertext + 16 B keyed BLAKE3-MAC`) binding `sealed_root_epoch.to_le_bytes()` as 8-byte AAD inside `compute_mac` across **all 6** delta variants with zero extra wire bytes. Oversized PQ-signed artifacts (e.g., `2,741 B` ML-DSA-44 revocations) announce a compact `<= 50 B` `0x06 CidAnnounce` inside the `256 B` envelope and fetch over `DAEMON_ARTIFACT_ALPN = b"daemon-mesh/artifact/1"` (`MAX_ARTIFACT_BYTES = 32_768`), verifying `blake3_cid(DOMAIN_ARTIFACT_BLOB, raw) == cid` and agile signatures prior to `NodeState` merge. Constant-time MAC verification rejects wrong-key, wrong-epoch, or tampered envelopes BEFORE acquiring any lock, and `GossipKeyRing` caps pre-rotation overlap at `MAX_GOSSIP_OVERLAP_KEYS = 1`.

```bash
cd crates
# Default offline transport suite (44 tests: 21 unit + 22 loopback_e2e incl. always-on X25519MLKEM768 + 1 lan_mdns)
cargo test -p mesh-iroh -- --nocapture

# Post-quantum ML-DSA-44 / hybrid transport suite (48 tests: 21 unit + 26 loopback_e2e + 1 lan_mdns)
# Covers TLS-exporter ML-DSA-44 L7 binding, cold-path Ed25519->Hybrid root rotation with 640 B classic BLE continuity,
# opt-in 8,192 B PQ warm length equivalence + PqEnforcementPolicy, and 256 B 0x06 CidAnnounce + DAEMON_ARTIFACT_ALPN fetch
cargo test -p mesh-iroh --features pq-mldsa -- --nocapture

# Live LAN mDNS zero-IP discovery test (passes ONLY 32-byte EndpointId; set SIM_REQUIRE_MDNS=1 on LAN hosts)
SIM_REQUIRE_MDNS=1 cargo test -p mesh-iroh --test lan_mdns -- --nocapture
```

### 2. Miri Strict-Isolation + Multi-Seed Determinism Check (Gate 4b)

```bash
cd crates
rustup toolchain install nightly --component miri,rust-src
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p sim-core --lib
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p sim-channel --lib
MIRIFLAGS="-Zmiri-many-seeds=0..16" cargo +nightly miri test -p mesh-codec --lib -- --skip prop_
MIRIFLAGS="-Zmiri-seed=0" cargo +nightly miri test -p sim-core --features pq-mldsa --lib -- miri_fast_pq_mldsa_
```

### 3. Kani CBMC Bit-Vector Verification (Gate 4c)

```bash
cd crates
cargo install --locked kani-verifier
cargo kani setup
cargo kani -p mesh-codec --output-format terse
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

# Fast single-seed deterministic replay with all 5 SVG charts
cargo run --release -p sim-eval -- --seed 42 --plots --out ../results

# 10-seed statistical sweep (seeds 42..52, mean ± 95% CI) with all 6 CSVs & 5 SVG charts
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

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) triggers on `push` and `pull_request` to `main` and `master` (as well as `workflow_dispatch`), running:
1. **`verify-matrix` (`ubuntu-latest`, `macos-latest`, `windows-latest`):** Installs `leanprover/lean4:v4.36.0`, Rust stable, and `cvc5` (`cvc5 1.3.1` static releases on Ubuntu and Windows + Homebrew `cvc5` on macOS, exporting `CVC5` into `$GITHUB_ENV`), then executes `scripts/ci_gate.sh` or `scripts/ci_gate.ps1` (including both default and `--features pq-mldsa` clippy & test matrices).
2. **`miri-strict-isolation` (`ubuntu-latest`):** Installs Rust `nightly` with `miri` and `rust-src`, verifies `sim-core --lib`, `sim-channel --lib`, and `mesh-codec --lib -- --skip prop_` under strict isolation with `MIRIFLAGS="-Zmiri-many-seeds=0..16"`, and verifies real FIPS 204 ML-DSA-44 + Ed25519 hybrid sign/verify under single-seed `MIRIFLAGS="-Zmiri-seed=0" cargo +nightly miri test -p sim-core --features pq-mldsa --lib -- miri_fast_pq_mldsa_`.
3. **`kani-codec-verify` (`ubuntu-latest`):** Installs `kani-verifier` (`CBMC`) and exhaustively verifies all **13** `mesh-codec` canonical codec, `WireProfile::PostQuantum`, `0x06 CidAnnounce`, and session-automata bit-vector harnesses via `cargo kani -p mesh-codec --output-format terse`.

---

## Scope Discipline

All specifications, proofs, simulator models, policies, transport tests, and telemetry strictly use distributed-systems, formal-verification, and stochastic-channel-reliability abstractions (`ByzantineFault`, `Equivocation`, `StochasticChannelError`, `RevocationConvergence`, `PartitionSchedule`, `CausalAnchoring`, `TransitDelayAndCorrelation`, `RootCompromiseRecovery`). No hardware radio drivers or external relay infrastructure are included.

---

## License

Dedicated to the public domain under **CC0 1.0 Universal (`CC0-1.0`)** (see [`LICENSE`](LICENSE) and [`crates/Cargo.toml`](crates/Cargo.toml)).
