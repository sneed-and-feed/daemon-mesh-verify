//! Affine session leases, monotonic information-flow sensitivity lattice, and
//! crash-safe causal hash-chained receipt journal (`DMR1`) for `mesh-guard`.
//!
//! Enforces Reference Monitor Invariants I4, I6, and optional I7:
//! - **I7 (Behavioral Continuity, Morse Spend-Impulse & Dyadic Banach Gates, optional):**
//!   * When configured on [`SessionBudgetPolicy`], [`CyclicThrashDetector`] quarantines
//!     zero-sink periodic loops (`k in 1..=4`), [`IntegerMorseSpendGate`] defers
//!     unconfirmed spend impulses via 3-point discrete Morse evaluation, and
//!     [`DyadicBanachGuard`] adds multi-scale spend staircase deferral and quasi-periodic
//!     zero-sink quarantine with zero `DMR1` wire drift when disabled.
//! - **I4 (Affine Session Leases & Monotonic Information-Flow Confinement):**
//!   * Pre-commit atomic reservation before any upstream I/O: checks at-most-once
//!     nonce replay (bounded FIFO `BTreeSet` ring), total call budget, per-tool
//!     call budget, open-world egress budget, checked-addition non-negative
//!     cumulative spend budget, and monotonic sensitivity confinement
//!     (`Public < Sensitive`).
//!   * Once the session sensitivity label transitions to `Sensitive`, any
//!     `open_world == true` invocation is denied unless explicitly declassified
//!     by policy (`declassified_by_policy == true`). The sensitivity label is
//!     monotonically joined and can never downgrade back to `Public`.
//!   * Optional atomic durable persistence (`<state>.tmp -> sync_all -> rename`)
//!     sealed with a domain-separated BLAKE3 digest ensures restarts cannot
//!     launder consumed nonces, budgets, or sensitivity labels.
//! - **I6 (Causal Hash-Chained Receipt Journal):**
//!   * Append-only crash-safe `DMR1` binary journal mirroring `mesh-iroh/src/store.rs`
//!     framing (`b"DMR1"` header + `[len: u32 BE][dag_cbor][chain_hash: 32 B]` frames,
//!     flushed via `sync_data()` on every append).
//!   * Every frame chains `blake3_cid(DOMAIN_GUARD_CAUSAL_CHAIN, prev_hash || seq_be || cbor)`.
//!   * Cleanly truncates incomplete torn tails on crash recovery while failing
//!     closed (`GuardError::Protocol`) on any committed-frame bit flip, sequence
//!     discontinuity, or header corruption.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sim_core::cbor::cbor_bytes32;
use sim_core::{
    Cid, DecisionKind, DenyReason, blake3_cid, ct_eq_bytes, from_dag_cbor, to_dag_cbor,
};
use thiserror::Error;

use crate::GuardError;
use crate::continuity_guard::{
    ContinuityVerdict, CyclicThrashDetector, DOMAIN_CONTINUITY_DEFAULT_ARGS, DyadicBanachConfig,
    DyadicBanachGuard, DyadicBanachVerdict, IntegerMorseSpendGate, InvocationFingerprint,
    MorseSpendGateConfig, MorseSpendVerdict, tool_name_cid,
};

/// Domain separation prefix for causal receipt journal BLAKE3 chain hashes.
pub const DOMAIN_GUARD_CAUSAL_CHAIN: &[u8] = b"daemon-mesh/v1/guard-causal-chain";

/// Domain separation prefix for deterministic BLAKE3 payload digests over canonical JSON.
pub const DOMAIN_GUARD_PAYLOAD_DIGEST: &[u8] = b"daemon-mesh/v1/guard-payload-digest";

/// Domain separation prefix for integrity-sealing durable session lease state files.
pub const DOMAIN_GUARD_LEASE_STATE: &[u8] = b"daemon-mesh/v1/guard-lease-state";

/// 4-byte magic prefix identifying a `mesh-guard` causal receipt journal file (`DMR1`).
///
/// Interpreted as big-endian `u32`, `0x444D5231` strictly exceeds [`MAX_RECEIPT_FRAME_BYTES`],
/// guaranteeing zero ambiguity against `[len: u32 BE]` frames.
pub const RECEIPT_JOURNAL_MAGIC: &[u8; 4] = b"DMR1";

/// Strict upper bound (1 MiB) on any single serialized receipt journal frame.
pub const MAX_RECEIPT_FRAME_BYTES: usize = 1_048_576;

/// Default maximum total invocations permitted within a single session.
pub const DEFAULT_MAX_TOTAL_CALLS: u64 = 1_000;

/// Default maximum `open_world` egress invocations permitted within a single session.
pub const DEFAULT_MAX_OPEN_WORLD_CALLS: u64 = 250;

/// Default bounded capacity of the at-most-once nonce replay ring.
pub const DEFAULT_MAX_TRACKED_NONCES: usize = 16_384;

/// Maximum JSON nesting depth accepted by [`canonical_json_cid`] to bound recursion.
pub const MAX_CANONICAL_JSON_DEPTH: usize = 128;

// ---------------------------------------------------------------------------
// 1. Sensitivity Lattice & Session Budget Policy
// ---------------------------------------------------------------------------

/// Two-point monotonic information-flow sensitivity lattice (`Public < Sensitive`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SensitivityLabel {
    #[default]
    Public,
    Sensitive,
}

impl SensitivityLabel {
    /// Monotonic lattice least upper bound (`join`).
    ///
    /// Once either operand is [`Self::Sensitive`], the result is permanently
    /// [`Self::Sensitive`] and can never downgrade to [`Self::Public`].
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Public, Self::Public) => Self::Public,
            _ => Self::Sensitive,
        }
    }

    /// Return `true` iff this label is [`Self::Sensitive`].
    #[must_use]
    pub const fn is_sensitive(self) -> bool {
        matches!(self, Self::Sensitive)
    }

    /// Canonical lowercase label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Sensitive => "sensitive",
        }
    }
}

impl fmt::Display for SensitivityLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const fn default_max_total_calls() -> u64 {
    DEFAULT_MAX_TOTAL_CALLS
}

const fn default_max_cumulative_spend_cents() -> i64 {
    i64::MAX
}

const fn default_max_open_world_calls() -> u64 {
    DEFAULT_MAX_OPEN_WORLD_CALLS
}

const fn default_enforce_taint_egress_confinement() -> bool {
    true
}

const fn default_max_tracked_nonces() -> usize {
    DEFAULT_MAX_TRACKED_NONCES
}

/// Declarative per-session budget and information-flow confinement policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionBudgetPolicy {
    /// Hard cap on total tool invocations in the session.
    #[serde(default = "default_max_total_calls")]
    pub max_total_calls: u64,
    /// Optional per-tool invocation caps keyed by tool name.
    #[serde(default)]
    pub max_calls_per_tool: BTreeMap<String, u64>,
    /// Hard cap on cumulative non-negative spend (in cents) across the session.
    #[serde(default = "default_max_cumulative_spend_cents")]
    pub max_cumulative_spend_cents: i64,
    /// Hard cap on invocations whose tool descriptor marks `open_world == true`.
    #[serde(default = "default_max_open_world_calls")]
    pub max_open_world_calls: u64,
    /// When `true`, transitioning the session to [`SensitivityLabel::Sensitive`]
    /// blocks all subsequent `open_world == true` invocations unless explicitly
    /// declassified by policy.
    #[serde(default = "default_enforce_taint_egress_confinement")]
    pub enforce_taint_egress_confinement: bool,
    /// Tool names whose outputs unconditionally elevate the session label to
    /// [`SensitivityLabel::Sensitive`].
    #[serde(default)]
    pub sensitive_tool_names: BTreeSet<String>,
    /// When `true`, any local read-only tool (`read_only && !open_world`)
    /// elevates the session sensitivity label to [`SensitivityLabel::Sensitive`].
    #[serde(default)]
    pub elevate_on_local_read_only: bool,
    /// Maximum number of consumed at-most-once nonces retained in the bounded ring.
    #[serde(default = "default_max_tracked_nonces")]
    pub max_tracked_nonces: usize,
    /// Optional Invariant I7 cyclic thrash repeat threshold (`None` preserves backward
    /// compatibility; `Some(2)` quarantines after 2 consecutive zero-sink repeats of
    /// any period `k in 1..=4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cyclic_thrash_repeats: Option<u8>,
    /// Optional Invariant I7 pure-integer 3-point discrete Morse spend-spike deferral gate
    /// (`None` disables spend-impulse deferral for backward compatibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub morse_spend_gate: Option<MorseSpendGateConfig>,
    /// Optional Invariant I7 multi-scale chiral dyadic Besov Banach guard
    /// (`None` disables the dyadic Banach guard for backward compatibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dyadic_banach_gate: Option<DyadicBanachConfig>,
}

impl Default for SessionBudgetPolicy {
    fn default() -> Self {
        Self {
            max_total_calls: DEFAULT_MAX_TOTAL_CALLS,
            max_calls_per_tool: BTreeMap::new(),
            max_cumulative_spend_cents: i64::MAX,
            max_open_world_calls: DEFAULT_MAX_OPEN_WORLD_CALLS,
            enforce_taint_egress_confinement: true,
            sensitive_tool_names: BTreeSet::new(),
            elevate_on_local_read_only: false,
            max_tracked_nonces: DEFAULT_MAX_TRACKED_NONCES,
            max_cyclic_thrash_repeats: None,
            morse_spend_gate: None,
            dyadic_banach_gate: None,
        }
    }
}

impl SessionBudgetPolicy {
    /// Compute the effective output [`SensitivityLabel`] produced by completing an
    /// invocation of `tool_name` with the given tool annotations and optional
    /// explicit sensitivity classification.
    #[must_use]
    pub fn classify_output_sensitivity(
        &self,
        tool_name: &str,
        read_only: bool,
        open_world: bool,
        explicit_classification: Option<SensitivityLabel>,
    ) -> SensitivityLabel {
        let mut label = explicit_classification.unwrap_or(SensitivityLabel::Public);
        if self.sensitive_tool_names.contains(tool_name) {
            label = label.join(SensitivityLabel::Sensitive);
        }
        if self.elevate_on_local_read_only && read_only && !open_world {
            label = label.join(SensitivityLabel::Sensitive);
        }
        label
    }
}

// ---------------------------------------------------------------------------
// 2. Affine Session Lease Ledger
// ---------------------------------------------------------------------------

/// Pre-execution reservation request evaluated atomically by [`SessionLeaseLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseRequest {
    pub server_id: String,
    pub tool_name: String,
    #[serde(default)]
    pub spend_cents: i64,
    #[serde(default = "default_open_world_true")]
    pub open_world: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub declassified_by_policy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_nonce: Option<Cid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_sensitivity: Option<SensitivityLabel>,
    /// Optional canonical arguments digest used by Invariant I7 (`CyclicThrashDetector`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_cid: Option<Cid>,
    /// Optional causal state-progress digest used by Invariant I7 (`CyclicThrashDetector`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_progress_digest: Option<Cid>,
}

const fn default_open_world_true() -> bool {
    true
}

impl Default for LeaseRequest {
    fn default() -> Self {
        Self {
            server_id: String::new(),
            tool_name: String::new(),
            spend_cents: 0,
            open_world: true,
            read_only: false,
            declassified_by_policy: false,
            lease_nonce: None,
            explicit_sensitivity: None,
            args_cid: None,
            state_progress_digest: None,
        }
    }
}

/// Deterministic denial reason returned when [`SessionLeaseLedger::reserve`] rejects a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Error)]
pub enum LeaseDenialReason {
    #[error("replay detected: lease nonce has already been consumed")]
    ReplayNonce,
    #[error("session total call cap exceeded")]
    MaxTotalCallsExceeded,
    #[error("per-tool call cap exceeded")]
    MaxToolCallsExceeded,
    #[error("session open-world egress call cap exceeded")]
    MaxOpenWorldCallsExceeded,
    #[error("session cumulative spend cap exceeded or invalid spend amount")]
    MaxSpendExceeded,
    #[error("information-flow confinement: open-world egress blocked for sensitive session")]
    SensitiveEgressBlocked,
    #[error(
        "invariant I7 cyclic thrash quarantined (period_k={period_k}, cycle_count={cycle_count})"
    )]
    CyclicThrashQuarantined { period_k: u8, cycle_count: u8 },
    #[error(
        "invariant I7 Morse spend impulse deferred pending confirmation (proposed={proposed_spend_cents}, baseline={baseline_spend_cents})"
    )]
    MorseSpendImpulseDeferred {
        proposed_spend_cents: i64,
        baseline_spend_cents: i64,
    },
    #[error(
        "invariant I7 Banach spend impulse deferred (besov_peak={besov_peak}, cap={spend_banach_cap})"
    )]
    BanachSpendImpulseDeferred {
        besov_peak: u64,
        spend_banach_cap: u64,
    },
    #[error(
        "invariant I7 Banach quasi-periodic thrash quarantined (heterochiral_enstrophy={heterochiral_enstrophy}, collar={thrash_collar})"
    )]
    BanachQuasiPeriodicQuarantined {
        heterochiral_enstrophy: u64,
        thrash_collar: u64,
    },
    #[error("durable lease state persistence failed (fail-closed)")]
    PersistenceError,
    #[error("session lease ledger lock poisoned (fail-closed)")]
    LedgerLockPoisoned,
}

impl LeaseDenialReason {
    /// Map a lease denial onto the canonical `sim-core` [`DenyReason`].
    #[must_use]
    pub const fn to_deny_reason(self) -> DenyReason {
        DenyReason::PolicyForbid
    }

    /// Canonical machine-readable diagnostic tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReplayNonce => "replay-nonce",
            Self::MaxTotalCallsExceeded => "max-total-calls-exceeded",
            Self::MaxToolCallsExceeded => "max-tool-calls-exceeded",
            Self::MaxOpenWorldCallsExceeded => "max-open-world-calls-exceeded",
            Self::MaxSpendExceeded => "max-spend-exceeded",
            Self::SensitiveEgressBlocked => "sensitive-egress-blocked",
            Self::CyclicThrashQuarantined { .. } => "cyclic-thrash-quarantined",
            Self::MorseSpendImpulseDeferred { .. } => "morse-spend-impulse-deferred",
            Self::BanachSpendImpulseDeferred { .. } => "banach-spend-impulse-deferred",
            Self::BanachQuasiPeriodicQuarantined { .. } => "banach-quasi-periodic-quarantined",
            Self::PersistenceError => "lease-persistence-error",
            Self::LedgerLockPoisoned => "lease-ledger-lock-poisoned",
        }
    }
}

/// Point-in-time deterministic snapshot of session budgets and sensitivity state.
///
/// Projected into `AppPolicyContext` (`session_call_count`, `session_spend_cents`,
/// `session_tainted`) and embedded in every [`CausalReceiptRecord`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseSnapshot {
    pub total_calls: u64,
    pub tool_calls: BTreeMap<String, u64>,
    pub cumulative_spend_cents: i64,
    pub open_world_calls: u64,
    pub sensitivity_label: SensitivityLabel,
}

impl LeaseSnapshot {
    /// Project `total_calls` into `AppPolicyContext.session_call_count` (`i64`, saturating).
    #[must_use]
    pub fn session_call_count(&self) -> i64 {
        i64::try_from(self.total_calls).unwrap_or(i64::MAX)
    }

    /// Project `cumulative_spend_cents` into `AppPolicyContext.session_spend_cents`.
    #[must_use]
    pub const fn session_spend_cents(&self) -> i64 {
        self.cumulative_spend_cents
    }

    /// Project `sensitivity_label` into `AppPolicyContext.session_tainted`.
    #[must_use]
    pub const fn session_tainted(&self) -> bool {
        self.sensitivity_label.is_sensitive()
    }

    /// Return the cumulative invocation count recorded for `tool_name`.
    #[must_use]
    pub fn calls_for_tool(&self, tool_name: &str) -> u64 {
        self.tool_calls.get(tool_name).copied().unwrap_or(0)
    }
}

/// Affine (move-only, non-`Clone`, non-`Copy`) execution lease token proving that
/// pre-commit reservation succeeded before upstream I/O.
#[derive(Debug)]
pub struct ExecutionLease {
    lease_id: u64,
    server_id: String,
    tool_name: String,
    spend_cents: i64,
    open_world: bool,
    read_only: bool,
    lease_nonce: Option<Cid>,
    explicit_sensitivity: Option<SensitivityLabel>,
    snapshot: LeaseSnapshot,
}

impl ExecutionLease {
    /// Monotonic lease sequence identifier assigned on reservation.
    #[must_use]
    pub const fn lease_id(&self) -> u64 {
        self.lease_id
    }

    /// Target upstream server identifier bound to this lease.
    #[must_use]
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// Tool name bound to this lease.
    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Reserved spend in cents bound to this lease.
    #[must_use]
    pub const fn spend_cents(&self) -> i64 {
        self.spend_cents
    }

    /// Whether the reserved invocation targets an open-world egress tool.
    #[must_use]
    pub const fn open_world(&self) -> bool {
        self.open_world
    }

    /// Whether the reserved invocation targets a read-only tool.
    #[must_use]
    pub const fn read_only(&self) -> bool {
        self.read_only
    }

    /// Optional at-most-once nonce atomically consumed by this lease.
    #[must_use]
    pub const fn lease_nonce(&self) -> Option<Cid> {
        self.lease_nonce
    }

    /// Optional explicit sensitivity classification carried on the request.
    #[must_use]
    pub const fn explicit_sensitivity(&self) -> Option<SensitivityLabel> {
        self.explicit_sensitivity
    }

    /// Borrow the [`LeaseSnapshot`] captured immediately after atomic reservation.
    #[must_use]
    pub const fn snapshot(&self) -> &LeaseSnapshot {
        &self.snapshot
    }

    /// Consume this affine lease token and return its captured [`LeaseSnapshot`].
    #[must_use]
    pub fn into_snapshot(self) -> LeaseSnapshot {
        self.snapshot
    }
}

/// Serializable durable lease ledger state persisted alongside a causal receipt journal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedLeaseState {
    pub total_calls: u64,
    pub tool_calls: BTreeMap<String, u64>,
    pub cumulative_spend_cents: i64,
    pub open_world_calls: u64,
    pub sensitivity_label: SensitivityLabel,
    pub next_lease_id: u64,
    /// Consumed at-most-once nonces in deterministic FIFO insertion order.
    pub consumed_nonces: Vec<Cid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedLeaseStateEnvelope {
    state: PersistedLeaseState,
    state_cid: Cid,
}

#[derive(Debug, Default)]
struct LeaseLedgerState {
    total_calls: u64,
    tool_calls: BTreeMap<String, u64>,
    cumulative_spend_cents: i64,
    open_world_calls: u64,
    sensitivity_label: SensitivityLabel,
    next_lease_id: u64,
    consumed_nonces: BTreeSet<Cid>,
    nonce_ring: VecDeque<Cid>,
    continuity_detector: Option<CyclicThrashDetector>,
    morse_spend_gate: Option<IntegerMorseSpendGate>,
    dyadic_banach_guard: Option<DyadicBanachGuard>,
}

impl LeaseLedgerState {
    fn new_for_policy(policy: &SessionBudgetPolicy) -> Self {
        Self {
            continuity_detector: policy
                .max_cyclic_thrash_repeats
                .map(CyclicThrashDetector::new),
            morse_spend_gate: policy.morse_spend_gate.map(IntegerMorseSpendGate::new),
            dyadic_banach_guard: policy.dyadic_banach_gate.map(DyadicBanachGuard::new),
            ..Self::default()
        }
    }

    fn snapshot(&self) -> LeaseSnapshot {
        LeaseSnapshot {
            total_calls: self.total_calls,
            tool_calls: self.tool_calls.clone(),
            cumulative_spend_cents: self.cumulative_spend_cents,
            open_world_calls: self.open_world_calls,
            sensitivity_label: self.sensitivity_label,
        }
    }

    fn to_persisted(&self) -> PersistedLeaseState {
        PersistedLeaseState {
            total_calls: self.total_calls,
            tool_calls: self.tool_calls.clone(),
            cumulative_spend_cents: self.cumulative_spend_cents,
            open_world_calls: self.open_world_calls,
            sensitivity_label: self.sensitivity_label,
            next_lease_id: self.next_lease_id,
            consumed_nonces: self.nonce_ring.iter().copied().collect(),
        }
    }

    fn from_persisted(
        persisted: PersistedLeaseState,
        policy: &SessionBudgetPolicy,
    ) -> Result<Self, GuardError> {
        if persisted.cumulative_spend_cents < 0 {
            return Err(GuardError::Protocol(
                "persisted lease state contains negative cumulative_spend_cents".to_owned(),
            ));
        }
        let mut consumed_nonces = BTreeSet::new();
        let mut nonce_ring = VecDeque::with_capacity(persisted.consumed_nonces.len());
        for nonce in persisted.consumed_nonces {
            if !consumed_nonces.insert(nonce) {
                return Err(GuardError::Protocol(
                    "persisted lease state contains duplicate consumed nonce".to_owned(),
                ));
            }
            nonce_ring.push_back(nonce);
        }
        Ok(Self {
            total_calls: persisted.total_calls,
            tool_calls: persisted.tool_calls,
            cumulative_spend_cents: persisted.cumulative_spend_cents,
            open_world_calls: persisted.open_world_calls,
            sensitivity_label: persisted.sensitivity_label,
            next_lease_id: persisted.next_lease_id,
            consumed_nonces,
            nonce_ring,
            continuity_detector: policy
                .max_cyclic_thrash_repeats
                .map(CyclicThrashDetector::new),
            morse_spend_gate: policy.morse_spend_gate.map(IntegerMorseSpendGate::new),
            dyadic_banach_guard: policy.dyadic_banach_gate.map(DyadicBanachGuard::new),
        })
    }
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn persist_lease_state_atomic(
    state_path: &Path,
    state: &PersistedLeaseState,
) -> Result<(), GuardError> {
    let state_cbor = to_dag_cbor(state)?;
    let state_cid = blake3_cid(DOMAIN_GUARD_LEASE_STATE, &state_cbor);
    let envelope = SealedLeaseStateEnvelope {
        state: state.clone(),
        state_cid,
    };
    let raw = to_dag_cbor(&envelope)?;

    let tmp_path = tmp_sibling_path(state_path);
    {
        let mut tmp = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        tmp.write_all(&raw)?;
        tmp.sync_all()?;
    }
    fs::rename(&tmp_path, state_path)?;
    if let Some(parent) = state_path.parent()
        && !parent.as_os_str().is_empty()
    {
        sync_dir_best_effort(parent);
    }
    Ok(())
}

fn load_lease_state_verified(state_path: &Path) -> Result<PersistedLeaseState, GuardError> {
    let raw = fs::read(state_path)?;
    let envelope: SealedLeaseStateEnvelope = from_dag_cbor(&raw)?;
    let state_cbor = to_dag_cbor(&envelope.state)?;
    let computed_cid = blake3_cid(DOMAIN_GUARD_LEASE_STATE, &state_cbor);
    if !ct_eq_bytes(computed_cid.as_bytes(), envelope.state_cid.as_bytes()) {
        return Err(GuardError::Protocol(
            "persisted lease state BLAKE3 integrity digest mismatch".to_owned(),
        ));
    }
    Ok(envelope.state)
}

fn tmp_sibling_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".tmp");
    PathBuf::from(os)
}

/// Thread-safe affine session lease ledger enforcing pre-commit budgets,
/// at-most-once nonce replay rejection, monotonic information-flow confinement,
/// and optional Invariant I7 behavioral continuity & Morse spend deferral.
#[derive(Debug)]
pub struct SessionLeaseLedger {
    policy: SessionBudgetPolicy,
    state: Mutex<LeaseLedgerState>,
    state_path: Option<PathBuf>,
}

impl SessionLeaseLedger {
    /// Construct a fresh in-memory [`SessionLeaseLedger`] governed by `policy`.
    #[must_use]
    pub fn new(policy: SessionBudgetPolicy) -> Self {
        let state = LeaseLedgerState::new_for_policy(&policy);
        Self {
            policy,
            state: Mutex::new(state),
            state_path: None,
        }
    }

    /// Construct a [`SessionLeaseLedger`] initialized from a previously exported
    /// [`PersistedLeaseState`] (in-memory only).
    pub fn from_persisted_state(
        policy: SessionBudgetPolicy,
        persisted: PersistedLeaseState,
    ) -> Result<Self, GuardError> {
        let state = LeaseLedgerState::from_persisted(persisted, &policy)?;
        Ok(Self {
            policy,
            state: Mutex::new(state),
            state_path: None,
        })
    }

    /// Open or initialize a crash-safe durable [`SessionLeaseLedger`] backed by
    /// `state_path`.
    ///
    /// If `state_path` already exists, verifies its BLAKE3 integrity digest and
    /// restores all consumed nonces, budgets, and monotonic sensitivity label;
    /// fails closed on any corruption or digest mismatch.
    pub fn open_durable(
        policy: SessionBudgetPolicy,
        state_path: impl AsRef<Path>,
    ) -> Result<Self, GuardError> {
        let path = state_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let inner = if path.exists() {
            let persisted = load_lease_state_verified(&path)?;
            LeaseLedgerState::from_persisted(persisted, &policy)?
        } else {
            LeaseLedgerState::new_for_policy(&policy)
        };
        Ok(Self {
            policy,
            state: Mutex::new(inner),
            state_path: Some(path),
        })
    }

    /// Borrow the active [`SessionBudgetPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &SessionBudgetPolicy {
        &self.policy
    }

    /// Return a deterministic [`LeaseSnapshot`] suitable for projecting into
    /// `AppPolicyContext` (`session_call_count`, `session_spend_cents`, `session_tainted`).
    ///
    /// If the internal lock is poisoned, fails conservatively by returning a
    /// saturated [`SensitivityLabel::Sensitive`] snapshot.
    #[must_use]
    pub fn snapshot(&self) -> LeaseSnapshot {
        match self.state.lock() {
            Ok(guard) => guard.snapshot(),
            Err(_) => LeaseSnapshot {
                total_calls: u64::MAX,
                tool_calls: BTreeMap::new(),
                cumulative_spend_cents: i64::MAX,
                open_world_calls: u64::MAX,
                sensitivity_label: SensitivityLabel::Sensitive,
            },
        }
    }

    /// Return `(besov_peak_q16, cascade_chirality_q16)` from the active Invariant I7
    /// [`DyadicBanachGuard`], or `None` when `dyadic_banach_gate` is disabled.
    ///
    /// Exposed separately from [`LeaseSnapshot`] so `DMR1` receipt frames remain wire-identical
    /// when `dyadic_banach_gate` is `None`.
    #[must_use]
    pub fn dyadic_banach_metrics(&self) -> Option<(i64, i64)> {
        match self.state.lock() {
            Ok(guard) => guard
                .dyadic_banach_guard
                .as_ref()
                .map(|g| (g.besov_peak_q16(), g.cascade_chirality_q16())),
            Err(_) => self.policy.dyadic_banach_gate.map(|_| (i64::MAX, 0)),
        }
    }

    /// Export the complete durable state (counters, sensitivity label, and consumed nonces).
    pub fn export_persisted_state(&self) -> Result<PersistedLeaseState, GuardError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| GuardError::Protocol("session lease ledger lock poisoned".to_owned()))?;
        Ok(guard.to_persisted())
    }

    /// Return `true` iff `nonce` is currently tracked as consumed.
    #[must_use]
    pub fn has_consumed_nonce(&self, nonce: &Cid) -> bool {
        match self.state.lock() {
            Ok(guard) => guard.consumed_nonces.contains(nonce),
            Err(_) => true,
        }
    }

    /// Atomically validate and reserve an affine [`ExecutionLease`] prior to any upstream I/O.
    ///
    /// On any denial or durable persistence error, leaves all session counters and
    /// consumed nonces completely unchanged.
    pub fn reserve(&self, req: &LeaseRequest) -> Result<ExecutionLease, LeaseDenialReason> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| LeaseDenialReason::LedgerLockPoisoned)?;

        // 1. At-most-once nonce replay rejection.
        if let Some(nonce) = req.lease_nonce
            && guard.consumed_nonces.contains(&nonce)
        {
            return Err(LeaseDenialReason::ReplayNonce);
        }

        // 2. Total session call cap.
        let next_total_calls = guard
            .total_calls
            .checked_add(1)
            .ok_or(LeaseDenialReason::MaxTotalCallsExceeded)?;
        if next_total_calls > self.policy.max_total_calls {
            return Err(LeaseDenialReason::MaxTotalCallsExceeded);
        }

        // 3. Per-tool call cap.
        let cur_tool_calls = guard.tool_calls.get(&req.tool_name).copied().unwrap_or(0);
        let next_tool_calls = cur_tool_calls
            .checked_add(1)
            .ok_or(LeaseDenialReason::MaxToolCallsExceeded)?;
        if let Some(&tool_cap) = self.policy.max_calls_per_tool.get(&req.tool_name)
            && next_tool_calls > tool_cap
        {
            return Err(LeaseDenialReason::MaxToolCallsExceeded);
        }

        // 4. Open-world egress call budget.
        let next_open_world_calls = if req.open_world {
            let next = guard
                .open_world_calls
                .checked_add(1)
                .ok_or(LeaseDenialReason::MaxOpenWorldCallsExceeded)?;
            if next > self.policy.max_open_world_calls {
                return Err(LeaseDenialReason::MaxOpenWorldCallsExceeded);
            }
            next
        } else {
            guard.open_world_calls
        };

        // 5. Checked-addition cumulative spend (reject negative spend, overflow, or cap exceedance).
        if req.spend_cents < 0 || self.policy.max_cumulative_spend_cents < 0 {
            return Err(LeaseDenialReason::MaxSpendExceeded);
        }
        let next_spend = guard
            .cumulative_spend_cents
            .checked_add(req.spend_cents)
            .ok_or(LeaseDenialReason::MaxSpendExceeded)?;
        if next_spend > self.policy.max_cumulative_spend_cents {
            return Err(LeaseDenialReason::MaxSpendExceeded);
        }

        // 6. Monotonic information-flow confinement check.
        if self.policy.enforce_taint_egress_confinement
            && guard.sensitivity_label == SensitivityLabel::Sensitive
            && req.open_world
            && !req.declassified_by_policy
        {
            return Err(LeaseDenialReason::SensitiveEgressBlocked);
        }

        // 7. Invariant I7: Behavioral continuity cyclic thrash quarantine (pure pre-check).
        let continuity_fp = if let Some(ref detector) = guard.continuity_detector {
            let tool_cid = tool_name_cid(&req.server_id, &req.tool_name);
            let args_cid = req
                .args_cid
                .unwrap_or_else(|| blake3_cid(DOMAIN_CONTINUITY_DEFAULT_ARGS, tool_cid.as_bytes()));
            let mutates_world = !req.read_only || req.spend_cents > 0;
            let fp = InvocationFingerprint::with_progress(
                tool_cid,
                args_cid,
                req.state_progress_digest,
                mutates_world,
            );
            if let ContinuityVerdict::CyclicThrash {
                period_k,
                cycle_count,
            } = detector.check(fp)
            {
                return Err(LeaseDenialReason::CyclicThrashQuarantined {
                    period_k,
                    cycle_count,
                });
            }
            Some(fp)
        } else {
            None
        };

        // 8. Invariant I7: Pure-integer 3-point discrete Morse spend-impulse deferral.
        let staged_morse_gate = if let Some(ref mut gate) = guard.morse_spend_gate
            && req.spend_cents > 0
        {
            let mut next_gate = gate.clone();
            let verdict = next_gate.evaluate(req.spend_cents, req.declassified_by_policy);
            if let MorseSpendVerdict::PendingImpulse {
                proposed, baseline, ..
            } = verdict
                && next_gate.config().enforce_pending_hold
            {
                // Persist only the PendingImpulse deferral latch in memory so the follow-up
                // call can resolve `I_Morse` (reject spike vs confirm step), leaving all
                // budgets, nonces, and continuity history completely unchanged.
                *gate = next_gate;
                return Err(LeaseDenialReason::MorseSpendImpulseDeferred {
                    proposed_spend_cents: proposed,
                    baseline_spend_cents: baseline,
                });
            }
            Some(next_gate)
        } else {
            None
        };

        // 9. Invariant I7 v2: Multi-scale chiral dyadic Besov Banach guard.
        let staged_dyadic_guard = if let Some(ref dyadic) = guard.dyadic_banach_guard {
            let fp = continuity_fp.unwrap_or_else(|| {
                let tool_cid = tool_name_cid(&req.server_id, &req.tool_name);
                let args_cid = req.args_cid.unwrap_or_else(|| {
                    blake3_cid(DOMAIN_CONTINUITY_DEFAULT_ARGS, tool_cid.as_bytes())
                });
                let mutates_world = !req.read_only || req.spend_cents > 0;
                InvocationFingerprint::with_progress(
                    tool_cid,
                    args_cid,
                    req.state_progress_digest,
                    mutates_world,
                )
            });
            let mut next_dyadic = dyadic.clone();
            match next_dyadic.evaluate(fp, req.spend_cents, req.declassified_by_policy) {
                DyadicBanachVerdict::Nominal { .. } | DyadicBanachVerdict::PreAuthorized { .. } => {
                    Some(next_dyadic)
                }
                DyadicBanachVerdict::SpendSurgeDeferred {
                    besov_peak,
                    spend_banach_cap,
                } => {
                    return Err(LeaseDenialReason::BanachSpendImpulseDeferred {
                        besov_peak,
                        spend_banach_cap,
                    });
                }
                DyadicBanachVerdict::QuasiPeriodicThrashQuarantined {
                    heterochiral_enstrophy,
                    thrash_collar,
                } => {
                    return Err(LeaseDenialReason::BanachQuasiPeriodicQuarantined {
                        heterochiral_enstrophy,
                        thrash_collar,
                    });
                }
            }
        } else {
            None
        };

        let lease_id = guard
            .next_lease_id
            .checked_add(1)
            .ok_or(LeaseDenialReason::MaxTotalCallsExceeded)?;

        // Stage next persisted state first when durable persistence is enabled so a
        // disk error cannot leave in-memory state diverged from disk.
        let effective_nonce_cap = self.policy.max_tracked_nonces.max(1);
        let evicted_nonce =
            if req.lease_nonce.is_some() && guard.consumed_nonces.len() >= effective_nonce_cap {
                guard.nonce_ring.front().copied()
            } else {
                None
            };

        if let Some(ref state_path) = self.state_path {
            let mut staged = guard.to_persisted();
            staged.total_calls = next_total_calls;
            staged
                .tool_calls
                .insert(req.tool_name.clone(), next_tool_calls);
            staged.cumulative_spend_cents = next_spend;
            staged.open_world_calls = next_open_world_calls;
            staged.next_lease_id = lease_id;
            if let Some(nonce) = req.lease_nonce {
                if evicted_nonce.is_some() && !staged.consumed_nonces.is_empty() {
                    staged.consumed_nonces.remove(0);
                }
                staged.consumed_nonces.push(nonce);
            }
            persist_lease_state_atomic(state_path, &staged)
                .map_err(|_| LeaseDenialReason::PersistenceError)?;
        }

        // Commit atomic in-memory reservation.
        guard.total_calls = next_total_calls;
        guard
            .tool_calls
            .insert(req.tool_name.clone(), next_tool_calls);
        guard.cumulative_spend_cents = next_spend;
        guard.open_world_calls = next_open_world_calls;
        guard.next_lease_id = lease_id;
        if let Some(nonce) = req.lease_nonce {
            if evicted_nonce.is_some()
                && let Some(oldest) = guard.nonce_ring.pop_front()
            {
                guard.consumed_nonces.remove(&oldest);
            }
            guard.consumed_nonces.insert(nonce);
            guard.nonce_ring.push_back(nonce);
        }
        if let (Some(detector), Some(fp)) = (&mut guard.continuity_detector, continuity_fp) {
            detector.record(fp);
        }
        if let Some(next_gate) = staged_morse_gate {
            guard.morse_spend_gate = Some(next_gate);
        }
        if let Some(next_dyadic) = staged_dyadic_guard {
            guard.dyadic_banach_guard = Some(next_dyadic);
        }

        let snapshot = guard.snapshot();
        Ok(ExecutionLease {
            lease_id,
            server_id: req.server_id.clone(),
            tool_name: req.tool_name.clone(),
            spend_cents: req.spend_cents,
            open_world: req.open_world,
            read_only: req.read_only,
            lease_nonce: req.lease_nonce,
            explicit_sensitivity: req.explicit_sensitivity,
            snapshot,
        })
    }

    /// Monotonically elevate the session sensitivity label (`current.join(new_label)`).
    ///
    /// Never downgrades from [`SensitivityLabel::Sensitive`] back to
    /// [`SensitivityLabel::Public`]. Persists atomically if durable storage is configured.
    pub fn record_sensitivity_elevation(
        &self,
        new_label: SensitivityLabel,
    ) -> Result<SensitivityLabel, GuardError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| GuardError::Protocol("session lease ledger lock poisoned".to_owned()))?;
        let joined = guard.sensitivity_label.join(new_label);
        if joined != guard.sensitivity_label {
            if let Some(ref state_path) = self.state_path {
                let mut staged = guard.to_persisted();
                staged.sensitivity_label = joined;
                persist_lease_state_atomic(state_path, &staged)?;
            }
            guard.sensitivity_label = joined;
        }
        Ok(guard.sensitivity_label)
    }

    /// Consume an affine [`ExecutionLease`] after upstream execution completes,
    /// monotonically elevating session sensitivity if the tool policy or explicit
    /// output classification marks the output as [`SensitivityLabel::Sensitive`].
    pub fn complete_lease(
        &self,
        lease: ExecutionLease,
        output_sensitivity: Option<SensitivityLabel>,
    ) -> Result<LeaseSnapshot, GuardError> {
        let combined_explicit = match (lease.explicit_sensitivity, output_sensitivity) {
            (Some(a), Some(b)) => Some(a.join(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let label = self.policy.classify_output_sensitivity(
            &lease.tool_name,
            lease.read_only,
            lease.open_world,
            combined_explicit,
        );
        let _ = self.record_sensitivity_elevation(label)?;
        let guard = self
            .state
            .lock()
            .map_err(|_| GuardError::Protocol("session lease ledger lock poisoned".to_owned()))?;
        Ok(guard.snapshot())
    }

    /// Monotonically reconcile this ledger with a [`LeaseSnapshot`] recovered from a
    /// [`CausalReceiptJournal`] tip, ensuring counters and sensitivity labels never regress.
    pub fn reconcile_monotonic_snapshot(
        &self,
        recovered: &LeaseSnapshot,
    ) -> Result<LeaseSnapshot, GuardError> {
        if recovered.cumulative_spend_cents < 0 {
            return Err(GuardError::Protocol(
                "cannot reconcile negative cumulative_spend_cents snapshot".to_owned(),
            ));
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| GuardError::Protocol("session lease ledger lock poisoned".to_owned()))?;

        let mut next_tool_calls = guard.tool_calls.clone();
        for (tool, &count) in &recovered.tool_calls {
            let entry = next_tool_calls.entry(tool.clone()).or_insert(0);
            if count > *entry {
                *entry = count;
            }
        }
        let next_total = guard.total_calls.max(recovered.total_calls);
        let next_spend = guard
            .cumulative_spend_cents
            .max(recovered.cumulative_spend_cents);
        let next_open_world = guard.open_world_calls.max(recovered.open_world_calls);
        let next_label = guard.sensitivity_label.join(recovered.sensitivity_label);

        let changed = next_total != guard.total_calls
            || next_spend != guard.cumulative_spend_cents
            || next_open_world != guard.open_world_calls
            || next_label != guard.sensitivity_label
            || next_tool_calls != guard.tool_calls;

        if changed {
            if let Some(ref state_path) = self.state_path {
                let mut staged = guard.to_persisted();
                staged.total_calls = next_total;
                staged.tool_calls = next_tool_calls.clone();
                staged.cumulative_spend_cents = next_spend;
                staged.open_world_calls = next_open_world;
                staged.sensitivity_label = next_label;
                persist_lease_state_atomic(state_path, &staged)?;
            }
            guard.total_calls = next_total;
            guard.tool_calls = next_tool_calls;
            guard.cumulative_spend_cents = next_spend;
            guard.open_world_calls = next_open_world;
            guard.sensitivity_label = next_label;
        }
        Ok(guard.snapshot())
    }
}

// ---------------------------------------------------------------------------
// 3. Canonical JSON Payload Digest Helper
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
enum CanonicalJsonValue {
    Null,
    Bool(bool),
    SignedInt(i64),
    UnsignedInt(u64),
    Float(f64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl CanonicalJsonValue {
    fn from_json(val: &Value, depth: usize) -> Result<Self, GuardError> {
        if depth > MAX_CANONICAL_JSON_DEPTH {
            return Err(GuardError::Protocol(format!(
                "JSON payload exceeds maximum canonicalization depth ({MAX_CANONICAL_JSON_DEPTH})"
            )));
        }
        match val {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Self::SignedInt(i))
                } else if let Some(u) = n.as_u64() {
                    Ok(Self::UnsignedInt(u))
                } else if let Some(f) = n.as_f64() {
                    if !f.is_finite() {
                        return Err(GuardError::Protocol(
                            "non-finite floating point number in JSON payload".to_owned(),
                        ));
                    }
                    Ok(Self::Float(if f == 0.0 { 0.0 } else { f }))
                } else {
                    Err(GuardError::Protocol(
                        "unrepresentable JSON number in payload".to_owned(),
                    ))
                }
            }
            Value::String(s) => Ok(Self::String(s.clone())),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_json(item, depth + 1)?);
                }
                Ok(Self::Array(out))
            }
            Value::Object(map) => {
                let mut sorted = BTreeMap::new();
                for (k, v) in map {
                    sorted.insert(k.clone(), Self::from_json(v, depth + 1)?);
                }
                Ok(Self::Object(sorted))
            }
        }
    }
}

/// Compute a deterministic BLAKE3 [`Cid`] over any JSON value by recursively
/// normalizing JSON objects into canonical `BTreeMap` order, encoding to canonical
/// DAG-CBOR, and hashing under [`DOMAIN_GUARD_PAYLOAD_DIGEST`].
pub fn canonical_json_cid(val: &Value) -> Result<Cid, GuardError> {
    let canonical = CanonicalJsonValue::from_json(val, 0)?;
    let cbor = to_dag_cbor(&canonical)?;
    Ok(blake3_cid(DOMAIN_GUARD_PAYLOAD_DIGEST, &cbor))
}

// ---------------------------------------------------------------------------
// 4. Causal Hash-Chained Receipt Journal (`DMR1`)
// ---------------------------------------------------------------------------

/// Exhaustive outcome classification recorded for every mediated MCP invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ReceiptOutcomeKind {
    Permit,
    Deny,
    Quarantined,
    SchemaInvalid,
    LeaseDenied,
    UpstreamError,
    Timeout,
    AuditWouldDeny,
}

impl ReceiptOutcomeKind {
    /// Canonical kebab-case outcome label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Deny => "deny",
            Self::Quarantined => "quarantined",
            Self::SchemaInvalid => "schema-invalid",
            Self::LeaseDenied => "lease-denied",
            Self::UpstreamError => "upstream-error",
            Self::Timeout => "timeout",
            Self::AuditWouldDeny => "audit-would-deny",
        }
    }
}

impl fmt::Display for ReceiptOutcomeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unchained receipt payload supplied to [`CausalReceiptJournal::append`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingReceipt {
    pub timestamp_unix_secs: u64,
    pub server_id: String,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_cid: Option<Cid>,
    pub request_cid: Cid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_cid: Option<Cid>,
    pub outcome: ReceiptOutcomeKind,
    pub decision: DecisionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<DenyReason>,
    #[serde(default)]
    pub fired_policies: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<String>,
    pub lease_snapshot: LeaseSnapshot,
}

/// Committed DAG-CBOR receipt record persisted in a [`CausalReceiptJournal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CausalReceiptRecord {
    /// Strictly monotonic 1-based sequence number.
    pub seq: u64,
    /// Chain hash of the preceding record (`[0u8; 32]` for genesis `seq == 1`).
    #[serde(with = "cbor_bytes32")]
    pub prev_chain_hash: [u8; 32],
    pub timestamp_unix_secs: u64,
    pub server_id: String,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_cid: Option<Cid>,
    pub request_cid: Cid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_cid: Option<Cid>,
    pub outcome: ReceiptOutcomeKind,
    pub decision: DecisionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<DenyReason>,
    #[serde(default)]
    pub fired_policies: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<String>,
    pub lease_snapshot: LeaseSnapshot,
}

/// Receipt record paired with its verified BLAKE3 causal chain hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommittedReceipt {
    pub record: CausalReceiptRecord,
    #[serde(with = "cbor_bytes32")]
    pub chain_hash: [u8; 32],
}

impl CommittedReceipt {
    /// Monotonic sequence number of this committed receipt.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.record.seq
    }

    /// View `chain_hash` as a [`Cid`].
    #[must_use]
    pub const fn chain_cid(&self) -> Cid {
        Cid(self.chain_hash)
    }
}

/// Summary returned by [`CausalReceiptJournal::verify_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalVerificationReport {
    pub entry_count: u64,
    pub tip_seq: u64,
    #[serde(with = "cbor_bytes32")]
    pub tip_chain_hash: [u8; 32],
    pub torn_tail_bytes: usize,
}

fn compute_receipt_chain_hash(prev_hash: &[u8; 32], seq: u64, cbor_bytes: &[u8]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(32 + 8 + cbor_bytes.len());
    preimage.extend_from_slice(prev_hash);
    preimage.extend_from_slice(&seq.to_be_bytes());
    preimage.extend_from_slice(cbor_bytes);
    *blake3_cid(DOMAIN_GUARD_CAUSAL_CHAIN, &preimage).as_bytes()
}

struct ParsedJournal {
    records: Vec<CommittedReceipt>,
    tip_seq: u64,
    tip_chain_hash: [u8; 32],
    valid_end_offset: usize,
    torn_tail_bytes: usize,
    needs_magic_header: bool,
}

fn parse_and_verify_journal_bytes(bytes: &[u8]) -> Result<ParsedJournal, GuardError> {
    if bytes.is_empty() {
        return Ok(ParsedJournal {
            records: Vec::new(),
            tip_seq: 0,
            tip_chain_hash: [0u8; 32],
            valid_end_offset: 0,
            torn_tail_bytes: 0,
            needs_magic_header: true,
        });
    }

    if bytes.len() < RECEIPT_JOURNAL_MAGIC.len() {
        if bytes == &RECEIPT_JOURNAL_MAGIC[..bytes.len()] {
            return Ok(ParsedJournal {
                records: Vec::new(),
                tip_seq: 0,
                tip_chain_hash: [0u8; 32],
                valid_end_offset: 0,
                torn_tail_bytes: bytes.len(),
                needs_magic_header: true,
            });
        }
        return Err(GuardError::Protocol(
            "corrupt causal receipt journal header: invalid magic prefix".to_owned(),
        ));
    }

    if !bytes.starts_with(RECEIPT_JOURNAL_MAGIC) {
        return Err(GuardError::Protocol(
            "corrupt causal receipt journal header: missing DMR1 magic".to_owned(),
        ));
    }

    let mut offset = RECEIPT_JOURNAL_MAGIC.len();
    let mut seq: u64 = 0;
    let mut chain_hash = [0u8; 32];
    let mut records = Vec::new();
    let mut torn_tail_bytes: usize = 0;

    while offset < bytes.len() {
        let rem = bytes.len() - offset;
        if rem < 4 {
            torn_tail_bytes = rem;
            break;
        }
        let len = u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;

        if len == 0 {
            if bytes[offset..].iter().all(|&b| b == 0) {
                torn_tail_bytes = rem;
                break;
            }
            return Err(GuardError::Protocol(format!(
                "corrupt causal receipt journal frame at byte offset {offset}: zero length"
            )));
        }

        if len > MAX_RECEIPT_FRAME_BYTES {
            return Err(GuardError::Protocol(format!(
                "corrupt causal receipt journal frame at byte offset {offset}: frame length {len} exceeds limit {MAX_RECEIPT_FRAME_BYTES}"
            )));
        }

        let frame_len = 4usize.saturating_add(len).saturating_add(32);
        if rem < frame_len {
            torn_tail_bytes = rem;
            break;
        }

        let cbor_slice = &bytes[offset + 4..offset + 4 + len];
        let stored_hash = &bytes[offset + 4 + len..offset + frame_len];
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| GuardError::Protocol("receipt journal sequence overflow".to_owned()))?;
        let expected_hash = compute_receipt_chain_hash(&chain_hash, next_seq, cbor_slice);

        if !ct_eq_bytes(&expected_hash, stored_hash) {
            return Err(GuardError::Protocol(format!(
                "causal receipt journal BLAKE3 chain hash mismatch at seq {next_seq}"
            )));
        }

        let record: CausalReceiptRecord = from_dag_cbor(cbor_slice)?;
        if record.seq != next_seq {
            return Err(GuardError::Protocol(format!(
                "causal receipt journal sequence mismatch: expected {next_seq}, got {}",
                record.seq
            )));
        }
        if !ct_eq_bytes(&record.prev_chain_hash, &chain_hash) {
            return Err(GuardError::Protocol(format!(
                "causal receipt journal prev_chain_hash mismatch at seq {next_seq}"
            )));
        }

        seq = next_seq;
        chain_hash = expected_hash;
        offset += frame_len;
        records.push(CommittedReceipt { record, chain_hash });
    }

    Ok(ParsedJournal {
        records,
        tip_seq: seq,
        tip_chain_hash: chain_hash,
        valid_end_offset: offset,
        torn_tail_bytes,
        needs_magic_header: false,
    })
}

#[derive(Debug)]
enum JournalBackend {
    InMemory { records: Vec<CommittedReceipt> },
    File { path: PathBuf, file: File },
}

#[derive(Debug)]
struct ReceiptJournalInner {
    seq: u64,
    chain_hash: [u8; 32],
    backend: JournalBackend,
}

/// Crash-safe, append-only BLAKE3 hash-chained receipt journal (`DMR1`).
#[derive(Debug)]
pub struct CausalReceiptJournal {
    inner: Mutex<ReceiptJournalInner>,
    torn_tail_bytes_truncated: usize,
}

impl CausalReceiptJournal {
    /// Create an ephemeral in-memory [`CausalReceiptJournal`] (for tests or stateless sessions).
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            inner: Mutex::new(ReceiptJournalInner {
                seq: 0,
                chain_hash: [0u8; 32],
                backend: JournalBackend::InMemory {
                    records: Vec::new(),
                },
            }),
            torn_tail_bytes_truncated: 0,
        }
    }

    /// Open or initialize a crash-safe `DMR1` causal receipt journal at `path`.
    ///
    /// - Verifies every committed frame's BLAKE3 chain hash and sequence continuity.
    /// - Cleanly truncates any incomplete torn tail back to the last verified frame
    ///   boundary (`sync_data()`).
    /// - Fails closed (`GuardError::Protocol`) on any committed-frame bit flip,
    ///   hash mismatch, sequence discontinuity, or corrupt magic/length header.
    pub fn open(path: &Path) -> Result<Self, GuardError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let parsed = if path.exists() {
            let bytes = fs::read(path)?;
            parse_and_verify_journal_bytes(&bytes)?
        } else {
            ParsedJournal {
                records: Vec::new(),
                tip_seq: 0,
                tip_chain_hash: [0u8; 32],
                valid_end_offset: 0,
                torn_tail_bytes: 0,
                needs_magic_header: true,
            }
        };

        if parsed.torn_tail_bytes > 0 {
            let f = OpenOptions::new().write(true).open(path)?;
            f.set_len(parsed.valid_end_offset as u64)?;
            f.sync_data()?;
        }

        if parsed.needs_magic_header {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)?;
            f.write_all(RECEIPT_JOURNAL_MAGIC)?;
            f.sync_data()?;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                sync_dir_best_effort(parent);
            }
        }

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        file.seek(SeekFrom::End(0))?;

        Ok(Self {
            inner: Mutex::new(ReceiptJournalInner {
                seq: parsed.tip_seq,
                chain_hash: parsed.tip_chain_hash,
                backend: JournalBackend::File {
                    path: path.to_path_buf(),
                    file,
                },
            }),
            torn_tail_bytes_truncated: parsed.torn_tail_bytes,
        })
    }

    /// Verify a `DMR1` journal file on disk without modifying it.
    ///
    /// Fails closed (`GuardError::Protocol` / `GuardError::Cbor`) on any tampered frame,
    /// hash mismatch, sequence error, or invalid header.
    pub fn verify_file(path: &Path) -> Result<JournalVerificationReport, GuardError> {
        let bytes = fs::read(path)?;
        let parsed = parse_and_verify_journal_bytes(&bytes)?;
        Ok(JournalVerificationReport {
            entry_count: parsed.records.len() as u64,
            tip_seq: parsed.tip_seq,
            tip_chain_hash: parsed.tip_chain_hash,
            torn_tail_bytes: parsed.torn_tail_bytes,
        })
    }

    /// Read and cryptographically verify every committed receipt from a `DMR1` file on disk.
    pub fn read_file(
        path: &Path,
    ) -> Result<(Vec<CommittedReceipt>, JournalVerificationReport), GuardError> {
        let bytes = fs::read(path)?;
        let parsed = parse_and_verify_journal_bytes(&bytes)?;
        let report = JournalVerificationReport {
            entry_count: parsed.records.len() as u64,
            tip_seq: parsed.tip_seq,
            tip_chain_hash: parsed.tip_chain_hash,
            torn_tail_bytes: parsed.torn_tail_bytes,
        };
        Ok((parsed.records, report))
    }

    /// Number of trailing torn-tail bytes truncated when this journal was opened.
    #[must_use]
    pub const fn torn_tail_bytes_truncated(&self) -> usize {
        self.torn_tail_bytes_truncated
    }

    /// Current monotonic tip sequence number (`0` when empty).
    pub fn tip_seq(&self) -> Result<u64, GuardError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| GuardError::Protocol("receipt journal lock poisoned".to_owned()))?;
        Ok(guard.seq)
    }

    /// Current tip BLAKE3 chain hash (`[0u8; 32]` when empty).
    pub fn tip_chain_hash(&self) -> Result<[u8; 32], GuardError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| GuardError::Protocol("receipt journal lock poisoned".to_owned()))?;
        Ok(guard.chain_hash)
    }

    /// Return all committed receipts currently stored in this journal.
    ///
    /// For disk-backed journals, re-reads and verifies the backing file from disk.
    pub fn read_all(&self) -> Result<Vec<CommittedReceipt>, GuardError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| GuardError::Protocol("receipt journal lock poisoned".to_owned()))?;
        match &guard.backend {
            JournalBackend::InMemory { records } => Ok(records.clone()),
            JournalBackend::File { path, .. } => {
                let (records, _report) = Self::read_file(path)?;
                Ok(records)
            }
        }
    }

    /// Atomically assign the next monotonic `seq`, compute the BLAKE3 causal chain hash,
    /// append `[len: u32 BE][dag_cbor][chain_hash: 32 B]`, and flush via `sync_data()`.
    pub fn append(&self, pending: PendingReceipt) -> Result<CommittedReceipt, GuardError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| GuardError::Protocol("receipt journal lock poisoned".to_owned()))?;

        let next_seq = guard
            .seq
            .checked_add(1)
            .ok_or_else(|| GuardError::Protocol("receipt journal sequence overflow".to_owned()))?;
        let prev_chain_hash = guard.chain_hash;

        let record = CausalReceiptRecord {
            seq: next_seq,
            prev_chain_hash,
            timestamp_unix_secs: pending.timestamp_unix_secs,
            server_id: pending.server_id,
            tool_name: pending.tool_name,
            interface_cid: pending.interface_cid,
            request_cid: pending.request_cid,
            response_cid: pending.response_cid,
            outcome: pending.outcome,
            decision: pending.decision,
            deny_reason: pending.deny_reason,
            fired_policies: pending.fired_policies,
            diagnostics: pending.diagnostics,
            lease_snapshot: pending.lease_snapshot,
        };

        let cbor = to_dag_cbor(&record)?;
        if cbor.is_empty() || cbor.len() > MAX_RECEIPT_FRAME_BYTES {
            return Err(GuardError::Protocol(format!(
                "receipt frame size {} exceeds maximum {}",
                cbor.len(),
                MAX_RECEIPT_FRAME_BYTES
            )));
        }

        let chain_hash = compute_receipt_chain_hash(&prev_chain_hash, next_seq, &cbor);
        let committed = CommittedReceipt { record, chain_hash };

        match &mut guard.backend {
            JournalBackend::InMemory { records } => {
                records.push(committed.clone());
            }
            JournalBackend::File { file, .. } => {
                let pre_len = file.metadata()?.len();
                let mut frame = Vec::with_capacity(4 + cbor.len() + 32);
                frame.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
                frame.extend_from_slice(&cbor);
                frame.extend_from_slice(&chain_hash);

                if let Err(err) = file.write_all(&frame).and_then(|()| file.sync_data()) {
                    let _ = file.set_len(pre_len);
                    let _ = file.seek(SeekFrom::End(0));
                    return Err(GuardError::Io(err));
                }
            }
        }

        guard.seq = next_seq;
        guard.chain_hash = chain_hash;
        Ok(committed)
    }
}

// ---------------------------------------------------------------------------
// 5. Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::*;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(label: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mesh_guard_lease_journal_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn nonce_cid(tag: &[u8]) -> Cid {
        blake3_cid(b"test/lease-nonce", tag)
    }

    fn sample_pending(
        tool_name: &str,
        outcome: ReceiptOutcomeKind,
        decision: DecisionKind,
        deny_reason: Option<DenyReason>,
        snapshot: LeaseSnapshot,
    ) -> PendingReceipt {
        PendingReceipt {
            timestamp_unix_secs: 1_767_276_000,
            server_id: "srv-fs".to_owned(),
            tool_name: tool_name.to_owned(),
            interface_cid: Some(blake3_cid(b"test/interface", tool_name.as_bytes())),
            request_cid: canonical_json_cid(
                &json!({ "tool": tool_name, "seq": snapshot.total_calls }),
            )
            .expect("request cid"),
            response_cid: Some(
                canonical_json_cid(&json!({ "outcome": outcome.as_str() })).expect("response cid"),
            ),
            outcome,
            decision,
            deny_reason,
            fired_policies: vec!["policy-1".to_owned()],
            diagnostics: vec![format!("outcome={outcome}")],
            lease_snapshot: snapshot,
        }
    }

    #[test]
    fn sensitivity_lattice_ordering_and_laws() {
        let p = SensitivityLabel::Public;
        let s = SensitivityLabel::Sensitive;

        assert!(p < s);
        assert!(!p.is_sensitive());
        assert!(s.is_sensitive());

        // Idempotence, commutativity, associativity, and absorbing top element.
        assert_eq!(p.join(p), p);
        assert_eq!(s.join(s), s);
        assert_eq!(p.join(s), s);
        assert_eq!(s.join(p), s);
        for a in [p, s] {
            for b in [p, s] {
                assert_eq!(a.join(b), b.join(a));
                for c in [p, s] {
                    assert_eq!(a.join(b).join(c), a.join(b.join(c)));
                }
            }
        }
    }

    #[test]
    fn affine_budget_enforcement_and_checked_arithmetic_overflow() {
        let mut per_tool = BTreeMap::new();
        per_tool.insert("payments.send".to_owned(), 2);

        let policy = SessionBudgetPolicy {
            max_total_calls: 4,
            max_calls_per_tool: per_tool,
            max_cumulative_spend_cents: 1_000,
            max_open_world_calls: 2,
            enforce_taint_egress_confinement: true,
            sensitive_tool_names: BTreeSet::new(),
            elevate_on_local_read_only: false,
            max_tracked_nonces: 64,
            ..SessionBudgetPolicy::default()
        };
        let ledger = SessionLeaseLedger::new(policy);

        // Negative spend MUST be rejected without mutating any counters.
        let neg_req = LeaseRequest {
            server_id: "srv-pay".to_owned(),
            tool_name: "payments.send".to_owned(),
            spend_cents: -50,
            open_world: false,
            ..LeaseRequest::default()
        };
        assert_eq!(
            ledger.reserve(&neg_req).unwrap_err(),
            LeaseDenialReason::MaxSpendExceeded
        );
        assert_eq!(ledger.snapshot().total_calls, 0);
        assert_eq!(ledger.snapshot().cumulative_spend_cents, 0);

        // Two valid payments.send calls consume per-tool cap (2) and spend (800 cents).
        let pay_req = LeaseRequest {
            server_id: "srv-pay".to_owned(),
            tool_name: "payments.send".to_owned(),
            spend_cents: 400,
            open_world: true,
            ..LeaseRequest::default()
        };
        let lease1 = ledger.reserve(&pay_req).expect("lease 1");
        assert_eq!(lease1.lease_id(), 1);
        assert_eq!(lease1.snapshot().total_calls, 1);
        assert_eq!(lease1.snapshot().cumulative_spend_cents, 400);
        assert_eq!(lease1.snapshot().open_world_calls, 1);
        let _ = lease1.into_snapshot();

        let lease2 = ledger.reserve(&pay_req).expect("lease 2");
        assert_eq!(lease2.lease_id(), 2);
        assert_eq!(lease2.snapshot().calls_for_tool("payments.send"), 2);
        assert_eq!(lease2.snapshot().cumulative_spend_cents, 800);
        assert_eq!(lease2.snapshot().open_world_calls, 2);

        // Third payments.send hits per-tool cap (2).
        assert_eq!(
            ledger.reserve(&pay_req).unwrap_err(),
            LeaseDenialReason::MaxToolCallsExceeded
        );

        // Another open-world tool hits open-world egress cap (2).
        let egress_req = LeaseRequest {
            server_id: "srv-http".to_owned(),
            tool_name: "http.fetch".to_owned(),
            spend_cents: 0,
            open_world: true,
            ..LeaseRequest::default()
        };
        assert_eq!(
            ledger.reserve(&egress_req).unwrap_err(),
            LeaseDenialReason::MaxOpenWorldCallsExceeded
        );

        // Local tool exceeding remaining spend (800 + 201 > 1000) or overflowing i64::MAX fails.
        let over_spend = LeaseRequest {
            server_id: "srv-local".to_owned(),
            tool_name: "compute.run".to_owned(),
            spend_cents: 201,
            open_world: false,
            ..LeaseRequest::default()
        };
        assert_eq!(
            ledger.reserve(&over_spend).unwrap_err(),
            LeaseDenialReason::MaxSpendExceeded
        );
        let overflow_spend = LeaseRequest {
            server_id: "srv-local".to_owned(),
            tool_name: "compute.run".to_owned(),
            spend_cents: i64::MAX,
            open_world: false,
            ..LeaseRequest::default()
        };
        assert_eq!(
            ledger.reserve(&overflow_spend).unwrap_err(),
            LeaseDenialReason::MaxSpendExceeded
        );

        // Exact remaining spend (200 cents) succeeds (total_calls = 3).
        let exact_spend = LeaseRequest {
            server_id: "srv-local".to_owned(),
            tool_name: "compute.run".to_owned(),
            spend_cents: 200,
            open_world: false,
            ..LeaseRequest::default()
        };
        let lease3 = ledger.reserve(&exact_spend).expect("lease 3");
        assert_eq!(lease3.snapshot().cumulative_spend_cents, 1_000);
        assert_eq!(lease3.snapshot().total_calls, 3);

        // Fourth call (0 spend, local) reaches max_total_calls = 4.
        let zero_local = LeaseRequest {
            server_id: "srv-local".to_owned(),
            tool_name: "compute.status".to_owned(),
            spend_cents: 0,
            open_world: false,
            ..LeaseRequest::default()
        };
        let _lease4 = ledger.reserve(&zero_local).expect("lease 4");
        assert_eq!(ledger.snapshot().total_calls, 4);

        // Fifth call fails with MaxTotalCallsExceeded.
        assert_eq!(
            ledger.reserve(&zero_local).unwrap_err(),
            LeaseDenialReason::MaxTotalCallsExceeded
        );
    }

    #[test]
    fn at_most_once_nonce_replay_rejection_and_bounded_ring() {
        let policy = SessionBudgetPolicy {
            max_total_calls: 10,
            max_open_world_calls: 10,
            max_tracked_nonces: 2,
            ..SessionBudgetPolicy::default()
        };
        let ledger = SessionLeaseLedger::new(policy);

        let n1 = nonce_cid(b"n1");
        let n2 = nonce_cid(b"n2");
        let n3 = nonce_cid(b"n3");

        let req_n1 = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "tool.a".to_owned(),
            open_world: false,
            lease_nonce: Some(n1),
            ..LeaseRequest::default()
        };
        let _l1 = ledger.reserve(&req_n1).expect("first use of n1");
        assert!(ledger.has_consumed_nonce(&n1));

        // Immediate replay of n1 MUST be rejected without advancing total_calls.
        assert_eq!(
            ledger.reserve(&req_n1).unwrap_err(),
            LeaseDenialReason::ReplayNonce
        );
        assert_eq!(ledger.snapshot().total_calls, 1);

        let req_n2 = LeaseRequest {
            lease_nonce: Some(n2),
            ..req_n1.clone()
        };
        let _l2 = ledger.reserve(&req_n2).expect("first use of n2");
        assert!(ledger.has_consumed_nonce(&n1));
        assert!(ledger.has_consumed_nonce(&n2));

        // Adding n3 evicts oldest nonce (n1) from the bounded cap=2 ring while retaining n2 & n3.
        let req_n3 = LeaseRequest {
            lease_nonce: Some(n3),
            ..req_n1
        };
        let _l3 = ledger.reserve(&req_n3).expect("first use of n3");
        assert!(!ledger.has_consumed_nonce(&n1));
        assert!(ledger.has_consumed_nonce(&n2));
        assert!(ledger.has_consumed_nonce(&n3));
        assert_eq!(
            ledger.reserve(&req_n2).unwrap_err(),
            LeaseDenialReason::ReplayNonce
        );
        assert_eq!(
            ledger.reserve(&req_n3).unwrap_err(),
            LeaseDenialReason::ReplayNonce
        );
    }

    #[test]
    fn monotonic_sensitivity_confinement_blocks_egress_unless_declassified() {
        let mut sensitive_tools = BTreeSet::new();
        sensitive_tools.insert("fs.read_secret".to_owned());

        let policy = SessionBudgetPolicy {
            max_total_calls: 20,
            max_open_world_calls: 20,
            enforce_taint_egress_confinement: true,
            sensitive_tool_names: sensitive_tools,
            elevate_on_local_read_only: true,
            ..SessionBudgetPolicy::default()
        };
        let ledger = SessionLeaseLedger::new(policy);

        // Initially Public: open-world egress is permitted.
        let egress_req = LeaseRequest {
            server_id: "srv-net".to_owned(),
            tool_name: "net.post".to_owned(),
            open_world: true,
            declassified_by_policy: false,
            ..LeaseRequest::default()
        };
        let _ = ledger.reserve(&egress_req).expect("public egress allowed");
        assert!(!ledger.snapshot().session_tainted());

        // Reading a sensitive tool and completing the lease elevates session to Sensitive.
        let secret_read = LeaseRequest {
            server_id: "srv-fs".to_owned(),
            tool_name: "fs.read_secret".to_owned(),
            open_world: false,
            read_only: true,
            ..LeaseRequest::default()
        };
        let secret_lease = ledger.reserve(&secret_read).expect("local read allowed");
        let after_read = ledger
            .complete_lease(secret_lease, None)
            .expect("complete lease");
        assert_eq!(after_read.sensitivity_label, SensitivityLabel::Sensitive);
        assert!(after_read.session_tainted());

        // Attempting to downgrade back to Public MUST have zero effect.
        let still_sensitive = ledger
            .record_sensitivity_elevation(SensitivityLabel::Public)
            .expect("monotonic join");
        assert_eq!(still_sensitive, SensitivityLabel::Sensitive);
        assert!(ledger.snapshot().session_tainted());

        // Un-declassified open-world egress is now blocked.
        assert_eq!(
            ledger.reserve(&egress_req).unwrap_err(),
            LeaseDenialReason::SensitiveEgressBlocked
        );

        // Local non-egress calls remain permitted.
        let local_req = LeaseRequest {
            server_id: "srv-fs".to_owned(),
            tool_name: "fs.stat".to_owned(),
            open_world: false,
            ..LeaseRequest::default()
        };
        let _ = ledger
            .reserve(&local_req)
            .expect("local call allowed while sensitive");

        // Explicitly declassified open-world egress IS permitted.
        let declassified_egress = LeaseRequest {
            declassified_by_policy: true,
            ..egress_req
        };
        let _ = ledger
            .reserve(&declassified_egress)
            .expect("policy-declassified egress allowed");
    }

    #[test]
    fn durable_lease_persistence_prevents_restart_nonce_and_budget_laundering() {
        let dir = unique_temp_dir("durable_lease");
        let state_path = dir.join("lease_state.cbor");

        let policy = SessionBudgetPolicy {
            max_total_calls: 2,
            max_cumulative_spend_cents: 500,
            max_open_world_calls: 2,
            enforce_taint_egress_confinement: true,
            ..SessionBudgetPolicy::default()
        };
        let nonce = nonce_cid(b"persistent-nonce-1");

        {
            let ledger =
                SessionLeaseLedger::open_durable(policy.clone(), &state_path).expect("open");
            let req = LeaseRequest {
                server_id: "srv".to_owned(),
                tool_name: "vault.read".to_owned(),
                spend_cents: 300,
                open_world: false,
                lease_nonce: Some(nonce),
                ..LeaseRequest::default()
            };
            let _lease = ledger.reserve(&req).expect("first durable lease");
            ledger
                .record_sensitivity_elevation(SensitivityLabel::Sensitive)
                .expect("persist elevation");
        }

        // Reopen after restart: nonce, spend, call count, and sensitivity MUST persist.
        let reopened = SessionLeaseLedger::open_durable(policy, &state_path).expect("reopen");
        let snap = reopened.snapshot();
        assert_eq!(snap.total_calls, 1);
        assert_eq!(snap.cumulative_spend_cents, 300);
        assert!(snap.session_tainted());
        assert!(reopened.has_consumed_nonce(&nonce));

        // Replayed nonce fails closed after restart.
        let replay_req = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "vault.read".to_owned(),
            spend_cents: 100,
            open_world: false,
            lease_nonce: Some(nonce),
            ..LeaseRequest::default()
        };
        assert_eq!(
            reopened.reserve(&replay_req).unwrap_err(),
            LeaseDenialReason::ReplayNonce
        );

        // Open-world egress remains blocked after restart.
        let egress = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "net.send".to_owned(),
            spend_cents: 0,
            open_world: true,
            ..LeaseRequest::default()
        };
        assert_eq!(
            reopened.reserve(&egress).unwrap_err(),
            LeaseDenialReason::SensitiveEgressBlocked
        );

        // Tampering with the persisted lease file MUST fail closed on open.
        let mut raw = fs::read(&state_path).expect("read persisted lease file");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&state_path, &raw).expect("write tampered lease file");
        assert!(
            SessionLeaseLedger::open_durable(SessionBudgetPolicy::default(), &state_path).is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canonical_json_cid_is_key_order_independent() {
        let a = json!({
            "z": [1, 2, { "b": true, "a": null }],
            "a": "hello",
            "m": 42
        });
        let b = json!({
            "m": 42,
            "a": "hello",
            "z": [1, 2, { "a": null, "b": true }]
        });
        let cid_a = canonical_json_cid(&a).expect("cid a");
        let cid_b = canonical_json_cid(&b).expect("cid b");
        assert_eq!(cid_a, cid_b);

        let c = json!({
            "m": 43,
            "a": "hello",
            "z": [1, 2, { "a": null, "b": true }]
        });
        let cid_c = canonical_json_cid(&c).expect("cid c");
        assert_ne!(cid_a, cid_c);
    }

    #[test]
    fn causal_journal_append_reload_torn_tail_and_tamper_detection() {
        let dir = unique_temp_dir("causal_journal");
        let journal_path = dir.join("receipts.dmr1");

        let committed_1;
        let committed_2;
        let committed_3;
        {
            let journal = CausalReceiptJournal::open(&journal_path).expect("open new journal");
            assert_eq!(journal.tip_seq().expect("tip"), 0);
            assert_eq!(journal.tip_chain_hash().expect("hash"), [0u8; 32]);

            committed_1 = journal
                .append(sample_pending(
                    "fs.read",
                    ReceiptOutcomeKind::Permit,
                    DecisionKind::Permit,
                    None,
                    LeaseSnapshot {
                        total_calls: 1,
                        ..LeaseSnapshot::default()
                    },
                ))
                .expect("append 1");
            assert_eq!(committed_1.seq(), 1);
            assert_eq!(committed_1.record.prev_chain_hash, [0u8; 32]);

            committed_2 = journal
                .append(sample_pending(
                    "net.post",
                    ReceiptOutcomeKind::Deny,
                    DecisionKind::Deny,
                    Some(DenyReason::PolicyForbid),
                    LeaseSnapshot {
                        total_calls: 1,
                        sensitivity_label: SensitivityLabel::Sensitive,
                        ..LeaseSnapshot::default()
                    },
                ))
                .expect("append 2");
            assert_eq!(committed_2.seq(), 2);
            assert_eq!(committed_2.record.prev_chain_hash, committed_1.chain_hash);

            committed_3 = journal
                .append(sample_pending(
                    "shell.exec",
                    ReceiptOutcomeKind::Quarantined,
                    DecisionKind::Deny,
                    Some(DenyReason::PolicyForbid),
                    LeaseSnapshot {
                        total_calls: 1,
                        sensitivity_label: SensitivityLabel::Sensitive,
                        ..LeaseSnapshot::default()
                    },
                ))
                .expect("append 3");
            assert_eq!(committed_3.seq(), 3);
            assert_eq!(committed_3.record.prev_chain_hash, committed_2.chain_hash);
        }

        // Verify read-only report matches exact tip.
        let report = CausalReceiptJournal::verify_file(&journal_path).expect("verify clean");
        assert_eq!(report.entry_count, 3);
        assert_eq!(report.tip_seq, 3);
        assert_eq!(report.tip_chain_hash, committed_3.chain_hash);
        assert_eq!(report.torn_tail_bytes, 0);

        // Simulate crash torn-tail partial write (valid length prefix + incomplete payload).
        let clean_len = fs::metadata(&journal_path).expect("meta").len();
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&journal_path)
                .expect("open append");
            f.write_all(&128u32.to_be_bytes()).expect("partial len");
            f.write_all(&[0xAB; 19]).expect("partial payload");
            f.sync_data().expect("sync torn tail");
        }

        // Opening recovers cleanly by truncating the 23-byte torn tail back to exact frame 3.
        let recovered = CausalReceiptJournal::open(&journal_path).expect("recover torn tail");
        assert_eq!(recovered.torn_tail_bytes_truncated(), 23);
        assert_eq!(recovered.tip_seq().expect("tip"), 3);
        assert_eq!(
            recovered.tip_chain_hash().expect("hash"),
            committed_3.chain_hash
        );
        assert_eq!(
            fs::metadata(&journal_path)
                .expect("meta after recovery")
                .len(),
            clean_len
        );

        // Appending after recovery continues cleanly at seq = 4.
        let committed_4 = recovered
            .append(sample_pending(
                "db.query",
                ReceiptOutcomeKind::Timeout,
                DecisionKind::Deny,
                Some(DenyReason::PolicyForbid),
                LeaseSnapshot::default(),
            ))
            .expect("append 4");
        assert_eq!(committed_4.seq(), 4);
        assert_eq!(committed_4.record.prev_chain_hash, committed_3.chain_hash);
        drop(recovered);

        // Flip a single bit inside a committed frame (mid-journal tamper) -> MUST fail closed!
        let mut tampered = fs::read(&journal_path).expect("read journal");
        let flip_idx = RECEIPT_JOURNAL_MAGIC.len() + 12;
        tampered[flip_idx] ^= 0x04;
        fs::write(&journal_path, &tampered).expect("write tampered");

        let verify_err = CausalReceiptJournal::verify_file(&journal_path).unwrap_err();
        assert!(
            matches!(verify_err, GuardError::Protocol(_)),
            "expected GuardError::Protocol on tampered frame, got {verify_err:?}"
        );
        let open_err = CausalReceiptJournal::open(&journal_path).unwrap_err();
        assert!(
            matches!(open_err, GuardError::Protocol(_)),
            "expected GuardError::Protocol on tampered open, got {open_err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn causal_journal_complete_outcome_coverage_in_memory() {
        let journal = CausalReceiptJournal::in_memory();
        let outcomes = [
            (ReceiptOutcomeKind::Permit, DecisionKind::Permit, None),
            (
                ReceiptOutcomeKind::Deny,
                DecisionKind::Deny,
                Some(DenyReason::PolicyForbid),
            ),
            (
                ReceiptOutcomeKind::Quarantined,
                DecisionKind::Deny,
                Some(DenyReason::PolicyForbid),
            ),
            (
                ReceiptOutcomeKind::SchemaInvalid,
                DecisionKind::Deny,
                Some(DenyReason::PolicyForbid),
            ),
            (
                ReceiptOutcomeKind::LeaseDenied,
                DecisionKind::Deny,
                Some(DenyReason::PolicyForbid),
            ),
            (
                ReceiptOutcomeKind::UpstreamError,
                DecisionKind::Permit,
                None,
            ),
            (ReceiptOutcomeKind::Timeout, DecisionKind::Permit, None),
            (
                ReceiptOutcomeKind::AuditWouldDeny,
                DecisionKind::Permit,
                Some(DenyReason::PolicyForbid),
            ),
        ];

        let mut expected_prev = [0u8; 32];
        for (idx, (outcome, decision, deny_reason)) in outcomes.iter().enumerate() {
            let snap = LeaseSnapshot {
                total_calls: (idx + 1) as u64,
                ..LeaseSnapshot::default()
            };
            let committed = journal
                .append(sample_pending(
                    &format!("tool.{idx}"),
                    *outcome,
                    *decision,
                    *deny_reason,
                    snap,
                ))
                .expect("append outcome");
            assert_eq!(committed.seq(), (idx + 1) as u64);
            assert_eq!(committed.record.prev_chain_hash, expected_prev);
            assert_eq!(committed.record.outcome, *outcome);
            assert_eq!(committed.record.decision, *decision);
            assert_eq!(committed.record.deny_reason, *deny_reason);
            expected_prev = committed.chain_hash;
        }

        let all = journal.read_all().expect("read all");
        assert_eq!(all.len(), outcomes.len());
        assert_eq!(journal.tip_seq().expect("tip"), outcomes.len() as u64);
        assert_eq!(journal.tip_chain_hash().expect("tip hash"), expected_prev);
    }

    #[test]
    fn local_read_only_elevation_and_monotonic_snapshot_reconciliation() {
        let policy = SessionBudgetPolicy {
            max_total_calls: 10,
            max_open_world_calls: 10,
            enforce_taint_egress_confinement: true,
            sensitive_tool_names: BTreeSet::new(),
            elevate_on_local_read_only: true,
            ..SessionBudgetPolicy::default()
        };
        let ledger = SessionLeaseLedger::new(policy);

        // Open-world read-only call does NOT trigger local-read-only elevation.
        let remote_read = LeaseRequest {
            server_id: "srv-web".to_owned(),
            tool_name: "web.get".to_owned(),
            open_world: true,
            read_only: true,
            ..LeaseRequest::default()
        };
        let lease_remote = ledger.reserve(&remote_read).expect("remote read");
        let after_remote = ledger
            .complete_lease(lease_remote, None)
            .expect("complete remote");
        assert_eq!(after_remote.sensitivity_label, SensitivityLabel::Public);

        // Local read-only call (`read_only && !open_world`) elevates sensitivity.
        let local_read = LeaseRequest {
            server_id: "srv-fs".to_owned(),
            tool_name: "fs.read_file".to_owned(),
            open_world: false,
            read_only: true,
            ..LeaseRequest::default()
        };
        let lease_local = ledger.reserve(&local_read).expect("local read");
        let after_local = ledger
            .complete_lease(lease_local, None)
            .expect("complete local");
        assert_eq!(after_local.sensitivity_label, SensitivityLabel::Sensitive);
        assert_eq!(after_local.session_call_count(), 2);
        assert_eq!(after_local.session_spend_cents(), 0);
        assert!(after_local.session_tainted());

        // Reconciling with a higher snapshot advances counters monotonically without downgrading taint.
        let mut higher_tools = BTreeMap::new();
        higher_tools.insert("fs.read_file".to_owned(), 5);
        let recovered = LeaseSnapshot {
            total_calls: 6,
            tool_calls: higher_tools,
            cumulative_spend_cents: 450,
            open_world_calls: 3,
            sensitivity_label: SensitivityLabel::Public,
        };
        let merged = ledger
            .reconcile_monotonic_snapshot(&recovered)
            .expect("reconcile higher");
        assert_eq!(merged.total_calls, 6);
        assert_eq!(merged.calls_for_tool("fs.read_file"), 5);
        assert_eq!(merged.cumulative_spend_cents, 450);
        assert_eq!(merged.open_world_calls, 3);
        assert_eq!(merged.sensitivity_label, SensitivityLabel::Sensitive);

        // Negative spend snapshot is rejected fail-closed.
        let bad_snap = LeaseSnapshot {
            cumulative_spend_cents: -1,
            ..LeaseSnapshot::default()
        };
        assert!(matches!(
            ledger.reconcile_monotonic_snapshot(&bad_snap),
            Err(GuardError::Protocol(_))
        ));
    }

    #[test]
    fn causal_journal_rejects_corrupt_header_oversized_frame_and_recovers_zero_tail() {
        let dir = unique_temp_dir("journal_edge_cases");
        let path = dir.join("edge.dmr1");

        let committed_1;
        {
            let journal = CausalReceiptJournal::open(&path).expect("open");
            committed_1 = journal
                .append(sample_pending(
                    "fs.list",
                    ReceiptOutcomeKind::Permit,
                    DecisionKind::Permit,
                    None,
                    LeaseSnapshot::default(),
                ))
                .expect("append 1");
        }

        // Zero-filled trailing block (simulated power-loss unwritten tail) recovers cleanly.
        {
            let mut f = OpenOptions::new().append(true).open(&path).expect("open");
            f.write_all(&[0u8; 16]).expect("write zeros");
            f.sync_data().expect("sync");
        }
        let recovered = CausalReceiptJournal::open(&path).expect("recover zero tail");
        assert_eq!(recovered.torn_tail_bytes_truncated(), 16);
        assert_eq!(recovered.tip_seq().expect("tip"), 1);
        assert_eq!(
            recovered.tip_chain_hash().expect("hash"),
            committed_1.chain_hash
        );
        drop(recovered);

        // Appending an oversized frame length header MUST fail closed (not silently truncate).
        let clean_bytes = fs::read(&path).expect("read clean");
        {
            let mut oversized = clean_bytes.clone();
            let bad_len = (MAX_RECEIPT_FRAME_BYTES as u32) + 1;
            oversized.extend_from_slice(&bad_len.to_be_bytes());
            oversized.extend_from_slice(&[0x11; 8]);
            fs::write(&path, &oversized).expect("write oversized");
        }
        assert!(matches!(
            CausalReceiptJournal::verify_file(&path),
            Err(GuardError::Protocol(_))
        ));
        assert!(matches!(
            CausalReceiptJournal::open(&path),
            Err(GuardError::Protocol(_))
        ));

        // Corrupting the 4-byte DMR1 magic header MUST fail closed.
        {
            let mut bad_magic = clean_bytes;
            bad_magic[0] ^= 0xFF;
            fs::write(&path, &bad_magic).expect("write bad magic");
        }
        assert!(matches!(
            CausalReceiptJournal::verify_file(&path),
            Err(GuardError::Protocol(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canonical_json_cid_rejects_excessive_nesting_depth() {
        let mut val = json!("leaf");
        for _ in 0..=MAX_CANONICAL_JSON_DEPTH {
            val = json!({ "nested": val });
        }
        let err = canonical_json_cid(&val).unwrap_err();
        assert!(matches!(err, GuardError::Protocol(_)));
    }

    #[test]
    fn i7_cyclic_thrash_and_morse_spend_gate_in_lease_ledger() {
        // 1. Default policy (`max_cyclic_thrash_repeats: None`, `morse_spend_gate: None`)
        //    preserves 100% backward compatibility (repeated read-only calls & big spend jumps pass).
        let legacy_ledger = SessionLeaseLedger::new(SessionBudgetPolicy::default());
        let ro_req = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "read_status".to_owned(),
            open_world: false,
            read_only: true,
            args_cid: Some(blake3_cid(b"test", b"same")),
            ..LeaseRequest::default()
        };
        for _ in 0..6 {
            legacy_ledger
                .reserve(&ro_req)
                .expect("legacy policy allows repeats");
        }

        // 2. Enabling `max_cyclic_thrash_repeats: Some(2)` quarantines period-1 & period-2 loops
        //    without mutating session counters, while mutating calls or changing args/progress pass.
        let thrash_policy = SessionBudgetPolicy {
            max_cyclic_thrash_repeats: Some(2),
            ..SessionBudgetPolicy::default()
        };
        let ledger = SessionLeaseLedger::new(thrash_policy);
        let req_a = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "read_a".to_owned(),
            open_world: false,
            read_only: true,
            args_cid: Some(blake3_cid(b"args", b"a")),
            ..LeaseRequest::default()
        };
        let req_b = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "read_b".to_owned(),
            open_world: false,
            read_only: true,
            args_cid: Some(blake3_cid(b"args", b"b")),
            ..LeaseRequest::default()
        };
        // A -> B -> A -> B -> A allowed; 6th call B completes 3rd cycle (2 repeats) -> quarantined.
        for r in [&req_a, &req_b, &req_a, &req_b, &req_a] {
            ledger.reserve(r).expect("below repeat cap");
        }
        let snap_before = ledger.snapshot();
        assert_eq!(
            ledger.reserve(&req_b).unwrap_err(),
            LeaseDenialReason::CyclicThrashQuarantined {
                period_k: 2,
                cycle_count: 3,
            }
        );
        // Denied call leaves counters completely unchanged.
        assert_eq!(ledger.snapshot(), snap_before);

        // Causal progress via state_progress_digest breaks the loop cleanly.
        let mut progressing = req_b.clone();
        progressing.state_progress_digest = Some(blake3_cid(b"progress", b"step-2"));
        ledger
            .reserve(&progressing)
            .expect("progressing digest allowed");

        // 3. Enabling `morse_spend_gate` defers sudden single-call spend spikes, rejects isolated
        //    spikes on return to baseline, and permits sustained step maneuvers on confirmation.
        let morse_policy = SessionBudgetPolicy {
            morse_spend_gate: Some(MorseSpendGateConfig {
                chi2_integer_ratio: 4,
                min_baseline_delta: 100,
                ewma_shift: 3,
                enforce_pending_hold: true,
                initial_baseline_spend: None,
            }),
            ..SessionBudgetPolicy::default()
        };
        let spend_ledger = SessionLeaseLedger::new(morse_policy);
        let pay = |cents: i64, declassified: bool| LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "pay".to_owned(),
            spend_cents: cents,
            open_world: false,
            read_only: false,
            declassified_by_policy: declassified,
            ..LeaseRequest::default()
        };
        spend_ledger.reserve(&pay(100, false)).expect("baseline");
        spend_ledger.reserve(&pay(110, false)).expect("nominal");
        let snap_pre_spike = spend_ledger.snapshot();
        // Sudden jump to 50_000 is deferred without charging budget.
        assert_eq!(
            spend_ledger.reserve(&pay(50_000, false)).unwrap_err(),
            LeaseDenialReason::MorseSpendImpulseDeferred {
                proposed_spend_cents: 50_000,
                baseline_spend_cents: 110,
            }
        );
        assert_eq!(spend_ledger.snapshot(), snap_pre_spike);
        // Return to 105 rejects the isolated spike and succeeds.
        spend_ledger
            .reserve(&pay(105, false))
            .expect("spike rejected, nominal call permitted");
        assert_eq!(spend_ledger.snapshot().cumulative_spend_cents, 315);

        // Sustained step change: first 20_000 deferred, second 20_000 confirmed and charged once.
        assert_eq!(
            spend_ledger.reserve(&pay(20_000, false)).unwrap_err(),
            LeaseDenialReason::MorseSpendImpulseDeferred {
                proposed_spend_cents: 20_000,
                baseline_spend_cents: 105,
            }
        );
        spend_ledger
            .reserve(&pay(20_000, false))
            .expect("sustained step confirmed");
        assert_eq!(spend_ledger.snapshot().cumulative_spend_cents, 20_315);

        // Policy pre-authorized jump bypasses PendingImpulse hold immediately.
        spend_ledger
            .reserve(&pay(500_000, true))
            .expect("pre-authorized jump allowed immediately");
        assert_eq!(spend_ledger.snapshot().cumulative_spend_cents, 520_315);
    }

    #[test]
    fn i7_zero_spend_calls_do_not_clobber_pending_morse_spend_gate() {
        let policy = SessionBudgetPolicy {
            morse_spend_gate: Some(MorseSpendGateConfig {
                chi2_integer_ratio: 4,
                min_baseline_delta: 100,
                ewma_shift: 3,
                enforce_pending_hold: true,
                initial_baseline_spend: None,
            }),
            ..SessionBudgetPolicy::default()
        };
        let ledger = SessionLeaseLedger::new(policy);

        let pay = |cents: i64| LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "pay".to_owned(),
            spend_cents: cents,
            open_world: false,
            read_only: false,
            ..LeaseRequest::default()
        };
        let read_only_zero = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "read_status".to_owned(),
            spend_cents: 0,
            open_world: false,
            read_only: true,
            ..LeaseRequest::default()
        };

        // Establish 10_000 cent baseline.
        ledger.reserve(&pay(10_000)).expect("baseline 10_000");
        // Trigger PendingImpulse on sudden jump to 500_000.
        assert_eq!(
            ledger.reserve(&pay(500_000)).unwrap_err(),
            LeaseDenialReason::MorseSpendImpulseDeferred {
                proposed_spend_cents: 500_000,
                baseline_spend_cents: 10_000,
            }
        );

        // Interleaved zero-spend read-only calls must succeed AND leave Morse baseline/pending intact.
        ledger
            .reserve(&read_only_zero)
            .expect("zero-spend call passes");
        ledger
            .reserve(&read_only_zero)
            .expect("second zero-spend call passes");

        // Returning to baseline 10_000 resolves the pending 500_000 spike cleanly without false denial!
        ledger
            .reserve(&pay(10_000))
            .expect("baseline 10_000 must not be falsely denied after zero-spend calls");
        assert_eq!(ledger.snapshot().cumulative_spend_cents, 20_000);
    }

    #[test]
    fn i7_dyadic_banach_guard_in_lease_ledger() {
        // 1. Default policy leaves dyadic_banach_metrics() == None for 100% DMR1 wire parity.
        let default_ledger = SessionLeaseLedger::new(SessionBudgetPolicy::default());
        assert_eq!(default_ledger.dyadic_banach_metrics(), None);

        // 2. Enabling dyadic_banach_gate quarantines k = 5 zero-sink loop without mutating
        //    session counters or consuming nonces.
        let policy = SessionBudgetPolicy {
            dyadic_banach_gate: Some(DyadicBanachConfig::default()),
            ..SessionBudgetPolicy::default()
        };
        let thrash_ledger = SessionLeaseLedger::new(policy.clone());
        assert_eq!(thrash_ledger.dyadic_banach_metrics(), Some((0, 0)));

        let mut quarantined_nonce = None;
        let mut snap_before_quarantine = None;
        for step in 0..15u64 {
            let slot = step % 5;
            let nonce = blake3_cid(b"banach-thrash-nonce", &step.to_le_bytes());
            let req = LeaseRequest {
                server_id: "srv".to_owned(),
                tool_name: format!("read_{slot}"),
                open_world: false,
                read_only: true,
                lease_nonce: Some(nonce),
                args_cid: Some(blake3_cid(b"banach-args", &slot.to_le_bytes())),
                ..LeaseRequest::default()
            };
            let snap_pre = thrash_ledger.snapshot();
            match thrash_ledger.reserve(&req) {
                Ok(_) => {}
                Err(LeaseDenialReason::BanachQuasiPeriodicQuarantined {
                    heterochiral_enstrophy,
                    thrash_collar,
                }) => {
                    assert!(heterochiral_enstrophy > thrash_collar);
                    snap_before_quarantine = Some(snap_pre);
                    quarantined_nonce = Some(nonce);
                    break;
                }
                Err(other) => panic!("unexpected denial on k=5 thrash: {other:?}"),
            }
        }
        let q_nonce = quarantined_nonce.expect("k=5 zero-sink loop must be quarantined");
        assert_eq!(thrash_ledger.snapshot(), snap_before_quarantine.unwrap());
        assert!(
            !thrash_ledger.has_consumed_nonce(&q_nonce),
            "denied lease must not consume nonce"
        );

        // 3. Multi-scale spend staircase triggers BanachSpendImpulseDeferred without mutating
        //    counters or nonces, and pre-authorized call (`declassified_by_policy = true`) passes.
        let spend_ledger = SessionLeaseLedger::new(policy);
        let mut deferred_cents = None;
        let mut deferred_nonce = None;
        let mut snap_before_defer = None;
        for step in 0..12i64 {
            let cents = 100 + step * 250;
            let nonce = blake3_cid(b"banach-spend-nonce", &step.to_le_bytes());
            let req = LeaseRequest {
                server_id: "srv".to_owned(),
                tool_name: "pay".to_owned(),
                spend_cents: cents,
                open_world: false,
                read_only: false,
                lease_nonce: Some(nonce),
                ..LeaseRequest::default()
            };
            let snap_pre = spend_ledger.snapshot();
            match spend_ledger.reserve(&req) {
                Ok(_) => {
                    let (peak, chirality) = spend_ledger
                        .dyadic_banach_metrics()
                        .expect("metrics enabled");
                    assert!(peak > 0);
                    assert!(chirality > 0);
                }
                Err(LeaseDenialReason::BanachSpendImpulseDeferred {
                    besov_peak,
                    spend_banach_cap,
                }) => {
                    assert!(besov_peak > spend_banach_cap);
                    deferred_cents = Some(cents);
                    deferred_nonce = Some(nonce);
                    snap_before_defer = Some(snap_pre);
                    break;
                }
                Err(other) => panic!("unexpected denial on spend staircase: {other:?}"),
            }
        }
        let d_cents = deferred_cents.expect("spend staircase must trigger Banach deferral");
        let d_nonce = deferred_nonce.unwrap();
        assert_eq!(spend_ledger.snapshot(), snap_before_defer.unwrap());
        assert!(!spend_ledger.has_consumed_nonce(&d_nonce));

        // Pre-authorized retry with the same unconsumed nonce succeeds.
        let pre_auth_req = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "pay".to_owned(),
            spend_cents: d_cents,
            open_world: false,
            read_only: false,
            declassified_by_policy: true,
            lease_nonce: Some(d_nonce),
            ..LeaseRequest::default()
        };
        spend_ledger
            .reserve(&pre_auth_req)
            .expect("pre-authorized spend bypasses Banach deferral");
        assert!(spend_ledger.has_consumed_nonce(&d_nonce));
    }
}
