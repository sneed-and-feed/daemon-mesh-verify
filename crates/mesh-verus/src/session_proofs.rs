#![forbid(unsafe_code)]
//! Unbounded Verus proofs for `AuthSessionMachine` and `WitnessSessionMachine`,
//! mirroring `crates/mesh-codec/src/session.rs`.
//!
//! Proves directly on executable Rust over unbounded cache sizes, blob lists,
//! and arbitrary event sequences:
//! 1. `AuthSessionMachine`:
//!    - Strict cache non-interference on abort, hash-mismatch, or policy deny (`cache' == cache`).
//!    - Terminal-state absorption across arbitrary finite event sequences of unbounded length.
//! 2. `WitnessSessionMachine`:
//!    - At-most-once receipt emission per session and per echo counter (`receipt_count <= 1`).
//!    - Strict temporal RTT bound (`t1 >= t0 && t1 - t0 <= max_bound_rtt_ns`) on every state
//!      reaching `Terminated(WitnessOutcome::Receipt)`, preserved across arbitrary event sequences.

use vstd::prelude::*;

verus! {

// ===========================================================================
// Part 1: AuthSessionMachine (`DAEMON_AUTH_ALPN`)
// ===========================================================================

/// State of a `DAEMON_AUTH_ALPN` capability-admission session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSessionState {
    /// Initial state awaiting Warm or Cold invocation frame.
    Idle,
    /// Warm invocation had cache misses; waiting for HydrateBlobs on the same stream.
    AwaitingHydration {
        required_cids: Vec<u64>,
        missing_cids: Vec<u64>,
        pending_admit_permits: bool,
    },
    /// Absorbing terminal state after emitting PolicyReceipt.
    Terminated { permit: bool },
}

/// Input events driving [`AuthSessionMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSessionEvent {
    /// Received Warm invocation requiring `required_cids`, with admission outcome `admit_permits`.
    RecvWarm {
        required_cids: Vec<u64>,
        admit_permits: bool,
    },
    /// Received Cold self-contained invocation with artifacts `required_cids`.
    RecvCold {
        required_cids: Vec<u64>,
        admit_permits: bool,
    },
    /// Received HydrateBlobs carrying `(claimed_cid, actual_digest)` pairs.
    RecvHydrate { provided_blobs: Vec<(u64, u64)> },
    /// Received an unexpected, malformed, or out-of-order frame (abort).
    RecvUnexpected,
}

/// Deterministic Mealy output produced by [`AuthSessionMachine::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSessionOutput {
    /// Emit NeedCidResponse requesting the missing CIDs on the same stream.
    NeedCids(Vec<u64>),
    /// Emit terminal PolicyReceipt with admission outcome `permit`.
    Receipt { permit: bool },
    /// Session was already terminated; event was ignored with zero state or cache effect.
    Ignored,
}

/// Pure deterministic Mealy machine for `DAEMON_AUTH_ALPN` 1-RTT hydration and cache admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSessionMachine {
    pub state: AuthSessionState,
    pub cache: Vec<u64>,
    pub cache_mutated: bool,
}

/// Spec predicate: `v` contains `x`.
pub open spec fn spec_seq_contains_u64(s: Seq<u64>, x: u64) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]) == x
}

/// Spec predicate: `provided_blobs` contains a blob whose actual digest equals `cid`.
pub open spec fn spec_blobs_cover_cid(provided_blobs: Seq<(u64, u64)>, cid: u64) -> bool {
    exists|i: int| 0 <= i < provided_blobs.len() && (#[trigger] provided_blobs[i]).1 == cid
}

/// Spec predicate: `provided_blobs` provides exact count parity and digest-verified matches
/// (`actual_digest == claimed_cid`) covering every CID in `missing_cids`.
pub open spec fn spec_verify_hydration_blobs(
    missing_cids: Seq<u64>,
    provided_blobs: Seq<(u64, u64)>,
) -> bool {
    provided_blobs.len() == missing_cids.len()
        && (forall|i: int|
            0 <= i < provided_blobs.len() ==> (#[trigger] provided_blobs[i]).1
                == provided_blobs[i].0)
        && (forall|j: int|
            0 <= j < missing_cids.len() ==> spec_blobs_cover_cid(
                provided_blobs,
                #[trigger] missing_cids[j],
            ))
}

/// Spec predicate: `provided_blobs` has at least one digest mismatch (`claimed != actual`).
pub open spec fn spec_has_hash_mismatch(provided_blobs: Seq<(u64, u64)>) -> bool {
    exists|i: int|
        0 <= i < provided_blobs.len()
            && (#[trigger] provided_blobs[i]).0 != provided_blobs[i].1
}

/// Spec predicate: whether an `AuthSessionState` is in the absorbing `Terminated` state.
pub open spec fn spec_auth_is_terminated(st: AuthSessionState) -> bool {
    match st {
        AuthSessionState::Terminated { .. } => true,
        AuthSessionState::Idle | AuthSessionState::AwaitingHydration { .. } => false,
    }
}

/// Spec predicate: whether an `AuthSessionOutput` is a permitting receipt.
pub open spec fn spec_output_is_permit(out: AuthSessionOutput) -> bool {
    match out {
        AuthSessionOutput::Receipt { permit: true } => true,
        _ => false,
    }
}

/// Executable membership test over an unbounded `u64` slice.
pub fn slice_contains_u64(xs: &[u64], target: u64) -> (found: bool)
    ensures
        found <==> spec_seq_contains_u64(xs@, target),
{
    let mut i: usize = 0;
    while i < xs.len()
        invariant
            0 <= i <= xs@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] xs@[k]) != target,
        decreases xs@.len() - i,
    {
        if xs[i] == target {
            assert(xs@[i as int] == target);
            return true;
        }
        i = i + 1;
    }
    false
}

/// Clone a `Vec<u64>` with an explicit sequence equality postcondition.
pub fn clone_u64_vec(src: &[u64]) -> (dst: Vec<u64>)
    ensures
        dst@ == src@,
{
    let mut dst: Vec<u64> = Vec::new();
    let mut i: usize = 0;
    while i < src.len()
        invariant
            0 <= i <= src@.len(),
            dst@.len() == i,
            forall|k: int| 0 <= k < i ==> dst@[k] == src@[k],
        decreases src@.len() - i,
    {
        dst.push(src[i]);
        i = i + 1;
    }
    proof {
        assert(dst@ =~= src@);
    }
    dst
}

/// Verify that `provided_blobs` supplies an exact digest-verified match (`actual_digest == claimed_cid`)
/// for every CID in `missing_cids` with exact count parity.
pub fn verify_hydration_blobs(missing_cids: &[u64], provided_blobs: &[(u64, u64)]) -> (ok: bool)
    ensures
        ok <==> spec_verify_hydration_blobs(missing_cids@, provided_blobs@),
        spec_has_hash_mismatch(provided_blobs@) ==> !ok,
{
    if provided_blobs.len() != missing_cids.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < provided_blobs.len()
        invariant
            0 <= i <= provided_blobs@.len(),
            provided_blobs@.len() == missing_cids@.len(),
            forall|k: int|
                0 <= k < i ==> (#[trigger] provided_blobs@[k]).1 == provided_blobs@[k].0,
        decreases provided_blobs@.len() - i,
    {
        let pair = provided_blobs[i];
        if pair.1 != pair.0 {
            assert(provided_blobs@[i as int].1 != provided_blobs@[i as int].0);
            return false;
        }
        i = i + 1;
    }

    let mut j: usize = 0;
    while j < missing_cids.len()
        invariant
            0 <= j <= missing_cids@.len(),
            provided_blobs@.len() == missing_cids@.len(),
            forall|k: int|
                0 <= k < provided_blobs@.len() ==> (#[trigger] provided_blobs@[k]).1
                    == provided_blobs@[k].0,
            forall|m: int|
                0 <= m < j ==> spec_blobs_cover_cid(provided_blobs@, #[trigger] missing_cids@[m]),
        decreases missing_cids@.len() - j,
    {
        let req = missing_cids[j];
        let mut found = false;
        let mut k: usize = 0;
        while k < provided_blobs.len()
            invariant
                0 <= k <= provided_blobs@.len(),
                found ==> spec_blobs_cover_cid(provided_blobs@, req),
                !found ==> forall|idx: int|
                    0 <= idx < k ==> (#[trigger] provided_blobs@[idx]).1 != req,
            decreases provided_blobs@.len() - k,
        {
            if provided_blobs[k].1 == req {
                found = true;
                assert(provided_blobs@[k as int].1 == req);
            }
            k = k + 1;
        }
        if !found {
            assert(!spec_blobs_cover_cid(provided_blobs@, missing_cids@[j as int]));
            return false;
        }
        j = j + 1;
    }
    true
}

impl AuthSessionMachine {
    /// Create a fresh `Idle` auth session seeded with deduplicated `initial_cache`.
    pub fn new(initial_cache: &[u64]) -> (s: Self)
        ensures
            s.state == AuthSessionState::Idle,
            !s.cache_mutated,
    {
        let mut cache: Vec<u64> = Vec::new();
        let mut i: usize = 0;
        while i < initial_cache.len()
            invariant
                0 <= i <= initial_cache@.len(),
            decreases initial_cache@.len() - i,
        {
            let cid = initial_cache[i];
            if !slice_contains_u64(cache.as_slice(), cid) {
                cache.push(cid);
            }
            i = i + 1;
        }
        AuthSessionMachine {
            state: AuthSessionState::Idle,
            cache,
            cache_mutated: false,
        }
    }

    /// Return `true` iff the session has reached `Terminated`.
    pub fn is_terminated(&self) -> (res: bool)
        ensures
            res <==> spec_auth_is_terminated(self.state),
    {
        match self.state {
            AuthSessionState::Terminated { .. } => true,
            AuthSessionState::Idle | AuthSessionState::AwaitingHydration { .. } => false,
        }
    }

    /// Return `true` iff the session terminated with `permit == true`.
    pub fn is_permitted(&self) -> (res: bool)
        ensures
            res <==> (self.state == AuthSessionState::Terminated { permit: true }),
    {
        match self.state {
            AuthSessionState::Terminated { permit } => permit,
            AuthSessionState::Idle | AuthSessionState::AwaitingHydration { .. } => false,
        }
    }

    fn insert_unique_cid(&mut self, cid: u64)
        ensures
            old(self).state == final(self).state,
            spec_seq_contains_u64(final(self).cache@, cid),
    {
        if !slice_contains_u64(self.cache.as_slice(), cid) {
            self.cache.push(cid);
            self.cache_mutated = true;
            assert(self.cache@[self.cache@.len() - 1] == cid);
        }
    }

    /// Advance the session automaton by one input event and return its deterministic output.
    ///
    /// Directly proves:
    /// - Terminal-state absorption: if already `Terminated`, state and cache are completely unchanged.
    /// - Strict cache non-interference: on ANY abort (`RecvUnexpected`), hash-mismatch, policy deny,
    ///   or non-permitting output, `final(self).cache@ == old(self).cache@` and `final(self).cache_mutated == old(self).cache_mutated`.
    pub fn step(&mut self, event: AuthSessionEvent) -> (out: AuthSessionOutput)
        ensures
            // 1. Terminal-state absorption (single step):
            spec_auth_is_terminated(old(self).state) ==> (
                final(self).state == old(self).state
                    && final(self).cache@ == old(self).cache@
                    && final(self).cache_mutated == old(self).cache_mutated
                    && out == AuthSessionOutput::Ignored
            ),
            // 2. General cache non-interference: cache mutates ONLY when emitting Receipt { permit: true }.
            !spec_output_is_permit(out) ==> (
                final(self).cache@ == old(self).cache@
                    && final(self).cache_mutated == old(self).cache_mutated
            ),
            // 3. Explicit abort non-interference:
            event == AuthSessionEvent::RecvUnexpected ==> (
                final(self).cache@ == old(self).cache@
                    && final(self).cache_mutated == old(self).cache_mutated
                    && spec_auth_is_terminated(final(self).state)
            ),
            // 4. Explicit hash-mismatch non-interference on hydration:
            match (&old(self).state, &event) {
                (
                    AuthSessionState::AwaitingHydration {
                        missing_cids,
                        pending_admit_permits,
                        ..
                    },
                    AuthSessionEvent::RecvHydrate { provided_blobs },
                ) => {
                    (spec_has_hash_mismatch(provided_blobs@)
                        || !spec_verify_hydration_blobs(missing_cids@, provided_blobs@)
                        || !*pending_admit_permits) ==> (
                        out == AuthSessionOutput::Receipt { permit: false }
                            && final(self).state == AuthSessionState::Terminated { permit: false }
                            && final(self).cache@ == old(self).cache@
                            && final(self).cache_mutated == old(self).cache_mutated
                    )
                }
                _ => true,
            },
            // 5. Explicit policy-deny non-interference on Idle Warm/Cold:
            match (&old(self).state, &event) {
                (
                    AuthSessionState::Idle,
                    AuthSessionEvent::RecvCold { admit_permits: false, .. },
                ) => {
                    out == AuthSessionOutput::Receipt { permit: false }
                        && final(self).state == AuthSessionState::Terminated { permit: false }
                        && final(self).cache@ == old(self).cache@
                        && final(self).cache_mutated == old(self).cache_mutated
                }
                (
                    AuthSessionState::Idle,
                    AuthSessionEvent::RecvWarm { admit_permits: false, .. },
                ) => {
                    final(self).cache@ == old(self).cache@
                        && final(self).cache_mutated == old(self).cache_mutated
                }
                _ => true,
            },
    {
        match &self.state {
            AuthSessionState::Terminated { .. } => AuthSessionOutput::Ignored,

            AuthSessionState::Idle => match event {
                AuthSessionEvent::RecvWarm {
                    required_cids,
                    admit_permits,
                } => {
                    let mut missing_cids: Vec<u64> = Vec::new();
                    let mut i: usize = 0;
                    while i < required_cids.len()
                        invariant
                            0 <= i <= required_cids@.len(),
                            self.state == old(self).state,
                            self.cache@ == old(self).cache@,
                            self.cache_mutated == old(self).cache_mutated,
                        decreases required_cids@.len() - i,
                    {
                        let cid = required_cids[i];
                        if !slice_contains_u64(self.cache.as_slice(), cid)
                            && !slice_contains_u64(missing_cids.as_slice(), cid)
                        {
                            missing_cids.push(cid);
                        }
                        i = i + 1;
                    }
                    if missing_cids.len() == 0 {
                        self.state = AuthSessionState::Terminated {
                            permit: admit_permits,
                        };
                        AuthSessionOutput::Receipt {
                            permit: admit_permits,
                        }
                    } else {
                        let out_missing = clone_u64_vec(missing_cids.as_slice());
                        self.state = AuthSessionState::AwaitingHydration {
                            required_cids,
                            missing_cids,
                            pending_admit_permits: admit_permits,
                        };
                        AuthSessionOutput::NeedCids(out_missing)
                    }
                }
                AuthSessionEvent::RecvCold {
                    required_cids,
                    admit_permits,
                } => {
                    if admit_permits {
                        let mut i: usize = 0;
                        while i < required_cids.len()
                            invariant
                                0 <= i <= required_cids@.len(),
                                self.state == old(self).state,
                            decreases required_cids@.len() - i,
                        {
                            self.insert_unique_cid(required_cids[i]);
                            i = i + 1;
                        }
                    }
                    self.state = AuthSessionState::Terminated {
                        permit: admit_permits,
                    };
                    AuthSessionOutput::Receipt {
                        permit: admit_permits,
                    }
                }
                AuthSessionEvent::RecvHydrate { .. } | AuthSessionEvent::RecvUnexpected => {
                    self.state = AuthSessionState::Terminated { permit: false };
                    AuthSessionOutput::Receipt { permit: false }
                }
            },

            AuthSessionState::AwaitingHydration {
                missing_cids,
                pending_admit_permits,
                ..
            } => {
                let missing_snapshot = clone_u64_vec(missing_cids.as_slice());
                let admit_permits = *pending_admit_permits;
                match event {
                    AuthSessionEvent::RecvHydrate { provided_blobs } => {
                        let hydration_valid = verify_hydration_blobs(
                            missing_snapshot.as_slice(),
                            provided_blobs.as_slice(),
                        );
                        if hydration_valid && admit_permits {
                            let mut i: usize = 0;
                            while i < missing_snapshot.len()
                                invariant
                                    0 <= i <= missing_snapshot@.len(),
                                    self.state == old(self).state,
                                decreases missing_snapshot@.len() - i,
                            {
                                self.insert_unique_cid(missing_snapshot[i]);
                                i = i + 1;
                            }
                            self.state = AuthSessionState::Terminated { permit: true };
                            AuthSessionOutput::Receipt { permit: true }
                        } else {
                            // Fail closed with zero cache mutations on digest mismatch,
                            // missing/extra blobs, or policy Deny.
                            self.state = AuthSessionState::Terminated { permit: false };
                            AuthSessionOutput::Receipt { permit: false }
                        }
                    }
                    AuthSessionEvent::RecvWarm { .. }
                    | AuthSessionEvent::RecvCold { .. }
                    | AuthSessionEvent::RecvUnexpected => {
                        self.state = AuthSessionState::Terminated { permit: false };
                        AuthSessionOutput::Receipt { permit: false }
                    }
                }
            }
        }
    }
}

/// Unbounded multi-step terminal absorption proof on executable `AuthSessionMachine::step`:
/// starting from ANY `Terminated` state, stepping through ANY finite sequence `events`
/// of unbounded length `N` leaves `state`, `cache`, and `cache_mutated` completely unchanged
/// and emits `Ignored` on every step.
pub fn run_auth_trace_from_terminal(
    machine: &mut AuthSessionMachine,
    events: Vec<AuthSessionEvent>,
) -> (outputs: Vec<AuthSessionOutput>)
    requires
        spec_auth_is_terminated(old(machine).state),
    ensures
        final(machine).state == old(machine).state,
        final(machine).cache@ == old(machine).cache@,
        final(machine).cache_mutated == old(machine).cache_mutated,
        outputs@.len() == events@.len(),
        forall|i: int| 0 <= i < outputs@.len() ==> outputs@[i] == AuthSessionOutput::Ignored,
{
    let mut outputs: Vec<AuthSessionOutput> = Vec::new();
    let mut evs = events;
    let total = evs.len();
    let mut remaining = total;
    // Consume events in order via reverse-pop or index-free slice; reverse once to pop in FIFO order.
    let mut rev: Vec<AuthSessionEvent> = Vec::new();
    while evs.len() > 0
        invariant
            rev@.len() + evs@.len() == total,
        decreases evs@.len(),
    {
        if let Some(ev) = evs.pop() {
            rev.push(ev);
        }
    }
    while rev.len() > 0
        invariant
            remaining == rev@.len(),
            outputs@.len() + rev@.len() == total,
            spec_auth_is_terminated(machine.state),
            machine.state == old(machine).state,
            machine.cache@ == old(machine).cache@,
            machine.cache_mutated == old(machine).cache_mutated,
            forall|i: int| 0 <= i < outputs@.len() ==> outputs@[i] == AuthSessionOutput::Ignored,
        decreases rev@.len(),
    {
        if let Some(ev) = rev.pop() {
            let out = machine.step(ev);
            outputs.push(out);
            remaining = remaining - 1;
        }
    }
    outputs
}

/// Unbounded multi-step cache non-interference proof on executable `AuthSessionMachine::step`:
/// across ANY event trace of arbitrary length `N`, if no step emits `Receipt { permit: true }`,
/// then `final(machine).cache@ == old(machine).cache@` and `final(machine).cache_mutated == old(machine).cache_mutated`.
pub fn run_auth_trace_non_interference(
    machine: &mut AuthSessionMachine,
    events: Vec<AuthSessionEvent>,
) -> (any_permit: bool)
    ensures
        !any_permit ==> (
            final(machine).cache@ == old(machine).cache@
                && final(machine).cache_mutated == old(machine).cache_mutated
        ),
{
    let mut rev: Vec<AuthSessionEvent> = Vec::new();
    let mut evs = events;
    while evs.len() > 0
        decreases evs@.len(),
    {
        if let Some(ev) = evs.pop() {
            rev.push(ev);
        }
    }
    let mut any_permit = false;
    while rev.len() > 0
        invariant
            !any_permit ==> (
                machine.cache@ == old(machine).cache@
                    && machine.cache_mutated == old(machine).cache_mutated
            ),
        decreases rev@.len(),
    {
        if let Some(ev) = rev.pop() {
            let out = machine.step(ev);
            match out {
                AuthSessionOutput::Receipt { permit: true } => {
                    any_permit = true;
                }
                _ => {}
            }
        }
    }
    any_permit
}

// ===========================================================================
// Part 2: WitnessSessionMachine (`DAEMON_WITNESS_ALPN`)
// ===========================================================================

/// Terminal or intermediate outcome of a `DAEMON_WITNESS_ALPN` session,
/// matching `crates/mesh-codec/src/session.rs` 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessOutcome {
    /// Session has not yet terminated.
    None,
    /// Single Ed25519 proximity witness receipt issued after channel binding and RTT bound passed.
    Receipt,
    /// Rejected due to cryptographic channel-binding mismatch (`403`).
    RejectedChannelBinding,
    /// Rejected by witness policy (self-witnessing, revoked, equivocating, or bad epoch hash).
    RejectedPolicy,
    /// Rejected because timed nonce-echo RTT exceeded `max_bound_rtt_ns` (or clock regressed).
    BoundTimeout,
    /// Rejected due to unexpected frame tag, out-of-order message, or mismatched echo nonce.
    MalformedProtocol,
}

/// State of a `DAEMON_WITNESS_ALPN` distance-bounding witness session,
/// matching `crates/mesh-codec/src/session.rs` 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessSessionState {
    /// Initial state awaiting `WitnessChallenge`.
    Idle,
    /// Challenge passed channel binding and subject policy checks; ready to issue echo nonce.
    ChallengeVerified,
    /// Echo challenge sent and monotonic timer started at `t0`; awaiting `WitnessEchoResponse`.
    EchoIssued {
        echo_counter: u64,
        echo_nonce: u64,
        t0: u64,
    },
    /// Absorbing terminal state carrying the final [`WitnessOutcome`].
    Terminated(WitnessOutcome),
}

/// Input events driving [`WitnessSessionMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessSessionEvent {
    /// Step 1: received `WitnessChallenge` with channel-binding and policy check results.
    RecvChallenge {
        channel_binding_ok: bool,
        subject_valid: bool,
    },
    /// Step 2a: witness issues fresh echo challenge with `(echo_counter, echo_nonce, t0)`.
    IssueEcho {
        echo_counter: u64,
        echo_nonce: u64,
        t0: u64,
    },
    /// Step 2b: received `WitnessEchoResponse` carrying `resp_nonce` at monotonic timestamp `t1`.
    RecvEchoResponse { resp_nonce: u64, t1: u64 },
    /// Received an unexpected or malformed frame.
    RecvUnexpected,
}

/// Pure deterministic Mealy machine for `DAEMON_WITNESS_ALPN` timed nonce-echo distance bounding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessSessionMachine {
    pub state: WitnessSessionState,
    pub receipt_count: u8,
    pub max_bound_rtt_ns: u64,
    pub emitted_counter: Option<u64>,
    pub emitted_t0: Option<u64>,
    pub emitted_t1: Option<u64>,
}

/// Spec predicate: whether a `WitnessSessionState` is terminal (`Terminated(_)`).
pub open spec fn spec_witness_is_terminated(st: WitnessSessionState) -> bool {
    match st {
        WitnessSessionState::Terminated(_) => true,
        WitnessSessionState::Idle
        | WitnessSessionState::ChallengeVerified
        | WitnessSessionState::EchoIssued { .. } => false,
    }
}

/// Spec accessor mirroring `WitnessSessionMachine::outcome`.
pub open spec fn spec_witness_outcome(st: WitnessSessionState) -> WitnessOutcome {
    match st {
        WitnessSessionState::Terminated(out) => out,
        WitnessSessionState::Idle
        | WitnessSessionState::ChallengeVerified
        | WitnessSessionState::EchoIssued { .. } => WitnessOutcome::None,
    }
}

/// Inductive safety invariant for `WitnessSessionMachine`:
/// - Before `Terminated(WitnessOutcome::Receipt)` (and in any rejected terminal state):
///   `receipt_count == 0`, `emitted_counter.is_none()`, `emitted_t0.is_none()`, `emitted_t1.is_none()`.
/// - `Terminated(WitnessOutcome::None)` is unreachable.
/// - In `Terminated(WitnessOutcome::Receipt)`:
///   `receipt_count == 1`, `emitted_counter.is_some()`, `emitted_t0 == Some(t0)`,
///   `emitted_t1 == Some(t1)`, AND strict temporal RTT bound
///   `t1 >= t0 && t1 - t0 <= max_bound_rtt_ns` holds!
pub open spec fn spec_witness_inv(m: WitnessSessionMachine) -> bool {
    match m.state {
        WitnessSessionState::Idle
        | WitnessSessionState::ChallengeVerified
        | WitnessSessionState::EchoIssued { .. } => {
            m.receipt_count == 0
                && m.emitted_counter.is_none()
                && m.emitted_t0.is_none()
                && m.emitted_t1.is_none()
        }
        WitnessSessionState::Terminated(WitnessOutcome::None) => false,
        WitnessSessionState::Terminated(WitnessOutcome::RejectedChannelBinding)
        | WitnessSessionState::Terminated(WitnessOutcome::RejectedPolicy)
        | WitnessSessionState::Terminated(WitnessOutcome::BoundTimeout)
        | WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol) => {
            m.receipt_count == 0
                && m.emitted_counter.is_none()
                && m.emitted_t0.is_none()
                && m.emitted_t1.is_none()
        }
        WitnessSessionState::Terminated(WitnessOutcome::Receipt) => {
            m.receipt_count == 1
                && m.emitted_counter.is_some()
                && match (m.emitted_t0, m.emitted_t1) {
                    (Some(t0), Some(t1)) => t1 >= t0 && t1 - t0 <= m.max_bound_rtt_ns,
                    _ => false,
                }
        }
    }
}

impl WitnessSessionMachine {
    /// Create a fresh `Idle` witness session enforcing `max_bound_rtt_ns`.
    pub fn new(max_bound_rtt_ns: u64) -> (m: Self)
        ensures
            spec_witness_inv(m),
            m.state == WitnessSessionState::Idle,
            m.receipt_count == 0,
            m.max_bound_rtt_ns == max_bound_rtt_ns,
            m.emitted_counter.is_none(),
            m.emitted_t0.is_none(),
            m.emitted_t1.is_none(),
    {
        WitnessSessionMachine {
            state: WitnessSessionState::Idle,
            receipt_count: 0,
            max_bound_rtt_ns,
            emitted_counter: None,
            emitted_t0: None,
            emitted_t1: None,
        }
    }

    /// Return the terminal [`WitnessOutcome`], or [`WitnessOutcome::None`] if not yet terminated.
    pub fn outcome(&self) -> (out: WitnessOutcome)
        ensures
            out == spec_witness_outcome(self.state),
    {
        match self.state {
            WitnessSessionState::Terminated(out) => out,
            WitnessSessionState::Idle
            | WitnessSessionState::ChallengeVerified
            | WitnessSessionState::EchoIssued { .. } => WitnessOutcome::None,
        }
    }

    /// Advance the witness session automaton by one event and return the resulting state.
    ///
    /// Directly proves:
    /// - Inductive preservation of `spec_witness_inv`.
    /// - At-most-once receipt emission (`receipt_count <= 1`, monotone, never overflows).
    /// - Per-counter linearity: once a receipt is emitted for `emitted_counter`, no second
    ///   receipt can ever be emitted for the same or any other counter.
    /// - Strict temporal RTT bound (`t1 >= t0 && t1 - t0 <= max_bound_rtt_ns`) on every state
    ///   reaching `Terminated(WitnessOutcome::Receipt)`.
    /// - Terminal-state absorption.
    pub fn step(&mut self, event: WitnessSessionEvent) -> (next_state: WitnessSessionState)
        requires
            spec_witness_inv(*old(self)),
        ensures
            spec_witness_inv(*final(self)),
            next_state == final(self).state,
            final(self).max_bound_rtt_ns == old(self).max_bound_rtt_ns,
            final(self).receipt_count <= 1,
            final(self).receipt_count >= old(self).receipt_count,
            spec_witness_is_terminated(old(self).state) ==> *final(self) == *old(self),
            old(self).emitted_counter.is_some() ==> (
                final(self).receipt_count == old(self).receipt_count
                    && final(self).emitted_counter == old(self).emitted_counter
                    && final(self).state == old(self).state
            ),
            match final(self).state {
                WitnessSessionState::Terminated(WitnessOutcome::Receipt) => {
                    final(self).receipt_count == 1
                        && final(self).emitted_counter.is_some()
                        && match (final(self).emitted_t0, final(self).emitted_t1) {
                            (Some(t0), Some(t1)) => {
                                t1 >= t0 && t1 - t0 <= final(self).max_bound_rtt_ns
                            }
                            _ => false,
                        }
                }
                _ => {
                    final(self).receipt_count == 0
                        && final(self).emitted_counter.is_none()
                        && final(self).emitted_t0.is_none()
                        && final(self).emitted_t1.is_none()
                }
            },
    {
        match self.state {
            WitnessSessionState::Terminated(_) => self.state,

            WitnessSessionState::Idle => {
                self.state = match event {
                    WitnessSessionEvent::RecvChallenge {
                        channel_binding_ok,
                        subject_valid,
                    } => {
                        if !channel_binding_ok {
                            WitnessSessionState::Terminated(WitnessOutcome::RejectedChannelBinding)
                        } else if !subject_valid {
                            WitnessSessionState::Terminated(WitnessOutcome::RejectedPolicy)
                        } else {
                            WitnessSessionState::ChallengeVerified
                        }
                    }
                    WitnessSessionEvent::IssueEcho { .. }
                    | WitnessSessionEvent::RecvEchoResponse { .. }
                    | WitnessSessionEvent::RecvUnexpected => {
                        WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol)
                    }
                };
                self.state
            }

            WitnessSessionState::ChallengeVerified => {
                self.state = match event {
                    WitnessSessionEvent::IssueEcho {
                        echo_counter,
                        echo_nonce,
                        t0,
                    } => WitnessSessionState::EchoIssued {
                        echo_counter,
                        echo_nonce,
                        t0,
                    },
                    WitnessSessionEvent::RecvChallenge { .. }
                    | WitnessSessionEvent::RecvEchoResponse { .. }
                    | WitnessSessionEvent::RecvUnexpected => {
                        WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol)
                    }
                };
                self.state
            }

            WitnessSessionState::EchoIssued {
                echo_counter,
                echo_nonce,
                t0,
            } => {
                match event {
                    WitnessSessionEvent::RecvEchoResponse { resp_nonce, t1 } => {
                        if resp_nonce != echo_nonce {
                            self.state =
                                WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol);
                        } else if t1 < t0 || t1 - t0 > self.max_bound_rtt_ns {
                            self.state =
                                WitnessSessionState::Terminated(WitnessOutcome::BoundTimeout);
                        } else {
                            self.receipt_count = self.receipt_count + 1;
                            self.emitted_counter = Some(echo_counter);
                            self.emitted_t0 = Some(t0);
                            self.emitted_t1 = Some(t1);
                            self.state = WitnessSessionState::Terminated(WitnessOutcome::Receipt);
                        }
                    }
                    WitnessSessionEvent::RecvChallenge { .. }
                    | WitnessSessionEvent::IssueEcho { .. }
                    | WitnessSessionEvent::RecvUnexpected => {
                        self.state =
                            WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol);
                    }
                }
                self.state
            }
        }
    }
}

/// Unbounded trace verification for `WitnessSessionMachine`:
/// for ANY `max_bound_rtt_ns: u64` and ANY finite event sequence `events` of arbitrary length `N`:
/// - `receipt_count <= 1` at every step and at termination.
/// - Every reachable `Terminated(WitnessOutcome::Receipt)` state strictly satisfies
///   `t1 >= t0 && t1 - t0 <= max_bound_rtt_ns` and `emitted_counter.is_some()`.
/// - Once `Terminated(WitnessOutcome::Receipt)` is reached, all subsequent events in the trace
///   cannot alter state or emit another receipt.
pub fn run_witness_trace(
    max_bound_rtt_ns: u64,
    events: &[WitnessSessionEvent],
) -> (machine: WitnessSessionMachine)
    ensures
        spec_witness_inv(machine),
        machine.max_bound_rtt_ns == max_bound_rtt_ns,
        machine.receipt_count <= 1,
        match machine.state {
            WitnessSessionState::Terminated(WitnessOutcome::Receipt) => {
                machine.receipt_count == 1
                    && machine.emitted_counter.is_some()
                    && match (machine.emitted_t0, machine.emitted_t1) {
                        (Some(t0), Some(t1)) => t1 >= t0 && t1 - t0 <= max_bound_rtt_ns,
                        _ => false,
                    }
            }
            _ => machine.receipt_count == 0 && machine.emitted_counter.is_none(),
        },
{
    let mut m = WitnessSessionMachine::new(max_bound_rtt_ns);
    let mut i: usize = 0;
    while i < events.len()
        invariant
            0 <= i <= events@.len(),
            spec_witness_inv(m),
            m.max_bound_rtt_ns == max_bound_rtt_ns,
            m.receipt_count <= 1,
        decreases events@.len() - i,
    {
        let _ = m.step(events[i]);
        i = i + 1;
    }
    m
}

/// Unbounded post-receipt linearity proof: once `machine` has emitted a receipt,
/// replaying ANY unbounded slice of events `events` keeps `machine` identical with `receipt_count == 1`.
pub fn verify_witness_receipt_at_most_once(
    machine: &mut WitnessSessionMachine,
    events: &[WitnessSessionEvent],
)
    requires
        spec_witness_inv(*old(machine)),
        old(machine).state == WitnessSessionState::Terminated(WitnessOutcome::Receipt),
    ensures
        *final(machine) == *old(machine),
        final(machine).receipt_count == 1,
        spec_witness_inv(*final(machine)),
{
    let mut i: usize = 0;
    while i < events.len()
        invariant
            0 <= i <= events@.len(),
            *machine == *old(machine),
            spec_witness_inv(*machine),
            machine.receipt_count == 1,
        decreases events@.len() - i,
    {
        let _ = machine.step(events[i]);
        i = i + 1;
    }
}

} // verus!
