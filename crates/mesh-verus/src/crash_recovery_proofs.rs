#![forbid(unsafe_code)]
//! Unbounded Verus proofs for crash-safe durable security-state journaling and
//! torn-tail recovery, mirroring `lean/DaemonSpec/CrashRecovery.lean`.
//!
//! Proves directly on executable Rust over unbounded journal lengths, revocation sets,
//! consumed ratchet-step logs, and framed on-disk logs:
//! 1. `recover_journal` monotonic security: replaying any finite journal of arbitrary
//!    length never regresses `root_epoch`, `hw_sign_counter`, `revoked_cids`, or
//!    `consumed_steps`.
//! 2. `recover_frames` torn-tail idempotence: stopping at the first `TornTail` frame
//!    and discarding corrupt/trailing frames produces the exact same `DurableState` as
//!    recovering the valid prefix alone, while preserving full security monotonicity.

use vstd::prelude::*;

verus! {

/// Durable security state persisted across daemon restarts and crash recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableState {
    pub root_epoch: u64,
    pub hw_sign_counter: u64,
    pub revoked_cids: Vec<u64>,
    pub consumed_steps: Vec<(u64, u64)>,
}

/// Append-only journal entries mutating security-critical durable state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalEntry {
    SetRootEpoch(u64),
    AddRevocation(u64),
    ConsumeRatchetStep { sender: u64, step: u64 },
    AdvanceHwCounter(u64),
}

/// Framed durable journal record on disk, either a checksum-verified entry or a torn tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalFrame {
    Valid(JournalEntry),
    TornTail(Vec<u8>),
}

/// Pure mathematical view of [`DurableState`] over `Seq`.
pub struct SpecDurableState {
    pub root_epoch: u64,
    pub hw_sign_counter: u64,
    pub revoked_cids: Seq<u64>,
    pub consumed_steps: Seq<(u64, u64)>,
}

/// Extract the pure specification view of an executable `DurableState`.
pub open spec fn spec_view(st: DurableState) -> SpecDurableState {
    SpecDurableState {
        root_epoch: st.root_epoch,
        hw_sign_counter: st.hw_sign_counter,
        revoked_cids: st.revoked_cids@,
        consumed_steps: st.consumed_steps@,
    }
}

/// Spec membership test for `Seq<u64>`.
pub open spec fn spec_contains_u64(s: Seq<u64>, target: u64) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]) == target
}

/// Spec membership test for `Seq<(u64, u64)>`.
pub open spec fn spec_contains_step(s: Seq<(u64, u64)>, target: (u64, u64)) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]) == target
}

/// Monotone security-state partial order: `s1` is at least as advanced as `s2`.
pub open spec fn spec_state_ge(s1: SpecDurableState, s2: SpecDurableState) -> bool {
    s1.root_epoch >= s2.root_epoch
        && s1.hw_sign_counter >= s2.hw_sign_counter
        && (forall|c: u64|
            spec_contains_u64(s2.revoked_cids, c) ==> spec_contains_u64(s1.revoked_cids, c))
        && (forall|p: (u64, u64)|
            spec_contains_step(s2.consumed_steps, p) ==> spec_contains_step(s1.consumed_steps, p))
}

/// Pure spec helper inserting `x` into `xs` if not already present.
pub open spec fn spec_insert_unique_u64(xs: Seq<u64>, x: u64) -> Seq<u64> {
    if spec_contains_u64(xs, x) {
        xs
    } else {
        xs.push(x)
    }
}

/// Pure spec helper inserting `(sender, step)` into `xs` if not already present.
pub open spec fn spec_insert_unique_step(xs: Seq<(u64, u64)>, p: (u64, u64)) -> Seq<(u64, u64)> {
    if spec_contains_step(xs, p) {
        xs
    } else {
        xs.push(p)
    }
}

/// Pure spec maximum of two `u64` values.
pub open spec fn spec_max_u64(a: u64, b: u64) -> u64 {
    if a >= b { a } else { b }
}

/// Pure spec single-entry transition mirroring `DaemonSpec.applyEntry`.
pub open spec fn spec_apply_entry(st: SpecDurableState, entry: JournalEntry) -> SpecDurableState {
    match entry {
        JournalEntry::SetRootEpoch(ep) => SpecDurableState {
            root_epoch: spec_max_u64(st.root_epoch, ep),
            ..st
        },
        JournalEntry::AddRevocation(cid) => SpecDurableState {
            revoked_cids: spec_insert_unique_u64(st.revoked_cids, cid),
            ..st
        },
        JournalEntry::ConsumeRatchetStep { sender, step } => SpecDurableState {
            consumed_steps: spec_insert_unique_step(st.consumed_steps, (sender, step)),
            ..st
        },
        JournalEntry::AdvanceHwCounter(cnt) => SpecDurableState {
            hw_sign_counter: spec_max_u64(st.hw_sign_counter, cnt),
            ..st
        },
    }
}

/// Pure spec journal replay mirroring `DaemonSpec.recoverJournal`.
pub open spec fn spec_recover_journal(
    base: SpecDurableState,
    entries: Seq<JournalEntry>,
) -> SpecDurableState
    decreases entries.len(),
{
    if entries.len() == 0 {
        base
    } else {
        spec_recover_journal(
            spec_apply_entry(base, entries[0]),
            entries.subrange(1, entries.len() as int),
        )
    }
}

/// Pure spec framed journal replay mirroring `DaemonSpec.recoverFrames`.
pub open spec fn spec_recover_frames(
    base: SpecDurableState,
    frames: Seq<JournalFrame>,
) -> SpecDurableState
    decreases frames.len(),
{
    if frames.len() == 0 {
        base
    } else {
        match frames[0] {
            JournalFrame::Valid(e) => spec_recover_frames(
                spec_apply_entry(base, e),
                frames.subrange(1, frames.len() as int),
            ),
            JournalFrame::TornTail(_) => base,
        }
    }
}

/// Spec predicate: `frames` begins with `Valid(valid[i])` for all `0 <= i < valid.len()`
/// followed immediately by a `TornTail(_)` frame (and arbitrary trailing frames).
pub open spec fn spec_frames_has_valid_prefix_then_torn(
    valid: Seq<JournalEntry>,
    frames: Seq<JournalFrame>,
) -> bool {
    frames.len() > valid.len()
        && (forall|i: int|
            0 <= i < valid.len() ==> (#[trigger] frames[i]) == JournalFrame::Valid(valid[i]))
        && match frames[valid.len() as int] {
            JournalFrame::TornTail(_) => true,
            JournalFrame::Valid(_) => false,
        }
}

/// Spec predicate: `frames` consists solely of `Valid(valid[i])` for `0 <= i < valid.len()`.
pub open spec fn spec_frames_all_valid(
    valid: Seq<JournalEntry>,
    frames: Seq<JournalFrame>,
) -> bool {
    frames.len() == valid.len()
        && (forall|i: int|
            0 <= i < valid.len() ==> (#[trigger] frames[i]) == JournalFrame::Valid(valid[i]))
}

// ===========================================================================
// Pure Algebraic & Inductive Proof Lemmas
// ===========================================================================

pub proof fn lemma_state_ge_refl(st: SpecDurableState)
    ensures
        spec_state_ge(st, st),
{
}

pub proof fn lemma_state_ge_trans(
    a: SpecDurableState,
    b: SpecDurableState,
    c: SpecDurableState,
)
    requires
        spec_state_ge(a, b),
        spec_state_ge(b, c),
    ensures
        spec_state_ge(a, c),
{
}

pub proof fn lemma_insert_unique_u64_preserves_mem(xs: Seq<u64>, x: u64, y: u64)
    requires
        spec_contains_u64(xs, y),
    ensures
        spec_contains_u64(spec_insert_unique_u64(xs, x), y),
{
    if !spec_contains_u64(xs, x) {
        let idx = choose|i: int| 0 <= i < xs.len() && (#[trigger] xs[i]) == y;
        let pushed = xs.push(x);
        assert(0 <= idx < pushed.len());
        assert(pushed[idx] == y);
    }
}

pub proof fn lemma_insert_unique_step_preserves_mem(
    xs: Seq<(u64, u64)>,
    x: (u64, u64),
    y: (u64, u64),
)
    requires
        spec_contains_step(xs, y),
    ensures
        spec_contains_step(spec_insert_unique_step(xs, x), y),
{
    if !spec_contains_step(xs, x) {
        let idx = choose|i: int| 0 <= i < xs.len() && (#[trigger] xs[i]) == y;
        let pushed = xs.push(x);
        assert(0 <= idx < pushed.len());
        assert(pushed[idx] == y);
    }
}

pub proof fn lemma_apply_entry_ge(st: SpecDurableState, entry: JournalEntry)
    ensures
        spec_state_ge(spec_apply_entry(st, entry), st),
{
    match entry {
        JournalEntry::SetRootEpoch(_) => {}
        JournalEntry::AddRevocation(cid) => {
            assert forall|c: u64|
                #[trigger] spec_contains_u64(st.revoked_cids, c) implies spec_contains_u64(
                spec_insert_unique_u64(st.revoked_cids, cid),
                c,
            ) by {
                lemma_insert_unique_u64_preserves_mem(st.revoked_cids, cid, c);
            };
        }
        JournalEntry::ConsumeRatchetStep { sender, step } => {
            assert forall|p: (u64, u64)|
                #[trigger] spec_contains_step(st.consumed_steps, p) implies spec_contains_step(
                spec_insert_unique_step(st.consumed_steps, (sender, step)),
                p,
            ) by {
                lemma_insert_unique_step_preserves_mem(st.consumed_steps, (sender, step), p);
            };
        }
        JournalEntry::AdvanceHwCounter(_) => {}
    }
}

pub proof fn lemma_recover_journal_snoc(
    base: SpecDurableState,
    entries: Seq<JournalEntry>,
    e: JournalEntry,
)
    ensures
        spec_recover_journal(base, entries.push(e)) == spec_apply_entry(
            spec_recover_journal(base, entries),
            e,
        ),
    decreases entries.len(),
{
    if entries.len() == 0 {
        reveal_with_fuel(spec_recover_journal, 2);
        let pushed = entries.push(e);
        assert(pushed.len() == 1);
        assert(pushed[0] == e);
        assert(pushed.subrange(1, 1) =~= Seq::<JournalEntry>::empty());
    } else {
        let tail = entries.subrange(1, entries.len() as int);
        let pushed = entries.push(e);
        assert(pushed[0] == entries[0]);
        assert(pushed.subrange(1, pushed.len() as int) =~= tail.push(e));
        lemma_recover_journal_snoc(spec_apply_entry(base, entries[0]), tail, e);
    }
}

/// Unbounded monotonicity theorem for `spec_recover_journal`.
pub proof fn lemma_recover_journal_monotonic(
    base: SpecDurableState,
    entries: Seq<JournalEntry>,
)
    ensures
        spec_state_ge(spec_recover_journal(base, entries), base),
    decreases entries.len(),
{
    if entries.len() == 0 {
        lemma_state_ge_refl(base);
    } else {
        let next = spec_apply_entry(base, entries[0]);
        lemma_apply_entry_ge(base, entries[0]);
        lemma_recover_journal_monotonic(next, entries.subrange(1, entries.len() as int));
        lemma_state_ge_trans(
            spec_recover_journal(next, entries.subrange(1, entries.len() as int)),
            next,
            base,
        );
    }
}

/// Unbounded monotonicity theorem for `spec_recover_frames`.
pub proof fn lemma_recover_frames_monotonic(
    base: SpecDurableState,
    frames: Seq<JournalFrame>,
)
    ensures
        spec_state_ge(spec_recover_frames(base, frames), base),
    decreases frames.len(),
{
    if frames.len() == 0 {
        lemma_state_ge_refl(base);
    } else {
        match frames[0] {
            JournalFrame::Valid(e) => {
                let next = spec_apply_entry(base, e);
                lemma_apply_entry_ge(base, e);
                lemma_recover_frames_monotonic(next, frames.subrange(1, frames.len() as int));
                lemma_state_ge_trans(
                    spec_recover_frames(next, frames.subrange(1, frames.len() as int)),
                    next,
                    base,
                );
            }
            JournalFrame::TornTail(_) => {
                lemma_state_ge_refl(base);
            }
        }
    }
}

/// Unbounded torn-tail idempotence theorem mirroring `crash_recovery_torn_tail_idempotent`:
/// recovering any frame log starting with `Valid(valid[0..k])` followed by `TornTail(_)`
/// and arbitrary trailing frames produces the exact same `SpecDurableState` as replaying
/// `valid` alone.
pub proof fn lemma_recover_frames_torn_tail_idempotent(
    base: SpecDurableState,
    valid: Seq<JournalEntry>,
    frames: Seq<JournalFrame>,
)
    requires
        spec_frames_has_valid_prefix_then_torn(valid, frames),
    ensures
        spec_recover_frames(base, frames) == spec_recover_journal(base, valid),
    decreases valid.len(),
{
    if valid.len() == 0 {
        assert(frames.len() > 0);
        assert(match frames[0] {
            JournalFrame::TornTail(_) => true,
            JournalFrame::Valid(_) => false,
        });
    } else {
        assert(frames[0] == JournalFrame::Valid(valid[0]));
        let v_tail = valid.subrange(1, valid.len() as int);
        let f_tail = frames.subrange(1, frames.len() as int);
        assert forall|i: int| 0 <= i < v_tail.len() implies (#[trigger] f_tail[i])
            == JournalFrame::Valid(v_tail[i]) by {
            assert(f_tail[i] == frames[i + 1]);
            assert(v_tail[i] == valid[i + 1]);
            assert(0 <= i + 1 < valid.len());
        };
        assert(f_tail[v_tail.len() as int] == frames[valid.len() as int]);
        assert(spec_frames_has_valid_prefix_then_torn(v_tail, f_tail));
        lemma_recover_frames_torn_tail_idempotent(
            spec_apply_entry(base, valid[0]),
            v_tail,
            f_tail,
        );
    }
}

/// All-valid frame recovery equals `spec_recover_journal`.
pub proof fn lemma_recover_frames_all_valid_eq_journal(
    base: SpecDurableState,
    valid: Seq<JournalEntry>,
    frames: Seq<JournalFrame>,
)
    requires
        spec_frames_all_valid(valid, frames),
    ensures
        spec_recover_frames(base, frames) == spec_recover_journal(base, valid),
    decreases valid.len(),
{
    if valid.len() == 0 {
        assert(frames.len() == 0);
    } else {
        assert(frames[0] == JournalFrame::Valid(valid[0]));
        let v_tail = valid.subrange(1, valid.len() as int);
        let f_tail = frames.subrange(1, frames.len() as int);
        assert forall|i: int| 0 <= i < v_tail.len() implies (#[trigger] f_tail[i])
            == JournalFrame::Valid(v_tail[i]) by {
            assert(f_tail[i] == frames[i + 1]);
            assert(v_tail[i] == valid[i + 1]);
            assert(0 <= i + 1 < valid.len());
        };
        assert(spec_frames_all_valid(v_tail, f_tail));
        lemma_recover_frames_all_valid_eq_journal(
            spec_apply_entry(base, valid[0]),
            v_tail,
            f_tail,
        );
    }
}

// ===========================================================================
// Executable Crash-Safe Durable Journal Implementation & Proofs
// ===========================================================================

/// Executable membership test for `u64` slices.
pub fn contains_u64(xs: &[u64], target: u64) -> (found: bool)
    ensures
        found <==> spec_contains_u64(xs@, target),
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

/// Executable membership test for `(u64, u64)` slices.
pub fn contains_step(xs: &[(u64, u64)], target: (u64, u64)) -> (found: bool)
    ensures
        found <==> spec_contains_step(xs@, target),
{
    let mut i: usize = 0;
    while i < xs.len()
        invariant
            0 <= i <= xs@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] xs@[k]) != target,
        decreases xs@.len() - i,
    {
        if xs[i].0 == target.0 && xs[i].1 == target.1 {
            assert(xs@[i as int] == target);
            return true;
        }
        i = i + 1;
    }
    false
}

/// Clone a `DurableState` with exact `spec_view` equality.
pub fn clone_durable_state(st: &DurableState) -> (copy: DurableState)
    ensures
        spec_view(copy) == spec_view(*st),
{
    let mut revoked: Vec<u64> = Vec::new();
    let mut i: usize = 0;
    while i < st.revoked_cids.len()
        invariant
            0 <= i <= st.revoked_cids@.len(),
            revoked@.len() == i,
            forall|k: int| 0 <= k < i ==> (#[trigger] revoked@[k]) == st.revoked_cids@[k],
        decreases st.revoked_cids@.len() - i,
    {
        revoked.push(st.revoked_cids[i]);
        i = i + 1;
    }
    let mut steps: Vec<(u64, u64)> = Vec::new();
    let mut j: usize = 0;
    while j < st.consumed_steps.len()
        invariant
            0 <= j <= st.consumed_steps@.len(),
            steps@.len() == j,
            forall|k: int| 0 <= k < j ==> (#[trigger] steps@[k]) == st.consumed_steps@[k],
        decreases st.consumed_steps@.len() - j,
    {
        steps.push(st.consumed_steps[j]);
        j = j + 1;
    }
    proof {
        assert(revoked@ =~= st.revoked_cids@);
        assert(steps@ =~= st.consumed_steps@);
    }
    DurableState {
        root_epoch: st.root_epoch,
        hw_sign_counter: st.hw_sign_counter,
        revoked_cids: revoked,
        consumed_steps: steps,
    }
}

/// Apply one validated [`JournalEntry`] monotonically to `DurableState`.
pub fn apply_entry(st: DurableState, entry: JournalEntry) -> (next: DurableState)
    ensures
        spec_view(next) == spec_apply_entry(spec_view(st), entry),
        spec_state_ge(spec_view(next), spec_view(st)),
{
    let mut next = st;
    let ghost orig = spec_view(next);
    match entry {
        JournalEntry::SetRootEpoch(ep) => {
            if ep > next.root_epoch {
                next.root_epoch = ep;
            }
        }
        JournalEntry::AddRevocation(cid) => {
            if !contains_u64(next.revoked_cids.as_slice(), cid) {
                next.revoked_cids.push(cid);
            }
        }
        JournalEntry::ConsumeRatchetStep { sender, step } => {
            if !contains_step(next.consumed_steps.as_slice(), (sender, step)) {
                next.consumed_steps.push((sender, step));
            }
        }
        JournalEntry::AdvanceHwCounter(cnt) => {
            if cnt > next.hw_sign_counter {
                next.hw_sign_counter = cnt;
            }
        }
    }
    proof {
        lemma_apply_entry_ge(orig, entry);
        assert(spec_view(next) == spec_apply_entry(orig, entry));
    }
    next
}

/// Replay an unbounded slice of validated [`JournalEntry`] records onto `base`.
///
/// Proves monotonic security across arbitrary journal lengths:
/// - `out.root_epoch >= base.root_epoch`
/// - `out.hw_sign_counter >= base.hw_sign_counter`
/// - every previously revoked CID stays revoked
/// - every previously consumed `(sender, step)` stays consumed
pub fn recover_journal(base: DurableState, entries: &[JournalEntry]) -> (out: DurableState)
    ensures
        spec_view(out) == spec_recover_journal(spec_view(base), entries@),
        spec_state_ge(spec_view(out), spec_view(base)),
        out.root_epoch >= base.root_epoch,
        out.hw_sign_counter >= base.hw_sign_counter,
        forall|c: u64|
            spec_contains_u64(base.revoked_cids@, c) ==> spec_contains_u64(out.revoked_cids@, c),
        forall|p: (u64, u64)|
            spec_contains_step(base.consumed_steps@, p)
                ==> spec_contains_step(out.consumed_steps@, p),
{
    let ghost base_view = spec_view(base);
    let mut cur = base;
    let mut i: usize = 0;
    proof {
        assert(entries@.subrange(0, 0) =~= Seq::<JournalEntry>::empty());
        lemma_state_ge_refl(base_view);
    }
    while i < entries.len()
        invariant
            0 <= i <= entries@.len(),
            spec_view(cur) == spec_recover_journal(base_view, entries@.subrange(0, i as int)),
            spec_state_ge(spec_view(cur), base_view),
        decreases entries@.len() - i,
    {
        let ghost prev_view = spec_view(cur);
        let e = entries[i];
        cur = apply_entry(cur, e);
        proof {
            let prefix = entries@.subrange(0, i as int);
            assert(entries@.subrange(0, (i + 1) as int) =~= prefix.push(e));
            lemma_recover_journal_snoc(base_view, prefix, e);
            lemma_state_ge_trans(spec_view(cur), prev_view, base_view);
        }
        i = i + 1;
    }
    proof {
        assert(entries@.subrange(0, entries@.len() as int) =~= entries@);
    }
    cur
}

/// Replay an unbounded slice of framed on-disk [`JournalFrame`] records onto `base`,
/// stopping cleanly at the first `JournalFrame::TornTail`.
///
/// Proves both monotonic security AND exact equivalence to `spec_recover_frames`.
pub fn recover_frames(base: DurableState, frames: &[JournalFrame]) -> (out: DurableState)
    ensures
        spec_view(out) == spec_recover_frames(spec_view(base), frames@),
        spec_state_ge(spec_view(out), spec_view(base)),
        out.root_epoch >= base.root_epoch,
        out.hw_sign_counter >= base.hw_sign_counter,
        forall|c: u64|
            spec_contains_u64(base.revoked_cids@, c) ==> spec_contains_u64(out.revoked_cids@, c),
        forall|p: (u64, u64)|
            spec_contains_step(base.consumed_steps@, p)
                ==> spec_contains_step(out.consumed_steps@, p),
{
    let ghost base_view = spec_view(base);
    let mut cur = base;
    let mut i: usize = 0;
    proof {
        assert(frames@.subrange(0, frames@.len() as int) =~= frames@);
        lemma_state_ge_refl(base_view);
    }
    while i < frames.len()
        invariant
            0 <= i <= frames@.len(),
            base_view == spec_view(base),
            spec_recover_frames(spec_view(cur), frames@.subrange(i as int, frames@.len() as int))
                == spec_recover_frames(base_view, frames@),
            spec_state_ge(spec_view(cur), base_view),
        decreases frames@.len() - i,
    {
        let ghost prev_view = spec_view(cur);
        let ghost rem = frames@.subrange(i as int, frames@.len() as int);
        assert(rem.len() > 0);
        assert(rem[0] == frames@[i as int]);
        match &frames[i] {
            JournalFrame::Valid(e) => {
                let entry = *e;
                cur = apply_entry(cur, entry);
                proof {
                    let next_rem = frames@.subrange((i + 1) as int, frames@.len() as int);
                    assert(rem.subrange(1, rem.len() as int) =~= next_rem);
                    lemma_state_ge_trans(spec_view(cur), prev_view, base_view);
                }
                i = i + 1;
            }
            JournalFrame::TornTail(_) => {
                proof {
                    assert(spec_recover_frames(prev_view, rem) == prev_view);
                    assert(spec_view(cur) == spec_recover_frames(spec_view(base), frames@));
                    assert(spec_state_ge(spec_view(cur), spec_view(base)));
                }
                return cur;
            }
        }
    }
    proof {
        assert(frames@.subrange(frames@.len() as int, frames@.len() as int)
            =~= Seq::<JournalFrame>::empty());
    }
    cur
}

/// Top-level executable torn-tail idempotence theorem:
/// given ANY `base`, ANY valid prefix `valid`, and ANY framed log `frames` consisting of
/// `Valid(valid[0..k])` followed by a `TornTail(_)` and arbitrary trailing frames,
/// `recover_frames(base, frames)` produces the exact same `DurableState` as
/// `recover_journal(base, valid)` (and satisfies monotonic security).
pub fn verify_recover_frames_torn_tail_idempotent(
    base: DurableState,
    valid: &[JournalEntry],
    frames: &[JournalFrame],
) -> (pair: (DurableState, DurableState))
    requires
        spec_frames_has_valid_prefix_then_torn(valid@, frames@),
    ensures
        spec_view(pair.0) == spec_view(pair.1),
        spec_state_ge(spec_view(pair.0), spec_view(base)),
{
    let base_copy = clone_durable_state(&base);
    let from_frames = recover_frames(base_copy, frames);
    let from_valid = recover_journal(base, valid);
    proof {
        lemma_recover_frames_torn_tail_idempotent(spec_view(base), valid@, frames@);
    }
    (from_frames, from_valid)
}

} // verus!
