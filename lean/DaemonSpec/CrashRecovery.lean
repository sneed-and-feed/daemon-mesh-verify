/-!
# DaemonSpec.CrashRecovery — Crash-Safe Durable Security State & Torn-Tail Journal Recovery

Pure constructive specification of durable security-state journaling (`DurableState`,
`JournalEntry`, `JournalFrame`, `applyEntry`, `recoverJournal`, `recoverFrames`).

Proves two zero-axiom invariants:
1. `crash_recovery_monotonic_security`: replaying any journal never regresses `rootEpoch`,
   `hwSignCounter`, `revokedCids`, or `consumedSteps`.
2. `crash_recovery_torn_tail_idempotent`: recovery stops cleanly at the first `tornTail`
   frame, ignoring corrupt and trailing bytes so recovery equals replaying the valid prefix.
-/

namespace DaemonSpec

/-- Durable security state persisted across daemon restarts and crash recovery. -/
structure DurableState where
  rootEpoch : Nat
  hwSignCounter : Nat
  revokedCids : List Nat
  consumedSteps : List (Nat × Nat)
  deriving Repr, DecidableEq

/-- Append-only journal entries mutating security-critical durable state. -/
inductive JournalEntry where
  | setRootEpoch (ep : Nat)
  | addRevocation (cid : Nat)
  | consumeRatchetStep (sender step : Nat)
  | advanceHwCounter (cnt : Nat)
  deriving Repr, DecidableEq

/-- Monotone security-state partial order: `s1` is at least as advanced as `s2`. -/
def StateGe (s1 s2 : DurableState) : Prop :=
  s1.rootEpoch ≥ s2.rootEpoch ∧
  s1.hwSignCounter ≥ s2.hwSignCounter ∧
  (∀ c, c ∈ s2.revokedCids → c ∈ s1.revokedCids) ∧
  (∀ p, p ∈ s2.consumedSteps → p ∈ s1.consumedSteps)

/-- Framed durable journal record on disk, either a checksum-verified entry or a torn tail. -/
inductive JournalFrame where
  | valid (e : JournalEntry)
  | tornTail (corruptBytes : List Nat)
  deriving Repr, DecidableEq

/-- Insert `x` into `xs` without duplicating existing elements. -/
private def insertUniqueCrash {α : Type} [BEq α] (x : α) (xs : List α) : List α :=
  match xs.contains x with
  | true => xs
  | false => x :: xs

/-- Apply one validated journal entry monotonically to `DurableState`. -/
def applyEntry (st : DurableState) : JournalEntry → DurableState
  | .setRootEpoch ep =>
      { st with rootEpoch := max st.rootEpoch ep }
  | .addRevocation cid =>
      { st with revokedCids := insertUniqueCrash cid st.revokedCids }
  | .consumeRatchetStep sender step =>
      { st with consumedSteps := insertUniqueCrash (sender, step) st.consumedSteps }
  | .advanceHwCounter cnt =>
      { st with hwSignCounter := max st.hwSignCounter cnt }

/-- Replay a sequence of validated journal entries onto `base`. -/
def recoverJournal : DurableState → List JournalEntry → DurableState
  | base, [] => base
  | base, e :: rest => recoverJournal (applyEntry base e) rest

/-- Replay framed on-disk journal records onto `base`, stopping at the first `tornTail`. -/
def recoverFrames : DurableState → List JournalFrame → DurableState
  | base, [] => base
  | base, .valid e :: rest => recoverFrames (applyEntry base e) rest
  | base, .tornTail _ :: _ => base

/-! ### Constructive Crash-Recovery Theorems (Zero Axioms) -/

private theorem mem_insertUniqueCrash {α : Type} [BEq α] {x y : α} {xs : List α}
    (h : y ∈ xs) : y ∈ insertUniqueCrash x xs := by
  unfold insertUniqueCrash
  cases xs.contains x
  · exact List.mem_cons_of_mem x h
  · exact h

private theorem stateGe_refl (st : DurableState) : StateGe st st :=
  ⟨Nat.le_refl _, Nat.le_refl _, fun _ h => h, fun _ h => h⟩

private theorem stateGe_trans {a b c : DurableState}
    (hab : StateGe a b) (hbc : StateGe b c) : StateGe a c :=
  ⟨Nat.le_trans hbc.1 hab.1,
   Nat.le_trans hbc.2.1 hab.2.1,
   fun x hx => hab.2.2.1 x (hbc.2.2.1 x hx),
   fun p hp => hab.2.2.2 p (hbc.2.2.2 p hp)⟩

private theorem nat_le_max_left (a b : Nat) : a ≤ max a b := by
  show a ≤ @ite Nat (a ≤ b) (Nat.decLe a b) b a
  cases Nat.decLe a b with
  | isTrue h => exact h
  | isFalse _ => exact Nat.le_refl a

private theorem applyEntry_ge (st : DurableState) :
    ∀ e : JournalEntry, StateGe (applyEntry st e) st
  | .setRootEpoch _ =>
      ⟨nat_le_max_left _ _, Nat.le_refl _, fun _ h => h, fun _ h => h⟩
  | .addRevocation _ =>
      ⟨Nat.le_refl _, Nat.le_refl _, fun _ h => mem_insertUniqueCrash h, fun _ h => h⟩
  | .consumeRatchetStep _ _ =>
      ⟨Nat.le_refl _, Nat.le_refl _, fun _ h => h, fun _ h => mem_insertUniqueCrash h⟩
  | .advanceHwCounter _ =>
      ⟨Nat.le_refl _, nat_le_max_left _ _, fun _ h => h, fun _ h => h⟩

/-- Replaying any sequence of journal entries is monotonically non-regressing on all
    durable security state (`rootEpoch`, `hwSignCounter`, `revokedCids`, `consumedSteps`). -/
theorem crash_recovery_monotonic_security :
    ∀ (st : DurableState) (entries : List JournalEntry),
      StateGe (recoverJournal st entries) st
  | st, [] => stateGe_refl st
  | st, e :: rest =>
      stateGe_trans
        (crash_recovery_monotonic_security (applyEntry st e) rest)
        (applyEntry_ge st e)

/-- Frame recovery stops at the first `tornTail`, discarding corrupt and trailing frames so
    the recovered state is identical to replaying the valid prefix alone. -/
theorem crash_recovery_torn_tail_idempotent :
    ∀ (base : DurableState) (valid : List JournalEntry)
      (corrupt : List Nat) (trailing : List JournalFrame),
      recoverFrames base
        (valid.map JournalFrame.valid ++ [JournalFrame.tornTail corrupt] ++ trailing) =
        recoverJournal base valid
  | _, [], _, _ => rfl
  | base, e :: rest, corrupt, trailing =>
      crash_recovery_torn_tail_idempotent (applyEntry base e) rest corrupt trailing

end DaemonSpec
