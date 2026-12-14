import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.CoPresenceDAG

/-!
# DaemonSpec.StateMachine — Local Daemon State, CRDT Semilattice Merge & Step Relation

Defines:
- `ListSetEq`: set-equivalence on lists (`∀ x, x ∈ xs ↔ x ∈ ys`)
- `unionDedup`: idempotent list union
- `mergeState`: CRDT join-semilattice merge on `(revokedCids, revokedDids, equivocators)`
- `Step` and `StepStar`: deterministic monotonic state transitions supporting
  `mergeRevocations`, `mergeEquivocators`, `ingestEpoch`, `ingestEquivocation`,
  `ingestReceipt`, and `advanceClock`.
-/

namespace DaemonSpec

/-- Set-equivalence between two lists. -/
def ListSetEq {α : Type} (xs ys : List α) : Prop :=
  ∀ x, x ∈ xs ↔ x ∈ ys

/-- Insert `x` into `xs` if not already present. -/
def insertUnique {α : Type} [DecidableEq α] (x : α) (xs : List α) : List α :=
  if xs.contains x then xs else x :: xs

/-- Append-only deduplicated union of two lists. -/
def unionUnique {α : Type} [DecidableEq α] (xs ys : List α) : List α :=
  ys.foldl (fun acc y => insertUnique y acc) (xs.foldl (fun acc x => insertUnique x acc) [])

/-- CRDT state-sync merge of the grow-only revocation and equivocator sets.
Preserves local policy parameters (`quorumK`, `maxChainDepth`, `radiusCm`, `maxWitnessAgeSec`,
`trustedWitnesses`) and advances `localClock := max a.localClock b.localClock`. -/
def mergeState (a b : NodeState) : NodeState :=
  { a with
    localClock := max a.localClock b.localClock
    revokedCids := unionUnique a.revokedCids b.revokedCids
    revokedDids := unionUnique a.revokedDids b.revokedDids
    equivocators := unionUnique a.equivocators b.equivocators
  }

/-- State-equivalence on the CRDT-replicated security sets `(revokedCids, revokedDids, equivocators)`. -/
def SecuritySetsEq (a b : NodeState) : Prop :=
  ListSetEq a.revokedCids b.revokedCids ∧
  ListSetEq a.revokedDids b.revokedDids ∧
  ListSetEq a.equivocators b.equivocators

/-- Deterministic epoch ingestion outcome: either equivocation is detected (emitting
`FaultEvidence` and quarantining `e.author`), or a valid causal checkpoint is appended,
or an invalid epoch is ignored (fail-closed). -/
def ingestEpochFn
    (oracle : VerifyOracle)
    (st : NodeState)
    (e : EpochHeader) : NodeState × Option FaultEvidence :=
  match detectEquivocation oracle st e with
  | some ev =>
      ({ st with equivocators := insertUnique e.author st.equivocators }, some ev)
  | none =>
      if validEpochCheckpoint oracle st e then
        ({ st with knownEpochs := e :: st.knownEpochs }, none)
      else
        (st, none)

/-- Monotonic single-step state transition relation parameterized by `oracle`. -/
inductive Step (oracle : VerifyOracle) : NodeState → NodeState → Prop where
  | mergeRevocations (st : NodeState) (cids : List Hash) (dids : List Did) :
      Step oracle st
        { st with
          revokedCids := unionUnique st.revokedCids cids
          revokedDids := unionUnique st.revokedDids dids
        }
  | mergeEquivocators (st : NodeState) (eqs : List Did) :
      Step oracle st
        { st with
          equivocators := unionUnique st.equivocators eqs
        }
  | ingestEpoch (st : NodeState) (e : EpochHeader) :
      Step oracle st (ingestEpochFn oracle st e).1
  | ingestReceipt (st : NodeState) (w : WitnessReceipt) :
      witnessSigValid oracle w = true →
      Step oracle st st
  | advanceClock (st : NodeState) (delta : Timestamp) :
      Step oracle st { st with localClock := st.localClock + delta }

/-- Reflexive-transitive closure of `Step oracle`. -/
inductive StepStar (oracle : VerifyOracle) : NodeState → NodeState → Prop where
  | refl (st : NodeState) : StepStar oracle st st
  | tail {s1 s2 s3 : NodeState} :
      StepStar oracle s1 s2 →
      Step oracle s2 s3 →
      StepStar oracle s1 s3

/-! ### CRDT Join-Semilattice & Monotonicity Lemmas -/

theorem mem_insertUnique {α : Type} [DecidableEq α] (x : α) (xs : List α) (z : α) :
    z ∈ insertUnique x xs ↔ z = x ∨ z ∈ xs := by
  unfold insertUnique
  by_cases h : xs.contains x = true
  · simp only [h, ↓reduceIte]
    have hx : x ∈ xs := List.contains_iff_mem.mp h
    constructor
    · exact Or.inr
    · rintro (rfl | hIn)
      · exact hx
      · exact hIn
  · simp only [h, Bool.false_eq_true, ↓reduceIte, List.mem_cons]

theorem mem_foldl_insertUnique {α : Type} [DecidableEq α] (xs init : List α) (z : α) :
    z ∈ xs.foldl (fun acc x => insertUnique x acc) init ↔ z ∈ init ∨ z ∈ xs := by
  induction xs generalizing init with
  | nil => simp
  | cons x rest ih =>
      simp only [List.foldl_cons, List.mem_cons]
      rw [ih (insertUnique x init), mem_insertUnique]
      constructor
      · rintro ((rfl | hInit) | hRest)
        · exact Or.inr (Or.inl rfl)
        · exact Or.inl hInit
        · exact Or.inr (Or.inr hRest)
      · rintro (hInit | (rfl | hRest))
        · exact Or.inl (Or.inr hInit)
        · exact Or.inl (Or.inl rfl)
        · exact Or.inr hRest

theorem mem_unionUnique {α : Type} [DecidableEq α] (xs ys : List α) (z : α) :
    z ∈ unionUnique xs ys ↔ z ∈ xs ∨ z ∈ ys := by
  unfold unionUnique
  rw [mem_foldl_insertUnique, mem_foldl_insertUnique]
  simp

theorem unionUnique_comm {α : Type} [DecidableEq α] (xs ys : List α) :
    ListSetEq (unionUnique xs ys) (unionUnique ys xs) := by
  intro z
  rw [mem_unionUnique, mem_unionUnique]
  exact ⟨Or.symm, Or.symm⟩

theorem unionUnique_assoc {α : Type} [DecidableEq α] (xs ys zs : List α) :
    ListSetEq (unionUnique (unionUnique xs ys) zs) (unionUnique xs (unionUnique ys zs)) := by
  intro z
  simp only [mem_unionUnique]
  exact ⟨fun h => match h with | .inl (.inl hx) => .inl hx | .inl (.inr hy) => .inr (.inl hy) | .inr hz => .inr (.inr hz),
         fun h => match h with | .inl hx => .inl (.inl hx) | .inr (.inl hy) => .inl (.inr hy) | .inr (.inr hz) => .inr hz⟩

theorem unionUnique_idem {α : Type} [DecidableEq α] (xs : List α) :
    ListSetEq (unionUnique xs xs) xs := by
  intro z
  rw [mem_unionUnique]
  exact ⟨fun h => h.elim id id, Or.inl⟩

theorem step_revokedCids_mono {oracle : VerifyOracle} {s1 s2 : NodeState}
    (hStep : Step oracle s1 s2) :
    ∀ cid, cid ∈ s1.revokedCids → cid ∈ s2.revokedCids := by
  cases hStep with
  | mergeRevocations cids _ =>
      intro cid h
      exact (mem_unionUnique s1.revokedCids cids cid).mpr (Or.inl h)
  | mergeEquivocators _ => intro _ h; exact h
  | ingestEpoch e =>
      unfold ingestEpochFn
      cases detectEquivocation oracle s1 e with
      | some _ => intro _ h; exact h
      | none =>
          by_cases hVal : validEpochCheckpoint oracle s1 e = true
          · simp [hVal]
          · simp [hVal]
  | ingestReceipt _ _ => intro _ h; exact h
  | advanceClock _ => intro _ h; exact h

theorem step_revokedDids_mono {oracle : VerifyOracle} {s1 s2 : NodeState}
    (hStep : Step oracle s1 s2) :
    ∀ did, did ∈ s1.revokedDids → did ∈ s2.revokedDids := by
  cases hStep with
  | mergeRevocations _ dids =>
      intro did h
      exact (mem_unionUnique s1.revokedDids dids did).mpr (Or.inl h)
  | mergeEquivocators _ => intro _ h; exact h
  | ingestEpoch e =>
      unfold ingestEpochFn
      cases detectEquivocation oracle s1 e with
      | some _ => intro _ h; exact h
      | none =>
          by_cases hVal : validEpochCheckpoint oracle s1 e = true
          · simp [hVal]
          · simp [hVal]
  | ingestReceipt _ _ => intro _ h; exact h
  | advanceClock _ => intro _ h; exact h

theorem stepStar_revokedCids_mono {oracle : VerifyOracle} {s1 s2 : NodeState}
    (hStar : StepStar oracle s1 s2) :
    ∀ cid, cid ∈ s1.revokedCids → cid ∈ s2.revokedCids := by
  induction hStar with
  | refl => intro _ h; exact h
  | tail _ hStep ih =>
      intro cid h
      exact step_revokedCids_mono hStep cid (ih cid h)

theorem stepStar_revokedDids_mono {oracle : VerifyOracle} {s1 s2 : NodeState}
    (hStar : StepStar oracle s1 s2) :
    ∀ did, did ∈ s1.revokedDids → did ∈ s2.revokedDids := by
  induction hStar with
  | refl => intro _ h; exact h
  | tail _ hStep ih =>
      intro did h
      exact step_revokedDids_mono hStep did (ih did h)

end DaemonSpec
