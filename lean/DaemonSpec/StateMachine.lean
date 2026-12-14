import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.CoPresenceDAG

/-!
# DaemonSpec.StateMachine — Local Daemon State, CRDT Semilattice Merge & Step Relation

Defines `ListSetEq`, idempotent `insertUnique` / `unionUnique`, CRDT join-semilattice
`mergeState`, deterministic epoch ingestion `ingestEpochFn`, and monotonic `Step`/`StepStar`.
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

/-- CRDT state-sync merge of the grow-only revocation and equivocator sets. -/
def mergeState (a b : NodeState) : NodeState :=
  { a with
    localClock := max a.localClock b.localClock
    revokedCids := unionUnique a.revokedCids b.revokedCids
    revokedDids := unionUnique a.revokedDids b.revokedDids
    equivocators := unionUnique a.equivocators b.equivocators }

/-- State-equivalence on the CRDT-replicated security sets `(revokedCids, revokedDids, equivocators)`. -/
def SecuritySetsEq (a b : NodeState) : Prop :=
  ListSetEq a.revokedCids b.revokedCids ∧
  ListSetEq a.revokedDids b.revokedDids ∧
  ListSetEq a.equivocators b.equivocators

/-- Deterministic epoch ingestion: quarantines equivocators, appends valid checkpoints, or ignores. -/
def ingestEpochFn (oracle : VerifyOracle) (st : NodeState) (e : EpochHeader) :
    NodeState × Option FaultEvidence :=
  match detectEquivocation oracle st e with
  | some ev => ({ st with equivocators := insertUnique e.author st.equivocators }, some ev)
  | none =>
      if validEpochCheckpoint oracle st e then ({ st with knownEpochs := e :: st.knownEpochs }, none)
      else (st, none)

/-- Monotonic single-step state transition relation parameterized by `oracle`. -/
inductive Step (oracle : VerifyOracle) : NodeState → NodeState → Prop where
  | mergeRevocations (st : NodeState) (cids : List Hash) (dids : List Did) :
      Step oracle st { st with
        revokedCids := unionUnique st.revokedCids cids
        revokedDids := unionUnique st.revokedDids dids }
  | mergeEquivocators (st : NodeState) (eqs : List Did) :
      Step oracle st { st with equivocators := unionUnique st.equivocators eqs }
  | ingestEpoch (st : NodeState) (e : EpochHeader) :
      Step oracle st (ingestEpochFn oracle st e).1
  | ingestReceipt (st : NodeState) (w : WitnessReceipt) :
      witnessSigValid oracle w = true → Step oracle st st
  | advanceClock (st : NodeState) (delta : Timestamp) :
      Step oracle st { st with localClock := st.localClock + delta }

/-- Reflexive-transitive closure of `Step oracle`. -/
inductive StepStar (oracle : VerifyOracle) : NodeState → NodeState → Prop where
  | refl (st : NodeState) : StepStar oracle st st
  | tail {s1 s2 s3 : NodeState} : StepStar oracle s1 s2 → Step oracle s2 s3 → StepStar oracle s1 s3

/-! ### CRDT Join-Semilattice & Monotonicity Lemmas (Zero Axioms for CRDT Laws) -/

theorem mem_insertUnique {α : Type} [DecidableEq α] (x : α) (xs : List α) (z : α) :
    z ∈ insertUnique x xs ↔ z = x ∨ z ∈ xs := by
  unfold insertUnique
  cases h : xs.contains x with
  | true =>
      rw [ite_true_eq rfl]
      exact ⟨Or.inr, fun hm => hm.elim (· ▸ contains_eq_true_iff.mp h) id⟩
  | false =>
      rw [ite_false_eq (fun hc => nomatch hc)]
      exact ⟨fun hm => by cases hm with | head => exact .inl rfl | tail _ hr => exact .inr hr,
             fun hm => hm.elim (· ▸ .head _) (.tail _)⟩

theorem mem_foldl_insertUnique {α : Type} [DecidableEq α] (xs init : List α) (z : α) :
    z ∈ xs.foldl (fun acc x => insertUnique x acc) init ↔ z ∈ init ∨ z ∈ xs := by
  induction xs generalizing init with
  | nil => exact ⟨Or.inl, fun h => h.elim id (fun hm => nomatch hm)⟩
  | cons x rest ih =>
      simp only [List.foldl_cons]
      refine (ih (insertUnique x init)).trans ⟨?_, ?_⟩
      · intro h
        exact h.elim
          (fun h1 => ((mem_insertUnique x init z).mp h1).elim (fun heq => .inr (heq ▸ .head _)) .inl)
          (fun h2 => .inr (.tail _ h2))
      · intro h
        exact h.elim
          (fun h1 => .inl ((mem_insertUnique x init z).mpr (.inr h1)))
          (fun h2 => by cases h2 with
            | head => exact .inl ((mem_insertUnique z init z).mpr (.inl rfl))
            | tail _ hr => exact .inr hr)

theorem mem_unionUnique {α : Type} [DecidableEq α] (xs ys : List α) (z : α) :
    z ∈ unionUnique xs ys ↔ z ∈ xs ∨ z ∈ ys :=
  (mem_foldl_insertUnique ys _ z).trans
    ⟨fun h => h.elim (fun h1 => .inl ((mem_foldl_insertUnique xs [] z).mp h1 |>.elim (fun hm => nomatch hm) id)) .inr,
     fun h => h.elim (fun h1 => .inl ((mem_foldl_insertUnique xs [] z).mpr (.inr h1))) .inr⟩

theorem unionUnique_comm {α : Type} [DecidableEq α] (xs ys : List α) :
    ListSetEq (unionUnique xs ys) (unionUnique ys xs) := fun z =>
  (mem_unionUnique xs ys z).trans ⟨Or.symm, Or.symm⟩ |>.trans (mem_unionUnique ys xs z).symm

theorem unionUnique_assoc {α : Type} [DecidableEq α] (xs ys zs : List α) :
    ListSetEq (unionUnique (unionUnique xs ys) zs) (unionUnique xs (unionUnique ys zs)) := fun z =>
  ⟨fun h => (mem_unionUnique xs _ z).mpr <|
      match (mem_unionUnique _ zs z).mp h with
      | .inl hxy => match (mem_unionUnique xs ys z).mp hxy with
          | .inl hx => .inl hx
          | .inr hy => .inr ((mem_unionUnique ys zs z).mpr (.inl hy))
      | .inr hz => .inr ((mem_unionUnique ys zs z).mpr (.inr hz)),
   fun h => (mem_unionUnique _ zs z).mpr <|
      match (mem_unionUnique xs _ z).mp h with
      | .inl hx => .inl ((mem_unionUnique xs ys z).mpr (.inl hx))
      | .inr hyz => match (mem_unionUnique ys zs z).mp hyz with
          | .inl hy => .inl ((mem_unionUnique xs ys z).mpr (.inr hy))
          | .inr hz => .inr hz⟩

theorem unionUnique_idem {α : Type} [DecidableEq α] (xs : List α) :
    ListSetEq (unionUnique xs xs) xs := fun z =>
  (mem_unionUnique xs xs z).trans ⟨fun h => h.elim id id, Or.inl⟩

theorem step_revokedCids_mono {oracle : VerifyOracle} {s1 s2 : NodeState}
    (hStep : Step oracle s1 s2) : ∀ cid, cid ∈ s1.revokedCids → cid ∈ s2.revokedCids := by
  cases hStep with
  | mergeRevocations cids _ => exact fun cid h => (mem_unionUnique _ cids cid).mpr (.inl h)
  | ingestEpoch e =>
      unfold ingestEpochFn
      cases detectEquivocation oracle s1 e with
      | some _ => exact fun _ h => h
      | none => cases validEpochCheckpoint oracle s1 e <;> exact fun _ h => h
  | _ => exact fun _ h => h

theorem step_revokedDids_mono {oracle : VerifyOracle} {s1 s2 : NodeState}
    (hStep : Step oracle s1 s2) : ∀ did, did ∈ s1.revokedDids → did ∈ s2.revokedDids := by
  cases hStep with
  | mergeRevocations _ dids => exact fun did h => (mem_unionUnique _ dids did).mpr (.inl h)
  | ingestEpoch e =>
      unfold ingestEpochFn
      cases detectEquivocation oracle s1 e with
      | some _ => exact fun _ h => h
      | none => cases validEpochCheckpoint oracle s1 e <;> exact fun _ h => h
  | _ => exact fun _ h => h

private theorem stepStar_mono {α : Type} {oracle : VerifyOracle} (proj : NodeState → List α)
    (hOne : ∀ {a b}, Step oracle a b → ∀ x, x ∈ proj a → x ∈ proj b)
    {s1 s2 : NodeState} (hStar : StepStar oracle s1 s2) :
    ∀ x, x ∈ proj s1 → x ∈ proj s2 := by
  induction hStar with
  | refl => exact fun _ hx => hx
  | tail _ hStep ih => exact fun x hx => hOne hStep x (ih x hx)

theorem stepStar_revokedCids_mono {oracle : VerifyOracle} {s1 s2 : NodeState}
    (hStar : StepStar oracle s1 s2) : ∀ cid, cid ∈ s1.revokedCids → cid ∈ s2.revokedCids :=
  stepStar_mono (·.revokedCids) step_revokedCids_mono hStar

theorem stepStar_revokedDids_mono {oracle : VerifyOracle} {s1 s2 : NodeState}
    (hStar : StepStar oracle s1 s2) : ∀ did, did ∈ s1.revokedDids → did ∈ s2.revokedDids :=
  stepStar_mono (·.revokedDids) step_revokedDids_mono hStar

end DaemonSpec
