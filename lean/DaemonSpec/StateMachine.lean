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

end DaemonSpec
