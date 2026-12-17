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

/-- CRDT state-sync merge of the grow-only revocation, equivocator, and root-equivocation sets. -/
def mergeState (a b : NodeState) : NodeState :=
  { a with
    localClock := max a.localClock b.localClock
    revokedCids := unionUnique a.revokedCids b.revokedCids
    revokedDids := unionUnique a.revokedDids b.revokedDids
    equivocators := unionUnique a.equivocators b.equivocators
    rootEquivocated := a.rootEquivocated || b.rootEquivocated
    currentCheckpointEpoch := max a.currentCheckpointEpoch b.currentCheckpointEpoch }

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

/-! ### Owner-Root Rotation, Mixed-Guardian Recovery, Equivocation & Veto State Machine -/

/-- Verify the cryptographic signature on a `RootManifest`. -/
def rootManifestSigValid (oracle : VerifyOracle) (m : RootManifest) : Bool :=
  (m.sig.signer == m.rootDid) && verifySig oracle m.sig (rootManifestPayloadHash m)

/-- Verify the cryptographic signature on a `GuardianApproval`. -/
def guardianApprovalSigValid (oracle : VerifyOracle) (a : GuardianApproval) : Bool :=
  (a.sig.signer == a.guardian) && verifySig oracle a.sig (guardianApprovalPayloadHash a)

/-- Verify the cryptographic signature on a `RecoveryVeto`. -/
def recoveryVetoSigValid (oracle : VerifyOracle) (v : RecoveryVeto) : Bool :=
  (v.sig.signer == v.rootDid) && verifySig oracle v.sig (recoveryVetoPayloadHash v)

/-- A valid genesis `RootManifest` starts at epoch 0 with no predecessor, a mandatory
non-zero `successorCommitment`, and a valid self-signature. -/
def validGenesisManifest (oracle : VerifyOracle) (m : RootManifest) : Bool :=
  (m.epoch == 0) &&
  m.prevManifestHash.isNone &&
  (m.successorCommitment != 0) &&
  rootManifestSigValid oracle m

/-- Returns `true` iff `a` is a validly signed approval from an enrolled guardian in
`prev.guardians` targeting `(newM.epoch, newM.manifestHash)`. -/
def isQualifiedGuardianApproval
    (oracle : VerifyOracle) (prev newM : RootManifest) (a : GuardianApproval) : Bool :=
  guardianApprovalSigValid oracle a &&
  (a.targetEpoch == newM.epoch) &&
  (a.targetManifestHash == newM.manifestHash) &&
  prev.guardians.any (fun g => g.did == a.guardian)

/-- Deduplicated list of verified guardian DIDs approving `newM`. -/
def qualifiedRecoveryGuardianDids
    (oracle : VerifyOracle) (prev newM : RootManifest) (approvals : List GuardianApproval) : List Did :=
  dedupDids <| (approvals.filter (isQualifiedGuardianApproval oracle prev newM)).map (·.guardian)

def isHumanClass : GuardianClass → Bool
  | .Human => true
  | .Device => false

def isDeviceClass : GuardianClass → Bool
  | .Human => false
  | .Device => true

/-- Returns `true` iff `verifiedDids` contains at least one enrolled `Human` guardian
AND at least one enrolled `Device` guardian in `guardians`. -/
def hasMixedGuardianClasses (guardians : List GuardianEntry) (verifiedDids : List Did) : Bool :=
  verifiedDids.any (fun d => guardians.any (fun g => g.did == d && isHumanClass g.gclass)) &&
  verifiedDids.any (fun d => guardians.any (fun g => g.did == d && isDeviceClass g.gclass))

/-- Extract the target `RootManifest` produced by a `RootTransition`. -/
def RootTransition.targetManifest : RootTransition → RootManifest
  | .successorReveal _ newM _ _ => newM
  | .guardianRecovery _ newM _ _ _ _ => newM

/-- Deterministic validity predicate for a single owner-root rotation transition from `prev`
under optional `lastVetoEpoch` cooldown tracking. Parameterized over abstract `commitFn`. -/
def validRootTransition
    (oracle : VerifyOracle) (commitFn : Did → Hash)
    (prev : RootManifest) (lastVetoEpoch : Option Nat) (tr : RootTransition) : Bool :=
  match tr with
  | .successorReveal prevEpoch newM revealedKey prevRootSig =>
      (prevEpoch == prev.epoch) &&
      (prev.successorCommitment != 0) &&
      (newM.successorCommitment != 0) &&
      (newM.epoch == prev.epoch + 1) &&
      (match newM.prevManifestHash with | some h => h == prev.manifestHash | none => false) &&
      (revealedKey == newM.rootDid) &&
      (commitFn revealedKey == prev.successorCommitment) &&
      (prevRootSig.signer == prev.rootDid) &&
      verifySig oracle prevRootSig
        (rootTransitionPayloadHash prev.epoch newM.epoch newM.rootDid newM.manifestHash) &&
      rootManifestSigValid oracle newM
  | .guardianRecovery prevEpoch newM approvals initiatedAtEpoch completedAtEpoch vetoed =>
      let verified := qualifiedRecoveryGuardianDids oracle prev newM approvals
      let cooldownOk :=
        match lastVetoEpoch with
        | none => true
        | some v => decide (v + prev.vetoCooldownEpochs ≤ initiatedAtEpoch)
      (prevEpoch == prev.epoch) &&
      (prev.successorCommitment != 0) &&
      (newM.successorCommitment != 0) &&
      (newM.epoch == prev.epoch + 1) &&
      (match newM.prevManifestHash with | some h => h == prev.manifestHash | none => false) &&
      !vetoed &&
      cooldownOk &&
      decide (initiatedAtEpoch + prev.recoveryDelayEpochs ≤ completedAtEpoch) &&
      decide (prev.guardianThreshold ≥ 1) &&
      decide (verified.length ≥ prev.guardianThreshold) &&
      hasMixedGuardianClasses prev.guardians verified &&
      rootManifestSigValid oracle newM

/-- Inductive reachability witness from a valid genesis `RootManifest` to `active` strictly
via `validRootTransition` steps. -/
inductive ValidRootChain
    (oracle : VerifyOracle) (commitFn : Did → Hash) :
    RootManifest → RootManifest → Prop where
  | genesis (g : RootManifest) :
      validGenesisManifest oracle g = true →
      ValidRootChain oracle commitFn g g
  | step (g prev : RootManifest) (lastVetoEpoch : Option Nat) (tr : RootTransition) :
      ValidRootChain oracle commitFn g prev →
      validRootTransition oracle commitFn prev lastVetoEpoch tr = true →
      ValidRootChain oracle commitFn g tr.targetManifest

/-- Detect equal-epoch conflicting signed root manifests against `st.knownRootManifests`. -/
def detectRootEquivocation
    (oracle : VerifyOracle) (st : NodeState) (m : RootManifest) : Option RootFaultEvidence :=
  if !rootManifestSigValid oracle m then none
  else
    match st.knownRootManifests.find? (fun existing =>
      existing.epoch == m.epoch && existing.manifestHash != m.manifestHash) with
    | some existing =>
        some {
          epoch := m.epoch
          manifestHash1 := existing.manifestHash
          manifestHash2 := m.manifestHash
          rootDid := m.rootDid
        }
    | none => none

/-- Deterministic root manifest ingestion: equal-epoch hash conflict sets `rootEquivocated := true`
and emits `RootFaultEvidence`; otherwise records valid mandatory-commitment manifests without
ever rolling back `activeRootEpoch`. -/
def ingestRootManifest
    (oracle : VerifyOracle) (st : NodeState) (m : RootManifest) :
    NodeState × Option RootFaultEvidence :=
  match detectRootEquivocation oracle st m with
  | some ev => ({ st with rootEquivocated := true }, some ev)
  | none =>
      if rootManifestSigValid oracle m && (m.successorCommitment != 0) then
        let known' := m :: st.knownRootManifests
        if m.epoch > st.activeRootEpoch then
          ({ st with
             activeRootEpoch := m.epoch
             activeManifestHash := m.manifestHash
             activeSuccessorCommitment := m.successorCommitment
             recoveryPending := false
             knownRootManifests := known' }, none)
        else
          ({ st with knownRootManifests := known' }, none)
      else (st, none)

/-- Apply an active-root-signed recovery veto: cancels the pending recovery attempt,
sets `lastVetoEpoch := some v.vetoCheckpointEpoch`, and emits `RootFaultEvidence`. -/
def applyRecoveryVeto
    (oracle : VerifyOracle) (st : NodeState) (activeRootDid : Did) (v : RecoveryVeto) :
    NodeState × Option RootFaultEvidence :=
  if st.recoveryPending &&
     (v.rootDid == activeRootDid) &&
     (v.epoch == st.activeRootEpoch) &&
     recoveryVetoSigValid oracle v then
    let ev : RootFaultEvidence := {
      epoch := v.epoch
      manifestHash1 := st.activeManifestHash
      manifestHash2 := v.targetManifestHash
      rootDid := v.rootDid
    }
    ({ st with
       recoveryPending := false
       lastVetoEpoch := some v.vetoCheckpointEpoch }, some ev)
  else (st, none)

/-! ### Owner-Root Soundness & Equivocation Lemmas (100% Constructive) -/

private theorem find?_eq_none_imp_root {α : Type} {p : α → Bool} :
    ∀ {xs : List α}, xs.find? p = none → ∀ x ∈ xs, p x = false
  | x :: xs, hFind, y, hy => by
      simp only [List.find?] at hFind
      cases hpx : p x <;> rw [hpx] at hFind
      · cases hy with
        | head => exact hpx
        | tail _ hm => exact find?_eq_none_imp_root hFind y hm
      · cases hFind

theorem detectRootEquivocation_some_of_conflict
    {oracle : VerifyOracle} {st : NodeState} {m1 m2 : RootManifest} {epoch : Nat}
    (hMem : m1 ∈ st.knownRootManifests)
    (hSig : rootManifestSigValid oracle m2 = true)
    (hE1 : m1.epoch = epoch) (hE2 : m2.epoch = epoch)
    (hNe : m1.manifestHash ≠ m2.manifestHash) :
    ∃ ev : RootFaultEvidence,
      detectRootEquivocation oracle st m2 = some ev ∧
      ev.epoch = epoch ∧
      ev.manifestHash2 = m2.manifestHash ∧
      ev.manifestHash1 ≠ m2.manifestHash := by
  unfold detectRootEquivocation
  rw [hSig, Bool.not_true, ite_false_eq (fun h => nomatch h)]
  let pred : RootManifest → Bool := fun existing =>
    existing.epoch == m2.epoch && existing.manifestHash != m2.manifestHash
  cases hFind : st.knownRootManifests.find? pred with
  | none =>
      have hFalse := find?_eq_none_imp_root hFind m1 hMem
      have hTrue : pred m1 = true := by
        simp only [pred, Bool.and_eq_true, beq_iff_eq, bne_eq_true_iff]
        exact ⟨hE1.trans hE2.symm, hNe⟩
      rw [hTrue] at hFalse; cases hFalse
  | some existing =>
      have hPred := List.find?_some hFind
      simp only [pred, Bool.and_eq_true, bne_eq_true_iff] at hPred
      exact ⟨{ epoch := m2.epoch, manifestHash1 := existing.manifestHash,
               manifestHash2 := m2.manifestHash, rootDid := m2.rootDid },
        rfl, hE2, rfl, hPred.2⟩

theorem mem_qualifiedRecoveryGuardianDids
    {oracle : VerifyOracle} {prev newM : RootManifest} {approvals : List GuardianApproval} {d : Did} :
    d ∈ qualifiedRecoveryGuardianDids oracle prev newM approvals ↔
      ∃ a ∈ approvals, a.guardian = d ∧ isQualifiedGuardianApproval oracle prev newM a = true := by
  unfold qualifiedRecoveryGuardianDids
  rw [mem_dedupDids, mem_map_iff]
  exact ⟨fun ⟨a, ha, hd⟩ => let ⟨hm, hq⟩ := List.mem_filter.mp ha; ⟨a, hm, hd, hq⟩,
         fun ⟨a, hm, hd, hq⟩ => ⟨a, List.mem_filter.mpr ⟨hm, hq⟩, hd⟩⟩

theorem validGenesisManifest_elim {oracle : VerifyOracle} {g : RootManifest}
    (h : validGenesisManifest oracle g = true) :
    g.epoch = 0 ∧ g.successorCommitment ≠ 0 ∧ rootManifestSigValid oracle g = true := by
  unfold validGenesisManifest at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨⟨hEp, _⟩, hComm⟩, hSig⟩ := h
  exact ⟨eq_of_beq hEp, bne_eq_true_iff.mp hComm, hSig⟩

theorem validRootChain_genesis_props
    {oracle : VerifyOracle} {commitFn : Did → Hash} {g active : RootManifest}
    (hChain : ValidRootChain oracle commitFn g active) :
    g.epoch = 0 ∧ g.successorCommitment ≠ 0 := by
  induction hChain with
  | genesis hGen =>
      obtain ⟨hEp, hComm, _⟩ := validGenesisManifest_elim hGen
      exact ⟨hEp, hComm⟩
  | step _ _ _ _ _ ih => exact ih

private theorem opt_hash_match_eq {o : Option Hash} {h : Hash}
    (hm : (match o with | some x => x == h | none => false) = true) : o = some h := by
  cases o with
  | none => cases hm
  | some x => exact congrArg some (eq_of_beq hm)

theorem validRootTransition_elim
    {oracle : VerifyOracle} {commitFn : Did → Hash}
    {prev : RootManifest} {lastVetoEpoch : Option Nat} {tr : RootTransition}
    (h : validRootTransition oracle commitFn prev lastVetoEpoch tr = true) :
    tr.targetManifest.successorCommitment ≠ 0 ∧
    rootManifestSigValid oracle tr.targetManifest = true ∧
    tr.targetManifest.epoch = prev.epoch + 1 ∧
    tr.targetManifest.prevManifestHash = some prev.manifestHash ∧
    ((commitFn tr.targetManifest.rootDid = prev.successorCommitment ∧
      ∃ prevRootSig : Sig,
        prevRootSig.signer = prev.rootDid ∧
        verifySig oracle prevRootSig
          (rootTransitionPayloadHash prev.epoch tr.targetManifest.epoch
            tr.targetManifest.rootDid tr.targetManifest.manifestHash) = true) ∨
     (∃ (approvals : List GuardianApproval) (initiatedAt completedAt : Nat),
       (∀ v, lastVetoEpoch = some v → v + prev.vetoCooldownEpochs ≤ initiatedAt) ∧
       initiatedAt + prev.recoveryDelayEpochs ≤ completedAt ∧
       prev.guardianThreshold ≥ 1 ∧
       ∃ gs : List Did,
         gs.length ≥ prev.guardianThreshold ∧
         gs.Nodup ∧
         (∃ gH ∈ prev.guardians, gH.did ∈ gs ∧ gH.gclass = .Human) ∧
         (∃ gD ∈ prev.guardians, gD.did ∈ gs ∧ gD.gclass = .Device) ∧
         (∀ d ∈ gs, ∃ a ∈ approvals,
           a.guardian = d ∧
           a.targetEpoch = tr.targetManifest.epoch ∧
           a.targetManifestHash = tr.targetManifest.manifestHash ∧
           guardianApprovalSigValid oracle a = true))) := by
  cases tr with
  | successorReveal prevEpoch newM revealedKey prevRootSig =>
      unfold validRootTransition at h
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, hNewComm⟩, hEp⟩, hPrevH⟩, hRevEq⟩, hCommit⟩, hSigner⟩, hVer⟩, hSig⟩ := h
      have hRevRoot : revealedKey = newM.rootDid := eq_of_beq hRevEq
      refine ⟨bne_eq_true_iff.mp hNewComm, hSig, eq_of_beq hEp, opt_hash_match_eq hPrevH,
        .inl ⟨hRevRoot ▸ eq_of_beq hCommit, prevRootSig, eq_of_beq hSigner, hVer⟩⟩
  | guardianRecovery prevEpoch newM approvals initiatedAt completedAt vetoed =>
      unfold validRootTransition at h
      dsimp only at h
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, hNewComm⟩, hEp⟩, hPrevH⟩, _⟩, hCool⟩, hDelay⟩, hThrPos⟩, hLen⟩, hMixed⟩, hSig⟩ := h
      unfold hasMixedGuardianClasses at hMixed
      obtain ⟨hHumAny, hDevAny⟩ := (Bool.and_eq_true _ _).mp hMixed
      obtain ⟨dH, hdHMem, hHumInner⟩ := any_eq_true_iff.mp hHumAny
      obtain ⟨gH, hgHMem, hgHCond⟩ := any_eq_true_iff.mp hHumInner
      obtain ⟨hgHDid, hgHCls⟩ := (Bool.and_eq_true _ _).mp hgHCond
      have hgHClass : gH.gclass = .Human := by cases hc : gH.gclass <;> simp [hc, isHumanClass] at hgHCls; rfl
      obtain ⟨dD, hdDMem, hDevInner⟩ := any_eq_true_iff.mp hDevAny
      obtain ⟨gD, hgDMem, hgDCond⟩ := any_eq_true_iff.mp hDevInner
      obtain ⟨hgDDid, hgDCls⟩ := (Bool.and_eq_true _ _).mp hgDCond
      have hgDClass : gD.gclass = .Device := by cases hc : gD.gclass <;> simp [hc, isDeviceClass] at hgDCls; rfl
      refine ⟨bne_eq_true_iff.mp hNewComm, hSig, eq_of_beq hEp, opt_hash_match_eq hPrevH,
        .inr ⟨approvals, initiatedAt, completedAt, ?_, of_decide_eq_true hDelay,
          of_decide_eq_true hThrPos,
          qualifiedRecoveryGuardianDids oracle prev newM approvals,
          of_decide_eq_true hLen, nodup_dedupDids _,
          ⟨gH, hgHMem, eq_of_beq hgHDid ▸ hdHMem, hgHClass⟩,
          ⟨gD, hgDMem, eq_of_beq hgDDid ▸ hdDMem, hgDClass⟩,
          fun d hd => ?_⟩⟩
      · intro v hv
        rw [hv] at hCool
        exact of_decide_eq_true hCool
      · obtain ⟨a, haMem, haG, haQual⟩ := mem_qualifiedRecoveryGuardianDids.mp hd
        unfold isQualifiedGuardianApproval at haQual
        simp only [Bool.and_eq_true] at haQual
        obtain ⟨⟨⟨haSig, haEp⟩, haHash⟩, _⟩ := haQual
        exact ⟨a, haMem, haG, eq_of_beq haEp, eq_of_beq haHash, haSig⟩

end DaemonSpec
