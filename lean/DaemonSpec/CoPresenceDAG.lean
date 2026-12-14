import DaemonSpec.Types
import DaemonSpec.DolevYao

/-!
# DaemonSpec.CoPresenceDAG — Causal Co-Presence Merkle DAG & Witness Quorums

Defines witness receipt verification, deduplicated qualified witness counting,
causal epoch checkpoint anchoring, and deterministic equivocation detection.
-/

namespace DaemonSpec

/-- Verify the cryptographic signature on a single `WitnessReceipt`. -/
def witnessSigValid (oracle : VerifyOracle) (w : WitnessReceipt) : Bool :=
  (w.sig.signer == w.witness) && verifySig oracle w.sig (witnessPayloadHash w)

/-- Returns `true` iff `w.timestamp <= now` and `now - w.timestamp <= st.maxWitnessAgeSec`. -/
def witnessFresh (st : NodeState) (now : Timestamp) (w : WitnessReceipt) : Bool :=
  w.timestamp <= now && (now - w.timestamp <= st.maxWitnessAgeSec)

/-- Returns `true` iff `w.distanceCm <= st.radiusCm`. -/
def witnessInRange (st : NodeState) (w : WitnessReceipt) : Bool :=
  w.distanceCm <= st.radiusCm

/-- Returns `true` iff `w` is a fully qualified witness receipt for `(subject, expectedEpochHash)`
from a trusted, non-revoked, non-equivocating peer distinct from `subject`. -/
def isQualifiedWitness
    (oracle : VerifyOracle) (st : NodeState) (subject : Did)
    (expectedEpochHash : Hash) (now : Timestamp) (w : WitnessReceipt) : Bool :=
  witnessSigValid oracle w &&
  st.trustedWitnesses.contains w.witness &&
  !st.revokedDids.contains w.witness &&
  !st.equivocators.contains w.witness &&
  (w.witness != subject) &&
  (w.subject == subject) &&
  (w.epochHash == expectedEpochHash) &&
  witnessInRange st w &&
  witnessFresh st now w

/-- Deduplicate a list of `Did`s while preserving first-seen order. -/
def dedupDids : List Did → List Did
  | [] => []
  | d :: rest =>
      let tail := dedupDids rest
      if tail.contains d then tail else d :: tail

/-- Extract pairwise-distinct witness `Did`s qualifying for `(subject, expectedEpochHash)` at `now`. -/
def qualifiedWitnessDids
    (oracle : VerifyOracle) (st : NodeState) (subject : Did)
    (expectedEpochHash : Hash) (now : Timestamp) (witnesses : List WitnessReceipt) : List Did :=
  dedupDids <| (witnesses.filter (isQualifiedWitness oracle st subject expectedEpochHash now)).map (·.witness)

/-- Returns `true` iff `anchor` resolves to an epoch in `st.knownEpochs`. -/
def hasKnownEpoch (st : NodeState) (anchor : Hash) : Bool :=
  st.knownEpochs.any fun e => e.rootHash == anchor

/-- Returns `true` iff an `EpochHeader` carries a valid signature from `e.author`. -/
def epochSigValid (oracle : VerifyOracle) (e : EpochHeader) : Bool :=
  (e.sig.signer == e.author) && verifySig oracle e.sig (epochPayloadHash e)

/-- Causal anchoring check for accepting a new `EpochHeader` into `st.knownEpochs`. -/
def validEpochCheckpoint (oracle : VerifyOracle) (st : NodeState) (e : EpochHeader) : Bool :=
  epochSigValid oracle e &&
  !st.revokedDids.contains e.author &&
  !st.equivocators.contains e.author &&
  if e.seq == 0 then true
  else
    !e.parents.isEmpty &&
    e.parents.all (hasKnownEpoch st) &&
    !(qualifiedWitnessDids oracle st e.author e.rootHash e.timestamp e.witnessCountersigs).isEmpty

/-- Detect equivocation against `st.knownEpochs`, emitting `FaultEvidence` on conflicting `(author, seq)`. -/
def detectEquivocation (oracle : VerifyOracle) (st : NodeState) (e : EpochHeader) : Option FaultEvidence :=
  if !epochSigValid oracle e then none
  else
    match st.knownEpochs.find? (fun existing =>
      existing.author == e.author && existing.seq == e.seq && existing.rootHash != e.rootHash) with
    | some existing =>
        some { actor := e.author, seq := e.seq, rootHash1 := existing.rootHash, rootHash2 := e.rootHash }
    | none => none

/-! ### Witness Deduplication, Quorum Pigeonhole & Equivocation Lemmas -/

theorem mem_dedupDids (xs : List Did) (d : Did) : d ∈ dedupDids xs ↔ d ∈ xs := by
  induction xs with
  | nil => exact ⟨id, id⟩
  | cons x rest ih =>
      simp only [dedupDids]
      cases hIn : (dedupDids rest).contains x with
      | true =>
          simp only [↓reduceIte]
          have hx : x ∈ dedupDids rest := contains_eq_true_iff.mp hIn
          exact ⟨fun hd => .tail _ (ih.mp hd), fun hm => by
            cases hm with | head => exact hx | tail _ hr => exact ih.mpr hr⟩
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          exact ⟨fun hm => by cases hm with | head => exact .head _ | tail _ hr => exact .tail _ (ih.mp hr),
                 fun hm => by cases hm with | head => exact .head _ | tail _ hr => exact .tail _ (ih.mpr hr)⟩

theorem nodup_dedupDids (xs : List Did) : (dedupDids xs).Nodup := by
  induction xs with
  | nil => exact List.nodup_nil
  | cons x rest ih =>
      simp only [dedupDids]
      cases hIn : (dedupDids rest).contains x with
      | true => simpa using ih
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          refine List.nodup_cons.mpr ⟨fun hx => ?_, ih⟩
          rw [contains_eq_true_iff.mpr hx] at hIn
          cases hIn

/-- Constructive first-occurrence erasure avoiding `Classical.propDecidable` in `List.length_erase_of_mem`. -/
private def erase1 {α : Type} [DecidableEq α] (a : α) : List α → List α
  | [] => []
  | y :: ys => if y = a then ys else y :: erase1 a ys

private theorem mem_erase1_of_ne {α : Type} [DecidableEq α] {z a : α} (hne : z ≠ a) :
    ∀ {ys : List α}, z ∈ ys → z ∈ erase1 a ys
  | _ :: _, .head _ => by
      simp only [erase1]; exact if h : z = a then absurd h hne else by simp only [h, ↓reduceIte]; exact .head _
  | y :: _, .tail _ hm => by
      simp only [erase1]
      exact if h : y = a then by simp only [h, ↓reduceIte]; exact hm
      else by simp only [h, ↓reduceIte]; exact .tail _ (mem_erase1_of_ne hne hm)

private theorem length_erase1_of_mem {α : Type} [DecidableEq α] {a : α} :
    ∀ {ys : List α}, a ∈ ys → (erase1 a ys).length + 1 = ys.length
  | _ :: _, .head _ => by simp only [erase1, ↓reduceIte, List.length_cons]
  | y :: _, .tail _ hm => by
      simp only [erase1]
      exact if h : y = a then by simp only [h, ↓reduceIte]; rfl
      else by simp only [h, ↓reduceIte, List.length_cons, length_erase1_of_mem hm]

theorem nodup_length_le_of_subset {α : Type} [DecidableEq α] :
    ∀ (xs ys : List α), xs.Nodup → (∀ x ∈ xs, x ∈ ys) → xs.length ≤ ys.length
  | [], _, _, _ => Nat.zero_le _
  | x :: rest, ys, hNodup, hSub => by
      have ⟨hxNotIn, hRestNodup⟩ := List.nodup_cons.mp hNodup
      have hxIn : x ∈ ys := hSub x (.head _)
      have hIh := nodup_length_le_of_subset rest (erase1 x ys) hRestNodup fun z hz =>
        mem_erase1_of_ne (fun (h : z = x) => hxNotIn (h ▸ hz)) (hSub z (.tail _ hz))
      rw [List.length_cons, ← length_erase1_of_mem hxIn]
      exact Nat.succ_le_succ hIh

theorem mem_qualifiedWitnessDids
    {oracle : VerifyOracle} {st : NodeState} {subject : Did}
    {expectedEpochHash : Hash} {now : Timestamp} {witnesses : List WitnessReceipt} {w : Did} :
    w ∈ qualifiedWitnessDids oracle st subject expectedEpochHash now witnesses ↔
      ∃ r ∈ witnesses, r.witness = w ∧
        isQualifiedWitness oracle st subject expectedEpochHash now r = true := by
  unfold qualifiedWitnessDids
  rw [mem_dedupDids, mem_map_iff]
  exact ⟨fun ⟨r, hr, hw⟩ => let ⟨hm, hq⟩ := List.mem_filter.mp hr; ⟨r, hm, hw, hq⟩,
         fun ⟨r, hm, hw, hq⟩ => ⟨r, List.mem_filter.mpr ⟨hm, hq⟩, hw⟩⟩

theorem isQualifiedWitness_elim
    {oracle : VerifyOracle} {st : NodeState} {subject : Did}
    {expectedEpochHash : Hash} {now : Timestamp} {w : WitnessReceipt}
    (h : isQualifiedWitness oracle st subject expectedEpochHash now w = true) :
    witnessSigValid oracle w = true ∧
    w.witness ∈ st.trustedWitnesses ∧
    w.witness ∉ st.revokedDids ∧
    w.witness ∉ st.equivocators ∧
    w.witness ≠ subject ∧
    w.subject = subject ∧
    w.epochHash = expectedEpochHash ∧
    witnessInRange st w = true ∧
    witnessFresh st now w = true := by
  unfold isQualifiedWitness at h
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨hSig, hTrust⟩, hNotRev⟩, hNotEq⟩, hNeSubj⟩, hSubj⟩, hEpoch⟩, hRange⟩, hFresh⟩ := h
  refine ⟨hSig, contains_eq_true_iff.mp hTrust, ?_, ?_,
    bne_eq_true_iff.mp hNeSubj, eq_of_beq hSubj, eq_of_beq hEpoch, hRange, hFresh⟩
  · intro hIn; rw [contains_eq_true_iff.mpr hIn] at hNotRev; cases hNotRev
  · intro hIn; rw [contains_eq_true_iff.mpr hIn] at hNotEq; cases hNotEq

theorem canSynthesizeWitnesses_mem {model : AdversaryModel} :
    ∀ {ws : List WitnessReceipt}, CanSynthesizeWitnesses model ws →
      ∀ {r : WitnessReceipt}, r ∈ ws → CanSynthesize model r.sig (witnessPayloadHash r)
  | _, .cons _ _ hw _, _, .head _ => hw
  | _, .cons _ _ _ hRest, _, .tail _ hTail => canSynthesizeWitnesses_mem hRest hTail

private theorem find?_eq_none_imp {α : Type} {p : α → Bool} :
    ∀ {xs : List α}, xs.find? p = none → ∀ x ∈ xs, p x = false
  | x :: xs, hFind, y, hy => by
      simp only [List.find?] at hFind
      cases hpx : p x <;> rw [hpx] at hFind
      · cases hy with
        | head => exact hpx
        | tail _ hm => exact find?_eq_none_imp hFind y hm
      · cases hFind

theorem detectEquivocation_some_of_conflict
    {oracle : VerifyOracle} {st : NodeState} {h1 h2 : EpochHeader} {d : Did} {seq : SeqNo}
    (hMem : h1 ∈ st.knownEpochs) (hSig : epochSigValid oracle h2 = true)
    (hA1 : h1.author = d) (hA2 : h2.author = d)
    (hS1 : h1.seq = seq) (hS2 : h2.seq = seq) (hNe : h1.rootHash ≠ h2.rootHash) :
    ∃ ev : FaultEvidence,
      detectEquivocation oracle st h2 = some ev ∧
      ev.actor = d ∧ ev.seq = seq ∧ ev.rootHash2 = h2.rootHash ∧ ev.rootHash1 ≠ h2.rootHash := by
  unfold detectEquivocation
  rw [hSig, Bool.not_true, ite_false_eq (fun h => nomatch h)]
  let pred : EpochHeader → Bool := fun existing =>
    existing.author == h2.author && existing.seq == h2.seq && existing.rootHash != h2.rootHash
  cases hFind : st.knownEpochs.find? pred with
  | none =>
      have hFalse := find?_eq_none_imp hFind h1 hMem
      have hTrue : pred h1 = true := by
        simp only [pred, Bool.and_eq_true, beq_iff_eq, bne_eq_true_iff]
        exact ⟨⟨hA1.trans hA2.symm, hS1.trans hS2.symm⟩, hNe⟩
      rw [hTrue] at hFalse; cases hFalse
  | some existing =>
      have hPred := List.find?_some hFind
      simp only [pred, Bool.and_eq_true, bne_eq_true_iff] at hPred
      exact ⟨{ actor := h2.author, seq := h2.seq, rootHash1 := existing.rootHash, rootHash2 := h2.rootHash },
        rfl, hA2, hS2, rfl, hPred.2⟩

end DaemonSpec
