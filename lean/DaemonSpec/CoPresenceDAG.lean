import DaemonSpec.Types
import DaemonSpec.DolevYao

/-!
# DaemonSpec.CoPresenceDAG — Causal Co-Presence Merkle DAG & Witness Quorums

Defines:
- Witness receipt verification (signature, revocation, equivocation, range, freshness)
- Distinct qualified witness counting for `Tier.High` quorums
- Causal anchor resolution in `NodeState.knownEpochs`
- Causal anchoring validation for incoming `EpochHeader` checkpoints
- Deterministic equivocation detection emitting `FaultEvidence`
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
    (oracle : VerifyOracle)
    (st : NodeState)
    (subject : Did)
    (expectedEpochHash : Hash)
    (now : Timestamp)
    (w : WitnessReceipt) : Bool :=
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

/-- Extract the pairwise-distinct witness `Did`s from `witnesses` that qualify for
`(subject, expectedEpochHash)` at `now`. -/
def qualifiedWitnessDids
    (oracle : VerifyOracle)
    (st : NodeState)
    (subject : Did)
    (expectedEpochHash : Hash)
    (now : Timestamp)
    (witnesses : List WitnessReceipt) : List Did :=
  dedupDids <| (witnesses.filter (isQualifiedWitness oracle st subject expectedEpochHash now)).map (·.witness)

/-- Returns `true` iff `anchor` resolves to an epoch in `st.knownEpochs`. -/
def hasKnownEpoch (st : NodeState) (anchor : Hash) : Bool :=
  st.knownEpochs.any fun e => e.rootHash == anchor

/-- Returns `true` iff an `EpochHeader` carries a valid signature from `e.author`. -/
def epochSigValid (oracle : VerifyOracle) (e : EpochHeader) : Bool :=
  (e.sig.signer == e.author) && verifySig oracle e.sig (epochPayloadHash e)

/-- Causal anchoring check for accepting a new `EpochHeader` into `st.knownEpochs`:
- Valid epoch signature from `e.author`, who is neither revoked nor equivocating.
- If `e.seq > 0`:
  - `e.parents` is non-empty,
  - every parent hash resolves in `st.knownEpochs`,
  - at least one verified `WitnessReceipt` counter-signature from a trusted, non-revoked,
    non-equivocating peer `w ≠ e.author` bound to `(e.author, e.rootHash)` within range & freshness. -/
def validEpochCheckpoint (oracle : VerifyOracle) (st : NodeState) (e : EpochHeader) : Bool :=
  epochSigValid oracle e &&
  !st.revokedDids.contains e.author &&
  !st.equivocators.contains e.author &&
  if e.seq == 0 then
    true
  else
    !e.parents.isEmpty &&
    e.parents.all (hasKnownEpoch st) &&
    !(qualifiedWitnessDids oracle st e.author e.rootHash e.timestamp e.witnessCountersigs).isEmpty

/-- Detect equivocation against `st.knownEpochs`: if a valid signed epoch `e` conflicts with
an existing known epoch `existing` having the same `(author, seq)` and distinct `rootHash`,
return `some (FaultEvidence e.author e.seq existing.rootHash e.rootHash)`. -/
def detectEquivocation
    (oracle : VerifyOracle)
    (st : NodeState)
    (e : EpochHeader) : Option FaultEvidence :=
  if !epochSigValid oracle e then
    none
  else
    match st.knownEpochs.find? (fun existing =>
      existing.author == e.author &&
      existing.seq == e.seq &&
      existing.rootHash != e.rootHash) with
    | some existing =>
        some {
          actor := e.author
          seq := e.seq
          rootHash1 := existing.rootHash
          rootHash2 := e.rootHash
        }
    | none => none

/-! ### Witness Deduplication, Quorum Pigeonhole & Equivocation Lemmas -/

theorem mem_dedupDids (xs : List Did) (d : Did) :
    d ∈ dedupDids xs ↔ d ∈ xs := by
  induction xs with
  | nil => simp [dedupDids]
  | cons x rest ih =>
      simp only [dedupDids]
      by_cases hIn : (dedupDids rest).contains x = true
      · simp only [hIn, ↓reduceIte, List.mem_cons]
        have hx : x ∈ dedupDids rest := List.contains_iff_mem.mp hIn
        constructor
        · intro hd
          exact Or.inr (ih.mp hd)
        · rintro (rfl | hRest)
          · exact hx
          · exact ih.mpr hRest
      · simp only [hIn, Bool.false_eq_true, ↓reduceIte, List.mem_cons]
        rw [ih]

theorem nodup_dedupDids (xs : List Did) : (dedupDids xs).Nodup := by
  induction xs with
  | nil => simp [dedupDids]
  | cons x rest ih =>
      simp only [dedupDids]
      by_cases hIn : (dedupDids rest).contains x = true
      · simp only [hIn, ↓reduceIte]
        exact ih
      · simp only [hIn, Bool.false_eq_true, ↓reduceIte, List.nodup_cons]
        refine ⟨?_, ih⟩
        intro hx
        exact hIn (List.contains_iff_mem.mpr hx)

theorem nodup_length_le_of_subset {α : Type} [DecidableEq α] :
    ∀ (xs ys : List α), xs.Nodup → (∀ x ∈ xs, x ∈ ys) → xs.length ≤ ys.length
  | [], _, _, _ => Nat.zero_le _
  | x :: rest, ys, hNodup, hSub => by
      have ⟨hxNotIn, hRestNodup⟩ := List.nodup_cons.mp hNodup
      have hxIn : x ∈ ys := hSub x (List.mem_cons_self ..)
      have hSubErase : ∀ z ∈ rest, z ∈ ys.erase x := by
        intro z hz
        have hne : z ≠ x := fun h => hxNotIn (h ▸ hz)
        exact (List.mem_erase_of_ne hne).mpr (hSub z (List.mem_cons_of_mem x hz))
      have hIh := nodup_length_le_of_subset rest (ys.erase x) hRestNodup hSubErase
      have hLen : (ys.erase x).length + 1 = ys.length := by
        rw [List.length_erase_of_mem hxIn]
        have hPos : 0 < ys.length := List.length_pos_of_mem hxIn
        omega
      simp only [List.length_cons]
      omega

theorem mem_qualifiedWitnessDids
    {oracle : VerifyOracle} {st : NodeState} {subject : Did}
    {expectedEpochHash : Hash} {now : Timestamp} {witnesses : List WitnessReceipt}
    {w : Did} :
    w ∈ qualifiedWitnessDids oracle st subject expectedEpochHash now witnesses ↔
      ∃ r ∈ witnesses, r.witness = w ∧
        isQualifiedWitness oracle st subject expectedEpochHash now r = true := by
  unfold qualifiedWitnessDids
  rw [mem_dedupDids]
  simp only [List.mem_map, List.mem_filter]
  constructor
  · rintro ⟨r, ⟨hrMem, hrQual⟩, rfl⟩
    exact ⟨r, hrMem, rfl, hrQual⟩
  · rintro ⟨r, hrMem, rfl, hrQual⟩
    exact ⟨r, ⟨hrMem, hrQual⟩, rfl⟩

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
  simp only [Bool.and_eq_true, Bool.not_eq_true', bne_iff_ne, beq_iff_eq] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨hSig, hTrust⟩, hNotRev⟩, hNotEq⟩, hNeSubj⟩, hSubj⟩, hEpoch⟩, hRange⟩, hFresh⟩ := h
  refine ⟨hSig, List.contains_iff_mem.mp hTrust, ?_, ?_, hNeSubj, hSubj, hEpoch, hRange, hFresh⟩
  · intro hIn
    have hT : st.revokedDids.contains w.witness = true := List.contains_iff_mem.mpr hIn
    rw [hNotRev] at hT
    contradiction
  · intro hIn
    have hT : st.equivocators.contains w.witness = true := List.contains_iff_mem.mpr hIn
    rw [hNotEq] at hT
    contradiction

theorem canSynthesizeWitnesses_mem
    {model : AdversaryModel} {ws : List WitnessReceipt}
    (hSynth : CanSynthesizeWitnesses model ws) :
    ∀ {r : WitnessReceipt}, r ∈ ws → CanSynthesize model r.sig (witnessPayloadHash r) := by
  induction hSynth with
  | nil =>
      intro r hr
      contradiction
  | cons w rest hw _ ih =>
      intro r hr
      rcases List.mem_cons.mp hr with rfl | hTail
      · exact hw
      · exact ih hTail

theorem detectEquivocation_some_of_conflict
    {oracle : VerifyOracle} {st : NodeState} {h1 h2 : EpochHeader} {d : Did} {seq : SeqNo}
    (hMem : h1 ∈ st.knownEpochs)
    (hSig : epochSigValid oracle h2 = true)
    (hA1 : h1.author = d) (hA2 : h2.author = d)
    (hS1 : h1.seq = seq) (hS2 : h2.seq = seq)
    (hNe : h1.rootHash ≠ h2.rootHash) :
    ∃ ev : FaultEvidence,
      detectEquivocation oracle st h2 = some ev ∧
      ev.actor = d ∧
      ev.seq = seq ∧
      ev.rootHash2 = h2.rootHash ∧
      ev.rootHash1 ≠ h2.rootHash := by
  unfold detectEquivocation
  simp only [hSig, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  let pred : EpochHeader → Bool := fun existing =>
    existing.author == h2.author && existing.seq == h2.seq && existing.rootHash != h2.rootHash
  cases hFind : st.knownEpochs.find? pred with
  | none =>
      exfalso
      have hTrue : pred h1 = true := by
        simp [pred, hA1, hA2, hS1, hS2, hNe]
      exact List.find?_eq_none.mp hFind h1 hMem hTrue
  | some existing =>
      have hPred : pred existing = true := List.find?_some hFind
      simp only [pred, Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at hPred
      refine ⟨{ actor := h2.author, seq := h2.seq, rootHash1 := existing.rootHash, rootHash2 := h2.rootHash },
        rfl, hA2, hS2, rfl, hPred.2⟩

end DaemonSpec
