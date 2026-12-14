import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.Capability
import DaemonSpec.CoPresenceDAG
import DaemonSpec.PolicyKernel
import DaemonSpec.StateMachine

/-!
# DaemonSpec.Soundness — 8 Core Formal Soundness Theorems

Zero Mathlib (`Init` / `Std` only). Complete constructive formal proofs with zero
unproved placeholders, compiler escapes, or custom axioms.

Allowed axiom footprint: subset of `{propext, Classical.choice, Quot.sound}`.
-/

namespace DaemonSpec

/-- Theorem 1: Monotonic attenuation along any valid delegation chain.
Every link `d` in a valid chain starting at `root` satisfies `Scope.sub d.scope root.scope = true`,
`d.notBefore ≥ root.notBefore`, and `d.expiry ≤ root.expiry`. -/
theorem attenuation_monotonic
    (oracle : VerifyOracle) (st : NodeState) (chain : List Delegation)
    (invoker : Did) (requiredScope : Scope) (now : Timestamp)
    (root d : Delegation)
    (hValid : validChain oracle st chain invoker requiredScope now = true)
    (hRoot : chain.head? = some root)
    (hd : d ∈ chain) :
    Scope.sub d.scope root.scope = true ∧
    d.notBefore ≥ root.notBefore ∧
    d.expiry ≤ root.expiry := by
  cases chain with
  | nil =>
      simp at hRoot
  | cons head rest =>
      simp only [List.head?_cons, Option.some.injEq] at hRoot
      subst hRoot
      have hNone := (validChain_iff_validateChain_none ..).mp hValid
      obtain ⟨hNb, hExp, hSc⟩ := validateChain_none_monotonic hNone
      exact ⟨
        chainScopeAttenuated_mem hSc d hd,
        chainNotBeforeMonotonic_mem hNb d hd,
        chainExpiryMonotonic_mem hExp d hd
      ⟩

/-- Theorem 2: Irreversibility of CID and issuer revocations across any reachable state.
Once a CID or issuer referenced by `req` is revoked in `st`, every state `st'` reachable
via `StepStar oracle st st'` denies `req`. -/
theorem revocation_irreversible
    (oracle : VerifyOracle) (st st' : NodeState) (req : IntentRequest)
    (hRev :
      (∃ cid, cid ∈ st.revokedCids ∧ ∃ d ∈ req.chain, d.cid = cid) ∨
      (∃ issuer, issuer ∈ st.revokedDids ∧ (req.invoker = issuer ∨ ∃ d ∈ req.chain, d.issuer = issuer)))
    (hReach : StepStar oracle st st') :
    ∃ r, admit oracle st' req = Decision.Deny r := by
  rcases hRev with ⟨cid, hCidMem, d, hdMem, hdCid⟩ | ⟨issuer, hIssMem, hIssRef⟩
  · have hCidMem' : cid ∈ st'.revokedCids := stepStar_revokedCids_mono hReach cid hCidMem
    have hHasCid : chainHasRevokedCid st' req.chain = true := by
      unfold chainHasRevokedCid
      simp only [List.any_eq_true]
      refine ⟨d, hdMem, List.contains_iff_mem.mpr (hdCid.symm ▸ hCidMem')⟩
    obtain ⟨r, hr⟩ :=
      validateChain_isSome_of_revokedCid
        (oracle := oracle) (invoker := req.invoker)
        (requiredScope := req.requiredScope) (now := req.now) hHasCid
    exact ⟨r, by simp [admit, hr]⟩
  · have hIssMem' : issuer ∈ st'.revokedDids := stepStar_revokedDids_mono hReach issuer hIssMem
    have hHasIss : chainHasRevokedIssuer st' req.chain req.invoker = true := by
      unfold chainHasRevokedIssuer
      simp only [Bool.or_eq_true, List.any_eq_true]
      rcases hIssRef with hInv | ⟨d, hdMem, hdIss⟩
      · exact Or.inl (List.contains_iff_mem.mpr (hInv.symm ▸ hIssMem'))
      · exact Or.inr ⟨d, hdMem, List.contains_iff_mem.mpr (hdIss.symm ▸ hIssMem')⟩
    obtain ⟨r, hr⟩ :=
      validateChain_isSome_of_revokedIssuer
        (oracle := oracle) (invoker := req.invoker)
        (requiredScope := req.requiredScope) (now := req.now) hHasIss
    exact ⟨r, by simp [admit, hr]⟩

/-- Theorem 3: High-tier admission requires a pairwise-distinct qualified witness quorum of size `≥ st.quorumK ≥ 1`. -/
theorem quorum_co_presence_required
    (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest)
    (hTier : req.tier = Tier.High)
    (hPermit : admit oracle st req = Decision.Permit) :
    st.quorumK ≥ 1 ∧
    ∃ anchorHash,
      req.causalAnchor = some anchorHash ∧
      hasKnownEpoch st anchorHash = true ∧
      ∃ ws : List Did,
        ws.length ≥ st.quorumK ∧
        ws.Nodup ∧
        ∀ w ∈ ws,
          w ∈ st.trustedWitnesses ∧
          w ∉ st.revokedDids ∧
          w ∉ st.equivocators ∧
          ∃ r ∈ req.witnesses,
            r.witness = w ∧
            r.subject = req.invoker ∧
            r.epochHash = anchorHash ∧
            witnessSigValid oracle r = true ∧
            witnessInRange st r = true ∧
            witnessFresh st req.now r = true := by
  obtain ⟨_, anchorHash, hAnc, hKnown, hWit, _, _⟩ := admit_high_permit_elim hTier hPermit
  obtain ⟨hKPos, hLen⟩ := validateWitnesses_none_elim hWit
  refine ⟨hKPos, anchorHash, hAnc, hKnown,
    qualifiedWitnessDids oracle st req.invoker anchorHash req.now req.witnesses,
    hLen, nodup_dedupDids _, ?_⟩
  intro w hw
  obtain ⟨r, hrMem, hrWit, hrQual⟩ := mem_qualifiedWitnessDids.mp hw
  obtain ⟨hSig, hTrust, hNotRev, hNotEq, _, hSubj, hEpoch, hRange, hFresh⟩ :=
    isQualifiedWitness_elim hrQual
  exact ⟨
    hrWit ▸ hTrust,
    hrWit ▸ hNotRev,
    hrWit ▸ hNotEq,
    r, hrMem, hrWit, hSubj, hEpoch, hSig, hRange, hFresh
  ⟩

/-- Theorem 4: Conflicting signed epoch headers for the same `(d, seq)` deterministically emit
`FaultEvidence` and quarantine `d` in `equivocators`. -/
theorem equivocation_detectable
    (oracle : VerifyOracle) (st : NodeState) (h1 h2 : EpochHeader) (d : Did) (seq : SeqNo)
    (hMem : h1 ∈ st.knownEpochs)
    (hSig : epochSigValid oracle h2 = true)
    (hA1 : h1.author = d) (hA2 : h2.author = d)
    (hS1 : h1.seq = seq) (hS2 : h2.seq = seq)
    (hNe : h1.rootHash ≠ h2.rootHash) :
    ∃ ev : FaultEvidence,
      (ingestEpochFn oracle st h2).2 = some ev ∧
      ev.actor = d ∧
      ev.seq = seq ∧
      ev.rootHash2 = h2.rootHash ∧
      ev.rootHash1 ≠ h2.rootHash ∧
      d ∈ (ingestEpochFn oracle st h2).1.equivocators := by
  obtain ⟨ev, hDet, hActor, hSeq, hR2, hR1Ne⟩ :=
    detectEquivocation_some_of_conflict hMem hSig hA1 hA2 hS1 hS2 hNe
  refine ⟨ev, ?_, hActor, hSeq, hR2, hR1Ne, ?_⟩
  · simp [ingestEpochFn, hDet]
  · simp only [ingestEpochFn, hDet]
    exact (mem_insertUnique h2.author st.equivocators d).mpr (Or.inl hA2.symm)

/-- Theorem 5: Non-vacuous Byzantine quorum isolation under the symbolic Dolev-Yao adversary model.
When fewer than `st.quorumK` trusted witnesses are Byzantine (`model.B`), `oracle` satisfies
`UnforgeabilityInvariant model oracle`, the witness bundle is adversary-synthesized via
`CanSynthesizeWitnesses`, and no honest trusted witness logged a fresh in-range receipt for
`req.invoker`, then `admit oracle st req` cannot return `Decision.Permit` for `Tier.High`. -/
theorem byzantine_quorum_isolation
    (oracle : VerifyOracle) (model : AdversaryModel)
    [DecidablePred model.B]
    (st : NodeState) (req : IntentRequest)
    (hUnforge : UnforgeabilityInvariant model oracle)
    (hByzBound : (st.trustedWitnesses.filter (fun w => decide (model.B w))).length < st.quorumK)
    (hTier : req.tier = Tier.High)
    (hSynth : CanSynthesizeWitnesses model req.witnesses)
    (hNoHonest :
      ∀ r ∈ req.witnesses,
        ¬ model.B r.witness →
        r.witness ∈ st.trustedWitnesses →
        witnessInRange st r = true →
        witnessFresh st req.now r = true →
        r.subject = req.invoker →
        (r.witness, witnessPayloadHash r) ∉ model.honestLog) :
    admit oracle st req ≠ Decision.Permit := by
  intro hPermit
  obtain ⟨_, _, _, _, ws, hWsLen, hWsNodup, hWsAll⟩ :=
    quorum_co_presence_required oracle st req hTier hPermit
  have hSubByz : ∀ w ∈ ws, w ∈ st.trustedWitnesses.filter (fun w => decide (model.B w)) := by
    intro w hw
    obtain ⟨hTrust, _, _, r, hrMem, hrWit, hSubj, _, hSig, hRange, hFresh⟩ := hWsAll w hw
    have hSigSplit : r.sig.signer = r.witness ∧ verifySig oracle r.sig (witnessPayloadHash r) = true := by
      unfold witnessSigValid at hSig
      simp only [Bool.and_eq_true, beq_iff_eq] at hSig
      exact hSig
    have hByzW : model.B w := by
      cases canSynthesizeWitnesses_mem hSynth hrMem with
      | byzantineSign hB _ =>
          rw [← hrWit, ← hSigSplit.1]
          exact hB
      | replayHonest _ _ =>
          if hB : model.B w then
            exact hB
          else
            exfalso
            have hNotBr : ¬ model.B r.witness := hrWit.symm ▸ hB
            have hLog : (r.witness, witnessPayloadHash r) ∈ model.honestLog :=
              hUnforge r.witness (witnessPayloadHash r) r.sig hNotBr hSigSplit.2 hSigSplit.1
            exact hNoHonest r hrMem hNotBr (hrWit.symm ▸ hTrust) hRange hFresh hSubj hLog
    exact List.mem_filter.mpr ⟨hTrust, decide_eq_true hByzW⟩
  have hLe : ws.length ≤ (st.trustedWitnesses.filter (fun w => decide (model.B w))).length :=
    nodup_length_le_of_subset ws _ hWsNodup hSubByz
  omega

/-- Theorem 6: Causal anchoring requirement for non-genesis co-presence checkpoints.
Every accepted `EpochHeader` with `e.seq > 0` has non-empty `parents`, every parent resolves
in `st.knownEpochs`, and at least one verified witness counter-signature comes from a
non-revoked, non-equivocating trusted peer distinct from `e.author`. -/
theorem causal_anchoring_required
    (oracle : VerifyOracle) (st : NodeState) (e : EpochHeader)
    (hValid : validEpochCheckpoint oracle st e = true)
    (hSeq : e.seq > 0) :
    e.parents ≠ [] ∧
    (∀ p ∈ e.parents, hasKnownEpoch st p = true) ∧
    ∃ w ∈ e.witnessCountersigs,
      w.witness ≠ e.author ∧
      w.witness ∈ st.trustedWitnesses ∧
      w.witness ∉ st.revokedDids ∧
      w.witness ∉ st.equivocators ∧
      witnessSigValid oracle w = true := by
  unfold validEpochCheckpoint at hValid
  have hSeqNe : (e.seq == 0) = false := beq_eq_false_iff_ne.mpr (Nat.ne_of_gt hSeq)
  simp only [hSeqNe, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true,
    Bool.not_eq_true', List.isEmpty_eq_false_iff, List.all_eq_true] at hValid
  obtain ⟨⟨⟨_, _⟩, _⟩, ⟨hParentsNe, hParentsKnown⟩, hWitNe⟩ := hValid
  refine ⟨hParentsNe, hParentsKnown, ?_⟩
  cases hQ : qualifiedWitnessDids oracle st e.author e.rootHash e.timestamp e.witnessCountersigs with
  | nil =>
      contradiction
  | cons d rest =>
      have hdMem : d ∈ qualifiedWitnessDids oracle st e.author e.rootHash e.timestamp e.witnessCountersigs := by
        rw [hQ]
        exact List.mem_cons_self ..
      obtain ⟨w, hwMem, _, hwQual⟩ := mem_qualifiedWitnessDids.mp hdMem
      obtain ⟨hSig, hTrust, hNotRev, hNotEq, hNeAuth, _, _, _, _⟩ := isQualifiedWitness_elim hwQual
      exact ⟨w, hwMem, hNeAuth, hTrust, hNotRev, hNotEq, hSig⟩

/-- Theorem 7: Join-semilattice algebraic laws for CRDT state merge on
`(revokedCids, revokedDids, equivocators)` up to `SecuritySetsEq`. -/
theorem revocation_crdt_semilattice (a b c : NodeState) :
    SecuritySetsEq (mergeState a b) (mergeState b a) ∧
    SecuritySetsEq (mergeState (mergeState a b) c) (mergeState a (mergeState b c)) ∧
    SecuritySetsEq (mergeState a a) a := by
  refine ⟨?_, ?_, ?_⟩
  · exact ⟨
      unionUnique_comm a.revokedCids b.revokedCids,
      unionUnique_comm a.revokedDids b.revokedDids,
      unionUnique_comm a.equivocators b.equivocators
    ⟩
  · exact ⟨
      unionUnique_assoc a.revokedCids b.revokedCids c.revokedCids,
      unionUnique_assoc a.revokedDids b.revokedDids c.revokedDids,
      unionUnique_assoc a.equivocators b.equivocators c.equivocators
    ⟩
  · exact ⟨
      unionUnique_idem a.revokedCids,
      unionUnique_idem a.revokedDids,
      unionUnique_idem a.equivocators
    ⟩

/-- Theorem 8: `admit` is total and fail-closed with exact canonical `DenyReason` codes. -/
theorem decision_soundness_and_fail_closed
    (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest) :
    (req.chain = [] → admit oracle st req = Decision.Deny .EmptyOrMalformedChain) ∧
    (chainWellFormed req.chain req.invoker = true →
      hasDuplicateCids req.chain = true →
      admit oracle st req = Decision.Deny .CyclicChain) ∧
    (chainWellFormed req.chain req.invoker = true →
      hasDuplicateCids req.chain = false →
      req.chain.length > st.maxChainDepth →
      admit oracle st req = Decision.Deny .ChainDepthExceeded) ∧
    (req.tier = Tier.High →
      validChain oracle st req.chain req.invoker req.requiredScope req.now = true →
      causalAnchorResolved st req = true →
      st.quorumK = 0 →
      admit oracle st req = Decision.Deny .InsufficientWitnessQuorum) ∧
    (chainWellFormed req.chain req.invoker = true →
      hasDuplicateCids req.chain = false →
      req.chain.length ≤ st.maxChainDepth →
      chainSigsValid oracle req.chain = false →
      admit oracle st req = Decision.Deny .InvalidSignature) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hEmpty
    simp [admit, validateChain, chainWellFormed, hEmpty]
  · intro hWf hDup
    simp [admit, validateChain, hWf, hDup]
  · intro hWf hNoDup hDepth
    simp [admit, validateChain, hWf, hNoDup, hDepth]
  · intro hTier hValid hAnc hZero
    have hValNone := (validChain_iff_validateChain_none ..).mp hValid
    obtain ⟨anchorHash, hAncEq, hKnown⟩ := (causalAnchorResolved_iff st req).mp hAnc
    simp [admit, hValNone, hTier, hAncEq, hKnown, validateWitnesses, hZero]
  · intro hWf hNoDup hLe hBadSig
    have hNotGt : ¬ req.chain.length > st.maxChainDepth := by omega
    simp [admit, validateChain, hWf, hNoDup, hNotGt, hBadSig]

/-- Convenience corollary retained for backwards compatibility with Phase 0 smoke checks. -/
theorem empty_chain_fails_closed
    (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest)
    (hEmpty : req.chain = []) :
    admit oracle st req = .Deny .EmptyOrMalformedChain :=
  (decision_soundness_and_fail_closed oracle st req).1 hEmpty

end DaemonSpec
