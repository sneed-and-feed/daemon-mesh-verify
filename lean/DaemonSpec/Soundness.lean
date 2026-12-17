import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.Capability
import DaemonSpec.CoPresenceDAG
import DaemonSpec.PolicyKernel
import DaemonSpec.StateMachine

/-!
# DaemonSpec.Soundness — 10 Core Formal Soundness Theorems

Zero Mathlib (`Init` / `Std` only). Constructive proofs with zero `Classical.choice`,
zero unproved placeholders, zero compiler escapes, and locked theorem signatures.
-/

namespace DaemonSpec

/-- Theorem 1: Monotonic attenuation along any valid delegation chain. -/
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
  | nil => cases hRoot
  | cons _ _ =>
      cases hRoot
      obtain ⟨hNb, hExp, hSc⟩ :=
        validateChain_none_monotonic ((validChain_iff_validateChain_none ..).mp hValid)
      exact ⟨chainScopeAttenuated_mem hSc d hd,
             chainNotBeforeMonotonic_mem hNb d hd,
             chainExpiryMonotonic_mem hExp d hd⟩

/-- Theorem 2: Irreversibility of CID and issuer revocations across any reachable state. -/
theorem revocation_irreversible
    (oracle : VerifyOracle) (st st' : NodeState) (req : IntentRequest)
    (hRev :
      (∃ cid, cid ∈ st.revokedCids ∧ ∃ d ∈ req.chain, d.cid = cid) ∨
      (∃ issuer, issuer ∈ st.revokedDids ∧ (req.invoker = issuer ∨ ∃ d ∈ req.chain, d.issuer = issuer)))
    (hReach : StepStar oracle st st') :
    ∃ r, admit oracle st' req = Decision.Deny r := by
  rcases hRev with ⟨cid, hCidMem, d, hdMem, hdCid⟩ | ⟨issuer, hIssMem, hIssRef⟩
  · have hHasCid : chainHasRevokedCid st' req.chain = true :=
      any_eq_true_iff.mpr ⟨d, hdMem,
        contains_eq_true_iff.mpr (hdCid.symm ▸ stepStar_revokedCids_mono hReach cid hCidMem)⟩
    obtain ⟨r, hr⟩ := validateChain_isSome_of_revokedCid
      (oracle := oracle) (invoker := req.invoker) (requiredScope := req.requiredScope) (now := req.now) hHasCid
    exact ⟨r, by unfold admit; rw [hr]⟩
  · have hIssMem' := stepStar_revokedDids_mono hReach issuer hIssMem
    have hHasIss : chainHasRevokedIssuer st' req.chain req.invoker = true := by
      unfold chainHasRevokedIssuer
      rcases hIssRef with hInv | ⟨d, hdMem, hdIss⟩
      · exact Bool.or_eq_true _ _ |>.mpr (.inl (contains_eq_true_iff.mpr (hInv.symm ▸ hIssMem')))
      · exact Bool.or_eq_true _ _ |>.mpr (.inr (any_eq_true_iff.mpr ⟨d, hdMem, contains_eq_true_iff.mpr (hdIss.symm ▸ hIssMem')⟩))
    obtain ⟨r, hr⟩ := validateChain_isSome_of_revokedIssuer
      (oracle := oracle) (invoker := req.invoker) (requiredScope := req.requiredScope) (now := req.now) hHasIss
    exact ⟨r, by unfold admit; rw [hr]⟩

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
  obtain ⟨_, anchorHash, hAnc, hKnown, hWit, _, _, _⟩ := admit_high_permit_elim hTier hPermit
  obtain ⟨hKPos, hLen⟩ := validateWitnesses_none_elim hWit
  refine ⟨hKPos, anchorHash, hAnc, hKnown,
    qualifiedWitnessDids oracle st req.invoker anchorHash req.now req.witnesses,
    hLen, nodup_dedupDids _, fun w hw => ?_⟩
  obtain ⟨r, hrMem, hrWit, hrQual⟩ := mem_qualifiedWitnessDids.mp hw
  obtain ⟨hSig, hTrust, hNotRev, hNotEq, _, hSubj, hEpoch, hRange, hFresh⟩ :=
    isQualifiedWitness_elim hrQual
  exact ⟨hrWit ▸ hTrust, hrWit ▸ hNotRev, hrWit ▸ hNotEq,
    r, hrMem, hrWit, hSubj, hEpoch, hSig, hRange, hFresh⟩

/-- Theorem 4: Conflicting signed epoch headers deterministically emit `FaultEvidence` and quarantine `d`. -/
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
  · unfold ingestEpochFn; rw [hDet]
  · unfold ingestEpochFn; rw [hDet]
    exact (mem_insertUnique h2.author st.equivocators d).mpr (.inl hA2.symm)

/-- Theorem 5: Non-vacuous Byzantine quorum isolation under the symbolic Dolev-Yao adversary model. -/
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
  have hSubByz : ∀ w ∈ ws, w ∈ st.trustedWitnesses.filter (fun w => decide (model.B w)) := fun w hw => by
    obtain ⟨hTrust, _, _, r, hrMem, hrWit, hSubj, _, hSig, hRange, hFresh⟩ := hWsAll w hw
    have ⟨hSigner, hVer⟩ := Bool.and_eq_true _ _ |>.mp hSig
    have hSignerEq : r.sig.signer = r.witness := eq_of_beq hSigner
    have hByzW : model.B w :=
      match canSynthesizeWitnesses_mem hSynth hrMem with
      | .byzantineSign _ _ hB _ => hrWit ▸ hSignerEq ▸ hB
      | .replayHonest _ _ _ _ =>
          if hB : model.B w then hB
          else
            let hNotBr : ¬ model.B r.witness := hrWit.symm ▸ hB
            absurd (hUnforge r.witness (witnessPayloadHash r) r.sig hNotBr hVer hSignerEq)
              (hNoHonest r hrMem hNotBr (hrWit.symm ▸ hTrust) hRange hFresh hSubj)
    exact List.mem_filter.mpr ⟨hTrust, decide_eq_true hByzW⟩
  exact Nat.not_le_of_gt hByzBound (Nat.le_trans hWsLen (nodup_length_le_of_subset ws _ hWsNodup hSubByz))

/-- Theorem 6: Causal anchoring requirement for non-genesis co-presence checkpoints. -/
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
  have hSeqNe : (e.seq == 0) = false := by
    cases h : (e.seq == 0)
    · rfl
    · exact absurd (eq_of_beq h) (Nat.ne_of_gt hSeq)
  simp only [hSeqNe, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true, Bool.not_eq_true'] at hValid
  obtain ⟨⟨⟨_, _⟩, _⟩, ⟨hParentsNe, hParentsKnown⟩, hWitNe⟩ := hValid
  refine ⟨List.isEmpty_eq_false_iff.mp hParentsNe, all_eq_true_iff.mp hParentsKnown, ?_⟩
  cases hQ : qualifiedWitnessDids oracle st e.author e.rootHash e.timestamp e.witnessCountersigs with
  | nil => rw [hQ] at hWitNe; cases hWitNe
  | cons d _ =>
      have hdMem : d ∈ qualifiedWitnessDids oracle st e.author e.rootHash e.timestamp e.witnessCountersigs :=
        hQ ▸ .head _
      obtain ⟨w, hwMem, _, hwQual⟩ := mem_qualifiedWitnessDids.mp hdMem
      obtain ⟨hSig, hTrust, hNotRev, hNotEq, hNeAuth, _, _, _, _⟩ := isQualifiedWitness_elim hwQual
      exact ⟨w, hwMem, hNeAuth, hTrust, hNotRev, hNotEq, hSig⟩

/-- Theorem 7: Join-semilattice algebraic laws for CRDT state merge up to `SecuritySetsEq`. -/
theorem revocation_crdt_semilattice (a b c : NodeState) :
    SecuritySetsEq (mergeState a b) (mergeState b a) ∧
    SecuritySetsEq (mergeState (mergeState a b) c) (mergeState a (mergeState b c)) ∧
    SecuritySetsEq (mergeState a a) a :=
  ⟨⟨unionUnique_comm _ _, unionUnique_comm _ _, unionUnique_comm _ _⟩,
   ⟨unionUnique_assoc _ _ _, unionUnique_assoc _ _ _, unionUnique_assoc _ _ _⟩,
   ⟨unionUnique_idem _, unionUnique_idem _, unionUnique_idem _⟩⟩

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
    unfold admit validateChain chainWellFormed
    rw [hEmpty]; rfl
  · intro hWf hDup
    unfold admit validateChain
    rw [hWf, Bool.not_true, ite_false_eq (fun h => nomatch h), ite_true_eq hDup]
  · intro hWf hNoDup hDepth
    unfold admit validateChain
    rw [hWf, Bool.not_true, ite_false_eq (fun h => nomatch h),
        hNoDup, ite_false_eq (fun h => nomatch h), ite_true_eq hDepth]
  · intro hTier hValid hAnc hZero
    have hValNone := (validChain_iff_validateChain_none ..).mp hValid
    obtain ⟨anchorHash, hAncEq, hKnown⟩ := (causalAnchorResolved_iff st req).mp hAnc
    unfold admit
    rw [hValNone, hTier, hAncEq]; dsimp only
    rw [hKnown, Bool.not_true, ite_false_eq (fun h => nomatch h)]
    unfold validateWitnesses
    rw [hZero]; rfl
  · intro hWf hNoDup hLe hBadSig
    unfold admit validateChain
    rw [hWf, Bool.not_true, ite_false_eq (fun h => nomatch h),
        hNoDup, ite_false_eq (fun h => nomatch h),
        ite_false_eq (Nat.not_lt.mpr hLe), hBadSig, Bool.not_false, ite_true_eq rfl]

/-- Theorem 9: High-tier admission requires a verified, challenge-bound, enrolled, fresh
user-presence attestation; and under `AdversaryModel` with `UnforgeabilityInvariant`,
no adversary-synthesized presence bundle permits `Tier.High` unless an honest trusted
authenticator logged that challenge or a trusted authenticator is Byzantine. -/
theorem user_presence_attested
    (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest)
    (hTier : req.tier = Tier.High) :
    (admit oracle st req = Decision.Permit →
      ∃ a : UserPresenceAttestation,
        req.presence = some a ∧
        a.authenticator ∈ st.trustedAuthenticators ∧
        a.authenticator ∉ st.revokedDids ∧
        a.authenticator ∉ st.equivocators ∧
        a.subject = req.invoker ∧
        a.challengeHash = req.intentChallengeHash ∧
        a.userVerified = true ∧
        presenceSigValid oracle a = true ∧
        presenceFresh st a = true) ∧
    (∀ (model : AdversaryModel),
      UnforgeabilityInvariant model oracle →
      CanSynthesizePresence model req.presence →
      (∀ d ∈ st.trustedAuthenticators, ¬ model.B d) →
      (∀ a : UserPresenceAttestation,
        req.presence = some a →
        a.authenticator ∈ st.trustedAuthenticators →
        a.subject = req.invoker →
        a.challengeHash = req.intentChallengeHash →
        a.userVerified = true →
        presenceFresh st a = true →
        (a.authenticator, presencePayloadHash a) ∉ model.honestLog) →
      admit oracle st req ≠ Decision.Permit) := by
  have hPart1 : admit oracle st req = Decision.Permit →
      ∃ a : UserPresenceAttestation,
        req.presence = some a ∧
        a.authenticator ∈ st.trustedAuthenticators ∧
        a.authenticator ∉ st.revokedDids ∧
        a.authenticator ∉ st.equivocators ∧
        a.subject = req.invoker ∧
        a.challengeHash = req.intentChallengeHash ∧
        a.userVerified = true ∧
        presenceSigValid oracle a = true ∧
        presenceFresh st a = true := fun hPermit => by
    obtain ⟨_, _, _, _, _, hPres, _, _⟩ := admit_high_permit_elim hTier hPermit
    exact validatePresence_none_elim hPres
  refine ⟨hPart1, fun model hUnforge hSynth hNoByz hNoHonest hPermit => ?_⟩
  obtain ⟨a, hPresEq, hTrust, _, _, hSubj, hChal, hUv, hSig, hFresh⟩ := hPart1 hPermit
  have ⟨hSigner, hVer⟩ := (Bool.and_eq_true _ _).mp hSig
  have hSignerEq : a.sig.signer = a.authenticator := eq_of_beq hSigner
  have hNotB : ¬ model.B a.authenticator := hNoByz a.authenticator hTrust
  rw [hPresEq] at hSynth
  match hSynth with
  | .some _ hCan =>
      match hCan with
      | .byzantineSign _ _ hB _ => exact absurd (hSignerEq ▸ hB) hNotB
      | .replayHonest _ _ _ _ =>
          exact absurd (hUnforge a.authenticator (presencePayloadHash a) a.sig hNotB hVer hSignerEq)
            (hNoHonest a hPresEq hTrust hSubj hChal hUv hFresh)

/-- Theorem 10: Owner-root rotation and recovery soundness.
(a) Any permitted `Tier.High` intent has `req.intentRootEpoch = st.activeRootEpoch`,
    `req.manifestEpoch = st.activeRootEpoch`, `st.rootEquivocated = false`, and no
    unelapsed pending recovery challenge window.
(b) Any `ValidRootChain` from a valid genesis manifest `g` reaches `active` strictly via
    mandatory-commitment `successorReveal` OR unvetoed, post-cooldown, challenge-elapsed
    mixed `Human`+`Device` `guardianRecovery`.
(c) Equal-epoch conflicting signed manifests deterministically set `rootEquivocated = true`
    and emit `RootFaultEvidence`. -/
theorem root_rotation_soundness
    (oracle : VerifyOracle) (commitFn : Did → Hash)
    (st : NodeState) (req : IntentRequest) :
    (req.tier = Tier.High →
      admit oracle st req = Decision.Permit →
      req.intentRootEpoch = st.activeRootEpoch ∧
      req.manifestEpoch = st.activeRootEpoch ∧
      st.rootEquivocated = false ∧
      (st.recoveryPending = true →
        st.recoveryStartEpoch + st.recoveryDelayEpochs ≤ st.currentCheckpointEpoch)) ∧
    (∀ (g active : RootManifest),
      ValidRootChain oracle commitFn g active →
      g.epoch = 0 ∧
      g.successorCommitment ≠ 0 ∧
      active.successorCommitment ≠ 0 ∧
      rootManifestSigValid oracle active = true ∧
      (active = g ∨
        ∃ (prev : RootManifest) (lastVetoEpoch : Option Nat),
          ValidRootChain oracle commitFn g prev ∧
          active.epoch = prev.epoch + 1 ∧
          active.prevManifestHash = some prev.manifestHash ∧
          ((commitFn active.rootDid = prev.successorCommitment ∧
            ∃ prevRootSig : Sig,
              prevRootSig.signer = prev.rootDid ∧
              verifySig oracle prevRootSig
                (rootTransitionPayloadHash prev.epoch active.epoch active.rootDid active.manifestHash) = true) ∨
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
                 a.targetEpoch = active.epoch ∧
                 a.targetManifestHash = active.manifestHash ∧
                 guardianApprovalSigValid oracle a = true))))) ∧
    (∀ (m1 m2 : RootManifest) (epoch : Nat),
      m1 ∈ st.knownRootManifests →
      rootManifestSigValid oracle m2 = true →
      m1.epoch = epoch →
      m2.epoch = epoch →
      m1.manifestHash ≠ m2.manifestHash →
      ∃ ev : RootFaultEvidence,
        (ingestRootManifest oracle st m2).2 = some ev ∧
        (ingestRootManifest oracle st m2).1.rootEquivocated = true ∧
        ev.epoch = epoch ∧
        ev.manifestHash2 = m2.manifestHash ∧
        ev.manifestHash1 ≠ m2.manifestHash) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hTier hPermit
    obtain ⟨_, _, _, _, _, _, hRoot, _⟩ := admit_high_permit_elim hTier hPermit
    exact validateRootState_high_none_elim hTier hRoot
  · intro g active hChain
    cases hChain with
    | genesis hGen =>
        obtain ⟨hEp, hComm, hSig⟩ := validGenesisManifest_elim hGen
        exact ⟨hEp, hComm, hComm, hSig, .inl rfl⟩
    | step prev lastVetoEpoch tr hPrev hTr =>
        obtain ⟨hGenEp, hGenComm⟩ := validRootChain_genesis_props hPrev
        obtain ⟨hNewComm, hNewSig, hNextEp, hPrevHash, hMode⟩ := validRootTransition_elim hTr
        exact ⟨hGenEp, hGenComm, hNewComm, hNewSig,
          .inr ⟨prev, lastVetoEpoch, hPrev, hNextEp, hPrevHash, hMode⟩⟩
  · intro m1 m2 epoch hMem hSig hE1 hE2 hNe
    obtain ⟨ev, hDet, hEp, hM2, hM1Ne⟩ :=
      detectRootEquivocation_some_of_conflict hMem hSig hE1 hE2 hNe
    refine ⟨ev, ?_, ?_, hEp, hM2, hM1Ne⟩
    · unfold ingestRootManifest; rw [hDet]
    · unfold ingestRootManifest; rw [hDet]

end DaemonSpec
