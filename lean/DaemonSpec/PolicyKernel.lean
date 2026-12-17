import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.Capability
import DaemonSpec.CoPresenceDAG

/-!
# DaemonSpec.PolicyKernel — Pure Total Authorization Kernel & Canonical Precedence

Frozen Phase 0 decision contract mirrored 1:1 by Rust `sim-core` and `policies/daemon.cedar`.

Canonical `DenyReason` precedence order (1 -> 15):
1. `EmptyOrMalformedChain`  2. `CyclicChain`  3. `ChainDepthExceeded`  4. `InvalidSignature` (chain)
5. `RevokedCid`  6. `RevokedIssuer`  7. `EquivocatingActor` (chain)  8. `NotYetValid`
9. `ExpiredDelegation`  10. `ScopeEscalation`  11. `MissingCausalAnchor` (`Medium`/`High`)
12. Witness quorum (`High`): 12a `InsufficientWitnessQuorum` (`quorumK == 0`), 12b `InvalidSignature`,
    12c `RevokedWitness`, 12d `EquivocatingActor`, 12e `WitnessOutOfRange`, 12f `WitnessStale`,
    12g `InsufficientWitnessQuorum` (`qualified.length < quorumK`).
13. User presence attestation (`High`): 13a `MissingUserPresence`, 13b `InvalidUserPresence`,
    13c `StaleUserPresence`.
14. Owner-root epoch & recovery checks: 14a `RootEpochRollback` (`manifestEpoch < activeRootEpoch`),
    14b `StaleRootManifest` (`manifestEpoch > activeRootEpoch`), 14c `RootEquivocation` (`High`),
    14d `RecoveryPending` (`High` with unelapsed recovery challenge window),
    14e `StaleRootManifest` (`High`: `intentRootEpoch != activeRootEpoch`; `Low`/`Medium`: `intentRootEpoch > activeRootEpoch`,
    grandfathering `intentRootEpoch <= activeRootEpoch` until natural expiry).
15. `PolicyForbid` (`policyForbidFlag`).
-/

namespace DaemonSpec

/-- Check whether `req.causalAnchor` resolves in `st.knownEpochs`. -/
def causalAnchorResolved (st : NodeState) (req : IntentRequest) : Bool :=
  match req.causalAnchor with
  | some h => hasKnownEpoch st h
  | none => false

/-- Validate witness bundle for `Tier.High` requests following canonical precedence 12a–12g. -/
def validateWitnesses
    (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest) (anchorHash : Hash) : Option DenyReason :=
  if st.quorumK == 0 then some .InsufficientWitnessQuorum
  else if req.witnesses.any (fun w => !witnessSigValid oracle w) then some .InvalidSignature
  else if req.witnesses.any (fun w => st.revokedDids.contains w.witness) then some .RevokedWitness
  else if req.witnesses.any (fun w => st.equivocators.contains w.witness) then some .EquivocatingActor
  else if req.witnesses.any (fun w => !witnessInRange st w) then some .WitnessOutOfRange
  else if req.witnesses.any (fun w => !witnessFresh st req.now w) then some .WitnessStale
  else if (qualifiedWitnessDids oracle st req.invoker anchorHash req.now req.witnesses).length < st.quorumK then
    some .InsufficientWitnessQuorum
  else none

/-- Verify the cryptographic signature on a `UserPresenceAttestation`. -/
def presenceSigValid (oracle : VerifyOracle) (a : UserPresenceAttestation) : Bool :=
  (a.sig.signer == a.authenticator) && verifySig oracle a.sig (presencePayloadHash a)

/-- Returns `true` iff `a.authenticator` is enrolled and neither revoked nor equivocating. -/
def presenceKeyEnrolled (st : NodeState) (a : UserPresenceAttestation) : Bool :=
  st.trustedAuthenticators.contains a.authenticator &&
  !st.revokedDids.contains a.authenticator &&
  !st.equivocators.contains a.authenticator

/-- Returns `true` iff `a.attestedAt <= st.localClock` and `st.localClock - a.attestedAt <= st.maxPresenceAgeSec`. -/
def presenceFresh (st : NodeState) (a : UserPresenceAttestation) : Bool :=
  a.attestedAt <= st.localClock && (st.localClock - a.attestedAt <= st.maxPresenceAgeSec)

/-- Validate user-presence attestation for `Tier.High` requests following canonical precedence 13a–13c. -/
def validatePresence
    (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest) : Option DenyReason :=
  match req.presence with
  | none => some .MissingUserPresence
  | some a =>
      if !presenceSigValid oracle a ||
         !presenceKeyEnrolled st a ||
         a.subject != req.invoker ||
         a.challengeHash != req.intentChallengeHash ||
         !a.userVerified then
        some .InvalidUserPresence
      else if !presenceFresh st a then
        some .StaleUserPresence
      else
        none

/-- Returns `true` iff a guardian recovery challenge window is currently active and unelapsed
in checkpoint epochs (`st.currentCheckpointEpoch < st.recoveryStartEpoch + st.recoveryDelayEpochs`). -/
def recoveryWindowActive (st : NodeState) : Bool :=
  st.recoveryPending && decide (st.currentCheckpointEpoch < st.recoveryStartEpoch + st.recoveryDelayEpochs)

/-- Validate owner-root epoch consistency, equivocation lock, recovery challenge window,
and tier-specific carry-forward grandfathering (canonical precedence 14a–14e). -/
def validateRootState (st : NodeState) (req : IntentRequest) : Option DenyReason :=
  if req.manifestEpoch < st.activeRootEpoch then some .RootEpochRollback
  else if req.manifestEpoch > st.activeRootEpoch then some .StaleRootManifest
  else
    match req.tier with
    | .High =>
        if st.rootEquivocated then some .RootEquivocation
        else if recoveryWindowActive st then some .RecoveryPending
        else if req.intentRootEpoch != st.activeRootEpoch then some .StaleRootManifest
        else none
    | .Low | .Medium =>
        if req.intentRootEpoch > st.activeRootEpoch then some .StaleRootManifest
        else none

/-- Pure total authorization kernel returning `Decision.Permit` or `Decision.Deny reason`. -/
def admit (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest) : Decision :=
  match validateChain oracle st req.chain req.invoker req.requiredScope req.now with
  | some reason => .Deny reason
  | none =>
      match req.tier with
      | .Low =>
          match validateRootState st req with
          | some reason => .Deny reason
          | none => if req.policyForbidFlag then .Deny .PolicyForbid else .Permit
      | .Medium =>
          if !causalAnchorResolved st req then .Deny .MissingCausalAnchor
          else
            match validateRootState st req with
            | some reason => .Deny reason
            | none => if req.policyForbidFlag then .Deny .PolicyForbid else .Permit
      | .High =>
          match req.causalAnchor with
          | none => .Deny .MissingCausalAnchor
          | some anchorHash =>
              if !hasKnownEpoch st anchorHash then .Deny .MissingCausalAnchor
              else
                match validateWitnesses oracle st req anchorHash with
                | some reason => .Deny reason
                | none =>
                    match validatePresence oracle st req with
                    | some reason => .Deny reason
                    | none =>
                        match validateRootState st req with
                        | some reason => .Deny reason
                        | none =>
                            if req.policyForbidFlag then .Deny .PolicyForbid
                            else .Permit

/-- Evaluate `req` and produce a structured `PolicyReceipt`. -/
def evaluateIntent (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest) : PolicyReceipt :=
  { requestId := req.requestId
    decision := admit oracle st req
    evaluatedAt := req.now
    verifiedWitnessCount :=
      match req.causalAnchor with
      | some h => (qualifiedWitnessDids oracle st req.invoker h req.now req.witnesses).length
      | none => 0
    chainDepth := req.chain.length
    causalAnchored := causalAnchorResolved st req }

/-! ### PolicyKernel Unpacking Lemmas -/

theorem causalAnchorResolved_iff (st : NodeState) (req : IntentRequest) :
    causalAnchorResolved st req = true ↔
      ∃ anchorHash, req.causalAnchor = some anchorHash ∧ hasKnownEpoch st anchorHash = true := by
  unfold causalAnchorResolved
  cases req.causalAnchor with
  | none => exact ⟨(fun h => nomatch h), (fun ⟨_, h, _⟩ => nomatch h)⟩
  | some h => exact ⟨fun hk => ⟨h, rfl, hk⟩, fun ⟨_, heq, hk⟩ => Option.some.inj heq ▸ hk⟩

theorem validateWitnesses_none_elim
    {oracle : VerifyOracle} {st : NodeState} {req : IntentRequest} {anchorHash : Hash}
    (h : validateWitnesses oracle st req anchorHash = none) :
    st.quorumK ≥ 1 ∧
    (qualifiedWitnessDids oracle st req.invoker anchorHash req.now req.witnesses).length ≥ st.quorumK := by
  unfold validateWitnesses at h
  let ⟨hK, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨hLen, _⟩ := ite_some_eq_none h
  refine ⟨Nat.pos_of_ne_zero fun h0 => hK (by rw [h0]; rfl), Nat.le_of_not_lt hLen⟩

private theorem eq_of_bne_eq_false {a b : Nat} (h : (a != b) = false) : a = b := by
  cases hb : (a == b) with
  | true => exact eq_of_beq hb
  | false => simp only [bne, hb, Bool.not_false] at h; cases h

theorem validatePresence_none_elim
    {oracle : VerifyOracle} {st : NodeState} {req : IntentRequest}
    (h : validatePresence oracle st req = none) :
    ∃ a : UserPresenceAttestation,
      req.presence = some a ∧
      a.authenticator ∈ st.trustedAuthenticators ∧
      a.authenticator ∉ st.revokedDids ∧
      a.authenticator ∉ st.equivocators ∧
      a.subject = req.invoker ∧
      a.challengeHash = req.intentChallengeHash ∧
      a.userVerified = true ∧
      presenceSigValid oracle a = true ∧
      presenceFresh st a = true := by
  unfold validatePresence at h
  cases hPres : req.presence with
  | none => simp only [hPres] at h; cases h
  | some a =>
      simp only [hPres] at h
      let ⟨hInv, h⟩ := ite_some_eq_none h
      let ⟨hStale, _⟩ := ite_some_eq_none h
      have hInvF :
          (!presenceSigValid oracle a ||
           !presenceKeyEnrolled st a ||
           a.subject != req.invoker ||
           a.challengeHash != req.intentChallengeHash ||
           !a.userVerified) = false := by
        cases hb : (!presenceSigValid oracle a || !presenceKeyEnrolled st a ||
            a.subject != req.invoker || a.challengeHash != req.intentChallengeHash ||
            !a.userVerified) with
        | false => rfl
        | true => exact absurd hb hInv
      have hFreshT : presenceFresh st a = true := by
        cases hb : presenceFresh st a with
        | true => rfl
        | false => exact absurd (by simp only [hb, Bool.not_false]) hStale
      simp only [Bool.or_eq_false_iff, Bool.not_eq_false'] at hInvF
      obtain ⟨⟨⟨⟨hSig, hEnr⟩, hSubj⟩, hChal⟩, hUv⟩ := hInvF
      unfold presenceKeyEnrolled at hEnr
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hEnr
      obtain ⟨⟨hTrust, hNotRev⟩, hNotEq⟩ := hEnr
      refine ⟨a, rfl, contains_eq_true_iff.mp hTrust, ?_, ?_,
        eq_of_bne_eq_false hSubj, eq_of_bne_eq_false hChal, hUv, hSig, hFreshT⟩
      · intro hIn; rw [contains_eq_true_iff.mpr hIn] at hNotRev; cases hNotRev
      · intro hIn; rw [contains_eq_true_iff.mpr hIn] at hNotEq; cases hNotEq

theorem validateRootState_high_none_elim
    {st : NodeState} {req : IntentRequest}
    (hTier : req.tier = .High) (h : validateRootState st req = none) :
    req.intentRootEpoch = st.activeRootEpoch ∧
    req.manifestEpoch = st.activeRootEpoch ∧
    st.rootEquivocated = false ∧
    (st.recoveryPending = true →
      st.recoveryStartEpoch + st.recoveryDelayEpochs ≤ st.currentCheckpointEpoch) := by
  unfold validateRootState at h
  let ⟨hNotLt, h⟩ := ite_some_eq_none h
  let ⟨hNotGt, h⟩ := ite_some_eq_none h
  have hManEq : req.manifestEpoch = st.activeRootEpoch :=
    Nat.le_antisymm (Nat.le_of_not_lt hNotGt) (Nat.le_of_not_lt hNotLt)
  rw [hTier] at h
  dsimp only at h
  let ⟨hNotEq, h⟩ := ite_some_eq_none h
  let ⟨hNotRec, h⟩ := ite_some_eq_none h
  let ⟨hNotIntNe, _⟩ := ite_some_eq_none h
  have hEqFalse : st.rootEquivocated = false := by
    cases hb : st.rootEquivocated with
    | false => rfl
    | true => exact absurd hb hNotEq
  have hIntEq : req.intentRootEpoch = st.activeRootEpoch := by
    cases hb : (req.intentRootEpoch != st.activeRootEpoch) with
    | false => exact eq_of_bne_eq_false hb
    | true => exact absurd hb hNotIntNe
  have hRecDone : st.recoveryPending = true →
      st.recoveryStartEpoch + st.recoveryDelayEpochs ≤ st.currentCheckpointEpoch := by
    intro hPend
    apply Nat.le_of_not_lt
    intro hLt
    apply hNotRec
    unfold recoveryWindowActive
    rw [hPend, decide_eq_true hLt]
    rfl
  exact ⟨hIntEq, hManEq, hEqFalse, hRecDone⟩

theorem admit_high_permit_elim
    {oracle : VerifyOracle} {st : NodeState} {req : IntentRequest}
    (hTier : req.tier = .High) (hPermit : admit oracle st req = .Permit) :
    validChain oracle st req.chain req.invoker req.requiredScope req.now = true ∧
    ∃ anchorHash,
      req.causalAnchor = some anchorHash ∧
      hasKnownEpoch st anchorHash = true ∧
      validateWitnesses oracle st req anchorHash = none ∧
      validatePresence oracle st req = none ∧
      validateRootState st req = none ∧
      req.policyForbidFlag = false := by
  unfold admit at hPermit
  cases hVal : validateChain oracle st req.chain req.invoker req.requiredScope req.now with
  | some _ => simp only [hVal] at hPermit; cases hPermit
  | none =>
      simp only [hVal, hTier] at hPermit
      cases hAnc : req.causalAnchor with
      | none => simp only [hAnc] at hPermit; cases hPermit
      | some anchorHash =>
          simp only [hAnc] at hPermit
          cases hKnown : hasKnownEpoch st anchorHash with
          | false => simp only [hKnown, Bool.not_false, ↓reduceIte] at hPermit; cases hPermit
          | true =>
              simp only [hKnown, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hPermit
              cases hWit : validateWitnesses oracle st req anchorHash with
              | some _ => simp only [hWit] at hPermit; cases hPermit
              | none =>
                  simp only [hWit] at hPermit
                  cases hPres : validatePresence oracle st req with
                  | some _ => simp only [hPres] at hPermit; cases hPermit
                  | none =>
                      simp only [hPres] at hPermit
                      cases hRoot : validateRootState st req with
                      | some _ => simp only [hRoot] at hPermit; cases hPermit
                      | none =>
                          simp only [hRoot] at hPermit
                          cases hForbid : req.policyForbidFlag with
                          | true => simp only [hForbid, ↓reduceIte] at hPermit; cases hPermit
                          | false =>
                              exact ⟨(validChain_iff_validateChain_none ..).mpr hVal,
                                anchorHash, rfl, hKnown, hWit, rfl, rfl, rfl⟩

end DaemonSpec
