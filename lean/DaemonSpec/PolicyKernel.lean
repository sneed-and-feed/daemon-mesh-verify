import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.Capability
import DaemonSpec.CoPresenceDAG

/-!
# DaemonSpec.PolicyKernel — Pure Total Authorization Kernel & Canonical Precedence

Frozen Phase 0 decision contract mirrored 1:1 by Rust `sim-core` and `policies/daemon.cedar`.

Canonical `DenyReason` precedence order (1 -> 13):
1. `EmptyOrMalformedChain`  2. `CyclicChain`  3. `ChainDepthExceeded`  4. `InvalidSignature` (chain)
5. `RevokedCid`  6. `RevokedIssuer`  7. `EquivocatingActor` (chain)  8. `NotYetValid`
9. `ExpiredDelegation`  10. `ScopeEscalation`  11. `MissingCausalAnchor` (`Medium`/`High`)
12. Witness quorum (`High`): 12a `InsufficientWitnessQuorum` (`quorumK == 0`), 12b `InvalidSignature`,
    12c `RevokedWitness`, 12d `EquivocatingActor`, 12e `WitnessOutOfRange`, 12f `WitnessStale`,
    12g `InsufficientWitnessQuorum` (`qualified.length < quorumK`).
13. `PolicyForbid` (`policyForbidFlag` or `High && !biometricRecent`).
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

/-- Pure total authorization kernel returning `Decision.Permit` or `Decision.Deny reason`. -/
def admit (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest) : Decision :=
  match validateChain oracle st req.chain req.invoker req.requiredScope req.now with
  | some reason => .Deny reason
  | none =>
      match req.tier with
      | .Low => if req.policyForbidFlag then .Deny .PolicyForbid else .Permit
      | .Medium =>
          if !causalAnchorResolved st req then .Deny .MissingCausalAnchor
          else if req.policyForbidFlag then .Deny .PolicyForbid
          else .Permit
      | .High =>
          match req.causalAnchor with
          | none => .Deny .MissingCausalAnchor
          | some anchorHash =>
              if !hasKnownEpoch st anchorHash then .Deny .MissingCausalAnchor
              else
                match validateWitnesses oracle st req anchorHash with
                | some reason => .Deny reason
                | none =>
                    if req.policyForbidFlag || !req.biometricRecent then .Deny .PolicyForbid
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

theorem admit_high_permit_elim
    {oracle : VerifyOracle} {st : NodeState} {req : IntentRequest}
    (hTier : req.tier = .High) (hPermit : admit oracle st req = .Permit) :
    validChain oracle st req.chain req.invoker req.requiredScope req.now = true ∧
    ∃ anchorHash,
      req.causalAnchor = some anchorHash ∧
      hasKnownEpoch st anchorHash = true ∧
      validateWitnesses oracle st req anchorHash = none ∧
      req.policyForbidFlag = false ∧
      req.biometricRecent = true := by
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
                  cases hForbid : req.policyForbidFlag with
                  | true => simp only [hForbid, Bool.true_or, ↓reduceIte] at hPermit; cases hPermit
                  | false =>
                      cases hBio : req.biometricRecent with
                      | false => simp only [hForbid, hBio, Bool.not_false, Bool.false_or, ↓reduceIte] at hPermit; cases hPermit
                      | true =>
                          exact ⟨(validChain_iff_validateChain_none ..).mpr hVal,
                            anchorHash, rfl, hKnown, hWit, rfl, rfl⟩

end DaemonSpec
