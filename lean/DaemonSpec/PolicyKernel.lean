import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.Capability
import DaemonSpec.CoPresenceDAG

/-!
# DaemonSpec.PolicyKernel — Pure Total Authorization Kernel & Canonical Precedence

Frozen Phase 0 decision contract mirrored 1:1 by Rust `sim-core` and `policies/daemon.cedar`.

## Canonical `DenyReason` Precedence Order (1 -> 16)

`admit oracle st req` evaluates checks strictly in the following total order, returning
the first failing `DenyReason`:

1.  `EmptyOrMalformedChain`     — chain is empty, root `parentCid.isSome`, broken `parentCid` /
                                  `issuer == prev.audience` link, or leaf `audience != req.invoker`.
2.  `CyclicChain`               — duplicate `cid` anywhere in `req.chain`.
3.  `ChainDepthExceeded`        — `req.chain.length > st.maxChainDepth`.
4.  `InvalidSignature` (chain)  — any delegation fails `d.sig.signer == d.issuer && verifySig`.
5.  `RevokedCid`                — any delegation `d.cid ∈ st.revokedCids`.
6.  `RevokedIssuer`             — any delegation `d.issuer ∈ st.revokedDids` or `req.invoker ∈ st.revokedDids`.
7.  `EquivocatingActor` (chain) — any delegation `d.issuer ∈ st.equivocators` or `req.invoker ∈ st.equivocators`.
8.  `NotYetValid`               — any link has `req.now < d.notBefore` or non-monotonic `notBefore`.
9.  `ExpiredDelegation`         — any link has `req.now > d.expiry` or non-monotonic `expiry`.
10. `ScopeEscalation`           — non-monotonic `Scope.sub` along chain or leaf fails `Scope.sub req.requiredScope leaf.scope`.
11. `MissingCausalAnchor`       — for `Tier.Medium` or `Tier.High`, `req.causalAnchor` is `none` or
                                  does not resolve in `st.knownEpochs`.
12. Witness quorum checks (evaluated strictly for `Tier.High`):
    - 12a. `InsufficientWitnessQuorum` — fail-closed if `st.quorumK == 0`.
    - 12b. `InvalidSignature`          — any witness in `req.witnesses` has an invalid signature.
    - 12c. `RevokedWitness`            — any witness in `req.witnesses` has `w.witness ∈ st.revokedDids`.
    - 12d. `EquivocatingActor`         — any witness in `req.witnesses` has `w.witness ∈ st.equivocators`.
    - 12e. `WitnessOutOfRange`         — any witness in `req.witnesses` has `w.distanceCm > st.radiusCm`.
    - 12f. `WitnessStale`              — any witness in `req.witnesses` has `w.timestamp > req.now` or
                                         `req.now - w.timestamp > st.maxWitnessAgeSec`.
    - 12g. `InsufficientWitnessQuorum` — fewer than `st.quorumK` pairwise-distinct qualified trusted
                                         witnesses (`w.witness ∈ st.trustedWitnesses`, `w.witness ≠ req.invoker`,
                                         `w.subject == req.invoker`, `w.epochHash == anchorHash`).
13. `PolicyForbid`              — `req.policyForbidFlag == true` OR (`req.tier == Tier.High && !req.biometricRecent`).

If all applicable checks succeed, `admit` returns `Decision.Permit`.
-/

namespace DaemonSpec

/-- Check whether `req.causalAnchor` resolves in `st.knownEpochs`. -/
def causalAnchorResolved (st : NodeState) (req : IntentRequest) : Bool :=
  match req.causalAnchor with
  | some h => hasKnownEpoch st h
  | none => false

/-- Validate witness bundle for `Tier.High` requests following canonical precedence 12a–12g. -/
def validateWitnesses
    (oracle : VerifyOracle)
    (st : NodeState)
    (req : IntentRequest)
    (anchorHash : Hash) : Option DenyReason :=
  if st.quorumK == 0 then
    some .InsufficientWitnessQuorum
  else if req.witnesses.any (fun w => !witnessSigValid oracle w) then
    some .InvalidSignature
  else if req.witnesses.any (fun w => st.revokedDids.contains w.witness) then
    some .RevokedWitness
  else if req.witnesses.any (fun w => st.equivocators.contains w.witness) then
    some .EquivocatingActor
  else if req.witnesses.any (fun w => !witnessInRange st w) then
    some .WitnessOutOfRange
  else if req.witnesses.any (fun w => !witnessFresh st req.now w) then
    some .WitnessStale
  else
    let qualified := qualifiedWitnessDids oracle st req.invoker anchorHash req.now req.witnesses
    if qualified.length < st.quorumK then
      some .InsufficientWitnessQuorum
    else
      none

/-- Pure total authorization kernel returning `Decision.Permit` or `Decision.Deny reason`. -/
def admit (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest) : Decision :=
  match validateChain oracle st req.chain req.invoker req.requiredScope req.now with
  | some reason => .Deny reason
  | none =>
      match req.tier with
      | .Low =>
          if req.policyForbidFlag then
            .Deny .PolicyForbid
          else
            .Permit
      | .Medium =>
          if !causalAnchorResolved st req then
            .Deny .MissingCausalAnchor
          else if req.policyForbidFlag then
            .Deny .PolicyForbid
          else
            .Permit
      | .High =>
          match req.causalAnchor with
          | none => .Deny .MissingCausalAnchor
          | some anchorHash =>
              if !hasKnownEpoch st anchorHash then
                .Deny .MissingCausalAnchor
              else
                match validateWitnesses oracle st req anchorHash with
                | some reason => .Deny reason
                | none =>
                    if req.policyForbidFlag || !req.biometricRecent then
                      .Deny .PolicyForbid
                    else
                      .Permit

/-- Evaluate `req` and produce a structured `PolicyReceipt`. -/
def evaluateIntent (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest) : PolicyReceipt :=
  let dec := admit oracle st req
  let anchored := causalAnchorResolved st req
  let witnessCount :=
    match req.causalAnchor with
    | some h => (qualifiedWitnessDids oracle st req.invoker h req.now req.witnesses).length
    | none => 0
  {
    requestId := req.requestId
    decision := dec
    evaluatedAt := req.now
    verifiedWitnessCount := witnessCount
    chainDepth := req.chain.length
    causalAnchored := anchored
  }

/-! ### PolicyKernel Unpacking Lemmas -/

theorem causalAnchorResolved_iff (st : NodeState) (req : IntentRequest) :
    causalAnchorResolved st req = true ↔
      ∃ anchorHash, req.causalAnchor = some anchorHash ∧ hasKnownEpoch st anchorHash = true := by
  unfold causalAnchorResolved
  cases req.causalAnchor with
  | none => simp
  | some h => simp

theorem validateWitnesses_none_elim
    {oracle : VerifyOracle} {st : NodeState} {req : IntentRequest} {anchorHash : Hash}
    (h : validateWitnesses oracle st req anchorHash = none) :
    st.quorumK ≥ 1 ∧
    (qualifiedWitnessDids oracle st req.invoker anchorHash req.now req.witnesses).length ≥ st.quorumK := by
  unfold validateWitnesses at h
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  dsimp only at h
  split at h <;> try contradiction
  rename_i hK _ _ _ _ _ hLen
  simp only [beq_iff_eq] at hK
  omega

theorem admit_high_permit_elim
    {oracle : VerifyOracle} {st : NodeState} {req : IntentRequest}
    (hTier : req.tier = .High)
    (hPermit : admit oracle st req = .Permit) :
    validChain oracle st req.chain req.invoker req.requiredScope req.now = true ∧
    ∃ anchorHash,
      req.causalAnchor = some anchorHash ∧
      hasKnownEpoch st anchorHash = true ∧
      validateWitnesses oracle st req anchorHash = none ∧
      req.policyForbidFlag = false ∧
      req.biometricRecent = true := by
  unfold admit at hPermit
  cases hVal : validateChain oracle st req.chain req.invoker req.requiredScope req.now with
  | some r =>
      simp [hVal] at hPermit
  | none =>
      simp only [hVal, hTier] at hPermit
      cases hAnc : req.causalAnchor with
      | none =>
          simp [hAnc] at hPermit
      | some anchorHash =>
          simp only [hAnc] at hPermit
          cases hKnown : hasKnownEpoch st anchorHash with
          | false =>
              simp [hKnown] at hPermit
          | true =>
              simp only [hKnown, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hPermit
              cases hWit : validateWitnesses oracle st req anchorHash with
              | some r =>
                  simp [hWit] at hPermit
              | none =>
                  simp only [hWit] at hPermit
                  cases hForbid : req.policyForbidFlag with
                  | true =>
                      simp [hForbid] at hPermit
                  | false =>
                      cases hBio : req.biometricRecent with
                      | false =>
                          simp [hForbid, hBio] at hPermit
                      | true =>
                          exact ⟨(validChain_iff_validateChain_none ..).mpr hVal,
                            anchorHash, rfl, hKnown, hWit, rfl, rfl⟩

end DaemonSpec
