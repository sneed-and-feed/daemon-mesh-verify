import DaemonSpec.Soundness

/-!
# DaemonSpec.NonVacuity — Constructive Inhabitance & Single-Guard Minimality

Proves non-vacuity of the core formal soundness theorems (Family A) and
single-mutation minimality of every authorization guard across all 23
`DenyReason` variants plus mixed-class guardian recovery (Family B).

Zero Mathlib (`Init` / `Std` only), zero `Classical.choice`, zero unproved
placeholders, and zero compiler escapes. Signature-hash identities are
discharged via `nat_beq_refl` without unfolding FNV-1a in the kernel.
-/

namespace DaemonSpec

/-! ### Constructive Fixtures & O(1) Signature Helpers -/

/-- Constructive verification oracle accepting any hash-matched signature. -/
def baseOracle : VerifyOracle := fun _ _ => true

/-- Constructive injective non-zero successor commitment function for root-chain witnesses. -/
def nvCommitFn : Did → Hash := fun d => d + 10000

def mkDelegation (cid : Hash) (issuer audience : Did) (scope : Scope)
    (notBefore expiry : Timestamp) (parentCid : Option Hash) : Delegation :=
  ⟨cid, issuer, audience, scope, notBefore, expiry, parentCid,
    ⟨issuer, payloadHash (.delegation cid issuer audience scope notBefore expiry parentCid), 1⟩⟩

def mkWitness (witness subject : Did) (epochHash : Hash)
    (distanceCm : DistanceCm) (timestamp : Timestamp) : WitnessReceipt :=
  ⟨witness, subject, epochHash, distanceCm, timestamp,
    ⟨witness, payloadHash (.witness witness subject epochHash distanceCm timestamp), 1⟩⟩

def mkPresence (auth subj : Did) (chal : Hash) (t : Timestamp) (uv : Bool) : UserPresenceAttestation :=
  ⟨auth, subj, chal, t, uv, ⟨auth, payloadHash (.userPresence auth subj chal t uv), 1⟩⟩

def mkRootManifest (ep : Nat) (rootDid : Did) (mHash : Hash) (prevHash : Option Hash)
    (succ : Hash) (gs : List GuardianEntry) (thr : Nat) (devs : List Did) (delay cool : Nat) : RootManifest :=
  ⟨ep, rootDid, mHash, prevHash, succ, gs, thr, devs, delay, cool,
    ⟨rootDid, payloadHash (.rootManifest ep rootDid mHash prevHash succ gs thr devs delay cool), 1⟩⟩

def mkGuardianApproval (g : Did) (ep : Nat) (mHash : Hash) : GuardianApproval :=
  ⟨g, ep, mHash, ⟨g, payloadHash (.guardianApproval g ep mHash), 1⟩⟩

private theorem verifySig_self (signer : Did) (h : Hash) (tag : Nat) :
    verifySig baseOracle ⟨signer, h, tag⟩ h = true := by
  unfold verifySig baseOracle; rw [nat_beq_refl]; rfl

private theorem mkDel_ok (c : Hash) (i a : Did) (s : Scope) (nb ex : Timestamp) (p : Option Hash) :
    chainSigsValid baseOracle [mkDelegation c i a s nb ex p] = true := by
  dsimp only [chainSigsValid, List.all, mkDelegation, delegationPayloadHash]; rw [nat_beq_refl, verifySig_self]; rfl

private theorem mkWit_ok (w s : Did) (eh : Hash) (dist : DistanceCm) (ts : Timestamp) :
    witnessSigValid baseOracle (mkWitness w s eh dist ts) = true := by
  dsimp only [witnessSigValid, mkWitness, witnessPayloadHash]; rw [nat_beq_refl, verifySig_self]; rfl

private theorem mkPres_ok (auth subj : Did) (chal : Hash) (ts : Timestamp) (uv : Bool) :
    presenceSigValid baseOracle (mkPresence auth subj chal ts uv) = true := by
  dsimp only [presenceSigValid, mkPresence, presencePayloadHash]; rw [nat_beq_refl, verifySig_self]; rfl

private theorem mkRoot_ok (ep : Nat) (rd : Did) (mh : Hash) (ph : Option Hash) (sc : Hash)
    (gs : List GuardianEntry) (thr : Nat) (devs : List Did) (dl cl : Nat) :
    rootManifestSigValid baseOracle (mkRootManifest ep rd mh ph sc gs thr devs dl cl) = true := by
  dsimp only [rootManifestSigValid, mkRootManifest, rootManifestPayloadHash]; rw [nat_beq_refl, verifySig_self]; rfl

private theorem mkApp_ok (g : Did) (ep : Nat) (mh : Hash) :
    guardianApprovalSigValid baseOracle (mkGuardianApproval g ep mh) = true := by
  dsimp only [guardianApprovalSigValid, mkGuardianApproval, guardianApprovalPayloadHash]; rw [nat_beq_refl, verifySig_self]; rfl

def baseScope : Scope := [⟨1, 7⟩]
def baseDelegation : Delegation := mkDelegation 5001 100 101 baseScope 50 200 none
def baseWitness1 : WitnessReceipt := mkWitness 201 101 7001 10 95
def baseWitness2 : WitnessReceipt := mkWitness 202 101 7001 12 96
def baseEpoch : EpochHeader := ⟨100, 0, [], [], 80, 7001, ⟨100, payloadHash (.epoch 100 0 [] 80 7001), 1⟩⟩
def basePresence : UserPresenceAttestation := mkPresence 301 101 6001 96 true
def mixedGuardians : List GuardianEntry := [⟨401, .Human⟩, ⟨402, .Device⟩]

def mkGuardianClassManifest (g1Class : GuardianClass) : RootManifest :=
  mkRootManifest 0 10 8000 none (nvCommitFn 11) [⟨401, g1Class⟩, ⟨402, .Device⟩] 2 [101] 5 3

def genesisManifest : RootManifest := mkGuardianClassManifest .Human
def successorManifest1 : RootManifest := mkRootManifest 1 11 8001 (some 8000) (nvCommitFn 12) mixedGuardians 2 [101] 5 3
def recoveryManifest1 : RootManifest := mkRootManifest 1 12 8002 (some 8000) (nvCommitFn 13) mixedGuardians 2 [101] 5 3
def recoveryTransition1 : RootTransition :=
  .guardianRecovery 0 recoveryManifest1 [mkGuardianApproval 401 1 8002, mkGuardianApproval 402 1 8002] 10 15 false

/-- Canonical `NodeState` at active root epoch 1 admitting `baseReq` at `Tier.High`. -/
def baseState : NodeState :=
  ⟨100, [], [], [201, 202], [301], [baseEpoch], [], 2, 1, 50, 20, 20,
    1, 8001, nvCommitFn 12, false, false, 10, 5, 12, none, 3, [successorManifest1, genesisManifest]⟩

/-- Canonical `Tier.High` `IntentRequest` admitted by `(baseOracle, baseState)`. -/
def baseReq : IntentRequest :=
  ⟨1, 101, .High, baseScope, 100, [baseDelegation], [baseWitness1, baseWitness2],
    some 7001, 6001, some basePresence, false, 1, 1⟩

private theorem baseDel_ok : chainSigsValid baseOracle [baseDelegation] = true := mkDel_ok ..
private theorem baseWit1_ok : witnessSigValid baseOracle baseWitness1 = true := mkWit_ok ..
private theorem baseWit2_ok : witnessSigValid baseOracle baseWitness2 = true := mkWit_ok ..
private theorem basePres_ok : presenceSigValid baseOracle basePresence = true := mkPres_ok ..
private theorem witAll1 {w1 : WitnessReceipt} (h1 : witnessSigValid baseOracle w1 = true) :
    [w1].all (witnessSigValid baseOracle) = true := by dsimp only [List.all]; rw [h1]; rfl
private theorem witAll2 {w1 w2 : WitnessReceipt}
    (h1 : witnessSigValid baseOracle w1 = true) (h2 : witnessSigValid baseOracle w2 = true) :
    [w1, w2].all (witnessSigValid baseOracle) = true := by dsimp only [List.all]; rw [h1, h2]; rfl
private theorem baseWits_ok : [baseWitness1, baseWitness2].all (witnessSigValid baseOracle) = true :=
  witAll2 baseWit1_ok baseWit2_ok

/-! ### Unified Signature-Eliminating Kernel Evaluator -/

private theorem bool_not_ite_false {α : Type} {b : Bool} (h : b = true) (x y : α) :
    (if (!b) then x else y) = y := by cases b with | true => rfl | false => cases h

private theorem filter_isQual_base (st : NodeState) (sub : Did) (anc : Hash) (now : Timestamp) :
    ∀ ws : List WitnessReceipt, ws.all (witnessSigValid baseOracle) = true →
      ws.filter (isQualifiedWitness baseOracle st sub anc now) =
      ws.filter (fun w => st.trustedWitnesses.contains w.witness && !st.revokedDids.contains w.witness &&
        !st.equivocators.contains w.witness && (w.witness != sub) && (w.subject == sub) &&
        (w.epochHash == anc) && witnessInRange st w && witnessFresh st now w)
  | [], _ => rfl
  | _ :: rest, h => by
      let ⟨hw, hr⟩ := bool_and_eq_true h
      dsimp only [List.filter, isQualifiedWitness]; rw [hw, filter_isQual_base st sub anc now rest hr]; rfl

private theorem any_not_witSig_false :
    ∀ ws : List WitnessReceipt, ws.all (witnessSigValid baseOracle) = true →
      ws.any (fun w => !witnessSigValid baseOracle w) = false
  | [], _ => rfl
  | _ :: rest, h => by
      let ⟨hw, hr⟩ := bool_and_eq_true h
      dsimp only [List.any]; rw [hw, any_not_witSig_false rest hr]; rfl

private def presSigOk : Option UserPresenceAttestation → Bool
  | none => true
  | some a => presenceSigValid baseOracle a

private def admitHighNoSig (st : NodeState) (req : IntentRequest) : Decision :=
  let chainRes : Option DenyReason :=
    if !chainWellFormed req.chain req.invoker then some .EmptyOrMalformedChain
    else if hasDuplicateCids req.chain then some .CyclicChain
    else if req.chain.length > st.maxChainDepth then some .ChainDepthExceeded
    else if chainHasRevokedCid st req.chain then some .RevokedCid
    else if chainHasRevokedIssuer st req.chain req.invoker then some .RevokedIssuer
    else if chainHasEquivocator st req.chain req.invoker then some .EquivocatingActor
    else if !chainNotBeforeValid req.chain req.now then some .NotYetValid
    else if !chainExpiryValid req.chain req.now then some .ExpiredDelegation
    else if !chainScopeValid req.chain req.requiredScope then some .ScopeEscalation
    else none
  match chainRes with
  | some r => .Deny r
  | none =>
      match req.causalAnchor with
      | none => .Deny .MissingCausalAnchor
      | some anc =>
          if !hasKnownEpoch st anc then .Deny .MissingCausalAnchor
          else
            let witRes : Option DenyReason :=
              if st.quorumK == 0 then some .InsufficientWitnessQuorum
              else if req.witnesses.any (fun w => st.revokedDids.contains w.witness) then some .RevokedWitness
              else if req.witnesses.any (fun w => st.equivocators.contains w.witness) then some .EquivocatingActor
              else if req.witnesses.any (fun w => !witnessInRange st w) then some .WitnessOutOfRange
              else if req.witnesses.any (fun w => !witnessFresh st req.now w) then some .WitnessStale
              else if (dedupDids ((req.witnesses.filter (fun w =>
                  st.trustedWitnesses.contains w.witness && !st.revokedDids.contains w.witness &&
                  !st.equivocators.contains w.witness && (w.witness != req.invoker) && (w.subject == req.invoker) &&
                  (w.epochHash == anc) && witnessInRange st w && witnessFresh st req.now w)).map (·.witness))).length < st.quorumK then
                some .InsufficientWitnessQuorum
              else none
            match witRes with
            | some r => .Deny r
            | none =>
                let presRes : Option DenyReason :=
                  match req.presence with
                  | none => some .MissingUserPresence
                  | some a =>
                      if !presenceKeyEnrolled st a || a.subject != req.invoker ||
                         a.challengeHash != req.intentChallengeHash || !a.userVerified then some .InvalidUserPresence
                      else if !presenceFresh st a then some .StaleUserPresence
                      else none
                match presRes with
                | some r => .Deny r
                | none => match validateRootState st req with
                  | some r => .Deny r
                  | none => if req.policyForbidFlag then .Deny .PolicyForbid else .Permit

private theorem admit_high_noSig {st : NodeState} {req : IntentRequest} {dec : Decision}
    (hT : req.tier = .High) (hC : chainSigsValid baseOracle req.chain = true)
    (hW : req.witnesses.all (witnessSigValid baseOracle) = true) (hP : presSigOk req.presence = true)
    (hEval : admitHighNoSig st req = dec) : admit baseOracle st req = dec := by
  rw [← hEval]; unfold admit admitHighNoSig validateChain validateWitnesses qualifiedWitnessDids validatePresence
  rw [bool_not_ite_false hC, hT]; dsimp only
  cases req.causalAnchor with
  | none => rfl
  | some anc =>
      dsimp only
      rw [any_not_witSig_false req.witnesses hW, ite_false_eq (c := (false = true)) (fun h => nomatch h),
        filter_isQual_base st req.invoker anc req.now req.witnesses hW]
      cases hPr : req.presence with
      | none => rfl
      | some a =>
          rw [hPr] at hP; dsimp only [presSigOk] at hP
          dsimp only; rw [hP, Bool.not_true, Bool.false_or]; rfl

private theorem validGenesis_class (c : GuardianClass) :
    validGenesisManifest baseOracle (mkGuardianClassManifest c) = true := by
  unfold validGenesisManifest mkGuardianClassManifest; rw [mkRoot_ok]; rfl

private theorem recoveryTransition1_eval (c : GuardianClass) :
    validRootTransition baseOracle nvCommitFn (mkGuardianClassManifest c) none recoveryTransition1 =
      match c with | .Human => true | .Device => false := by
  have hQual : qualifiedRecoveryGuardianDids baseOracle (mkGuardianClassManifest c) recoveryManifest1
      [mkGuardianApproval 401 1 8002, mkGuardianApproval 402 1 8002] = [401, 402] := by
    unfold qualifiedRecoveryGuardianDids; dsimp only [List.filter, isQualifiedGuardianApproval]
    rw [mkApp_ok, mkApp_ok]; cases c <;> rfl
  unfold validRootTransition; dsimp only [recoveryTransition1]
  rw [hQual]; unfold recoveryManifest1; rw [mkRoot_ok]; cases c <;> rfl

/-- Canonical High-tier baseline admission proof for `(baseOracle, baseState, baseReq)`. -/
theorem base_permit : admit baseOracle baseState baseReq = Decision.Permit :=
  admit_high_noSig rfl baseDel_ok baseWits_ok basePres_ok rfl

/-! ### Family A — Constructive Inhabitance Witnesses (Theorems 3, 5, 9, 10a/10b) -/

/-- Family A1: Multi-step `StepStar` trace (`ingestEpoch` → `advanceClock` → `mergeRevocations`)
from an initial genesis node state to a reachable state `stN` admitting a `Tier.High` request. -/
theorem high_tier_permit_reachable_genesis_stepstar :
    ∃ (oracle : VerifyOracle) (st0 stN : NodeState) (req : IntentRequest),
      StepStar oracle st0 stN ∧
      stN.activeRootEpoch = 0 ∧
      req.tier = Tier.High ∧
      admit oracle stN req = Decision.Permit := by
  let st0 : NodeState := { baseState with
    localClock := 80, knownEpochs := [], activeRootEpoch := 0,
    activeManifestHash := 8000, activeSuccessorCommitment := nvCommitFn 11,
    knownRootManifests := [genesisManifest] }
  let st1 : NodeState := { st0 with knownEpochs := [baseEpoch] }
  let st2 : NodeState := { st1 with localClock := 100 }
  let stN : NodeState := { st2 with revokedCids := [9901], revokedDids := [9902] }
  let req : IntentRequest := { baseReq with intentRootEpoch := 0, manifestEpoch := 0 }
  have hEp : epochSigValid baseOracle baseEpoch = true := by
    dsimp only [epochSigValid, baseEpoch, epochPayloadHash]; rw [nat_beq_refl, verifySig_self]; rfl
  have hIngest : (ingestEpochFn baseOracle st0 baseEpoch).1 = st1 := by
    unfold ingestEpochFn detectEquivocation validEpochCheckpoint; rw [hEp]; rfl
  exact ⟨baseOracle, st0, stN, req,
    StepStar.tail (StepStar.tail (StepStar.tail (StepStar.refl st0)
      (hIngest ▸ Step.ingestEpoch st0 baseEpoch)) (Step.advanceClock st1 20))
      (Step.mergeRevocations st2 [9901] [9902]),
    rfl, rfl, admit_high_noSig rfl baseDel_ok baseWits_ok basePres_ok rfl⟩

/-- Family A2: Reachable `ValidRootChain` at epoch 1 via 0-epoch `RootTransition.successorReveal`
paired with a `Tier.High` `Decision.Permit` witness. -/
theorem high_tier_permit_reachable_after_successor_reveal :
    ∃ (oracle : VerifyOracle) (commitFn : Did → Hash) (g m1 : RootManifest)
      (st1 : NodeState) (req : IntentRequest),
      ValidRootChain oracle commitFn g m1 ∧
      m1.epoch = 1 ∧
      st1.activeRootEpoch = m1.epoch ∧
      req.tier = Tier.High ∧
      admit oracle st1 req = Decision.Permit := by
  let tr : RootTransition := .successorReveal 0 successorManifest1 11
    ⟨10, rootTransitionPayloadHash genesisManifest.epoch successorManifest1.epoch
      successorManifest1.rootDid successorManifest1.manifestHash, 1⟩
  have hTr : validRootTransition baseOracle nvCommitFn genesisManifest none tr = true := by
    unfold validRootTransition; dsimp only [tr]; rw [verifySig_self]; unfold successorManifest1; rw [mkRoot_ok]; rfl
  exact ⟨baseOracle, nvCommitFn, genesisManifest, successorManifest1, baseState, baseReq,
    ValidRootChain.step _ _ none tr (ValidRootChain.genesis _ (validGenesis_class .Human)) hTr,
    rfl, rfl, rfl, base_permit⟩

/-- Family A3: Reachable `ValidRootChain` at epoch 1 via post-window mixed `Human` + `Device`
`RootTransition.guardianRecovery` paired with a post-window `Tier.High` `Decision.Permit` witness. -/
theorem high_tier_permit_reachable_after_guardian_recovery :
    ∃ (oracle : VerifyOracle) (commitFn : Did → Hash) (g m1 : RootManifest)
      (st1 : NodeState) (req : IntentRequest),
      ValidRootChain oracle commitFn g m1 ∧
      m1.epoch = 1 ∧
      st1.activeRootEpoch = m1.epoch ∧
      st1.recoveryPending = true ∧
      st1.recoveryStartEpoch + st1.recoveryDelayEpochs ≤ st1.currentCheckpointEpoch ∧
      req.tier = Tier.High ∧
      admit oracle st1 req = Decision.Permit := by
  let st1 : NodeState := { baseState with
    activeManifestHash := 8002, activeSuccessorCommitment := nvCommitFn 13,
    recoveryPending := true, currentCheckpointEpoch := 15,
    knownRootManifests := [recoveryManifest1, genesisManifest] }
  exact ⟨baseOracle, nvCommitFn, genesisManifest, recoveryManifest1, st1, baseReq,
    ValidRootChain.step _ _ none recoveryTransition1
      (ValidRootChain.genesis _ (validGenesis_class .Human)) (recoveryTransition1_eval .Human),
    rfl, rfl, rfl, Nat.le_refl 15, rfl, admit_high_noSig rfl baseDel_ok baseWits_ok basePres_ok rfl⟩

/-- Family A4: Constructive witness inhabiting all hypotheses of Theorem 5
(`byzantine_quorum_isolation`) with `st.quorumK = 2` and 1 Byzantine trusted witness (`< quorumK`),
including a synthesized Byzantine witness receipt and resulting non-admission. -/
theorem byzantine_quorum_isolation_hypotheses_inhabited :
    ∃ (oracle : VerifyOracle) (model : AdversaryModel) (inst : DecidablePred model.B)
      (st : NodeState) (req : IntentRequest),
      st.quorumK = 2 ∧
      (st.trustedWitnesses.filter (fun w => @decide (model.B w) (inst w))).length = 1 ∧
      UnforgeabilityInvariant model oracle ∧
      (st.trustedWitnesses.filter (fun w => @decide (model.B w) (inst w))).length < st.quorumK ∧
      req.tier = Tier.High ∧
      CanSynthesizeWitnesses model req.witnesses ∧
      (∀ r ∈ req.witnesses,
        ¬ model.B r.witness → r.witness ∈ st.trustedWitnesses →
        witnessInRange st r = true → witnessFresh st req.now r = true →
        r.subject = req.invoker → (r.witness, witnessPayloadHash r) ∉ model.honestLog) ∧
      admit oracle st req ≠ Decision.Permit := by
  let oracle : VerifyOracle := fun d _ => d == 201
  let model : AdversaryModel := ⟨fun d => d = 201, []⟩
  let inst : DecidablePred model.B := fun d => inferInstanceAs (Decidable (d = 201))
  let req : IntentRequest := { baseReq with witnesses := [baseWitness1] }
  have hUnforge : UnforgeabilityInvariant model oracle := fun d _ sig hNotB hVer hSigner => by
    unfold verifySig oracle at hVer
    have hEq := (bool_and_eq_true hVer).2; rw [hSigner] at hEq; exact absurd (eq_of_beq hEq) hNotB
  have hPh : baseWitness1.sig.payloadHash = witnessPayloadHash baseWitness1 := by
    dsimp only [baseWitness1, mkWitness, witnessPayloadHash]
  have hSynth : CanSynthesizeWitnesses model req.witnesses :=
    .cons baseWitness1 [] (.byzantineSign baseWitness1.sig (witnessPayloadHash baseWitness1) rfl hPh) .nil
  have hNoHonest : ∀ r ∈ req.witnesses, ¬ model.B r.witness → r.witness ∈ baseState.trustedWitnesses →
      witnessInRange baseState r = true → witnessFresh baseState req.now r = true →
      r.subject = req.invoker → (r.witness, witnessPayloadHash r) ∉ model.honestLog :=
    fun _ _ _ _ _ _ _ h => nomatch h
  exact ⟨oracle, model, inst, baseState, req, rfl, rfl, hUnforge, Nat.lt_succ_self 1, rfl, hSynth, hNoHonest,
    @byzantine_quorum_isolation oracle model inst baseState req hUnforge (Nat.lt_succ_self 1) rfl hSynth hNoHonest⟩

/-! ### Family B — Single-Guard Minimality / Relaxation Counterexamples -/

/-- Shorthand for a single-mutation flip from the canonical High-tier `Permit` witness. -/
abbrev GuardFlip (st' : NodeState) (req' : IntentRequest) (r : DenyReason) : Prop :=
  admit baseOracle baseState baseReq = Decision.Permit ∧ admit baseOracle st' req' = Decision.Deny r

private theorem flipBase {st' : NodeState} {req' : IntentRequest} {r : DenyReason}
    (hC : chainSigsValid baseOracle req'.chain = true := by exact baseDel_ok)
    (hW : req'.witnesses.all (witnessSigValid baseOracle) = true := by exact baseWits_ok)
    (hP : presSigOk req'.presence = true := by exact basePres_ok)
    (hT : req'.tier = .High := by rfl) (hE : admitHighNoSig st' req' = .Deny r := by rfl) :
    GuardFlip st' req' r :=
  ⟨base_permit, admit_high_noSig hT hC hW hP hE⟩

theorem guard_minimal_empty_chain : GuardFlip baseState { baseReq with chain := [] } .EmptyOrMalformedChain := ⟨base_permit, rfl⟩
theorem guard_minimal_cyclic_chain :
    GuardFlip baseState { baseReq with chain := [baseDelegation, mkDelegation 5001 101 101 baseScope 50 200 (some 5001)] } .CyclicChain := ⟨base_permit, rfl⟩
theorem guard_minimal_chain_depth :
    GuardFlip baseState { baseReq with chain := [baseDelegation, mkDelegation 5002 101 101 baseScope 50 200 (some 5001)] } .ChainDepthExceeded := ⟨base_permit, rfl⟩
theorem guard_minimal_invalid_signature :
    GuardFlip baseState { baseReq with chain := [{ baseDelegation with sig := { baseDelegation.sig with signer := 9999 } }] } .InvalidSignature := ⟨base_permit, rfl⟩
theorem guard_minimal_revoked_cid : GuardFlip { baseState with revokedCids := [5001] } baseReq .RevokedCid := flipBase
theorem guard_minimal_revoked_issuer : GuardFlip { baseState with revokedDids := [100] } baseReq .RevokedIssuer := flipBase
theorem guard_minimal_equivocating_actor : GuardFlip { baseState with equivocators := [100] } baseReq .EquivocatingActor := flipBase
theorem guard_minimal_not_yet_valid :
    GuardFlip baseState { baseReq with chain := [mkDelegation 5001 100 101 baseScope 150 200 none] } .NotYetValid := flipBase (hC := mkDel_ok ..)
theorem guard_minimal_expired_delegation :
    GuardFlip baseState { baseReq with chain := [mkDelegation 5001 100 101 baseScope 50 99 none] } .ExpiredDelegation := flipBase (hC := mkDel_ok ..)
theorem guard_minimal_scope_escalation : GuardFlip baseState { baseReq with requiredScope := [⟨1, 15⟩] } .ScopeEscalation := flipBase
theorem guard_minimal_missing_causal_anchor : GuardFlip baseState { baseReq with causalAnchor := none } .MissingCausalAnchor := flipBase
theorem guard_minimal_insufficient_witness_quorum :
    GuardFlip baseState { baseReq with witnesses := [baseWitness1] } .InsufficientWitnessQuorum := flipBase (hW := witAll1 baseWit1_ok)
theorem guard_minimal_revoked_witness : GuardFlip { baseState with revokedDids := [201] } baseReq .RevokedWitness := flipBase
theorem guard_minimal_witness_out_of_range :
    GuardFlip baseState { baseReq with witnesses := [mkWitness 201 101 7001 51 95, baseWitness2] } .WitnessOutOfRange := flipBase (hW := witAll2 (mkWit_ok ..) baseWit2_ok)
theorem guard_minimal_witness_stale :
    GuardFlip baseState { baseReq with witnesses := [mkWitness 201 101 7001 10 70, baseWitness2] } .WitnessStale := flipBase (hW := witAll2 (mkWit_ok ..) baseWit2_ok)
theorem guard_minimal_missing_user_presence : GuardFlip baseState { baseReq with presence := none } .MissingUserPresence := flipBase (hP := rfl)
theorem guard_minimal_user_verified_false :
    GuardFlip baseState { baseReq with presence := some (mkPresence 301 101 6001 96 false) } .InvalidUserPresence := flipBase (hP := mkPres_ok ..)
theorem guard_minimal_stale_user_presence :
    GuardFlip baseState { baseReq with presence := some (mkPresence 301 101 6001 70 true) } .StaleUserPresence := flipBase (hP := mkPres_ok ..)
theorem guard_minimal_root_epoch_rollback : GuardFlip baseState { baseReq with manifestEpoch := 0 } .RootEpochRollback := flipBase
theorem guard_minimal_root_equivocation : GuardFlip { baseState with rootEquivocated := true } baseReq .RootEquivocation := flipBase
theorem guard_minimal_recovery_pending : GuardFlip { baseState with recoveryPending := true } baseReq .RecoveryPending := flipBase
theorem guard_minimal_stale_root_manifest : GuardFlip baseState { baseReq with intentRootEpoch := 0 } .StaleRootManifest := flipBase
theorem guard_minimal_policy_forbid : GuardFlip baseState { baseReq with policyForbidFlag := true } .PolicyForbid := flipBase

/-- Guard 24: Homogeneous `Device`-only guardians fail `validRootTransition`, whereas flipping a
single guardian's `gclass` to `.Human` makes the exact same `RootTransition.guardianRecovery` valid. -/
theorem guard_minimal_homogeneous_guardians :
    validGenesisManifest baseOracle (mkGuardianClassManifest .Device) = true ∧
    validGenesisManifest baseOracle (mkGuardianClassManifest .Human) = true ∧
    validRootTransition baseOracle nvCommitFn (mkGuardianClassManifest .Device) none recoveryTransition1 = false ∧
    validRootTransition baseOracle nvCommitFn (mkGuardianClassManifest .Human) none recoveryTransition1 = true :=
  ⟨validGenesis_class .Device, validGenesis_class .Human,
    recoveryTransition1_eval .Device, recoveryTransition1_eval .Human⟩

/-- Summary theorem locking canonical `Permit` inhabitance, exhaustive single-guard
minimality across all 23 `DenyReason` variants, and mixed-class guardian minimality. -/
theorem all_23_deny_reasons_minimally_witnessed :
    admit baseOracle baseState baseReq = Decision.Permit ∧
    (∀ r : DenyReason, ∃ (st' : NodeState) (req' : IntentRequest),
      admit baseOracle st' req' = Decision.Deny r) ∧
    (∃ (commitFn : Did → Hash) (prevDev prevMixed : RootManifest) (tr : RootTransition),
      validGenesisManifest baseOracle prevDev = true ∧
      validGenesisManifest baseOracle prevMixed = true ∧
      validRootTransition baseOracle commitFn prevDev none tr = false ∧
      validRootTransition baseOracle commitFn prevMixed none tr = true) :=
  ⟨base_permit, fun r => match r with
    | .InvalidSignature => ⟨_, _, guard_minimal_invalid_signature.2⟩
    | .EmptyOrMalformedChain => ⟨_, _, guard_minimal_empty_chain.2⟩
    | .CyclicChain => ⟨_, _, guard_minimal_cyclic_chain.2⟩
    | .ChainDepthExceeded => ⟨_, _, guard_minimal_chain_depth.2⟩
    | .ExpiredDelegation => ⟨_, _, guard_minimal_expired_delegation.2⟩
    | .NotYetValid => ⟨_, _, guard_minimal_not_yet_valid.2⟩
    | .ScopeEscalation => ⟨_, _, guard_minimal_scope_escalation.2⟩
    | .RevokedCid => ⟨_, _, guard_minimal_revoked_cid.2⟩
    | .RevokedIssuer => ⟨_, _, guard_minimal_revoked_issuer.2⟩
    | .RevokedWitness => ⟨_, _, guard_minimal_revoked_witness.2⟩
    | .EquivocatingActor => ⟨_, _, guard_minimal_equivocating_actor.2⟩
    | .InsufficientWitnessQuorum => ⟨_, _, guard_minimal_insufficient_witness_quorum.2⟩
    | .WitnessOutOfRange => ⟨_, _, guard_minimal_witness_out_of_range.2⟩
    | .WitnessStale => ⟨_, _, guard_minimal_witness_stale.2⟩
    | .MissingCausalAnchor => ⟨_, _, guard_minimal_missing_causal_anchor.2⟩
    | .MissingUserPresence => ⟨_, _, guard_minimal_missing_user_presence.2⟩
    | .InvalidUserPresence => ⟨_, _, guard_minimal_user_verified_false.2⟩
    | .StaleUserPresence => ⟨_, _, guard_minimal_stale_user_presence.2⟩
    | .PolicyForbid => ⟨_, _, guard_minimal_policy_forbid.2⟩
    | .RootEpochRollback => ⟨_, _, guard_minimal_root_epoch_rollback.2⟩
    | .RootEquivocation => ⟨_, _, guard_minimal_root_equivocation.2⟩
    | .RecoveryPending => ⟨_, _, guard_minimal_recovery_pending.2⟩
    | .StaleRootManifest => ⟨_, _, guard_minimal_stale_root_manifest.2⟩,
   ⟨nvCommitFn, mkGuardianClassManifest .Device, mkGuardianClassManifest .Human,
    recoveryTransition1, guard_minimal_homogeneous_guardians⟩⟩

end DaemonSpec
