import Lean
import DaemonSpec.Soundness

/-!
# DaemonSpec Axiom & Theorem Signature Audit Script

Verifies:
1. All 10 required theorems in `DaemonSpec.Soundness` exist with their exact locked types
   (prevents accidental signature weakening during proof golfing).
2. Every theorem's transitive axiom footprint is strictly a subset of
   `{propext, Quot.sound}` (100% constructive: zero `Classical.choice`, zero `sorryAx`,
   zero `Lean.ofReduceBool`, zero `Lean.trustCompiler`, and zero custom axioms).
-/

open DaemonSpec

section SignatureLock

example :
    ∀ (oracle : VerifyOracle) (st : NodeState) (chain : List Delegation)
      (invoker : Did) (requiredScope : Scope) (now : Timestamp)
      (root d : Delegation),
      validChain oracle st chain invoker requiredScope now = true →
      chain.head? = some root →
      d ∈ chain →
      Scope.sub d.scope root.scope = true ∧
      d.notBefore ≥ root.notBefore ∧
      d.expiry ≤ root.expiry :=
  @DaemonSpec.attenuation_monotonic

example :
    ∀ (oracle : VerifyOracle) (st st' : NodeState) (req : IntentRequest),
      ((∃ cid, cid ∈ st.revokedCids ∧ ∃ d ∈ req.chain, d.cid = cid) ∨
       (∃ issuer, issuer ∈ st.revokedDids ∧ (req.invoker = issuer ∨ ∃ d ∈ req.chain, d.issuer = issuer))) →
      StepStar oracle st st' →
      ∃ r, admit oracle st' req = Decision.Deny r :=
  @DaemonSpec.revocation_irreversible

example :
    ∀ (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest),
      req.tier = Tier.High →
      admit oracle st req = Decision.Permit →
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
              witnessFresh st req.now r = true :=
  @DaemonSpec.quorum_co_presence_required

example :
    ∀ (oracle : VerifyOracle) (st : NodeState) (h1 h2 : EpochHeader) (d : Did) (seq : SeqNo),
      h1 ∈ st.knownEpochs →
      epochSigValid oracle h2 = true →
      h1.author = d → h2.author = d →
      h1.seq = seq → h2.seq = seq →
      h1.rootHash ≠ h2.rootHash →
      ∃ ev : FaultEvidence,
        (ingestEpochFn oracle st h2).2 = some ev ∧
        ev.actor = d ∧
        ev.seq = seq ∧
        ev.rootHash2 = h2.rootHash ∧
        ev.rootHash1 ≠ h2.rootHash ∧
        d ∈ (ingestEpochFn oracle st h2).1.equivocators :=
  @DaemonSpec.equivocation_detectable

example :
    ∀ (oracle : VerifyOracle) (model : AdversaryModel)
      [DecidablePred model.B]
      (st : NodeState) (req : IntentRequest),
      UnforgeabilityInvariant model oracle →
      (st.trustedWitnesses.filter (fun w => decide (model.B w))).length < st.quorumK →
      req.tier = Tier.High →
      CanSynthesizeWitnesses model req.witnesses →
      (∀ r ∈ req.witnesses,
        ¬ model.B r.witness →
        r.witness ∈ st.trustedWitnesses →
        witnessInRange st r = true →
        witnessFresh st req.now r = true →
        r.subject = req.invoker →
        (r.witness, witnessPayloadHash r) ∉ model.honestLog) →
      admit oracle st req ≠ Decision.Permit :=
  @DaemonSpec.byzantine_quorum_isolation

example :
    ∀ (oracle : VerifyOracle) (st : NodeState) (e : EpochHeader),
      validEpochCheckpoint oracle st e = true →
      e.seq > 0 →
      e.parents ≠ [] ∧
      (∀ p ∈ e.parents, hasKnownEpoch st p = true) ∧
      ∃ w ∈ e.witnessCountersigs,
        w.witness ≠ e.author ∧
        w.witness ∈ st.trustedWitnesses ∧
        w.witness ∉ st.revokedDids ∧
        w.witness ∉ st.equivocators ∧
        witnessSigValid oracle w = true :=
  @DaemonSpec.causal_anchoring_required

example :
    ∀ (a b c : NodeState),
      SecuritySetsEq (mergeState a b) (mergeState b a) ∧
      SecuritySetsEq (mergeState (mergeState a b) c) (mergeState a (mergeState b c)) ∧
      SecuritySetsEq (mergeState a a) a :=
  @DaemonSpec.revocation_crdt_semilattice

example :
    ∀ (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest),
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
        admit oracle st req = Decision.Deny .InvalidSignature) :=
  @DaemonSpec.decision_soundness_and_fail_closed

example :
    ∀ (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest),
      req.tier = Tier.High →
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
        admit oracle st req ≠ Decision.Permit) :=
  @DaemonSpec.user_presence_attested

example :
    ∀ (oracle : VerifyOracle) (commitFn : Did → Hash)
      (st : NodeState) (req : IntentRequest),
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
          ev.manifestHash1 ≠ m2.manifestHash) :=
  @DaemonSpec.root_rotation_soundness

end SignatureLock

section AxiomAudit

open Lean in
#eval show MetaM Unit from do
  let allowed : List Name := [`propext, `Quot.sound]
  let targets : List Name := [
    `DaemonSpec.attenuation_monotonic,
    `DaemonSpec.revocation_irreversible,
    `DaemonSpec.quorum_co_presence_required,
    `DaemonSpec.equivocation_detectable,
    `DaemonSpec.byzantine_quorum_isolation,
    `DaemonSpec.causal_anchoring_required,
    `DaemonSpec.revocation_crdt_semilattice,
    `DaemonSpec.decision_soundness_and_fail_closed,
    `DaemonSpec.user_presence_attested,
    `DaemonSpec.root_rotation_soundness
  ]
  let env ← getEnv
  for name in targets do
    if !env.contains name then
      throwError "Missing required theorem: {name}"
    let axioms ← collectAxioms name
    let forbidden := axioms.toList.filter (fun ax => !allowed.contains ax)
    if !forbidden.isEmpty then
      throwError "Theorem {name} uses disallowed axioms: {forbidden}"
    IO.println s!"[OK] {name}: axioms = {axioms.toList}"
  IO.println "AUDIT PASSED: all 10 theorems exist with locked signatures and 0 Classical.choice."

#print axioms DaemonSpec.attenuation_monotonic
#print axioms DaemonSpec.revocation_irreversible
#print axioms DaemonSpec.quorum_co_presence_required
#print axioms DaemonSpec.equivocation_detectable
#print axioms DaemonSpec.byzantine_quorum_isolation
#print axioms DaemonSpec.causal_anchoring_required
#print axioms DaemonSpec.revocation_crdt_semilattice
#print axioms DaemonSpec.decision_soundness_and_fail_closed
#print axioms DaemonSpec.user_presence_attested
#print axioms DaemonSpec.root_rotation_soundness

end AxiomAudit
