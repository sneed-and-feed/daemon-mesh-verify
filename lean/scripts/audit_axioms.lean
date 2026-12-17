import Lean
import DaemonSpec.Soundness

/-!
# DaemonSpec Axiom & Theorem Signature Audit Script

Verifies:
1. All 9 required theorems in `DaemonSpec.Soundness` exist with their exact locked types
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
    `DaemonSpec.user_presence_attested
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
  IO.println "AUDIT PASSED: all 9 theorems exist with locked signatures and 0 Classical.choice."

#print axioms DaemonSpec.attenuation_monotonic
#print axioms DaemonSpec.revocation_irreversible
#print axioms DaemonSpec.quorum_co_presence_required
#print axioms DaemonSpec.equivocation_detectable
#print axioms DaemonSpec.byzantine_quorum_isolation
#print axioms DaemonSpec.causal_anchoring_required
#print axioms DaemonSpec.revocation_crdt_semilattice
#print axioms DaemonSpec.decision_soundness_and_fail_closed
#print axioms DaemonSpec.user_presence_attested

end AxiomAudit
