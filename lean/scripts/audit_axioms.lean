import Lean
import DaemonSpec.Soundness
import DaemonSpec.NonVacuity
import DaemonSpec.EnvelopeSpec
import DaemonSpec.SessionAutomata
import DaemonSpec.KeyRotation
import DaemonSpec.CrashRecovery

/-!
# DaemonSpec Axiom & Theorem Signature Audit Script

Verifies:
1. All 10 required `Soundness` theorems plus all `v0.0.6`/`v0.0.8`/`v0.0.9` `NonVacuity`,
   `EnvelopeSpec`, `SessionAutomata`, `KeyRotation`, and `CrashRecovery` theorems exist with
   their exact locked types (prevents accidental signature weakening during proof golfing).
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

-- v0.0.6 NonVacuity Signature Locks
example :
    ∃ (oracle : VerifyOracle) (st0 stN : NodeState) (req : IntentRequest),
      StepStar oracle st0 stN ∧
      stN.activeRootEpoch = 0 ∧
      req.tier = Tier.High ∧
      admit oracle stN req = Decision.Permit :=
  @DaemonSpec.high_tier_permit_reachable_genesis_stepstar

example :
    ∃ (oracle : VerifyOracle) (commitFn : Did → Hash) (g m1 : RootManifest)
      (st1 : NodeState) (req : IntentRequest),
      ValidRootChain oracle commitFn g m1 ∧
      m1.epoch = 1 ∧
      st1.activeRootEpoch = m1.epoch ∧
      req.tier = Tier.High ∧
      admit oracle st1 req = Decision.Permit :=
  @DaemonSpec.high_tier_permit_reachable_after_successor_reveal

example :
    ∃ (oracle : VerifyOracle) (commitFn : Did → Hash) (g m1 : RootManifest)
      (st1 : NodeState) (req : IntentRequest),
      ValidRootChain oracle commitFn g m1 ∧
      m1.epoch = 1 ∧
      st1.activeRootEpoch = m1.epoch ∧
      st1.recoveryPending = true ∧
      st1.recoveryStartEpoch + st1.recoveryDelayEpochs ≤ st1.currentCheckpointEpoch ∧
      req.tier = Tier.High ∧
      admit oracle st1 req = Decision.Permit :=
  @DaemonSpec.high_tier_permit_reachable_after_guardian_recovery

example :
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
      admit oracle st req ≠ Decision.Permit :=
  @DaemonSpec.byzantine_quorum_isolation_hypotheses_inhabited

example :
    validGenesisManifest baseOracle (mkGuardianClassManifest .Device) = true ∧
    validGenesisManifest baseOracle (mkGuardianClassManifest .Human) = true ∧
    validRootTransition baseOracle nvCommitFn (mkGuardianClassManifest .Device) none recoveryTransition1 = false ∧
    validRootTransition baseOracle nvCommitFn (mkGuardianClassManifest .Human) none recoveryTransition1 = true :=
  @DaemonSpec.guard_minimal_homogeneous_guardians

example :
    admit baseOracle baseState baseReq = Decision.Permit ∧
    (∀ r : DenyReason, ∃ (st' : NodeState) (req' : IntentRequest),
      admit baseOracle st' req' = Decision.Deny r) ∧
    (∃ (commitFn : Did → Hash) (prevDev prevMixed : RootManifest) (tr : RootTransition),
      validGenesisManifest baseOracle prevDev = true ∧
      validGenesisManifest baseOracle prevMixed = true ∧
      validRootTransition baseOracle commitFn prevDev none tr = false ∧
      validRootTransition baseOracle commitFn prevMixed none tr = true) :=
  @DaemonSpec.all_23_deny_reasons_minimally_witnessed

-- v0.0.6 EnvelopeSpec Signature Locks
example :
    ∀ (streamFn : StreamFn) (macFn : MacFn) (key epoch : Nat) (nonce p1 p2 : List Nat),
      nonce.length = envelopeNonceBytes →
      (streamFn key envelopeVersion nonce).length = envelopeCiphertextBytes →
      (∀ ct, ct.length = envelopeCiphertextBytes →
        (macFn key epoch envelopeVersion nonce ct).length = envelopeTagBytes) →
      1 ≤ p1.length → p1.length ≤ envelopeMaxPlaintextBytes →
      1 ≤ p2.length → p2.length ≤ envelopeMaxPlaintextBytes →
      ∃ e1 e2 : BlindedEnvelope,
        sealEnvelope streamFn macFn key epoch nonce p1 = some e1 ∧
        sealEnvelope streamFn macFn key epoch nonce p2 = some e2 ∧
        e1.publicHeader = e2.publicHeader ∧
        e1.publicHeader.version = envelopeVersion ∧
        e1.publicHeader.wireLen = envelopeWireBytes ∧
        e1.publicHeader.ciphertextLen = envelopeCiphertextBytes :=
  @DaemonSpec.envelope_public_header_projection_equiv

example :
    ∀ (streamFn : StreamFn) (macFn : MacFn) (key epoch : Nat) (nonce plain : List Nat)
      (env : BlindedEnvelope),
      (∀ b ∈ plain, b < 256) →
      sealEnvelope streamFn macFn key epoch nonce plain = some env →
      openEnvelope streamFn macFn key epoch env = some plain :=
  @DaemonSpec.envelope_seal_open_roundtrip

example :
    ∀ (block : List Nat) (len i b : Nat),
      block[0]? = some len →
      1 + len ≤ i →
      block[i]? = some b →
      b ≠ 0 →
      unpadPlaintext block = none :=
  @DaemonSpec.envelope_nonzero_pad_rejected

example :
    ∀ (streamFn : StreamFn) (macFn : MacFn) (key e1 e2 : Nat) (nonce plain : List Nat)
      (env : BlindedEnvelope),
      (∀ ep1 ep2 ct, ep1 ≠ ep2 →
        macFn key ep1 envelopeVersion nonce ct ≠ macFn key ep2 envelopeVersion nonce ct) →
      sealEnvelope streamFn macFn key e1 nonce plain = some env →
      e2 ≠ e1 →
      openEnvelope streamFn macFn key e2 env = none :=
  @DaemonSpec.envelope_epoch_aad_binding

example :
    ∀ (streamFn : StreamFn) (macFn : MacFn) (ring : GossipKeyRing)
      (currentCheckpoint : Nat) (env : BlindedEnvelope) (plain : List Nat) (matchedEpoch : Nat),
      openWithKeyRing streamFn macFn ring currentCheckpoint env = some (plain, matchedEpoch, true) →
      matchedEpoch < ring.activeEpoch ∧
      ∃ entry ∈ ring.overlapKeys,
        entry.rootEpoch = matchedEpoch ∧
        currentCheckpoint ≤ entry.validUntilCheckpoint :=
  @DaemonSpec.keyring_overlap_strictly_pre_rotation

-- v0.0.8 EnvelopeSpec Option A Ratchet & PQ Rekey Signature Locks
example :
    ∀ (st st' : RatchetState) (s : Nat),
      acceptRatchetStep st s = some st' →
      acceptRatchetStep st' s = none :=
  @DaemonSpec.ratchet_consumed_step_rejected

example :
    ∀ (streamFn : StreamFn) (macFn : RatchetMacFn) (kdf : Key → Nat → Key)
      (st1 st2 : RatchetState) (step1 step2 : Nat) (salt1 salt2 p1 p2 : List Byte),
      salt1.length = ratchetSaltBytes →
      salt2.length = ratchetSaltBytes →
      (∀ k n, n.length = envelopeNonceBytes →
        (streamFn k envelopeVersion n).length = envelopeCiphertextBytes) →
      (∀ k aad n ct, aad.length = ratchetAadBytes → n.length = envelopeNonceBytes →
        ct.length = envelopeCiphertextBytes →
        (macFn k aad envelopeVersion n ct).length = envelopeTagBytes) →
      1 ≤ p1.length → p1.length ≤ envelopeMaxPlaintextBytes →
      1 ≤ p2.length → p2.length ≤ envelopeMaxPlaintextBytes →
      ∃ e1 e2 : BlindedEnvelope,
        sealRatchetEnvelope streamFn macFn kdf st1 step1 salt1 p1 = some e1 ∧
        sealRatchetEnvelope streamFn macFn kdf st2 step2 salt2 p2 = some e2 ∧
        e1.structuralHeader = e2.structuralHeader ∧
        e1.publicHeader.version = e2.publicHeader.version ∧
        e1.publicHeader.version = envelopeVersion ∧
        e1.publicHeader.wireLen = e2.publicHeader.wireLen ∧
        e1.publicHeader.wireLen = envelopeWireBytes ∧
        e1.publicHeader.ciphertextLen = e2.publicHeader.ciphertextLen ∧
        e1.publicHeader.ciphertextLen = envelopeCiphertextBytes ∧
        e1.publicHeader.nonce.length = e2.publicHeader.nonce.length ∧
        e1.publicHeader.nonce.length = envelopeNonceBytes ∧
        (step1 = step2 → salt1 = salt2 → e1.publicHeader = e2.publicHeader) :=
  @DaemonSpec.ratchet_rekey_epoch_projection_invariant

-- v0.0.6 SessionAutomata Signature Locks
example :
    ∀ (cache reqCids missing : List CidId) (permit : Bool) (blobs : List ProvidedBlob),
      (authStep { state := .idle, cache := cache } (.recvWarm reqCids permit)).state =
        .awaitingHydration reqCids missing permit →
      allBlobsValidForMissing missing blobs = false →
      let m1 := authStep { state := .idle, cache := cache } (.recvWarm reqCids permit)
      let m2 := authStep m1 (.recvHydrate blobs)
      m2.cache = cache ∧ m2.state = .terminated false :=
  @DaemonSpec.auth_hydration_cache_non_interference_mismatch

example :
    ∀ (cache reqCids : List CidId) (blobs : List ProvidedBlob),
      (authRun { state := .idle, cache := cache } [.recvWarm reqCids false, .recvHydrate blobs]).cache = cache ∧
      (authRun { state := .idle, cache := cache } [.recvWarm reqCids false, .recvHydrate blobs]).state = .terminated false ∧
      (authStep { state := .idle, cache := cache } (.recvCold reqCids false)).cache = cache ∧
      (authStep { state := .idle, cache := cache } (.recvCold reqCids false)).state = .terminated false :=
  @DaemonSpec.auth_hydration_cache_non_interference_deny

example :
    ∀ (cache reqCids : List CidId) (blobs : List ProvidedBlob),
      allBlobsValidForMissing (missingCids cache reqCids) blobs = true →
      (missingCids cache reqCids ≠ [] →
        authRun { state := .idle, cache := cache } [.recvWarm reqCids true, .recvHydrate blobs] =
        authStep { state := .idle, cache := cache } (.recvCold reqCids true)) ∧
      (missingCids cache reqCids = [] →
        let mWarm := authStep { state := .idle, cache := cache } (.recvWarm reqCids true)
        let mCold := authStep { state := .idle, cache := cache } (.recvCold reqCids true)
        mWarm = mCold ∧
        mWarm.state = .terminated true ∧
        (∀ c, c ∈ mWarm.cache ↔ c ∈ mCold.cache)) :=
  @DaemonSpec.auth_hydrated_cold_bisimulation

example :
    ∀ (maxRtt : Nat) (evs : List WitnessEvent),
      (witnessRun (initWitness maxRtt) evs).receiptCount ≤ 1 ∧
      ∀ (o : WitnessOutcome) (tail : List WitnessEvent),
        (witnessRun (initWitness maxRtt) evs).state = .terminated o →
        witnessRun (witnessRun (initWitness maxRtt) evs) tail =
          witnessRun (initWitness maxRtt) evs :=
  @DaemonSpec.witness_receipt_at_most_once

example :
    ∀ (maxRtt : Nat) (evs : List WitnessEvent),
      (witnessRun (initWitness maxRtt) evs).state = .terminated .receipt →
      let m' := witnessRun (initWitness maxRtt) evs
      ∃ t0 t1 : Nat,
        m'.lastEchoT0 = some t0 ∧
        m'.lastEchoT1 = some t1 ∧
        t0 ≤ t1 ∧
        t1 - t0 ≤ maxRtt :=
  @DaemonSpec.witness_receipt_temporal_monotonicity

-- v0.0.6 KeyRotation Signature Locks
example :
    ∀ (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord),
      (∀ p ∈ ledger.activeKeys, p.1 ≠ rec.did) →
      applyKeyRotation oracle ledger rec = (ledger, .rejectedUnknownDid) :=
  @DaemonSpec.key_rotation_unknown_did_never_registered

example :
    ∀ (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord)
      (currentPk pk1 : PubKey),
      lookupActiveKey ledger rec.did = some currentPk →
      rec.oldPubkey ≠ rec.newPubkey →
      observedRotationSigValid oracle ledger rec = true →
      (rec.did, rec.seq, pk1) ∈ ledger.seenRotations →
      pk1 ≠ rec.newPubkey →
      (applyKeyRotation oracle ledger rec).2 = .equivocationQuarantined ∧
      rec.did ∈ (applyKeyRotation oracle ledger rec).1.equivocators :=
  @DaemonSpec.key_rotation_equivocation_quarantines

example :
    ∀ (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord)
      (evicted : Nat),
      (applyKeyRotation oracle ledger rec).2 = .applied evicted →
      ∀ entry ∈ (applyKeyRotation oracle ledger rec).1.cacheEntries,
        entry.2 ≠ rec.oldPubkey ∧
        ∀ currentPk, lookupActiveKey ledger rec.did = some currentPk → entry.2 ≠ currentPk :=
  @DaemonSpec.key_rotation_evicts_retired_cache_entries

example :
    ∀ (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord)
      (evicted : Nat),
      (applyKeyRotation oracle ledger rec).2 = .applied evicted →
      let ledger' := (applyKeyRotation oracle ledger rec).1
      lookupLatestSeq ledger' rec.did = rec.seq ∧
      lookupLatestSeq ledger rec.did < lookupLatestSeq ledger' rec.did ∧
      (rec.did, rec.seq, rec.newPubkey) ∈ ledger'.seenRotations :=
  @DaemonSpec.key_rotation_monotonic_seq

-- v0.0.9 CrashRecovery Signature Locks
example :
    ∀ (st : DurableState) (entries : List JournalEntry),
      StateGe (recoverJournal st entries) st :=
  @DaemonSpec.crash_recovery_monotonic_security

example :
    ∀ (base : DurableState) (valid : List JournalEntry)
      (corrupt : List Nat) (trailing : List JournalFrame),
      recoverFrames base
        (valid.map JournalFrame.valid ++ [JournalFrame.tornTail corrupt] ++ trailing) =
        recoverJournal base valid :=
  @DaemonSpec.crash_recovery_torn_tail_idempotent

end SignatureLock

section AxiomAudit

open Lean in
#eval show MetaM Unit from do
  let allowed : List Name := [`propext, `Quot.sound]
  let targets : List Name := [
    -- v0.0.5 Soundness (10 locked theorems)
    `DaemonSpec.attenuation_monotonic,
    `DaemonSpec.revocation_irreversible,
    `DaemonSpec.quorum_co_presence_required,
    `DaemonSpec.equivocation_detectable,
    `DaemonSpec.byzantine_quorum_isolation,
    `DaemonSpec.causal_anchoring_required,
    `DaemonSpec.revocation_crdt_semilattice,
    `DaemonSpec.decision_soundness_and_fail_closed,
    `DaemonSpec.user_presence_attested,
    `DaemonSpec.root_rotation_soundness,
    -- v0.0.6 NonVacuity (6 locked theorems)
    `DaemonSpec.high_tier_permit_reachable_genesis_stepstar,
    `DaemonSpec.high_tier_permit_reachable_after_successor_reveal,
    `DaemonSpec.high_tier_permit_reachable_after_guardian_recovery,
    `DaemonSpec.byzantine_quorum_isolation_hypotheses_inhabited,
    `DaemonSpec.guard_minimal_homogeneous_guardians,
    `DaemonSpec.all_23_deny_reasons_minimally_witnessed,
    -- v0.0.6 EnvelopeSpec (5 locked theorems)
    `DaemonSpec.envelope_public_header_projection_equiv,
    `DaemonSpec.envelope_seal_open_roundtrip,
    `DaemonSpec.envelope_nonzero_pad_rejected,
    `DaemonSpec.envelope_epoch_aad_binding,
    `DaemonSpec.keyring_overlap_strictly_pre_rotation,
    -- v0.0.8 EnvelopeSpec Option A Ratchet & PQ Rekey (2 locked theorems)
    `DaemonSpec.ratchet_consumed_step_rejected,
    `DaemonSpec.ratchet_rekey_epoch_projection_invariant,
    -- v0.0.6 SessionAutomata (5 locked theorems)
    `DaemonSpec.auth_hydration_cache_non_interference_mismatch,
    `DaemonSpec.auth_hydration_cache_non_interference_deny,
    `DaemonSpec.auth_hydrated_cold_bisimulation,
    `DaemonSpec.witness_receipt_at_most_once,
    `DaemonSpec.witness_receipt_temporal_monotonicity,
    -- v0.0.6 KeyRotation (4 locked theorems)
    `DaemonSpec.key_rotation_unknown_did_never_registered,
    `DaemonSpec.key_rotation_equivocation_quarantines,
    `DaemonSpec.key_rotation_evicts_retired_cache_entries,
    `DaemonSpec.key_rotation_monotonic_seq,
    -- v0.0.9 CrashRecovery (2 locked theorems)
    `DaemonSpec.crash_recovery_monotonic_security,
    `DaemonSpec.crash_recovery_torn_tail_idempotent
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
  IO.println s!"AUDIT PASSED: all {targets.length} theorems exist with locked signatures and 0 Classical.choice."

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
#print axioms DaemonSpec.high_tier_permit_reachable_genesis_stepstar
#print axioms DaemonSpec.high_tier_permit_reachable_after_successor_reveal
#print axioms DaemonSpec.high_tier_permit_reachable_after_guardian_recovery
#print axioms DaemonSpec.byzantine_quorum_isolation_hypotheses_inhabited
#print axioms DaemonSpec.guard_minimal_homogeneous_guardians
#print axioms DaemonSpec.all_23_deny_reasons_minimally_witnessed
#print axioms DaemonSpec.envelope_public_header_projection_equiv
#print axioms DaemonSpec.envelope_seal_open_roundtrip
#print axioms DaemonSpec.envelope_nonzero_pad_rejected
#print axioms DaemonSpec.envelope_epoch_aad_binding
#print axioms DaemonSpec.keyring_overlap_strictly_pre_rotation
#print axioms DaemonSpec.ratchet_consumed_step_rejected
#print axioms DaemonSpec.ratchet_rekey_epoch_projection_invariant
#print axioms DaemonSpec.auth_hydration_cache_non_interference_mismatch
#print axioms DaemonSpec.auth_hydration_cache_non_interference_deny
#print axioms DaemonSpec.auth_hydrated_cold_bisimulation
#print axioms DaemonSpec.witness_receipt_at_most_once
#print axioms DaemonSpec.witness_receipt_temporal_monotonicity
#print axioms DaemonSpec.key_rotation_unknown_did_never_registered
#print axioms DaemonSpec.key_rotation_equivocation_quarantines
#print axioms DaemonSpec.key_rotation_evicts_retired_cache_entries
#print axioms DaemonSpec.key_rotation_monotonic_seq
#print axioms DaemonSpec.crash_recovery_monotonic_security
#print axioms DaemonSpec.crash_recovery_torn_tail_idempotent

end AxiomAudit
