import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.Capability
import DaemonSpec.CoPresenceDAG
import DaemonSpec.PolicyKernel
import DaemonSpec.StateMachine

/-!
# DaemonSpec.Soundness — Phase 0 Skeleton (Zero `sorry`)

Target 8 core soundness theorems to be proved by `lean-prover` in Phase 1
and golfed by `lean-golfer` in Phase 2.

Allowed axiom footprint: subset of `{propext, Classical.choice, Quot.sound}`.
Forbidden: `sorry`, `admit`, `native_decide`, `unsafe`, `implemented_by`, custom `axiom`.

## Required Phase 1 Theorem Signatures

1. `attenuation_monotonic`:
   If `validChain oracle st chain invoker requiredScope now = true`, and `root` is
   the first element of `chain` and `d` is any element of `chain` (in particular the leaf),
   then `Scope.sub d.scope root.scope = true`, `d.notBefore >= root.notBefore`,
   and `d.expiry <= root.expiry`.

2. `revocation_irreversible`:
   If `(cid ∈ st.revokedCids ∧ ∃ d ∈ req.chain, d.cid = cid)` or
   `(issuer ∈ st.revokedDids ∧ (req.invoker = issuer ∨ ∃ d ∈ req.chain, d.issuer = issuer))`,
   and `StepStar oracle st st'`, then `∃ r, admit oracle st' req = Decision.Deny r`.

3. `quorum_co_presence_required`:
   If `req.tier = Tier.High` and `admit oracle st req = Decision.Permit`, then
   `st.quorumK >= 1` and there exists a list `ws : List Did` of length `>= st.quorumK`
   with `ws.Nodup` such that every `w ∈ ws` satisfies `w ∈ st.trustedWitnesses`,
   `w ∉ st.revokedDids`, `w ∉ st.equivocators`, and has a verified, in-range, fresh
   `WitnessReceipt` in `req.witnesses` bound to `(req.invoker, anchorHash)`.

4. `equivocation_detectable`:
   If `h1 ∈ st.knownEpochs`, `epochSigValid oracle h2 = true`,
   `h1.author = d`, `h2.author = d`, `h1.seq = seq`, `h2.seq = seq`, and
   `h1.rootHash ≠ h2.rootHash`, then `ingestEpochFn oracle st h2` emits
   `some ev` with `ev.actor = d ∧ ev.seq = seq ∧ ev.rootHash2 = h2.rootHash ∧ ev.rootHash1 ≠ h2.rootHash`
   and `d ∈ (ingestEpochFn oracle st h2).1.equivocators`.

5. `byzantine_quorum_isolation`:
   Under `model : AdversaryModel`, `UnforgeabilityInvariant model oracle`,
   `DecidablePred model.B`, and `(st.trustedWitnesses.filter (fun w => decide (model.B w))).length < st.quorumK`,
   if `req.tier = Tier.High`, `CanSynthesizeWitnesses model req.witnesses`, and no honest
   trusted witness `w` (`¬ model.B w`) has an entry `(w, witnessPayloadHash r) ∈ model.honestLog`
   for any fresh, in-range `r ∈ req.witnesses` bound to `req.invoker`, then
   `admit oracle st req ≠ Decision.Permit`.

6. `causal_anchoring_required`:
   If `validEpochCheckpoint oracle st e = true` and `e.seq > 0`, then
   `e.parents ≠ []`, every `p ∈ e.parents` satisfies `hasKnownEpoch st p = true`, and
   there exists `w ∈ e.witnessCountersigs` with `w.witness ≠ e.author`,
   `w.witness ∈ st.trustedWitnesses`, `w.witness ∉ st.revokedDids`,
   `w.witness ∉ st.equivocators`, and `witnessSigValid oracle w = true`.

7. `revocation_crdt_semilattice`:
   `mergeState` forms a join-semilattice on `(revokedCids, revokedDids, equivocators)`
   up to `SecuritySetsEq`:
   - Commutativity: `SecuritySetsEq (mergeState a b) (mergeState b a)`
   - Associativity: `SecuritySetsEq (mergeState (mergeState a b) c) (mergeState a (mergeState b c))`
   - Idempotence:   `SecuritySetsEq (mergeState a a) a`

8. `decision_soundness_and_fail_closed`:
   `admit` is total and fail-closed with exact canonical `DenyReason` codes:
   - Empty chain -> `admit oracle st req = Decision.Deny .EmptyOrMalformedChain`
   - Cyclic well-formed chain -> `Decision.Deny .CyclicChain`
   - Well-formed acyclic chain with `length > st.maxChainDepth` -> `Decision.Deny .ChainDepthExceeded`
   - `Tier.High` with valid chain, known causal anchor, and `st.quorumK = 0` ->
     `Decision.Deny .InsufficientWitnessQuorum`
   - Valid-structure/depth/acyclic chain with invalid signature -> `Decision.Deny .InvalidSignature`
-/

namespace DaemonSpec

/-- Phase 0 smoke sanity check confirming `PolicyKernel.admit` is total and fails closed
on an empty capability chain. Replaced/extended by full 8 theorems in Phase 1. -/
theorem empty_chain_fails_closed
    (oracle : VerifyOracle) (st : NodeState) (req : IntentRequest)
    (hEmpty : req.chain = []) :
    admit oracle st req = .Deny .EmptyOrMalformedChain := by
  simp [admit, validateChain, chainWellFormed, hEmpty]

end DaemonSpec
