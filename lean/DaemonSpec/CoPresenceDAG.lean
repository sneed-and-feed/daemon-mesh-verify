import DaemonSpec.Types
import DaemonSpec.DolevYao

/-!
# DaemonSpec.CoPresenceDAG — Causal Co-Presence Merkle DAG & Witness Quorums

Defines:
- Witness receipt verification (signature, revocation, equivocation, range, freshness)
- Distinct qualified witness counting for `Tier.High` quorums
- Causal anchor resolution in `NodeState.knownEpochs`
- Causal anchoring validation for incoming `EpochHeader` checkpoints
- Deterministic equivocation detection emitting `FaultEvidence`
-/

namespace DaemonSpec

/-- Verify the cryptographic signature on a single `WitnessReceipt`. -/
def witnessSigValid (oracle : VerifyOracle) (w : WitnessReceipt) : Bool :=
  (w.sig.signer == w.witness) && verifySig oracle w.sig (witnessPayloadHash w)

/-- Returns `true` iff `w.timestamp <= now` and `now - w.timestamp <= st.maxWitnessAgeSec`. -/
def witnessFresh (st : NodeState) (now : Timestamp) (w : WitnessReceipt) : Bool :=
  w.timestamp <= now && (now - w.timestamp <= st.maxWitnessAgeSec)

/-- Returns `true` iff `w.distanceCm <= st.radiusCm`. -/
def witnessInRange (st : NodeState) (w : WitnessReceipt) : Bool :=
  w.distanceCm <= st.radiusCm

/-- Returns `true` iff `w` is a fully qualified witness receipt for `(subject, expectedEpochHash)`
from a trusted, non-revoked, non-equivocating peer distinct from `subject`. -/
def isQualifiedWitness
    (oracle : VerifyOracle)
    (st : NodeState)
    (subject : Did)
    (expectedEpochHash : Hash)
    (now : Timestamp)
    (w : WitnessReceipt) : Bool :=
  witnessSigValid oracle w &&
  st.trustedWitnesses.contains w.witness &&
  !st.revokedDids.contains w.witness &&
  !st.equivocators.contains w.witness &&
  (w.witness != subject) &&
  (w.subject == subject) &&
  (w.epochHash == expectedEpochHash) &&
  witnessInRange st w &&
  witnessFresh st now w

/-- Deduplicate a list of `Did`s while preserving first-seen order. -/
def dedupDids : List Did → List Did
  | [] => []
  | d :: rest =>
      let tail := dedupDids rest
      if tail.contains d then tail else d :: tail

/-- Extract the pairwise-distinct witness `Did`s from `witnesses` that qualify for
`(subject, expectedEpochHash)` at `now`. -/
def qualifiedWitnessDids
    (oracle : VerifyOracle)
    (st : NodeState)
    (subject : Did)
    (expectedEpochHash : Hash)
    (now : Timestamp)
    (witnesses : List WitnessReceipt) : List Did :=
  dedupDids <| (witnesses.filter (isQualifiedWitness oracle st subject expectedEpochHash now)).map (·.witness)

/-- Returns `true` iff `anchor` resolves to an epoch in `st.knownEpochs`. -/
def hasKnownEpoch (st : NodeState) (anchor : Hash) : Bool :=
  st.knownEpochs.any fun e => e.rootHash == anchor

/-- Returns `true` iff an `EpochHeader` carries a valid signature from `e.author`. -/
def epochSigValid (oracle : VerifyOracle) (e : EpochHeader) : Bool :=
  (e.sig.signer == e.author) && verifySig oracle e.sig (epochPayloadHash e)

/-- Causal anchoring check for accepting a new `EpochHeader` into `st.knownEpochs`:
- Valid epoch signature from `e.author`, who is neither revoked nor equivocating.
- If `e.seq > 0`:
  - `e.parents` is non-empty,
  - every parent hash resolves in `st.knownEpochs`,
  - at least one verified `WitnessReceipt` counter-signature from a trusted, non-revoked,
    non-equivocating peer `w ≠ e.author` bound to `(e.author, e.rootHash)` within range & freshness. -/
def validEpochCheckpoint (oracle : VerifyOracle) (st : NodeState) (e : EpochHeader) : Bool :=
  epochSigValid oracle e &&
  !st.revokedDids.contains e.author &&
  !st.equivocators.contains e.author &&
  if e.seq == 0 then
    true
  else
    !e.parents.isEmpty &&
    e.parents.all (hasKnownEpoch st) &&
    !(qualifiedWitnessDids oracle st e.author e.rootHash e.timestamp e.witnessCountersigs).isEmpty

/-- Detect equivocation against `st.knownEpochs`: if a valid signed epoch `e` conflicts with
an existing known epoch `existing` having the same `(author, seq)` and distinct `rootHash`,
return `some (FaultEvidence e.author e.seq existing.rootHash e.rootHash)`. -/
def detectEquivocation
    (oracle : VerifyOracle)
    (st : NodeState)
    (e : EpochHeader) : Option FaultEvidence :=
  if !epochSigValid oracle e then
    none
  else
    match st.knownEpochs.find? (fun existing =>
      existing.author == e.author &&
      existing.seq == e.seq &&
      existing.rootHash != e.rootHash) with
    | some existing =>
        some {
          actor := e.author
          seq := e.seq
          rootHash1 := existing.rootHash
          rootHash2 := e.rootHash
        }
    | none => none

end DaemonSpec
