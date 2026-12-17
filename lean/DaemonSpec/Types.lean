/-!
# DaemonSpec.Types — Frozen Phase 0 Cross-Language Domain Types

Canonical Lean 4 <-> JSON <-> Cedar <-> Rust contract types.
Zero Mathlib dependency (Init / Std only).
-/

namespace DaemonSpec

abbrev Did := Nat
abbrev Hash := Nat
abbrev Timestamp := Nat
abbrev DistanceCm := Nat
abbrev SeqNo := Nat
abbrev Action := Nat
abbrev ResourceMask := Nat

/-- A single capability entry pairing an action identifier with a resource bitmask. -/
structure ScopeEntry where
  action : Action
  resourceMask : ResourceMask
  deriving Repr, DecidableEq

/-- A finite capability scope. -/
abbrev Scope := List ScopeEntry

namespace Scope

/-- Entry `child` is attenuated by (covered by) entry `parent` iff actions match
and every resource bit in `child.resourceMask` is permitted by `parent.resourceMask`. -/
def entrySub (child parent : ScopeEntry) : Bool :=
  child.action == parent.action && ((child.resourceMask &&& parent.resourceMask) == child.resourceMask)

/-- Decidable capability attenuation relation: every entry in `child` is covered by
at least one entry in `parent`. -/
def sub (child parent : Scope) : Bool :=
  child.all fun c => parent.any fun p => entrySub c p

end Scope

/-- Security tier of an intent request. -/
inductive Tier where
  | Low
  | Medium
  | High
  deriving Repr, DecidableEq

/-- Canonical 23-variant DenyReason enum shared 1:1 with Rust `sim-core`,
`vectors/vector_schema.json`, and Cedar `PolicyReceipt`. -/
inductive DenyReason where
  | InvalidSignature
  | EmptyOrMalformedChain
  | CyclicChain
  | ChainDepthExceeded
  | ExpiredDelegation
  | NotYetValid
  | ScopeEscalation
  | RevokedCid
  | RevokedIssuer
  | RevokedWitness
  | EquivocatingActor
  | InsufficientWitnessQuorum
  | WitnessOutOfRange
  | WitnessStale
  | MissingCausalAnchor
  | MissingUserPresence
  | InvalidUserPresence
  | StaleUserPresence
  | PolicyForbid
  | RootEpochRollback
  | RootEquivocation
  | RecoveryPending
  | StaleRootManifest
  deriving Repr, DecidableEq

/-- Total authorization decision returned by `PolicyKernel.admit`. -/
inductive Decision where
  | Permit
  | Deny (reason : DenyReason)
  deriving Repr, DecidableEq

/-- Symbolic signature carrying signer identity, signed payload hash, and opaque tag. -/
structure Sig where
  signer : Did
  payloadHash : Hash
  tag : Nat
  deriving Repr, DecidableEq

/-- UCAN 1.0 attenuated capability delegation link.
Chains in `IntentRequest.chain` are ordered root-to-leaf (`[root, ..., leaf]`). -/
structure Delegation where
  cid : Hash
  issuer : Did
  audience : Did
  scope : Scope
  notBefore : Timestamp
  expiry : Timestamp
  parentCid : Option Hash
  sig : Sig
  deriving Repr, DecidableEq

/-- Physical co-presence proximity witness receipt. -/
structure WitnessReceipt where
  witness : Did
  subject : Did
  epochHash : Hash
  distanceCm : DistanceCm
  timestamp : Timestamp
  sig : Sig
  deriving Repr, DecidableEq

/-- Causal Merkle-DAG epoch header anchoring co-presence history. -/
structure EpochHeader where
  author : Did
  seq : SeqNo
  parents : List Hash
  witnessCountersigs : List WitnessReceipt
  timestamp : Timestamp
  rootHash : Hash
  sig : Sig
  deriving Repr, DecidableEq

/-- Cryptographic fault evidence of equivocation: two conflicting signed epoch headers
for the same `(actor, seq)` with distinct `rootHash` values. -/
structure FaultEvidence where
  actor : Did
  seq : SeqNo
  rootHash1 : Hash
  rootHash2 : Hash
  deriving Repr, DecidableEq

/-- Signed hardware/passkey user-presence attestation bound to an intent challenge. -/
structure UserPresenceAttestation where
  authenticator : Did
  subject : Did
  challengeHash : Hash
  attestedAt : Timestamp
  userVerified : Bool
  sig : Sig
  deriving Repr, DecidableEq

/-- Guardian class enforcing mixed `Human` + `Device` recovery quorums. -/
inductive GuardianClass where
  | Human
  | Device
  deriving Repr, DecidableEq

/-- Canonical JSON string encoding for `GuardianClass`. -/
def GuardianClass.toCanonicalString : GuardianClass → String
  | .Human => "Human"
  | .Device => "Device"

/-- Enrolled recovery guardian entry pairing a guardian DID with its class. -/
structure GuardianEntry where
  did : Did
  gclass : GuardianClass
  deriving Repr, DecidableEq

/-- Signed owner-root manifest pinning the active root key, mandatory non-zero
pre-committed successor commitment, explicit carry-forward device list, guardian set,
and checkpoint-based recovery delay / veto cooldown parameters. -/
structure RootManifest where
  epoch : Nat
  rootDid : Did
  manifestHash : Hash
  prevManifestHash : Option Hash
  successorCommitment : Hash
  guardians : List GuardianEntry
  guardianThreshold : Nat
  carriedDevices : List Did
  recoveryDelayEpochs : Nat
  vetoCooldownEpochs : Nat
  sig : Sig
  deriving Repr, DecidableEq

/-- Signed guardian approval binding a guardian DID to a target recovery manifest. -/
structure GuardianApproval where
  guardian : Did
  targetEpoch : Nat
  targetManifestHash : Hash
  sig : Sig
  deriving Repr, DecidableEq

/-- Owner-root rotation transition: either pre-committed `successorReveal` or
mixed-class checkpoint-delayed `guardianRecovery`. -/
inductive RootTransition where
  | successorReveal
      (prevEpoch : Nat)
      (newManifest : RootManifest)
      (revealedKey : Did)
      (prevRootSig : Sig)
  | guardianRecovery
      (prevEpoch : Nat)
      (newManifest : RootManifest)
      (approvals : List GuardianApproval)
      (initiatedAtEpoch : Nat)
      (completedAtEpoch : Nat)
      (vetoed : Bool)
  deriving Repr, DecidableEq

/-- Signed veto from the active owner-root cancelling a pending guardian recovery attempt. -/
structure RecoveryVeto where
  rootDid : Did
  epoch : Nat
  targetManifestHash : Hash
  vetoCheckpointEpoch : Nat
  sig : Sig
  deriving Repr, DecidableEq

/-- Cryptographic fault evidence of root manifest equivocation or a vetoed recovery event. -/
structure RootFaultEvidence where
  epoch : Nat
  manifestHash1 : Hash
  manifestHash2 : Hash
  rootDid : Did
  deriving Repr, DecidableEq

/-- Owner-root verification state projection mirroring the root fields on `NodeState`. -/
structure RootState where
  activeRootEpoch : Nat
  activeManifestHash : Hash
  activeSuccessorCommitment : Hash
  rootEquivocated : Bool
  recoveryPending : Bool
  recoveryStartEpoch : Nat
  recoveryDelayEpochs : Nat
  currentCheckpointEpoch : Nat
  lastVetoEpoch : Option Nat
  vetoCooldownEpochs : Nat
  knownRootManifests : List RootManifest
  deriving Repr, DecidableEq

/-- Incoming authorization intent request evaluated by `PolicyKernel.admit`. -/
structure IntentRequest where
  requestId : Nat
  invoker : Did
  tier : Tier
  requiredScope : Scope
  now : Timestamp
  chain : List Delegation
  witnesses : List WitnessReceipt
  causalAnchor : Option Hash
  intentChallengeHash : Hash
  presence : Option UserPresenceAttestation
  policyForbidFlag : Bool
  intentRootEpoch : Nat
  manifestEpoch : Nat
  deriving Repr, DecidableEq

/-- Local daemon node verification state (CRDT-merged during opportunistic gossip). -/
structure NodeState where
  localClock : Timestamp
  revokedCids : List Hash
  revokedDids : List Did
  trustedWitnesses : List Did
  trustedAuthenticators : List Did
  knownEpochs : List EpochHeader
  equivocators : List Did
  quorumK : Nat
  maxChainDepth : Nat
  radiusCm : DistanceCm
  maxWitnessAgeSec : Timestamp
  maxPresenceAgeSec : Nat
  activeRootEpoch : Nat
  activeManifestHash : Hash
  activeSuccessorCommitment : Hash
  rootEquivocated : Bool
  recoveryPending : Bool
  recoveryStartEpoch : Nat
  recoveryDelayEpochs : Nat
  currentCheckpointEpoch : Nat
  lastVetoEpoch : Option Nat
  vetoCooldownEpochs : Nat
  knownRootManifests : List RootManifest
  deriving Repr, DecidableEq

/-- Project the owner-root fields of a `NodeState` into a `RootState`. -/
def NodeState.rootState (st : NodeState) : RootState :=
  { activeRootEpoch := st.activeRootEpoch
    activeManifestHash := st.activeManifestHash
    activeSuccessorCommitment := st.activeSuccessorCommitment
    rootEquivocated := st.rootEquivocated
    recoveryPending := st.recoveryPending
    recoveryStartEpoch := st.recoveryStartEpoch
    recoveryDelayEpochs := st.recoveryDelayEpochs
    currentCheckpointEpoch := st.currentCheckpointEpoch
    lastVetoEpoch := st.lastVetoEpoch
    vetoCooldownEpochs := st.vetoCooldownEpochs
    knownRootManifests := st.knownRootManifests }

/-- Structured deterministic audit receipt emitted alongside every authorization decision. -/
structure PolicyReceipt where
  requestId : Nat
  decision : Decision
  evaluatedAt : Timestamp
  verifiedWitnessCount : Nat
  chainDepth : Nat
  causalAnchored : Bool
  deriving Repr, DecidableEq

/-- Canonical JSON string encoding for `Tier`. -/
def Tier.toCanonicalString : Tier → String
  | .Low => "Low"
  | .Medium => "Medium"
  | .High => "High"

/-- Canonical JSON string encoding for `DenyReason`. -/
def DenyReason.toCanonicalString : DenyReason → String
  | .InvalidSignature => "InvalidSignature"
  | .EmptyOrMalformedChain => "EmptyOrMalformedChain"
  | .CyclicChain => "CyclicChain"
  | .ChainDepthExceeded => "ChainDepthExceeded"
  | .ExpiredDelegation => "ExpiredDelegation"
  | .NotYetValid => "NotYetValid"
  | .ScopeEscalation => "ScopeEscalation"
  | .RevokedCid => "RevokedCid"
  | .RevokedIssuer => "RevokedIssuer"
  | .RevokedWitness => "RevokedWitness"
  | .EquivocatingActor => "EquivocatingActor"
  | .InsufficientWitnessQuorum => "InsufficientWitnessQuorum"
  | .WitnessOutOfRange => "WitnessOutOfRange"
  | .WitnessStale => "WitnessStale"
  | .MissingCausalAnchor => "MissingCausalAnchor"
  | .MissingUserPresence => "MissingUserPresence"
  | .InvalidUserPresence => "InvalidUserPresence"
  | .StaleUserPresence => "StaleUserPresence"
  | .PolicyForbid => "PolicyForbid"
  | .RootEpochRollback => "RootEpochRollback"
  | .RootEquivocation => "RootEquivocation"
  | .RecoveryPending => "RecoveryPending"
  | .StaleRootManifest => "StaleRootManifest"

end DaemonSpec
