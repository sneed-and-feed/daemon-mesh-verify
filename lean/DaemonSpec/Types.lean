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

/-- Canonical 19-variant DenyReason enum shared 1:1 with Rust `sim-core`,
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
  deriving Repr, DecidableEq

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

end DaemonSpec
