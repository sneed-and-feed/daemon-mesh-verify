import DaemonSpec.Types
import DaemonSpec.DolevYao

/-!
# DaemonSpec.Capability — Attenuated Capability Chain Verification

Verifies UCAN 1.0 delegation chains ordered root-to-leaf (`[root, ..., leaf]`):
- Structural linkage (`parentCid`, `issuer == prev.audience`, `leaf.audience == invoker`)
- Cycle detection (no duplicate `cid`)
- Depth limit (`chain.length <= st.maxChainDepth`)
- Symbolic signature verification
- CID / Issuer revocation and equivocation checks
- Temporal validity (`notBefore <= now <= expiry`) and monotonic time attenuation
- Monotonic scope attenuation (`Scope.sub child.scope parent.scope`) and leaf coverage
-/

namespace DaemonSpec

/-- Returns `true` iff adjacent links in a root-to-leaf chain satisfy `parentCid` and
`issuer == parent.audience` linkage. -/
def chainLinksWellFormed : List Delegation → Bool
  | [] => false
  | [_] => true
  | parent :: child :: rest =>
      (child.parentCid == some parent.cid) &&
      (child.issuer == parent.audience) &&
      chainLinksWellFormed (child :: rest)

/-- Structural chain check: non-empty, root has `parentCid == none`, adjacent links
match `parentCid` and `issuer == parent.audience`, and leaf `audience == invoker`. -/
def chainWellFormed (chain : List Delegation) (invoker : Did) : Bool :=
  match chain with
  | [] => false
  | root :: _ =>
      root.parentCid.isNone &&
      chainLinksWellFormed chain &&
      match chain.getLast? with
      | some leaf => leaf.audience == invoker
      | none => false

/-- Returns `true` iff any delegation `cid` appears more than once in `chain`. -/
def hasDuplicateCids : List Delegation → Bool
  | [] => false
  | d :: rest => rest.any (fun r => r.cid == d.cid) || hasDuplicateCids rest

/-- Returns `true` iff every delegation in `chain` carries a valid signature from its `issuer`. -/
def chainSigsValid (oracle : VerifyOracle) (chain : List Delegation) : Bool :=
  chain.all fun d => (d.sig.signer == d.issuer) && verifySig oracle d.sig (delegationPayloadHash d)

/-- Returns `true` iff any delegation `cid` in `chain` is revoked in `st.revokedCids`. -/
def chainHasRevokedCid (st : NodeState) (chain : List Delegation) : Bool :=
  chain.any fun d => st.revokedCids.contains d.cid

/-- Returns `true` iff any delegation `issuer` in `chain` or `invoker` is revoked in `st.revokedDids`. -/
def chainHasRevokedIssuer (st : NodeState) (chain : List Delegation) (invoker : Did) : Bool :=
  st.revokedDids.contains invoker || chain.any fun d => st.revokedDids.contains d.issuer

/-- Returns `true` iff any delegation `issuer` in `chain` or `invoker` is a known equivocator. -/
def chainHasEquivocator (st : NodeState) (chain : List Delegation) (invoker : Did) : Bool :=
  st.equivocators.contains invoker || chain.any fun d => st.equivocators.contains d.issuer

/-- Monotonic `notBefore` check: adjacent links must satisfy `child.notBefore >= parent.notBefore`. -/
def chainNotBeforeMonotonic : List Delegation → Bool
  | [] => true
  | [_] => true
  | parent :: child :: rest =>
      (parent.notBefore <= child.notBefore) && chainNotBeforeMonotonic (child :: rest)

/-- Returns `true` iff `now >= d.notBefore` for every link and `notBefore` is monotonically non-decreasing. -/
def chainNotBeforeValid (chain : List Delegation) (now : Timestamp) : Bool :=
  chain.all (fun d => d.notBefore <= now) && chainNotBeforeMonotonic chain

/-- Monotonic `expiry` check: adjacent links must satisfy `child.expiry <= parent.expiry`. -/
def chainExpiryMonotonic : List Delegation → Bool
  | [] => true
  | [_] => true
  | parent :: child :: rest =>
      (child.expiry <= parent.expiry) && chainExpiryMonotonic (child :: rest)

/-- Returns `true` iff `now <= d.expiry` for every link and `expiry` is monotonically non-increasing. -/
def chainExpiryValid (chain : List Delegation) (now : Timestamp) : Bool :=
  chain.all (fun d => now <= d.expiry) && chainExpiryMonotonic chain

/-- Monotonic scope attenuation check along adjacent links. -/
def chainScopeAttenuated : List Delegation → Bool
  | [] => true
  | [_] => true
  | parent :: child :: rest =>
      Scope.sub child.scope parent.scope && chainScopeAttenuated (child :: rest)

/-- Returns `true` iff every delegation attenuates its parent's scope and the leaf covers `requiredScope`. -/
def chainScopeValid (chain : List Delegation) (requiredScope : Scope) : Bool :=
  chainScopeAttenuated chain &&
  match chain.getLast? with
  | some leaf => Scope.sub requiredScope leaf.scope
  | none => false

/-- Deterministic capability chain validator returning `none` if valid or `some DenyReason`
following canonical precedence order (rules 1–10). -/
def validateChain
    (oracle : VerifyOracle)
    (st : NodeState)
    (chain : List Delegation)
    (invoker : Did)
    (requiredScope : Scope)
    (now : Timestamp) : Option DenyReason :=
  if !chainWellFormed chain invoker then
    some .EmptyOrMalformedChain
  else if hasDuplicateCids chain then
    some .CyclicChain
  else if chain.length > st.maxChainDepth then
    some .ChainDepthExceeded
  else if !chainSigsValid oracle chain then
    some .InvalidSignature
  else if chainHasRevokedCid st chain then
    some .RevokedCid
  else if chainHasRevokedIssuer st chain invoker then
    some .RevokedIssuer
  else if chainHasEquivocator st chain invoker then
    some .EquivocatingActor
  else if !chainNotBeforeValid chain now then
    some .NotYetValid
  else if !chainExpiryValid chain now then
    some .ExpiredDelegation
  else if !chainScopeValid chain requiredScope then
    some .ScopeEscalation
  else
    none

/-- Boolean predicate wrapper: `true` iff `validateChain` returns `none`. -/
def validChain
    (oracle : VerifyOracle)
    (st : NodeState)
    (chain : List Delegation)
    (invoker : Did)
    (requiredScope : Scope)
    (now : Timestamp) : Bool :=
  (validateChain oracle st chain invoker requiredScope now).isNone

end DaemonSpec
