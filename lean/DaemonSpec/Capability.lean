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

/-! ### Capability Attenuation & Chain Validation Lemmas -/

theorem Scope.entrySub_refl (e : ScopeEntry) : Scope.entrySub e e = true := by
  simp [Scope.entrySub, Nat.and_self]

theorem Scope.entrySub_trans {a b c : ScopeEntry}
    (hab : Scope.entrySub a b = true)
    (hbc : Scope.entrySub b c = true) :
    Scope.entrySub a c = true := by
  simp only [Scope.entrySub, Bool.and_eq_true, beq_iff_eq] at hab hbc ⊢
  refine ⟨hab.1.trans hbc.1, ?_⟩
  calc
    a.resourceMask &&& c.resourceMask
        = (a.resourceMask &&& b.resourceMask) &&& c.resourceMask := by rw [hab.2]
    _ = a.resourceMask &&& (b.resourceMask &&& c.resourceMask) := Nat.and_assoc _ _ _
    _ = a.resourceMask &&& b.resourceMask := by rw [hbc.2]
    _ = a.resourceMask := hab.2

theorem Scope.sub_refl (s : Scope) : Scope.sub s s = true := by
  simp only [Scope.sub, List.all_eq_true, List.any_eq_true]
  intro e he
  exact ⟨e, he, Scope.entrySub_refl e⟩

theorem Scope.sub_trans {s1 s2 s3 : Scope}
    (h12 : Scope.sub s1 s2 = true)
    (h23 : Scope.sub s2 s3 = true) :
    Scope.sub s1 s3 = true := by
  simp only [Scope.sub, List.all_eq_true, List.any_eq_true] at h12 h23 ⊢
  intro e1 he1
  obtain ⟨e2, he2, h12e⟩ := h12 e1 he1
  obtain ⟨e3, he3, h23e⟩ := h23 e2 he2
  exact ⟨e3, he3, Scope.entrySub_trans h12e h23e⟩

theorem chainScopeAttenuated_mem :
    ∀ {root : Delegation} {rest : List Delegation},
      chainScopeAttenuated (root :: rest) = true →
      ∀ d ∈ root :: rest, Scope.sub d.scope root.scope = true
  | root, [], _, d, hd => by
      simp only [List.mem_singleton] at hd
      rw [hd]
      exact Scope.sub_refl root.scope
  | root, next :: tail, hAtt, d, hd => by
      simp only [chainScopeAttenuated, Bool.and_eq_true] at hAtt
      rcases List.mem_cons.mp hd with rfl | hTail
      · exact Scope.sub_refl _
      · exact Scope.sub_trans (chainScopeAttenuated_mem hAtt.2 d hTail) hAtt.1

theorem chainNotBeforeMonotonic_mem :
    ∀ {root : Delegation} {rest : List Delegation},
      chainNotBeforeMonotonic (root :: rest) = true →
      ∀ d ∈ root :: rest, d.notBefore ≥ root.notBefore
  | root, [], _, d, hd => by
      simp only [List.mem_singleton] at hd
      subst hd
      exact Nat.le_refl _
  | root, next :: tail, hMono, d, hd => by
      simp only [chainNotBeforeMonotonic, Bool.and_eq_true, decide_eq_true_eq] at hMono
      rcases List.mem_cons.mp hd with rfl | hTail
      · exact Nat.le_refl _
      · exact Nat.le_trans hMono.1 (chainNotBeforeMonotonic_mem hMono.2 d hTail)

theorem chainExpiryMonotonic_mem :
    ∀ {root : Delegation} {rest : List Delegation},
      chainExpiryMonotonic (root :: rest) = true →
      ∀ d ∈ root :: rest, d.expiry ≤ root.expiry
  | root, [], _, d, hd => by
      simp only [List.mem_singleton] at hd
      subst hd
      exact Nat.le_refl _
  | root, next :: tail, hMono, d, hd => by
      simp only [chainExpiryMonotonic, Bool.and_eq_true, decide_eq_true_eq] at hMono
      rcases List.mem_cons.mp hd with rfl | hTail
      · exact Nat.le_refl _
      · exact Nat.le_trans (chainExpiryMonotonic_mem hMono.2 d hTail) hMono.1

theorem validChain_iff_validateChain_none
    (oracle : VerifyOracle) (st : NodeState) (chain : List Delegation)
    (invoker : Did) (requiredScope : Scope) (now : Timestamp) :
    validChain oracle st chain invoker requiredScope now = true ↔
      validateChain oracle st chain invoker requiredScope now = none := by
  unfold validChain
  cases validateChain oracle st chain invoker requiredScope now <;> simp

theorem validateChain_none_monotonic
    {oracle : VerifyOracle} {st : NodeState} {chain : List Delegation}
    {invoker : Did} {requiredScope : Scope} {now : Timestamp}
    (h : validateChain oracle st chain invoker requiredScope now = none) :
    chainNotBeforeMonotonic chain = true ∧
    chainExpiryMonotonic chain = true ∧
    chainScopeAttenuated chain = true := by
  unfold validateChain at h
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  split at h <;> try contradiction
  rename_i _ _ _ _ _ _ _ hNb hExp hSc
  simp only [Bool.not_eq_true', Bool.not_eq_false] at hNb hExp hSc
  simp only [chainNotBeforeValid, chainExpiryValid, chainScopeValid, Bool.and_eq_true] at hNb hExp hSc
  exact ⟨hNb.2, hExp.2, hSc.1⟩

theorem validateChain_isSome_of_revokedCid
    {oracle : VerifyOracle} {st : NodeState} {chain : List Delegation}
    {invoker : Did} {requiredScope : Scope} {now : Timestamp}
    (hRev : chainHasRevokedCid st chain = true) :
    ∃ r, validateChain oracle st chain invoker requiredScope now = some r := by
  unfold validateChain
  split
  · exact ⟨_, rfl⟩
  · split
    · exact ⟨_, rfl⟩
    · split
      · exact ⟨_, rfl⟩
      · split
        · exact ⟨_, rfl⟩
        · exact ⟨_, rfl⟩

theorem validateChain_isSome_of_revokedIssuer
    {oracle : VerifyOracle} {st : NodeState} {chain : List Delegation}
    {invoker : Did} {requiredScope : Scope} {now : Timestamp}
    (hRev : chainHasRevokedIssuer st chain invoker = true) :
    ∃ r, validateChain oracle st chain invoker requiredScope now = some r := by
  unfold validateChain
  split
  · exact ⟨_, rfl⟩
  · split
    · exact ⟨_, rfl⟩
    · split
      · exact ⟨_, rfl⟩
      · split
        · exact ⟨_, rfl⟩
        · split
          · exact ⟨_, rfl⟩
          · exact ⟨_, rfl⟩

end DaemonSpec
