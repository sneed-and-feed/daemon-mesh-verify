import DaemonSpec.Types
import DaemonSpec.DolevYao

/-!
# DaemonSpec.Capability — Attenuated Capability Chain Verification

Verifies UCAN 1.0 delegation chains ordered root-to-leaf (`[root, ..., leaf]`):
structural linkage, cycle/depth guards, signatures, revocations, equivocation,
temporal validity, and monotonic scope/time attenuation.
-/

namespace DaemonSpec

/-- Adjacent links in a root-to-leaf chain satisfy `parentCid` and `issuer == parent.audience`. -/
def chainLinksWellFormed : List Delegation → Bool
  | [] => false
  | [_] => true
  | parent :: child :: rest =>
      (child.parentCid == some parent.cid) &&
      (child.issuer == parent.audience) &&
      chainLinksWellFormed (child :: rest)

/-- Structural chain check: non-empty, root `parentCid.isNone`, adjacent links valid,
and leaf `audience == invoker`. -/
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

/-- Monotonic `notBefore`: adjacent links satisfy `parent.notBefore <= child.notBefore`. -/
def chainNotBeforeMonotonic : List Delegation → Bool
  | [] | [_] => true
  | parent :: child :: rest =>
      (parent.notBefore <= child.notBefore) && chainNotBeforeMonotonic (child :: rest)

/-- `now >= d.notBefore` for every link and monotonically non-decreasing `notBefore`. -/
def chainNotBeforeValid (chain : List Delegation) (now : Timestamp) : Bool :=
  chain.all (fun d => d.notBefore <= now) && chainNotBeforeMonotonic chain

/-- Monotonic `expiry`: adjacent links satisfy `child.expiry <= parent.expiry`. -/
def chainExpiryMonotonic : List Delegation → Bool
  | [] | [_] => true
  | parent :: child :: rest =>
      (child.expiry <= parent.expiry) && chainExpiryMonotonic (child :: rest)

/-- `now <= d.expiry` for every link and monotonically non-increasing `expiry`. -/
def chainExpiryValid (chain : List Delegation) (now : Timestamp) : Bool :=
  chain.all (fun d => now <= d.expiry) && chainExpiryMonotonic chain

/-- Monotonic scope attenuation along adjacent links. -/
def chainScopeAttenuated : List Delegation → Bool
  | [] | [_] => true
  | parent :: child :: rest =>
      Scope.sub child.scope parent.scope && chainScopeAttenuated (child :: rest)

/-- Every link attenuates its parent's scope and the leaf covers `requiredScope`. -/
def chainScopeValid (chain : List Delegation) (requiredScope : Scope) : Bool :=
  chainScopeAttenuated chain &&
  match chain.getLast? with
  | some leaf => Scope.sub requiredScope leaf.scope
  | none => false

/-- Deterministic capability chain validator returning `none` if valid or `some DenyReason`
following canonical precedence order (rules 1–10). -/
def validateChain
    (oracle : VerifyOracle) (st : NodeState) (chain : List Delegation)
    (invoker : Did) (requiredScope : Scope) (now : Timestamp) : Option DenyReason :=
  if !chainWellFormed chain invoker then some .EmptyOrMalformedChain
  else if hasDuplicateCids chain then some .CyclicChain
  else if chain.length > st.maxChainDepth then some .ChainDepthExceeded
  else if !chainSigsValid oracle chain then some .InvalidSignature
  else if chainHasRevokedCid st chain then some .RevokedCid
  else if chainHasRevokedIssuer st chain invoker then some .RevokedIssuer
  else if chainHasEquivocator st chain invoker then some .EquivocatingActor
  else if !chainNotBeforeValid chain now then some .NotYetValid
  else if !chainExpiryValid chain now then some .ExpiredDelegation
  else if !chainScopeValid chain requiredScope then some .ScopeEscalation
  else none

/-- Boolean predicate wrapper: `true` iff `validateChain` returns `none`. -/
def validChain
    (oracle : VerifyOracle) (st : NodeState) (chain : List Delegation)
    (invoker : Did) (requiredScope : Scope) (now : Timestamp) : Bool :=
  (validateChain oracle st chain invoker requiredScope now).isNone

/-! ### Capability Attenuation & Chain Validation Lemmas -/

theorem Scope.entrySub_refl (e : ScopeEntry) : Scope.entrySub e e = true := by
  simp only [Scope.entrySub, Bool.and_eq_true, beq_iff_eq, Nat.and_self, and_self]

theorem Scope.entrySub_trans {a b c : ScopeEntry}
    (hab : Scope.entrySub a b = true) (hbc : Scope.entrySub b c = true) :
    Scope.entrySub a c = true := by
  simp only [Scope.entrySub, Bool.and_eq_true, beq_iff_eq] at hab hbc ⊢
  refine ⟨hab.1.trans hbc.1, ?_⟩
  rw [← hab.2, Nat.and_assoc, hbc.2, hab.2]

theorem Scope.sub_refl (s : Scope) : Scope.sub s s = true :=
  all_eq_true_iff.mpr fun e he => any_eq_true_iff.mpr ⟨e, he, Scope.entrySub_refl e⟩

theorem Scope.sub_trans {s1 s2 s3 : Scope}
    (h12 : Scope.sub s1 s2 = true) (h23 : Scope.sub s2 s3 = true) :
    Scope.sub s1 s3 = true :=
  all_eq_true_iff.mpr fun e1 he1 =>
    let ⟨e2, he2, h12e⟩ := any_eq_true_iff.mp (all_eq_true_iff.mp h12 e1 he1)
    let ⟨e3, he3, h23e⟩ := any_eq_true_iff.mp (all_eq_true_iff.mp h23 e2 he2)
    any_eq_true_iff.mpr ⟨e3, he3, Scope.entrySub_trans h12e h23e⟩

/-- Generic adjacent-link preorder propagation from head `root` to every member of `root :: rest`. -/
private theorem chainAdj_mem {α : Type} {R : α → α → Prop}
    (hRefl : ∀ x, R x x) (hTrans : ∀ {a b c}, R a b → R b c → R a c)
    (chk : List α → Bool)
    (hStep : ∀ p c t, chk (p :: c :: t) = true → R c p ∧ chk (c :: t) = true) :
    ∀ {root : α} {rest : List α}, chk (root :: rest) = true → ∀ d ∈ root :: rest, R d root
  | _, [], _, _, .head _ => hRefl _
  | _, _ :: _, _, _, .head _ => hRefl _
  | _, _ :: _, hChk, d, .tail _ hTail =>
      let ⟨hAdj, hRest⟩ := hStep _ _ _ hChk
      hTrans (chainAdj_mem hRefl hTrans chk hStep hRest d hTail) hAdj

theorem chainScopeAttenuated_mem {root : Delegation} {rest : List Delegation}
    (hAtt : chainScopeAttenuated (root :: rest) = true) :
    ∀ d ∈ root :: rest, Scope.sub d.scope root.scope = true :=
  chainAdj_mem (R := fun a b => Scope.sub a.scope b.scope = true)
    (fun x => Scope.sub_refl x.scope) Scope.sub_trans chainScopeAttenuated
    (fun _ _ _ h => (Bool.and_eq_true _ _).mp (by exact h)) hAtt

theorem chainNotBeforeMonotonic_mem {root : Delegation} {rest : List Delegation}
    (hMono : chainNotBeforeMonotonic (root :: rest) = true) :
    ∀ d ∈ root :: rest, d.notBefore ≥ root.notBefore :=
  chainAdj_mem (R := fun a b => a.notBefore ≥ b.notBefore)
    (fun _ => Nat.le_refl _) (fun h1 h2 => Nat.le_trans h2 h1) chainNotBeforeMonotonic
    (fun _ _ _ h => let ⟨h1, h2⟩ := (Bool.and_eq_true _ _).mp (by exact h); ⟨of_decide_eq_true h1, h2⟩) hMono

theorem chainExpiryMonotonic_mem {root : Delegation} {rest : List Delegation}
    (hMono : chainExpiryMonotonic (root :: rest) = true) :
    ∀ d ∈ root :: rest, d.expiry ≤ root.expiry :=
  chainAdj_mem (R := fun a b => a.expiry ≤ b.expiry)
    (fun _ => Nat.le_refl _) Nat.le_trans chainExpiryMonotonic
    (fun _ _ _ h => let ⟨h1, h2⟩ := (Bool.and_eq_true _ _).mp (by exact h); ⟨of_decide_eq_true h1, h2⟩) hMono

theorem validChain_iff_validateChain_none
    (oracle : VerifyOracle) (st : NodeState) (chain : List Delegation)
    (invoker : Did) (requiredScope : Scope) (now : Timestamp) :
    validChain oracle st chain invoker requiredScope now = true ↔
      validateChain oracle st chain invoker requiredScope now = none := by
  unfold validChain
  cases validateChain oracle st chain invoker requiredScope now with
  | none => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | some _ => exact ⟨(fun h => nomatch h), (fun h => nomatch h)⟩

private theorem eq_true_of_not_neg {b : Bool} (h : ¬ (!b) = true) : b = true := by
  cases b with
  | false => exact absurd rfl h
  | true => rfl

theorem validateChain_none_monotonic
    {oracle : VerifyOracle} {st : NodeState} {chain : List Delegation}
    {invoker : Did} {requiredScope : Scope} {now : Timestamp}
    (h : validateChain oracle st chain invoker requiredScope now = none) :
    chainNotBeforeMonotonic chain = true ∧
    chainExpiryMonotonic chain = true ∧
    chainScopeAttenuated chain = true := by
  unfold validateChain at h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨_, h⟩ := ite_some_eq_none h
  let ⟨hNb, h⟩ := ite_some_eq_none h
  let ⟨hExp, h⟩ := ite_some_eq_none h
  let ⟨hSc, _⟩ := ite_some_eq_none h
  exact ⟨((Bool.and_eq_true _ _).mp (eq_true_of_not_neg hNb)).2,
         ((Bool.and_eq_true _ _).mp (eq_true_of_not_neg hExp)).2,
         ((Bool.and_eq_true _ _).mp (eq_true_of_not_neg hSc)).1⟩

theorem validateChain_isSome_of_revokedCid
    {oracle : VerifyOracle} {st : NodeState} {chain : List Delegation}
    {invoker : Did} {requiredScope : Scope} {now : Timestamp}
    (hRev : chainHasRevokedCid st chain = true) :
    ∃ r, validateChain oracle st chain invoker requiredScope now = some r := by
  unfold validateChain
  exact ite_some_isSome <| ite_some_isSome <| ite_some_isSome <| ite_some_isSome <|
    ⟨.RevokedCid, ite_true_eq hRev _ _⟩

theorem validateChain_isSome_of_revokedIssuer
    {oracle : VerifyOracle} {st : NodeState} {chain : List Delegation}
    {invoker : Did} {requiredScope : Scope} {now : Timestamp}
    (hRev : chainHasRevokedIssuer st chain invoker = true) :
    ∃ r, validateChain oracle st chain invoker requiredScope now = some r := by
  unfold validateChain
  exact ite_some_isSome <| ite_some_isSome <| ite_some_isSome <| ite_some_isSome <|
    ite_some_isSome ⟨.RevokedIssuer, ite_true_eq hRev _ _⟩

end DaemonSpec
