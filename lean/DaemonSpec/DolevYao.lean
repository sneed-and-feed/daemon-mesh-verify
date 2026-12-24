import DaemonSpec.Types

/-!
# DaemonSpec.DolevYao — Explicit Symbolic Dolev-Yao Cryptography Model

Models symbolic signatures without vacuous boolean validity flags, plus shared constructive
(axiom-minimal) Nat/List/Option helpers used across the soundness suite.
-/

namespace DaemonSpec

/-- Inductive sum over all signable protocol artifacts. -/
inductive SignedPayload where
  | delegation (cid : Hash) (issuer audience : Did) (scope : Scope)
      (notBefore expiry : Timestamp) (parentCid : Option Hash)
  | witness (witness subject : Did) (epochHash : Hash)
      (distanceCm : DistanceCm) (timestamp : Timestamp)
  | epoch (author : Did) (seq : SeqNo) (parents : List Hash)
      (timestamp : Timestamp) (rootHash : Hash)
  | revocation (targetCid : Option Hash) (targetDid : Option Did)
      (issuer : Did) (timestamp : Timestamp)
  | userPresence (authenticator subject : Did) (challengeHash : Hash)
      (attestedAt : Timestamp) (userVerified : Bool)
  | rootManifest (epoch : Nat) (rootDid : Did) (manifestHash : Hash)
      (prevManifestHash : Option Hash) (successorCommitment : Hash)
      (guardians : List GuardianEntry) (guardianThreshold : Nat)
      (carriedDevices : List Did) (recoveryDelayEpochs vetoCooldownEpochs : Nat)
  | rootTransition (prevEpoch nextEpoch : Nat) (newRootDid : Did) (newManifestHash : Hash)
  | guardianApproval (guardian : Did) (targetEpoch : Nat) (targetManifestHash : Hash)
  | recoveryVeto (rootDid : Did) (epoch : Nat) (targetManifestHash : Hash)
      (vetoCheckpointEpoch : Nat)
  deriving Repr, DecidableEq

private def fnvOffsetBasis : UInt64 := 0xcbf29ce484222325
private def fnvPrime : UInt64 := 0x100000001b3

private def fnvLane0Seed : UInt64 := fnvOffsetBasis -- 0xcbf29ce484222325
private def fnvLane1Seed : UInt64 := 0x55c5e55dfb685f30 -- 0xcbf29ce484222325 ^^^ 0x9e3779b97f4a7c15
private def fnvLane2Seed : UInt64 := 0x74aadb8998c6c69c -- 0xcbf29ce484222325 ^^^ 0xbf58476d1ce4e5b9
private def fnvLane3Seed : UInt64 := 0x5f22d55f971332ce -- 0xcbf29ce484222325 ^^^ 0x94d049bb133111eb

/-- Pure 8-bit structural XOR (zero axioms, bit-identical to `Nat.xor` on bytes). -/
private def xorBits : Nat → Nat → Nat → Nat
  | 0, _, _ => 0
  | k + 1, a, b =>
      (if a % 2 == b % 2 then 0 else 1) + 2 * xorBits k (a / 2) (b / 2)

/-- Mix a `UInt64` byte-by-byte little-endian into a running 64-bit FNV-1a state.
Zero-axiom pure `Nat` arithmetic, bit-identical to byte-wise `UInt64` FNV-1a. -/
def fnvMixU64 (acc v : UInt64) : UInt64 :=
  [0, 8, 16, 24, 32, 40, 48, 56].foldl
    (fun h shift =>
      let n := h.toNat
      UInt64.ofNat ((n / 256) * 256 + xorBits 8 (n % 256) ((v.toNat >>> shift) % 256)) * fnvPrime)
    acc

def fnvMixNat (acc : UInt64) (n : Nat) : UInt64 :=
  fnvMixU64 acc (UInt64.ofNat n)

/-- Expand a 256-bit `Hash` into 4 big-endian 64-bit limbs `[limb0, limb1, limb2, limb3]`. -/
def hashToLimbs (h : Hash) : List UInt64 :=
  [ UInt64.ofNat ((h >>> 192) % 0x10000000000000000),
    UInt64.ofNat ((h >>> 128) % 0x10000000000000000),
    UInt64.ofNat ((h >>> 64) % 0x10000000000000000),
    UInt64.ofNat (h % 0x10000000000000000) ]

/-- Fold a word sequence through byte-wise little-endian 64-bit FNV-1a (`fnvMixU64`). -/
def fnvFold (seed : UInt64) (words : List UInt64) : UInt64 :=
  words.foldl fnvMixU64 seed

/-- Deterministic 256-bit symbolic hash from a canonical `UInt64` word sequence using
4 independent FNV-1a lanes packed big-endian into a 256-bit `Nat`.
Mirrored bit-for-bit in Rust `sim-core/src/dolev_yao.rs`. -/
def hash256FromWords (words : List UInt64) : Hash :=
  let w0 := fnvFold fnvLane0Seed words
  let w1 := fnvFold fnvLane1Seed words
  let w2 := fnvFold fnvLane2Seed words
  let w3 := fnvFold fnvLane3Seed words
  (w0.toNat <<< 192) + (w1.toNat <<< 128) + (w2.toNat <<< 64) + w3.toNat

def optionNatWords : Option Nat → List UInt64
  | none => [UInt64.ofNat 0]
  | some n => [UInt64.ofNat 1, UInt64.ofNat n]

def optionHashWords : Option Hash → List UInt64
  | none => [UInt64.ofNat 0]
  | some h => UInt64.ofNat 1 :: hashToLimbs h

def scopeWords (s : Scope) : List UInt64 :=
  UInt64.ofNat s.length :: s.flatMap (fun e => [UInt64.ofNat e.action, UInt64.ofNat e.resourceMask])

def natListWords (xs : List Nat) : List UInt64 :=
  UInt64.ofNat xs.length :: xs.map UInt64.ofNat

def hashListWords (hs : List Hash) : List UInt64 :=
  UInt64.ofNat hs.length :: hs.flatMap hashToLimbs

def guardianWords (gs : List GuardianEntry) : List UInt64 :=
  UInt64.ofNat gs.length ::
    gs.flatMap (fun g => [UInt64.ofNat g.did, UInt64.ofNat (match g.gclass with | .Human => 1 | .Device => 2)])

/-- Canonical `UInt64` word serialization for a `SignedPayload`.
Every `Hash` field expands via `hashToLimbs` into 4 big-endian 64-bit limbs. -/
def payloadWords : SignedPayload → List UInt64
  | .delegation cid issuer audience scope notBefore expiry parentCid =>
      [UInt64.ofNat 1]
      ++ hashToLimbs cid
      ++ [UInt64.ofNat issuer, UInt64.ofNat audience]
      ++ scopeWords scope
      ++ [UInt64.ofNat notBefore, UInt64.ofNat expiry]
      ++ optionHashWords parentCid
  | .witness witness subject epochHash distanceCm timestamp =>
      [UInt64.ofNat 2, UInt64.ofNat witness, UInt64.ofNat subject]
      ++ hashToLimbs epochHash
      ++ [UInt64.ofNat distanceCm, UInt64.ofNat timestamp]
  | .epoch author seq parents timestamp rootHash =>
      [UInt64.ofNat 3, UInt64.ofNat author, UInt64.ofNat seq]
      ++ hashListWords parents
      ++ [UInt64.ofNat timestamp]
      ++ hashToLimbs rootHash
  | .revocation targetCid targetDid issuer timestamp =>
      [UInt64.ofNat 4]
      ++ optionHashWords targetCid
      ++ optionNatWords targetDid
      ++ [UInt64.ofNat issuer, UInt64.ofNat timestamp]
  | .userPresence authenticator subject challengeHash attestedAt userVerified =>
      [UInt64.ofNat 5, UInt64.ofNat authenticator, UInt64.ofNat subject]
      ++ hashToLimbs challengeHash
      ++ [UInt64.ofNat attestedAt, UInt64.ofNat (if userVerified then 1 else 0)]
  | .rootManifest epoch rootDid manifestHash prevManifestHash successorCommitment
      guardians guardianThreshold carriedDevices recoveryDelayEpochs vetoCooldownEpochs =>
      [UInt64.ofNat 6, UInt64.ofNat epoch, UInt64.ofNat rootDid]
      ++ hashToLimbs manifestHash
      ++ optionHashWords prevManifestHash
      ++ hashToLimbs successorCommitment
      ++ guardianWords guardians
      ++ [UInt64.ofNat guardianThreshold]
      ++ natListWords carriedDevices
      ++ [UInt64.ofNat recoveryDelayEpochs, UInt64.ofNat vetoCooldownEpochs]
  | .rootTransition prevEpoch nextEpoch newRootDid newManifestHash =>
      [UInt64.ofNat 7, UInt64.ofNat prevEpoch, UInt64.ofNat nextEpoch, UInt64.ofNat newRootDid]
      ++ hashToLimbs newManifestHash
  | .guardianApproval guardian targetEpoch targetManifestHash =>
      [UInt64.ofNat 8, UInt64.ofNat guardian, UInt64.ofNat targetEpoch]
      ++ hashToLimbs targetManifestHash
  | .recoveryVeto rootDid epoch targetManifestHash vetoCheckpointEpoch =>
      [UInt64.ofNat 9, UInt64.ofNat rootDid, UInt64.ofNat epoch]
      ++ hashToLimbs targetManifestHash
      ++ [UInt64.ofNat vetoCheckpointEpoch]

/-- Deterministic domain-separated full 256-bit 4-lane FNV-1a hash of a `SignedPayload`.
Mirrored bit-for-bit in Rust `sim-core`. -/
def payloadHash (p : SignedPayload) : Hash :=
  hash256FromWords (payloadWords p)

def delegationPayloadHash (d : Delegation) : Hash :=
  payloadHash (.delegation d.cid d.issuer d.audience d.scope d.notBefore d.expiry d.parentCid)

def witnessPayloadHash (w : WitnessReceipt) : Hash :=
  payloadHash (.witness w.witness w.subject w.epochHash w.distanceCm w.timestamp)

def epochPayloadHash (e : EpochHeader) : Hash :=
  payloadHash (.epoch e.author e.seq e.parents e.timestamp e.rootHash)

def presencePayloadHash (a : UserPresenceAttestation) : Hash :=
  payloadHash (.userPresence a.authenticator a.subject a.challengeHash a.attestedAt a.userVerified)

def rootManifestPayloadHash (m : RootManifest) : Hash :=
  payloadHash (.rootManifest m.epoch m.rootDid m.manifestHash m.prevManifestHash
    m.successorCommitment m.guardians m.guardianThreshold m.carriedDevices
    m.recoveryDelayEpochs m.vetoCooldownEpochs)

def rootTransitionPayloadHash
    (prevEpoch nextEpoch : Nat) (newRootDid : Did) (newManifestHash : Hash) : Hash :=
  payloadHash (.rootTransition prevEpoch nextEpoch newRootDid newManifestHash)

def guardianApprovalPayloadHash (a : GuardianApproval) : Hash :=
  payloadHash (.guardianApproval a.guardian a.targetEpoch a.targetManifestHash)

def recoveryVetoPayloadHash (v : RecoveryVeto) : Hash :=
  payloadHash (.recoveryVeto v.rootDid v.epoch v.targetManifestHash v.vetoCheckpointEpoch)

/-- Symbolic default 256-bit successor commitment helper (mirrored in Rust `sim-core`).
Theorem 10 is parameterized over an abstract `commitFn : Did → Hash` and never relies
on FNV-1a collision resistance. -/
def successorCommitmentHash (successorDid : Did) : Hash :=
  let h := hash256FromWords [UInt64.ofNat 10, UInt64.ofNat successorDid]
  if h == 0 then 1 else h

/-- Executable symbolic signature verification oracle. -/
abbrev VerifyOracle := Did → Hash → Bool

/-- Verify that `sig` binds `expectedHash` and is accepted by `oracle` for `sig.signer`. -/
def verifySig (oracle : VerifyOracle) (sig : Sig) (expectedHash : Hash) : Bool :=
  sig.payloadHash == expectedHash && oracle sig.signer expectedHash

/-- Symbolic Dolev-Yao adversary model parameterized by Byzantine set `B` and append-only `honestLog`. -/
structure AdversaryModel where
  B : Did → Prop
  honestLog : List (Did × Hash)

/-- Dolev-Yao Unforgeability Invariant: honest signatures verified by `oracle` appear in `honestLog`. -/
def UnforgeabilityInvariant (model : AdversaryModel) (oracle : VerifyOracle) : Prop :=
  ∀ (d : Did) (h : Hash) (sig : Sig),
    ¬ model.B d → verifySig oracle sig h = true → sig.signer = d → (d, h) ∈ model.honestLog

/-- Inductive closure of `(sig, h)` message pairs an adversary controlling `model.B` can synthesize. -/
inductive CanSynthesize (model : AdversaryModel) : Sig → Hash → Prop where
  | byzantineSign (sig : Sig) (h : Hash) :
      model.B sig.signer → sig.payloadHash = h → CanSynthesize model sig h
  | replayHonest (sig : Sig) (h : Hash) :
      (sig.signer, h) ∈ model.honestLog → sig.payloadHash = h → CanSynthesize model sig h

/-- Inductive witness-bundle synthesis closure. -/
inductive CanSynthesizeWitnesses (model : AdversaryModel) : List WitnessReceipt → Prop where
  | nil : CanSynthesizeWitnesses model []
  | cons (w : WitnessReceipt) (ws : List WitnessReceipt) :
      CanSynthesize model w.sig (witnessPayloadHash w) →
      CanSynthesizeWitnesses model ws →
      CanSynthesizeWitnesses model (w :: ws)

/-- Inductive user-presence attestation synthesis closure. -/
inductive CanSynthesizePresence (model : AdversaryModel) : Option UserPresenceAttestation → Prop where
  | none : CanSynthesizePresence model none
  | some (a : UserPresenceAttestation) :
      CanSynthesize model a.sig (presencePayloadHash a) →
      CanSynthesizePresence model (some a)

/-- Oracle constructed from a finite list of valid `(signer, payloadHash)` pairs. -/
def listOracle (validSigs : List (Did × Hash)) : VerifyOracle :=
  fun d h => validSigs.any (fun p => p.1 == d && p.2 == h)

/-! ### Shared Constructive Proof Helpers (Zero Axioms) -/

theorem nat_beq_refl : ∀ n : Nat, (n == n) = true
  | 0 => rfl
  | n + 1 => nat_beq_refl n

/-- Constructive `LawfulBEq Nat` shadowing `Nat.instLawfulEqOrd` to avoid `Classical.choice`. -/
scoped instance (priority := high) natLawfulBEq : LawfulBEq Nat where
  eq_of_beq := Nat.eq_of_beq_eq_true
  rfl := nat_beq_refl _

theorem bool_and_eq_true : ∀ {a b : Bool}, (a && b) = true → a = true ∧ b = true | true, true, _ => ⟨rfl, rfl⟩
theorem bool_not_eq_true : ∀ {b : Bool}, (!b) = true → b = false | false, _ => rfl
theorem eq_true_of_not_neg : ∀ {b : Bool}, (!b) ≠ true → b = true | true, _ => rfl | false, h => absurd rfl h

theorem eq_of_bne_false {α : Type} [BEq α] [LawfulBEq α] {a b : α} (h : (a != b) = false) : a = b := by
  unfold bne at h; cases hb : (a == b) with | true => exact eq_of_beq hb | false => rw [hb] at h; cases h

theorem bne_eq_true_iff {α : Type} [BEq α] [LawfulBEq α] {a b : α} : (a != b) = true ↔ a ≠ b :=
  ⟨fun h heq => (by unfold bne at h; rw [heq, beq_self_eq_true] at h; cases h),
   fun hne => (by unfold bne; cases h : (a == b) with | false => rfl | true => exact absurd (eq_of_beq h) hne)⟩

theorem all_eq_true_iff {α : Type} {p : α → Bool} : ∀ {xs : List α}, xs.all p = true ↔ ∀ x ∈ xs, p x = true
  | [] => ⟨(fun _ _ h => nomatch h), fun _ => rfl⟩
  | x :: xs =>
    ⟨fun h y hy => by
      let ⟨hx, hr⟩ := bool_and_eq_true (a := p x) (b := xs.all p) h
      cases hy with | head => exact hx | tail _ hm => exact all_eq_true_iff.mp hr y hm,
     fun h => by
      change (p x && xs.all p) = true
      rw [h x (.head _), all_eq_true_iff.mpr fun y hy => h y (.tail _ hy)]; rfl⟩

theorem any_eq_true_iff {α : Type} {p : α → Bool} : ∀ {xs : List α}, xs.any p = true ↔ ∃ x ∈ xs, p x = true
  | [] => ⟨(fun h => nomatch h), (fun ⟨_, h, _⟩ => nomatch h)⟩
  | x :: xs =>
    ⟨fun h => by
      change (p x || xs.any p) = true at h
      cases hx : p x with
      | true => exact ⟨x, .head _, hx⟩
      | false => rw [hx] at h; let ⟨y, hy, hpy⟩ := any_eq_true_iff.mp h; exact ⟨y, .tail _ hy, hpy⟩,
     fun ⟨y, hy, hpy⟩ => by
      change (p x || xs.any p) = true
      cases hy with
      | head => rw [hpy]; rfl
      | tail _ hm => rw [any_eq_true_iff.mpr ⟨y, hm, hpy⟩]; cases p x <;> rfl⟩

theorem contains_eq_true_iff {α : Type} [BEq α] [LawfulBEq α] {xs : List α} {a : α} :
    xs.contains a = true ↔ a ∈ xs := by
  change xs.elem a = true ↔ a ∈ xs
  induction xs with
  | nil => exact ⟨(fun h => nomatch h), (fun h => nomatch h)⟩
  | cons x rest ih =>
      change (match a == x with | true => true | false => rest.elem a) = true ↔ _
      cases h : (a == x) with
      | true => exact ⟨fun _ => eq_of_beq h ▸ .head _, fun _ => rfl⟩
      | false => exact ⟨fun hr => .tail _ (ih.mp hr), fun hm => by
          cases hm with | head => rw [beq_self_eq_true] at h; cases h | tail _ hmr => exact ih.mpr hmr⟩

theorem not_mem_of_contains_false {α : Type} [BEq α] [LawfulBEq α] {xs : List α} {a : α}
    (h : xs.contains a = false) : a ∉ xs := fun hIn => by rw [contains_eq_true_iff.mpr hIn] at h; cases h

theorem mem_map_iff {α β : Type} {f : α → β} {b : β} : ∀ {xs : List α}, b ∈ xs.map f ↔ ∃ a ∈ xs, f a = b
  | [] => ⟨(fun h => nomatch h), (fun ⟨_, h, _⟩ => nomatch h)⟩
  | x :: xs =>
    ⟨fun h => by cases h with | head => exact ⟨x, .head _, rfl⟩ | tail _ hm =>
        let ⟨a, ha, hfa⟩ := mem_map_iff.mp hm; exact ⟨a, .tail _ ha, hfa⟩,
     fun ⟨a, ha, hfa⟩ => by cases ha with | head => exact hfa ▸ .head _ | tail _ hm => exact .tail _ (mem_map_iff.mpr ⟨a, hm, hfa⟩)⟩

theorem mem_filter_iff {α : Type} {p : α → Bool} {a : α} :
    ∀ {xs : List α}, a ∈ xs.filter p ↔ a ∈ xs ∧ p a = true
  | [] => ⟨(fun h => nomatch h), (fun ⟨h, _⟩ => nomatch h)⟩
  | x :: xs => by
      change a ∈ (match p x with | true => x :: xs.filter p | false => xs.filter p) ↔ _
      cases hx : p x with
      | true => exact ⟨fun h => by cases h with | head => exact ⟨.head _, hx⟩ | tail _ hm => let ⟨h1, h2⟩ := mem_filter_iff.mp hm; exact ⟨.tail _ h1, h2⟩,
                       fun ⟨h1, h2⟩ => by cases h1 with | head => exact .head _ | tail _ hm => exact .tail _ (mem_filter_iff.mpr ⟨hm, h2⟩)⟩
      | false => exact ⟨fun h => let ⟨h1, h2⟩ := mem_filter_iff.mp h; ⟨.tail _ h1, h2⟩,
                        fun ⟨h1, h2⟩ => by cases h1 with | head => rw [hx] at h2; cases h2 | tail _ hm => exact mem_filter_iff.mpr ⟨hm, h2⟩⟩

theorem find?_some_eq_true {α : Type} {p : α → Bool} :
    ∀ {xs : List α} {a : α}, xs.find? p = some a → p a = true
  | x :: xs, _, h => by
      change (match p x with | true => some x | false => xs.find? p) = some _ at h
      cases hx : p x <;> rw [hx] at h
      · exact find?_some_eq_true h
      · cases h; exact hx

theorem find?_eq_none_imp {α : Type} {p : α → Bool} :
    ∀ {xs : List α}, xs.find? p = none → ∀ x ∈ xs, p x = false
  | x :: xs, h, y, hy => by
      change (match p x with | true => some x | false => xs.find? p) = none at h
      cases hx : p x <;> rw [hx] at h
      · cases hy with | head => exact hx | tail _ hm => exact find?_eq_none_imp h y hm
      · cases h

theorem ite_true_eq {α : Type} {c : Prop} [d : Decidable c] (hc : c) (a b : α) : (if c then a else b) = a :=
  match d with | isTrue _ => rfl | isFalse h => absurd hc h

theorem ite_false_eq {α : Type} {c : Prop} [d : Decidable c] (hc : ¬ c) (a b : α) : (if c then a else b) = b :=
  match d with | isTrue h => absurd h hc | isFalse _ => rfl

theorem ite_some_eq_none {α : Type} {c : Prop} [d : Decidable c] {a : α} {b : Option α}
    (h : (if c then some a else b) = none) : ¬ c ∧ b = none :=
  match d with | isTrue _ => nomatch h | isFalse hc => ⟨hc, h⟩

theorem ite_some_isSome {α : Type} {c : Prop} [d : Decidable c] {a : α} {b : Option α}
    (hb : ∃ r, b = some r) : ∃ r, (if c then some a else b) = some r :=
  match d with | isTrue _ => ⟨a, rfl⟩ | isFalse _ => hb

end DaemonSpec
