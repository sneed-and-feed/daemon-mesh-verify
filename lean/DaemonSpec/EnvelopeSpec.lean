import DaemonSpec.DolevYao

/-!
# DaemonSpec.EnvelopeSpec — Fixed-Size 256-Byte Blinded Gossip Envelope & Key Ring Spec

Pure constructive specification of the 256-byte authenticated encrypted gossip envelope
(`[version: 1 B][nonce: 24 B][padded_ciphertext: 215 B][mac_tag: 16 B]`) and bounded
pre-rotation overlap `GossipKeyRing`, aligned 1:1 with `crates/mesh-iroh/src/gossip.rs`.
-/

namespace DaemonSpec

def envelopeVersion : Nat := 1
def envelopeNonceBytes : Nat := 24
def envelopeCiphertextBytes : Nat := 215
def envelopeMaxPlaintextBytes : Nat := 214
def envelopeTagBytes : Nat := 16
def envelopeWireBytes : Nat := 256

structure PublicEnvelopeHeader where
  version : Nat
  nonce : List Nat
  wireLen : Nat
  ciphertextLen : Nat
  deriving Repr, DecidableEq

structure BlindedEnvelope where
  version : Nat
  nonce : List Nat
  ciphertext : List Nat
  tag : List Nat
  deriving Repr, DecidableEq

def BlindedEnvelope.wireLen (e : BlindedEnvelope) : Nat :=
  1 + e.nonce.length + e.ciphertext.length + e.tag.length

def BlindedEnvelope.publicHeader (e : BlindedEnvelope) : PublicEnvelopeHeader :=
  { version := e.version, nonce := e.nonce, wireLen := e.wireLen, ciphertextLen := e.ciphertext.length }

def xorBits : Nat → Nat → Nat → Nat
  | 0, _, _ => 0
  | k + 1, a, b => (if a % 2 == b % 2 then 0 else 1) + 2 * xorBits k (a / 2) (b / 2)

def xorBytes : List Nat → List Nat → List Nat
  | a :: as, b :: bs => xorBits 8 a b :: xorBytes as bs
  | _, _ => []

def natListEq : List Nat → List Nat → Bool
  | [], [] => true
  | a :: as, b :: bs => (a == b) && natListEq as bs
  | _, _ => false

def padPlaintext (p : List Nat) : Option (List Nat) :=
  if 1 ≤ p.length ∧ p.length ≤ envelopeMaxPlaintextBytes then
    some (p.length :: (p ++ List.replicate (envelopeMaxPlaintextBytes - p.length) 0))
  else none

def unpadPlaintext (block : List Nat) : Option (List Nat) :=
  if block.length != envelopeCiphertextBytes then none
  else match block with
    | [] => none
    | len :: rest =>
        if 1 ≤ len ∧ len ≤ envelopeMaxPlaintextBytes then
          if (rest.drop len).all (· == 0) then some (rest.take len) else none
        else none

abbrev StreamFn := Nat → Nat → List Nat → List Nat
abbrev MacFn := Nat → Nat → Nat → List Nat → List Nat → List Nat

def sealEnvelope (streamFn : StreamFn) (macFn : MacFn)
    (key sealedRootEpoch : Nat) (nonce plain : List Nat) : Option BlindedEnvelope :=
  if nonce.length != envelopeNonceBytes then none
  else match padPlaintext plain with
    | none => none
    | some padded =>
        let stream := streamFn key envelopeVersion nonce
        if stream.length != envelopeCiphertextBytes then none
        else
          let ciphertext := xorBytes padded stream
          let tag := macFn key sealedRootEpoch envelopeVersion nonce ciphertext
          if tag.length != envelopeTagBytes then none
          else some { version := envelopeVersion, nonce := nonce, ciphertext := ciphertext, tag := tag }

def openEnvelope (streamFn : StreamFn) (macFn : MacFn)
    (key expectedRootEpoch : Nat) (env : BlindedEnvelope) : Option (List Nat) :=
  if env.version != envelopeVersion || env.nonce.length != envelopeNonceBytes ||
     env.ciphertext.length != envelopeCiphertextBytes || env.tag.length != envelopeTagBytes then none
  else if !natListEq (macFn key expectedRootEpoch env.version env.nonce env.ciphertext) env.tag then none
  else
    let stream := streamFn key env.version env.nonce
    if stream.length != envelopeCiphertextBytes then none
    else unpadPlaintext (xorBytes env.ciphertext stream)

structure OverlapKeyEntry where
  rootEpoch : Nat
  key : Nat
  validUntilCheckpoint : Nat
  deriving Repr, DecidableEq

structure GossipKeyRing where
  activeEpoch : Nat
  activeKey : Nat
  overlapKeys : List OverlapKeyEntry
  deriving Repr, DecidableEq

def openWithOverlapKeys (streamFn : StreamFn) (macFn : MacFn)
    (activeEpoch currentCheckpoint : Nat) (env : BlindedEnvelope) :
    List OverlapKeyEntry → Option (List Nat × Nat × Bool)
  | [] => none
  | entry :: rest =>
      if entry.rootEpoch < activeEpoch ∧ currentCheckpoint ≤ entry.validUntilCheckpoint then
        match openEnvelope streamFn macFn entry.key entry.rootEpoch env with
        | some plain => some (plain, entry.rootEpoch, true)
        | none => openWithOverlapKeys streamFn macFn activeEpoch currentCheckpoint env rest
      else openWithOverlapKeys streamFn macFn activeEpoch currentCheckpoint env rest

def openWithKeyRing (streamFn : StreamFn) (macFn : MacFn)
    (ring : GossipKeyRing) (currentCheckpoint : Nat) (env : BlindedEnvelope) :
    Option (List Nat × Nat × Bool) :=
  match openEnvelope streamFn macFn ring.activeKey ring.activeEpoch env with
  | some plain => some (plain, ring.activeEpoch, false)
  | none => openWithOverlapKeys streamFn macFn ring.activeEpoch currentCheckpoint env ring.overlapKeys

def refStreamFn (key version : Nat) (nonce : List Nat) : List Nat :=
  let nonceMix := nonce.foldl (fun acc b => (acc * 31 + b + 17) % 65521) (key * 131 + version * 17 + 1)
  (List.range envelopeCiphertextBytes).map fun i => (nonceMix + i * 37 + key * 13 + version * 7) % 256

def refMacFn (key sealedRootEpoch version : Nat) (nonce ciphertext : List Nat) : List Nat :=
  let h0 := (key * 131 + sealedRootEpoch * 257 + version * 17 + 3) % 65521
  let h1 := nonce.foldl (fun acc b => (acc * 31 + b + 1) % 65521) h0
  let h2 := ciphertext.foldl (fun acc b => (acc * 37 + b + 5) % 65521) h1
  (List.range envelopeTagBytes).map fun i => (h2 + sealedRootEpoch * (i + 1) + key * (i + 3) + i * 29) % 256

/-! ### Constructive Lemmas & Required Security Theorems -/

private theorem natListEq_refl : ∀ xs : List Nat, natListEq xs xs = true
  | [] => rfl
  | x :: xs => by change ((x == x) && natListEq xs xs) = true; rw [nat_beq_refl x, natListEq_refl xs]; rfl

private theorem eq_of_natListEq_true : ∀ {xs ys : List Nat}, natListEq xs ys = true → xs = ys
  | [], [], _ => rfl
  | x :: xs, y :: ys, h => by
      let ⟨hxy, hr⟩ := bool_and_eq_true (a := x == y) (b := natListEq xs ys) h
      rw [eq_of_beq hxy, eq_of_natListEq_true hr]

private theorem natListEq_false_of_ne {xs ys : List Nat} (hne : xs ≠ ys) : natListEq xs ys = false := by
  cases h : natListEq xs ys with | false => rfl | true => exact absurd (eq_of_natListEq_true h) hne

private theorem bit_xor_cancel : ∀ {a b : Nat}, a < 2 → b < 2 →
    (if (if a == b then 0 else 1) == b then 0 else 1) = a
  | 0, 0, _, _ => rfl | 0, 1, _, _ => rfl | 1, 0, _, _ => rfl | 1, 1, _, _ => rfl

private theorem bit_add_two_mul_mod : ∀ {bit : Nat} (r : Nat), bit < 2 → (bit + 2 * r) % 2 = bit
  | 0, r, _ => by rw [Nat.zero_add, Nat.mul_mod_right]
  | 1, r, _ => by rw [Nat.add_comm, Nat.mul_add_mod]

private theorem bit_add_two_mul_div : ∀ {bit : Nat} (r : Nat), bit < 2 → (bit + 2 * r) / 2 = r
  | 0, r, _ => by rw [Nat.zero_add, Nat.mul_div_right r (by decide)]
  | 1, r, _ => by rw [Nat.add_comm, Nat.mul_add_div (by decide)]; rfl

private theorem mod_two_pow_succ (x k : Nat) : x % 2 + 2 * ((x / 2) % 2 ^ k) = x % 2 ^ (k + 1) := by
  have hLt : x % 2 + 2 * ((x / 2) % 2 ^ k) < 2 * 2 ^ k :=
    Nat.lt_of_lt_of_le (Nat.add_lt_add_right (Nat.mod_lt x (by decide)) _)
      (by rw [Nat.add_comm 2, ← Nat.mul_succ]; exact Nat.mul_le_mul_left 2 (Nat.mod_lt (x / 2) (Nat.two_pow_pos k)))
  have hDecomp : x = 2 * 2 ^ k * ((x / 2) / 2 ^ k) + (x % 2 + 2 * ((x / 2) % 2 ^ k)) :=
    calc x = 2 * (x / 2) + x % 2 := (Nat.div_add_mod x 2).symm
      _ = 2 * (2 ^ k * ((x / 2) / 2 ^ k) + (x / 2) % 2 ^ k) + x % 2 := by rw [Nat.div_add_mod (x / 2) (2 ^ k)]
      _ = 2 * 2 ^ k * ((x / 2) / 2 ^ k) + (x % 2 + 2 * ((x / 2) % 2 ^ k)) := by
            rw [Nat.mul_add, ← Nat.mul_assoc, Nat.add_assoc, Nat.add_comm (2 * ((x / 2) % 2 ^ k)) (x % 2)]
  rw [Nat.pow_succ, Nat.mul_comm (2 ^ k) 2]
  conv => rhs; rw [hDecomp]
  rw [Nat.mul_add_mod_self_left, Nat.mod_eq_of_lt hLt]

theorem xorBits_self_cancel : ∀ (k x y : Nat), xorBits k (xorBits k x y) y = x % 2 ^ k
  | 0, x, _ => (Nat.mod_one x).symm
  | k + 1, x, y => by
      change (if ((if x % 2 == y % 2 then 0 else 1) + 2 * xorBits k (x / 2) (y / 2)) % 2 == y % 2 then 0 else 1) +
        2 * xorBits k (((if x % 2 == y % 2 then 0 else 1) + 2 * xorBits k (x / 2) (y / 2)) / 2) (y / 2) = x % 2 ^ (k + 1)
      have hbit : (if x % 2 == y % 2 then 0 else 1) < 2 := by cases (x % 2 == y % 2) <;> decide
      rw [bit_add_two_mul_mod _ hbit, bit_add_two_mul_div _ hbit, xorBits_self_cancel k (x / 2) (y / 2),
        bit_xor_cancel (Nat.mod_lt x (by decide)) (Nat.mod_lt y (by decide)), mod_two_pow_succ x k]

theorem xorBits8_self_cancel (x y : Nat) (hx : x < 256) : xorBits 8 (xorBits 8 x y) y = x :=
  (xorBits_self_cancel 8 x y).trans (Nat.mod_eq_of_lt hx)

theorem xorBytes_length : ∀ (xs ys : List Nat), xs.length = ys.length → (xorBytes xs ys).length = xs.length
  | [], [], _ => rfl
  | _ :: xs, _ :: ys, h => congrArg Nat.succ (xorBytes_length xs ys (Nat.succ.inj h))

theorem xorBytes_self_cancel : ∀ (xs ys : List Nat),
    xs.length = ys.length → (∀ b ∈ xs, b < 256) → xorBytes (xorBytes xs ys) ys = xs
  | [], [], _, _ => rfl
  | x :: xs, y :: ys, hLen, hLt => by
      change xorBits 8 (xorBits 8 x y) y :: xorBytes (xorBytes xs ys) ys = x :: xs
      rw [xorBits8_self_cancel x y (hLt x (.head _)),
        xorBytes_self_cancel xs ys (Nat.succ.inj hLen) (fun b hb => hLt b (.tail _ hb))]

private theorem replicate_zero_all : ∀ n : Nat, (List.replicate n 0).all (· == 0) = true
  | 0 => rfl | n + 1 => by change ((0 == 0) && (List.replicate n 0).all (· == 0)) = true; rw [replicate_zero_all n]; rfl

private theorem mem_append_elim {α : Type} {x : α} : ∀ {xs ys : List α}, x ∈ xs ++ ys → x ∈ xs ∨ x ∈ ys
  | [], _, h => .inr h | _ :: _, _, .head _ => .inl (.head _)
  | _ :: _, _, .tail _ h => (mem_append_elim h).elim (fun hx => .inl (.tail _ hx)) .inr

private theorem eq_of_mem_replicate {α : Type} {a b : α} : ∀ {n : Nat}, b ∈ List.replicate n a → b = a
  | 0, h => nomatch h
  | _ + 1, h => by rw [List.replicate_succ] at h; cases h with | head => rfl | tail _ hr => exact eq_of_mem_replicate hr

private theorem drop_append_self {α : Type} : ∀ (xs ys : List α), (xs ++ ys).drop xs.length = ys
  | [], _ => rfl | _ :: xs, ys => drop_append_self xs ys

private theorem take_append_self {α : Type} : ∀ (xs ys : List α), (xs ++ ys).take xs.length = xs
  | [], _ => rfl | x :: xs, ys => congrArg (x :: ·) (take_append_self xs ys)

private theorem mem_of_getElem?_some {α : Type} : ∀ {xs : List α} {i : Nat} {a : α}, xs[i]? = some a → a ∈ xs
  | [], _, _, h => nomatch h | _ :: _, 0, _, h => by cases h; exact .head _
  | _ :: _, _ + 1, _, h => .tail _ (mem_of_getElem?_some h)

private theorem getElem?_drop_add {α : Type} : ∀ (xs : List α) (n k : Nat), (xs.drop n)[k]? = xs[n + k]?
  | [], 0, _ => rfl | [], _ + 1, _ => rfl | _ :: _, 0, _ => by rw [List.drop_zero, Nat.zero_add]
  | _ :: xs, n + 1, k => by rw [Nat.succ_add]; exact getElem?_drop_add xs n k

private theorem padded_length_eq {p : List Nat} (hpHi : p.length ≤ envelopeMaxPlaintextBytes) :
    (p.length :: (p ++ List.replicate (envelopeMaxPlaintextBytes - p.length) 0)).length = envelopeCiphertextBytes := by
  rw [List.length_cons, List.length_append, List.length_replicate, Nat.add_sub_cancel' hpHi]; rfl

private theorem sealEnvelope_of_valid
    (streamFn : StreamFn) (macFn : MacFn) (key epoch : Nat) (nonce p : List Nat)
    (hNonce : nonce.length = envelopeNonceBytes)
    (hStream : (streamFn key envelopeVersion nonce).length = envelopeCiphertextBytes)
    (hMac : ∀ ct, ct.length = envelopeCiphertextBytes → (macFn key epoch envelopeVersion nonce ct).length = envelopeTagBytes)
    (hpLo : 1 ≤ p.length) (hpHi : p.length ≤ envelopeMaxPlaintextBytes) :
    let ct := xorBytes (p.length :: (p ++ List.replicate (envelopeMaxPlaintextBytes - p.length) 0)) (streamFn key envelopeVersion nonce)
    let e : BlindedEnvelope := { version := envelopeVersion, nonce := nonce, ciphertext := ct, tag := macFn key epoch envelopeVersion nonce ct }
    sealEnvelope streamFn macFn key epoch nonce p = some e ∧ e.ciphertext.length = envelopeCiphertextBytes ∧ e.wireLen = envelopeWireBytes := by
  let padded := p.length :: (p ++ List.replicate (envelopeMaxPlaintextBytes - p.length) 0)
  let ct := xorBytes padded (streamFn key envelopeVersion nonce)
  let tag := macFn key epoch envelopeVersion nonce ct
  have hPadLen : padded.length = envelopeCiphertextBytes := padded_length_eq hpHi
  have hCtLen : ct.length = envelopeCiphertextBytes := (xorBytes_length padded _ (hPadLen.trans hStream.symm)).trans hPadLen
  have hTagLen : tag.length = envelopeTagBytes := hMac ct hCtLen
  have hSeal : sealEnvelope streamFn macFn key epoch nonce p =
      some { version := envelopeVersion, nonce := nonce, ciphertext := ct, tag := tag } := by
    unfold sealEnvelope padPlaintext
    rw [hNonce, ite_false_eq (fun h => nomatch h), ite_true_eq ⟨hpLo, hpHi⟩]; dsimp only
    rw [hStream, ite_false_eq (fun h => nomatch h)]
    change (if tag.length != envelopeTagBytes then none else _) = _; rw [hTagLen]; rfl
  refine ⟨hSeal, hCtLen, ?_⟩
  change 1 + nonce.length + ct.length + tag.length = envelopeWireBytes; rw [hNonce, hCtLen, hTagLen]; rfl

private theorem sealEnvelope_some_elim
    {streamFn : StreamFn} {macFn : MacFn} {key epoch : Nat} {nonce plain : List Nat} {env : BlindedEnvelope}
    (hSeal : sealEnvelope streamFn macFn key epoch nonce plain = some env) :
    nonce.length = envelopeNonceBytes ∧ 1 ≤ plain.length ∧ plain.length ≤ envelopeMaxPlaintextBytes ∧
    (streamFn key envelopeVersion nonce).length = envelopeCiphertextBytes ∧
    let ct := xorBytes (plain.length :: (plain ++ List.replicate (envelopeMaxPlaintextBytes - plain.length) 0)) (streamFn key envelopeVersion nonce)
    let tag := macFn key epoch envelopeVersion nonce ct
    tag.length = envelopeTagBytes ∧ env = { version := envelopeVersion, nonce := nonce, ciphertext := ct, tag := tag } := by
  unfold sealEnvelope at hSeal
  cases hN : (nonce.length != envelopeNonceBytes) with
  | true => rw [hN, ite_true_eq rfl] at hSeal; cases hSeal
  | false =>
      rw [hN, ite_false_eq (fun h => nomatch h)] at hSeal; unfold padPlaintext at hSeal
      by_cases hP : 1 ≤ plain.length ∧ plain.length ≤ envelopeMaxPlaintextBytes
      · rw [ite_true_eq hP] at hSeal; dsimp only at hSeal
        cases hS : ((streamFn key envelopeVersion nonce).length != envelopeCiphertextBytes) with
        | true => rw [hS, ite_true_eq rfl] at hSeal; cases hSeal
        | false =>
            rw [hS, ite_false_eq (fun h => nomatch h)] at hSeal
            let ct := xorBytes (plain.length :: (plain ++ List.replicate (envelopeMaxPlaintextBytes - plain.length) 0)) (streamFn key envelopeVersion nonce)
            let tag := macFn key epoch envelopeVersion nonce ct
            cases hT : (tag.length != envelopeTagBytes) with
            | true => change (if tag.length != envelopeTagBytes then none else _) = some env at hSeal; rw [hT, ite_true_eq rfl] at hSeal; cases hSeal
            | false =>
                change (if tag.length != envelopeTagBytes then none else some { version := envelopeVersion, nonce := nonce, ciphertext := ct, tag := tag }) = some env at hSeal
                rw [hT, ite_false_eq (fun h => nomatch h)] at hSeal; injection hSeal with hEq
                exact ⟨eq_of_bne_false hN, hP.1, hP.2, eq_of_bne_false hS, eq_of_bne_false hT, hEq.symm⟩
      · rw [ite_false_eq hP] at hSeal; cases hSeal

/-- **Theorem 1 (`envelope_public_header_projection_equiv`)** — 2-safety relational projection invariance. -/
theorem envelope_public_header_projection_equiv
    (streamFn : StreamFn) (macFn : MacFn) (key epoch : Nat) (nonce p1 p2 : List Nat)
    (hNonce : nonce.length = envelopeNonceBytes)
    (hStream : (streamFn key envelopeVersion nonce).length = envelopeCiphertextBytes)
    (hMac : ∀ ct, ct.length = envelopeCiphertextBytes → (macFn key epoch envelopeVersion nonce ct).length = envelopeTagBytes)
    (hp1Lo : 1 ≤ p1.length) (hp1Hi : p1.length ≤ envelopeMaxPlaintextBytes)
    (hp2Lo : 1 ≤ p2.length) (hp2Hi : p2.length ≤ envelopeMaxPlaintextBytes) :
    ∃ e1 e2 : BlindedEnvelope,
      sealEnvelope streamFn macFn key epoch nonce p1 = some e1 ∧
      sealEnvelope streamFn macFn key epoch nonce p2 = some e2 ∧
      e1.publicHeader = e2.publicHeader ∧ e1.publicHeader.version = envelopeVersion ∧
      e1.publicHeader.wireLen = envelopeWireBytes ∧ e1.publicHeader.ciphertextLen = envelopeCiphertextBytes := by
  let ⟨hS1, hC1, hW1⟩ := sealEnvelope_of_valid streamFn macFn key epoch nonce p1 hNonce hStream hMac hp1Lo hp1Hi
  let ⟨hS2, hC2, hW2⟩ := sealEnvelope_of_valid streamFn macFn key epoch nonce p2 hNonce hStream hMac hp2Lo hp2Hi
  refine ⟨_, _, hS1, hS2, ?_, rfl, hW1, hC1⟩
  unfold BlindedEnvelope.publicHeader; rw [hW1, hW2, hC1, hC2]

/-- **Theorem 2 (`envelope_seal_open_roundtrip`)** — Sound seal/open round-trip for valid byte plaintexts. -/
theorem envelope_seal_open_roundtrip
    (streamFn : StreamFn) (macFn : MacFn) (key epoch : Nat) (nonce plain : List Nat) (env : BlindedEnvelope)
    (hBytes : ∀ b ∈ plain, b < 256)
    (hSeal : sealEnvelope streamFn macFn key epoch nonce plain = some env) :
    openEnvelope streamFn macFn key epoch env = some plain := by
  let ⟨hNonceLen, hLo, hHi, hStreamLen, hTagLen, hEnvEq⟩ := sealEnvelope_some_elim hSeal
  subst hEnvEq
  let padded := plain.length :: (plain ++ List.replicate (envelopeMaxPlaintextBytes - plain.length) 0)
  let stream := streamFn key envelopeVersion nonce
  let ct := xorBytes padded stream
  have hPadLen : padded.length = envelopeCiphertextBytes := padded_length_eq hHi
  have hCtLen : ct.length = envelopeCiphertextBytes := (xorBytes_length padded stream (hPadLen.trans hStreamLen.symm)).trans hPadLen
  have hPadLt : ∀ b ∈ padded, b < 256 := fun b hb => by
    dsimp only [padded] at hb
    cases hb with
    | head => exact Nat.lt_of_le_of_lt hHi (by decide)
    | tail _ hIn => exact (mem_append_elim hIn).elim (hBytes b) (fun hR => eq_of_mem_replicate hR ▸ by decide)
  unfold openEnvelope
  change (if (envelopeVersion != envelopeVersion || nonce.length != envelopeNonceBytes ||
      ct.length != envelopeCiphertextBytes || (macFn key epoch envelopeVersion nonce ct).length != envelopeTagBytes)
    then none else _) = _
  rw [hNonceLen, hCtLen, hTagLen]; dsimp only
  rw [natListEq_refl, ite_false_eq (fun h => nomatch h)]
  change (if stream.length != envelopeCiphertextBytes then none else _) = _
  rw [hStreamLen, ite_false_eq (fun h => nomatch h), xorBytes_self_cancel padded stream (hPadLen.trans hStreamLen.symm) hPadLt]
  unfold unpadPlaintext
  rw [hPadLen, ite_false_eq (fun h => nomatch h)]; dsimp only [padded]
  rw [ite_true_eq ⟨hLo, hHi⟩, drop_append_self, replicate_zero_all, ite_true_eq rfl, take_append_self]

/-- **Theorem 3 (`envelope_nonzero_pad_rejected`)** — Canonical zero-padding enforcement. -/
theorem envelope_nonzero_pad_rejected (block : List Nat) (len i b : Nat)
    (hHead : block[0]? = some len) (hIdx : 1 + len ≤ i) (hAt : block[i]? = some b) (hNz : b ≠ 0) :
    unpadPlaintext block = none := by
  unfold unpadPlaintext
  cases (block.length != envelopeCiphertextBytes) with
  | true => rfl
  | false =>
      rw [ite_false_eq (fun h => nomatch h)]
      cases block with
      | nil => cases hHead
      | cons x rest =>
          dsimp only; injection hHead with hX; subst hX
          by_cases hBounds : 1 ≤ x ∧ x ≤ envelopeMaxPlaintextBytes
          · rw [ite_true_eq hBounds]
            have hEqI : (x + (i - (1 + x))) + 1 = i := by rw [Nat.add_comm _ 1, ← Nat.add_assoc, Nat.add_sub_cancel' hIdx]
            have hMemDrop : b ∈ rest.drop x := mem_of_getElem?_some (by rw [getElem?_drop_add]; rw [← hEqI] at hAt; exact hAt)
            have hAllFalse : (rest.drop x).all (· == 0) = false := by
              cases hAll : (rest.drop x).all (· == 0) with
              | false => rfl | true => exact absurd (eq_of_beq ((all_eq_true_iff.mp hAll) b hMemDrop)) hNz
            rw [hAllFalse]; rfl
          · rw [ite_false_eq hBounds]

/-- **Theorem 4 (`envelope_epoch_aad_binding`)** — Root-epoch AAD binding under MAC epoch-injectivity. -/
theorem envelope_epoch_aad_binding (streamFn : StreamFn) (macFn : MacFn)
    (key e1 e2 : Nat) (nonce plain : List Nat) (env : BlindedEnvelope)
    (hMacEpochInj : ∀ ep1 ep2 ct, ep1 ≠ ep2 → macFn key ep1 envelopeVersion nonce ct ≠ macFn key ep2 envelopeVersion nonce ct)
    (hSeal : sealEnvelope streamFn macFn key e1 nonce plain = some env) (hNe : e2 ≠ e1) :
    openEnvelope streamFn macFn key e2 env = none := by
  let ⟨_, _, _, _, _, hEnvEq⟩ := sealEnvelope_some_elim hSeal
  subst hEnvEq; unfold openEnvelope
  cases ((envelopeVersion != envelopeVersion) || (nonce.length != envelopeNonceBytes) ||
      ((xorBytes _ _).length != envelopeCiphertextBytes) || ((macFn key e1 envelopeVersion nonce _).length != envelopeTagBytes)) with
  | true => rfl
  | false => rw [ite_false_eq (fun h => nomatch h), natListEq_false_of_ne (hMacEpochInj e2 e1 _ hNe)]; rfl

private theorem openWithOverlapKeys_sound (streamFn : StreamFn) (macFn : MacFn)
    (activeEpoch currentCheckpoint : Nat) (env : BlindedEnvelope) (plain : List Nat) (matchedEpoch : Nat) :
    ∀ entries : List OverlapKeyEntry,
      openWithOverlapKeys streamFn macFn activeEpoch currentCheckpoint env entries = some (plain, matchedEpoch, true) →
      matchedEpoch < activeEpoch ∧ ∃ entry ∈ entries, entry.rootEpoch = matchedEpoch ∧ currentCheckpoint ≤ entry.validUntilCheckpoint
  | [], h => nomatch h
  | entry :: rest, h => by
      unfold openWithOverlapKeys at h
      by_cases hCond : entry.rootEpoch < activeEpoch ∧ currentCheckpoint ≤ entry.validUntilCheckpoint
      · rw [ite_true_eq hCond] at h
        cases hOpen : openEnvelope streamFn macFn entry.key entry.rootEpoch env with
        | some _ => rw [hOpen] at h; cases h; exact ⟨hCond.1, entry, .head _, rfl, hCond.2⟩
        | none =>
            rw [hOpen] at h
            let ⟨hLt, e, hMem, hEp, hCk⟩ := openWithOverlapKeys_sound streamFn macFn activeEpoch currentCheckpoint env plain matchedEpoch rest h
            exact ⟨hLt, e, .tail _ hMem, hEp, hCk⟩
      · rw [ite_false_eq hCond] at h
        let ⟨hLt, e, hMem, hEp, hCk⟩ := openWithOverlapKeys_sound streamFn macFn activeEpoch currentCheckpoint env plain matchedEpoch rest h
        exact ⟨hLt, e, .tail _ hMem, hEp, hCk⟩

/-- **Theorem 5 (`keyring_overlap_strictly_pre_rotation`)** — Overlap key confinement. -/
theorem keyring_overlap_strictly_pre_rotation (streamFn : StreamFn) (macFn : MacFn)
    (ring : GossipKeyRing) (currentCheckpoint : Nat) (env : BlindedEnvelope) (plain : List Nat) (matchedEpoch : Nat)
    (hOpen : openWithKeyRing streamFn macFn ring currentCheckpoint env = some (plain, matchedEpoch, true)) :
    matchedEpoch < ring.activeEpoch ∧
    ∃ entry ∈ ring.overlapKeys, entry.rootEpoch = matchedEpoch ∧ currentCheckpoint ≤ entry.validUntilCheckpoint := by
  unfold openWithKeyRing at hOpen
  cases hAct : openEnvelope streamFn macFn ring.activeKey ring.activeEpoch env with
  | some _ => rw [hAct] at hOpen; cases hOpen
  | none => rw [hAct] at hOpen; exact openWithOverlapKeys_sound streamFn macFn ring.activeEpoch currentCheckpoint env plain matchedEpoch ring.overlapKeys hOpen

end DaemonSpec
