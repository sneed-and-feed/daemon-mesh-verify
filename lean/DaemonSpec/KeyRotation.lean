import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.StateMachine

/-!
# DaemonSpec.KeyRotation — Device-Level Key Rotation Ledger & Equivocation Quarantine

Pure constructive specification of the device-level `(did, seq)` `KeyRotationLedger` and
`applyKeyRotation`, aligned 1:1 with `crates/mesh-iroh/src/rotation.rs`.
-/

namespace DaemonSpec

abbrev PubKey := Nat

structure KeyRotationRecord where
  did : Did
  seq : SeqNo
  oldPubkey : PubKey
  newPubkey : PubKey
  timestamp : Timestamp
  sigByRetiring : Option Sig
  sigByRoot : Option Sig
  deriving Repr, DecidableEq

private def keyRotationFnvOffset : UInt64 := 14695981039346656037

def keyRotationPayloadHash (rec : KeyRotationRecord) : Hash :=
  let h := fnvMixNat (fnvMixNat keyRotationFnvOffset 11) rec.did
  let h := fnvMixNat (fnvMixNat (fnvMixNat (fnvMixNat h rec.seq) rec.oldPubkey) rec.newPubkey) rec.timestamp
  h.toNat % 0x20000000000000

structure KeyRotationLedger where
  rootDid : Did
  activeKeys : List (Did × PubKey)
  latestSeq : List (Did × SeqNo)
  seenRotations : List (Did × SeqNo × PubKey)
  equivocators : List Did
  cacheEntries : List (Nat × PubKey)
  deriving Repr, DecidableEq

inductive RotationOutcome where
  | applied (evictedCount : Nat)
  | duplicate | staleSeq | equivocationQuarantined
  | rejectedUnknownDid | rejectedSameKey | rejectedInvalidSig
  deriving Repr, DecidableEq

def lookupActiveKey (ledger : KeyRotationLedger) (d : Did) : Option PubKey :=
  match ledger.activeKeys.find? (fun p => p.1 == d) with | some p => some p.2 | none => none

def lookupLatestSeq (ledger : KeyRotationLedger) (d : Did) : SeqNo :=
  match ledger.latestSeq.find? (fun p => p.1 == d) with | some p => p.2 | none => 0

def setAssoc (xs : List (Did × Nat)) (d : Did) (v : Nat) : List (Did × Nat) :=
  (d, v) :: xs.filter (fun p => p.1 != d)

def evictPubkeys (entries : List (Nat × PubKey)) (pk1 pk2 : PubKey) : List (Nat × PubKey) :=
  entries.filter (fun e => e.2 != pk1 && e.2 != pk2)

def retiringSigCryptoValid (oracle : VerifyOracle) (rec : KeyRotationRecord) : Bool :=
  match rec.sigByRetiring with
  | some s => (s.signer == rec.did) && verifySig oracle s (keyRotationPayloadHash rec)
  | none => false

def validRetiringSig (oracle : VerifyOracle) (currentPk : PubKey) (rec : KeyRotationRecord) : Bool :=
  (rec.oldPubkey == currentPk) && retiringSigCryptoValid oracle rec

def validRootRotationSig (oracle : VerifyOracle) (rootDid : Did) (rec : KeyRotationRecord) : Bool :=
  match rec.sigByRoot with
  | some s => (s.signer == rootDid) && verifySig oracle s (keyRotationPayloadHash rec)
  | none => false

def rotationSigValid (oracle : VerifyOracle) (ledger : KeyRotationLedger)
    (currentPk : PubKey) (rec : KeyRotationRecord) : Bool :=
  validRetiringSig oracle currentPk rec || validRootRotationSig oracle ledger.rootDid rec

def observedRotationSigValid (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord) : Bool :=
  retiringSigCryptoValid oracle rec || validRootRotationSig oracle ledger.rootDid rec

def applyKeyRotation (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord) :
    KeyRotationLedger × RotationOutcome :=
  match lookupActiveKey ledger rec.did with
  | none => (ledger, .rejectedUnknownDid)
  | some currentPk =>
      if rec.oldPubkey == rec.newPubkey then (ledger, .rejectedSameKey)
      else if ledger.seenRotations.any (fun e => e.1 == rec.did && e.2.1 == rec.seq && e.2.2 != rec.newPubkey) then
        if !observedRotationSigValid oracle ledger rec then (ledger, .rejectedInvalidSig)
        else ({ ledger with
                  equivocators := insertUnique rec.did ledger.equivocators
                  cacheEntries := evictPubkeys ledger.cacheEntries rec.oldPubkey currentPk }, .equivocationQuarantined)
      else if ledger.seenRotations.any (fun e => e.1 == rec.did && e.2.1 == rec.seq && e.2.2 == rec.newPubkey) then
        if !observedRotationSigValid oracle ledger rec then (ledger, .rejectedInvalidSig)
        else (ledger, .duplicate)
      else if !rotationSigValid oracle ledger currentPk rec then (ledger, .rejectedInvalidSig)
      else if rec.seq ≤ lookupLatestSeq ledger rec.did then (ledger, .staleSeq)
      else
        let keptCache := evictPubkeys ledger.cacheEntries rec.oldPubkey currentPk
        ({ ledger with
           activeKeys := setAssoc ledger.activeKeys rec.did rec.newPubkey
           latestSeq := setAssoc ledger.latestSeq rec.did rec.seq
           seenRotations := (rec.did, rec.seq, rec.newPubkey) :: ledger.seenRotations
           cacheEntries := keptCache }, .applied (ledger.cacheEntries.length - keptCache.length))

/-! ### Constructive Lemmas & Required Security Theorems (Zero Axioms) -/

private theorem find?_mem_of_some {α : Type} {f : α → Bool} :
    ∀ {xs : List α} {q : α}, xs.find? f = some q → q ∈ xs
  | x :: rest, q, h => by
      change (match f x with | true => some x | false => rest.find? f) = some q at h
      cases hfx : f x <;> rw [hfx] at h
      · exact .tail _ (find?_mem_of_some h)
      · cases h; exact .head _

private theorem lookupActiveKey_none_of_not_mem {ledger : KeyRotationLedger} {d : Did}
    (hNoEntry : ∀ p ∈ ledger.activeKeys, p.1 ≠ d) : lookupActiveKey ledger d = none := by
  unfold lookupActiveKey
  cases hFind : ledger.activeKeys.find? (fun p => p.1 == d) with
  | none => rfl
  | some p => exact absurd (eq_of_beq (find?_some_eq_true (p := fun (q : Did × PubKey) => q.1 == d) hFind)) (hNoEntry p (find?_mem_of_some hFind))

private theorem find?_setAssoc_self (xs : List (Did × Nat)) (d : Did) (v : Nat) :
    (setAssoc xs d v).find? (fun p => p.1 == d) = some (d, v) := by
  unfold setAssoc; change (match d == d with | true => some (d, v) | false => _) = some (d, v); rw [nat_beq_refl d]

private theorem applyKeyRotation_applied_elim
    {oracle : VerifyOracle} {ledger : KeyRotationLedger} {rec : KeyRotationRecord} {evicted : Nat}
    (hApp : (applyKeyRotation oracle ledger rec).2 = .applied evicted) :
    ∃ currentPk : PubKey,
      lookupActiveKey ledger rec.did = some currentPk ∧
      lookupLatestSeq ledger rec.did < rec.seq ∧
      (applyKeyRotation oracle ledger rec).1 =
        { ledger with
          activeKeys := setAssoc ledger.activeKeys rec.did rec.newPubkey
          latestSeq := setAssoc ledger.latestSeq rec.did rec.seq
          seenRotations := (rec.did, rec.seq, rec.newPubkey) :: ledger.seenRotations
          cacheEntries := evictPubkeys ledger.cacheEntries rec.oldPubkey currentPk } := by
  unfold applyKeyRotation at hApp ⊢
  cases hLook : lookupActiveKey ledger rec.did with
  | none => rw [hLook] at hApp; cases hApp
  | some currentPk =>
      rw [hLook] at hApp; dsimp only at hApp ⊢
      cases hSame : (rec.oldPubkey == rec.newPubkey) with
      | true => rw [hSame, ite_true_eq rfl] at hApp; cases hApp
      | false =>
          rw [hSame, ite_false_eq (fun h => nomatch h)] at hApp; rw [ite_false_eq (fun h => nomatch h)]
          cases hEqv : (ledger.seenRotations.any (fun e => e.1 == rec.did && e.2.1 == rec.seq && e.2.2 != rec.newPubkey)) with
          | true =>
              rw [hEqv, ite_true_eq rfl] at hApp
              cases hObs : (!observedRotationSigValid oracle ledger rec) with
              | true => rw [hObs, ite_true_eq rfl] at hApp; cases hApp
              | false => rw [hObs, ite_false_eq (fun h => nomatch h)] at hApp; cases hApp
          | false =>
              rw [hEqv, ite_false_eq (fun h => nomatch h)] at hApp; rw [ite_false_eq (fun h => nomatch h)]
              cases hDup : (ledger.seenRotations.any (fun e => e.1 == rec.did && e.2.1 == rec.seq && e.2.2 == rec.newPubkey)) with
              | true =>
                  rw [hDup, ite_true_eq rfl] at hApp
                  cases hObs : (!observedRotationSigValid oracle ledger rec) with
                  | true => rw [hObs, ite_true_eq rfl] at hApp; cases hApp
                  | false => rw [hObs, ite_false_eq (fun h => nomatch h)] at hApp; cases hApp
              | false =>
                  rw [hDup, ite_false_eq (fun h => nomatch h)] at hApp; rw [ite_false_eq (fun h => nomatch h)]
                  cases hSig : (!rotationSigValid oracle ledger currentPk rec) with
                  | true => rw [hSig, ite_true_eq rfl] at hApp; cases hApp
                  | false =>
                      rw [hSig, ite_false_eq (fun h => nomatch h)] at hApp; rw [ite_false_eq (fun h => nomatch h)]
                      by_cases hStale : rec.seq ≤ lookupLatestSeq ledger rec.did
                      · rw [ite_true_eq hStale] at hApp; cases hApp
                      · rw [ite_false_eq hStale]; exact ⟨currentPk, rfl, Nat.lt_of_not_le hStale, rfl⟩

/-- **Theorem 1 (`key_rotation_unknown_did_never_registered`)** — Unknown DIDs are never registered. -/
theorem key_rotation_unknown_did_never_registered
    (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord)
    (hUnk : ∀ p ∈ ledger.activeKeys, p.1 ≠ rec.did) :
    applyKeyRotation oracle ledger rec = (ledger, .rejectedUnknownDid) := by
  unfold applyKeyRotation; rw [lookupActiveKey_none_of_not_mem hUnk]

/-- **Theorem 2 (`key_rotation_equivocation_quarantines`)** — Validly signed conflicting `(did, seq)` rotations quarantine `did`. -/
theorem key_rotation_equivocation_quarantines
    (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord) (currentPk pk1 : PubKey)
    (hReg : lookupActiveKey ledger rec.did = some currentPk) (hDiffKey : rec.oldPubkey ≠ rec.newPubkey)
    (hSig : observedRotationSigValid oracle ledger rec = true)
    (hSeen : (rec.did, rec.seq, pk1) ∈ ledger.seenRotations) (hConflict : pk1 ≠ rec.newPubkey) :
    (applyKeyRotation oracle ledger rec).2 = .equivocationQuarantined ∧
    rec.did ∈ (applyKeyRotation oracle ledger rec).1.equivocators := by
  have hSameFalse : (rec.oldPubkey == rec.newPubkey) = false := by
    cases h : (rec.oldPubkey == rec.newPubkey) with | false => rfl | true => exact absurd (eq_of_beq h) hDiffKey
  have hAnyEqv : ledger.seenRotations.any (fun e => e.1 == rec.did && e.2.1 == rec.seq && e.2.2 != rec.newPubkey) = true := by
    refine any_eq_true_iff.mpr ⟨(rec.did, rec.seq, pk1), hSeen, ?_⟩
    rw [nat_beq_refl rec.did, nat_beq_refl rec.seq, bne_eq_true_iff.mpr hConflict]; rfl
  unfold applyKeyRotation; rw [hReg]; dsimp only
  rw [hSameFalse, ite_false_eq (fun h => nomatch h), hAnyEqv, ite_true_eq rfl, hSig]
  exact ⟨rfl, (mem_insertUnique rec.did ledger.equivocators rec.did).mpr (.inl rfl)⟩

/-- **Theorem 3 (`key_rotation_evicts_retired_cache_entries`)** — Applied rotations evict retired pubkey cache entries. -/
theorem key_rotation_evicts_retired_cache_entries
    (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord) (evicted : Nat)
    (hApp : (applyKeyRotation oracle ledger rec).2 = .applied evicted) :
    ∀ entry ∈ (applyKeyRotation oracle ledger rec).1.cacheEntries,
      entry.2 ≠ rec.oldPubkey ∧ ∀ currentPk, lookupActiveKey ledger rec.did = some currentPk → entry.2 ≠ currentPk := by
  let ⟨currentPk, hLook, _, hLedgerEq⟩ := applyKeyRotation_applied_elim hApp
  intro entry hMem; rw [hLedgerEq] at hMem
  let ⟨hNeOld, hNeCur⟩ := bool_and_eq_true (mem_filter_iff.mp hMem).2
  refine ⟨bne_eq_true_iff.mp hNeOld, fun pk hPk => ?_⟩
  rw [hLook] at hPk; injection hPk with hEq; exact hEq ▸ bne_eq_true_iff.mp hNeCur

/-- **Theorem 4 (`key_rotation_monotonic_seq`)** — Applied rotations strictly advance `latestSeq` and record in `seenRotations`. -/
theorem key_rotation_monotonic_seq
    (oracle : VerifyOracle) (ledger : KeyRotationLedger) (rec : KeyRotationRecord) (evicted : Nat)
    (hApp : (applyKeyRotation oracle ledger rec).2 = .applied evicted) :
    let ledger' := (applyKeyRotation oracle ledger rec).1
    lookupLatestSeq ledger' rec.did = rec.seq ∧
    lookupLatestSeq ledger rec.did < lookupLatestSeq ledger' rec.did ∧
    (rec.did, rec.seq, rec.newPubkey) ∈ ledger'.seenRotations := by
  let ⟨currentPk, _, hLt, hLedgerEq⟩ := applyKeyRotation_applied_elim hApp
  dsimp only; rw [hLedgerEq]
  have hNew : lookupLatestSeq
      { ledger with
        activeKeys := setAssoc ledger.activeKeys rec.did rec.newPubkey
        latestSeq := setAssoc ledger.latestSeq rec.did rec.seq
        seenRotations := (rec.did, rec.seq, rec.newPubkey) :: ledger.seenRotations
        cacheEntries := evictPubkeys ledger.cacheEntries rec.oldPubkey currentPk } rec.did = rec.seq := by
    unfold lookupLatestSeq; dsimp only; rw [find?_setAssoc_self]
  exact ⟨hNew, hNew.symm ▸ hLt, .head _⟩

end DaemonSpec
