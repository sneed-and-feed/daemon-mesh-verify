import DaemonSpec.Types

/-!
# DaemonSpec.DolevYao — Explicit Symbolic Dolev-Yao Cryptography Model

Models symbolic signatures without vacuous boolean validity flags:
- `SignedPayload`: inductive sum over all signable protocol artifacts.
- `payloadHash`: deterministic 53-bit-safe FNV-1a domain-separated hash mirrored 1:1 in Rust `sim-core`.
- `VerifyOracle` / `verifySig`: executable verifier used by `PolicyKernel` and `ExportVectors`.
- `AdversaryModel`: Byzantine set `B : Did → Prop` and append-only `honestLog : List (Did × Hash)`.
- `UnforgeabilityInvariant`: honest signatures verified by `oracle` must appear in `honestLog`.
- `CanSynthesize` / `CanSynthesizeWitnesses`: inductive closure of messages an adversary can emit.
-/

namespace DaemonSpec

/-- Inductive sum over all signable protocol artifacts. -/
inductive SignedPayload where
  | delegation
      (cid : Hash)
      (issuer : Did)
      (audience : Did)
      (scope : Scope)
      (notBefore : Timestamp)
      (expiry : Timestamp)
      (parentCid : Option Hash)
  | witness
      (witness : Did)
      (subject : Did)
      (epochHash : Hash)
      (distanceCm : DistanceCm)
      (timestamp : Timestamp)
  | epoch
      (author : Did)
      (seq : SeqNo)
      (parents : List Hash)
      (timestamp : Timestamp)
      (rootHash : Hash)
  | revocation
      (targetCid : Option Hash)
      (targetDid : Option Did)
      (issuer : Did)
      (timestamp : Timestamp)
  deriving Repr, DecidableEq

/-- 64-bit FNV-1a offset basis. -/
private def fnvOffsetBasis : UInt64 := 14695981039346656037

/-- 64-bit FNV-1a prime. -/
private def fnvPrime : UInt64 := 1099511628211

/-- 53-bit mask so exported JSON hashes are exact across every IEEE-754 and 64-bit parser. -/
private def hashMask53 : UInt64 := 0x001FFFFFFFFFFFFF

/-- Mix a `Nat` (truncated to `UInt64`) into a running FNV-1a state, byte-by-byte little-endian. -/
def fnvMixU64 (acc : UInt64) (v : UInt64) : UInt64 :=
  let step (h : UInt64) (shift : UInt64) : UInt64 :=
    ((h ^^^ ((v >>> shift) &&& 0xFF)) * fnvPrime)
  let h0 := step acc 0
  let h1 := step h0 8
  let h2 := step h1 16
  let h3 := step h2 24
  let h4 := step h3 32
  let h5 := step h4 40
  let h6 := step h5 48
  step h6 56

def fnvMixNat (acc : UInt64) (n : Nat) : UInt64 :=
  fnvMixU64 acc (UInt64.ofNat n)

def fnvMixOptionNat (acc : UInt64) : Option Nat → UInt64
  | none => fnvMixNat acc 0
  | some n => fnvMixNat (fnvMixNat acc 1) n

def fnvMixScope (acc : UInt64) (s : Scope) : UInt64 :=
  let h := fnvMixNat acc s.length
  s.foldl (fun st entry => fnvMixNat (fnvMixNat st entry.action) entry.resourceMask) h

def fnvMixNatList (acc : UInt64) (xs : List Nat) : UInt64 :=
  let h := fnvMixNat acc xs.length
  xs.foldl fnvMixNat h

/-- Deterministic domain-separated symbolic hash of a `SignedPayload`.
Mirrored bit-for-bit in Rust `sim-core`. -/
def payloadHash (p : SignedPayload) : Hash :=
  let raw : UInt64 :=
    match p with
    | .delegation cid issuer audience scope notBefore expiry parentCid =>
        let h := fnvMixNat fnvOffsetBasis 1
        let h := fnvMixNat h cid
        let h := fnvMixNat h issuer
        let h := fnvMixNat h audience
        let h := fnvMixScope h scope
        let h := fnvMixNat h notBefore
        let h := fnvMixNat h expiry
        fnvMixOptionNat h parentCid
    | .witness witness subject epochHash distanceCm timestamp =>
        let h := fnvMixNat fnvOffsetBasis 2
        let h := fnvMixNat h witness
        let h := fnvMixNat h subject
        let h := fnvMixNat h epochHash
        let h := fnvMixNat h distanceCm
        fnvMixNat h timestamp
    | .epoch author seq parents timestamp rootHash =>
        let h := fnvMixNat fnvOffsetBasis 3
        let h := fnvMixNat h author
        let h := fnvMixNat h seq
        let h := fnvMixNatList h parents
        let h := fnvMixNat h timestamp
        fnvMixNat h rootHash
    | .revocation targetCid targetDid issuer timestamp =>
        let h := fnvMixNat fnvOffsetBasis 4
        let h := fnvMixOptionNat h targetCid
        let h := fnvMixOptionNat h targetDid
        let h := fnvMixNat h issuer
        fnvMixNat h timestamp
  (raw &&& hashMask53).toNat

def delegationPayloadHash (d : Delegation) : Hash :=
  payloadHash (.delegation d.cid d.issuer d.audience d.scope d.notBefore d.expiry d.parentCid)

def witnessPayloadHash (w : WitnessReceipt) : Hash :=
  payloadHash (.witness w.witness w.subject w.epochHash w.distanceCm w.timestamp)

def epochPayloadHash (e : EpochHeader) : Hash :=
  payloadHash (.epoch e.author e.seq e.parents e.timestamp e.rootHash)

/-- Executable symbolic signature verification oracle. -/
abbrev VerifyOracle := Did → Hash → Bool

/-- Verify that `sig` binds `expectedHash` and is accepted by `oracle` for `sig.signer`. -/
def verifySig (oracle : VerifyOracle) (sig : Sig) (expectedHash : Hash) : Bool :=
  sig.payloadHash == expectedHash && oracle sig.signer expectedHash

/-- Symbolic Dolev-Yao adversary model parameterized by a Byzantine principal predicate `B`
and an append-only log `honestLog` of `(signer, payloadHash)` pairs signed by honest principals. -/
structure AdversaryModel where
  B : Did → Prop
  honestLog : List (Did × Hash)

/-- Dolev-Yao Unforgeability Invariant:
If principal `d` is honest (`d ∉ model.B`), any signature verified by `oracle` for `(d, h)`
must correspond to an entry `(d, h)` genuinely recorded in `model.honestLog`. -/
def UnforgeabilityInvariant (model : AdversaryModel) (oracle : VerifyOracle) : Prop :=
  ∀ (d : Did) (h : Hash) (sig : Sig),
    ¬ model.B d →
    verifySig oracle sig h = true →
    sig.signer = d →
    (d, h) ∈ model.honestLog

/-- Inductive closure of `(sig, h)` message pairs an adversary controlling `model.B`
can synthesize: either forged under a Byzantine key `d ∈ model.B`, or replayed from
a previously observed honest signature in `model.honestLog`. -/
inductive CanSynthesize (model : AdversaryModel) : Sig → Hash → Prop where
  | byzantineSign (sig : Sig) (h : Hash) :
      model.B sig.signer →
      sig.payloadHash = h →
      CanSynthesize model sig h
  | replayHonest (sig : Sig) (h : Hash) :
      (sig.signer, h) ∈ model.honestLog →
      sig.payloadHash = h →
      CanSynthesize model sig h

/-- Inductive witness-bundle synthesis closure: every witness receipt in a bundle
can be synthesized by the adversary under `model`. -/
inductive CanSynthesizeWitnesses (model : AdversaryModel) : List WitnessReceipt → Prop where
  | nil : CanSynthesizeWitnesses model []
  | cons (w : WitnessReceipt) (ws : List WitnessReceipt) :
      CanSynthesize model w.sig (witnessPayloadHash w) →
      CanSynthesizeWitnesses model ws →
      CanSynthesizeWitnesses model (w :: ws)

/-- Oracle constructed from a finite list of valid `(signer, payloadHash)` pairs
(used by `ExportVectors` and differential tests). -/
def listOracle (validSigs : List (Did × Hash)) : VerifyOracle :=
  fun d h => validSigs.any (fun p => p.1 == d && p.2 == h)

end DaemonSpec
