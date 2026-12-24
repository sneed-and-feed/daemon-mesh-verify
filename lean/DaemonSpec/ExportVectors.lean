import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.Capability
import DaemonSpec.CoPresenceDAG
import DaemonSpec.PolicyKernel

/-!
# DaemonSpec.ExportVectors — Deterministic Golden Vector Generator

Generates >= 620 deterministic golden vectors (~365 structured boundary cases +
270 seeded SplitMix64 PRNG fuzz cases with seed `20261214`) conforming strictly
to `vectors/vector_schema.json` (`schemaVersion: "4.0.0"`).
-/

namespace DaemonSpec.Export

open DaemonSpec

/-- Seeded SplitMix64 PRNG state for deterministic pure-Lean fuzz vector generation. -/
structure Rng where
  state : UInt64

def Rng.next (r : Rng) : UInt64 × Rng :=
  let s := r.state + 0x9E3779B97F4A7C15
  let z := (s ^^^ (s >>> 30)) * 0xBF58476D1CE4E5B9
  let z := (z ^^^ (z >>> 27)) * 0x94D049BB133111EB
  let out := z ^^^ (z >>> 31)
  (out, { state := s })

def Rng.nextNat (r : Rng) (bound : Nat) : Nat × Rng :=
  let (v, r') := r.next
  if bound == 0 then (0, r') else (v.toNat % bound, r')

def Rng.nextBool (r : Rng) (num den : Nat) : Bool × Rng :=
  let (x, r') := r.nextNat den
  (x < num, r')

/-- Raw golden vector record before JSON serialization. -/
structure GoldenVector where
  id : String
  category : String
  description : String
  validSignatures : List (Did × Hash)
  state : NodeState
  request : IntentRequest
  expectedReceipt : PolicyReceipt

def mkVector
    (id category description : String)
    (validSigs : List (Did × Hash))
    (st : NodeState)
    (req : IntentRequest) : GoldenVector :=
  let oracle := listOracle validSigs
  let receipt := evaluateIntent oracle st req
  {
    id := id
    category := category
    description := description
    validSignatures := validSigs
    state := st
    request := req
    expectedReceipt := receipt
  }

/-! ### Fixture Construction Helpers -/

def signDelegation (d : Delegation) (tag : Nat := 1) : Delegation × (Did × Hash) :=
  let h := delegationPayloadHash d
  let d' := { d with sig := { signer := d.issuer, payloadHash := h, tag := tag } }
  (d', (d.issuer, h))

def signWitness (w : WitnessReceipt) (tag : Nat := 2) : WitnessReceipt × (Did × Hash) :=
  let h := witnessPayloadHash w
  let w' := { w with sig := { signer := w.witness, payloadHash := h, tag := tag } }
  (w', (w.witness, h))

def signEpoch (e : EpochHeader) (tag : Nat := 3) : EpochHeader × (Did × Hash) :=
  let h := epochPayloadHash e
  let e' := { e with sig := { signer := e.author, payloadHash := h, tag := tag } }
  (e', (e.author, h))

def signPresence (a : UserPresenceAttestation) (tag : Nat := 4) :
    UserPresenceAttestation × (Did × Hash) :=
  let h := presencePayloadHash a
  let a' := { a with sig := { signer := a.authenticator, payloadHash := h, tag := tag } }
  (a', (a.authenticator, h))

def signRootManifest (m : RootManifest) (tag : Nat := 5) :
    RootManifest × (Did × Hash) :=
  let h := rootManifestPayloadHash m
  let m' := { m with sig := { signer := m.rootDid, payloadHash := h, tag := tag } }
  (m', (m.rootDid, h))

def baseRootManifest (epoch : Nat := 2) (rootDid : Did := 100) (manifestHash : Hash := 50002) :
    RootManifest × (Did × Hash) :=
  signRootManifest {
    epoch := epoch
    rootDid := rootDid
    manifestHash := manifestHash
    prevManifestHash := if epoch == 0 then none else some (manifestHash - 1)
    successorCommitment := successorCommitmentHash (rootDid + 1)
    guardians := [
      { did := 401, gclass := .Human },
      { did := 402, gclass := .Device },
      { did := 403, gclass := .Human }
    ]
    guardianThreshold := 2
    carriedDevices := [100, 101, 102, 500]
    recoveryDelayEpochs := 72
    vetoCooldownEpochs := 24
    sig := { signer := 0, payloadHash := 0, tag := 0 }
  } 50

def buildPresence
    (authenticator subject : Did)
    (challengeHash : Hash)
    (attestedAt : Timestamp)
    (userVerified : Bool := true)
    (tag : Nat := 40) : UserPresenceAttestation × (Did × Hash) :=
  signPresence {
    authenticator := authenticator
    subject := subject
    challengeHash := challengeHash
    attestedAt := attestedAt
    userVerified := userVerified
    sig := { signer := 0, payloadHash := 0, tag := 0 }
  } tag

def baseEpoch (rootHash : Hash := 9001) (author : Did := 10) (seq : SeqNo := 0) (ts : Timestamp := 900) :
    EpochHeader × (Did × Hash) :=
  signEpoch {
    author := author
    seq := seq
    parents := []
    witnessCountersigs := []
    timestamp := ts
    rootHash := rootHash
    sig := { signer := 0, payloadHash := 0, tag := 0 }
  }

/-- Build a valid root-to-leaf delegation chain of length `depth` (must be >= 1).
Issuers run `100, 101, ..., 100 + depth - 1`; final leaf audience is `invoker`. -/
def buildValidChain
    (depth : Nat)
    (invoker : Did)
    (rootScope : Scope)
    (notBefore : Timestamp)
    (expiry : Timestamp)
    (cidBase : Hash := 1000) : List Delegation × List (Did × Hash) :=
  let rec go (idx : Nat) (rem : Nat) (prevCid : Option Hash)
      (accChain : List Delegation) (accSigs : List (Did × Hash)) :
      List Delegation × List (Did × Hash) :=
    match rem with
    | 0 => (accChain.reverse, accSigs.reverse)
    | k + 1 =>
        let issuer : Did := 100 + idx
        let audience : Did := if k == 0 then invoker else 100 + idx + 1
        let cid : Hash := cidBase + idx
        let raw : Delegation := {
          cid := cid
          issuer := issuer
          audience := audience
          scope := rootScope
          notBefore := notBefore
          expiry := expiry
          parentCid := prevCid
          sig := { signer := 0, payloadHash := 0, tag := 0 }
        }
        let (signed, entry) := signDelegation raw (idx + 1)
        go (idx + 1) k (some cid) (signed :: accChain) (entry :: accSigs)
  go 0 depth none [] []

def buildWitness
    (witnessDid subjectDid : Did)
    (epochHash : Hash)
    (distanceCm : DistanceCm)
    (timestamp : Timestamp)
    (tag : Nat := 10) : WitnessReceipt × (Did × Hash) :=
  signWitness {
    witness := witnessDid
    subject := subjectDid
    epochHash := epochHash
    distanceCm := distanceCm
    timestamp := timestamp
    sig := { signer := 0, payloadHash := 0, tag := 0 }
  } tag

def defaultScope : Scope :=
  [{ action := 1, resourceMask := 0x0F }, { action := 2, resourceMask := 0x03 }]

def reqScope : Scope :=
  [{ action := 1, resourceMask := 0x05 }]

def defaultState (ep : EpochHeader) (rm : RootManifest) : NodeState :=
  {
    localClock := 1000
    revokedCids := []
    revokedDids := []
    trustedWitnesses := [201, 202, 203, 204]
    trustedAuthenticators := [301, 302]
    knownEpochs := [ep]
    equivocators := []
    quorumK := 2
    maxChainDepth := 10
    radiusCm := 300
    maxWitnessAgeSec := 60
    maxPresenceAgeSec := 60
    activeRootEpoch := rm.epoch
    activeManifestHash := rm.manifestHash
    activeSuccessorCommitment := rm.successorCommitment
    rootEquivocated := false
    recoveryPending := false
    recoveryStartEpoch := 0
    recoveryDelayEpochs := 72
    currentCheckpointEpoch := 200
    lastVetoEpoch := none
    vetoCooldownEpochs := 24
    knownRootManifests := [rm]
  }

def makeBaseValid (reqId : Nat) (depth : Nat) (tier : Tier) (now : Timestamp := 1000) :
    NodeState × IntentRequest × List (Did × Hash) :=
  let invoker : Did := 500
  let (ep, epSig) := baseEpoch 9001 10 0 900
  let (rm, rmSig) := baseRootManifest 2 100 50002
  let st := { defaultState ep rm with localClock := now }
  let (chain, chainSigs) := buildValidChain depth invoker defaultScope 500 2000 1000
  let (w1, wSig1) := buildWitness 201 invoker 9001 120 (now - 20) 21
  let (w2, wSig2) := buildWitness 202 invoker 9001 180 (now - 10) 22
  let challenge : Hash := 7000 + reqId
  let (att, attSig) := buildPresence 301 invoker challenge (now - 5) true 41
  let req : IntentRequest := {
    requestId := reqId
    invoker := invoker
    tier := tier
    requiredScope := reqScope
    now := now
    chain := chain
    witnesses := [w1, w2]
    causalAnchor := some 9001
    intentChallengeHash := challenge
    presence := some att
    policyForbidFlag := false
    intentRootEpoch := rm.epoch
    manifestEpoch := rm.epoch
  }
  (st, req, epSig :: rmSig :: chainSigs ++ [wSig1, wSig2, attSig])

/-- Replace element at index `idx` in `xs` using `f`. -/
def modifyAt {α : Type} (xs : List α) (idx : Nat) (f : α → α) : List α :=
  match xs, idx with
  | [], _ => []
  | x :: rest, 0 => f x :: rest
  | x :: rest, n + 1 => x :: modifyAt rest n f

/-- Resign an entire delegation chain and return updated `(chain, oracleEntries)`. -/
def resignChain (chain : List Delegation) : List Delegation × List (Did × Hash) :=
  let pairs := chain.map (fun d => signDelegation d d.sig.tag)
  (pairs.map Prod.fst, pairs.map Prod.snd)

/-- Resign all witnesses in a list and return updated `(witnesses, oracleEntries)`. -/
def resignWitnesses (ws : List WitnessReceipt) : List WitnessReceipt × List (Did × Hash) :=
  let pairs := ws.map (fun w => signWitness w w.sig.tag)
  (pairs.map Prod.fst, pairs.map Prod.snd)

def pad3 (n : Nat) : String :=
  if n < 10 then s!"00{n}"
  else if n < 100 then s!"0{n}"
  else s!"{n}"

/-! ### Structured Boundary Vectors (~265 cases) -/

def buildBoundaryVectors : List GoldenVector := Id.run do
  let mut acc : List GoldenVector := []
  let mut idx : Nat := 1
  let addVec (desc : String) (sigs : List (Did × Hash)) (st : NodeState) (req : IntentRequest)
      (acc : List GoldenVector) (idx : Nat) : List GoldenVector × Nat :=
    let v := mkVector s!"boundary-{pad3 idx}" "boundary" desc sigs st { req with requestId := idx }
    (v :: acc, idx + 1)

  -- 1. Valid chains across depths (1, 2, 3, 5, 10) and tiers (Low, Medium, High): 15 cases
  for tier in [Tier.Low, Tier.Medium, Tier.High] do
    for depth in [1, 2, 3, 5, 10] do
      let (st, req, sigs) := makeBaseValid idx depth tier
      (acc, idx) := addVec s!"Valid {tier.toCanonicalString} chain depth={depth}" sigs st req acc idx

  -- 2. Valid temporal boundary cases (now == notBefore, now == expiry, notBefore == now == expiry): 9 cases
  for tier in [Tier.Low, Tier.Medium, Tier.High] do
    let (st1, req1, sigs1) := makeBaseValid idx 2 tier 500
    (acc, idx) := addVec s!"Valid {tier.toCanonicalString} exact notBefore boundary now=500" sigs1 st1 req1 acc idx
    let (st2, req2, sigs2) := makeBaseValid idx 2 tier 2000
    let (w1, ws1) := buildWitness 201 req2.invoker 9001 100 1995 31
    let (w2, ws2) := buildWitness 202 req2.invoker 9001 150 2000 32
    (acc, idx) := addVec s!"Valid {tier.toCanonicalString} exact expiry boundary now=2000"
      (sigs2 ++ [ws1, ws2]) st2 { req2 with witnesses := [w1, w2] } acc idx
    let (st3, req3, sigs3) := makeBaseValid idx 1 tier 1000
    let (ch3, chSigs3) := buildValidChain 1 req3.invoker defaultScope 1000 1000 1100
    (acc, idx) := addVec s!"Valid {tier.toCanonicalString} point window notBefore=now=expiry=1000"
      (sigs3 ++ chSigs3) st3 { req3 with chain := ch3 } acc idx

  -- 3. Valid spatial, freshness, quorum, and tier-specific relaxation boundaries: 9 cases
  do
    -- Exact radiusCm and exact maxWitnessAgeSec on High
    let (st, req, sigs) := makeBaseValid idx 2 .High 1000
    let (w1, ws1) := buildWitness 201 req.invoker 9001 300 940 41
    let (w2, ws2) := buildWitness 202 req.invoker 9001 300 1000 42
    (acc, idx) := addVec "Valid High exact radiusCm=300 and maxWitnessAgeSec=60"
      (sigs ++ [ws1, ws2]) st { req with witnesses := [w1, w2] } acc idx
    -- Quorum k=1 with 1 witness
    (acc, idx) := addVec "Valid High quorumK=1 with 1 qualified witness"
      (sigs ++ [ws1]) { st with quorumK := 1 } { req with witnesses := [w1] } acc idx
    -- Quorum k=3 with 3 witnesses
    let (w3, ws3) := buildWitness 203 req.invoker 9001 50 999 43
    (acc, idx) := addVec "Valid High quorumK=3 with 3 qualified witnesses"
      (sigs ++ [ws1, ws2, ws3]) { st with quorumK := 3 } { req with witnesses := [w1, w2, w3] } acc idx
    -- Quorum k=2 with 3 witnesses (k+1)
    (acc, idx) := addVec "Valid High quorumK=2 with k+1=3 qualified witnesses"
      (sigs ++ [ws1, ws2, ws3]) st { req with witnesses := [w1, w2, w3] } acc idx
    -- Quorum k=2 with duplicate witness plus second distinct witness
    (acc, idx) := addVec "Valid High quorumK=2 with duplicate witness DID plus distinct second witness"
      (sigs ++ [ws1, ws2]) st { req with witnesses := [w1, w1, w2] } acc idx
    -- Valid Low with no causalAnchor, no witnesses, no presence
    let (stL, reqL, sigsL) := makeBaseValid idx 2 .Low 1000
    (acc, idx) := addVec "Valid Low without causalAnchor, witnesses, or user presence"
      sigsL stL { reqL with causalAnchor := none, witnesses := [], presence := none } acc idx
    -- Valid Medium with no witnesses and no presence
    let (stM, reqM, sigsM) := makeBaseValid idx 2 .Medium 1000
    (acc, idx) := addVec "Valid Medium without witnesses or user presence"
      sigsM stM { reqM with witnesses := [], presence := none } acc idx
    -- Valid strictly attenuated multi-hop chain (scope, notBefore, expiry tightening at every hop)
    let (ep, epSig) := baseEpoch 9001 10 0 900
    let (rm, rmSig) := baseRootManifest 2 100 50002
    let stA := defaultState ep rm
    let d0 : Delegation := {
      cid := 3001, issuer := 100, audience := 101,
      scope := [{ action := 1, resourceMask := 0xFF }, { action := 2, resourceMask := 0x0F }],
      notBefore := 400, expiry := 2500, parentCid := none, sig := { signer := 0, payloadHash := 0, tag := 1 }
    }
    let d1 : Delegation := {
      cid := 3002, issuer := 101, audience := 102,
      scope := [{ action := 1, resourceMask := 0x3F }],
      notBefore := 600, expiry := 2000, parentCid := some 3001, sig := { signer := 0, payloadHash := 0, tag := 2 }
    }
    let d2 : Delegation := {
      cid := 3003, issuer := 102, audience := 500,
      scope := [{ action := 1, resourceMask := 0x07 }],
      notBefore := 800, expiry := 1500, parentCid := some 3002, sig := { signer := 0, payloadHash := 0, tag := 3 }
    }
    let (chA, chSigsA) := resignChain [d0, d1, d2]
    let (wa1, wsa1) := buildWitness 201 500 9001 100 990 51
    let (wa2, wsa2) := buildWitness 202 500 9001 110 995 52
    let (attA, attSigA) := buildPresence 301 500 7999 995 true 53
    let reqA : IntentRequest := {
      requestId := idx, invoker := 500, tier := .High,
      requiredScope := [{ action := 1, resourceMask := 0x05 }],
      now := 1000, chain := chA, witnesses := [wa1, wa2],
      causalAnchor := some 9001, intentChallengeHash := 7999,
      presence := some attA, policyForbidFlag := false,
      intentRootEpoch := rm.epoch, manifestEpoch := rm.epoch
    }
    (acc, idx) := addVec "Valid High 3-hop strictly attenuated scope, notBefore, and expiry"
      (epSig :: rmSig :: chSigsA ++ [wsa1, wsa2, attSigA]) stA reqA acc idx
    -- Valid empty requiredScope covered by any non-empty or empty leaf scope
    (acc, idx) := addVec "Valid Low with empty requiredScope"
      (epSig :: rmSig :: chSigsA) stA { reqA with tier := .Low, requiredScope := [] } acc idx

  -- 4. Rule 1: EmptyOrMalformedChain (20 cases)
  for tier in [Tier.Low, Tier.Medium, Tier.High] do
    let (st, req, sigs) := makeBaseValid idx 1 tier
    (acc, idx) := addVec s!"Rule 1 Empty chain on {tier.toCanonicalString}"
      sigs st { req with chain := [] } acc idx
  for depth in [1, 2, 3] do
    let (st, req, sigs) := makeBaseValid idx depth .Low
    let ch := modifyAt req.chain 0 (fun d => { d with parentCid := some 777 })
    let (ch', cs') := resignChain ch
    (acc, idx) := addVec s!"Rule 1 Root has non-none parentCid depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx
  for (depth, pos) in [(2, 1), (3, 1), (3, 2), (5, 2), (5, 4)] do
    let (st, req, sigs) := makeBaseValid idx depth .Medium
    let ch := modifyAt req.chain pos (fun d => { d with parentCid := some 88888 })
    let (ch', cs') := resignChain ch
    (acc, idx) := addVec s!"Rule 1 Broken parentCid link at pos={pos} depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx
  for (depth, pos) in [(2, 1), (3, 1), (3, 2), (5, 2), (5, 4)] do
    let (st, req, sigs) := makeBaseValid idx depth .High
    let ch := modifyAt req.chain pos (fun d => { d with issuer := 999 })
    let (ch', cs') := resignChain ch
    (acc, idx) := addVec s!"Rule 1 Broken issuer!=prev.audience at pos={pos} depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx
  for depth in [1, 2, 3, 5] do
    let (st, req, sigs) := makeBaseValid idx depth .High
    let (ch', cs') := resignChain (modifyAt req.chain (depth - 1) (fun d => { d with audience := 777 }))
    (acc, idx) := addVec s!"Rule 1 Leaf audience != invoker depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx

  -- 5. Rule 2: CyclicChain (12 cases)
  for (tier, depth, dupIdx) in [
    (Tier.Low, 2, 1), (Tier.Medium, 2, 1), (Tier.High, 2, 1),
    (Tier.Low, 3, 1), (Tier.Medium, 3, 2), (Tier.High, 3, 2),
    (Tier.Low, 4, 2), (Tier.Medium, 4, 3), (Tier.High, 5, 3),
    (Tier.High, 5, 4), (Tier.Medium, 6, 5), (Tier.High, 10, 9)
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier
    let ch0 := modifyAt req.chain dupIdx (fun d => { d with cid := 1000 })
    let ch1 := if dupIdx + 1 < depth then modifyAt ch0 (dupIdx + 1) (fun d => { d with parentCid := some 1000 }) else ch0
    let (ch', cs') := resignChain ch1
    (acc, idx) := addVec s!"Rule 2 CyclicChain duplicate cid at pos={dupIdx} depth={depth} {tier.toCanonicalString}"
      (sigs ++ cs') st { req with chain := ch' } acc idx

  -- 6. Rule 3: ChainDepthExceeded (12 cases)
  for (tier, maxD, depth) in [
    (Tier.Low, 0, 1), (Tier.Medium, 0, 1), (Tier.High, 0, 1),
    (Tier.Low, 1, 2), (Tier.Medium, 2, 3), (Tier.High, 3, 4),
    (Tier.Low, 5, 6), (Tier.Medium, 10, 11), (Tier.High, 10, 11),
    (Tier.Low, 10, 15), (Tier.Medium, 10, 21), (Tier.High, 10, 21)
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier
    (acc, idx) := addVec s!"Rule 3 ChainDepthExceeded depth={depth} maxChainDepth={maxD} {tier.toCanonicalString}"
      sigs { st with maxChainDepth := maxD } req acc idx

  -- 7. Rule 4: InvalidSignature on chain (18 cases)
  for (depth, pos) in [(1, 0), (2, 0), (2, 1), (3, 1), (5, 2), (5, 4)] do
    let (st, req, sigs) := makeBaseValid idx depth .High
    -- Mode A: Oracle missing signature for pos
    let target := req.chain.getD pos { cid := 0, issuer := 0, audience := 0, scope := [], notBefore := 0, expiry := 0, parentCid := none, sig := { signer := 0, payloadHash := 0, tag := 0 } }
    let filtered := sigs.filter (fun p => !(p.1 == target.issuer && p.2 == delegationPayloadHash target))
    (acc, idx) := addVec s!"Rule 4 Chain InvalidSignature missing oracle entry pos={pos} depth={depth}"
      filtered st req acc idx
    -- Mode B: Tampered payloadHash in sig
    let chTampered := modifyAt req.chain pos (fun d => { d with sig := { d.sig with payloadHash := d.sig.payloadHash + 1 } })
    (acc, idx) := addVec s!"Rule 4 Chain InvalidSignature tampered payloadHash pos={pos} depth={depth}"
      sigs st { req with chain := chTampered } acc idx
    -- Mode C: Wrong sig.signer != d.issuer (even if oracle accepts wrong signer)
    let wrongSigner : Did := 888
    let h := delegationPayloadHash target
    let chWrong := modifyAt req.chain pos (fun d => { d with sig := { d.sig with signer := wrongSigner } })
    (acc, idx) := addVec s!"Rule 4 Chain InvalidSignature signer!=issuer pos={pos} depth={depth}"
      ((wrongSigner, h) :: sigs) st { req with chain := chWrong } acc idx

  -- 8. Rule 5: RevokedCid (15 cases)
  for (tier, depth, revPos) in [
    (Tier.Low, 1, 0), (Tier.Medium, 1, 0), (Tier.High, 1, 0),
    (Tier.Low, 2, 0), (Tier.Medium, 2, 1), (Tier.High, 2, 1),
    (Tier.Low, 3, 1), (Tier.Medium, 3, 2), (Tier.High, 3, 0),
    (Tier.Low, 5, 2), (Tier.Medium, 5, 3), (Tier.High, 5, 4),
    (Tier.Low, 10, 0), (Tier.Medium, 10, 5), (Tier.High, 10, 9)
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier
    let revCid : Hash := 1000 + revPos
    (acc, idx) := addVec s!"Rule 5 RevokedCid pos={revPos} depth={depth} {tier.toCanonicalString}"
      sigs { st with revokedCids := [9999, revCid] } req acc idx

  -- 9. Rule 6: RevokedIssuer (15 cases)
  for (tier, depth, revDid, label) in [
    (Tier.Low, 1, 100, "root"), (Tier.Medium, 1, 100, "root"), (Tier.High, 1, 100, "root"),
    (Tier.Low, 2, 101, "leaf-issuer"), (Tier.Medium, 2, 100, "root"), (Tier.High, 2, 101, "leaf-issuer"),
    (Tier.Low, 3, 101, "mid"), (Tier.Medium, 3, 102, "leaf-issuer"), (Tier.High, 5, 102, "mid"),
    (Tier.High, 5, 104, "leaf-issuer"), (Tier.Low, 1, 500, "invoker"), (Tier.Medium, 2, 500, "invoker"),
    (Tier.High, 2, 500, "invoker"), (Tier.High, 3, 500, "invoker"), (Tier.High, 5, 100, "root")
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier
    (acc, idx) := addVec s!"Rule 6 RevokedIssuer ({label}) depth={depth} {tier.toCanonicalString}"
      sigs { st with revokedDids := [revDid] } req acc idx

  -- 10. Rule 7: EquivocatingActor on chain (15 cases)
  for (tier, depth, eqDid, label) in [
    (Tier.Low, 1, 100, "root"), (Tier.Medium, 1, 100, "root"), (Tier.High, 1, 100, "root"),
    (Tier.Low, 2, 101, "leaf-issuer"), (Tier.Medium, 2, 100, "root"), (Tier.High, 2, 101, "leaf-issuer"),
    (Tier.Low, 3, 101, "mid"), (Tier.Medium, 3, 102, "leaf-issuer"), (Tier.High, 5, 102, "mid"),
    (Tier.High, 5, 104, "leaf-issuer"), (Tier.Low, 1, 500, "invoker"), (Tier.Medium, 2, 500, "invoker"),
    (Tier.High, 2, 500, "invoker"), (Tier.High, 3, 500, "invoker"), (Tier.High, 5, 100, "root")
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier
    (acc, idx) := addVec s!"Rule 7 EquivocatingActor ({label}) depth={depth} {tier.toCanonicalString}"
      sigs { st with equivocators := [eqDid] } req acc idx

  -- 11. Rule 8: NotYetValid (16 cases)
  for (tier, depth, pos) in [
    (Tier.Low, 1, 0), (Tier.Medium, 1, 0), (Tier.High, 1, 0),
    (Tier.Low, 2, 1), (Tier.Medium, 2, 0), (Tier.High, 3, 1),
    (Tier.High, 3, 2), (Tier.High, 5, 4)
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier 1000
    let ch := modifyAt req.chain pos (fun d => { d with notBefore := 1001 })
    let (ch', cs') := resignChain ch
    (acc, idx) := addVec s!"Rule 8 NotYetValid notBefore=now+1 at pos={pos} depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx
  for (tier, depth, pos) in [
    (Tier.Low, 2, 1), (Tier.Medium, 2, 1), (Tier.High, 2, 1),
    (Tier.Low, 3, 1), (Tier.Medium, 3, 2), (Tier.High, 3, 2),
    (Tier.Medium, 5, 2), (Tier.High, 5, 4)
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier 1000
    let ch := modifyAt req.chain pos (fun d => { d with notBefore := 499 })
    let (ch', cs') := resignChain ch
    (acc, idx) := addVec s!"Rule 8 NotYetValid non-monotonic notBefore child<parent at pos={pos} depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx

  -- 12. Rule 9: ExpiredDelegation (16 cases)
  for (tier, depth, pos) in [
    (Tier.Low, 1, 0), (Tier.Medium, 1, 0), (Tier.High, 1, 0),
    (Tier.Low, 2, 1), (Tier.Medium, 2, 0), (Tier.High, 3, 1),
    (Tier.High, 3, 2), (Tier.High, 5, 4)
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier 1000
    let ch := modifyAt req.chain pos (fun d => { d with expiry := 999 })
    let (ch', cs') := resignChain ch
    (acc, idx) := addVec s!"Rule 9 ExpiredDelegation expiry=now-1 at pos={pos} depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx
  for (tier, depth, pos) in [
    (Tier.Low, 2, 1), (Tier.Medium, 2, 1), (Tier.High, 2, 1),
    (Tier.Low, 3, 1), (Tier.Medium, 3, 2), (Tier.High, 3, 2),
    (Tier.Medium, 5, 2), (Tier.High, 5, 4)
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier 1000
    let ch := modifyAt req.chain pos (fun d => { d with expiry := 2001 })
    let (ch', cs') := resignChain ch
    (acc, idx) := addVec s!"Rule 9 ExpiredDelegation non-monotonic expiry child>parent at pos={pos} depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx

  -- 13. Rule 10: ScopeEscalation (20 cases)
  for (tier, depth, pos, badScope, label) in [
    (Tier.Low, 2, 1, [{ action := 1, resourceMask := 0x1F }], "widened-bit-leaf"),
    (Tier.Medium, 2, 1, [{ action := 1, resourceMask := 0x1F }], "widened-bit-leaf"),
    (Tier.High, 2, 1, [{ action := 1, resourceMask := 0x1F }], "widened-bit-leaf"),
    (Tier.High, 3, 1, [{ action := 1, resourceMask := 0xFF }], "widened-bit-mid"),
    (Tier.High, 3, 2, [{ action := 2, resourceMask := 0x07 }], "widened-action2-leaf"),
    (Tier.Low, 5, 2, [{ action := 1, resourceMask := 0x10 }], "disjoint-bit-mid"),
    (Tier.Medium, 5, 3, [{ action := 3, resourceMask := 0x01 }], "new-action-mid"),
    (Tier.High, 5, 4, [{ action := 9, resourceMask := 0x01 }], "new-action-leaf"),
    (Tier.Low, 2, 1, [{ action := 1, resourceMask := 0x0F }, { action := 99, resourceMask := 0x01 }], "extra-entry-leaf"),
    (Tier.Medium, 3, 1, [{ action := 1, resourceMask := 0x0F }, { action := 7, resourceMask := 0x01 }], "extra-entry-mid"),
    (Tier.High, 3, 2, [{ action := 1, resourceMask := 0x04 }], "leaf-missing-req-bit"),
    (Tier.Low, 1, 0, [{ action := 1, resourceMask := 0x04 }], "root-missing-req-bit")
  ] do
    let (st, req, sigs) := makeBaseValid idx depth tier
    let ch := modifyAt req.chain pos (fun d => { d with scope := badScope })
    let (ch', cs') := resignChain ch
    (acc, idx) := addVec s!"Rule 10 ScopeEscalation ({label}) pos={pos} depth={depth}"
      (sigs ++ cs') st { req with chain := ch' } acc idx
  for (tier, rScope, label) in [
    (Tier.Low, [{ action := 1, resourceMask := 0x10 }], "req-bit-outside-leaf"),
    (Tier.Medium, [{ action := 1, resourceMask := 0x1F }], "req-superset-mask"),
    (Tier.High, [{ action := 3, resourceMask := 0x01 }], "req-ungranted-action"),
    (Tier.High, [{ action := 1, resourceMask := 0x05 }, { action := 2, resourceMask := 0x04 }], "req-second-entry-ungranted"),
    (Tier.Low, [{ action := 2, resourceMask := 0x04 }], "req-action2-bit-overflow"),
    (Tier.Medium, [{ action := 1, resourceMask := 0x01 }, { action := 4, resourceMask := 0x01 }], "req-extra-action"),
    (Tier.High, [{ action := 1, resourceMask := 0x80 }], "req-high-bit"),
    (Tier.High, [{ action := 0, resourceMask := 0x01 }], "req-zero-action")
  ] do
    let (st, req, sigs) := makeBaseValid idx 2 tier
    (acc, idx) := addVec s!"Rule 10 ScopeEscalation ({label}) on {tier.toCanonicalString}"
      sigs st { req with requiredScope := rScope } acc idx

  -- 14. Rule 11: MissingCausalAnchor (14 cases)
  for tier in [Tier.Medium, Tier.High] do
    for depth in [1, 2, 3] do
      let (st, req, sigs) := makeBaseValid idx depth tier
      (acc, idx) := addVec s!"Rule 11 MissingCausalAnchor none on {tier.toCanonicalString} depth={depth}"
        sigs st { req with causalAnchor := none } acc idx
    let (st1, req1, sigs1) := makeBaseValid idx 2 tier
    (acc, idx) := addVec s!"Rule 11 MissingCausalAnchor unknown hash with knownEpochs non-empty on {tier.toCanonicalString}"
      sigs1 st1 { req1 with causalAnchor := some 9999 } acc idx
    (acc, idx) := addVec s!"Rule 11 MissingCausalAnchor unknown hash with empty knownEpochs on {tier.toCanonicalString}"
      sigs1 { st1 with knownEpochs := [] } req1 acc idx
    (acc, idx) := addVec s!"Rule 11 MissingCausalAnchor hash=0 not in knownEpochs on {tier.toCanonicalString}"
      sigs1 st1 { req1 with causalAnchor := some 0 } acc idx
    (acc, idx) := addVec s!"Rule 11 MissingCausalAnchor hash=9002 off-by-one on {tier.toCanonicalString}"
      sigs1 st1 { req1 with causalAnchor := some 9002 } acc idx

  -- 15. Rule 12a-12g: Witness Quorum Checks on High (35 cases)
  do
    -- 12a: quorumK = 0 fail-closed (4 cases)
    for wCount in [0, 1, 2, 3] do
      let (st, req, sigs) := makeBaseValid idx 2 .High
      let (w3, ws3) := buildWitness 203 req.invoker 9001 100 995 63
      let wsAll := (req.witnesses ++ [w3]).take wCount
      (acc, idx) := addVec s!"Rule 12a quorumK=0 fail-closed with {wCount} witnesses"
        (sigs ++ [ws3]) { st with quorumK := 0 } { req with witnesses := wsAll } acc idx
    -- 12b: Invalid witness signature (6 cases)
    for pos in [0, 1] do
      let (st, req, sigs) := makeBaseValid idx 2 .High
      let wTarget := req.witnesses.getD pos { witness := 0, subject := 0, epochHash := 0, distanceCm := 0, timestamp := 0, sig := { signer := 0, payloadHash := 0, tag := 0 } }
      let filtered := sigs.filter (fun p => !(p.1 == wTarget.witness && p.2 == witnessPayloadHash wTarget))
      (acc, idx) := addVec s!"Rule 12b Witness InvalidSignature missing oracle pos={pos}"
        filtered st req acc idx
      let wsTampered := modifyAt req.witnesses pos (fun w => { w with sig := { w.sig with payloadHash := w.sig.payloadHash + 1 } })
      (acc, idx) := addVec s!"Rule 12b Witness InvalidSignature tampered hash pos={pos}"
        sigs st { req with witnesses := wsTampered } acc idx
      let wsWrongSigner := modifyAt req.witnesses pos (fun w => { w with sig := { w.sig with signer := 777 } })
      (acc, idx) := addVec s!"Rule 12b Witness InvalidSignature signer!=witness pos={pos}"
        ((777, witnessPayloadHash wTarget) :: sigs) st { req with witnesses := wsWrongSigner } acc idx
    -- 12c: RevokedWitness (4 cases)
    for revW in [201, 202] do
      let (st, req, sigs) := makeBaseValid idx 2 .High
      (acc, idx) := addVec s!"Rule 12c RevokedWitness did={revW}"
        sigs { st with revokedDids := [revW] } req acc idx
      let (w3, ws3) := buildWitness 203 req.invoker 9001 100 995 73
      (acc, idx) := addVec s!"Rule 12c RevokedWitness did={revW} even with 3 witnesses"
        (sigs ++ [ws3]) { st with revokedDids := [revW] } { req with witnesses := req.witnesses ++ [w3] } acc idx
    -- 12d: EquivocatingActor witness (4 cases)
    for eqW in [201, 202] do
      let (st, req, sigs) := makeBaseValid idx 2 .High
      (acc, idx) := addVec s!"Rule 12d EquivocatingActor witness did={eqW}"
        sigs { st with equivocators := [eqW] } req acc idx
      let (w3, ws3) := buildWitness 203 req.invoker 9001 100 995 74
      (acc, idx) := addVec s!"Rule 12d EquivocatingActor witness did={eqW} even with 3 witnesses"
        (sigs ++ [ws3]) { st with equivocators := [eqW] } { req with witnesses := req.witnesses ++ [w3] } acc idx
    -- 12e: WitnessOutOfRange (5 cases)
    for (rad, dist, label) in [(300, 301, "radius+1"), (300, 500, "far"), (0, 1, "zero-radius"), (100, 101, "100+1"), (250, 1000, "10m")] do
      let (st, req, sigs) := makeBaseValid idx 2 .High
      let (wBad, wsBad) := buildWitness 202 req.invoker 9001 dist 990 75
      let ws := modifyAt req.witnesses 1 (fun _ => wBad)
      (acc, idx) := addVec s!"Rule 12e WitnessOutOfRange ({label}) dist={dist} rad={rad}"
        (wsBad :: sigs) { st with radiusCm := rad } { req with witnesses := ws } acc idx
    -- 12f: WitnessStale (5 cases)
    for (maxAge, wTs, label) in [(60, 939, "age=maxAge+1"), (60, 1001, "future-skew+1"), (60, 0, "ts=0"), (0, 999, "zero-maxAge"), (10, 989, "age=11")] do
      let (st, req, sigs) := makeBaseValid idx 2 .High 1000
      let (wBad, wsBad) := buildWitness 202 req.invoker 9001 100 wTs 76
      let ws := modifyAt req.witnesses 1 (fun _ => wBad)
      (acc, idx) := addVec s!"Rule 12f WitnessStale ({label}) wTs={wTs} maxAge={maxAge}"
        (wsBad :: sigs) { st with maxWitnessAgeSec := maxAge } { req with witnesses := ws } acc idx
    -- 12g: InsufficientWitnessQuorum (7 cases)
    do
      let (st, req, sigs) := makeBaseValid idx 2 .High
      (acc, idx) := addVec "Rule 12g InsufficientWitnessQuorum empty witnesses"
        sigs st { req with witnesses := [] } acc idx
      (acc, idx) := addVec "Rule 12g InsufficientWitnessQuorum k-1=1 witness for k=2"
        sigs st { req with witnesses := req.witnesses.take 1 } acc idx
      -- Duplicate witness DID
      let w0 := req.witnesses.getD 0 { witness := 201, subject := 500, epochHash := 9001, distanceCm := 120, timestamp := 980, sig := { signer := 0, payloadHash := 0, tag := 0 } }
      (acc, idx) := addVec "Rule 12g InsufficientWitnessQuorum duplicate witness DIDs [201, 201]"
        sigs st { req with witnesses := [w0, w0] } acc idx
      -- Untrusted witness DID
      let (wUntrust, wsUntrust) := buildWitness 299 req.invoker 9001 100 990 77
      (acc, idx) := addVec "Rule 12g InsufficientWitnessQuorum untrusted witness DID=299"
        (wsUntrust :: sigs) st { req with witnesses := [w0, wUntrust] } acc idx
      -- Self-witness (witness == invoker)
      let (wSelf, wsSelf) := buildWitness req.invoker req.invoker 9001 100 990 78
      (acc, idx) := addVec "Rule 12g InsufficientWitnessQuorum self-witness == invoker"
        (wsSelf :: sigs) { st with trustedWitnesses := req.invoker :: st.trustedWitnesses } { req with witnesses := [w0, wSelf] } acc idx
      -- Wrong witness subject
      let (wWrongSubj, wsWrongSubj) := buildWitness 202 501 9001 100 990 79
      (acc, idx) := addVec "Rule 12g InsufficientWitnessQuorum witness subject != invoker"
        (wsWrongSubj :: sigs) st { req with witnesses := [w0, wWrongSubj] } acc idx
      -- Wrong witness epochHash
      let (wWrongEp, wsWrongEp) := buildWitness 202 req.invoker 9002 100 990 80
      (acc, idx) := addVec "Rule 12g InsufficientWitnessQuorum witness epochHash != anchorHash"
        (wsWrongEp :: sigs) st { req with witnesses := [w0, wWrongEp] } acc idx

  -- 16. Rule 13a-13c: Signed User-Presence Attestation on High (34 cases)
  do
    -- 13a: MissingUserPresence on High (4 cases) + Low/Medium unaffected (2 cases)
    for depth in [1, 2, 3, 5] do
      let (st, req, sigs) := makeBaseValid idx depth .High
      (acc, idx) := addVec s!"Rule 13a MissingUserPresence on High depth={depth}"
        sigs st { req with presence := none } acc idx
    for tier in [Tier.Low, Tier.Medium] do
      let (st, req, sigs) := makeBaseValid idx 2 tier
      (acc, idx) := addVec s!"Rule 13a presence=none permitted on {tier.toCanonicalString}"
        sigs st { req with presence := none } acc idx

    -- 13b: InvalidUserPresence (14 cases)
    do
      let (st, req, sigs) := makeBaseValid idx 2 .High 1000
      let att := req.presence.getD { authenticator := 301, subject := 500, challengeHash := req.intentChallengeHash, attestedAt := 995, userVerified := true, sig := { signer := 0, payloadHash := 0, tag := 0 } }
      -- Missing oracle entry
      let filtered := sigs.filter (fun p => !(p.1 == att.authenticator && p.2 == presencePayloadHash att))
      (acc, idx) := addVec "Rule 13b InvalidUserPresence missing oracle signature"
        filtered st req acc idx
      -- Tampered payloadHash
      let attTampered := { att with sig := { att.sig with payloadHash := att.sig.payloadHash + 1 } }
      (acc, idx) := addVec "Rule 13b InvalidUserPresence tampered sig payloadHash"
        sigs st { req with presence := some attTampered } acc idx
      -- Wrong sig.signer != authenticator
      let attWrongSigner := { att with sig := { att.sig with signer := 302 } }
      (acc, idx) := addVec "Rule 13b InvalidUserPresence signer!=authenticator"
        ((302, presencePayloadHash att) :: sigs) st { req with presence := some attWrongSigner } acc idx
      -- Untrusted authenticator
      let (attUntrust, sigUntrust) := buildPresence 399 req.invoker req.intentChallengeHash 995 true 81
      (acc, idx) := addVec "Rule 13b InvalidUserPresence untrusted authenticator DID=399"
        (sigUntrust :: sigs) st { req with presence := some attUntrust } acc idx
      -- Empty trustedAuthenticators
      (acc, idx) := addVec "Rule 13b InvalidUserPresence empty trustedAuthenticators"
        sigs { st with trustedAuthenticators := [] } req acc idx
      -- Revoked authenticator
      (acc, idx) := addVec "Rule 13b InvalidUserPresence revoked authenticator DID=301"
        sigs { st with revokedDids := [301] } req acc idx
      -- Equivocating authenticator
      (acc, idx) := addVec "Rule 13b InvalidUserPresence equivocating authenticator DID=301"
        sigs { st with equivocators := [301] } req acc idx
      -- Wrong subject != invoker
      let (attWrongSubj, sigWrongSubj) := buildPresence 301 501 req.intentChallengeHash 995 true 82
      (acc, idx) := addVec "Rule 13b InvalidUserPresence subject!=invoker"
        (sigWrongSubj :: sigs) st { req with presence := some attWrongSubj } acc idx
      -- Wrong challengeHash != intentChallengeHash
      let (attWrongChal, sigWrongChal) := buildPresence 301 req.invoker (req.intentChallengeHash + 1) 995 true 83
      (acc, idx) := addVec "Rule 13b InvalidUserPresence challengeHash mismatch"
        (sigWrongChal :: sigs) st { req with presence := some attWrongChal } acc idx
      -- userVerified == false
      let (attNoUv, sigNoUv) := buildPresence 301 req.invoker req.intentChallengeHash 995 false 84
      (acc, idx) := addVec "Rule 13b InvalidUserPresence userVerified=false"
        (sigNoUv :: sigs) st { req with presence := some attNoUv } acc idx
      -- Second enrolled authenticator DID=302 PERMIT
      let (att302, sig302) := buildPresence 302 req.invoker req.intentChallengeHash 995 true 85
      (acc, idx) := addVec "Rule 13b Valid High with second enrolled authenticator DID=302"
        (sig302 :: sigs) st { req with presence := some att302 } acc idx
      -- Second enrolled authenticator DID=302 revoked DENY
      (acc, idx) := addVec "Rule 13b InvalidUserPresence revoked second authenticator DID=302"
        (sig302 :: sigs) { st with revokedDids := [302] } { req with presence := some att302 } acc idx
      -- Low and Medium ignore invalid presence
      let (stL, reqL, sigsL) := makeBaseValid idx 1 .Low 1000
      (acc, idx) := addVec "Rule 13b invalid presence ignored on Low"
        sigsL stL { reqL with presence := some attNoUv } acc idx
      let (stM, reqM, sigsM) := makeBaseValid idx 1 .Medium 1000
      (acc, idx) := addVec "Rule 13b invalid presence ignored on Medium"
        sigsM stM { reqM with presence := some attNoUv } acc idx

    -- 13c: StaleUserPresence + freshness boundaries (14 cases)
    for (maxAge, clock, attTs, label) in [
      (60, 1000, 940, "exact-maxAge-permit"),
      (60, 1000, 1000, "zero-age-permit"),
      (0, 1000, 1000, "zero-maxAge-exact-permit"),
      (60, 1000, 939, "age=maxAge+1-stale"),
      (60, 1000, 1001, "future-skew+1-stale"),
      (60, 1000, 0, "attestedAt=0-stale"),
      (0, 1000, 999, "zero-maxAge-age=1-stale"),
      (10, 1000, 989, "age=11-maxAge=10-stale"),
      (30, 1000, 970, "exact-30s-permit"),
      (30, 1000, 969, "age=31-maxAge=30-stale"),
      (60, 1050, 995, "localClock-1050-age=55-permit"),
      (60, 1060, 995, "localClock-1060-age=65-stale"),
      (60, 990, 995, "localClock-990-future-att-stale"),
      (120, 1100, 980, "localClock-1100-exact-120s-permit")
    ] do
      let (st, req, sigs) := makeBaseValid idx 2 .High 1000
      let (attB, sigB) := buildPresence 301 req.invoker req.intentChallengeHash attTs true 86
      (acc, idx) := addVec s!"Rule 13c UserPresence freshness ({label}) clock={clock} attTs={attTs} maxAge={maxAge}"
        (sigB :: sigs) { st with localClock := clock, maxPresenceAgeSec := maxAge } { req with presence := some attB } acc idx

  -- 17. Rule 14: PolicyForbid (6 cases)
  for tier in [Tier.Low, Tier.Medium, Tier.High] do
    for depth in [1, 3] do
      let (st, req, sigs) := makeBaseValid idx depth tier
      (acc, idx) := addVec s!"Rule 14 PolicyForbid policyForbidFlag=true on {tier.toCanonicalString} depth={depth}"
        sigs st { req with policyForbidFlag := true } acc idx

  -- 18. Canonical Precedence Pairs (19 cases: verifies strict 1 -> 14 ordering)
  do
    let (st, req, sigs) := makeBaseValid idx 2 .High 1000
    -- 1 beats 13
    (acc, idx) := addVec "Precedence 1>13 EmptyOrMalformedChain beats PolicyForbid"
      sigs st { req with chain := [], policyForbidFlag := true } acc idx
    -- 2 beats 3
    let chCyc0 := modifyAt req.chain 1 (fun d => { d with cid := 1000 })
    let (chCyc, csCyc) := resignChain chCyc0
    (acc, idx) := addVec "Precedence 2>3 CyclicChain beats ChainDepthExceeded"
      (sigs ++ csCyc) { st with maxChainDepth := 1 } { req with chain := chCyc } acc idx
    -- 3 beats 4
    (acc, idx) := addVec "Precedence 3>4 ChainDepthExceeded beats InvalidSignature"
      [] { st with maxChainDepth := 1 } req acc idx
    -- 4 beats 5
    (acc, idx) := addVec "Precedence 4>5 InvalidSignature beats RevokedCid"
      [] { st with revokedCids := [1000] } req acc idx
    -- 5 beats 6
    (acc, idx) := addVec "Precedence 5>6 RevokedCid beats RevokedIssuer"
      sigs { st with revokedCids := [1000], revokedDids := [100] } req acc idx
    -- 6 beats 7
    (acc, idx) := addVec "Precedence 6>7 RevokedIssuer beats EquivocatingActor"
      sigs { st with revokedDids := [100], equivocators := [100] } req acc idx
    -- 7 beats 8
    (acc, idx) := addVec "Precedence 7>8 EquivocatingActor beats NotYetValid"
      sigs { st with equivocators := [100] } { req with now := 100 } acc idx
    -- 8 beats 9
    let chTime := modifyAt (modifyAt req.chain 0 (fun d => { d with notBefore := 1500 })) 1 (fun d => { d with expiry := 900 })
    let (chTime', csTime') := resignChain chTime
    (acc, idx) := addVec "Precedence 8>9 NotYetValid beats ExpiredDelegation"
      (sigs ++ csTime') st { req with chain := chTime' } acc idx
    -- 9 beats 10
    (acc, idx) := addVec "Precedence 9>10 ExpiredDelegation beats ScopeEscalation"
      sigs st { req with now := 3000, requiredScope := [{ action := 99, resourceMask := 1 }] } acc idx
    -- 10 beats 11
    (acc, idx) := addVec "Precedence 10>11 ScopeEscalation beats MissingCausalAnchor"
      sigs st { req with requiredScope := [{ action := 99, resourceMask := 1 }], causalAnchor := none } acc idx
    -- 11 beats 12a
    (acc, idx) := addVec "Precedence 11>12a MissingCausalAnchor beats quorumK=0"
      sigs { st with quorumK := 0 } { req with causalAnchor := none } acc idx
    -- 12a beats 12b
    (acc, idx) := addVec "Precedence 12a>12b quorumK=0 beats witness InvalidSignature"
      (sigs.filter (fun p => p.1 != 201)) { st with quorumK := 0 } req acc idx
    -- 12b beats 12c
    (acc, idx) := addVec "Precedence 12b>12c witness InvalidSignature beats RevokedWitness"
      (sigs.filter (fun p => p.1 != 201)) { st with revokedDids := [201] } req acc idx
    -- 12c beats 12d
    (acc, idx) := addVec "Precedence 12c>12d RevokedWitness beats witness EquivocatingActor"
      sigs { st with revokedDids := [201], equivocators := [202] } req acc idx
    -- 12d beats 12e & 12e beats 12f
    let (wFarStale, wsFS) := buildWitness 202 req.invoker 9001 500 800 91
    (acc, idx) := addVec "Precedence 12e>12f WitnessOutOfRange beats WitnessStale"
      (wsFS :: sigs) st { req with witnesses := [req.witnesses.getD 0 wFarStale, wFarStale] } acc idx
    -- 12g beats 13a
    (acc, idx) := addVec "Precedence 12g>13a InsufficientWitnessQuorum beats MissingUserPresence"
      sigs st { req with witnesses := req.witnesses.take 1, presence := none } acc idx
    -- 13a beats 14
    (acc, idx) := addVec "Precedence 13a>14 MissingUserPresence beats PolicyForbid"
      sigs st { req with presence := none, policyForbidFlag := true } acc idx
    -- 13b beats 13c
    let (attInvStale, sigInvStale) := buildPresence 301 req.invoker (req.intentChallengeHash + 99) 800 false 92
    (acc, idx) := addVec "Precedence 13b>13c InvalidUserPresence beats StaleUserPresence"
      (sigInvStale :: sigs) st { req with presence := some attInvStale } acc idx
    -- 13c beats 14/15
    let (attStale, sigStale) := buildPresence 301 req.invoker req.intentChallengeHash 800 true 93
    (acc, idx) := addVec "Precedence 13c>15 StaleUserPresence beats PolicyForbid"
      (sigStale :: sigs) st { req with presence := some attStale, policyForbidFlag := true } acc idx

  return acc.reverse

/-- Wave 5 owner-root recovery & rotation structured boundary vectors (62 cases). -/
def buildRootRotationBoundaryVectors (startIdx : Nat) : List GoldenVector := Id.run do
  let mut acc : List GoldenVector := []
  let mut idx : Nat := startIdx
  let addVec (desc : String) (sigs : List (Did × Hash)) (st : NodeState) (req : IntentRequest)
      (acc : List GoldenVector) (idx : Nat) : List GoldenVector × Nat :=
    let v := mkVector s!"boundary-{pad3 idx}" "boundary" desc sigs st { req with requestId := idx }
    (v :: acc, idx + 1)

  -- 14a: RootEpochRollback (manifestEpoch < activeRootEpoch) across all 3 tiers (9 cases)
  for tier in [Tier.Low, Tier.Medium, Tier.High] do
    for (activeEp, manEp, label) in [(2, 1, "active-1"), (2, 0, "zero"), (5, 2, "behind-by-3")] do
      let (st, req, sigs) := makeBaseValid idx 2 tier 1000
      (acc, idx) := addVec s!"Rule 14a RootEpochRollback ({label}) active={activeEp} manifest={manEp} on {tier.toCanonicalString}"
        sigs { st with activeRootEpoch := activeEp } { req with manifestEpoch := manEp, intentRootEpoch := activeEp } acc idx

  -- 14b: StaleRootManifest (manifestEpoch > activeRootEpoch) across all 3 tiers (9 cases)
  for tier in [Tier.Low, Tier.Medium, Tier.High] do
    for (activeEp, manEp, label) in [(2, 3, "active+1"), (0, 1, "genesis+1"), (2, 10, "ahead-by-8")] do
      let (st, req, sigs) := makeBaseValid idx 2 tier 1000
      (acc, idx) := addVec s!"Rule 14b StaleRootManifest manifest ahead ({label}) active={activeEp} manifest={manEp} on {tier.toCanonicalString}"
        sigs { st with activeRootEpoch := activeEp } { req with manifestEpoch := manEp, intentRootEpoch := activeEp } acc idx

  -- 14c: RootEquivocation on High vs unaffected Low/Medium (6 cases)
  for tier in [Tier.Low, Tier.Medium, Tier.High] do
    for depth in [1, 3] do
      let (st, req, sigs) := makeBaseValid idx depth tier 1000
      (acc, idx) := addVec s!"Rule 14c rootEquivocated=true on {tier.toCanonicalString} depth={depth}"
        sigs { st with rootEquivocated := true } req acc idx

  -- 14d: RecoveryPending challenge window boundaries in checkpoint epochs (14 cases)
  for (pend, startEp, delayEp, curEp, label) in [
    (true, 100, 72, 100, "start-exact-deny"),
    (true, 100, 72, 171, "delay-minus-1-deny"),
    (true, 100, 72, 99, "checkpoint-before-start-deny"),
    (true, 100, 72, 172, "exact-delay-elapsed-permit"),
    (true, 100, 72, 200, "past-delay-permit"),
    (true, 100, 1, 100, "delay-1-start-deny"),
    (true, 100, 1, 101, "delay-1-elapsed-permit"),
    (true, 100, 0, 100, "delay-0-start-permit"),
    (true, 100, 0, 99, "delay-0-before-start-deny"),
    (false, 100, 72, 100, "not-pending-permit")
  ] do
    let (st, req, sigs) := makeBaseValid idx 2 .High 1000
    (acc, idx) := addVec s!"Rule 14d RecoveryPending High ({label}) start={startEp} delay={delayEp} cur={curEp}"
      sigs { st with recoveryPending := pend, recoveryStartEpoch := startEp, recoveryDelayEpochs := delayEp, currentCheckpointEpoch := curEp } req acc idx
  for tier in [Tier.Low, Tier.Medium] do
    for depth in [1, 2] do
      let (st, req, sigs) := makeBaseValid idx depth tier 1000
      (acc, idx) := addVec s!"Rule 14d pending recovery unaffected on {tier.toCanonicalString} depth={depth}"
        sigs { st with recoveryPending := true, recoveryStartEpoch := 180, recoveryDelayEpochs := 72, currentCheckpointEpoch := 200 } req acc idx

  -- 14e: Tier.High requires active intentRootEpoch; Tier.Low/Medium grandfather old-root chains until expiry (14 cases)
  for (tier, activeEp, intentEp, now, label) in [
    (Tier.High, 2, 1, 1000, "high-old-root-deny"),
    (Tier.High, 2, 0, 1000, "high-genesis-root-deny"),
    (Tier.High, 2, 3, 1000, "high-future-root-deny"),
    (Tier.High, 3, 3, 1000, "high-active-root-permit"),
    (Tier.Low, 2, 1, 1000, "low-grandfathered-prev-permit"),
    (Tier.Low, 2, 0, 1000, "low-grandfathered-genesis-permit"),
    (Tier.Low, 2, 1, 2001, "low-grandfathered-expired-deny"),
    (Tier.Low, 2, 3, 1000, "low-future-intent-root-deny"),
    (Tier.Medium, 2, 1, 1000, "medium-grandfathered-prev-permit"),
    (Tier.Medium, 2, 0, 1000, "medium-grandfathered-genesis-permit"),
    (Tier.Medium, 2, 1, 2001, "medium-grandfathered-expired-deny"),
    (Tier.Medium, 2, 3, 1000, "medium-future-intent-root-deny"),
    (Tier.High, 0, 0, 1000, "high-genesis-active-permit"),
    (Tier.Low, 5, 1, 1000, "low-grandfathered-multi-epoch-permit")
  ] do
    let (st, req, sigs) := makeBaseValid idx 2 tier now
    (acc, idx) := addVec s!"Rule 14e carry-forward ({label}) active={activeEp} intent={intentEp}"
      sigs { st with activeRootEpoch := activeEp } { req with manifestEpoch := activeEp, intentRootEpoch := intentEp } acc idx

  -- Precedence pairs for Wave 5 rules (10 cases: 13c > 14a > 14b > 14c > 14d > 14e > 15)
  let (stP, reqP, sigsP) := makeBaseValid idx 2 .High 1000
  let (attStaleP, sigStaleP) := buildPresence 301 reqP.invoker reqP.intentChallengeHash 800 true 94
  (acc, idx) := addVec "Precedence 13c>14a StaleUserPresence beats RootEpochRollback"
    (sigStaleP :: sigsP) stP { reqP with presence := some attStaleP, manifestEpoch := 1 } acc idx
  (acc, idx) := addVec "Precedence 14a>14c RootEpochRollback beats RootEquivocation"
    sigsP { stP with rootEquivocated := true } { reqP with manifestEpoch := 1 } acc idx
  (acc, idx) := addVec "Precedence 14a>14d RootEpochRollback beats RecoveryPending"
    sigsP { stP with recoveryPending := true, recoveryStartEpoch := 180, currentCheckpointEpoch := 200 } { reqP with manifestEpoch := 1 } acc idx
  (acc, idx) := addVec "Precedence 14a>15 RootEpochRollback beats PolicyForbid"
    sigsP stP { reqP with manifestEpoch := 1, policyForbidFlag := true } acc idx
  (acc, idx) := addVec "Precedence 14b>14c StaleRootManifest (manifest ahead) beats RootEquivocation"
    sigsP { stP with rootEquivocated := true } { reqP with manifestEpoch := 3 } acc idx
  (acc, idx) := addVec "Precedence 14c>14d RootEquivocation beats RecoveryPending"
    sigsP { stP with rootEquivocated := true, recoveryPending := true, recoveryStartEpoch := 180, currentCheckpointEpoch := 200 } reqP acc idx
  (acc, idx) := addVec "Precedence 14c>14e RootEquivocation beats StaleRootManifest (intentRootEpoch)"
    sigsP { stP with rootEquivocated := true } { reqP with intentRootEpoch := 1 } acc idx
  (acc, idx) := addVec "Precedence 14d>14e RecoveryPending beats StaleRootManifest (intentRootEpoch)"
    sigsP { stP with recoveryPending := true, recoveryStartEpoch := 180, currentCheckpointEpoch := 200 } { reqP with intentRootEpoch := 1 } acc idx
  (acc, idx) := addVec "Precedence 14d>15 RecoveryPending beats PolicyForbid"
    sigsP { stP with recoveryPending := true, recoveryStartEpoch := 180, currentCheckpointEpoch := 200 } { reqP with policyForbidFlag := true } acc idx
  (acc, idx) := addVec "Precedence 14e>15 StaleRootManifest (intentRootEpoch) beats PolicyForbid"
    sigsP stP { reqP with intentRootEpoch := 1, policyForbidFlag := true } acc idx

  return acc.reverse

/-! ### Seeded PRNG Fuzz Vectors (255 cases, seed = 20261214) -/

def buildFuzzVectors (count : Nat) (seed : UInt64) (startReqId : Nat) : List GoldenVector := Id.run do
  let mut rng : Rng := { state := seed }
  let mut acc : List GoldenVector := []
  for i in [0:count] do
    let reqId := startReqId + i
    let (tierIdx, r1) := rng.nextNat 3
    rng := r1
    let tier : Tier := match tierIdx with | 0 => .Low | 1 => .Medium | _ => .High
    let (depthRaw, r2) := rng.nextNat 8
    rng := r2
    let depth := if depthRaw == 0 then 0 else depthRaw -- 0..7
    let (maxDepthRaw, r3) := rng.nextNat 8
    rng := r3
    let maxDepth := maxDepthRaw + 1 -- 1..8
    let (quorumK, r4) := rng.nextNat 4
    rng := r4 -- 0..3
    let now : Timestamp := 1000
    let invoker : Did := 500
    let (ep, epSig) := baseEpoch 9001 10 0 900
    let mut sigs : List (Did × Hash) := [epSig]

    -- Build initial chain
    let (chain0, chainSigs0) :=
      if depth == 0 then ([], [])
      else buildValidChain depth invoker defaultScope 500 2000 (2000 + i * 20)
    let mut chain := chain0
    sigs := sigs ++ chainSigs0

    -- Inject random chain mutations with low per-fault probability so multi-fault & clean cases both appear
    let (mutBadStruct, r5) := rng.nextBool 1 18; rng := r5
    if mutBadStruct && !chain.isEmpty then
      let (p, r5b) := rng.nextNat chain.length; rng := r5b
      chain := modifyAt chain p (fun d => { d with parentCid := some 77777 })
      let (ch', cs') := resignChain chain
      chain := ch'; sigs := sigs ++ cs'

    let (mutCyclic, r6) := rng.nextBool 1 18; rng := r6
    if mutCyclic && chain.length >= 2 then
      let rootCid := (chain.head?.map (·.cid)).getD 2000
      chain := modifyAt chain (chain.length - 1) (fun d => { d with cid := rootCid })
      let (ch', cs') := resignChain chain
      chain := ch'; sigs := sigs ++ cs'

    let (mutBadSig, r7) := rng.nextBool 1 16; rng := r7
    if mutBadSig && !chain.isEmpty then
      let (p, r7b) := rng.nextNat chain.length; rng := r7b
      chain := modifyAt chain p (fun d => { d with sig := { d.sig with payloadHash := d.sig.payloadHash + 7 } })

    let (mutNotBefore, r8) := rng.nextBool 1 16; rng := r8
    if mutNotBefore && !chain.isEmpty then
      let (p, r8b) := rng.nextNat chain.length; rng := r8b
      chain := modifyAt chain p (fun d => { d with notBefore := 1050 })
      let (ch', cs') := resignChain chain
      chain := ch'; sigs := sigs ++ cs'

    let (mutExpired, r9) := rng.nextBool 1 16; rng := r9
    if mutExpired && !chain.isEmpty then
      let (p, r9b) := rng.nextNat chain.length; rng := r9b
      chain := modifyAt chain p (fun d => { d with expiry := 950 })
      let (ch', cs') := resignChain chain
      chain := ch'; sigs := sigs ++ cs'

    let (mutScopeEsc, r10) := rng.nextBool 1 15; rng := r10
    let mut rScope := reqScope
    if mutScopeEsc then
      rScope := [{ action := 1, resourceMask := 0x15 }]

    -- Revocations and equivocators
    let mut revCids : List Hash := []
    let (mutRevCid, r11) := rng.nextBool 1 16; rng := r11
    if mutRevCid && !chain.isEmpty then
      let (p, r11b) := rng.nextNat chain.length; rng := r11b
      match chain[p]? with
      | some d => revCids := [d.cid]
      | none => pure ()

    let mut revDids : List Did := []
    let (mutRevIss, r12) := rng.nextBool 1 16; rng := r12
    if mutRevIss then
      let (choice, r12b) := rng.nextNat 3; rng := r12b
      revDids := if choice == 0 then [invoker] else if choice == 1 then [100] else [201]

    let mut eqDids : List Did := []
    let (mutEq, r13) := rng.nextBool 1 16; rng := r13
    if mutEq then
      let (choice, r13b) := rng.nextNat 3; rng := r13b
      eqDids := if choice == 0 then [invoker] else if choice == 1 then [100] else [202]

    -- Anchor
    let (ancMode, r14) := rng.nextNat 10; rng := r14
    let anchor : Option Hash :=
      if ancMode == 0 then none
      else if ancMode == 1 then some 9999
      else some 9001

    -- Witnesses (0..4)
    let (wCount, r15) := rng.nextNat 5; rng := r15
    let mut witnesses : List WitnessReceipt := []
    for wi in [0:wCount] do
      let (wDidOff, r16) := rng.nextNat 5; rng := r16
      let wDid : Did := if wDidOff == 4 then 299 else 201 + wDidOff
      let (dist, r17) := rng.nextNat 360; rng := r17
      let (ageOff, r18) := rng.nextNat 75; rng := r18
      let wTs : Timestamp := if ageOff == 74 then 1005 else 1000 - ageOff
      let (wSigned, wSigEntry) := buildWitness wDid invoker 9001 dist wTs (100 + wi)
      let (wBadSig, r19) := rng.nextBool 1 20; rng := r19
      if wBadSig then
        witnesses := { wSigned with sig := { wSigned.sig with payloadHash := wSigned.sig.payloadHash + 3 } } :: witnesses
      else
        witnesses := wSigned :: witnesses
        sigs := wSigEntry :: sigs
    witnesses := witnesses.reverse

    let challenge : Hash := 80000 + reqId
    let (presMode, r20) := rng.nextNat 12; rng := r20
    let mut presence : Option UserPresenceAttestation := none
    if presMode != 0 then
      let (pAuthOff, r20a) := rng.nextNat 10; rng := r20a
      let pAuth : Did := if pAuthOff == 9 then 399 else if pAuthOff < 5 then 301 else 302
      let (pAgeOff, r20b) := rng.nextNat 75; rng := r20b
      let pTs : Timestamp := if pAgeOff == 74 then 1005 else 1000 - pAgeOff
      let (pUv, r20c) := rng.nextBool 9 10; rng := r20c
      let (pBadChal, r20d) := rng.nextBool 1 12; rng := r20d
      let pChal : Hash := if pBadChal then challenge + 1 else challenge
      let (pSigned, pSigEntry) := buildPresence pAuth invoker pChal pTs pUv (200 + i)
      let (pBadSig, r20e) := rng.nextBool 1 16; rng := r20e
      if pBadSig then
        presence := some { pSigned with sig := { pSigned.sig with payloadHash := pSigned.sig.payloadHash + 5 } }
      else
        presence := some pSigned
        sigs := pSigEntry :: sigs
    let (forbidFlag, r21) := rng.nextBool 1 10; rng := r21
    let (rm, rmSig) := baseRootManifest 2 100 50002
    sigs := rmSig :: sigs
    let (rootMode, r22) := rng.nextNat 20; rng := r22
    let activeRootEpoch : Nat := 2
    let manifestEpoch : Nat :=
      if rootMode == 0 then 1
      else if rootMode == 1 then 3
      else 2
    let intentRootEpoch : Nat :=
      if rootMode == 2 then 1
      else if rootMode == 3 then 3
      else 2
    let rootEquivocated : Bool := rootMode == 4
    let recoveryPending : Bool := rootMode == 5 || rootMode == 6
    let recoveryStartEpoch : Nat := if recoveryPending then 180 else 0
    let currentCheckpointEpoch : Nat := if rootMode == 6 then 260 else 200

    let st : NodeState := {
      localClock := now
      revokedCids := revCids
      revokedDids := revDids
      trustedWitnesses := [201, 202, 203, 204]
      trustedAuthenticators := [301, 302]
      knownEpochs := [ep]
      equivocators := eqDids
      quorumK := if quorumK == 0 then 0 else quorumK
      maxChainDepth := maxDepth
      radiusCm := 300
      maxWitnessAgeSec := 60
      maxPresenceAgeSec := 60
      activeRootEpoch := activeRootEpoch
      activeManifestHash := rm.manifestHash
      activeSuccessorCommitment := rm.successorCommitment
      rootEquivocated := rootEquivocated
      recoveryPending := recoveryPending
      recoveryStartEpoch := recoveryStartEpoch
      recoveryDelayEpochs := 72
      currentCheckpointEpoch := currentCheckpointEpoch
      lastVetoEpoch := none
      vetoCooldownEpochs := 24
      knownRootManifests := [rm]
    }
    let req : IntentRequest := {
      requestId := reqId
      invoker := invoker
      tier := tier
      requiredScope := rScope
      now := now
      chain := chain
      witnesses := witnesses
      causalAnchor := anchor
      intentChallengeHash := challenge
      presence := presence
      policyForbidFlag := forbidFlag
      intentRootEpoch := intentRootEpoch
      manifestEpoch := manifestEpoch
    }
    let vec := mkVector
      s!"fuzz-{pad3 (i + 1)}"
      "fuzz"
      s!"Seeded PRNG fuzz case #{i + 1} (tier={tier.toCanonicalString}, depth={depth}, quorumK={quorumK})"
      sigs st req
    acc := vec :: acc
  return acc.reverse

/-! ### Minimal Deterministic JSON Serializer -/

def escapeJsonString (s : String) : String :=
  s.foldl (fun acc c =>
    match c with
    | '"' => acc ++ "\\\""
    | '\\' => acc ++ "\\\\"
    | '\n' => acc ++ "\\n"
    | '\r' => acc ++ "\\r"
    | '\t' => acc ++ "\\t"
    | _ => acc.push c) ""

def jStr (s : String) : String := "\"" ++ escapeJsonString s ++ "\""
def jNat (n : Nat) : String := toString n
def jBool (b : Bool) : String := if b then "true" else "false"
def jArr (items : List String) : String := "[" ++ String.intercalate "," items ++ "]"
def jOptNat : Option Nat → String
  | none => "null"
  | some n => jNat n
def jOptStr : Option String → String
  | none => "null"
  | some s => jStr s

private def hexNibble (n : Nat) : Char :=
  match n % 16 with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3'
  | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'a' | 11 => 'b'
  | 12 => 'c' | 13 => 'd' | 14 => 'e' | _ => 'f'

/-- Format a 256-bit `Hash` (`h % 2^256`) as exactly 64 lowercase big-endian hex characters. -/
def hashToHex64 (h : Hash) : String :=
  let rec go (rem : Nat) (v : Nat) (acc : List Char) : String :=
    match rem with
    | 0 => String.ofList acc
    | k + 1 => go k (v / 16) (hexNibble (v % 16) :: acc)
  go 64 h []

def jHash (h : Hash) : String :=
  jStr (hashToHex64 h)

def jOptHash : Option Hash → String
  | none => "null"
  | some h => jHash h

def jScopeEntry (e : ScopeEntry) : String :=
  "{\"action\":" ++ jNat e.action ++ ",\"resourceMask\":" ++ jNat e.resourceMask ++ "}"

def jSig (s : Sig) : String :=
  "{\"signer\":" ++ jNat s.signer ++
  ",\"payloadHash\":" ++ jHash s.payloadHash ++
  ",\"tag\":" ++ jNat s.tag ++ "}"

def jOracleEntry (p : Did × Hash) : String :=
  "{\"signer\":" ++ jNat p.1 ++ ",\"payloadHash\":" ++ jHash p.2 ++ "}"

def jDelegation (d : Delegation) : String :=
  "{\"cid\":" ++ jHash d.cid ++
  ",\"issuer\":" ++ jNat d.issuer ++
  ",\"audience\":" ++ jNat d.audience ++
  ",\"scope\":" ++ jArr (d.scope.map jScopeEntry) ++
  ",\"notBefore\":" ++ jNat d.notBefore ++
  ",\"expiry\":" ++ jNat d.expiry ++
  ",\"parentCid\":" ++ jOptHash d.parentCid ++
  ",\"sig\":" ++ jSig d.sig ++ "}"

def jWitness (w : WitnessReceipt) : String :=
  "{\"witness\":" ++ jNat w.witness ++
  ",\"subject\":" ++ jNat w.subject ++
  ",\"epochHash\":" ++ jHash w.epochHash ++
  ",\"distanceCm\":" ++ jNat w.distanceCm ++
  ",\"timestamp\":" ++ jNat w.timestamp ++
  ",\"sig\":" ++ jSig w.sig ++ "}"

def jEpoch (e : EpochHeader) : String :=
  "{\"author\":" ++ jNat e.author ++
  ",\"seq\":" ++ jNat e.seq ++
  ",\"parents\":" ++ jArr (e.parents.map jHash) ++
  ",\"witnessCountersigs\":" ++ jArr (e.witnessCountersigs.map jWitness) ++
  ",\"timestamp\":" ++ jNat e.timestamp ++
  ",\"rootHash\":" ++ jHash e.rootHash ++
  ",\"sig\":" ++ jSig e.sig ++ "}"

def jUserPresence (a : UserPresenceAttestation) : String :=
  "{\"authenticator\":" ++ jNat a.authenticator ++
  ",\"subject\":" ++ jNat a.subject ++
  ",\"challengeHash\":" ++ jHash a.challengeHash ++
  ",\"attestedAt\":" ++ jNat a.attestedAt ++
  ",\"userVerified\":" ++ jBool a.userVerified ++
  ",\"sig\":" ++ jSig a.sig ++ "}"

def jOptUserPresence : Option UserPresenceAttestation → String
  | none => "null"
  | some a => jUserPresence a

def jGuardianEntry (g : GuardianEntry) : String :=
  "{\"did\":" ++ jNat g.did ++ ",\"gclass\":" ++ jStr g.gclass.toCanonicalString ++ "}"

def jRootManifest (m : RootManifest) : String :=
  "{\"epoch\":" ++ jNat m.epoch ++
  ",\"rootDid\":" ++ jNat m.rootDid ++
  ",\"manifestHash\":" ++ jHash m.manifestHash ++
  ",\"prevManifestHash\":" ++ jOptHash m.prevManifestHash ++
  ",\"successorCommitment\":" ++ jHash m.successorCommitment ++
  ",\"guardians\":" ++ jArr (m.guardians.map jGuardianEntry) ++
  ",\"guardianThreshold\":" ++ jNat m.guardianThreshold ++
  ",\"carriedDevices\":" ++ jArr (m.carriedDevices.map jNat) ++
  ",\"recoveryDelayEpochs\":" ++ jNat m.recoveryDelayEpochs ++
  ",\"vetoCooldownEpochs\":" ++ jNat m.vetoCooldownEpochs ++
  ",\"sig\":" ++ jSig m.sig ++ "}"

def jNodeState (st : NodeState) : String :=
  "{\"localClock\":" ++ jNat st.localClock ++
  ",\"revokedCids\":" ++ jArr (st.revokedCids.map jHash) ++
  ",\"revokedDids\":" ++ jArr (st.revokedDids.map jNat) ++
  ",\"trustedWitnesses\":" ++ jArr (st.trustedWitnesses.map jNat) ++
  ",\"trustedAuthenticators\":" ++ jArr (st.trustedAuthenticators.map jNat) ++
  ",\"knownEpochs\":" ++ jArr (st.knownEpochs.map jEpoch) ++
  ",\"equivocators\":" ++ jArr (st.equivocators.map jNat) ++
  ",\"quorumK\":" ++ jNat st.quorumK ++
  ",\"maxChainDepth\":" ++ jNat st.maxChainDepth ++
  ",\"radiusCm\":" ++ jNat st.radiusCm ++
  ",\"maxWitnessAgeSec\":" ++ jNat st.maxWitnessAgeSec ++
  ",\"maxPresenceAgeSec\":" ++ jNat st.maxPresenceAgeSec ++
  ",\"activeRootEpoch\":" ++ jNat st.activeRootEpoch ++
  ",\"activeManifestHash\":" ++ jHash st.activeManifestHash ++
  ",\"activeSuccessorCommitment\":" ++ jHash st.activeSuccessorCommitment ++
  ",\"rootEquivocated\":" ++ jBool st.rootEquivocated ++
  ",\"recoveryPending\":" ++ jBool st.recoveryPending ++
  ",\"recoveryStartEpoch\":" ++ jNat st.recoveryStartEpoch ++
  ",\"recoveryDelayEpochs\":" ++ jNat st.recoveryDelayEpochs ++
  ",\"currentCheckpointEpoch\":" ++ jNat st.currentCheckpointEpoch ++
  ",\"lastVetoEpoch\":" ++ jOptNat st.lastVetoEpoch ++
  ",\"vetoCooldownEpochs\":" ++ jNat st.vetoCooldownEpochs ++
  ",\"knownRootManifests\":" ++ jArr (st.knownRootManifests.map jRootManifest) ++ "}"

def jIntentRequest (req : IntentRequest) : String :=
  "{\"requestId\":" ++ jNat req.requestId ++
  ",\"invoker\":" ++ jNat req.invoker ++
  ",\"tier\":" ++ jStr req.tier.toCanonicalString ++
  ",\"requiredScope\":" ++ jArr (req.requiredScope.map jScopeEntry) ++
  ",\"now\":" ++ jNat req.now ++
  ",\"chain\":" ++ jArr (req.chain.map jDelegation) ++
  ",\"witnesses\":" ++ jArr (req.witnesses.map jWitness) ++
  ",\"causalAnchor\":" ++ jOptHash req.causalAnchor ++
  ",\"intentChallengeHash\":" ++ jHash req.intentChallengeHash ++
  ",\"presence\":" ++ jOptUserPresence req.presence ++
  ",\"policyForbidFlag\":" ++ jBool req.policyForbidFlag ++
  ",\"intentRootEpoch\":" ++ jNat req.intentRootEpoch ++
  ",\"manifestEpoch\":" ++ jNat req.manifestEpoch ++ "}"

def decisionKindString : Decision → String
  | .Permit => "Permit"
  | .Deny _ => "Deny"

def decisionDenyReasonString : Decision → Option String
  | .Permit => none
  | .Deny r => some r.toCanonicalString

def jPolicyReceipt (r : PolicyReceipt) : String :=
  "{\"requestId\":" ++ jNat r.requestId ++
  ",\"decision\":" ++ jStr (decisionKindString r.decision) ++
  ",\"denyReason\":" ++ jOptStr (decisionDenyReasonString r.decision) ++
  ",\"evaluatedAt\":" ++ jNat r.evaluatedAt ++
  ",\"verifiedWitnessCount\":" ++ jNat r.verifiedWitnessCount ++
  ",\"chainDepth\":" ++ jNat r.chainDepth ++
  ",\"causalAnchored\":" ++ jBool r.causalAnchored ++ "}"

def jGoldenVector (v : GoldenVector) : String :=
  "  {\"id\":" ++ jStr v.id ++
  ",\"category\":" ++ jStr v.category ++
  ",\"description\":" ++ jStr v.description ++
  ",\"validSignatures\":" ++ jArr (v.validSignatures.map jOracleEntry) ++
  ",\"state\":" ++ jNodeState v.state ++
  ",\"request\":" ++ jIntentRequest v.request ++
  ",\"expectedDecision\":" ++ jStr (decisionKindString v.expectedReceipt.decision) ++
  ",\"expectedDenyReason\":" ++ jOptStr (decisionDenyReasonString v.expectedReceipt.decision) ++
  ",\"expectedReceipt\":" ++ jPolicyReceipt v.expectedReceipt ++ "}"

def renderSuiteJson (seed : Nat) (vectors : List GoldenVector) : String :=
  let header :=
    "{\n" ++
    "  \"schemaVersion\": \"4.0.0\",\n" ++
    "  \"leanToolchain\": \"leanprover/lean4:v4.36.0\",\n" ++
    "  \"seed\": " ++ jNat seed ++ ",\n" ++
    "  \"vectorCount\": " ++ jNat vectors.length ++ ",\n" ++
    "  \"vectors\": [\n"
  let body := String.intercalate ",\n" (vectors.map jGoldenVector)
  header ++ body ++ "\n  ]\n}\n"

end DaemonSpec.Export

open DaemonSpec.Export in
def main (args : List String) : IO Unit := do
  let outPath := args.head?.getD "../vectors/lean_golden_vectors.json"
  let seed : UInt64 := 20261214
  let boundary0 := buildBoundaryVectors
  let boundaryRoot := buildRootRotationBoundaryVectors (boundary0.length + 1)
  let boundary := boundary0 ++ boundaryRoot
  let fuzz := buildFuzzVectors 270 seed (boundary.length + 1)
  let all := boundary ++ fuzz
  let json := renderSuiteJson seed.toNat all
  IO.FS.writeFile outPath json
  IO.println s!"Exported {all.length} deterministic golden vectors ({boundary.length} boundary + {fuzz.length} fuzz, seed={seed.toNat}) to {outPath}"
