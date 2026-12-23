import DaemonSpec.DolevYao

/-!
# DaemonSpec.SessionAutomata — Constructive Protocol Session Mealy Automata

Pure deterministic Mealy automata modeling `DAEMON_AUTH_ALPN` (`handler.rs`) and
`DAEMON_WITNESS_ALPN` (`witness.rs`), aligned 1:1 with `vectors/v006_protocol_schema.json`.
-/

namespace DaemonSpec

/-! ### Part 1: `AuthHydrationAutomaton` (`DAEMON_AUTH_ALPN`) -/

abbrev CidId := Nat

structure ProvidedBlob where
  claimedCid : CidId
  actualDigest : CidId
  deriving Repr, DecidableEq

inductive AuthEvent where
  | recvWarm (requiredCids : List CidId) (admitPermits : Bool)
  | recvCold (requiredCids : List CidId) (admitPermits : Bool)
  | recvHydrate (providedBlobs : List ProvidedBlob)
  | recvUnexpected
  deriving Repr, DecidableEq

inductive AuthState where
  | idle
  | awaitingHydration (requiredCids : List CidId) (missingCids : List CidId) (pendingAdmitPermits : Bool)
  | terminated (permit : Bool)
  deriving Repr, DecidableEq

def AuthState.toCanonicalString : AuthState → String
  | .idle => "Idle" | .awaitingHydration _ _ _ => "AwaitingHydration"
  | .terminated true => "TerminatedPermit" | .terminated false => "TerminatedDeny"

structure AuthMachine where
  state : AuthState
  cache : List CidId
  deriving Repr, DecidableEq

def initAuth (cache : List CidId) : AuthMachine := { state := .idle, cache := cache }

def appendUniqueCid (acc : List CidId) (c : CidId) : List CidId :=
  if acc.contains c then acc else acc ++ [c]

def unionCids (cache reqCids : List CidId) : List CidId := reqCids.foldl appendUniqueCid cache

def missingCids (cache reqCids : List CidId) : List CidId :=
  reqCids.foldl (fun acc c => if cache.contains c || acc.contains c then acc else acc ++ [c]) []

def allBlobsValidForMissing (missing : List CidId) (blobs : List ProvidedBlob) : Bool :=
  (blobs.length == missing.length) &&
  blobs.all (fun b => b.actualDigest == b.claimedCid) &&
  missing.all (fun m => blobs.any (fun b => b.claimedCid == m))

def authStep (m : AuthMachine) (ev : AuthEvent) : AuthMachine :=
  match m.state with
  | .terminated _ => m
  | .idle =>
      match ev with
      | .recvCold reqCids permit =>
          if permit then { state := .terminated true, cache := unionCids m.cache reqCids }
          else { state := .terminated false, cache := m.cache }
      | .recvWarm reqCids permit =>
          let missing := missingCids m.cache reqCids
          if missing.isEmpty then
            if permit then { state := .terminated true, cache := m.cache }
            else { state := .terminated false, cache := m.cache }
          else { state := .awaitingHydration reqCids missing permit, cache := m.cache }
      | .recvHydrate _ | .recvUnexpected => { state := .terminated false, cache := m.cache }
  | .awaitingHydration reqCids missing permit =>
      match ev with
      | .recvHydrate blobs =>
          if allBlobsValidForMissing missing blobs && permit then
            { state := .terminated true, cache := unionCids m.cache reqCids }
          else { state := .terminated false, cache := m.cache }
      | _ => { state := .terminated false, cache := m.cache }

def authRun (m : AuthMachine) (evs : List AuthEvent) : AuthMachine := evs.foldl authStep m

private theorem contains_append {α : Type} [BEq α] (xs ys : List α) (a : α) :
    (xs ++ ys).contains a = (xs.contains a || ys.contains a) := by
  change (xs ++ ys).elem a = (xs.elem a || ys.elem a)
  induction xs with
  | nil => rfl
  | cons x rest ih =>
      change (match a == x with | true => true | false => (rest ++ ys).elem a) =
        ((match a == x with | true => true | false => rest.elem a) || ys.elem a)
      cases (a == x) with | true => rfl | false => exact ih

private theorem foldl_appendUniqueCid_eq_append (cache : List CidId) :
    ∀ (reqCids acc : List CidId),
      reqCids.foldl appendUniqueCid (cache ++ acc) =
      cache ++ reqCids.foldl (fun a c => if cache.contains c || a.contains c then a else a ++ [c]) acc
  | [], _ => rfl
  | c :: rest, acc => by
      change rest.foldl appendUniqueCid (appendUniqueCid (cache ++ acc) c) =
        cache ++ rest.foldl (fun a x => if cache.contains x || a.contains x then a else a ++ [x])
          (if cache.contains c || acc.contains c then acc else acc ++ [c])
      unfold appendUniqueCid; rw [contains_append cache acc c]
      cases (cache.contains c || acc.contains c) with
      | true => rw [ite_true_eq rfl, ite_true_eq rfl]; exact foldl_appendUniqueCid_eq_append cache rest acc
      | false =>
          rw [ite_false_eq (fun hc => nomatch hc), ite_false_eq (fun hc => nomatch hc), List.append_assoc]
          exact foldl_appendUniqueCid_eq_append cache rest (acc ++ [c])

/-- **Theorem 1 (`auth_hydration_cache_non_interference_mismatch`)** — Digest/count mismatch fails closed with zero cache mutation. -/
theorem auth_hydration_cache_non_interference_mismatch
    (cache reqCids missing : List CidId) (permit : Bool) (blobs : List ProvidedBlob)
    (hAwait : (authStep { state := .idle, cache := cache } (.recvWarm reqCids permit)).state =
      .awaitingHydration reqCids missing permit)
    (hBad : allBlobsValidForMissing missing blobs = false) :
    let m1 := authStep { state := .idle, cache := cache } (.recvWarm reqCids permit)
    let m2 := authStep m1 (.recvHydrate blobs)
    m2.cache = cache ∧ m2.state = .terminated false := by
  have hm1 : authStep { state := .idle, cache := cache } (.recvWarm reqCids permit) =
      { state := .awaitingHydration reqCids missing permit, cache := cache } := by
    unfold authStep at hAwait ⊢; dsimp only at hAwait ⊢
    cases hEmp : (missingCids cache reqCids).isEmpty with
    | true => rw [hEmp, ite_true_eq rfl] at hAwait; cases permit <;> cases hAwait
    | false =>
        rw [hEmp, ite_false_eq (fun h => nomatch h)] at hAwait; rw [ite_false_eq (fun h => nomatch h)]
        dsimp only at hAwait; injection hAwait with _ hMiss _; rw [hMiss]
  dsimp only; rw [hm1]; unfold authStep; dsimp only; rw [hBad]; exact ⟨rfl, rfl⟩

/-- **Theorem 2 (`auth_hydration_cache_non_interference_deny`)** — Denied admission leaves `cache` invariant on Warm+Hydrate and Cold paths. -/
theorem auth_hydration_cache_non_interference_deny
    (cache reqCids : List CidId) (blobs : List ProvidedBlob) :
    (authRun { state := .idle, cache := cache } [.recvWarm reqCids false, .recvHydrate blobs]).cache = cache ∧
    (authRun { state := .idle, cache := cache } [.recvWarm reqCids false, .recvHydrate blobs]).state = .terminated false ∧
    (authStep { state := .idle, cache := cache } (.recvCold reqCids false)).cache = cache ∧
    (authStep { state := .idle, cache := cache } (.recvCold reqCids false)).state = .terminated false := by
  have hRun : authRun { state := .idle, cache := cache } [.recvWarm reqCids false, .recvHydrate blobs] =
      { state := .terminated false, cache := cache } := by
    unfold authRun
    change authStep (authStep { state := .idle, cache := cache } (.recvWarm reqCids false)) (.recvHydrate blobs) = _
    unfold authStep; dsimp only
    cases (missingCids cache reqCids).isEmpty with
    | true => rw [ite_true_eq rfl]; rfl
    | false => rw [ite_false_eq (fun h => nomatch h)]; dsimp only; rw [Bool.and_false]; rfl
  exact ⟨congrArg (·.cache) hRun, congrArg (·.state) hRun, rfl, rfl⟩

/-- **Theorem 3 (`auth_hydrated_cold_bisimulation`)** — Warm+Hydrated and Cold permit paths produce identical state and CID cache. -/
theorem auth_hydrated_cold_bisimulation
    (cache reqCids : List CidId) (blobs : List ProvidedBlob)
    (hValid : allBlobsValidForMissing (missingCids cache reqCids) blobs = true) :
    (missingCids cache reqCids ≠ [] →
      authRun { state := .idle, cache := cache } [.recvWarm reqCids true, .recvHydrate blobs] =
      authStep { state := .idle, cache := cache } (.recvCold reqCids true)) ∧
    (missingCids cache reqCids = [] →
      let mWarm := authStep { state := .idle, cache := cache } (.recvWarm reqCids true)
      let mCold := authStep { state := .idle, cache := cache } (.recvCold reqCids true)
      mWarm = mCold ∧ mWarm.state = .terminated true ∧ (∀ c, c ∈ mWarm.cache ↔ c ∈ mCold.cache)) := by
  constructor
  · intro hNe; unfold authRun
    change authStep (authStep { state := .idle, cache := cache } (.recvWarm reqCids true)) (.recvHydrate blobs) = _
    unfold authStep; dsimp only
    cases hMiss : missingCids cache reqCids with
    | nil => exact absurd hMiss hNe
    | cons _ _ =>
        rw [hMiss] at hValid; dsimp only [List.isEmpty]
        rw [ite_false_eq (fun h => nomatch h)]; dsimp only; rw [hValid]; rfl
  · intro hNil
    have hUnion : unionCids cache reqCids = cache := by
      have h := foldl_appendUniqueCid_eq_append cache reqCids []
      rw [List.append_nil] at h
      exact h.trans (by change cache ++ missingCids cache reqCids = cache; rw [hNil, List.append_nil])
    dsimp only; unfold authStep; dsimp only; rw [hNil]
    dsimp only [List.isEmpty]; rw [ite_true_eq rfl, hUnion]; exact ⟨rfl, rfl, fun _ => Iff.rfl⟩

/-! ### Part 2: `WitnessEchoAutomaton` (`DAEMON_WITNESS_ALPN`) -/

inductive WitnessOutcome where
  | none | receipt | rejectedChannelBinding | rejectedPolicy | boundTimeout | malformedProtocol
  deriving Repr, DecidableEq

def WitnessOutcome.toCanonicalString : WitnessOutcome → String
  | .none => "None" | .receipt => "Receipt"
  | .rejectedChannelBinding => "RejectedChannelBinding" | .rejectedPolicy => "RejectedPolicy"
  | .boundTimeout => "BoundTimeout" | .malformedProtocol => "MalformedProtocol"

inductive WitnessState where
  | idle | challengeVerified
  | echoIssued (echoCounter echoNonce t0 : Nat)
  | terminated (outcome : WitnessOutcome)
  deriving Repr, DecidableEq

def WitnessState.toCanonicalString : WitnessState → String
  | .idle => "Idle" | .challengeVerified => "ChallengeVerified"
  | .echoIssued _ _ _ => "EchoIssued" | .terminated _ => "Terminated"

inductive WitnessEvent where
  | recvChallenge (channelBindingOk subjectValid : Bool)
  | issueEcho (echoCounter echoNonce t0 : Nat)
  | recvEchoResponse (respNonce t1 : Nat)
  | recvUnexpected
  deriving Repr, DecidableEq

structure WitnessMachine where
  maxBoundRttNs : Nat
  state : WitnessState
  receiptCount : Nat
  issuedCounter : Option Nat
  lastEchoT0 : Option Nat
  lastEchoT1 : Option Nat
  deriving Repr, DecidableEq

def initWitness (maxBoundRttNs : Nat) : WitnessMachine :=
  { maxBoundRttNs := maxBoundRttNs, state := .idle, receiptCount := 0,
    issuedCounter := none, lastEchoT0 := none, lastEchoT1 := none }

def WitnessMachine.outcome (m : WitnessMachine) : WitnessOutcome :=
  match m.state with | .terminated o => o | _ => .none

def witnessStep (m : WitnessMachine) (ev : WitnessEvent) : WitnessMachine :=
  match m.state with
  | .terminated _ => m
  | .idle => match ev with
      | .recvChallenge cb ok =>
          if !cb then { m with state := .terminated .rejectedChannelBinding }
          else if !ok then { m with state := .terminated .rejectedPolicy }
          else { m with state := .challengeVerified }
      | _ => { m with state := .terminated .malformedProtocol }
  | .challengeVerified => match ev with
      | .issueEcho c n t0 => { m with state := .echoIssued c n t0, issuedCounter := some c, lastEchoT0 := some t0 }
      | _ => { m with state := .terminated .malformedProtocol }
  | .echoIssued _ echoNonce t0 => match ev with
      | .recvEchoResponse respNonce t1 =>
          if respNonce != echoNonce then { m with state := .terminated .malformedProtocol }
          else if t1 < t0 ∨ t1 - t0 > m.maxBoundRttNs then { m with state := .terminated .boundTimeout }
          else { m with state := .terminated .receipt, receiptCount := m.receiptCount + 1, lastEchoT1 := some t1 }
      | _ => { m with state := .terminated .malformedProtocol }

def witnessRun (m : WitnessMachine) (evs : List WitnessEvent) : WitnessMachine := evs.foldl witnessStep m

def WitnessInvariant (maxRtt : Nat) (m : WitnessMachine) : Prop :=
  m.maxBoundRttNs = maxRtt ∧
  match m.state with
  | .idle | .challengeVerified => m.receiptCount = 0
  | .echoIssued _ _ t0 => m.receiptCount = 0 ∧ m.lastEchoT0 = some t0
  | .terminated .receipt =>
      m.receiptCount = 1 ∧ ∃ t0 t1 : Nat, m.lastEchoT0 = some t0 ∧ m.lastEchoT1 = some t1 ∧ t0 ≤ t1 ∧ t1 - t0 ≤ maxRtt
  | .terminated _ => m.receiptCount = 0

private theorem witnessStep_preserves_invariant
    {maxRtt : Nat} {m : WitnessMachine} (hInv : WitnessInvariant maxRtt m) (ev : WitnessEvent) :
    WitnessInvariant maxRtt (witnessStep m ev) := by
  let ⟨hMax, hSt⟩ := hInv
  unfold witnessStep
  cases hM : m.state with
  | terminated _ => rw [hM] at hSt; exact ⟨hMax, by rw [hM]; exact hSt⟩
  | idle =>
      rw [hM] at hSt
      cases ev with | recvChallenge cb ok => cases cb <;> cases ok <;> exact ⟨hMax, hSt⟩ | _ => exact ⟨hMax, hSt⟩
  | challengeVerified =>
      rw [hM] at hSt
      cases ev with | issueEcho _ _ _ => exact ⟨hMax, hSt, rfl⟩ | _ => exact ⟨hMax, hSt⟩
  | echoIssued _ echoNonce t0 =>
      rw [hM] at hSt; let ⟨hRc, hT0⟩ := hSt
      cases ev with
      | recvEchoResponse respNonce t1 =>
          dsimp only
          cases (respNonce != echoNonce) with
          | true => rw [ite_true_eq rfl]; exact ⟨hMax, hRc⟩
          | false =>
              rw [ite_false_eq (fun h => nomatch h)]
              by_cases hOut : t1 < t0 ∨ t1 - t0 > m.maxBoundRttNs
              · rw [ite_true_eq hOut]; exact ⟨hMax, hRc⟩
              · rw [ite_false_eq hOut]
                exact ⟨hMax, by change m.receiptCount + 1 = 1; rw [hRc], t0, t1, hT0, rfl,
                  Nat.le_of_not_lt (fun h => hOut (.inl h)), hMax ▸ Nat.le_of_not_lt (fun h => hOut (.inr h))⟩
      | _ => exact ⟨hMax, hRc⟩

private theorem witnessRun_preserves_invariant {maxRtt : Nat} :
    ∀ (evs : List WitnessEvent) (m : WitnessMachine),
      WitnessInvariant maxRtt m → WitnessInvariant maxRtt (witnessRun m evs)
  | [], _, hInv => hInv
  | ev :: rest, _, hInv => witnessRun_preserves_invariant rest _ (witnessStep_preserves_invariant hInv ev)

private theorem witnessRun_terminated_absorbing :
    ∀ (evs : List WitnessEvent) (m : WitnessMachine) (o : WitnessOutcome),
      m.state = .terminated o → witnessRun m evs = m
  | [], _, _, _ => rfl
  | ev :: rest, m, o, hTerm => by
      change witnessRun (witnessStep m ev) rest = m
      have hEq : witnessStep m ev = m := by unfold witnessStep; rw [hTerm]
      rw [hEq]; exact witnessRun_terminated_absorbing rest m o hTerm

/-- **Theorem 4 (`witness_receipt_at_most_once`)** — Single-shot linearity and terminal absorption. -/
theorem witness_receipt_at_most_once (maxRtt : Nat) (evs : List WitnessEvent) :
    (witnessRun (initWitness maxRtt) evs).receiptCount ≤ 1 ∧
    ∀ (o : WitnessOutcome) (tail : List WitnessEvent),
      (witnessRun (initWitness maxRtt) evs).state = .terminated o →
      witnessRun (witnessRun (initWitness maxRtt) evs) tail = witnessRun (initWitness maxRtt) evs := by
  let ⟨_, hSt⟩ := witnessRun_preserves_invariant evs (initWitness maxRtt) ⟨rfl, rfl⟩
  refine ⟨?_, fun o tail hTerm => witnessRun_terminated_absorbing tail _ o hTerm⟩
  cases hCur : (witnessRun (initWitness maxRtt) evs).state with
  | idle | challengeVerified => rw [hCur] at hSt; rw [hSt]; exact Nat.zero_le 1
  | echoIssued _ _ _ => rw [hCur] at hSt; rw [hSt.1]; exact Nat.zero_le 1
  | terminated o =>
      rw [hCur] at hSt
      cases o with | receipt => rw [hSt.1]; exact Nat.le_refl 1 | _ => rw [hSt]; exact Nat.zero_le 1

/-- **Theorem 5 (`witness_receipt_temporal_monotonicity`)** — Distance-bounding RTT soundness. -/
theorem witness_receipt_temporal_monotonicity (maxRtt : Nat) (evs : List WitnessEvent)
    (hRec : (witnessRun (initWitness maxRtt) evs).state = .terminated .receipt) :
    let m' := witnessRun (initWitness maxRtt) evs
    ∃ t0 t1 : Nat, m'.lastEchoT0 = some t0 ∧ m'.lastEchoT1 = some t1 ∧ t0 ≤ t1 ∧ t1 - t0 ≤ maxRtt := by
  let ⟨_, hSt⟩ := witnessRun_preserves_invariant evs (initWitness maxRtt) ⟨rfl, rfl⟩
  rw [hRec] at hSt; exact hSt.2

end DaemonSpec
