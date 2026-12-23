import DaemonSpec.EnvelopeSpec
import DaemonSpec.SessionAutomata

/-!
# DaemonSpec.ExportProtocolVectors — Deterministic v0.0.6 Protocol Vector Generator

Exports `vectors/v006_protocol_vectors.json` conforming strictly to
`vectors/v006_protocol_schema.json` (`schemaVersion: "1.0.0"`), covering:
- `envelopeVectors`: fixed-size 256 B `BlindedEnvelope` sealing, epoch-AAD binding,
  and strict zero-padding rejection under deterministic `refStreamFn` / `refMacFn`.
- `authSessionVectors`: `AuthHydrationAutomaton` (`DAEMON_AUTH_ALPN`) warm/cold/hydrate
  traces, cache non-interference, bisimulation, and post-terminal absorption.
- `witnessSessionVectors`: `WitnessEchoAutomaton` (`DAEMON_WITNESS_ALPN`) timed echo
  bounds, channel-binding rejection, nonce checks, and at-most-once receipt linearity.
-/

namespace DaemonSpec.ExportProtocolVectors

open DaemonSpec

private def jsonEscape (s : String) : String :=
  s.foldl (fun acc c =>
    match c with
    | '"' => acc ++ "\\\""
    | '\\' => acc ++ "\\\\"
    | '\n' => acc ++ "\\n"
    | '\r' => acc ++ "\\r"
    | '\t' => acc ++ "\\t"
    | _ => acc.push c) ""

private def jsonStr (s : String) : String :=
  "\"" ++ jsonEscape s ++ "\""

private def jsonBool (b : Bool) : String :=
  if b then "true" else "false"

private def jsonNatList (xs : List Nat) : String :=
  "[" ++ String.intercalate ", " (xs.map toString) ++ "]"

private def refKey : Nat := 77
private def refNonce : List Nat := (List.range envelopeNonceBytes).map (fun i => (i * 11 + 3) % 256)

/-- Replace byte `idx` in `xs` with `val` if in bounds. -/
private def setByteAt (xs : List Nat) (idx val : Nat) : List Nat :=
  match xs, idx with
  | [], _ => []
  | _ :: rest, 0 => val :: rest
  | x :: rest, n + 1 => x :: setByteAt rest n val

private structure EnvCase where
  id : String
  description : String
  plaintext : List Nat
  sealEpoch : Nat
  openEpoch : Nat
  corruptPadIndex : Option Nat

private def envCases : List EnvCase :=
  [ { id := "env-01-min-1b-epoch0"
      description := "1-byte plaintext sealed and opened at epoch 0"
      plaintext := [42]
      sealEpoch := 0
      openEpoch := 0
      corruptPadIndex := none }
  , { id := "env-02-revocation-compact-epoch0"
      description := "Compact revocation-sized plaintext at epoch 0"
      plaintext := [1, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110]
      sealEpoch := 0
      openEpoch := 0
      corruptPadIndex := none }
  , { id := "env-03-max-214b-epoch3"
      description := "Maximum 214-byte plaintext sealed and opened at epoch 3"
      plaintext := (List.range 214).map (fun i => (i * 7 + 5) % 256)
      sealEpoch := 3
      openEpoch := 3
      corruptPadIndex := none }
  , { id := "env-04-epoch-aad-mismatch-0-vs-1"
      description := "Epoch-AAD mismatch: sealed at epoch 0, opened at epoch 1 must fail"
      plaintext := [1, 2, 3, 4, 5, 6, 7, 8]
      sealEpoch := 0
      openEpoch := 1
      corruptPadIndex := none }
  , { id := "env-05-epoch-aad-mismatch-2-vs-1"
      description := "Epoch-AAD mismatch: sealed at epoch 2, opened at epoch 1 must fail"
      plaintext := [5, 99, 100, 101, 102, 103]
      sealEpoch := 2
      openEpoch := 1
      corruptPadIndex := none }
  , { id := "env-06-corrupt-pad-first-byte"
      description := "Corrupted first zero-padding byte after plaintext must fail unpad"
      plaintext := [11, 22, 33, 44]
      sealEpoch := 1
      openEpoch := 1
      corruptPadIndex := some 5 }
  , { id := "env-07-corrupt-pad-last-byte"
      description := "Corrupted final zero-padding byte (index 214) must fail unpad"
      plaintext := [7, 8, 9]
      sealEpoch := 4
      openEpoch := 4
      corruptPadIndex := some 214 }
  , { id := "env-08-equal-length-class-short-vs-long"
      description := "Long 180-byte plaintext projects to identical 256 B wire class"
      plaintext := (List.range 180).map (fun i => (i * 13 + 1) % 256)
      sealEpoch := 5
      openEpoch := 5
      corruptPadIndex := none }
  ]

private def evalEnvCaseJson (c : EnvCase) : String :=
  let (wireLen, openRes) :=
    match sealEnvelope refStreamFn refMacFn refKey c.sealEpoch refNonce c.plaintext with
    | none => (0, none)
    | some env =>
        let envToOpen :=
          match c.corruptPadIndex with
          | none => env
          | some padIdx =>
              let stream := refStreamFn refKey envelopeVersion refNonce
              let dec := xorBytes env.ciphertext stream
              let badDec := setByteAt dec padIdx 0xFF
              let badCt := xorBytes badDec stream
              let badTag := refMacFn refKey c.sealEpoch envelopeVersion refNonce badCt
              { env with ciphertext := badCt, tag := badTag }
        (env.wireLen, openEnvelope refStreamFn refMacFn refKey c.openEpoch envToOpen)
  let expectedOpenOk := openRes.isSome
  let expectedPlainJson :=
    match openRes with
    | none => "null"
    | some p => jsonNatList p
  let corruptJson :=
    match c.corruptPadIndex with
    | none => "null"
    | some idx => toString idx
  "    {\n" ++
  "      \"id\": " ++ jsonStr c.id ++ ",\n" ++
  "      \"description\": " ++ jsonStr c.description ++ ",\n" ++
  "      \"plaintext\": " ++ jsonNatList c.plaintext ++ ",\n" ++
  "      \"sealEpoch\": " ++ toString c.sealEpoch ++ ",\n" ++
  "      \"openEpoch\": " ++ toString c.openEpoch ++ ",\n" ++
  "      \"corruptPadIndex\": " ++ corruptJson ++ ",\n" ++
  "      \"expectedWireLen\": " ++ toString wireLen ++ ",\n" ++
  "      \"expectedOpenOk\": " ++ jsonBool expectedOpenOk ++ ",\n" ++
  "      \"expectedPlaintext\": " ++ expectedPlainJson ++ "\n" ++
  "    }"

private structure AuthCase where
  id : String
  description : String
  initialCache : List CidId
  events : List AuthEvent

private def authCases : List AuthCase :=
  [ { id := "auth-01-warm-cache-hit-permit"
      description := "Warm bundle with all CIDs cached permits immediately without cache mutation"
      initialCache := [101, 202]
      events := [.recvWarm [101, 202] true] }
  , { id := "auth-02-warm-cache-hit-deny"
      description := "Warm bundle with all CIDs cached denies cleanly without cache mutation"
      initialCache := [101, 202]
      events := [.recvWarm [101, 202] false] }
  , { id := "auth-03-warm-hydrate-permit-bisim"
      description := "Warm bundle cache miss followed by valid hydration permits and commits missing CIDs"
      initialCache := [101]
      events :=
        [ .recvWarm [101, 202, 303] true
        , .recvHydrate [{ claimedCid := 202, actualDigest := 202 }, { claimedCid := 303, actualDigest := 303 }] ] }
  , { id := "auth-04-cold-permit-bisim"
      description := "Cold bundle permits and commits exact same cache CIDs as hydrated warm flow"
      initialCache := [101]
      events := [.recvCold [101, 202, 303] true] }
  , { id := "auth-05-warm-hydrate-digest-mismatch"
      description := "Digest mismatch on hydration blob denies with zero cache mutation"
      initialCache := [101]
      events :=
        [ .recvWarm [101, 202] true
        , .recvHydrate [{ claimedCid := 202, actualDigest := 999 }] ] }
  , { id := "auth-06-warm-hydrate-count-mismatch"
      description := "Wrong blob count on hydration denies with zero cache mutation"
      initialCache := [101]
      events :=
        [ .recvWarm [101, 202, 303] true
        , .recvHydrate [{ claimedCid := 202, actualDigest := 202 }] ] }
  , { id := "auth-07-warm-hydrate-admit-deny"
      description := "Valid hydration blobs with admit=Deny must not mutate cache"
      initialCache := [101]
      events :=
        [ .recvWarm [101, 202] false
        , .recvHydrate [{ claimedCid := 202, actualDigest := 202 }] ] }
  , { id := "auth-08-cold-deny-no-cache-write"
      description := "Cold bundle denied leaves cache strictly invariant"
      initialCache := [101]
      events := [.recvCold [101, 202] false] }
  , { id := "auth-09-unexpected-event-while-awaiting"
      description := "Unexpected frame while awaiting hydration terminates deny with zero cache write"
      initialCache := [101]
      events := [.recvWarm [101, 202] true, .recvUnexpected] }
  , { id := "auth-10-terminated-absorbing"
      description := "Post-terminal hydration or cold events are strictly absorbed"
      initialCache := [101]
      events := [.recvCold [101, 202] false, .recvCold [101, 202] true, .recvHydrate [{ claimedCid := 202, actualDigest := 202 }]] }
  ]

private def authEventJson : AuthEvent → String
  | .recvWarm reqCids permit =>
      "{ \"kind\": \"RecvWarm\", \"requiredCids\": " ++ jsonNatList reqCids ++
      ", \"admitPermits\": " ++ jsonBool permit ++ " }"
  | .recvCold reqCids permit =>
      "{ \"kind\": \"RecvCold\", \"requiredCids\": " ++ jsonNatList reqCids ++
      ", \"admitPermits\": " ++ jsonBool permit ++ " }"
  | .recvHydrate blobs =>
      let blobsJson :=
        "[" ++ String.intercalate ", " (blobs.map fun b =>
          "{ \"claimedCid\": " ++ toString b.claimedCid ++
          ", \"actualDigest\": " ++ toString b.actualDigest ++ " }") ++ "]"
      "{ \"kind\": \"RecvHydrate\", \"providedBlobs\": " ++ blobsJson ++ " }"
  | .recvUnexpected =>
      "{ \"kind\": \"RecvUnexpected\" }"

private def evalAuthCaseJson (c : AuthCase) : String :=
  let finalM := authRun (initAuth c.initialCache) c.events
  let mutated := finalM.cache != c.initialCache
  let permit := finalM.state == .terminated true
  let evsJson := "[" ++ String.intercalate ", " (c.events.map authEventJson) ++ "]"
  "    {\n" ++
  "      \"id\": " ++ jsonStr c.id ++ ",\n" ++
  "      \"description\": " ++ jsonStr c.description ++ ",\n" ++
  "      \"initialCacheCids\": " ++ jsonNatList c.initialCache ++ ",\n" ++
  "      \"events\": " ++ evsJson ++ ",\n" ++
  "      \"expectedFinalState\": " ++ jsonStr finalM.state.toCanonicalString ++ ",\n" ++
  "      \"expectedCacheCids\": " ++ jsonNatList finalM.cache ++ ",\n" ++
  "      \"expectedCacheMutated\": " ++ jsonBool mutated ++ ",\n" ++
  "      \"expectedPermit\": " ++ jsonBool permit ++ "\n" ++
  "    }"

private structure WitnessCase where
  id : String
  description : String
  maxBoundRttNs : Nat
  events : List WitnessEvent

private def witnessCases : List WitnessCase :=
  [ { id := "wit-01-valid-receipt-within-bound"
      description := "Valid challenge, echo issue, and in-bound nonce echo emits exactly one receipt"
      maxBoundRttNs := 500000000
      events :=
        [ .recvChallenge true true
        , .issueEcho 1 9001 1000
        , .recvEchoResponse 9001 1500000 ] }
  , { id := "wit-02-boundary-exact-max-rtt"
      description := "Echo response at exact t1 - t0 == maxBoundRttNs succeeds with receipt"
      maxBoundRttNs := 500000
      events :=
        [ .recvChallenge true true
        , .issueEcho 2 7777 100000
        , .recvEchoResponse 7777 600000 ] }
  , { id := "wit-03-excess-rtt-timeout"
      description := "Echo response exceeding maxBoundRttNs by 1 ns fails with BoundTimeout"
      maxBoundRttNs := 500000
      events :=
        [ .recvChallenge true true
        , .issueEcho 3 7777 100000
        , .recvEchoResponse 7777 600001 ] }
  , { id := "wit-04-non-monotonic-clock-timeout"
      description := "Non-monotonic timestamp t1 < t0 fails with BoundTimeout"
      maxBoundRttNs := 500000
      events :=
        [ .recvChallenge true true
        , .issueEcho 4 7777 100000
        , .recvEchoResponse 7777 99999 ] }
  , { id := "wit-05-wrong-echo-nonce"
      description := "Mismatched echo nonce terminates with MalformedProtocol and 0 receipts"
      maxBoundRttNs := 500000
      events :=
        [ .recvChallenge true true
        , .issueEcho 5 7777 100000
        , .recvEchoResponse 8888 100050 ] }
  , { id := "wit-06-channel-binding-mismatch"
      description := "Failed channel binding terminates immediately with RejectedChannelBinding"
      maxBoundRttNs := 500000
      events := [.recvChallenge false true] }
  , { id := "wit-07-subject-policy-rejected"
      description := "Revoked or equivocating subject terminates with RejectedPolicy"
      maxBoundRttNs := 500000
      events := [.recvChallenge true false] }
  , { id := "wit-08-duplicate-response-absorbed"
      description := "Replay echo response after Receipt is strictly absorbed (receiptCount stays 1)"
      maxBoundRttNs := 500000
      events :=
        [ .recvChallenge true true
        , .issueEcho 6 4242 1000
        , .recvEchoResponse 4242 2000
        , .recvEchoResponse 4242 2500 ] }
  , { id := "wit-09-out-of-order-issue-from-idle"
      description := "Issuing echo before challenge verification terminates with MalformedProtocol"
      maxBoundRttNs := 500000
      events := [.issueEcho 7 1234 1000] }
  , { id := "wit-10-unexpected-while-echo-issued"
      description := "Unexpected frame while awaiting echo response terminates with MalformedProtocol"
      maxBoundRttNs := 500000
      events := [.recvChallenge true true, .issueEcho 8 5555 1000, .recvUnexpected] }
  ]

private def witnessEventJson : WitnessEvent → String
  | .recvChallenge cb ok =>
      "{ \"kind\": \"RecvChallenge\", \"channelBindingOk\": " ++ jsonBool cb ++
      ", \"subjectValid\": " ++ jsonBool ok ++ " }"
  | .issueEcho counter nonce t0 =>
      "{ \"kind\": \"IssueEcho\", \"echoCounter\": " ++ toString counter ++
      ", \"echoNonce\": " ++ toString nonce ++ ", \"t0\": " ++ toString t0 ++ " }"
  | .recvEchoResponse rn t1 =>
      "{ \"kind\": \"RecvEchoResponse\", \"respNonce\": " ++ toString rn ++
      ", \"t1\": " ++ toString t1 ++ " }"
  | .recvUnexpected =>
      "{ \"kind\": \"RecvUnexpected\" }"

private def evalWitnessCaseJson (c : WitnessCase) : String :=
  let finalM := witnessRun (initWitness c.maxBoundRttNs) c.events
  let evsJson := "[" ++ String.intercalate ", " (c.events.map witnessEventJson) ++ "]"
  "    {\n" ++
  "      \"id\": " ++ jsonStr c.id ++ ",\n" ++
  "      \"description\": " ++ jsonStr c.description ++ ",\n" ++
  "      \"maxBoundRttNs\": " ++ toString c.maxBoundRttNs ++ ",\n" ++
  "      \"events\": " ++ evsJson ++ ",\n" ++
  "      \"expectedFinalState\": " ++ jsonStr finalM.state.toCanonicalString ++ ",\n" ++
  "      \"expectedReceiptCount\": " ++ toString finalM.receiptCount ++ ",\n" ++
  "      \"expectedOutcome\": " ++ jsonStr finalM.outcome.toCanonicalString ++ "\n" ++
  "    }"

def renderProtocolVectorsJson : String :=
  let total := envCases.length + authCases.length + witnessCases.length
  "{\n" ++
  "  \"schemaVersion\": \"1.0.0\",\n" ++
  "  \"leanToolchain\": \"leanprover/lean4:v4.36.0\",\n" ++
  "  \"vectorCount\": " ++ toString total ++ ",\n" ++
  "  \"envelopeVectors\": [\n" ++
  String.intercalate ",\n" (envCases.map evalEnvCaseJson) ++ "\n" ++
  "  ],\n" ++
  "  \"authSessionVectors\": [\n" ++
  String.intercalate ",\n" (authCases.map evalAuthCaseJson) ++ "\n" ++
  "  ],\n" ++
  "  \"witnessSessionVectors\": [\n" ++
  String.intercalate ",\n" (witnessCases.map evalWitnessCaseJson) ++ "\n" ++
  "  ]\n" ++
  "}\n"

end DaemonSpec.ExportProtocolVectors

def main (args : List String) : IO Unit := do
  let outPath :=
    match args with
    | p :: _ => p
    | [] => "../vectors/v006_protocol_vectors.json"
  IO.FS.writeFile outPath DaemonSpec.ExportProtocolVectors.renderProtocolVectorsJson
  IO.println s!"Exported v0.0.6 protocol vectors to {outPath}"
