#![forbid(unsafe_code)]
//! Zero-dependency Gate 4e compiled Verus parity harness.
//!
//! Links directly against the `verus --compile` artifact (`libmesh_verus.rlib`) and
//! executes the exact verified Rust functions against:
//! 1. All 632 golden vectors in `vectors/lean_golden_vectors.json` (`schemaVersion 4.0.0`)
//!    via `mesh_verus::kernel_proofs` (`valid_chain`, `admit_guards`, `admit_high_tier_guards`)
//!    plus boundary parity checks for `valid_root_transition`.
//! 2. All 28 protocol vectors in `vectors/v006_protocol_vectors.json` (`schemaVersion 1.0.0`)
//!    via `mesh_verus::session_proofs` (`AuthSessionMachine`, `WitnessSessionMachine`) and
//!    envelope parity checks.
//! 3. Canonical, overlong, truncated, and overflow LEB128 boundary vectors via
//!    `mesh_verus::leb128_proofs`.
//! 4. Crash-recovery monotonicity and torn-tail idempotence vectors via
//!    `mesh_verus::crash_recovery_proofs`.

extern crate mesh_verus;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::process;

use mesh_verus::crash_recovery_proofs::{
    DurableState, JournalEntry, JournalFrame, recover_frames, recover_journal,
};
use mesh_verus::kernel_proofs::{
    Decision, Delegation, DenyReason, GuardianApproval, GuardianClass, GuardianEntry, Hash256,
    HighTierRequest, KernelState, RootManifest, RootTransition, ScopeEntry, Tier, admit_guards,
    admit_high_tier_guards, valid_chain, valid_root_transition,
};
use mesh_verus::leb128_proofs::{
    Leb128Error, decode_u64_leb128, decode_u64_leb128_prefix, encode_u64_leb128,
};
use mesh_verus::session_proofs::{
    AuthSessionEvent, AuthSessionMachine, AuthSessionState, WitnessOutcome, WitnessSessionEvent,
    WitnessSessionMachine, WitnessSessionState,
};

// ===========================================================================
// Minimal Zero-Dependency JSON Parser
// ===========================================================================

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, JsonVal> {
        match self {
            JsonVal::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[JsonVal] {
        match self {
            JsonVal::Arr(a) => a,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            JsonVal::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            JsonVal::U64(n) => *n,
            other => panic!("expected JSON u64, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            JsonVal::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn get(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key `{key}`"))
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) {
        self.skip_ws();
        let got = self.peek().unwrap_or_else(|| {
            panic!("unexpected EOF at {}, expected `{}`", self.pos, expected as char)
        });
        assert_eq!(
            got, expected,
            "JSON syntax error at byte {}: expected `{}`, got `{}`",
            self.pos, expected as char, got as char
        );
        self.pos += 1;
    }

    fn parse_value(&mut self) -> JsonVal {
        self.skip_ws();
        let b = self.peek().expect("unexpected EOF while parsing JSON value");
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => JsonVal::Str(self.parse_string()),
            b't' => {
                assert!(self.bytes[self.pos..].starts_with(b"true"));
                self.pos += 4;
                JsonVal::Bool(true)
            }
            b'f' => {
                assert!(self.bytes[self.pos..].starts_with(b"false"));
                self.pos += 5;
                JsonVal::Bool(false)
            }
            b'n' => {
                assert!(self.bytes[self.pos..].starts_with(b"null"));
                self.pos += 4;
                JsonVal::Null
            }
            b'0'..=b'9' => JsonVal::U64(self.parse_u64()),
            other => panic!("unexpected JSON byte 0x{other:02x} at offset {}", self.pos),
        }
    }

    fn parse_object(&mut self) -> JsonVal {
        self.expect_byte(b'{');
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string();
            self.expect_byte(b':');
            let val = self.parse_value();
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected `,` or `}}` at {}, got {other:?}", self.pos),
            }
        }
        JsonVal::Obj(map)
    }

    fn parse_array(&mut self) -> JsonVal {
        self.expect_byte(b'[');
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return JsonVal::Arr(items);
        }
        loop {
            let val = self.parse_value();
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected `,` or `]` at {}, got {other:?}", self.pos),
            }
        }
        JsonVal::Arr(items)
    }

    fn parse_string(&mut self) -> String {
        self.expect_byte(b'"');
        let start = self.pos;
        let mut has_escape = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let s = if !has_escape {
                    std::str::from_utf8(&self.bytes[start..self.pos])
                        .expect("valid UTF-8 JSON string")
                        .to_string()
                } else {
                    unescape_json_str(&self.bytes[start..self.pos])
                };
                self.pos += 1;
                return s;
            }
            if b == b'\\' {
                has_escape = true;
                self.pos += 2;
            } else {
                self.pos += 1;
            }
        }
        panic!("unterminated JSON string starting at {start}");
    }

    fn parse_u64(&mut self) -> u64 {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("digits");
        s.parse::<u64>()
            .unwrap_or_else(|e| panic!("failed to parse u64 `{s}` at {start}: {e}"))
    }
}

fn unescape_json_str(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            i += 1;
            assert!(i < raw.len(), "trailing backslash in JSON string");
            match raw[i] {
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'/' => out.push(b'/'),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                other => panic!("unsupported JSON escape \\{}", other as char),
            }
        } else {
            out.push(raw[i]);
        }
        i += 1;
    }
    String::from_utf8(out).expect("valid UTF-8")
}

fn parse_json(input: &str) -> JsonVal {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value();
    parser.skip_ws();
    assert_eq!(
        parser.pos,
        parser.bytes.len(),
        "trailing non-whitespace bytes after JSON root"
    );
    val
}

// ===========================================================================
// Symbolic 256-bit 4-Lane FNV-1a Payload Hashing (bit-exact with sim-core)
// ===========================================================================

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

const LANE_SEEDS: [u64; 4] = [
    FNV_OFFSET_BASIS,
    FNV_OFFSET_BASIS ^ 0x9e37_79b9_7f4a_7c15,
    FNV_OFFSET_BASIS ^ 0xbf58_476d_1ce4_e5b9,
    FNV_OFFSET_BASIS ^ 0x94d0_49bb_1331_11eb,
];

fn parse_hash256(hex: &str) -> Hash256 {
    assert_eq!(hex.len(), 64, "expected 64-char hex hash, got `{hex}`");
    let parse_limb = |slice: &str| {
        u64::from_str_radix(slice, 16)
            .unwrap_or_else(|e| panic!("invalid hex limb `{slice}`: {e}"))
    };
    Hash256 {
        l0: parse_limb(&hex[0..16]),
        l1: parse_limb(&hex[16..32]),
        l2: parse_limb(&hex[32..48]),
        l3: parse_limb(&hex[48..64]),
    }
}

fn parse_opt_hash256(v: &JsonVal) -> Option<Hash256> {
    match v {
        JsonVal::Null => None,
        JsonVal::Str(s) => Some(parse_hash256(s)),
        other => panic!("expected null or 64-hex hash, got {other:?}"),
    }
}

const fn fnv_mix_u64(acc: u64, v: u64) -> u64 {
    let h0 = (acc ^ (v & 0xFF)).wrapping_mul(FNV_PRIME);
    let h1 = (h0 ^ ((v >> 8) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h2 = (h1 ^ ((v >> 16) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h3 = (h2 ^ ((v >> 24) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h4 = (h3 ^ ((v >> 32) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h5 = (h4 ^ ((v >> 40) & 0xFF)).wrapping_mul(FNV_PRIME);
    let h6 = (h5 ^ ((v >> 48) & 0xFF)).wrapping_mul(FNV_PRIME);
    (h6 ^ ((v >> 56) & 0xFF)).wrapping_mul(FNV_PRIME)
}

#[derive(Clone, Copy)]
struct Fnv256State([u64; 4]);

impl Fnv256State {
    const fn new() -> Self {
        Self(LANE_SEEDS)
    }

    const fn mix_u64(self, v: u64) -> Self {
        Self([
            fnv_mix_u64(self.0[0], v),
            fnv_mix_u64(self.0[1], v),
            fnv_mix_u64(self.0[2], v),
            fnv_mix_u64(self.0[3], v),
        ])
    }

    const fn mix_hash(self, h: Hash256) -> Self {
        self.mix_u64(h.l0)
            .mix_u64(h.l1)
            .mix_u64(h.l2)
            .mix_u64(h.l3)
    }

    const fn mix_opt_hash(self, h: Option<Hash256>) -> Self {
        match h {
            None => self.mix_u64(0),
            Some(val) => self.mix_u64(1).mix_hash(val),
        }
    }

    fn mix_scope(self, scope: &[ScopeEntry]) -> Self {
        let mut s = self.mix_u64(scope.len() as u64);
        for entry in scope {
            s = s.mix_u64(entry.action).mix_u64(entry.resource_mask);
        }
        s
    }

    const fn finalize(self) -> Hash256 {
        Hash256 {
            l0: self.0[0],
            l1: self.0[1],
            l2: self.0[2],
            l3: self.0[3],
        }
    }
}

fn delegation_payload_hash(
    cid: Hash256,
    issuer: u64,
    audience: u64,
    scope: &[ScopeEntry],
    not_before: u64,
    expiry: u64,
    parent_cid: Option<Hash256>,
) -> Hash256 {
    Fnv256State::new()
        .mix_u64(1)
        .mix_hash(cid)
        .mix_u64(issuer)
        .mix_u64(audience)
        .mix_scope(scope)
        .mix_u64(not_before)
        .mix_u64(expiry)
        .mix_opt_hash(parent_cid)
        .finalize()
}

fn witness_payload_hash(
    witness: u64,
    subject: u64,
    epoch_hash: Hash256,
    distance_cm: u64,
    timestamp: u64,
) -> Hash256 {
    Fnv256State::new()
        .mix_u64(2)
        .mix_u64(witness)
        .mix_u64(subject)
        .mix_hash(epoch_hash)
        .mix_u64(distance_cm)
        .mix_u64(timestamp)
        .finalize()
}

fn presence_payload_hash(
    authenticator: u64,
    subject: u64,
    challenge_hash: Hash256,
    attested_at: u64,
    user_verified: bool,
) -> Hash256 {
    Fnv256State::new()
        .mix_u64(5)
        .mix_u64(authenticator)
        .mix_u64(subject)
        .mix_hash(challenge_hash)
        .mix_u64(attested_at)
        .mix_u64(u64::from(user_verified))
        .finalize()
}

fn oracle_contains(oracle: &[(u64, Hash256)], signer: u64, expected_hash: Hash256) -> bool {
    oracle
        .iter()
        .any(|&(s, h)| s == signer && h == expected_hash)
}

fn verify_sig_json(
    oracle: &[(u64, Hash256)],
    sig_obj: &JsonVal,
    expected_hash: Hash256,
) -> (u64, bool) {
    let signer = sig_obj.get("signer").as_u64();
    let sig_hash = parse_hash256(sig_obj.get("payloadHash").as_str());
    let ok = sig_hash == expected_hash && oracle_contains(oracle, signer, expected_hash);
    (signer, ok)
}

fn deny_reason_str(r: DenyReason) -> &'static str {
    match r {
        DenyReason::InvalidSignature => "InvalidSignature",
        DenyReason::EmptyOrMalformedChain => "EmptyOrMalformedChain",
        DenyReason::CyclicChain => "CyclicChain",
        DenyReason::ChainDepthExceeded => "ChainDepthExceeded",
        DenyReason::ExpiredDelegation => "ExpiredDelegation",
        DenyReason::NotYetValid => "NotYetValid",
        DenyReason::ScopeEscalation => "ScopeEscalation",
        DenyReason::RevokedCid => "RevokedCid",
        DenyReason::RevokedIssuer => "RevokedIssuer",
        DenyReason::RevokedWitness => "RevokedWitness",
        DenyReason::EquivocatingActor => "EquivocatingActor",
        DenyReason::InsufficientWitnessQuorum => "InsufficientWitnessQuorum",
        DenyReason::WitnessOutOfRange => "WitnessOutOfRange",
        DenyReason::WitnessStale => "WitnessStale",
        DenyReason::MissingCausalAnchor => "MissingCausalAnchor",
        DenyReason::MissingUserPresence => "MissingUserPresence",
        DenyReason::InvalidUserPresence => "InvalidUserPresence",
        DenyReason::StaleUserPresence => "StaleUserPresence",
        DenyReason::PolicyForbid => "PolicyForbid",
        DenyReason::RootEpochRollback => "RootEpochRollback",
        DenyReason::RootEquivocation => "RootEquivocation",
        DenyReason::RecoveryPending => "RecoveryPending",
        DenyReason::StaleRootManifest => "StaleRootManifest",
    }
}

fn parse_scope(v: &JsonVal) -> Vec<ScopeEntry> {
    v.as_arr()
        .iter()
        .map(|e| ScopeEntry {
            action: e.get("action").as_u64(),
            resource_mask: e.get("resourceMask").as_u64(),
        })
        .collect()
}

fn parse_u64_vec(v: &JsonVal) -> Vec<u64> {
    v.as_arr().iter().map(JsonVal::as_u64).collect()
}

// ===========================================================================
// 1. All 632 Golden Vectors (`vectors/lean_golden_vectors.json`)
// ===========================================================================

fn check_golden_vectors(path: &str) -> (usize, usize, usize, usize) {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read golden vectors `{path}`: {e}"));
    let root = parse_json(&raw);

    assert_eq!(root.get("schemaVersion").as_str(), "4.0.0");
    let expected_count = root.get("vectorCount").as_u64() as usize;
    let vectors = root.get("vectors").as_arr();
    assert_eq!(expected_count, 632, "expected 632 golden vectors");
    assert_eq!(vectors.len(), 632, "vectors array length must equal 632");

    let mut permit_count = 0usize;
    let mut deny_count = 0usize;
    let mut high_count = 0usize;
    let mut distinct_reasons: BTreeSet<&'static str> = BTreeSet::new();

    for vec_json in vectors {
        let id = vec_json.get("id").as_str();
        let oracle: Vec<(u64, Hash256)> = vec_json
            .get("validSignatures")
            .as_arr()
            .iter()
            .map(|e| {
                (
                    e.get("signer").as_u64(),
                    parse_hash256(e.get("payloadHash").as_str()),
                )
            })
            .collect();

        let st_json = vec_json.get("state");
        let req_json = vec_json.get("request");

        let local_clock = st_json.get("localClock").as_u64();
        let revoked_cids: Vec<Hash256> = st_json
            .get("revokedCids")
            .as_arr()
            .iter()
            .map(|x| parse_hash256(x.as_str()))
            .collect();
        let revoked_dids = parse_u64_vec(st_json.get("revokedDids"));
        let trusted_witnesses = parse_u64_vec(st_json.get("trustedWitnesses"));
        let trusted_authenticators = parse_u64_vec(st_json.get("trustedAuthenticators"));
        let known_epoch_hashes: Vec<Hash256> = st_json
            .get("knownEpochs")
            .as_arr()
            .iter()
            .map(|e| parse_hash256(e.get("rootHash").as_str()))
            .collect();
        let equivocators = parse_u64_vec(st_json.get("equivocators"));
        let quorum_k = st_json.get("quorumK").as_u64();
        let max_chain_depth = st_json.get("maxChainDepth").as_u64();
        let radius_cm = st_json.get("radiusCm").as_u64();
        let max_witness_age_sec = st_json.get("maxWitnessAgeSec").as_u64();
        let max_presence_age_sec = st_json.get("maxPresenceAgeSec").as_u64();
        let active_root_epoch = st_json.get("activeRootEpoch").as_u64();
        let root_equivocated = st_json.get("rootEquivocated").as_bool();
        let recovery_pending = st_json.get("recoveryPending").as_bool();
        let recovery_start_epoch = st_json.get("recoveryStartEpoch").as_u64();
        let recovery_delay_epochs = st_json.get("recoveryDelayEpochs").as_u64();
        let current_checkpoint_epoch = st_json.get("currentCheckpointEpoch").as_u64();

        let st = KernelState {
            local_clock,
            revoked_cids,
            revoked_dids: revoked_dids.clone(),
            equivocators: equivocators.clone(),
            max_chain_depth,
            quorum_k,
            active_root_epoch,
            root_equivocated,
            recovery_pending,
            recovery_start_epoch,
            recovery_delay_epochs,
            current_checkpoint_epoch,
        };

        let invoker = req_json.get("invoker").as_u64();
        let tier = match req_json.get("tier").as_str() {
            "Low" => Tier::Low,
            "Medium" => Tier::Medium,
            "High" => Tier::High,
            other => panic!("[{id}] unknown tier `{other}`"),
        };
        let required_scope = parse_scope(req_json.get("requiredScope"));
        let now = req_json.get("now").as_u64();

        let chain: Vec<Delegation> = req_json
            .get("chain")
            .as_arr()
            .iter()
            .map(|d| {
                let cid = parse_hash256(d.get("cid").as_str());
                let issuer = d.get("issuer").as_u64();
                let audience = d.get("audience").as_u64();
                let scope = parse_scope(d.get("scope"));
                let not_before = d.get("notBefore").as_u64();
                let expiry = d.get("expiry").as_u64();
                let parent_cid = parse_opt_hash256(d.get("parentCid"));
                let expected_hash = delegation_payload_hash(
                    cid,
                    issuer,
                    audience,
                    &scope,
                    not_before,
                    expiry,
                    parent_cid,
                );
                let (sig_signer, sig_verified) =
                    verify_sig_json(&oracle, d.get("sig"), expected_hash);
                Delegation {
                    cid,
                    issuer,
                    audience,
                    scope,
                    not_before,
                    expiry,
                    parent_cid,
                    sig_signer,
                    sig_verified,
                }
            })
            .collect();

        let causal_anchor = parse_opt_hash256(req_json.get("causalAnchor"));
        let causal_anchor_resolved = causal_anchor
            .map(|h| known_epoch_hashes.contains(&h))
            .unwrap_or(false);

        // Compute witness guard error + qualified count matching sim_core::kernel::validate_witnesses.
        let witnesses_arr = req_json.get("witnesses").as_arr();
        let mut any_bad_sig = false;
        let mut any_revoked_w = false;
        let mut any_equiv_w = false;
        let mut any_out_of_range = false;
        let mut any_stale = false;
        let mut qualified_dids: Vec<u64> = Vec::new();

        for w in witnesses_arr {
            let witness = w.get("witness").as_u64();
            let subject = w.get("subject").as_u64();
            let epoch_hash = parse_hash256(w.get("epochHash").as_str());
            let distance_cm = w.get("distanceCm").as_u64();
            let timestamp = w.get("timestamp").as_u64();
            let expected_hash =
                witness_payload_hash(witness, subject, epoch_hash, distance_cm, timestamp);
            let (sig_signer, sig_verified) = verify_sig_json(&oracle, w.get("sig"), expected_hash);
            let sig_ok = sig_signer == witness && sig_verified;
            let in_range = distance_cm <= radius_cm;
            let fresh = timestamp <= now && (now - timestamp) <= max_witness_age_sec;

            if !sig_ok {
                any_bad_sig = true;
            }
            if revoked_dids.contains(&witness) {
                any_revoked_w = true;
            }
            if equivocators.contains(&witness) {
                any_equiv_w = true;
            }
            if !in_range {
                any_out_of_range = true;
            }
            if !fresh {
                any_stale = true;
            }

            if let Some(anchor_hash) = causal_anchor {
                if sig_ok
                    && trusted_witnesses.contains(&witness)
                    && !revoked_dids.contains(&witness)
                    && !equivocators.contains(&witness)
                    && witness != invoker
                    && subject == invoker
                    && epoch_hash == anchor_hash
                    && in_range
                    && fresh
                    && !qualified_dids.contains(&witness)
                {
                    qualified_dids.push(witness);
                }
            }
        }

        let witness_guard_error = if any_bad_sig {
            Some(DenyReason::InvalidSignature)
        } else if any_revoked_w {
            Some(DenyReason::RevokedWitness)
        } else if any_equiv_w {
            Some(DenyReason::EquivocatingActor)
        } else if any_out_of_range {
            Some(DenyReason::WitnessOutOfRange)
        } else if any_stale {
            Some(DenyReason::WitnessStale)
        } else {
            None
        };

        // Compute presence guard error matching sim_core::kernel::validate_presence.
        let intent_challenge_hash = parse_hash256(req_json.get("intentChallengeHash").as_str());
        let presence_guard_error = match req_json.get("presence") {
            JsonVal::Null => Some(DenyReason::MissingUserPresence),
            p => {
                let authenticator = p.get("authenticator").as_u64();
                let subject = p.get("subject").as_u64();
                let challenge_hash = parse_hash256(p.get("challengeHash").as_str());
                let attested_at = p.get("attestedAt").as_u64();
                let user_verified = p.get("userVerified").as_bool();
                let expected_hash = presence_payload_hash(
                    authenticator,
                    subject,
                    challenge_hash,
                    attested_at,
                    user_verified,
                );
                let (sig_signer, sig_verified) =
                    verify_sig_json(&oracle, p.get("sig"), expected_hash);
                let sig_ok = sig_signer == authenticator && sig_verified;
                let enrolled = trusted_authenticators.contains(&authenticator)
                    && !revoked_dids.contains(&authenticator)
                    && !equivocators.contains(&authenticator);
                let fresh = attested_at <= local_clock
                    && (local_clock - attested_at) <= max_presence_age_sec;
                if !sig_ok
                    || !enrolled
                    || subject != invoker
                    || challenge_hash != intent_challenge_hash
                    || !user_verified
                {
                    Some(DenyReason::InvalidUserPresence)
                } else if !fresh {
                    Some(DenyReason::StaleUserPresence)
                } else {
                    None
                }
            }
        };

        let req = HighTierRequest {
            invoker,
            required_scope,
            now,
            chain,
            causal_anchor_resolved,
            qualified_witness_count: qualified_dids.len() as u64,
            witness_guard_error,
            presence_guard_error,
            policy_forbid_flag: req_json.get("policyForbidFlag").as_bool(),
            intent_root_epoch: req_json.get("intentRootEpoch").as_u64(),
            manifest_epoch: req_json.get("manifestEpoch").as_u64(),
        };

        let chain_ok = valid_chain(
            &st,
            req.chain.as_slice(),
            req.invoker,
            req.required_scope.as_slice(),
            req.now,
        );
        let decision = admit_guards(&st, tier, &req);
        if tier == Tier::High {
            high_count += 1;
            let high_decision = admit_high_tier_guards(&st, &req);
            assert_eq!(
                decision, high_decision,
                "[{id}] admit_guards(High) vs admit_high_tier_guards mismatch"
            );
        }

        let expected_decision = vec_json.get("expectedDecision").as_str();
        let expected_reason = match vec_json.get("expectedDenyReason") {
            JsonVal::Null => None,
            JsonVal::Str(s) => Some(s.as_str()),
            other => panic!("[{id}] unexpected expectedDenyReason {other:?}"),
        };

        match decision {
            Decision::Permit => {
                assert!(
                    chain_ok,
                    "[{id}] Permit decision must imply valid_chain == true"
                );
                assert_eq!(
                    expected_decision, "Permit",
                    "[{id}] expected {expected_decision} ({expected_reason:?}), got Permit"
                );
                assert_eq!(expected_reason, None, "[{id}] expected None deny reason");
                permit_count += 1;
            }
            Decision::Deny(reason) => {
                let reason_name = deny_reason_str(reason);
                assert_eq!(
                    expected_decision, "Deny",
                    "[{id}] expected Permit, got Deny({reason_name})"
                );
                assert_eq!(
                    expected_reason,
                    Some(reason_name),
                    "[{id}] DenyReason mismatch: expected {expected_reason:?}, got {reason_name}"
                );
                distinct_reasons.insert(reason_name);
                deny_count += 1;
            }
        }
    }

    assert_eq!(permit_count + deny_count, 632);
    assert_eq!(
        distinct_reasons.len(),
        23,
        "expected all 23 canonical DenyReason variants covered"
    );
    (632, permit_count, deny_count, high_count)
}

fn check_root_transition_vectors() -> usize {
    let h = |x: u64| Hash256 {
        l0: 0,
        l1: 0,
        l2: 0,
        l3: x,
    };

    let prev = RootManifest {
        epoch: 2,
        root_did: 100,
        manifest_hash: h(0xc352),
        prev_manifest_hash: Some(h(0xc351)),
        successor_commitment: h(0xaaaa),
        guardians: vec![
            GuardianEntry {
                did: 401,
                gclass: GuardianClass::Human,
            },
            GuardianEntry {
                did: 402,
                gclass: GuardianClass::Device,
            },
            GuardianEntry {
                did: 403,
                gclass: GuardianClass::Human,
            },
        ],
        guardian_threshold: 2,
        recovery_delay_epochs: 72,
        veto_cooldown_epochs: 24,
        sig_signer: 100,
        sig_verified: true,
    };

    let valid_next = RootManifest {
        epoch: 3,
        root_did: 101,
        manifest_hash: h(0xc353),
        prev_manifest_hash: Some(prev.manifest_hash),
        successor_commitment: h(0xbbbb),
        guardians: prev.guardians.clone(),
        guardian_threshold: 2,
        recovery_delay_epochs: 72,
        veto_cooldown_epochs: 24,
        sig_signer: 101,
        sig_verified: true,
    };

    let mut checked = 0usize;

    // 1. Valid SuccessorReveal
    let tr_ok = RootTransition::SuccessorReveal {
        prev_epoch: 2,
        new_manifest: valid_next.clone(),
        revealed_key: 101,
        revealed_key_commitment: h(0xaaaa),
        prev_root_sig_signer: 100,
        prev_root_sig_verified: true,
    };
    assert!(valid_root_transition(&prev, None, &tr_ok));
    checked += 1;

    // 2. Reject zero successor_commitment on new manifest
    let mut zero_commit_next = valid_next.clone();
    zero_commit_next.successor_commitment = Hash256::zero();
    let tr_zero = RootTransition::SuccessorReveal {
        prev_epoch: 2,
        new_manifest: zero_commit_next,
        revealed_key: 101,
        revealed_key_commitment: h(0xaaaa),
        prev_root_sig_signer: 100,
        prev_root_sig_verified: true,
    };
    assert!(!valid_root_transition(&prev, None, &tr_zero));
    checked += 1;

    // 3. Reject non-monotonic epoch jump (epoch 2 -> 4)
    let mut skip_epoch_next = valid_next.clone();
    skip_epoch_next.epoch = 4;
    let tr_skip = RootTransition::SuccessorReveal {
        prev_epoch: 2,
        new_manifest: skip_epoch_next,
        revealed_key: 101,
        revealed_key_commitment: h(0xaaaa),
        prev_root_sig_signer: 100,
        prev_root_sig_verified: true,
    };
    assert!(!valid_root_transition(&prev, None, &tr_skip));
    checked += 1;

    // 4. Reject u64::MAX epoch overflow
    let mut max_prev = prev.clone();
    max_prev.epoch = u64::MAX;
    let tr_ovf = RootTransition::SuccessorReveal {
        prev_epoch: u64::MAX,
        new_manifest: valid_next.clone(),
        revealed_key: 101,
        revealed_key_commitment: h(0xaaaa),
        prev_root_sig_signer: 100,
        prev_root_sig_verified: true,
    };
    assert!(!valid_root_transition(&max_prev, None, &tr_ovf));
    checked += 1;

    // 5. Valid mixed-class GuardianRecovery
    let a_human1 = GuardianApproval {
        guardian: 401,
        target_epoch: 3,
        target_manifest_hash: valid_next.manifest_hash,
        sig_signer: 401,
        sig_verified: true,
    };
    let a_device = GuardianApproval {
        guardian: 402,
        target_epoch: 3,
        target_manifest_hash: valid_next.manifest_hash,
        sig_signer: 402,
        sig_verified: true,
    };
    let a_human2 = GuardianApproval {
        guardian: 403,
        target_epoch: 3,
        target_manifest_hash: valid_next.manifest_hash,
        sig_signer: 403,
        sig_verified: true,
    };
    let rec_ok = RootTransition::GuardianRecovery {
        prev_epoch: 2,
        new_manifest: valid_next.clone(),
        approvals: vec![a_human1, a_device],
        initiated_at_epoch: 100,
        completed_at_epoch: 172,
        vetoed: false,
    };
    assert!(valid_root_transition(&prev, Some(76), &rec_ok));
    checked += 1;

    // 6. Reject vetoed GuardianRecovery
    let rec_vetoed = RootTransition::GuardianRecovery {
        prev_epoch: 2,
        new_manifest: valid_next.clone(),
        approvals: vec![a_human1, a_device],
        initiated_at_epoch: 100,
        completed_at_epoch: 172,
        vetoed: true,
    };
    assert!(!valid_root_transition(&prev, Some(76), &rec_vetoed));
    checked += 1;

    // 7. Reject veto cooldown violation (100 - 77 = 23 < 24)
    assert!(!valid_root_transition(&prev, Some(77), &rec_ok));
    checked += 1;

    // 8. Reject unelapsed challenge delay (171 - 100 = 71 < 72)
    let rec_early = RootTransition::GuardianRecovery {
        prev_epoch: 2,
        new_manifest: valid_next.clone(),
        approvals: vec![a_human1, a_device],
        initiated_at_epoch: 100,
        completed_at_epoch: 171,
        vetoed: false,
    };
    assert!(!valid_root_transition(&prev, Some(76), &rec_early));
    checked += 1;

    // 9. Reject homogeneous-class guardian quorum (Human + Human only)
    let rec_homog = RootTransition::GuardianRecovery {
        prev_epoch: 2,
        new_manifest: valid_next,
        approvals: vec![a_human1, a_human2],
        initiated_at_epoch: 100,
        completed_at_epoch: 172,
        vetoed: false,
    };
    assert!(!valid_root_transition(&prev, Some(76), &rec_homog));
    checked += 1;

    checked
}

// ===========================================================================
// 2. All 28 Protocol Vectors (`vectors/v006_protocol_vectors.json`)
// ===========================================================================

const BLINDED_GOSSIP_VERSION: u8 = 0x01;
const BLINDED_GOSSIP_NONCE_BYTES: usize = 24;
const BLINDED_GOSSIP_CIPHERTEXT_BYTES: usize = 215;
const BLINDED_GOSSIP_TAG_BYTES: usize = 16;
const BLINDED_GOSSIP_WIRE_BYTES: usize = 256;
const LEAN_REF_KEY: u64 = 77;

fn lean_ref_nonce() -> [u8; BLINDED_GOSSIP_NONCE_BYTES] {
    let mut nonce = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
    for (i, slot) in nonce.iter_mut().enumerate() {
        *slot = ((i * 11 + 3) % 256) as u8;
    }
    nonce
}

fn lean_ref_stream_fn(
    version: u8,
    nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES] {
    let key = u128::from(LEAN_REF_KEY);
    let ver = u128::from(version);
    let mut nonce_mix = key * 131 + ver * 17 + 1;
    for &b in nonce {
        nonce_mix = (nonce_mix * 31 + u128::from(b) + 17) % 65_521;
    }
    let mut out = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    for (i, slot) in out.iter_mut().enumerate() {
        let idx = i as u128;
        *slot = ((nonce_mix + idx * 37 + key * 13 + ver * 7) % 256) as u8;
    }
    out
}

fn lean_ref_mac_fn(
    version: u8,
    nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
    aad: &[u8; 8],
    ciphertext: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
) -> [u8; BLINDED_GOSSIP_TAG_BYTES] {
    let key = u128::from(LEAN_REF_KEY);
    let sealed_root_epoch = u128::from(u64::from_le_bytes(*aad));
    let ver = u128::from(version);
    let h0 = (key * 131 + sealed_root_epoch * 257 + ver * 17 + 3) % 65_521;
    let mut h1 = h0;
    for &b in nonce {
        h1 = (h1 * 31 + u128::from(b) + 1) % 65_521;
    }
    let mut h2 = h1;
    for &b in ciphertext {
        h2 = (h2 * 37 + u128::from(b) + 5) % 65_521;
    }
    let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
    for (i, slot) in tag.iter_mut().enumerate() {
        let idx = i as u128;
        *slot = ((h2 + sealed_root_epoch * (idx + 1) + key * (idx + 3) + idx * 29) % 256) as u8;
    }
    tag
}

fn eval_envelope_vector(
    plaintext: &[u8],
    seal_epoch: u64,
    open_epoch: u64,
    corrupt_pad_index: Option<usize>,
) -> (usize, Option<Vec<u8>>) {
    let nonce = lean_ref_nonce();
    let stream = lean_ref_stream_fn(BLINDED_GOSSIP_VERSION, &nonce);

    let mut padded = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    assert!(!plaintext.is_empty() && plaintext.len() <= BLINDED_GOSSIP_CIPHERTEXT_BYTES - 1);
    padded[0] = plaintext.len() as u8;
    padded[1..1 + plaintext.len()].copy_from_slice(plaintext);
    if let Some(idx) = corrupt_pad_index {
        padded[idx] = 0xFF;
    }

    let mut ct = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
        ct[i] = padded[i] ^ stream[i];
    }
    let seal_aad = seal_epoch.to_le_bytes();
    let tag = lean_ref_mac_fn(BLINDED_GOSSIP_VERSION, &nonce, &seal_aad, &ct);

    // Assemble 256-byte wire frame.
    let mut wire = [0u8; BLINDED_GOSSIP_WIRE_BYTES];
    wire[0] = BLINDED_GOSSIP_VERSION;
    wire[1..25].copy_from_slice(&nonce);
    wire[25..240].copy_from_slice(&ct);
    wire[240..256].copy_from_slice(&tag);

    // Open with open_epoch AAD.
    let open_aad = open_epoch.to_le_bytes();
    let expected_tag = lean_ref_mac_fn(BLINDED_GOSSIP_VERSION, &nonce, &open_aad, &ct);
    if expected_tag != tag {
        return (wire.len(), None);
    }
    let mut dec = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
        dec[i] = ct[i] ^ stream[i];
    }
    let plen = usize::from(dec[0]);
    if plen == 0 || plen > BLINDED_GOSSIP_CIPHERTEXT_BYTES - 1 {
        return (wire.len(), None);
    }
    if dec[1 + plen..].iter().any(|&b| b != 0) {
        return (wire.len(), None);
    }
    (wire.len(), Some(dec[1..1 + plen].to_vec()))
}

fn auth_state_str(st: &AuthSessionState) -> &'static str {
    match st {
        AuthSessionState::Idle => "Idle",
        AuthSessionState::AwaitingHydration { .. } => "AwaitingHydration",
        AuthSessionState::Terminated { permit: true } => "TerminatedPermit",
        AuthSessionState::Terminated { permit: false } => "TerminatedDeny",
    }
}

fn witness_state_str(st: WitnessSessionState) -> &'static str {
    match st {
        WitnessSessionState::Idle => "Idle",
        WitnessSessionState::ChallengeVerified => "ChallengeVerified",
        WitnessSessionState::EchoIssued { .. } => "EchoIssued",
        WitnessSessionState::Terminated(_) => "Terminated",
    }
}

fn witness_outcome_str(out: WitnessOutcome) -> &'static str {
    match out {
        WitnessOutcome::None => "None",
        WitnessOutcome::Receipt => "Receipt",
        WitnessOutcome::RejectedChannelBinding => "RejectedChannelBinding",
        WitnessOutcome::RejectedPolicy => "RejectedPolicy",
        WitnessOutcome::BoundTimeout => "BoundTimeout",
        WitnessOutcome::MalformedProtocol => "MalformedProtocol",
    }
}

fn check_protocol_vectors(path: &str) -> (usize, usize, usize, usize) {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read protocol vectors `{path}`: {e}"));
    let root = parse_json(&raw);

    assert_eq!(root.get("schemaVersion").as_str(), "1.0.0");
    let expected_count = root.get("vectorCount").as_u64() as usize;
    let env_vecs = root.get("envelopeVectors").as_arr();
    let auth_vecs = root.get("authSessionVectors").as_arr();
    let wit_vecs = root.get("witnessSessionVectors").as_arr();
    let total = env_vecs.len() + auth_vecs.len() + wit_vecs.len();
    assert_eq!(expected_count, 28, "expected 28 v0.0.6 protocol vectors");
    assert_eq!(total, 28, "sum of v0.0.6 protocol vectors must equal 28");

    // 1. 8 Envelope vectors
    for v in env_vecs {
        let id = v.get("id").as_str();
        let plaintext: Vec<u8> = v
            .get("plaintext")
            .as_arr()
            .iter()
            .map(|x| u8::try_from(x.as_u64()).expect("byte"))
            .collect();
        let seal_epoch = v.get("sealEpoch").as_u64();
        let open_epoch = v.get("openEpoch").as_u64();
        let corrupt_pad_index = match v.get("corruptPadIndex") {
            JsonVal::Null => None,
            JsonVal::U64(n) => Some(*n as usize),
            other => panic!("[{id}] unexpected corruptPadIndex {other:?}"),
        };
        let expected_wire_len = v.get("expectedWireLen").as_u64() as usize;
        let expected_open_ok = v.get("expectedOpenOk").as_bool();
        let expected_plain = match v.get("expectedPlaintext") {
            JsonVal::Null => None,
            JsonVal::Arr(arr) => Some(
                arr.iter()
                    .map(|x| u8::try_from(x.as_u64()).expect("byte"))
                    .collect::<Vec<u8>>(),
            ),
            other => panic!("[{id}] unexpected expectedPlaintext {other:?}"),
        };

        let (wire_len, opened) =
            eval_envelope_vector(&plaintext, seal_epoch, open_epoch, corrupt_pad_index);
        assert_eq!(wire_len, expected_wire_len, "[{id}] wire len mismatch");
        assert_eq!(opened.is_some(), expected_open_ok, "[{id}] open_ok mismatch");
        assert_eq!(opened, expected_plain, "[{id}] opened plaintext mismatch");
    }

    // 2. 10 AuthSessionMachine vectors (compiled Verus)
    for v in auth_vecs {
        let id = v.get("id").as_str();
        let initial_cache = parse_u64_vec(v.get("initialCacheCids"));
        let mut machine = AuthSessionMachine::new(initial_cache.as_slice());

        for ev in v.get("events").as_arr() {
            let mapped = match ev.get("kind").as_str() {
                "RecvWarm" => AuthSessionEvent::RecvWarm {
                    required_cids: parse_u64_vec(ev.get("requiredCids")),
                    admit_permits: ev.get("admitPermits").as_bool(),
                },
                "RecvCold" => AuthSessionEvent::RecvCold {
                    required_cids: parse_u64_vec(ev.get("requiredCids")),
                    admit_permits: ev.get("admitPermits").as_bool(),
                },
                "RecvHydrate" => {
                    let blobs = ev
                        .get("providedBlobs")
                        .as_arr()
                        .iter()
                        .map(|b| {
                            (
                                b.get("claimedCid").as_u64(),
                                b.get("actualDigest").as_u64(),
                            )
                        })
                        .collect();
                    AuthSessionEvent::RecvHydrate {
                        provided_blobs: blobs,
                    }
                }
                "RecvUnexpected" => AuthSessionEvent::RecvUnexpected,
                other => panic!("[{id}] unknown auth event kind `{other}`"),
            };
            let _ = machine.step(mapped);
        }

        assert_eq!(
            auth_state_str(&machine.state),
            v.get("expectedFinalState").as_str(),
            "[{id}] auth final state mismatch"
        );
        assert_eq!(
            machine.cache,
            parse_u64_vec(v.get("expectedCacheCids")),
            "[{id}] auth cache CID mismatch"
        );
        assert_eq!(
            machine.cache_mutated,
            v.get("expectedCacheMutated").as_bool(),
            "[{id}] auth cache_mutated mismatch"
        );
        assert_eq!(
            machine.is_permitted(),
            v.get("expectedPermit").as_bool(),
            "[{id}] auth is_permitted mismatch"
        );
    }

    // 3. 10 WitnessSessionMachine vectors (compiled Verus)
    for v in wit_vecs {
        let id = v.get("id").as_str();
        let max_rtt = v.get("maxBoundRttNs").as_u64();
        let mut machine = WitnessSessionMachine::new(max_rtt);

        for ev in v.get("events").as_arr() {
            let mapped = match ev.get("kind").as_str() {
                "RecvChallenge" => WitnessSessionEvent::RecvChallenge {
                    channel_binding_ok: ev.get("channelBindingOk").as_bool(),
                    subject_valid: ev.get("subjectValid").as_bool(),
                },
                "IssueEcho" => WitnessSessionEvent::IssueEcho {
                    echo_counter: ev.get("echoCounter").as_u64(),
                    echo_nonce: ev.get("echoNonce").as_u64(),
                    t0: ev.get("t0").as_u64(),
                },
                "RecvEchoResponse" => WitnessSessionEvent::RecvEchoResponse {
                    resp_nonce: ev.get("respNonce").as_u64(),
                    t1: ev.get("t1").as_u64(),
                },
                "RecvUnexpected" => WitnessSessionEvent::RecvUnexpected,
                other => panic!("[{id}] unknown witness event kind `{other}`"),
            };
            let _ = machine.step(mapped);
            assert!(
                machine.receipt_count <= 1,
                "[{id}] receipt_count exceeded 1"
            );
        }

        assert_eq!(
            witness_state_str(machine.state),
            v.get("expectedFinalState").as_str(),
            "[{id}] witness final state mismatch"
        );
        assert_eq!(
            u64::from(machine.receipt_count),
            v.get("expectedReceiptCount").as_u64(),
            "[{id}] witness receipt_count mismatch"
        );
        assert_eq!(
            witness_outcome_str(machine.outcome()),
            v.get("expectedOutcome").as_str(),
            "[{id}] witness outcome mismatch"
        );
    }

    (total, env_vecs.len(), auth_vecs.len(), wit_vecs.len())
}

// ===========================================================================
// 3. LEB128 Boundary & Overlong Vectors (compiled Verus)
// ===========================================================================

fn check_leb128_vectors() -> usize {
    let mut checked = 0usize;

    // Canonical boundary roundtrip + prefix decode with trailing bytes
    let boundary_values: [u64; 13] = [
        0,
        1,
        127,
        128,
        16_383,
        16_384,
        (1u64 << 21) - 1,
        1u64 << 21,
        u64::from(u32::MAX),
        (1u64 << 63) - 1,
        1u64 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for v in boundary_values {
        let enc = encode_u64_leb128(v);
        assert_eq!(decode_u64_leb128(enc.as_slice()), Ok(v));
        let mut with_tail = enc.clone();
        with_tail.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(
            decode_u64_leb128_prefix(with_tail.as_slice()),
            Ok((v, enc.len()))
        );
        assert_eq!(
            decode_u64_leb128(with_tail.as_slice()),
            Err(Leb128Error::NonCanonical)
        );
        checked += 1;
    }

    // Explicit wire checks for 0, 127, 128, u64::MAX
    assert_eq!(encode_u64_leb128(0), vec![0x00]);
    assert_eq!(encode_u64_leb128(127), vec![0x7F]);
    assert_eq!(encode_u64_leb128(128), vec![0x80, 0x01]);
    assert_eq!(
        encode_u64_leb128(u64::MAX),
        vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]
    );
    checked += 4;

    // Overlong / non-canonical encodings must return Err(Leb128Error::NonCanonical)
    let overlong_cases: [&[u8]; 4] = [
        &[0x80, 0x00],
        &[0x81, 0x00],
        &[0x80, 0x80, 0x00],
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
    ];
    for bytes in overlong_cases {
        assert_eq!(
            decode_u64_leb128_prefix(bytes),
            Err(Leb128Error::NonCanonical)
        );
        assert_eq!(decode_u64_leb128(bytes), Err(Leb128Error::NonCanonical));
        checked += 1;
    }

    // Truncated inputs
    let truncated_cases: [&[u8]; 2] = [&[], &[0x80]];
    for bytes in truncated_cases {
        assert_eq!(decode_u64_leb128_prefix(bytes), Err(Leb128Error::Truncated));
        assert_eq!(decode_u64_leb128(bytes), Err(Leb128Error::Truncated));
        checked += 1;
    }

    // 10-byte overflow inputs
    let overflow_cases: [&[u8]; 2] = [
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80],
    ];
    for bytes in overflow_cases {
        assert_eq!(decode_u64_leb128_prefix(bytes), Err(Leb128Error::Overflow));
        assert_eq!(decode_u64_leb128(bytes), Err(Leb128Error::Overflow));
        checked += 1;
    }

    checked
}

// ===========================================================================
// 4. Crash-Recovery Monotonicity & Torn-Tail Idempotence (compiled Verus)
// ===========================================================================

fn check_crash_recovery_vectors() -> usize {
    let base = DurableState {
        root_epoch: 5,
        hw_sign_counter: 100,
        revoked_cids: vec![10],
        consumed_steps: vec![(1, 0)],
    };

    let valid_entries = vec![
        JournalEntry::SetRootEpoch(3), // downgrade attempt must not regress
        JournalEntry::SetRootEpoch(9),
        JournalEntry::AddRevocation(20),
        JournalEntry::AddRevocation(10), // duplicate must not duplicate
        JournalEntry::ConsumeRatchetStep { sender: 1, step: 1 },
        JournalEntry::AdvanceHwCounter(50), // downgrade attempt must not regress
        JournalEntry::AdvanceHwCounter(142),
    ];

    let recovered = recover_journal(base.clone(), valid_entries.as_slice());
    assert_eq!(recovered.root_epoch, 9);
    assert_eq!(recovered.hw_sign_counter, 142);
    assert_eq!(recovered.revoked_cids, vec![10, 20]);
    assert_eq!(recovered.consumed_steps, vec![(1, 0), (1, 1)]);

    // Torn-tail idempotence: valid prefix + TornTail + trailing frames == valid prefix alone
    let mut frames: Vec<JournalFrame> = valid_entries
        .iter()
        .copied()
        .map(JournalFrame::Valid)
        .collect();
    frames.push(JournalFrame::TornTail(vec![0xDE, 0xAD, 0x01]));
    frames.push(JournalFrame::Valid(JournalEntry::SetRootEpoch(999)));
    frames.push(JournalFrame::Valid(JournalEntry::AddRevocation(888)));

    let recovered_from_frames = recover_frames(base.clone(), frames.as_slice());
    assert_eq!(recovered_from_frames, recovered);

    // Leading TornTail leaves base untouched
    let leading_torn = vec![
        JournalFrame::TornTail(vec![0xFF]),
        JournalFrame::Valid(JournalEntry::SetRootEpoch(77)),
    ];
    assert_eq!(recover_frames(base.clone(), leading_torn.as_slice()), base);

    3
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: {} <lean_golden_vectors.json> <v006_protocol_vectors.json>", args[0]);
        process::exit(2);
    }

    let (golden_total, permit_count, deny_count, high_count) = check_golden_vectors(&args[1]);
    let root_tr_count = check_root_transition_vectors();
    let (proto_total, env_count, auth_count, wit_count) = check_protocol_vectors(&args[2]);
    let leb_count = check_leb128_vectors();
    let crash_count = check_crash_recovery_vectors();

    println!(
        "[PASS] Compiled mesh_verus parity: golden={golden_total}/632 (permit={permit_count}, deny={deny_count}, high={high_count}, 23/23 DenyReason), root_transition={root_tr_count}/{root_tr_count}, protocol={proto_total}/28 (envelope={env_count}, auth={auth_count}, witness={wit_count}), leb128={leb_count}/{leb_count}, crash_recovery={crash_count}/{crash_count}"
    );
}
