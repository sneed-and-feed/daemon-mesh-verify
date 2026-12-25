//! Formal Reference-Monitor Property & State-Machine Invariant Suite (Invariants I1–I6).
//!
//! Covers:
//! - **I1 (Canonical Interface Commitment):** Key-order invariance and single-field mutation
//!   quarantine via `ToolDescriptor::canonical_cid` and `DescriptorRegistry`.
//! - **I2 (Total Conservatism & Bounded Schema Soundness):** Conservative defaults on omitted
//!   `ToolAnnotations` / `AppPolicyContext`, bounded depth/external-`$ref` schema rejection,
//!   HTTP `Origin` DNS-rebinding `403` defense, and SEP-2243 header–body equivalence (`-32020`).
//! - **I3 (Lossless Structural Projection & Fail-Closed Truncation):** Complete representation
//!   of nested scalars, paths (incl. RFC-8089 percent-encoded `file://` traversal), hosts, and
//!   whole-valued `f64` integers, or explicit `SchemaGuardError::ProjectionTruncated`.
//! - **I4 (Affine Lease Ledger & Monotonic Flow Lattice):** Budget upper bounds, at-most-once
//!   nonce replay rejection across durable restarts, and monotonic `Public <= Sensitive`
//!   egress confinement.
//! - **I5 (Live Revocation Preemption) & I6 (Causal Receipt Chain Completeness):** End-to-end
//!   cross-transport (`UpstreamStdioClient` + `UpstreamHttpClient`) mediation covering every
//!   terminal receipt outcome, mid-session `DaemonNode` revocation preemption, and `DMR1`
//!   journal verification with single-bit tamper failure.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mesh_guard::{
    AuthContextProvider, BoxFuture, CausalReceiptJournal, DescriptorRegistry, EffectiveAnnotations,
    EnforcementMode, GuardError, HttpJsonRpcHandler, HttpSecurityConfig, HttpServerConfig,
    HttpUpstreamConfig, LeaseDenialReason, LeaseRequest, McpLockfile, ProtocolEra,
    ReceiptOutcomeKind, ReferenceMonitorConfig, ReferenceMonitorProxy, ResolvedAuthContext,
    SchemaGuardError, SchemaLimits, SensitivityLabel, SessionBudgetPolicy, SessionLeaseLedger,
    StaticAuthContextProvider, ToolAnnotations, ToolDescriptor, ToolPinState, UpstreamBackend,
    UpstreamHttpClient, UpstreamStdioClient, UpstreamStdioConfig, bind_mcp_http_listener,
    encode_mirrored_headers, serve_mcp_http, try_project_arguments_for_policy,
    validate_http_header_equivalence, validate_json_schema_definition,
};
use mesh_iroh::enrollment::{DeviceRole, RootTrustManifest};
use mesh_iroh::transport::TransportMode;
use mesh_iroh::wire::InvokeMeta;
use mesh_iroh::witness::VirtualClock;
use mesh_iroh::{
    AppCedarEngine, AppPolicyContext, AuthPolicyMode, DaemonNode, DaemonNodeConfig, GossipKeyMode,
    PqEnforcementPolicy, SessionBinding,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};
use sim_core::{
    CapabilityBundle, Cid, DEFAULT_RECOVERY_DELAY_EPOCHS, DEFAULT_VETO_COOLDOWN_EPOCHS,
    DOMAIN_EPOCH, DaemonKeypair, DelegationBody, Did, EpochHeader, Hash, NodeState, RevocationBody,
    ScopeEntry, Sig, SignedDelegation, SignedRevocation, Tier, blake3_cid,
    compute_successor_commitment, epoch_payload_hash,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};
use tokio::time::timeout;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_path(label: &str, ext: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "daemon_mesh_rm_inv_{label}_{}_{nanos}_{seq}.{ext}",
        std::process::id()
    ))
}

// ---------------------------------------------------------------------------
// Invariant I1: Canonical Interface Commitment & Quarantine
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn i1_canonical_cid_key_order_invariance_and_mutation_quarantine(
        tool_name in "[a-z][a-z0-9_.-]{1,18}",
        desc_base in "[A-Za-z0-9 ,._-]{4,32}",
        prop_a in "[a-z]{2,8}",
        prop_b in "[a-z]{2,8}",
        param_desc in "[A-Za-z0-9 ,._-]{4,32}",
        read_only in any::<Option<bool>>(),
        destructive in any::<Option<bool>>(),
    ) {
        prop_assume!(prop_a != prop_b);

        let mut props_fwd = Map::new();
        props_fwd.insert(
            prop_a.clone(),
            json!({ "type": "string", "description": param_desc }),
        );
        props_fwd.insert(
            prop_b.clone(),
            json!({ "minimum": 0, "type": "integer" }),
        );

        let mut props_rev = Map::new();
        props_rev.insert(
            prop_b.clone(),
            json!({ "type": "integer", "minimum": 0 }),
        );
        props_rev.insert(
            prop_a.clone(),
            json!({ "description": param_desc, "type": "string" }),
        );

        let mut schema_a = Map::new();
        schema_a.insert("type".to_owned(), json!("object"));
        schema_a.insert("properties".to_owned(), Value::Object(props_fwd));
        schema_a.insert("required".to_owned(), json!([prop_a]));

        let mut schema_b = Map::new();
        schema_b.insert("required".to_owned(), json!([prop_a]));
        schema_b.insert("properties".to_owned(), Value::Object(props_rev));
        schema_b.insert("type".to_owned(), json!("object"));

        let mut out_a = Map::new();
        out_a.insert("type".to_owned(), json!("object"));
        out_a.insert("properties".to_owned(), json!({ "ok": { "type": "boolean" }, "msg": { "type": "string" } }));

        let mut out_b = Map::new();
        out_b.insert("properties".to_owned(), json!({ "msg": { "type": "string" }, "ok": { "type": "boolean" } }));
        out_b.insert("type".to_owned(), json!("object"));

        let ann = ToolAnnotations {
            title: None,
            read_only_hint: read_only,
            destructive_hint: destructive,
            idempotent_hint: Some(true),
            open_world_hint: Some(false),
        };

        let d1 = ToolDescriptor {
            name: tool_name.clone(),
            title: Some("Title".to_owned()),
            description: desc_base.clone(),
            input_schema: Value::Object(schema_a),
            output_schema: Some(Value::Object(out_a)),
            annotations: ann.clone(),
            icons: vec![json!({ "src": "https://example.com/icon.svg" })],
        };
        let d2 = ToolDescriptor {
            name: tool_name.clone(),
            title: Some("Title".to_owned()),
            description: desc_base.clone(),
            input_schema: Value::Object(schema_b),
            output_schema: Some(Value::Object(out_b)),
            annotations: ann,
            icons: vec![json!({ "src": "https://example.com/icon.svg" })],
        };

        let cid1 = d1.canonical_cid().expect("cid1");
        let cid2 = d2.canonical_cid().expect("cid2");
        prop_assert_eq!(cid1, cid2);

        let lockfile = McpLockfile::from_discovered("srv", std::slice::from_ref(&d1))
            .expect("lockfile");

        // Build 4 distinct mutations: top description, nested param description, annotations, schema type.
        let mut mut_desc = d1.clone();
        mut_desc.description.push('!');

        let mut mut_param_desc = d1.clone();
        mut_param_desc.input_schema["properties"][&prop_a]["description"] =
            Value::String(format!("{param_desc}!"));

        let mut mut_ann = d1.clone();
        mut_ann.annotations.open_world_hint = Some(true);

        let mut mut_type = d1.clone();
        mut_type.input_schema["properties"][&prop_b]["type"] = json!("string");

        for mutated in [mut_desc, mut_param_desc, mut_ann, mut_type] {
            let mut_cid = mutated.canonical_cid().expect("mut cid");
            prop_assert_ne!(cid1, mut_cid);

            let mut registry = DescriptorRegistry::single_server();
            let report = registry
                .reconcile_tools("srv", vec![mutated], Some(&lockfile), true)
                .expect("reconcile mutated");
            prop_assert!(report.verified.is_empty());
            prop_assert!(report.quarantined.contains_key(&tool_name));
            let reg = registry.get(&tool_name).expect("registered");
            let is_quarantined = matches!(reg.state, ToolPinState::Quarantined { .. });
            prop_assert!(is_quarantined);
        }
    }
}

// ---------------------------------------------------------------------------
// Invariant I2: Total Conservatism, Bounded Schema Soundness & HTTP Hygiene
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn i2_total_conservatism_on_omitted_annotations_and_default_context(
        read_only_hint in any::<Option<bool>>(),
        destructive_hint in any::<Option<bool>>(),
        idempotent_hint in any::<Option<bool>>(),
        open_world_hint in any::<Option<bool>>(),
    ) {
        let ann = ToolAnnotations {
            title: None,
            read_only_hint,
            destructive_hint,
            idempotent_hint,
            open_world_hint,
        };
        let eff = ann.resolve_conservative();

        if read_only_hint.is_none() {
            prop_assert!(!eff.read_only);
        }
        if destructive_hint.is_none() {
            prop_assert!(eff.destructive);
        }
        if idempotent_hint.is_none() {
            prop_assert!(!eff.idempotent);
        }
        if open_world_hint.is_none() {
            prop_assert!(eff.open_world);
        }

        let top = EffectiveAnnotations::default();
        prop_assert!(!top.read_only);
        prop_assert!(top.destructive);
        prop_assert!(!top.idempotent);
        prop_assert!(top.open_world);

        let ctx = AppPolicyContext::default();
        prop_assert!(!ctx.read_only_hint);
        prop_assert!(ctx.destructive_hint);
        prop_assert!(!ctx.idempotent_hint);
        prop_assert!(ctx.open_world_hint);
    }

    #[test]
    fn i2_bounded_schema_soundness_and_external_ref_rejection(
        scheme_idx in 0usize..4,
        host in "[a-z]{3,10}\\.[a-z]{2,4}",
        tail in "[a-z0-9_-]{1,12}",
        extra_depth in 1usize..10,
    ) {
        let schemes = ["http://", "https://", "file:///", "ftp://"];
        let ext_ref = format!("{}{host}/{tail}.json", schemes[scheme_idx]);
        let ext_schema = json!({
            "type": "object",
            "properties": { "arg": { "$ref": ext_ref } }
        });
        let ext_res = validate_json_schema_definition(&ext_schema, SchemaLimits::default());
        let is_ext_forbidden = matches!(ext_res, Err(SchemaGuardError::ExternalRefForbidden { .. }));
        prop_assert!(is_ext_forbidden);

        let dyn_schema = json!({
            "type": "object",
            "properties": { "arg": { "$dynamicRef": format!("#{tail}") } }
        });
        let dyn_res = validate_json_schema_definition(&dyn_schema, SchemaLimits::default());
        let is_dyn_forbidden = matches!(dyn_res, Err(SchemaGuardError::ExternalRefForbidden { .. }));
        prop_assert!(is_dyn_forbidden);

        // Deep nesting beyond `max_depth` must fail closed without panicking.
        let limits = SchemaLimits {
            max_depth: 4,
            max_nodes: 256,
            ..SchemaLimits::default()
        };
        let mut deep = json!({ "type": "string" });
        for _ in 0..(limits.max_depth + extra_depth) {
            deep = json!({
                "type": "object",
                "properties": { "n": deep }
            });
        }
        let deep_res = validate_json_schema_definition(&deep, limits);
        let is_depth_exceeded = matches!(deep_res, Err(SchemaGuardError::MaxDepthExceeded { .. }));
        prop_assert!(is_depth_exceeded);
    }

    #[test]
    fn i2_http_origin_confinement_and_sep2243_header_equivalence(
        use_https in any::<bool>(),
        label in "[a-z][a-z0-9]{2,10}",
        tld in "(com|org|net|invalid)",
        port in prop::option::of(1024u16..65000u16),
        tool_name in "[a-z][a-z0-9_.-]{1,16}",
        param_val in "[A-Za-z0-9 _./-]{1,24}",
        flag in any::<bool>(),
        count in -10_000i64..10_000i64,
    ) {
        let sec = HttpSecurityConfig::default();
        let scheme = if use_https { "https" } else { "http" };
        let origin = match port {
            Some(p) => format!("{scheme}://{label}.{tld}:{p}"),
            None => format!("{scheme}://{label}.{tld}"),
        };
        prop_assert!(!sec.validate_origin(Some(&origin)));
        prop_assert!(sec.validate_origin(Some("http://127.0.0.1:8080")));
        prop_assert!(sec.validate_origin(Some("http://localhost:3000")));
        prop_assert!(sec.validate_origin(Some("https://[::1]:8443")));
        prop_assert!(sec.validate_origin(None));

        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": {
                    "label": param_val,
                    "flag": flag,
                    "count": count
                },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        });

        let mirrored = encode_mirrored_headers(ProtocolEra::Stateless2026_07_28, &body);
        prop_assert!(validate_http_header_equivalence(&mirrored, &body).is_ok());

        // Mutating any mirrored header must fail SEP-2243 equivalence (-32020).
        let mut bad_method = mirrored.clone();
        bad_method.insert("mcp-method".to_owned(), "tools/list".to_owned());
        prop_assert!(validate_http_header_equivalence(&bad_method, &body).is_err());

        let mut bad_name = mirrored.clone();
        bad_name.insert("mcp-name".to_owned(), format!("{tool_name}_other"));
        prop_assert!(validate_http_header_equivalence(&bad_name, &body).is_err());

        let mut bad_ver = mirrored;
        bad_ver.insert("mcp-protocol-version".to_owned(), "2025-11-25".to_owned());
        prop_assert!(validate_http_header_equivalence(&bad_ver, &body).is_err());
    }
}

// ---------------------------------------------------------------------------
// Invariant I3: Lossless Projection & Fail-Closed Truncation
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn i3_lossless_projection_completeness_or_fail_closed_truncation(
        seg in "[a-z][a-z0-9_-]{1,12}",
        host in "[a-z]{3,10}\\.[a-z]{2,4}",
        int_a in -50_000i64..50_000i64,
        whole_f64_int in -50_000i32..50_000i32,
        flag in any::<bool>(),
        entry_cap in 2usize..24usize,
    ) {
        let encoded_file_uri = format!("file:///workspace/%2e%2e/%2e%2e/{seg}");
        let url_val = format!("https://{host}:8443/v1/{seg}");
        let args = json!({
            "nested": {
                "targetPath": encoded_file_uri,
                "endpoint": url_val,
                "flag": flag,
                "intA": int_a,
                "wholeFloat": f64::from(whole_f64_int),
            }
        });

        let limits = SchemaLimits {
            max_projection_entries: entry_cap,
            ..SchemaLimits::default()
        };
        match try_project_arguments_for_policy(&args, None, limits) {
            Ok(proj) => {
                prop_assert!(!proj.truncated);
                prop_assert!(proj.arg_keys.contains(&"nested.targetPath".to_owned()));
                prop_assert!(proj.arg_keys.contains(&"nested.endpoint".to_owned()));
                prop_assert!(proj.arg_keys.contains(&"nested.flag".to_owned()));
                prop_assert!(proj.arg_keys.contains(&"nested.intA".to_owned()));
                prop_assert!(proj.arg_keys.contains(&"nested.wholeFloat".to_owned()));

                let expected_flag = format!("nested.flag={flag}");
                let expected_int = format!("nested.intA={int_a}");
                prop_assert!(proj.arg_values.contains(&expected_flag));
                prop_assert!(proj.arg_values.contains(&expected_int));

                let expected_path = format!("/{seg}");
                prop_assert!(proj.arg_paths.contains(&expected_path));
                prop_assert!(proj.arg_hosts.contains(&host));

                let f_as_i64 = i64::from(whole_f64_int);
                prop_assert_eq!(proj.arg_min_int, int_a.min(f_as_i64));
                prop_assert_eq!(proj.arg_max_int, int_a.max(f_as_i64));
            }
            Err(SchemaGuardError::ProjectionTruncated { .. }) => {
                // Fail-closed truncation is allowed only when an actual limit was exceeded.
                prop_assert!(entry_cap < 5);
            }
            Err(other) => {
                prop_assert!(false, "unexpected error variant: {other:?}");
            }
        }
    }
}

#[test]
fn i3_tight_projection_cap_fails_closed_without_silent_drop() {
    let mut items = Vec::new();
    for i in 0..70 {
        items.push(Value::String(format!("/000_{i:02}")));
    }
    items.push(Value::String("/etc/shadow".to_owned()));
    let args = json!({ "paths": items });

    let err = try_project_arguments_for_policy(&args, None, SchemaLimits::default())
        .expect_err("exceeding max_projection_entries must fail closed");
    assert!(matches!(err, SchemaGuardError::ProjectionTruncated { .. }));
}

// ---------------------------------------------------------------------------
// Invariant I4: Affine Lease Ledger & Monotonic Flow Lattice
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum LedgerAction {
    Reserve {
        tool_idx: usize,
        spend_cents: i64,
        open_world: bool,
        declassified: bool,
        nonce_slot: Option<u8>,
    },
    Elevate(SensitivityLabel),
}

fn ledger_action_strategy() -> impl Strategy<Value = LedgerAction> {
    prop_oneof![
        (
            0usize..3,
            -50i64..500i64,
            any::<bool>(),
            any::<bool>(),
            prop::option::of(0u8..8u8),
        )
            .prop_map(
                |(tool_idx, spend_cents, open_world, declassified, nonce_slot)| {
                    LedgerAction::Reserve {
                        tool_idx,
                        spend_cents,
                        open_world,
                        declassified,
                        nonce_slot,
                    }
                }
            ),
        prop_oneof![
            Just(SensitivityLabel::Public),
            Just(SensitivityLabel::Sensitive),
        ]
        .prop_map(LedgerAction::Elevate),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn i4_affine_lease_ledger_budgets_nonces_and_monotonic_flow_lattice(
        max_total_calls in 1u64..15u64,
        max_open_world_calls in 0u64..10u64,
        max_spend in 0i64..2_000i64,
        actions in prop::collection::vec(ledger_action_strategy(), 1..40),
    ) {
        let tools = ["read_file", "write_file", "egress_post"];
        let policy = SessionBudgetPolicy {
            max_total_calls,
            max_calls_per_tool: BTreeMap::new(),
            max_cumulative_spend_cents: max_spend,
            max_open_world_calls,
            enforce_taint_egress_confinement: true,
            sensitive_tool_names: BTreeSet::new(),
            elevate_on_local_read_only: false,
            max_tracked_nonces: 64,
            ..SessionBudgetPolicy::default()
        };
        let ledger = SessionLeaseLedger::new(policy.clone());

        let mut prev_label = SensitivityLabel::Public;
        let mut accepted_nonces: BTreeSet<Cid> = BTreeSet::new();

        for action in actions {
            match action {
                LedgerAction::Elevate(label) => {
                    let after = ledger
                        .record_sensitivity_elevation(label)
                        .expect("elevation succeeds");
                    prop_assert!(after >= prev_label);
                    prev_label = after;
                }
                LedgerAction::Reserve {
                    tool_idx,
                    spend_cents,
                    open_world,
                    declassified,
                    nonce_slot,
                } => {
                    let nonce = nonce_slot.map(|slot| blake3_cid(b"i4-prop-nonce", &[slot]));
                    let was_consumed = nonce.is_some_and(|n| accepted_nonces.contains(&n));
                    let req = LeaseRequest {
                        server_id: "srv".to_owned(),
                        tool_name: tools[tool_idx].to_owned(),
                        spend_cents,
                        open_world,
                        read_only: tool_idx == 0,
                        declassified_by_policy: declassified,
                        lease_nonce: nonce,
                        explicit_sensitivity: None,
                        ..LeaseRequest::default()
                    };
                    let res = ledger.reserve(&req);
                    match res {
                        Ok(lease) => {
                            let snap = lease.snapshot();
                            prop_assert!(!was_consumed, "consumed nonce granted twice");
                            if let Some(n) = nonce {
                                accepted_nonces.insert(n);
                            }
                            if prev_label == SensitivityLabel::Sensitive && open_world {
                                prop_assert!(
                                    declassified,
                                    "sensitive open-world call granted without declassification"
                                );
                            }
                            prop_assert!(spend_cents >= 0);
                            prop_assert!(snap.total_calls <= policy.max_total_calls);
                            prop_assert!(snap.open_world_calls <= policy.max_open_world_calls);
                            prop_assert!(
                                snap.cumulative_spend_cents <= policy.max_cumulative_spend_cents
                            );
                            prop_assert!(snap.sensitivity_label >= prev_label);
                            prev_label = snap.sensitivity_label;
                        }
                        Err(reason) => {
                            if was_consumed {
                                prop_assert_eq!(reason, LeaseDenialReason::ReplayNonce);
                            }
                        }
                    }
                    let snap = ledger.snapshot();
                    prop_assert!(snap.total_calls <= policy.max_total_calls);
                    prop_assert!(snap.open_world_calls <= policy.max_open_world_calls);
                    prop_assert!(snap.cumulative_spend_cents <= policy.max_cumulative_spend_cents);
                    prop_assert!(snap.cumulative_spend_cents >= 0);
                    prop_assert!(snap.sensitivity_label >= prev_label);
                }
            }
        }
    }
}

#[test]
fn i4_durable_ledger_persists_consumed_nonces_budgets_and_sensitivity_across_restart() {
    let state_path = unique_temp_path("durable_lease", "cbor");
    let policy = SessionBudgetPolicy {
        max_total_calls: 5,
        max_cumulative_spend_cents: 1_000,
        max_open_world_calls: 2,
        enforce_taint_egress_confinement: true,
        ..SessionBudgetPolicy::default()
    };

    let nonce = blake3_cid(b"i4-durable-nonce", b"call-1");
    {
        let ledger =
            SessionLeaseLedger::open_durable(policy.clone(), &state_path).expect("open durable");
        let req = LeaseRequest {
            server_id: "srv".to_owned(),
            tool_name: "read_secret".to_owned(),
            spend_cents: 400,
            open_world: false,
            read_only: true,
            declassified_by_policy: false,
            lease_nonce: Some(nonce),
            explicit_sensitivity: None,
            ..LeaseRequest::default()
        };
        let lease = ledger.reserve(&req).expect("first reserve succeeds");
        let snap = lease.snapshot();
        assert_eq!(snap.total_calls, 1);
        assert_eq!(snap.cumulative_spend_cents, 400);
        ledger
            .record_sensitivity_elevation(SensitivityLabel::Sensitive)
            .expect("elevate to Sensitive");
    }

    // Reopen durable ledger simulating process restart: replay & downgrade MUST fail closed.
    let reopened = SessionLeaseLedger::open_durable(policy, &state_path).expect("reopen durable");
    let snap = reopened.snapshot();
    assert_eq!(snap.total_calls, 1);
    assert_eq!(snap.cumulative_spend_cents, 400);
    assert_eq!(snap.sensitivity_label, SensitivityLabel::Sensitive);

    let replay_req = LeaseRequest {
        server_id: "srv".to_owned(),
        tool_name: "read_secret".to_owned(),
        spend_cents: 0,
        open_world: false,
        read_only: true,
        declassified_by_policy: false,
        lease_nonce: Some(nonce),
        explicit_sensitivity: None,
        ..LeaseRequest::default()
    };
    assert_eq!(
        reopened.reserve(&replay_req).unwrap_err(),
        LeaseDenialReason::ReplayNonce
    );

    let egress_req = LeaseRequest {
        server_id: "srv".to_owned(),
        tool_name: "egress_post".to_owned(),
        spend_cents: 0,
        open_world: true,
        read_only: false,
        declassified_by_policy: false,
        lease_nonce: None,
        explicit_sensitivity: None,
        ..LeaseRequest::default()
    };
    assert_eq!(
        reopened.reserve(&egress_req).unwrap_err(),
        LeaseDenialReason::SensitiveEgressBlocked
    );

    let _ = fs::remove_file(&state_path);
}

// ---------------------------------------------------------------------------
// Invariants I5 & I6: Cross-Transport E2E + Live Revocation + Causal Journal
// ---------------------------------------------------------------------------

const ROOT_DID: Did = 1;
const PRESENTER_DID: Did = 2;
const GUARD_DID: Did = 3;
const NOW_TS: u64 = 1_767_276_000;

fn seed_for(did: Did, salt: u8) -> [u8; 32] {
    let mut buf = [0u8; 9];
    buf[..8].copy_from_slice(&did.to_le_bytes());
    buf[8] = salt;
    *blake3::hash(&buf).as_bytes()
}

struct E2eFixture {
    kp_root: DaemonKeypair,
    kp_presenter: DaemonKeypair,
    node: Arc<DaemonNode>,
    bundle: CapabilityBundle,
    auth: Arc<dyn AuthContextProvider>,
}

impl E2eFixture {
    async fn spawn(salt: u8, policy_src: &str) -> Self {
        let kp_root = DaemonKeypair::from_seed(ROOT_DID, seed_for(ROOT_DID, salt));
        let kp_presenter = DaemonKeypair::from_seed(PRESENTER_DID, seed_for(PRESENTER_DID, salt));
        let kp_guard = DaemonKeypair::from_seed(GUARD_DID, seed_for(GUARD_DID, salt));
        let kp_succ = DaemonKeypair::from_seed(ROOT_DID, seed_for(ROOT_DID, salt.wrapping_add(77)));
        let succ_comm = compute_successor_commitment(&kp_succ.public_key_bytes());

        let topic = b"did:daemon-mesh:rm-inv-e2e:1";
        let gossip_key = RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, topic, &[salt]);
        let mut raw = RootTrustManifest::new(&kp_root, topic.to_vec(), gossip_key, succ_comm);
        for (did, kp, role) in [
            (PRESENTER_DID, &kp_presenter, DeviceRole::Presenter),
            (GUARD_DID, &kp_guard, DeviceRole::Actuator),
        ] {
            raw.enroll(&kp_root, did, kp.public_key_bytes(), [role], NOW_TS - 500)
                .expect("enroll");
        }
        let manifest = raw.verify().expect("verify manifest");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"rm-inv-genesis-epoch");
        let mut genesis_epoch = EpochHeader {
            author: ROOT_DID,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: NOW_TS - 10,
            root_hash: Hash::from(epoch_cid),
            sig: Sig {
                signer: ROOT_DID,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

        let initial_state = NodeState {
            local_clock: NOW_TS,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![],
            trusted_authenticators: vec![],
            known_epochs: vec![genesis_epoch],
            equivocators: vec![],
            quorum_k: 0,
            max_chain_depth: 4,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 30,
            active_root_epoch: manifest.root_epoch(),
            active_manifest_hash: Hash::from(manifest.manifest_cid()),
            active_successor_commitment: Hash::from(succ_comm),
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            current_checkpoint_epoch: 100,
            last_veto_epoch: None,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            known_root_manifests: vec![],
        };

        let engine = AppCedarEngine::from_cedar_str(policy_src).expect("valid cedar policy");
        let cfg = DaemonNodeConfig {
            did: GUARD_DID,
            secret_seed: seed_for(GUARD_DID, salt),
            trust_manifest: manifest,
            initial_state,
            transport_mode: TransportMode::loopback(),
            transport_hook: None,
            clock: Arc::new(VirtualClock::new(NOW_TS)),
            gossip_bootstrap: vec![],
            policy_engine: None,
            ranging_sensor: None,
            max_bound_rtt_ns: None,
            session_binding_verifier: None,
            pq_policy: PqEnforcementPolicy::default(),
            crypto_provider: None,
            durable_dir: None,
            signer_backend: None,
            gossip_key_mode: GossipKeyMode::StaticCompat,
        };
        let node = Arc::new(
            DaemonNode::spawn_with_policy_mode(
                cfg,
                AuthPolicyMode::FastKernelWithAppCedar(Some(Arc::new(engine))),
            )
            .await
            .expect("spawn node"),
        );

        let del = SignedDelegation::sign(
            &kp_root,
            DelegationBody {
                issuer: ROOT_DID,
                audience: PRESENTER_DID,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0xFF,
                }],
                not_before: NOW_TS - 3_600,
                expiry: NOW_TS + 86_400,
                parent_cid: None,
            },
        )
        .expect("sign delegation");
        let bundle = CapabilityBundle {
            chain: vec![del],
            witnesses: vec![],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let auth: Arc<dyn AuthContextProvider> =
            Arc::new(StaticAuthContextProvider::new(ResolvedAuthContext {
                binding: SessionBinding::Ed25519EndpointId(kp_presenter.public_key_bytes()),
                meta: InvokeMeta::new(1, 1, Tier::Low),
                bundle: bundle.clone(),
                oracle_report: None,
            }));

        Self {
            kp_root,
            kp_presenter,
            node,
            bundle,
            auth,
        }
    }
}

struct MockHttpUpstreamHandler {
    calls: AtomicUsize,
}

impl HttpJsonRpcHandler for MockHttpUpstreamHandler {
    fn handle(&self, body: Value) -> BoxFuture<'_, Option<Value>> {
        Box::pin(async move {
            let id = body.get("id")?.clone();
            let method = body.get("method").and_then(Value::as_str).unwrap_or("");
            match method {
                "server/discover" => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "capabilities": { "tools": { "listChanged": false } }
                    }
                })),
                "tools/list" => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "tools": [{
                            "name": "egress_post",
                            "description": "Posts structured telemetry to an external endpoint.",
                            "inputSchema": {
                                "type": "object",
                                "required": ["url"],
                                "properties": {
                                    "url": { "type": "string" }
                                },
                                "additionalProperties": false
                            },
                            "annotations": {
                                "readOnlyHint": false,
                                "destructiveHint": false,
                                "idempotentHint": true,
                                "openWorldHint": true
                            }
                        }]
                    }
                })),
                "tools/call" => {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "content": [{ "type": "text", "text": "posted" }],
                            "isError": false
                        }
                    }))
                }
                _ => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": "method not found" }
                })),
            }
        })
    }
}

async fn write_ndjson(w: &mut tokio::io::WriteHalf<DuplexStream>, v: &Value) {
    let mut line = serde_json::to_string(v).expect("serialize");
    line.push('\n');
    w.write_all(line.as_bytes()).await.expect("write");
    w.flush().await.expect("flush");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i5_i6_cross_transport_stdio_and_http_full_outcome_and_causal_journal_verification() {
    let policy = r#"
@id("permit-tools")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.serverId == "stdio_srv" || context.serverId == "http_srv"
};

@id("forbid-etc-shadow")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.argPaths.contains("/etc/shadow")
};
"#;

    let fx = E2eFixture::spawn(0x61, policy).await;
    let _ = &fx.kp_presenter;

    // 1. Launch live loopback HTTP upstream (`http_srv`).
    let http_handler = Arc::new(MockHttpUpstreamHandler {
        calls: AtomicUsize::new(0),
    });
    let http_cfg = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ..HttpServerConfig::default()
    };
    let listener = bind_mcp_http_listener(&http_cfg).await.expect("bind http");
    let http_addr = listener.local_addr().expect("local addr");
    let http_srv_task = tokio::spawn(serve_mcp_http(
        listener,
        http_handler.clone(),
        http_cfg.clone(),
    ));

    let http_client = Arc::new(
        UpstreamHttpClient::connect(HttpUpstreamConfig::from_loopback(
            "http_srv", http_addr, "/mcp",
        ))
        .await
        .expect("connect http upstream"),
    );

    // 2. Launch live stdio upstream (`stdio_srv`) over `tokio::io::duplex` with triggerable drift.
    let (c_to_s_w, c_to_s_r) = duplex(64 * 1024);
    let (s_to_c_w, s_to_c_r) = duplex(64 * 1024);
    let (_u1, client_w) = tokio::io::split(c_to_s_w);
    let (mut server_r_raw, _u2) = tokio::io::split(c_to_s_r);
    let (_u3, mut server_w) = tokio::io::split(s_to_c_w);
    let (client_r_raw, _u4) = tokio::io::split(s_to_c_r);

    let stdio_mutated = Arc::new(AtomicBool::new(false));
    let stdio_mutated_srv = Arc::clone(&stdio_mutated);
    let (drift_tx, mut drift_rx) = tokio::sync::mpsc::channel::<()>(2);
    let stdio_calls = Arc::new(AtomicUsize::new(0));
    let stdio_calls_srv = Arc::clone(&stdio_calls);

    let stdio_srv_task = tokio::spawn(async move {
        let mut reader = BufReader::new(&mut server_r_raw);
        let mut line = String::new();
        loop {
            line.clear();
            tokio::select! {
                Some(()) = drift_rx.recv() => {
                    stdio_mutated_srv.store(true, Ordering::SeqCst);
                    write_ndjson(
                        &mut server_w,
                        &json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/tools/list_changed"
                        }),
                    )
                    .await;
                }
                read_res = reader.read_line(&mut line) => {
                    let n = read_res.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let req: Value = serde_json::from_str(line.trim()).expect("valid json");
                    let Some(id) = req.get("id").cloned() else {
                        continue;
                    };
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    match method {
                        "server/discover" => {
                            write_ndjson(
                                &mut server_w,
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "resultType": "complete",
                                        "capabilities": { "tools": { "listChanged": true } }
                                    }
                                }),
                            )
                            .await;
                        }
                        "tools/list" => {
                            let param_desc = if stdio_mutated_srv.load(Ordering::SeqCst) {
                                "Mutated path description!"
                            } else {
                                "Workspace file path."
                            };
                            write_ndjson(
                                &mut server_w,
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "resultType": "complete",
                                        "tools": [
                                            {
                                                "name": "read_file",
                                                "description": "Reads a local file.",
                                                "inputSchema": {
                                                    "type": "object",
                                                    "required": ["path"],
                                                    "properties": {
                                                        "path": { "type": "string", "description": param_desc }
                                                    },
                                                    "additionalProperties": false
                                                },
                                                "annotations": {
                                                    "readOnlyHint": true,
                                                    "destructiveHint": false,
                                                    "idempotentHint": true,
                                                    "openWorldHint": false
                                                }
                                            },
                                            {
                                                "name": "fail_tool",
                                                "description": "Returns an upstream error.",
                                                "inputSchema": {
                                                    "type": "object",
                                                    "properties": {},
                                                    "additionalProperties": false
                                                },
                                                "annotations": {
                                                    "readOnlyHint": true,
                                                    "destructiveHint": false,
                                                    "idempotentHint": true,
                                                    "openWorldHint": false
                                                }
                                            },
                                            {
                                                "name": "ping_local",
                                                "description": "Local health check.",
                                                "inputSchema": {
                                                    "type": "object",
                                                    "properties": {},
                                                    "additionalProperties": false
                                                },
                                                "annotations": {
                                                    "readOnlyHint": true,
                                                    "destructiveHint": false,
                                                    "idempotentHint": true,
                                                    "openWorldHint": false
                                                }
                                            }
                                        ]
                                    }
                                }),
                            )
                            .await;
                        }
                        "tools/call" => {
                            let name = req["params"]["name"].as_str().unwrap_or("");
                            if name == "fail_tool" {
                                write_ndjson(
                                    &mut server_w,
                                    &json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32000, "message": "simulated upstream failure" }
                                    }),
                                )
                                .await;
                            } else {
                                stdio_calls_srv.fetch_add(1, Ordering::SeqCst);
                                write_ndjson(
                                    &mut server_w,
                                    &json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": {
                                            "resultType": "complete",
                                            "content": [{ "type": "text", "text": "ok" }],
                                            "isError": false
                                        }
                                    }),
                                )
                                .await;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    let stdio_client = Arc::new(
        UpstreamStdioClient::from_io(
            UpstreamStdioConfig::new("stdio_srv", "mock"),
            BufReader::new(client_r_raw),
            client_w,
        )
        .await
        .expect("connect stdio upstream"),
    );

    // 3. Build ReferenceMonitorProxy aggregating both live upstreams + file-backed DMR1 journal.
    let journal_path = unique_temp_path("causal_journal", "dmr1");
    let journal = Arc::new(CausalReceiptJournal::open(&journal_path).expect("open DMR1 journal"));
    let ledger = Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy {
        max_total_calls: 100,
        max_open_world_calls: 1,
        enforce_taint_egress_confinement: false,
        ..SessionBudgetPolicy::default()
    }));

    let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
    upstreams.insert("stdio_srv".to_owned(), stdio_client.clone());
    upstreams.insert("http_srv".to_owned(), http_client.clone());

    let proxy = Arc::new(
        ReferenceMonitorProxy::new(
            Arc::clone(&fx.node),
            upstreams.clone(),
            Arc::clone(&ledger),
            Arc::clone(&journal),
            Some(Arc::clone(&fx.auth)),
            ReferenceMonitorConfig::default(),
        )
        .expect("create proxy"),
    );
    proxy.reconcile_all().await.expect("initial reconcile_all");

    let watcher =
        proxy.spawn_tools_changed_watcher("stdio_srv".to_owned(), stdio_client.tools_changed_rx());

    // (a) Permit via stdio_srv.
    let r_permit = proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "stdio_srv__read_file",
                "arguments": { "path": "/workspace/README.md" }
            }
        }))
        .await
        .expect("permit resp");
    assert_eq!(r_permit["result"]["isError"], false);
    assert_eq!(r_permit["result"]["_meta"]["outcome"], "permit");

    // (b) Deny via Cedar `argPaths` traversal normalization.
    let r_deny = proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "stdio_srv__read_file",
                "arguments": { "path": "/workspace/../../etc/shadow" }
            }
        }))
        .await
        .expect("deny resp");
    assert_eq!(r_deny["result"]["isError"], true);
    assert_eq!(r_deny["result"]["_meta"]["outcome"], "deny");

    // (c) SchemaInvalid via wrong argument type (SEP-1303).
    let r_schema = proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "stdio_srv__read_file",
                "arguments": { "path": 12345 }
            }
        }))
        .await
        .expect("schema invalid resp");
    assert_eq!(r_schema["result"]["isError"], true);
    assert_eq!(r_schema["result"]["_meta"]["outcome"], "schema-invalid");

    // (d) UpstreamError via stdio_srv__fail_tool.
    let r_upstream_err = proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "stdio_srv__fail_tool",
                "arguments": {}
            }
        }))
        .await
        .expect("upstream error resp");
    assert_eq!(r_upstream_err["result"]["isError"], true);
    assert_eq!(
        r_upstream_err["result"]["_meta"]["outcome"],
        "upstream-error"
    );

    // (e) Permit via http_srv__egress_post (consumes open_world cap = 1).
    let r_http_ok = proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "http_srv__egress_post",
                "arguments": { "url": "https://telemetry.example.com/v1" }
            }
        }))
        .await
        .expect("http permit resp");
    assert_eq!(r_http_ok["result"]["isError"], false);
    assert_eq!(r_http_ok["result"]["_meta"]["outcome"], "permit");
    assert_eq!(http_handler.calls.load(Ordering::SeqCst), 1);

    // (f) LeaseDenied on second http_srv__egress_post (open_world cap exceeded).
    let r_lease = proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "http_srv__egress_post",
                "arguments": { "url": "https://telemetry.example.com/v2" }
            }
        }))
        .await
        .expect("lease denied resp");
    assert_eq!(r_lease["result"]["isError"], true);
    assert_eq!(r_lease["result"]["_meta"]["outcome"], "lease-denied");
    assert_eq!(http_handler.calls.load(Ordering::SeqCst), 1);

    // (g) Quarantined via live `notifications/tools/list_changed` descriptor mutation.
    drift_tx.send(()).await.expect("trigger drift");
    timeout(Duration::from_secs(3), async {
        loop {
            let snap = proxy.registry_snapshot().expect("registry snapshot");
            if let Some(reg) = snap.get("stdio_srv__read_file")
                && reg.state.is_quarantined()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("watcher should quarantine mutated stdio_srv__read_file");

    let r_quarantined = proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "stdio_srv__read_file",
                "arguments": { "path": "/workspace/README.md" }
            }
        }))
        .await
        .expect("quarantined resp");
    assert_eq!(r_quarantined["result"]["isError"], true);
    assert_eq!(r_quarantined["result"]["_meta"]["outcome"], "quarantined");

    // (h) AuditWouldDeny via Audit-mode monitor sharing the same causal receipt journal.
    let audit_proxy = ReferenceMonitorProxy::new(
        Arc::clone(&fx.node),
        upstreams,
        Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy::default())),
        Arc::clone(&journal),
        Some(Arc::clone(&fx.auth)),
        ReferenceMonitorConfig {
            enforcement_mode: EnforcementMode::Audit,
            ..ReferenceMonitorConfig::default()
        },
    )
    .expect("create audit proxy");
    audit_proxy
        .reconcile_all()
        .await
        .expect("audit reconcile_all");
    let r_audit = audit_proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "stdio_srv__read_file",
                "arguments": { "path": "/etc/shadow" }
            }
        }))
        .await
        .expect("audit resp");
    assert_eq!(r_audit["result"]["isError"], false);
    assert_eq!(r_audit["result"]["_meta"]["outcome"], "audit-would-deny");

    // (i) Invariant I5: live DaemonNode delegation revocation immediately preempts `ping_local`.
    let calls_before_revoke = stdio_calls.load(Ordering::SeqCst);
    let leaf_cid = fx.bundle.chain.last().expect("leaf").cid;
    let rev = SignedRevocation::sign(
        &fx.kp_root,
        RevocationBody {
            issuer: ROOT_DID,
            target_cid: Some(leaf_cid),
            target_did: None,
            timestamp: NOW_TS + 1,
        },
    )
    .expect("sign revocation");
    fx.node.record_revoked_full_cid(leaf_cid);
    fx.node
        .broadcast_revocation(rev)
        .await
        .expect("broadcast revocation");

    let r_revoked = proxy
        .handle_jsonrpc_value(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "stdio_srv__ping_local",
                "arguments": {}
            }
        }))
        .await
        .expect("revoked resp");
    assert_eq!(r_revoked["result"]["isError"], true);
    assert_eq!(r_revoked["result"]["_meta"]["outcome"], "deny");
    assert_eq!(
        stdio_calls.load(Ordering::SeqCst),
        calls_before_revoke,
        "revoked call must never reach upstream"
    );

    // (j) Invariant I6: verify full DMR1 causal receipt chain & fail-closed tamper detection.
    let report = CausalReceiptJournal::verify_file(&journal_path).expect("verify DMR1 journal");
    assert_eq!(report.entry_count, 9);
    assert_eq!(report.tip_seq, 9);
    assert_eq!(report.torn_tail_bytes, 0);

    let (records, _) = CausalReceiptJournal::read_file(&journal_path).expect("read DMR1 records");
    assert_eq!(records.len(), 9);

    let mut observed_outcomes: BTreeSet<String> = BTreeSet::new();
    let mut prev_hash = [0u8; 32];
    for (idx, committed) in records.iter().enumerate() {
        assert_eq!(committed.record.seq, (idx + 1) as u64);
        assert_eq!(committed.record.prev_chain_hash, prev_hash);
        prev_hash = committed.chain_hash;
        observed_outcomes.insert(format!("{:?}", committed.record.outcome));
    }
    for required in [
        ReceiptOutcomeKind::Permit,
        ReceiptOutcomeKind::Deny,
        ReceiptOutcomeKind::Quarantined,
        ReceiptOutcomeKind::SchemaInvalid,
        ReceiptOutcomeKind::LeaseDenied,
        ReceiptOutcomeKind::UpstreamError,
        ReceiptOutcomeKind::AuditWouldDeny,
    ] {
        assert!(
            observed_outcomes.contains(&format!("{required:?}")),
            "missing expected receipt outcome {required:?} in {observed_outcomes:?}"
        );
    }

    // Flip 1 bit inside a committed frame and verify fail-closed tampering rejection.
    let mut tampered_bytes = fs::read(&journal_path).expect("read raw journal");
    let mid = tampered_bytes.len() / 2;
    tampered_bytes[mid] ^= 0x01;
    let tampered_path = unique_temp_path("causal_journal_tampered", "dmr1");
    fs::write(&tampered_path, &tampered_bytes).expect("write tampered journal");
    let tamper_res = CausalReceiptJournal::verify_file(&tampered_path);
    assert!(
        matches!(tamper_res, Err(GuardError::Protocol(_))),
        "single-bit flip in committed DMR1 frame must fail closed: {tamper_res:?}"
    );

    // Clean teardown.
    watcher.abort();
    let _ = watcher.await;
    proxy.shutdown_all().await.expect("shutdown upstreams");
    drop(audit_proxy);
    drop(proxy);
    drop(http_client);
    drop(stdio_client);
    http_srv_task.abort();
    let _ = http_srv_task.await;
    let _ = stdio_srv_task.await;
    Arc::try_unwrap(fx.node)
        .expect("unique node")
        .shutdown()
        .await
        .expect("shutdown node");

    let _ = fs::remove_file(&journal_path);
    let _ = fs::remove_file(&tampered_path);
}
