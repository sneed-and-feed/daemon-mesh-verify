//! Integration smoke tests exercising the compiled `daemon-mesh` binary.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_daemon-mesh");

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "daemon-mesh-cli-smoke-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn cli_help_lists_all_subcommands() {
    let out = Command::new(BIN)
        .arg("--help")
        .output()
        .expect("run daemon-mesh --help");
    assert!(
        out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for sub in [
        "enroll", "serve", "witness", "invoke", "revoke", "recover", "guard", "oracle", "radio",
        "demo",
    ] {
        assert!(
            stdout.contains(sub),
            "--help output missing subcommand '{sub}':\n{stdout}"
        );
    }
}

#[test]
fn cli_enroll_serve_and_recover_modes() {
    let mesh_dir = unique_temp_dir("enroll-recover");
    let data_succ = mesh_dir.join("data_successor");
    let data_guard = mesh_dir.join("data_guardian");

    // 1. Enroll default 3 peers (hub, phone, watch) + mixed Human+Device guardians.
    let enroll_out = Command::new(BIN)
        .args([
            "enroll",
            "--mesh-dir",
            mesh_dir.to_str().expect("utf8 mesh_dir"),
            "--peers",
            "3",
            "--seed",
            "777",
        ])
        .output()
        .expect("run enroll");
    assert!(
        enroll_out.status.success(),
        "enroll failed: {}",
        String::from_utf8_lossy(&enroll_out.stderr)
    );
    let enroll_stdout = String::from_utf8_lossy(&enroll_out.stdout);
    assert!(enroll_stdout.contains("Daemon Mesh Enrollment Complete"));
    assert!(enroll_stdout.contains("enrolled_peers:   3"));
    assert!(mesh_dir.join("mesh_manifest.cbor").is_file());
    assert!(mesh_dir.join("node_hub.json").is_file());
    assert!(mesh_dir.join("node_phone.json").is_file());
    assert!(mesh_dir.join("node_watch.json").is_file());

    // 2. Short scripted serve run verifying RatchetStrict startup + clean shutdown.
    let serve_out = Command::new(BIN)
        .args([
            "serve",
            "--mesh-dir",
            mesh_dir.to_str().expect("utf8 mesh_dir"),
            "--node",
            "hub",
            "--uwb-cm",
            "40",
            "--duration-ms",
            "150",
        ])
        .output()
        .expect("run serve");
    assert!(
        serve_out.status.success(),
        "serve failed: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );
    let serve_stdout = String::from_utf8_lossy(&serve_out.stdout);
    assert!(serve_stdout.contains("Daemon Mesh Node Serving"));
    assert!(serve_stdout.contains("gossip_key_mode:  RatchetStrict"));
    assert!(serve_stdout.contains("uwb_ranging:      40 cm"));
    assert!(serve_stdout.contains("stopped cleanly."));

    // 3. Planned 0-epoch successor rotation with durable rollback seal.
    let succ_out = Command::new(BIN)
        .args([
            "recover",
            "--mesh-dir",
            mesh_dir.to_str().expect("utf8 mesh_dir"),
            "--mode",
            "successor",
            "--data-dir",
            data_succ.to_str().expect("utf8 data_succ"),
        ])
        .output()
        .expect("run recover successor");
    assert!(
        succ_out.status.success(),
        "recover successor failed: {}",
        String::from_utf8_lossy(&succ_out.stderr)
    );
    let succ_stdout = String::from_utf8_lossy(&succ_out.stdout);
    assert!(succ_stdout.contains("Planned Owner-Root Successor Rotation Complete"));
    assert!(succ_stdout.contains("epoch_transition:  0 -> 1"));
    assert!(succ_stdout.contains("durable_seal:      hw_counter=1 root_epoch=1"));

    // 4. Mixed Human+Device guardian quorum recovery with durable rollback seal.
    let guard_out = Command::new(BIN)
        .args([
            "recover",
            "--mesh-dir",
            mesh_dir.to_str().expect("utf8 mesh_dir"),
            "--mode",
            "guardian",
            "--data-dir",
            data_guard.to_str().expect("utf8 data_guard"),
        ])
        .output()
        .expect("run recover guardian");
    assert!(
        guard_out.status.success(),
        "recover guardian failed: {}",
        String::from_utf8_lossy(&guard_out.stderr)
    );
    let guard_stdout = String::from_utf8_lossy(&guard_out.stdout);
    assert!(guard_stdout.contains("Mixed Human+Device Guardian Recovery Complete"));
    assert!(guard_stdout.contains("HomogeneousGuardianQuorum"));
    assert!(guard_stdout.contains("epoch_transition:  0 -> 1"));
    assert!(guard_stdout.contains("durable_seal:      hw_counter=1 root_epoch=1"));

    let _ = fs::remove_dir_all(&mesh_dir);
}

#[test]
fn cli_demo_executes_all_eight_live_stages() {
    let demo_dir = unique_temp_dir("demo");
    let out = Command::new(BIN)
        .args(["demo", "--mesh-dir", demo_dir.to_str().expect("utf8 dir")])
        .output()
        .expect("run daemon-mesh demo");
    assert!(
        out.status.success(),
        "demo failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for marker in [
        "[Stage 1/8]",
        "gossip_key_mode=RatchetStrict static_key_in_ram=false",
        "[Stage 2/8]",
        "distance=35 cm",
        "wire=640 B",
        "Decision=Permit",
        "[Stage 3/8]",
        "envelope=256 B",
        "Decision=Deny(RevokedCid)",
        "[Stage 4/8]",
        "torn_tail_truncated=",
        "step 0 replay rejected",
        "[Stage 5/8]",
        "epoch 0 -> 1",
        "[Stage 6/8]",
        "median=100010",
        "outliers_filtered=1",
        "[Stage 7/8]",
        "fragments=2 zero-QUIC=true",
        "[Stage 8/8]",
        "Decision=Deny(PolicyForbid)",
        "ALL 8 STAGES PASSED",
    ] {
        assert!(
            stdout.contains(marker),
            "demo output missing expected marker '{marker}':\n{stdout}"
        );
    }

    let _ = fs::remove_dir_all(&demo_dir);
}

#[test]
fn cli_oracle_radio_and_guard_with_app_policy() {
    let mesh_dir = unique_temp_dir("suite-subcommands");
    let mesh_str = mesh_dir.to_str().expect("utf8 mesh_dir");

    let enroll_out = Command::new(BIN)
        .args([
            "enroll",
            "--mesh-dir",
            mesh_str,
            "--peers",
            "3",
            "--seed",
            "5150",
        ])
        .output()
        .expect("run enroll");
    assert!(
        enroll_out.status.success(),
        "enroll failed: {}",
        String::from_utf8_lossy(&enroll_out.stderr)
    );

    // 1. `daemon-mesh oracle` 2-of-3 Byzantine outlier filtering over pooled QUIC.
    let oracle_out = Command::new(BIN)
        .args([
            "oracle",
            "--mesh-dir",
            mesh_str,
            "--feed",
            "btc-usd-cents",
            "--round",
            "1",
            "--quorum",
            "2",
            "--values",
            "1000,1005,9999",
            "--max-dispersion",
            "50",
        ])
        .output()
        .expect("run oracle");
    assert!(
        oracle_out.status.success(),
        "oracle failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&oracle_out.stdout),
        String::from_utf8_lossy(&oracle_out.stderr)
    );
    let oracle_stdout = String::from_utf8_lossy(&oracle_out.stdout);
    assert!(oracle_stdout.contains("Daemon Mesh Oracle Consensus"));
    assert!(oracle_stdout.contains("consensus_value:   1002"));
    assert!(oracle_stdout.contains("outliers_filtered: 1"));
    assert!(oracle_stdout.contains("verified:          true"));

    // 2. `daemon-mesh radio` LoRa 237 B loopback self-test with zero QUIC.
    let radio_out = Command::new(BIN)
        .args([
            "radio",
            "--mesh-dir",
            mesh_str,
            "--node",
            "hub",
            "--profile",
            "lora237",
            "--duration-ms",
            "1500",
        ])
        .output()
        .expect("run radio");
    assert!(
        radio_out.status.success(),
        "radio failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&radio_out.stdout),
        String::from_utf8_lossy(&radio_out.stderr)
    );
    let radio_stdout = String::from_utf8_lossy(&radio_out.stdout);
    assert!(radio_stdout.contains("Daemon Mesh Off-Grid Packet Radio Bridge"));
    assert!(radio_stdout.contains("loopback self-test (zero QUIC)"));
    assert!(radio_stdout.contains("tx_frames=2 rx_frames=2 dropped_crc=0"));
    assert!(radio_stdout.contains("(applied=true)"));
    assert!(radio_stdout.contains("stopped cleanly."));

    // 3. `daemon-mesh guard` with a real DaemonApp Cedar `--app-policy` file.
    let policy_path = mesh_dir.join("spend_cap.cedar");
    fs::write(
        &policy_path,
        r#"
@id("permit-all-tools")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
);

@id("forbid-over-cap")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.amountCents > 50000
};
"#,
    )
    .expect("write app policy");

    let guard_out = Command::new(BIN)
        .args([
            "guard",
            "--mesh-dir",
            mesh_str,
            "--node",
            "hub",
            "--app-policy",
            policy_path.to_str().expect("utf8 policy path"),
            "--duration-ms",
            "150",
        ])
        .output()
        .expect("run guard");
    assert!(
        guard_out.status.success(),
        "guard failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&guard_out.stdout),
        String::from_utf8_lossy(&guard_out.stderr)
    );
    let guard_stdout = String::from_utf8_lossy(&guard_out.stdout);
    assert!(guard_stdout.contains("Daemon Mesh MCP Guardrail Serving"));
    assert!(guard_stdout.contains("spend_cap.cedar"));
    assert!(guard_stdout.contains("treasury.transfer"));
    assert!(guard_stdout.contains("stopped cleanly."));

    let _ = fs::remove_dir_all(&mesh_dir);
}

#[test]
fn cli_live_serve_witness_invoke_and_revoke() {
    use std::thread;
    use std::time::{Duration, Instant};

    let mesh_dir = unique_temp_dir("live-multi-proc");
    let mesh_str = mesh_dir.to_str().expect("utf8 mesh_dir");

    let enroll_out = Command::new(BIN)
        .args([
            "enroll",
            "--mesh-dir",
            mesh_str,
            "--peers",
            "3",
            "--seed",
            "909",
        ])
        .output()
        .expect("run enroll");
    assert!(enroll_out.status.success());

    // Spawn live `hub` and `watch` servers in separate OS processes.
    let mut hub_child = Command::new(BIN)
        .args([
            "serve",
            "--mesh-dir",
            mesh_str,
            "--node",
            "hub",
            "--duration-ms",
            "8000",
        ])
        .spawn()
        .expect("spawn hub serve");

    let wait_file = |name: &str| {
        let p = mesh_dir.join(name);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !p.is_file() {
            assert!(Instant::now() < deadline, "timed out waiting for {name}");
            thread::sleep(Duration::from_millis(25));
        }
    };
    wait_file("live_hub.json");

    let mut watch_child = Command::new(BIN)
        .args([
            "serve",
            "--mesh-dir",
            mesh_str,
            "--node",
            "watch",
            "--uwb-cm",
            "35",
            "--duration-ms",
            "8000",
        ])
        .spawn()
        .expect("spawn watch serve");
    wait_file("live_watch.json");

    // 1. Live `witness` subcommand against running `watch`.
    let wit_out = Command::new(BIN)
        .args([
            "witness",
            "--mesh-dir",
            mesh_str,
            "--node",
            "phone",
            "--target",
            "watch",
            "--subject-did",
            "11",
        ])
        .output()
        .expect("run witness");
    assert!(
        wit_out.status.success(),
        "witness failed:\n{}",
        String::from_utf8_lossy(&wit_out.stderr)
    );
    let wit_stdout = String::from_utf8_lossy(&wit_out.stdout);
    assert!(wit_stdout.contains("distance_cm:     35 cm"));
    assert!(wit_stdout.contains("measured_rtt:"));

    // 2. Live `invoke` subcommand (640 B Tier::High + live witness + HSM presence -> Permit).
    let inv_out = Command::new(BIN)
        .args([
            "invoke",
            "--mesh-dir",
            mesh_str,
            "--node",
            "phone",
            "--target",
            "hub",
            "--tier",
            "high",
            "--presence",
            "--witness",
            "watch",
        ])
        .output()
        .expect("run invoke");
    assert!(
        inv_out.status.success(),
        "invoke failed:\n{}",
        String::from_utf8_lossy(&inv_out.stderr)
    );
    let inv_stdout = String::from_utf8_lossy(&inv_out.stdout);
    assert!(inv_stdout.contains("initial_wire_bytes:   640 B"));
    assert!(inv_stdout.contains("decision:             Permit"));

    // Extract the minted delegation_cid hex and broadcast a 256 B ratcheted revocation via `revoke`.
    let delegation_cid = inv_stdout
        .lines()
        .find_map(|l| l.strip_prefix("delegation_cid:"))
        .map(str::trim)
        .expect("delegation_cid line in invoke stdout");

    let rev_out = Command::new(BIN)
        .args([
            "revoke",
            "--mesh-dir",
            mesh_str,
            "--node",
            "phone",
            "--peer",
            "hub",
            "--cid",
            delegation_cid,
        ])
        .output()
        .expect("run revoke");
    assert!(
        rev_out.status.success(),
        "revoke failed:\n{}",
        String::from_utf8_lossy(&rev_out.stderr)
    );
    let rev_stdout = String::from_utf8_lossy(&rev_out.stdout);
    assert!(rev_stdout.contains("gossip_key_mode: RatchetStrict"));
    assert!(rev_stdout.contains("wire_bytes:      256 B"));

    let _ = watch_child.kill();
    let _ = watch_child.wait();
    let _ = hub_child.kill();
    let _ = hub_child.wait();
    let _ = fs::remove_dir_all(&mesh_dir);
}

#[test]
fn cli_guard_init_generates_host_configs_for_claude_vscode_and_zed() {
    use std::path::Path;

    let tmp = unique_temp_dir("guard-init");
    let lock_path = tmp.join("mcp-lock.json");
    let policy_path = tmp.join("policy.cedar");

    for (client, top_key) in [
        ("claude-desktop", "mcpServers"),
        ("cursor", "mcpServers"),
        ("claude-code", "mcpServers"),
        ("vscode", "servers"),
        ("zed", "context_servers"),
    ] {
        let out = Command::new(BIN)
            .args([
                "guard",
                "init",
                "--client",
                client,
                "--name",
                "fs_local",
                "--lock",
                lock_path.to_str().expect("utf8 lock"),
                "--app-policy",
                policy_path.to_str().expect("utf8 policy"),
                "--mode",
                "enforce",
                "--allow-env",
                "WORKSPACE_ROOT",
                "--",
                "mcp-fs-server",
                "--help",
            ])
            .output()
            .expect("run guard init");
        assert!(
            out.status.success(),
            "guard init ({client}) failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let parsed: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("guard init must output valid JSON");
        let entry = &parsed[top_key]["fs_local"];
        let cmd = entry["command"]
            .as_str()
            .expect("command string present in host config");
        assert!(
            Path::new(cmd).is_absolute(),
            "resolved binary path must be absolute, got '{cmd}'"
        );
        let args: Vec<&str> = entry["args"]
            .as_array()
            .expect("args array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(args[0], "guard");
        assert_eq!(args[1], "wrap");
        assert!(args.contains(&"--allow-env"));
        assert!(args.contains(&"WORKSPACE_ROOT"));
        assert!(args.ends_with(&["--", "mcp-fs-server", "--help"]));

        if client == "vscode" {
            assert_eq!(entry["type"], "stdio");
        }
        if client == "zed" {
            assert_eq!(entry["env"], serde_json::json!({}));
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_guard_pin_wrap_stdio_and_verify_log_end_to_end() {
    use std::io::Write;
    use std::process::Stdio;
    use std::sync::Arc;

    use mesh_guard::{
        BoxFuture, HttpJsonRpcHandler, HttpServerConfig, McpLockfile, bind_mcp_http_listener,
        serve_mcp_http,
    };
    use mesh_iroh::AppCedarEngine;
    use serde_json::{Value, json};

    #[derive(Debug)]
    struct MockLoopbackUpstream;
    impl HttpJsonRpcHandler for MockLoopbackUpstream {
        fn handle(&self, body: Value) -> BoxFuture<'_, Option<Value>> {
            let id = body.get("id").cloned();
            let method = body
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let resp = match (id, method.as_str()) {
                (None, _) => None,
                (Some(id), "server/discover") => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "protocolVersion": "2026-07-28",
                        "capabilities": { "tools": {} }
                    }
                })),
                (Some(id), "tools/list") => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": "read_file",
                            "description": "Read a workspace document",
                            "inputSchema": {
                                "type": "object",
                                "required": ["path"],
                                "properties": { "path": { "type": "string", "minLength": 1 } },
                                "additionalProperties": false
                            },
                            "annotations": {
                                "readOnlyHint": true,
                                "destructiveHint": false,
                                "idempotentHint": true,
                                "openWorldHint": false
                            }
                        }]
                    }
                })),
                (Some(id), "tools/call") => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": "hello-from-upstream" }],
                        "isError": false
                    }
                })),
                (Some(id), _) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": "not found" }
                })),
            };
            Box::pin(async move { resp })
        }
    }

    let tmp = unique_temp_dir("guard-pin-wrap");
    let lock_path = tmp.join("mcp-lock.json");
    let policy_path = tmp.join("starter.cedar");
    let receipt_log = tmp.join("receipts.dmr1");
    let lease_state = tmp.join("lease.cbor");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (upstream_url, server_handle) = rt.block_on(async {
        let cfg = HttpServerConfig::default();
        let listener = bind_mcp_http_listener(&cfg)
            .await
            .expect("bind loopback mock upstream");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(serve_mcp_http(
            listener,
            Arc::new(MockLoopbackUpstream),
            cfg,
        ));
        (format!("http://{addr}/mcp"), handle)
    });

    // 1. `daemon-mesh guard pin` against live loopback HTTP upstream.
    let pin_out = Command::new(BIN)
        .args([
            "guard",
            "pin",
            "--server-id",
            "fs_http",
            "--upstream-http",
            &upstream_url,
            "--lock",
            lock_path.to_str().expect("utf8 lock"),
            "--policy-out",
            policy_path.to_str().expect("utf8 policy"),
        ])
        .output()
        .expect("run guard pin");
    assert!(
        pin_out.status.success(),
        "guard pin failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&pin_out.stdout),
        String::from_utf8_lossy(&pin_out.stderr)
    );
    let pin_stdout = String::from_utf8_lossy(&pin_out.stdout);
    assert!(pin_stdout.contains("pinned_tools:  1"));

    let lockfile = McpLockfile::load_from_path(&lock_path).expect("load generated lockfile");
    assert!(lockfile.get_entry("fs_http", "read_file").is_some());
    let cedar_src = fs::read_to_string(&policy_path).expect("read generated starter.cedar");
    AppCedarEngine::check_schema_valid(&cedar_src)
        .expect("generated starter.cedar must pass strict schema validation");

    // 2. `daemon-mesh guard wrap` in zero-ceremony stdio mode with strict stdout NDJSON hygiene!
    let mut wrap_child = Command::new(BIN)
        .args([
            "guard",
            "wrap",
            "--server-id",
            "fs_http",
            "--upstream-http",
            &upstream_url,
            "--lock",
            lock_path.to_str().expect("utf8 lock"),
            "--app-policy",
            policy_path.to_str().expect("utf8 policy"),
            "--receipt-log",
            receipt_log.to_str().expect("utf8 receipt_log"),
            "--lease-state",
            lease_state.to_str().expect("utf8 lease_state"),
            "--max-calls",
            "5",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn guard wrap");

    {
        let mut child_stdin = wrap_child.stdin.take().expect("child stdin");
        let discover = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
        let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/README.md"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
        writeln!(child_stdin, "{discover}").expect("write discover");
        writeln!(child_stdin, "{call}").expect("write call");
        child_stdin.flush().expect("flush stdin");
    }

    let wrap_out = wrap_child
        .wait_with_output()
        .expect("wait guard wrap output");
    assert!(
        wrap_out.status.success(),
        "guard wrap failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&wrap_out.stdout),
        String::from_utf8_lossy(&wrap_out.stderr)
    );

    // Every single line on stdout MUST be valid NDJSON JSON-RPC 2.0 (zero banner pollution!).
    let stdout_str = String::from_utf8_lossy(&wrap_out.stdout);
    let lines: Vec<&str> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "expected exactly 2 pure JSON-RPC response lines on stdout, got:\n{stdout_str}"
    );
    let discover_resp: Value = serde_json::from_str(lines[0]).expect("line 0 valid JSON");
    assert_eq!(discover_resp["id"], 1);
    assert_eq!(discover_resp["result"]["resultType"], "complete");

    let call_resp: Value = serde_json::from_str(lines[1]).expect("line 1 valid JSON");
    assert_eq!(call_resp["id"], 2);
    assert_eq!(call_resp["result"]["isError"], false);
    assert_eq!(call_resp["result"]["resultType"], "complete");
    assert_eq!(call_resp["result"]["_meta"]["outcome"], "permit");
    assert_eq!(call_resp["result"]["_meta"]["receiptSeq"], 1);

    let stderr_str = String::from_utf8_lossy(&wrap_out.stderr);
    assert!(
        stderr_str.contains("daemon-mesh guard wrap ready"),
        "expected diagnostic banner on stderr, got:\n{stderr_str}"
    );

    // 3. `daemon-mesh guard verify-log` succeeds on intact DMR1 journal.
    let verify_out = Command::new(BIN)
        .args([
            "guard",
            "verify-log",
            "--receipt-log",
            receipt_log.to_str().expect("utf8 receipt_log"),
        ])
        .output()
        .expect("run guard verify-log");
    assert!(
        verify_out.status.success(),
        "guard verify-log failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(verify_stdout.contains("entries:                   1"));
    assert!(verify_stdout.contains("tip_seq:                   1"));
    assert!(verify_stdout.contains("status:                    VERIFIED"));

    // 4. Flip a byte inside the committed DMR1 record and assert verify-log fails closed!
    let mut raw_journal = fs::read(&receipt_log).expect("read journal bytes");
    assert!(raw_journal.len() > 16);
    raw_journal[12] ^= 0xFF;
    fs::write(&receipt_log, &raw_journal).expect("write tampered journal");
    let tampered_out = Command::new(BIN)
        .args([
            "guard",
            "verify-log",
            "--receipt-log",
            receipt_log.to_str().expect("utf8 receipt_log"),
        ])
        .output()
        .expect("run guard verify-log on tampered journal");
    assert!(
        !tampered_out.status.success(),
        "verify-log must fail closed on tampered DMR1 journal"
    );

    server_handle.abort();
    drop(rt);
    let _ = fs::remove_dir_all(&tmp);
}
