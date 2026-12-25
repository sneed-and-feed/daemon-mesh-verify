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
