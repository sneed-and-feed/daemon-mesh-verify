//! `daemon-mesh` — Reference CLI for offline-first Daemon Mesh operations.
//!
//! Zero-dependency manual CLI parser over `std::env::args()`, strictly
//! `#![forbid(unsafe_code)]`, deterministic `BTreeMap`/`BTreeSet` collections only.

#![forbid(unsafe_code)]

mod commands;
mod mesh;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use sim_core::{Did, Tier};

use crate::commands::{
    InvokeArgs, RecoverMode, RevokeArgs, ServeArgs, WitnessArgs, cmd_demo, cmd_enroll, cmd_invoke,
    cmd_recover, cmd_revoke, cmd_serve, cmd_witness,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP_TEXT: &str = "\
daemon-mesh — Offline-first Daemon Mesh CLI (Iroh 1.7 + RatchetStrict + Durable Store)

USAGE:
  daemon-mesh <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
  enroll   Generate owner root, N enrolled daemons, mixed Human+Device guardians,
           canonical mesh_manifest.cbor, and per-peer node_<name>.json configs.
  serve    Spawn a live DaemonNode in GossipKeyMode::RatchetStrict with optional
           rollback-sealed durable store, LAN mDNS, and simulated UWB sensor.
  witness  Request a live DAEMON_WITNESS_ALPN proximity co-presence receipt.
  invoke   Send a live 640 B DAEMON_AUTH_ALPN warm invocation with 1-RTT CidCache
           hydration, optional hardware presence latch, and witness collection.
  revoke   Broadcast a 256 B forward-secret Sender-Key ratcheted revocation.
  recover  Run planned 0-epoch owner-root successor rotation or mixed Human+Device
           guardian quorum recovery against the mesh state.
  demo     Run a self-contained 5-stage live loopback QUIC + durable journal showcase.

FLAGS:
  -h, --help     Show help for daemon-mesh or a subcommand
  -V, --version  Show version

Run `daemon-mesh <SUBCOMMAND> --help` for subcommand options.";

const ENROLL_HELP: &str = "\
USAGE:
  daemon-mesh enroll --mesh-dir <dir> [--peers <n>] [--seed <u64>]

OPTIONS:
  --mesh-dir <dir>   Output directory for mesh_manifest.cbor and node_<name>.json
  --peers <n>        Number of enrolled daemons (default: 3 -> hub, phone, watch)
  --seed <u64>       Deterministic master seed (default: 42)";

const SERVE_HELP: &str = "\
USAGE:
  daemon-mesh serve --mesh-dir <dir> --node <name> [OPTIONS]

OPTIONS:
  --mesh-dir <dir>      Mesh bootstrap directory created by `enroll`
  --node <name>         Node name to serve (e.g. hub, phone, watch)
  --data-dir <dir>      Optional rollback-sealed durable journal directory
  --mdns                Use offline LAN mDNS discovery instead of Loopback
  --uwb-cm <cm>         Enable simulated UWB StaticRangingSensor at <cm> centimeters
  --require-presence    Require hardware enclave user-presence latch before signing
  --duration-ms <ms>    Optional auto-stop duration in milliseconds (default: Ctrl-C)";

const WITNESS_HELP: &str = "\
USAGE:
  daemon-mesh witness --mesh-dir <dir> --node <name> --target <endpoint_id> --subject-did <did> [OPTIONS]

OPTIONS:
  --mesh-dir <dir>        Mesh bootstrap directory
  --node <name>           Local requester node name
  --target <endpoint_id>  Target witness EndpointId (or peer name / id@ip:port)
  --subject-did <did>     Subject DID to witness
  --uwb-cm <cm>           Optional local simulated UWB sensor distance
  --mdns                  Use offline LAN mDNS discovery instead of Loopback";

const INVOKE_HELP: &str = "\
USAGE:
  daemon-mesh invoke --mesh-dir <dir> --node <name> --target <endpoint_id> --tier <low|medium|high> [OPTIONS]

OPTIONS:
  --mesh-dir <dir>         Mesh bootstrap directory
  --node <name>            Presenter node name
  --target <endpoint_id>   Responder EndpointId (or peer name / id@ip:port)
  --tier <low|medium|high> Capability authorization tier
  --presence               Sign hardware enclave user-presence attestation
  --witness <endpoint_id>  Collect live witness receipt over DAEMON_WITNESS_ALPN (repeatable)
  --mdns                   Use offline LAN mDNS discovery instead of Loopback";

const REVOKE_HELP: &str = "\
USAGE:
  daemon-mesh revoke --mesh-dir <dir> --node <name> --peer <endpoint_id> --cid <hex> [--mdns]

OPTIONS:
  --mesh-dir <dir>      Mesh bootstrap directory
  --node <name>         Revocation issuer node name
  --peer <endpoint_id>  Gossip bootstrap peer EndpointId (or peer name / id@ip:port)
  --cid <hex>           64-character hex 256-bit delegation CID to revoke
  --mdns                Use offline LAN mDNS discovery instead of Loopback";

const RECOVER_HELP: &str = "\
USAGE:
  daemon-mesh recover --mesh-dir <dir> --mode <successor|guardian> [--data-dir <dir>]

OPTIONS:
  --mesh-dir <dir>             Mesh bootstrap directory
  --mode <successor|guardian>  Planned 0-epoch successor rotation or mixed guardian recovery
  --data-dir <dir>             Optional durable journal directory to seal after recovery";

const DEMO_HELP: &str = "\
USAGE:
  daemon-mesh demo [--mesh-dir <dir>]

OPTIONS:
  --mesh-dir <dir>   Optional working directory (default: temporary directory cleaned on exit)";

const CLI_STACK_SIZE_BYTES: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    let handle = match std::thread::Builder::new()
        .name("daemon-mesh-main".to_owned())
        .stack_size(CLI_STACK_SIZE_BYTES)
        .spawn(run_runtime)
    {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("error: failed to spawn runtime thread: {err}");
            return ExitCode::FAILURE;
        }
    };

    match handle.join() {
        Ok(code) => code,
        Err(_) => {
            eprintln!("error: runtime thread panicked");
            ExitCode::FAILURE
        }
    }
}

fn run_runtime() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(CLI_STACK_SIZE_BYTES)
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        println!("{HELP_TEXT}");
        return Ok(());
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("daemon-mesh {VERSION}");
        return Ok(());
    }

    let subcmd = args[0].as_str();
    let rest = &args[1..];

    if rest.iter().any(|a| a == "-h" || a == "--help") {
        let text = match subcmd {
            "enroll" => ENROLL_HELP,
            "serve" => SERVE_HELP,
            "witness" => WITNESS_HELP,
            "invoke" => INVOKE_HELP,
            "revoke" => REVOKE_HELP,
            "recover" => RECOVER_HELP,
            "demo" => DEMO_HELP,
            other => return Err(format!("unknown subcommand '{other}' (try `--help`)")),
        };
        println!("{text}");
        return Ok(());
    }

    match subcmd {
        "enroll" => parse_and_run_enroll(rest),
        "serve" => Box::pin(parse_and_run_serve(rest)).await,
        "witness" => Box::pin(parse_and_run_witness(rest)).await,
        "invoke" => Box::pin(parse_and_run_invoke(rest)).await,
        "revoke" => Box::pin(parse_and_run_revoke(rest)).await,
        "recover" => Box::pin(parse_and_run_recover(rest)).await,
        "demo" => Box::pin(parse_and_run_demo(rest)).await,
        other => Err(format!("unknown subcommand '{other}' (try `--help`)")),
    }
}

fn next_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_and_run_enroll(args: &[String]) -> Result<(), String> {
    let mut mesh_dir: Option<PathBuf> = None;
    let mut peers: usize = 3;
    let mut seed: u64 = 42;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mesh-dir" => mesh_dir = Some(PathBuf::from(next_value(args, &mut i, "--mesh-dir")?)),
            "--peers" => {
                let raw = next_value(args, &mut i, "--peers")?;
                peers = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --peers '{raw}': {e}"))?;
            }
            "--seed" => {
                let raw = next_value(args, &mut i, "--seed")?;
                seed = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --seed '{raw}': {e}"))?;
            }
            other => return Err(format!("unexpected argument '{other}' for `enroll`")),
        }
        i += 1;
    }

    let mesh_dir = mesh_dir.ok_or_else(|| "missing required flag --mesh-dir <dir>".to_owned())?;
    cmd_enroll(&mesh_dir, peers, seed)
}

async fn parse_and_run_serve(args: &[String]) -> Result<(), String> {
    let mut mesh_dir: Option<PathBuf> = None;
    let mut node: Option<String> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut mdns = false;
    let mut uwb_cm: Option<u32> = None;
    let mut require_presence = false;
    let mut duration_ms: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mesh-dir" => mesh_dir = Some(PathBuf::from(next_value(args, &mut i, "--mesh-dir")?)),
            "--node" => node = Some(next_value(args, &mut i, "--node")?.to_owned()),
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--mdns" => mdns = true,
            "--uwb-cm" => {
                let raw = next_value(args, &mut i, "--uwb-cm")?;
                uwb_cm = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --uwb-cm '{raw}': {e}"))?,
                );
            }
            "--require-presence" => require_presence = true,
            "--duration-ms" => {
                let raw = next_value(args, &mut i, "--duration-ms")?;
                duration_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --duration-ms '{raw}': {e}"))?,
                );
            }
            other => return Err(format!("unexpected argument '{other}' for `serve`")),
        }
        i += 1;
    }

    cmd_serve(ServeArgs {
        mesh_dir: mesh_dir.ok_or_else(|| "missing required flag --mesh-dir <dir>".to_owned())?,
        node: node.ok_or_else(|| "missing required flag --node <name>".to_owned())?,
        data_dir,
        mdns,
        uwb_cm,
        require_presence,
        duration_ms,
    })
    .await
}

async fn parse_and_run_witness(args: &[String]) -> Result<(), String> {
    let mut mesh_dir: Option<PathBuf> = None;
    let mut node: Option<String> = None;
    let mut target: Option<String> = None;
    let mut subject_did: Option<Did> = None;
    let mut uwb_cm: Option<u32> = None;
    let mut mdns = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mesh-dir" => mesh_dir = Some(PathBuf::from(next_value(args, &mut i, "--mesh-dir")?)),
            "--node" => node = Some(next_value(args, &mut i, "--node")?.to_owned()),
            "--target" => target = Some(next_value(args, &mut i, "--target")?.to_owned()),
            "--subject-did" => {
                let raw = next_value(args, &mut i, "--subject-did")?;
                subject_did = Some(
                    raw.parse::<Did>()
                        .map_err(|e| format!("invalid --subject-did '{raw}': {e}"))?,
                );
            }
            "--uwb-cm" => {
                let raw = next_value(args, &mut i, "--uwb-cm")?;
                uwb_cm = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --uwb-cm '{raw}': {e}"))?,
                );
            }
            "--mdns" => mdns = true,
            other => return Err(format!("unexpected argument '{other}' for `witness`")),
        }
        i += 1;
    }

    cmd_witness(WitnessArgs {
        mesh_dir: mesh_dir.ok_or_else(|| "missing required flag --mesh-dir <dir>".to_owned())?,
        node: node.ok_or_else(|| "missing required flag --node <name>".to_owned())?,
        target: target.ok_or_else(|| "missing required flag --target <endpoint_id>".to_owned())?,
        subject_did: subject_did
            .ok_or_else(|| "missing required flag --subject-did <did>".to_owned())?,
        uwb_cm,
        mdns,
    })
    .await
}

async fn parse_and_run_invoke(args: &[String]) -> Result<(), String> {
    let mut mesh_dir: Option<PathBuf> = None;
    let mut node: Option<String> = None;
    let mut target: Option<String> = None;
    let mut tier: Option<Tier> = None;
    let mut presence = false;
    let mut witnesses: Vec<String> = Vec::new();
    let mut mdns = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mesh-dir" => mesh_dir = Some(PathBuf::from(next_value(args, &mut i, "--mesh-dir")?)),
            "--node" => node = Some(next_value(args, &mut i, "--node")?.to_owned()),
            "--target" => target = Some(next_value(args, &mut i, "--target")?.to_owned()),
            "--tier" => {
                let raw = next_value(args, &mut i, "--tier")?;
                tier = Some(match raw.to_ascii_lowercase().as_str() {
                    "low" => Tier::Low,
                    "medium" => Tier::Medium,
                    "high" => Tier::High,
                    _ => {
                        return Err(format!(
                            "invalid --tier '{raw}' (expected low, medium, or high)"
                        ));
                    }
                });
            }
            "--presence" => presence = true,
            "--witness" => witnesses.push(next_value(args, &mut i, "--witness")?.to_owned()),
            "--mdns" => mdns = true,
            other => return Err(format!("unexpected argument '{other}' for `invoke`")),
        }
        i += 1;
    }

    cmd_invoke(InvokeArgs {
        mesh_dir: mesh_dir.ok_or_else(|| "missing required flag --mesh-dir <dir>".to_owned())?,
        node: node.ok_or_else(|| "missing required flag --node <name>".to_owned())?,
        target: target.ok_or_else(|| "missing required flag --target <endpoint_id>".to_owned())?,
        tier: tier.ok_or_else(|| "missing required flag --tier <low|medium|high>".to_owned())?,
        presence,
        witnesses,
        mdns,
    })
    .await
}

async fn parse_and_run_revoke(args: &[String]) -> Result<(), String> {
    let mut mesh_dir: Option<PathBuf> = None;
    let mut node: Option<String> = None;
    let mut peer: Option<String> = None;
    let mut cid_hex: Option<String> = None;
    let mut mdns = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mesh-dir" => mesh_dir = Some(PathBuf::from(next_value(args, &mut i, "--mesh-dir")?)),
            "--node" => node = Some(next_value(args, &mut i, "--node")?.to_owned()),
            "--peer" => peer = Some(next_value(args, &mut i, "--peer")?.to_owned()),
            "--cid" => cid_hex = Some(next_value(args, &mut i, "--cid")?.to_owned()),
            "--mdns" => mdns = true,
            other => return Err(format!("unexpected argument '{other}' for `revoke`")),
        }
        i += 1;
    }

    cmd_revoke(RevokeArgs {
        mesh_dir: mesh_dir.ok_or_else(|| "missing required flag --mesh-dir <dir>".to_owned())?,
        node: node.ok_or_else(|| "missing required flag --node <name>".to_owned())?,
        peer: peer.ok_or_else(|| "missing required flag --peer <endpoint_id>".to_owned())?,
        cid_hex: cid_hex.ok_or_else(|| "missing required flag --cid <hex>".to_owned())?,
        mdns,
    })
    .await
}

async fn parse_and_run_recover(args: &[String]) -> Result<(), String> {
    let mut mesh_dir: Option<PathBuf> = None;
    let mut mode: Option<RecoverMode> = None;
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mesh-dir" => mesh_dir = Some(PathBuf::from(next_value(args, &mut i, "--mesh-dir")?)),
            "--mode" => {
                let raw = next_value(args, &mut i, "--mode")?;
                mode = Some(match raw.to_ascii_lowercase().as_str() {
                    "successor" => RecoverMode::Successor,
                    "guardian" => RecoverMode::Guardian,
                    _ => {
                        return Err(format!(
                            "invalid --mode '{raw}' (expected successor or guardian)"
                        ));
                    }
                });
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            other => return Err(format!("unexpected argument '{other}' for `recover`")),
        }
        i += 1;
    }

    cmd_recover(
        &mesh_dir.ok_or_else(|| "missing required flag --mesh-dir <dir>".to_owned())?,
        mode.ok_or_else(|| "missing required flag --mode <successor|guardian>".to_owned())?,
        data_dir,
    )
    .await
}

async fn parse_and_run_demo(args: &[String]) -> Result<(), String> {
    let mut mesh_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mesh-dir" => mesh_dir = Some(PathBuf::from(next_value(args, &mut i, "--mesh-dir")?)),
            other => return Err(format!("unexpected argument '{other}' for `demo`")),
        }
        i += 1;
    }

    cmd_demo(mesh_dir).await
}
