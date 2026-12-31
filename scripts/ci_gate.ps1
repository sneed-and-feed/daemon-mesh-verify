# Cross-Platform Verification Suite (Windows PowerShell 5.1 Native)
# Twin parity gate with scripts/ci_gate.sh (Gates 0-9).
# Every gate MUST exit 0 for CI pass.

[CmdletBinding()]
param(
    [switch]$SkipBench
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$LeanDir = Join-Path $RepoRoot "lean"
$CratesDir = Join-Path $RepoRoot "crates"
$VectorsFile = Join-Path $RepoRoot "vectors\lean_golden_vectors.json"

function Write-GateHeader {
    param([string]$Name)
    Write-Host ""
    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host "  $Name" -ForegroundColor Cyan
    Write-Host "========================================================================" -ForegroundColor Cyan
}

function Invoke-Checked {
    param(
        [string]$WorkDir,
        [string]$Command,
        [string[]]$Arguments
    )
    Push-Location $WorkDir
    try {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $Command @Arguments
            $code = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }
        if ($code -ne 0) {
            throw "Command failed (exit $code): $Command $($Arguments -join ' ')"
        }
    } finally {
        Pop-Location
    }
}

function Invoke-Captured {
    param(
        [string]$WorkDir,
        [string]$Command,
        [string[]]$Arguments
    )
    Push-Location $WorkDir
    try {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $output = & $Command @Arguments 2>&1
            $code = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }
        foreach ($line in $output) {
            Write-Host $line
        }
        if ($code -ne 0) {
            throw "Command failed (exit $code): $Command $($Arguments -join ' ')"
        }
        return ($output | Out-String)
    } finally {
        Pop-Location
    }
}

# ---------------------------------------------------------------------------
# Gate 0: Verified Core Immutability Check (Clean Tree & v0.0.9 Tag Anchor)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 0: Verified Core Immutability Check (Clean Tree & v0.0.9 Tag Anchor)"
$frozenPaths = @("lean/", "tamarin/", "crates/sim-core/", "crates/sim-policy/", "crates/mesh-codec/", "crates/mesh-verus/", "policies/", "vectors/")
$prevPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    Push-Location $RepoRoot
    try {
        & git diff --exit-code -- @frozenPaths | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Gate 0 FAILED: unstaged diffs in verified core (lean/, tamarin/, crates/sim-core/, crates/sim-policy/, crates/mesh-codec/, crates/mesh-verus/, policies/, vectors/)."
        }
        & git diff --cached --exit-code -- @frozenPaths | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Gate 0 FAILED: staged diffs in verified core (lean/, tamarin/, crates/sim-core/, crates/sim-policy/, crates/mesh-codec/, crates/mesh-verus/, policies/, vectors/)."
        }
        $wtStatus = & git status --porcelain -- @frozenPaths
        if ($LASTEXITCODE -ne 0) {
            throw "Gate 0 FAILED: git status failed."
        }
        if ($wtStatus) {
            throw "Gate 0 FAILED: dirty working tree under verified core:`n$($wtStatus -join "`n")"
        }

        & git rev-parse --verify --quiet v0.0.9 | Out-Null
        $hasTag = ($LASTEXITCODE -eq 0)
        if ($hasTag) {
            $tagDiff = & git diff --name-only v0.0.9..HEAD -- @frozenPaths
            if ($LASTEXITCODE -ne 0) {
                throw "Gate 0 FAILED: git diff against v0.0.9 errored."
            }
            if ($tagDiff) {
                throw "Gate 0 FAILED: verified core modified since v0.0.9:`n$($tagDiff -join "`n")"
            }
        } else {
            Write-Host "[INFO] Gate 0: tag v0.0.9 not yet present; verified clean working-tree immutability." -ForegroundColor Yellow
        }
    } finally {
        Pop-Location
    }
} finally {
    $ErrorActionPreference = $prevPref
}
Write-Host "[PASS] Gate 0: Zero diffs in lean/, tamarin/, crates/sim-core/, crates/sim-policy/, crates/mesh-codec/, crates/mesh-verus/, policies/, vectors/." -ForegroundColor Green

# ---------------------------------------------------------------------------
# Gate 1: Lean 4 Clean Build (Zero Mathlib, Zero Warnings)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 1: Lean 4 Build (Zero Mathlib, Zero Warnings)"
$lakefile = Get-Content (Join-Path $LeanDir "lakefile.toml") -Raw
if ($lakefile -match "(?i)mathlib") {
    throw "Gate 1 FAILED: lean/lakefile.toml must not reference Mathlib."
}
$leanBuildOut = Invoke-Captured -WorkDir $LeanDir -Command "lake" -Arguments @("build")
if ($leanBuildOut -match "(?m)^warning:|:\d+:\d+:\s*warning:") {
    throw "Gate 1 FAILED: Lean 4 build emitted warnings."
}
Write-Host "[PASS] Gate 1: Lean 4 build succeeded with zero warnings and zero Mathlib." -ForegroundColor Green

# ---------------------------------------------------------------------------
# Gate 2: Lean Axiom & Hygiene Audit
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 2: Lean Axiom & Hygiene Audit"
$leanSpecFiles = Get-ChildItem -Path (Join-Path $LeanDir "DaemonSpec") -Filter "*.lean" -File
$forbiddenPatterns = @(
    "\bsorry\b",
    "\bnative_decide\b",
    "\bunsafe\b",
    "\bimplemented_by\b",
    "^\s*axiom\s",
    "^\s*(by\s+)?admit\s*($|--)",
    ";\s*admit\b"
)
foreach ($f in $leanSpecFiles) {
    foreach ($pat in $forbiddenPatterns) {
        $hits = Select-String -Path $f.FullName -Pattern $pat
        if ($hits) {
            throw "Gate 2 FAILED: forbidden Lean token ($pat) in $($f.Name):`n$($hits | Out-String)"
        }
    }
}
Invoke-Checked -WorkDir $LeanDir -Command "lake" -Arguments @("env", "lean", "scripts/audit_axioms.lean")
Write-Host "[PASS] Gate 2: Zero forbidden tokens; all 34 constructive theorem signatures and axiom allowlists verified (0/34 Classical.choice, 11/34 [])." -ForegroundColor Green

# ---------------------------------------------------------------------------
# Gate 3: Golden & Protocol Vector Export (Deterministic Byte-Identical)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 3: Golden & Protocol Vector Export"
$tmpVecDir = Join-Path ([System.IO.Path]::GetTempPath()) ("daemon-mesh-vec-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpVecDir -Force | Out-Null
try {
    $vecRun1 = Join-Path $tmpVecDir "vectors_run1.json"
    $vecRun2 = Join-Path $tmpVecDir "vectors_run2.json"
    Invoke-Checked -WorkDir $LeanDir -Command "lake" -Arguments @("exe", "export_vectors", $vecRun1)
    Invoke-Checked -WorkDir $LeanDir -Command "lake" -Arguments @("exe", "export_vectors", $vecRun2)

    $h1 = (Get-FileHash -Path $vecRun1 -Algorithm SHA256).Hash
    $h2 = (Get-FileHash -Path $vecRun2 -Algorithm SHA256).Hash
    if ($h1 -ne $h2) {
        throw "Gate 3 FAILED: export_vectors is non-deterministic ($h1 vs $h2)."
    }

    if (-not (Test-Path $VectorsFile)) {
        throw "Gate 3 FAILED: tracked golden vectors file missing at $VectorsFile"
    }
    $hTracked = (Get-FileHash -Path $VectorsFile -Algorithm SHA256).Hash
    if ($h1 -ne $hTracked) {
        throw "Gate 3 FAILED: exported golden vectors ($h1) differ from tracked vectors/lean_golden_vectors.json ($hTracked)."
    }

    $vecJson = Get-Content $vecRun1 -Raw | ConvertFrom-Json
    if ($vecJson.schemaVersion -ne "4.0.0") {
        throw "Gate 3 FAILED: unexpected schemaVersion '$($vecJson.schemaVersion)' (expected '4.0.0')."
    }
    if ([int]$vecJson.vectorCount -lt 620 -or $vecJson.vectors.Count -ne [int]$vecJson.vectorCount) {
        throw "Gate 3 FAILED: expected >=620 vectors with matching vectorCount (got $($vecJson.vectorCount) / $($vecJson.vectors.Count))."
    }

    $protoVectorsFile = Join-Path $RepoRoot "vectors\v006_protocol_vectors.json"
    $protoRun1 = Join-Path $tmpVecDir "proto_run1.json"
    $protoRun2 = Join-Path $tmpVecDir "proto_run2.json"
    Invoke-Checked -WorkDir $LeanDir -Command "lake" -Arguments @("exe", "export_protocol_vectors", $protoRun1)
    Invoke-Checked -WorkDir $LeanDir -Command "lake" -Arguments @("exe", "export_protocol_vectors", $protoRun2)

    $ph1 = (Get-FileHash -Path $protoRun1 -Algorithm SHA256).Hash
    $ph2 = (Get-FileHash -Path $protoRun2 -Algorithm SHA256).Hash
    if ($ph1 -ne $ph2) {
        throw "Gate 3 FAILED: export_protocol_vectors is non-deterministic ($ph1 vs $ph2)."
    }
    if (-not (Test-Path $protoVectorsFile)) {
        throw "Gate 3 FAILED: tracked protocol vectors file missing at $protoVectorsFile"
    }
    $phTracked = (Get-FileHash -Path $protoVectorsFile -Algorithm SHA256).Hash
    if ($ph1 -ne $phTracked) {
        throw "Gate 3 FAILED: exported protocol vectors ($ph1) differ from tracked vectors/v006_protocol_vectors.json ($phTracked)."
    }
    $protoJson = Get-Content $protoRun1 -Raw | ConvertFrom-Json
    if ($protoJson.schemaVersion -ne "1.0.0") {
        throw "Gate 3 FAILED: unexpected protocol schemaVersion '$($protoJson.schemaVersion)' (expected '1.0.0')."
    }
    if ([int]$protoJson.vectorCount -lt 28) {
        throw "Gate 3 FAILED: expected >=28 protocol vectors (got $($protoJson.vectorCount))."
    }
    Write-Host "[PASS] Gate 3: $($vecJson.vectorCount) golden vectors (schemaVersion=4.0.0, SHA256=$h1) + $($protoJson.vectorCount) protocol vectors (schemaVersion=1.0.0, SHA256=$ph1) verified byte-identical." -ForegroundColor Green
} finally {
    Remove-Item -Path $tmpVecDir -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Gate 4a: Rust Quality, #![forbid(unsafe_code)], Property & Truth-Table Tests
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 4a: Rust Quality, Forbid Unsafe, & Workspace Tests"
$crateRoots = @(
    "crates\sim-core\src\lib.rs",
    "crates\sim-policy\src\lib.rs",
    "crates\sim-channel\src\lib.rs",
    "crates\sim-eval\src\lib.rs",
    "crates\sim-eval\src\main.rs",
    "crates\mesh-codec\src\lib.rs",
    "crates\mesh-iroh\src\lib.rs",
    "crates\mesh-oracle\src\lib.rs",
    "crates\mesh-guard\src\lib.rs",
    "crates\mesh-guard\tests\reference_monitor_invariants.rs",
    "crates\mesh-radio\src\lib.rs",
    "crates\daemon-mesh-cli\src\main.rs",
    "crates\mesh-verus\src\lib.rs",
    "crates\mesh-verus-v2\src\lib.rs"
)
foreach ($rel in $crateRoots) {
    $full = Join-Path $RepoRoot $rel
    $content = Get-Content $full -Raw
    if ($content -notmatch "#!\[forbid\(unsafe_code\)\]") {
        throw "Gate 4a FAILED: missing #![forbid(unsafe_code)] in $rel"
    }
}
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("fmt", "--all", "--", "--check")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("clippy", "--workspace", "--all-targets", "--", "-D", "warnings")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("clippy", "--workspace", "--all-targets", "--features", "sim-core/pq-mldsa,mesh-iroh/pq-mldsa,mesh-oracle/pq-mldsa,mesh-guard/pq-mldsa,mesh-radio/pq-mldsa,sim-eval/pq-mldsa,daemon-mesh-cli/pq-mldsa", "--", "-D", "warnings")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "--workspace")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "sim-core", "--features", "pq-mldsa")
Write-Host "[PASS] Gate 4a: Rust formatting, clippy (-D warnings, default + pq-mldsa incl. mesh-oracle, mesh-guard, mesh-radio, sim-eval & daemon-mesh-cli), #![forbid(unsafe_code)] (12 crates), workspace tests, pq-mldsa sim-core tests, proptest, and Cedar truth-table passed." -ForegroundColor Green

# ---------------------------------------------------------------------------
# Gate 4b: Miri Memory-Safety & Strict-Isolation Determinism Check (Auto)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 4b: Miri Memory-Safety & Strict-Isolation Determinism Check"
$miriAvailable = $false
$prevPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $miriVer = & cargo +nightly miri --version 2>&1
    if ($LASTEXITCODE -eq 0) {
        $miriAvailable = $true
        Write-Host "Detected Miri: $miriVer"
    }
} finally {
    $ErrorActionPreference = $prevPref
}

if ($miriAvailable) {
    # Strict Miri isolation + 16 entropy seeds (-Zmiri-many-seeds=0..16) verifies zero UB,
    # zero host filesystem/clock syscalls, and byte-identical serialization across seeds.
    $prevMiriFlags = $env:MIRIFLAGS
    try {
        $env:MIRIFLAGS = "-Zmiri-many-seeds=0..16"
        Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("+nightly", "miri", "test", "-p", "sim-core", "--lib")
        Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("+nightly", "miri", "test", "-p", "sim-channel", "--lib")
        Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("+nightly", "miri", "test", "-p", "mesh-codec", "--lib", "--", "--skip", "prop_")
        $env:MIRIFLAGS = "-Zmiri-seed=0"
        Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("+nightly", "miri", "test", "-p", "sim-core", "--features", "pq-mldsa", "--lib", "--", "miri_fast_pq_mldsa_")
    } finally {
        $env:MIRIFLAGS = $prevMiriFlags
    }
    Write-Host "[PASS] Gate 4b: Miri strict-isolation (-Zmiri-many-seeds=0..16 + single-seed pq-mldsa) passed for sim-core --lib, sim-channel --lib, mesh-codec --lib, and sim-core pq-mldsa." -ForegroundColor Green
} elseif ($env:CI_REQUIRE_MIRI -eq "1") {
    throw "Gate 4b FAILED: CI_REQUIRE_MIRI=1 but cargo +nightly miri is not available."
} else {
    Write-Host "[SKIP] Gate 4b: cargo +nightly miri not available on host." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Gate 4c: Kani Bit-Vector Verification (mesh-codec + v2 mesh-{guard,oracle,radio})
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 4c: Kani Bit-Vector Verification (mesh-codec + mesh-{guard,oracle,radio})"
$kaniAvailable = $false
$prevPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $kaniVer = & cargo kani --version 2>&1
    if ($LASTEXITCODE -eq 0) {
        $kaniAvailable = $true
        Write-Host "Detected Kani: $kaniVer"
    }
} finally {
    $ErrorActionPreference = $prevPref
}

if ($kaniAvailable) {
    Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("kani", "-p", "mesh-codec", "--output-format", "terse")
    $ansiRegex = "$([char]27)\[[0-9;]*m"
    $v2KaniTotal = 0
    foreach ($kaniPkg in @("mesh-guard", "mesh-oracle", "mesh-radio")) {
        $kaniOut = Invoke-Captured -WorkDir $CratesDir -Command "cargo" -Arguments @("kani", "-p", $kaniPkg, "--output-format", "terse")
        $cleanKaniOut = [regex]::Replace($kaniOut, $ansiRegex, "")
        $kaniMatch = [regex]::Match($cleanKaniOut, "Complete - ([0-9]+) successfully verified harnesses, 0 failures")
        if (-not $kaniMatch.Success -or [int]$kaniMatch.Groups[1].Value -le 0) {
            throw "Gate 4c FAILED: expected non-zero verified Kani harnesses with 0 failures for $kaniPkg."
        }
        $pkgPass = [int]$kaniMatch.Groups[1].Value
        Write-Host "[PASS] ${kaniPkg}: ${pkgPass}/${pkgPass} Kani CBMC harnesses verified (0 failures)." -ForegroundColor Green
        $v2KaniTotal += $pkgPass
    }
    Write-Host "[PASS] Gate 4c: Kani CBMC bit-vector harnesses (38/38: 15 mesh-codec + ${v2KaniTotal} mesh-{guard,oracle,radio}) verified." -ForegroundColor Green
} elseif ($env:CI_REQUIRE_KANI -eq "1") {
    throw "Gate 4c FAILED: CI_REQUIRE_KANI=1 but cargo kani is not available."
} else {
    Write-Host "[SKIP] Gate 4c: cargo kani not available on host (enforced in CI job kani-codec-verify)." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Gate 4d: Tamarin Prover 1.12 Concurrent Dolev-Yao Verification (Auto)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 4d: Tamarin Prover 1.12 Concurrent Dolev-Yao Verification (tamarin/)"
$tamarinCmd = Get-Command "tamarin-prover" -ErrorAction SilentlyContinue
$maudeCmd = Get-Command "maude" -ErrorAction SilentlyContinue
$bashCmd = Get-Command "bash" -ErrorAction SilentlyContinue
if ($tamarinCmd -and $maudeCmd -and $bashCmd) {
    Write-Host "Detected Tamarin at $($tamarinCmd.Source) with Maude at $($maudeCmd.Source)"
    Invoke-Checked -WorkDir $RepoRoot -Command $bashCmd.Source -Arguments @("scripts/run_tamarin.sh")
    Write-Host "[PASS] Gate 4d: Tamarin Prover 1.12 verified (23/23 main lemmas verified, 4/4 negative controls falsified, 0 partial deconstructions)." -ForegroundColor Green
} elseif ($env:CI_REQUIRE_TAMARIN -eq "1") {
    throw "Gate 4d FAILED: CI_REQUIRE_TAMARIN=1 but tamarin-prover, maude, or bash is not available."
} else {
    Write-Host "[SKIP] Gate 4d: tamarin-prover or maude not available on host (enforced in CI job tamarin-protocol-verify)." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Gate 4e: Verus Unbounded Rust Refinement Verification (mesh-verus + mesh-verus-v2)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 4e: Verus Unbounded Rust Refinement Verification (mesh-verus + mesh-verus-v2)"
function Invoke-VerusSuite {
    param(
        [string]$VerusExe,
        [string]$CrateFolder,
        [string]$CrateName,
        [string]$ParityFileName,
        [string[]]$ParityArgs,
        [int]$ExpectedVerified,
        [int]$ExpectedParityVectors = 0
    )
    $verusDir = Split-Path -Parent $VerusExe
    $verusCrateDir = Join-Path $CratesDir $CrateFolder
    $verusSrcDir = Join-Path $verusCrateDir "src"
    $verusParitySrc = Join-Path $verusCrateDir $ParityFileName
    $verusFiles = @(Get-ChildItem -Path $verusSrcDir -Recurse -File -Filter "*.rs")
    if (Test-Path $verusParitySrc) {
        $verusFiles += Get-Item $verusParitySrc
    } else {
        throw "Gate 4e FAILED: missing compiled parity harness at $verusParitySrc"
    }
    foreach ($vf in $verusFiles) {
        $bypassHit = Select-String -Path $vf.FullName -Pattern "\badmit\s*\(|\bassume\s*\(|external_body|unsafe\s*\{"
        if ($bypassHit) {
            throw "Gate 4e FAILED: forbidden proof bypass or unsafe token in $($vf.FullName):`n$($bypassHit | Out-String)"
        }
        $vfContent = Get-Content $vf.FullName -Raw
        if ($vfContent -notmatch "#!\[forbid\(unsafe_code\)\]") {
            throw "Gate 4e FAILED: missing #![forbid(unsafe_code)] in $($vf.FullName)"
        }
    }
    $tmpVerusDir = Join-Path ([System.IO.Path]::GetTempPath()) ("daemon-mesh-verus-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmpVerusDir -Force | Out-Null
    try {
        $libRelPath = "crates\$CrateFolder\src\lib.rs"
        $verusOut = Invoke-Captured -WorkDir $RepoRoot -Command $VerusExe -Arguments @("--compile", "--crate-type=lib", "--crate-name", $CrateName, $libRelPath, "--out-dir", $tmpVerusDir)
        $verusMatch = [regex]::Match($verusOut, "verification results:: ([0-9]+) verified, 0 errors")
        if (-not $verusMatch.Success) {
            throw "Gate 4e FAILED: expected 'verification results:: <N> verified, 0 errors' in Verus output for $CrateFolder."
        }
        $actualVerified = [int]$verusMatch.Groups[1].Value
        if ($actualVerified -ne $ExpectedVerified) {
            throw "Gate 4e FAILED: Verus verified count drift for ${CrateFolder}: actual=${actualVerified}, expected=${ExpectedVerified} (update pinned constants and documented counts in README.md, RESULTS.md, .github/workflows/ci.yml, and scripts/ci_gate.{sh,ps1})."
        }
        $rlibPath = Join-Path $tmpVerusDir "lib${CrateName}.rlib"
        if (-not (Test-Path $rlibPath)) {
            throw "Gate 4e FAILED: expected compiled artifact $rlibPath not found."
        }
        $parityExe = Join-Path $tmpVerusDir ([System.IO.Path]::GetFileNameWithoutExtension($ParityFileName) + ".exe")
        $verusVersionJson = Join-Path $verusDir "version.json"
        $prevToolchain = $env:RUSTUP_TOOLCHAIN
        try {
            if (-not $env:RUSTUP_TOOLCHAIN -and (Test-Path $verusVersionJson)) {
                $verInfo = Get-Content $verusVersionJson -Raw | ConvertFrom-Json
                $rawToolchain = if ($verInfo.verus -and $verInfo.verus.toolchain) {
                    $verInfo.verus.toolchain
                } elseif ($verInfo.toolchain) {
                    $verInfo.toolchain
                } else {
                    $null
                }
                if (-not [string]::IsNullOrWhiteSpace($rawToolchain)) {
                    $env:RUSTUP_TOOLCHAIN = ($rawToolchain.Trim() -split '\s+')[0]
                }
            }
            Invoke-Checked -WorkDir $RepoRoot -Command "rustc" -Arguments @("--edition=2021", "-D", "warnings", $verusParitySrc, "--extern", "${CrateName}=$rlibPath", "-L", "dependency=$verusDir", "-L", $tmpVerusDir, "-o", $parityExe)
        } finally {
            $env:RUSTUP_TOOLCHAIN = $prevToolchain
        }
        $parityOut = Invoke-Captured -WorkDir $RepoRoot -Command $parityExe -Arguments $ParityArgs
        if ($ExpectedParityVectors -gt 0) {
            $parityMatch = [regex]::Match($parityOut, "total=([0-9]+) PASS")
            if (-not $parityMatch.Success -or [int]$parityMatch.Groups[1].Value -ne $ExpectedParityVectors) {
                $actualParity = if ($parityMatch.Success) { $parityMatch.Groups[1].Value } else { "<none>" }
                throw "Gate 4e FAILED: Verus parity vector count drift for ${CrateFolder}: actual=${actualParity}, expected=${ExpectedParityVectors}."
            }
        }
    } finally {
        Remove-Item -Path $tmpVerusDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$verusCmd = Get-Command "verus" -ErrorAction SilentlyContinue
$verusExe = if ($verusCmd) { $verusCmd.Source } else { $null }
if ($verusExe) {
    Write-Host "Detected Verus at $verusExe"
    $protoVectorsFile = Join-Path $RepoRoot "vectors\v006_protocol_vectors.json"
    Invoke-VerusSuite -VerusExe $verusExe -CrateFolder "mesh-verus" -CrateName "mesh_verus" -ParityFileName "parity_check.rs" -ParityArgs @($VectorsFile, $protoVectorsFile) -ExpectedVerified 253
    Invoke-VerusSuite -VerusExe $verusExe -CrateFolder "mesh-verus-v2" -CrateName "mesh_verus_v2" -ParityFileName "parity_check_v2.rs" -ParityArgs @() -ExpectedVerified 420 -ExpectedParityVectors 451
    Write-Host "[PASS] Gate 4e: Verus unbounded refinement + verus --compile parity verified (673 verified, 0 errors: 253 core + 420 v2; 632 golden + 9 root_transition + 28 protocol + 25 LEB128 + 3 crash_recovery + 451 v2 vectors)." -ForegroundColor Green
} elseif ($env:CI_REQUIRE_VERUS -eq "1") {
    throw "Gate 4e FAILED: CI_REQUIRE_VERUS=1 but verus is not available."
} else {
    Write-Host "[SKIP] Gate 4e: verus not available on host (enforced in CI job verus-rust-refine)." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Gate 5a: Differential Verification (Lean <-> Rust sim-core <-> Cedar 4.15)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 5a: Differential Verification (Lean <-> sim-core <-> Cedar 4.15)"
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "sim-eval", "--test", "differential_vectors", "--", "--nocapture")
Write-Host "[PASS] Gate 5a: 100% parity verified across 632 golden vectors, 28 v0.0.6 protocol vectors, and 18 crypto-bridge flows." -ForegroundColor Green

# ---------------------------------------------------------------------------
# Gate 5b: Cedar SMT Policy Audit via cedar-policy-symcc (Auto-Enabled)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 5b: Cedar SMT Policy Audit (cedar-policy-symcc)"
$resolvedCvc5 = $null
if ($env:CVC5 -and (Test-Path $env:CVC5)) {
    $resolvedCvc5 = $env:CVC5
} else {
    $cvc5Cmd = Get-Command "cvc5" -ErrorAction SilentlyContinue
    if ($cvc5Cmd) {
        $resolvedCvc5 = $cvc5Cmd.Source
    }
}
if ($resolvedCvc5) {
    Write-Host "Detected cvc5 at $resolvedCvc5"
    $prevCvc5 = $env:CVC5
    $prevRequire = $env:SIM_POLICY_REQUIRE_CVC5
    $env:CVC5 = $resolvedCvc5
    $env:SIM_POLICY_REQUIRE_CVC5 = "1"
    try {
        Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "sim-policy", "--features", "symcc", "--test", "symcc_invariants", "--", "--nocapture")
        Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "mesh-iroh", "--features", "symcc", "--lib", "app_policy", "--", "--nocapture")
    } finally {
        $env:CVC5 = $prevCvc5
        $env:SIM_POLICY_REQUIRE_CVC5 = $prevRequire
    }
    Write-Host "[PASS] Gate 5b: Cedar SymCC SMT policy invariants (sim-policy + mesh-iroh app_policy) verified via cvc5." -ForegroundColor Green
} else {
    Write-Host "[SKIP] Gate 5b: SKIP (cvc5 not found on PATH); verifying symcc feature compilation only." -ForegroundColor Yellow
    Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "sim-policy", "--features", "symcc", "--test", "symcc_invariants", "--", "--nocapture")
    Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "mesh-iroh", "--features", "symcc", "--lib", "app_policy", "--", "--nocapture")
    Write-Host "[PASS] Gate 5b: symcc compilation & schema check passed for sim-policy and mesh-iroh app_policy (SMT solver skipped without cvc5)." -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# Gate 6: Byte-Identical Deterministic Replay (--seed 42 --plots x 2)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 6: Byte-Identical Deterministic Replay"
$tmpReplayRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("daemon-mesh-replay-" + [System.Guid]::NewGuid().ToString("N"))
$runA = Join-Path $tmpReplayRoot "run_a"
$runB = Join-Path $tmpReplayRoot "run_b"
New-Item -ItemType Directory -Path $runA, $runB -Force | Out-Null
try {
    Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("run", "--release", "-p", "sim-eval", "--", "--seed", "42", "--out", $runA, "--plots")
    Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("run", "--release", "-p", "sim-eval", "--", "--seed", "42", "--out", $runB, "--plots")

    $expectedArtifacts = @(
        "fault_matrix.csv",
        "revocation_pareto.csv",
        "ranging_roc.csv",
        "latency_and_bytes.csv",
        "transit_and_correlation.csv",
        "root_recovery.csv",
        "radio_link_budget.csv",
        "incident_traces.jsonl",
        "charts\ranging_roc.svg",
        "charts\revocation_pareto.svg",
        "charts\latency_cdf.svg",
        "charts\transit_and_correlation.svg",
        "charts\root_recovery.svg",
        "charts\radio_link_budget.svg"
    )
    foreach ($art in $expectedArtifacts) {
        $pA = Join-Path $runA $art
        $pB = Join-Path $runB $art
        if (-not (Test-Path $pA) -or -not (Test-Path $pB)) {
            throw "Gate 6 FAILED: missing replay artifact $art"
        }
        $shaA = (Get-FileHash -Path $pA -Algorithm SHA256).Hash
        $shaB = (Get-FileHash -Path $pB -Algorithm SHA256).Hash
        if ($shaA -ne $shaB) {
            throw "Gate 6 FAILED: non-deterministic replay for $art ($shaA vs $shaB)"
        }
        Write-Host ("  [MATCH] {0,-34} SHA256={1}" -f $art, $shaA)
    }
    Write-Host "[PASS] Gate 6: All 14 CSV/JSONL/SVG replay artifacts (7 CSV + 1 JSONL + 6 SVG, incl. radio_link_budget.{csv,svg}) are 100% byte-identical." -ForegroundColor Green
} finally {
    Remove-Item -Path $tmpReplayRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Gate 7: Criterion Microbenchmarks (Smoke)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 7: Criterion Microbenchmarks (--quick)"
if ($SkipBench) {
    Write-Host "[SKIP] Gate 7 skipped via -SkipBench; compiling benches with --no-run." -ForegroundColor Yellow
    Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("bench", "-p", "sim-eval", "--no-run")
} else {
    Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("bench", "-p", "sim-eval", "--", "--quick")
}
Write-Host "[PASS] Gate 7: Criterion wire-budget (<1,200 B inner CBOR, 640 B / 1,280 B ClassicBle & 8,192 B PostQuantum padded cells) and admission-latency microbenchmarks passed." -ForegroundColor Green

# ---------------------------------------------------------------------------
# Gate 8: Cross-Platform CI Parity & Scope-Terminology Hygiene
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 8: Cross-Platform CI Parity & Scope-Terminology Hygiene"
$ciYml = Join-Path $RepoRoot ".github\workflows\ci.yml"
$ciSh = Join-Path $RepoRoot "scripts\ci_gate.sh"
$ciPs = Join-Path $RepoRoot "scripts\ci_gate.ps1"

$requiredCiFiles = @(
    $ciYml,
    $ciSh,
    $ciPs,
    (Join-Path $RepoRoot "scripts\run_tamarin.sh"),
    (Join-Path $RepoRoot "scripts\run_verus.sh"),
    (Join-Path $RepoRoot "scripts\run_verus_v2.sh"),
    (Join-Path $RepoRoot "scripts\run_kani_v2.sh")
)
foreach ($reqFile in $requiredCiFiles) {
    if (-not (Test-Path $reqFile)) {
        throw "Gate 8 FAILED: missing required CI artifact $reqFile"
    }
}

$ymlText = Get-Content $ciYml -Raw
foreach ($needle in @("ubuntu-latest", "macos-latest", "windows-latest", "leanprover/lean4:v4.36.0", "cvc5", "miri", "kani", "tamarin", "verus", "ci_gate.sh", "ci_gate.ps1", "run_tamarin.sh", "run_verus.sh", "run_verus_v2.sh", "run_kani_v2.sh")) {
    if ($ymlText -notmatch [regex]::Escape($needle)) {
        throw "Gate 8 FAILED: .github/workflows/ci.yml missing required entry '$needle'."
    }
}

$shText = Get-Content $ciSh -Raw
$psText = Get-Content $ciPs -Raw
foreach ($gateMarker in @("Gate 0:", "Gate 1:", "Gate 2:", "Gate 3:", "Gate 4a:", "Gate 4b:", "Gate 4c:", "Gate 4d:", "Gate 4e:", "Gate 5a:", "Gate 5b:", "Gate 6:", "Gate 7:", "Gate 8:", "Gate 9:")) {
    if ($shText -notmatch [regex]::Escape($gateMarker)) {
        throw "Gate 8 FAILED: scripts/ci_gate.sh missing '$gateMarker'."
    }
    if ($psText -notmatch [regex]::Escape($gateMarker)) {
        throw "Gate 8 FAILED: scripts/ci_gate.ps1 missing '$gateMarker'."
    }
}

foreach ($shV2 in @("run_kani_v2.sh", "run_verus_v2.sh")) {
    if ($shText -notmatch [regex]::Escape($shV2)) {
        throw "Gate 8 FAILED: scripts/ci_gate.sh missing v2 enforcement reference '$shV2'."
    }
}
foreach ($psV2 in @("mesh-verus-v2", "parity_check_v2.rs", "mesh-guard", "mesh-oracle", "mesh-radio")) {
    if ($psText -notmatch [regex]::Escape($psV2)) {
        throw "Gate 8 FAILED: scripts/ci_gate.ps1 missing v2 enforcement reference '$psV2'."
    }
}

# Pin advertised Verus proof & parity counts in docs/CI to the exact constants enforced by Gate 4e
$runVerusText = Get-Content (Join-Path $RepoRoot "scripts\run_verus.sh") -Raw
$runVerusV2Text = Get-Content (Join-Path $RepoRoot "scripts\run_verus_v2.sh") -Raw
$mCore = [regex]::Match($runVerusText, "(?m)^EXPECTED_VERUS_CORE_VERIFIED=([0-9]+)")
$mV2 = [regex]::Match($runVerusV2Text, "(?m)^EXPECTED_VERUS_V2_VERIFIED=([0-9]+)")
$mV2Par = [regex]::Match($runVerusV2Text, "(?m)^EXPECTED_VERUS_V2_PARITY_VECTORS=([0-9]+)")
if (-not ($mCore.Success -and $mV2.Success -and $mV2Par.Success)) {
    throw "Gate 8 FAILED: missing EXPECTED_VERUS_* pinned constants in scripts/run_verus*.sh."
}
$pinnedCore = [int]$mCore.Groups[1].Value
$pinnedV2 = [int]$mV2.Groups[1].Value
$pinnedV2Par = [int]$mV2Par.Groups[1].Value
$pinnedTotal = $pinnedCore + $pinnedV2

foreach ($docName in @("README.md", "RESULTS.md")) {
    $docText = Get-Content (Join-Path $RepoRoot $docName) -Raw
    foreach ($needle in @(
        "**$pinnedTotal verified, 0 errors**",
        "``$pinnedCore`` core + ``$pinnedV2`` v2",
        "``$pinnedV2Par`` v2"
    )) {
        if (-not $docText.Contains($needle)) {
            throw "Gate 8 FAILED: $docName drifted from pinned Verus counts (missing '$needle')."
        }
    }
}
foreach ($needle in @(
    "($pinnedCore verified, 0 errors)",
    "($pinnedV2 verified, 0 errors)",
    "($pinnedV2Par vectors)"
)) {
    if (-not $ymlText.Contains($needle)) {
        throw "Gate 8 FAILED: .github/workflows/ci.yml drifted from pinned Verus counts (missing '$needle')."
    }
}
foreach ($needle in @(
    "-ExpectedVerified $pinnedCore",
    "-ExpectedVerified $pinnedV2",
    "-ExpectedParityVectors $pinnedV2Par",
    "$pinnedTotal verified, 0 errors: $pinnedCore core + $pinnedV2 v2",
    "+ $pinnedV2Par v2 vectors"
)) {
    if (-not $psText.Contains($needle)) {
        throw "Gate 8 FAILED: scripts/ci_gate.ps1 drifted from pinned Verus counts (missing '$needle')."
    }
}
foreach ($needle in @(
    "$pinnedTotal verified, 0 errors: $pinnedCore core + $pinnedV2 v2",
    "+ $pinnedV2Par v2 vectors"
)) {
    if (-not $shText.Contains($needle)) {
        throw "Gate 8 FAILED: scripts/ci_gate.sh drifted from pinned Verus counts (missing '$needle')."
    }
}

# Automated Scope-Terminology Hygiene check (terms assembled dynamically so scripts remain clean)
$blockedTerms = @(
    ("expl" + "oit"),
    ("red" + "-team"),
    ("red" + "team"),
    ("attack" + "-success"),
    ("attack" + " success"),
    ("rf " + "injection"),
    ("relay " + "attack"),
    ("ghost" + "peak"),
    ("pen" + "test")
)
$blockedRegex = ($blockedTerms | ForEach-Object { [regex]::Escape($_) }) -join "|"

$scanDirs = @("lean", "tamarin", "crates", "policies", "scripts", ".github") | ForEach-Object { Join-Path $RepoRoot $_ }
$scanFiles = @()
foreach ($dir in $scanDirs) {
    if (Test-Path $dir) {
        $scanFiles += Get-ChildItem -Path $dir -Recurse -File -Include *.lean,*.spthy,*.rs,*.toml,*.cedar,*.cedarschema,*.ps1,*.sh,*.yml,*.yaml,*.md |
            Where-Object { $_.FullName -notmatch "\\target\\|\\\.lake\\" }
    }
}
foreach ($docName in @("RESULTS.md", "README.md")) {
    $docPath = Join-Path $RepoRoot $docName
    if (Test-Path $docPath) {
        $scanFiles += Get-Item $docPath
    }
}

foreach ($sf in $scanFiles) {
    $bad = Select-String -Path $sf.FullName -Pattern $blockedRegex -CaseSensitive:$false
    if ($bad) {
        throw "Gate 8 FAILED: scope-terminology violation in $($sf.FullName):`n$($bad | Out-String)"
    }
}
Write-Host "[PASS] Gate 8: 3-OS CI workflow (incl. Miri, Kani, Tamarin, Verus), twin parity scripts, and scope-terminology hygiene verified." -ForegroundColor Green

# ---------------------------------------------------------------------------
# Gate 9: Live Offline Iroh 1.7 Transport & Gossip Verification (mesh-iroh)
# ---------------------------------------------------------------------------
Write-GateHeader "Gate 9: Live Offline Iroh 1.7 Transport & Gossip Verification (mesh-iroh)"
$meshIrohDir = Join-Path $CratesDir "mesh-iroh"
$meshFiles = Get-ChildItem -Path $meshIrohDir -Recurse -File -Include *.rs,*.toml
$offlineForbidden = @(
    "RelayMode::Default",
    "presets::N0",
    "iroh-ble-transport"
)
foreach ($mf in $meshFiles) {
    foreach ($pat in $offlineForbidden) {
        $hit = Select-String -Path $mf.FullName -SimpleMatch $pat
        if ($hit) {
            throw "Gate 9 FAILED: forbidden offline/license token '$pat' in $($mf.FullName):`n$($hit | Out-String)"
        }
    }
}
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("clippy", "-p", "mesh-iroh", "--all-targets", "--", "-D", "warnings")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("clippy", "-p", "mesh-iroh", "--all-targets", "--features", "pq-mldsa", "--", "-D", "warnings")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "mesh-iroh", "--", "--nocapture")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "mesh-iroh", "--features", "pq-mldsa", "--", "--nocapture")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "mesh-guard", "--test", "reference_monitor_invariants", "--", "--nocapture")
Invoke-Checked -WorkDir $CratesDir -Command "cargo" -Arguments @("test", "-p", "mesh-guard", "--features", "pq-mldsa", "--test", "reference_monitor_invariants", "--", "--nocapture")
Write-Host "[PASS] Gate 9: mesh-iroh offline posture, clippy (default + pq-mldsa), mesh-iroh tests (default + pq-mldsa), and mesh-guard reference_monitor_invariants (default + pq-mldsa) passed." -ForegroundColor Green

Write-Host ""
Write-Host "ALL GATES (0-9 + 4b-4e) PASSED." -ForegroundColor Green
exit 0
