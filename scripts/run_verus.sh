#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERUS_CRATE_SRC="${REPO_ROOT}/crates/mesh-verus/src"
VERUS_LIB="${VERUS_CRATE_SRC}/lib.rs"

# Locate Verus binary (PATH first, then default local install path).
if command -v verus >/dev/null 2>&1; then
    VERUS_BIN="$(command -v verus)"
elif [ -x "${HOME}/.local/verus/verus-x86-linux/verus" ]; then
    VERUS_BIN="${HOME}/.local/verus/verus-x86-linux/verus"
else
    echo "ERROR: verus binary not found on PATH or at ${HOME}/.local/verus/verus-x86-linux/verus" >&2
    exit 1
fi

echo "==> Verus binary: ${VERUS_BIN}"
"${VERUS_BIN}" --version

# Verify zero soundness bypass tokens inside crates/mesh-verus/src/.
echo "==> Checking crates/mesh-verus/src/ for forbidden proof bypass tokens..."
if grep -rnE '(\badmit\s*\(|\bassume\s*\(|external_body|unsafe\s*\{)' "${VERUS_CRATE_SRC}"; then
    echo "ERROR: Forbidden proof bypass or unsafe token detected in ${VERUS_CRATE_SRC}" >&2
    exit 1
fi

# Verify #![forbid(unsafe_code)] is present in lib.rs.
if ! grep -Fq '#![forbid(unsafe_code)]' "${VERUS_LIB}"; then
    echo "ERROR: Missing #![forbid(unsafe_code)] in ${VERUS_LIB}" >&2
    exit 1
fi

echo "==> Running Verus unbounded refinement verification on crates/mesh-verus/src/lib.rs..."
START_NS="$(date +%s%N)"
set +e
VERUS_OUT="$("${VERUS_BIN}" --crate-type=lib "${VERUS_LIB}" 2>&1)"
STATUS=$?
set -e
END_NS="$(date +%s%N)"
ELAPSED_MS=$(( (END_NS - START_NS) / 1000000 ))

echo "${VERUS_OUT}"

if [ "${STATUS}" -ne 0 ]; then
    echo "ERROR: Verus exited with non-zero status ${STATUS}" >&2
    exit "${STATUS}"
fi

if ! printf '%s\n' "${VERUS_OUT}" | grep -Eq 'verification results:: [0-9]+ verified, 0 errors'; then
    echo "ERROR: Expected 'verification results:: <N> verified, 0 errors' in Verus output" >&2
    exit 1
fi

echo "[PASS] Gate 4e (Verus unbounded refinement): 0 errors (${ELAPSED_MS} ms)"
