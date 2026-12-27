#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CRATES_DIR="${REPO_ROOT}/crates"

if ! KANI_VER="$(cargo kani --version 2>/dev/null)"; then
    echo "ERROR: cargo kani not found on PATH" >&2
    exit 1
fi

echo "==> Kani CBMC v2 Verification Suite (${KANI_VER})"
TOTAL_PASS=0
ESC="$(printf '\033')"

for pkg in mesh-guard mesh-oracle mesh-radio; do
    echo ""
    echo "==> Running Kani CBMC harnesses for ${pkg}..."
    set +e
    OUT="$(cd "${CRATES_DIR}" && cargo kani -p "${pkg}" --output-format terse 2>&1)"
    STATUS=$?
    set -e
    echo "${OUT}"
    if [ "${STATUS}" -ne 0 ]; then
        echo "ERROR: cargo kani -p ${pkg} failed with exit code ${STATUS}" >&2
        exit "${STATUS}"
    fi
    CLEAN_OUT="$(printf '%s\n' "${OUT}" | sed -E "s/${ESC}\[[0-9;]*m//g")"
    PKG_PASS="$(printf '%s\n' "${CLEAN_OUT}" | grep -Eo 'Complete - [0-9]+ successfully verified harnesses, 0 failures' | grep -Eo '[0-9]+' | head -n 1 || true)"
    if [ -z "${PKG_PASS}" ] || [ "${PKG_PASS}" -eq 0 ]; then
        echo "ERROR: Expected non-zero verified harnesses with 0 failures for ${pkg}" >&2
        exit 1
    fi
    echo "[PASS] ${pkg}: ${PKG_PASS}/${PKG_PASS} Kani CBMC harnesses verified (0 failures)."
    TOTAL_PASS=$((TOTAL_PASS + PKG_PASS))
done

echo ""
echo "[PASS] Kani CBMC v2 complete: ${TOTAL_PASS}/${TOTAL_PASS} harnesses verified across mesh-guard, mesh-oracle, and mesh-radio (0 failures)."
