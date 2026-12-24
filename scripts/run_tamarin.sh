#!/usr/bin/env bash
# Gate 4d: Tamarin Prover 1.12 Concurrent Dolev-Yao Verification Suite
#
# Runs `tamarin-prover` on:
#   1. `tamarin/daemon_mesh.spthy`          -> asserts 100% verified, 0 falsified,
#                                              0 analysis incomplete, 0 partial deconstructions
#   2. `tamarin/daemon_mesh_controls.spthy` -> asserts 100% falsified, 0 verified,
#                                              0 analysis incomplete, 0 partial deconstructions
#
# Exits non-zero on any missing binary, wellformedness failure, partial deconstruction,
# or unexpected lemma verdict.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MAIN_SPTHY="${REPO_ROOT}/tamarin/daemon_mesh.spthy"
CTRL_SPTHY="${REPO_ROOT}/tamarin/daemon_mesh_controls.spthy"

# Locate tamarin-prover (PATH or $HOME/.local/bin)
TAMARIN_BIN="${TAMARIN_BIN:-$(command -v tamarin-prover 2>/dev/null || true)}"
if [ -z "${TAMARIN_BIN}" ] && [ -x "${HOME}/.local/bin/tamarin-prover" ]; then
    TAMARIN_BIN="${HOME}/.local/bin/tamarin-prover"
fi
if [ -z "${TAMARIN_BIN}" ] || [ ! -x "${TAMARIN_BIN}" ]; then
    echo "Gate 4d FAILED: tamarin-prover not found on PATH or at ${HOME}/.local/bin/tamarin-prover." >&2
    exit 1
fi

if ! command -v maude >/dev/null 2>&1; then
    echo "Gate 4d FAILED: maude not found on PATH." >&2
    exit 1
fi

for req in "${MAIN_SPTHY}" "${CTRL_SPTHY}"; do
    if [ ! -f "${req}" ]; then
        echo "Gate 4d FAILED: missing required Tamarin model ${req}." >&2
        exit 1
    fi
done

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

now_ms() {
    python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

START_MS="$(now_ms)"

echo "==> Tamarin binary: ${TAMARIN_BIN}"
"${TAMARIN_BIN}" --version 2>&1 | grep -E "tamarin-prover 1\.|Tamarin version|Maude version" || true
echo ""

check_sources_clean() {
    local spthy="$1"
    local label="$2"
    local pre_log="${TMP_DIR}/${label}_pre.log"
    echo "==> Checking precomputed sources (0 partial deconstructions) for ${spthy#${REPO_ROOT}/}..."
    "${TAMARIN_BIN}" --precompute-only --derivcheck-timeout=30 "${spthy}" >"${pre_log}" 2>&1
    if grep -q "partial deconstructions left" "${pre_log}"; then
        echo "Gate 4d FAILED: partial deconstructions remain in ${spthy}:" >&2
        grep -E "Raw sources:|Refined sources:" "${pre_log}" >&2 || true
        exit 1
    fi
    if ! grep -q "Refined sources:.*deconstructions complete" "${pre_log}"; then
        echo "Gate 4d FAILED: could not confirm 'Refined sources: ... deconstructions complete' for ${spthy}." >&2
        tail -n 20 "${pre_log}" >&2
        exit 1
    fi
    grep -E "Raw sources:|Refined sources:" "${pre_log}"
}

parse_and_assert_summary() {
    local log_file="$1"
    local mode="$2"       # "expect_all_verified" or "expect_all_falsified"
    shift 2
    local required_lemmas=("$@")

    if grep -q "wellformedness check failed" "${log_file}"; then
        echo "Gate 4d FAILED: Tamarin reported wellformedness check failure in ${log_file}." >&2
        grep -A 20 "WARNING: the following wellformedness" "${log_file}" >&2 || true
        exit 1
    fi

    # Extract summary block after "summary of summaries:"
    local summary_file="${log_file}.summary"
    awk '/^summary of summaries:/{flag=1; next} /^=+$/{if (flag) exit} flag{print}' "${log_file}" > "${summary_file}"

    if [ ! -s "${summary_file}" ]; then
        echo "Gate 4d FAILED: empty Tamarin summary block." >&2
        tail -n 30 "${log_file}" >&2
        exit 1
    fi

    cat "${summary_file}"

    local verified_cnt falsified_cnt incomplete_cnt total_cnt
    verified_cnt="$(grep -Ec '^[[:space:]]+[A-Za-z0-9_]+[[:space:]]+\((all-traces|exists-trace)\):[[:space:]]+verified\b' "${summary_file}" || true)"
    falsified_cnt="$(grep -Ec '^[[:space:]]+[A-Za-z0-9_]+[[:space:]]+\((all-traces|exists-trace)\):[[:space:]]+falsified\b' "${summary_file}" || true)"
    incomplete_cnt="$(grep -Ec '^[[:space:]]+[A-Za-z0-9_]+[[:space:]]+\((all-traces|exists-trace)\):[[:space:]]+analysis incomplete\b' "${summary_file}" || true)"
    total_cnt="$(grep -Ec '^[[:space:]]+[A-Za-z0-9_]+[[:space:]]+\((all-traces|exists-trace)\):' "${summary_file}" || true)"

    if [ "${total_cnt}" -eq 0 ]; then
        echo "Gate 4d FAILED: parsed 0 lemmas from summary." >&2
        exit 1
    fi

    if [ $((verified_cnt + falsified_cnt + incomplete_cnt)) -ne "${total_cnt}" ]; then
        echo "Gate 4d FAILED: unexpected Tamarin verdict in summary (total=${total_cnt}, verified=${verified_cnt}, falsified=${falsified_cnt}, incomplete=${incomplete_cnt})." >&2
        exit 1
    fi

    if [ "${incomplete_cnt}" -ne 0 ]; then
        echo "Gate 4d FAILED: found ${incomplete_cnt} incomplete lemma(s)." >&2
        exit 1
    fi

    if [ "${mode}" = "expect_all_verified" ]; then
        if [ "${falsified_cnt}" -ne 0 ] || [ "${verified_cnt}" -ne "${total_cnt}" ]; then
            echo "Gate 4d FAILED: expected 100% verified (got verified=${verified_cnt}, falsified=${falsified_cnt}, incomplete=${incomplete_cnt})." >&2
            exit 1
        fi
        for lem in "${required_lemmas[@]}"; do
            if ! grep -Eq "^[[:space:]]+${lem}[[:space:]]+\((all-traces|exists-trace)\):[[:space:]]+verified\b" "${summary_file}"; then
                echo "Gate 4d FAILED: required lemma '${lem}' was not verified." >&2
                exit 1
            fi
        done
        echo "  -> Verified count: ${verified_cnt}/${total_cnt} (0 falsified, 0 incomplete)"
    elif [ "${mode}" = "expect_all_falsified" ]; then
        if [ "${verified_cnt}" -ne 0 ] || [ "${falsified_cnt}" -ne "${total_cnt}" ]; then
            echo "Gate 4d FAILED: expected 100% falsified controls (got falsified=${falsified_cnt}, verified=${verified_cnt}, incomplete=${incomplete_cnt})." >&2
            exit 1
        fi
        for lem in "${required_lemmas[@]}"; do
            if ! grep -Eq "^[[:space:]]+${lem}[[:space:]]+\((all-traces|exists-trace)\):[[:space:]]+falsified\b" "${summary_file}"; then
                echo "Gate 4d FAILED: required negative-control lemma '${lem}' was not falsified." >&2
                exit 1
            fi
        done
        echo "  -> Falsified controls: ${falsified_cnt}/${total_cnt} (0 verified, 0 incomplete)"
    else
        echo "Gate 4d FAILED: unknown mode '${mode}'." >&2
        exit 1
    fi
}

# 1. Verify main model (`tamarin/daemon_mesh.spthy`)
check_sources_clean "${MAIN_SPTHY}" "main"
MAIN_LOG="${TMP_DIR}/main_prove.log"
echo ""
echo "==> Running Tamarin Prover on tamarin/daemon_mesh.spthy..."
MAIN_T0="$(now_ms)"
"${TAMARIN_BIN}" --derivcheck-timeout=30 --prove "${MAIN_SPTHY}" >"${MAIN_LOG}" 2>&1
MAIN_T1="$(now_ms)"
MAIN_MS=$((MAIN_T1 - MAIN_T0))
parse_and_assert_summary "${MAIN_LOG}" "expect_all_verified" \
    auth_tls_exporter_reachable \
    auth_tls_exporter_injective_agreement \
    witness_receipt_reachable \
    witness_single_use_receipt \
    gossip_ratchet_and_rekey_reachable \
    gossip_rekey_chain_domain_separation \
    gossip_ratchet_forward_secrecy \
    gossip_mlkem_post_compromise_security \
    gossip_overlap_prerotation_reachable \
    gossip_overlap_root_isolation
echo "  -> Main model wall time: ${MAIN_MS} ms"

# 2. Verify negative-control suite (`tamarin/daemon_mesh_controls.spthy`)
echo ""
check_sources_clean "${CTRL_SPTHY}" "controls"
CTRL_LOG="${TMP_DIR}/ctrl_prove.log"
echo ""
echo "==> Running Tamarin Prover on tamarin/daemon_mesh_controls.spthy (negative controls)..."
CTRL_T0="$(now_ms)"
"${TAMARIN_BIN}" --derivcheck-timeout=30 --prove "${CTRL_SPTHY}" >"${CTRL_LOG}" 2>&1
CTRL_T1="$(now_ms)"
CTRL_MS=$((CTRL_T1 - CTRL_T0))
parse_and_assert_summary "${CTRL_LOG}" "expect_all_falsified" \
    ctrl_no_exporter_binding_falsified \
    ctrl_no_ratchet_erasure_falsified \
    ctrl_no_cid_announce_overlap_check_falsified \
    ctrl_unseparated_active_key_retention_falsified
echo "  -> Negative-control wall time: ${CTRL_MS} ms"

END_MS="$(now_ms)"
TOTAL_MS=$((END_MS - START_MS))

echo ""
echo "[PASS] Gate 4d (Tamarin Prover 1.12 concurrent Dolev-Yao): main model 100% verified + negative controls 100% falsified, 0 partial deconstructions (${TOTAL_MS} ms total)."
exit 0
