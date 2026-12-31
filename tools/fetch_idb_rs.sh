#!/usr/bin/env bash
set -euo pipefail

# Project-local Vector35/idb-rs fetcher (gitignored under .tools/idb-rs/).
# Uses a shallow sparse checkout (src/ + root Cargo files only) to skip large
# upstream binary test fixtures under resources/.

IDB_RS_REPO="${IDB_RS_REPO:-https://github.com/Vector35/idb-rs.git}"
IDB_RS_REF="${IDB_RS_REF:-0.1.15}"
if [[ "${IDB_RS_REF}" == "0.1.15" ]]; then
    IDB_RS_COMMIT="${IDB_RS_COMMIT-1ef0859c7120d0b89f4feb4b197c66d8064a2469}"
else
    IDB_RS_COMMIT="${IDB_RS_COMMIT:-}"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${REPO_ROOT}/.tools/idb-rs"

mkdir -p "${REPO_ROOT}/.tools"

if [[ -f "${TARGET_DIR}/Cargo.toml" && -d "${TARGET_DIR}/src" ]]; then
    CUR_COMMIT="$(git -C "${TARGET_DIR}" rev-parse HEAD 2>/dev/null || true)"
    echo "idb-rs already fetched at ${TARGET_DIR} (HEAD: ${CUR_COMMIT:-unknown})"
    if [[ -n "${IDB_RS_COMMIT}" && -n "${CUR_COMMIT}" && "${CUR_COMMIT}" != "${IDB_RS_COMMIT}" ]]; then
        echo "Warning: expected commit ${IDB_RS_COMMIT}, found ${CUR_COMMIT}" >&2
    fi
else
    TMP_DIR="${TARGET_DIR}.tmp.$$"
    rm -rf "${TMP_DIR}"
    trap 'rm -rf "${TMP_DIR}"' EXIT

    echo "Cloning ${IDB_RS_REPO} (ref: ${IDB_RS_REF}, sparse src/) ..."
    git clone \
        --filter=blob:none \
        --no-checkout \
        --depth 1 \
        --branch "${IDB_RS_REF}" \
        "${IDB_RS_REPO}" \
        "${TMP_DIR}"

    git -C "${TMP_DIR}" sparse-checkout init --cone
    git -C "${TMP_DIR}" sparse-checkout set src
    git -C "${TMP_DIR}" checkout

    ACTUAL_COMMIT="$(git -C "${TMP_DIR}" rev-parse HEAD)"
    if [[ -n "${IDB_RS_COMMIT}" && "${ACTUAL_COMMIT}" != "${IDB_RS_COMMIT}" ]]; then
        echo "Error: commit mismatch (expected ${IDB_RS_COMMIT}, got ${ACTUAL_COMMIT})" >&2
        exit 1
    fi

    rm -rf "${TARGET_DIR}"
    mv "${TMP_DIR}" "${TARGET_DIR}"
    trap - EXIT
    echo "Fetched idb-rs (${IDB_RS_REF} @ ${ACTUAL_COMMIT}) -> ${TARGET_DIR}"
fi

echo "Build symdb-idb with:"
echo "  cargo build --release --manifest-path crates/symdb-idb/Cargo.toml"
