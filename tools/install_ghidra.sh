#!/usr/bin/env bash
set -euo pipefail

# Project-local Ghidra installer (gitignored under .tools/ghidra/).
# Downloads official NSA Ghidra release zip, verifies SHA-256, and creates .tools/ghidra/current.

GHIDRA_TAG="${GHIDRA_TAG:-Ghidra_12.2_build}"
GHIDRA_ZIP="${GHIDRA_ZIP:-ghidra_12.2_PUBLIC_20261016.zip}"
GHIDRA_DIR_NAME="${GHIDRA_DIR_NAME:-ghidra_12.2_PUBLIC}"
GHIDRA_SHA256="${GHIDRA_SHA256:-2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67}"
GHIDRA_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/${GHIDRA_TAG}/${GHIDRA_ZIP}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_BASE="${REPO_ROOT}/.tools/ghidra"
TARGET_DIR="${INSTALL_BASE}/${GHIDRA_DIR_NAME}"
ZIP_PATH="${INSTALL_BASE}/${GHIDRA_ZIP}"

mkdir -p "${INSTALL_BASE}"

if [[ -x "${TARGET_DIR}/support/analyzeHeadless" ]]; then
    echo "Ghidra already installed at ${TARGET_DIR}"
else
    if [[ ! -f "${ZIP_PATH}" ]]; then
        echo "Downloading ${GHIDRA_URL} ..."
        curl -fL --progress-bar -o "${ZIP_PATH}.part" "${GHIDRA_URL}"
        mv "${ZIP_PATH}.part" "${ZIP_PATH}"
    fi

    echo "Verifying SHA-256 ..."
    echo "${GHIDRA_SHA256}  ${ZIP_PATH}" | sha256sum -c -

    echo "Extracting ${GHIDRA_ZIP} ..."
    unzip -q -o "${ZIP_PATH}" -d "${INSTALL_BASE}"
    rm -f "${ZIP_PATH}"
fi

ln -sfn "${TARGET_DIR}" "${INSTALL_BASE}/current"
echo "Installed Ghidra -> ${INSTALL_BASE}/current"
echo "Headless runner: ${INSTALL_BASE}/current/support/analyzeHeadless"
