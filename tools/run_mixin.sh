#!/usr/bin/env bash
set -euo pipefail

# Mixin SymDB pipeline:
#   1. Pass 1 (Rust symdb-extract): PE fingerprint, sections, .pdata + chunks, exports, IAT, RTTI, hooks.
#   2. Pass 2 (Ghidra 12.2 headless): CFG functions, strings + str_refs, recovered names/ABI/vtables.
#   3. Merge  (tools/symdb_merge.py): base + ghidra overlay + optional curated overlay(s).
#   4. Check  (tools/symdb_check.py): SYM001-SYM008 validation.

usage() {
    cat <<'EOF'
Usage: tools/run_mixin.sh <binary_path> --module-id <slug> -o <out.symdb.json> [options]

Options:
  --module-id <slug>      Logical module slug (e.g. gamecore_xp2, civ6_dx11) [required]
  -o, --output <path>     Final merged civ6-symdb/1.0 JSON path [required]
  --game-version <ver>    Optional game version string (e.g. 1.0.12.74)
  --overlay <path>        Additional curated overlay JSON (repeatable, applied after Ghidra)
  --project-dir <dir>     Persistent Ghidra project directory (default: /var/tmp/civ6-symdb-ghidra; must not contain '/.' path segments)
  --report <path>         Optional merge provenance report JSON path
  --no-analysis           Pass -noanalysis to Ghidra (fast smoke test / re-export existing project)
  --reimport              Re-import binary into Ghidra project (-overwrite)
EOF
}

if [[ $# -lt 1 ]]; then
    usage
    exit 1
fi

BINARY=""
MODULE_ID=""
OUTPUT=""
GAME_VERSION=""
PROJECT_DIR=""
REPORT=""
NO_ANALYSIS=0
REIMPORT=0
EXTRA_OVERLAYS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --module-id) MODULE_ID="$2"; shift 2 ;;
        -o|--output) OUTPUT="$2"; shift 2 ;;
        --game-version) GAME_VERSION="$2"; shift 2 ;;
        --overlay) EXTRA_OVERLAYS+=("$2"); shift 2 ;;
        --project-dir) PROJECT_DIR="$2"; shift 2 ;;
        --report) REPORT="$2"; shift 2 ;;
        --no-analysis) NO_ANALYSIS=1; shift ;;
        --reimport) REIMPORT=1; shift ;;
        -*) echo "Unknown option: $1" >&2; usage; exit 1 ;;
        *)
            if [[ -z "${BINARY}" ]]; then BINARY="$1"; else echo "Unexpected arg: $1" >&2; exit 1; fi
            shift ;;
    esac
done

if [[ -z "${BINARY}" || -z "${MODULE_ID}" || -z "${OUTPUT}" ]]; then
    usage
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXTRACT_BIN="${REPO_ROOT}/target/release/symdb-extract"
ANALYZE_HEADLESS="${REPO_ROOT}/.tools/ghidra/current/support/analyzeHeadless"
GHIDRA_SCRIPTS="${REPO_ROOT}/tools/ghidra"
PROJECT_DIR="${PROJECT_DIR:-/var/tmp/civ6-symdb-ghidra}"
PROG_NAME="$(basename "${BINARY}")"

if [[ ! -x "${EXTRACT_BIN}" ]]; then
    echo "Building symdb-extract (release) ..."
    (cd "${REPO_ROOT}" && cargo build --release -p symdb-extract)
fi

if [[ ! -x "${ANALYZE_HEADLESS}" ]]; then
    echo "Ghidra not installed. Run ./tools/install_ghidra.sh first." >&2
    exit 1
fi

WORK_DIR="$(mktemp -d -t symdb_mixin_XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT

BASE_JSON="${WORK_DIR}/base.symdb.json"
GHIDRA_OV="${WORK_DIR}/ghidra.overlay.json"

echo "=== Pass 1: symdb-extract (PE / .pdata / exports / IAT / RTTI / hooks) ==="
EXTRACT_ARGS=("${BINARY}" -o "${BASE_JSON}" --module-id "${MODULE_ID}")
if [[ -n "${GAME_VERSION}" ]]; then
    EXTRACT_ARGS+=(--game-version "${GAME_VERSION}")
fi
"${EXTRACT_BIN}" "${EXTRACT_ARGS[@]}"

echo "=== Pass 2: Ghidra headless (ExportSymdbOverlay.java) ==="
mkdir -p "${PROJECT_DIR}"
GHIDRA_ARGS=("${PROJECT_DIR}" "${MODULE_ID}")
if [[ -d "${PROJECT_DIR}/${MODULE_ID}.rep" && "${REIMPORT}" -eq 0 ]]; then
    GHIDRA_ARGS+=(-process "${PROG_NAME}")
else
    GHIDRA_ARGS+=(-import "${BINARY}" -overwrite)
fi
if [[ "${NO_ANALYSIS}" -eq 1 ]]; then
    GHIDRA_ARGS+=(-noanalysis)
fi
GHIDRA_ARGS+=(-scriptPath "${GHIDRA_SCRIPTS}" -postScript ExportSymdbOverlay.java "${GHIDRA_OV}" "${MODULE_ID}")
"${ANALYZE_HEADLESS}" "${GHIDRA_ARGS[@]}"
if [[ ! -s "${GHIDRA_OV}" ]]; then
    echo "Error: Ghidra script did not produce ${GHIDRA_OV}" >&2
    exit 1
fi

echo "=== Pass 3: symdb_merge.py ==="
MERGE_ARGS=(merge "${BASE_JSON}" --overlay "${GHIDRA_OV}" -o "${OUTPUT}")
for ov in "${EXTRA_OVERLAYS[@]}"; do
    MERGE_ARGS+=(--overlay "${ov}")
done
if [[ -n "${REPORT}" ]]; then
    MERGE_ARGS+=(--report "${REPORT}")
fi
python3 "${REPO_ROOT}/tools/symdb_merge.py" "${MERGE_ARGS[@]}"

echo "=== Pass 4: symdb_check.py ==="
python3 "${REPO_ROOT}/tools/symdb_check.py" "${OUTPUT}"
