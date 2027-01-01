# Tools & Pipelines

All Python scripts under `tools/` use the Python 3 standard library only (zero third-party dependencies).

## SymDB Validation & Merging

| Script | Purpose |
|---|---|
| `symdb_check.py` | Validates a `civ6-symdb/1.0` JSON file against contract rules `SYM001`–`SYM008` (schema, `content_sha256`, section/RVA bounds, uniqueness/sorting, LL(1) type grammar, Win64 ABI invariants, optional `--deep-mangled`). |
| `symdb_merge.py` | Implements `SYM009` overlay merging (target fingerprint verification, monotonic confidence precedence without downgrading `verified` entries unless `--allow-downgrade`, tombstones, string-pool remapping, canonical hashing, post-merge validation) and legacy v4 conversion (`convert-legacy`). |
| `check_symdb_contracts.py` | Thin CLI entrypoint backed by the stdlib-only `tools/symdb_contracts/` package (`msvc_mangle`, `symdb_model`, `cpp_parse`, `abi_match`, `vtable_til`, `cli`, `self_tests`); cross-checks headers (including `kHash*` `MakeHash` / hex comment consistency), profiler probes, detour typedefs, RVA call sites, vtable ownership/slots, globals, and optional TIL / Ghidra `win_features` / Linux DWARF / `GAME_RULES.md` dumps against an external `symdb.json`. |

### Common Commands

```bash
# Built-in self-tests (no external symdb required)
python3 tools/symdb_check.py --run-self-tests
python3 tools/symdb_merge.py --run-self-tests
python3 tools/check_symdb_contracts.py --run-self-tests

# Merge a base symdb with one or more overlays in precedence order
python3 tools/symdb_merge.py merge base.symdb.json \
  --overlay ida.overlay.json \
  --overlay lua_verified.overlay.json \
  -o merged.symdb.json

# Validate a merged symdb
python3 tools/symdb_check.py merged.symdb.json

# Validate C++ headers against an external symdb (+ optional TIL type dump)
python3 tools/check_symdb_contracts.py \
  --symdb merged.symdb.json \
  --til-types ida_til_types.json \
  --rvas-header include/civ6_xp2_abi/GameCoreXP2Rvas.h \
  --check-rva-doc-sigs \
  --host-abi-header include/civ6_xp2_abi/GameCoreXP2HostAbi.h \
  --abi-header include/civ6_xp2_abi/GameCoreXP2Abi.h \
  --offsets-header include/civ6_xp2_abi/GameCoreXP2Offsets.h

# Full verification with optional /GR- vtable boundaries, Linux DWARF types, and GAME_RULES.md
python3 tools/check_symdb_contracts.py \
  --symdb merged.symdb.json \
  --win-features win_features.json \
  --til-types ida_til_types.json \
  --dwarf-types linux_dwarf_types.json \
  --game-rules-doc GAME_RULES.md \
  --rvas-header include/civ6_xp2_abi/GameCoreXP2Rvas.h \
  --check-rva-doc-sigs \
  --host-abi-header include/civ6_xp2_abi/GameCoreXP2HostAbi.h \
  --abi-header include/civ6_xp2_abi/GameCoreXP2Abi.h \
  --offsets-header include/civ6_xp2_abi/GameCoreXP2Offsets.h
```

## Optional Local Extraction Scripts

- **`fetch_idb_rs.sh`**: Performs a pinned sparse checkout of `Vector35/idb-rs` into gitignored `.tools/idb-rs/` for building `crates/symdb-idb`.
- **`install_ghidra.sh`**: Downloads and verifies a project-local NSA Ghidra release under gitignored `.tools/ghidra/current`.
- **`run_mixin.sh`**: Runs the 4-pass PE + Ghidra pipeline on Linux (`symdb-extract` → Ghidra `tools/ghidra/ExportSymdbOverlay.java` → `symdb_merge.py` → `symdb_check.py`).
- **`ghidra/ExportSymdbOverlay.java`**: Headless Ghidra script exporting CFG functions, strings, `str_refs`, recovered ABIs, and labeled vtables as a `civ6-symdb-overlay/1.0` JSON.
- **`ghidra/ExportWinFeatures.java`**: Headless Ghidra script exporting per-function call-graph edges, distinctive `imm32` constants, and `/GR-` vtable candidates for `crates/symdb-refmatch`.
