# civ6-xp2-abi

Clean-room, header-only C++20 ABI definitions, canonical symbol-database (`civ6-symdb/1.0`) schemas, contract verification scripts, and optional local extraction tooling for **Civilization VI: Gathering Storm (XP2)** single-player modding interoperability (`GameCore_XP2_FinalRelease.dll`, x86-64; tested on build `1.0.12.74`).

## Purpose

Multiple C++ native mods and performance modules targeting Civilization VI: Gathering Storm share the same binary data layouts, numeric struct field offsets, precomputed identifier hashes, and IEEE 802.3 CRC-32 hash routine (`MakeHash`). `civ6-xp2-abi` provides a single, dependency-free leaf package so downstream projects do not duplicate layout constants, hash routines, or symbol-contract validation logic.

`civ6-xp2-abi` targets Civilization VI: Gathering Storm (XP2, x86-64) across versions, with the current offset and RVA tables tested and verified on build `1.0.12.74` (`civ6_xp2_abi::kTestedBuildVersion`).

## Clean-Room & Legal Scope

- **Non-commercial single-player modding interoperability only.** This repository is intended strictly for single-player interoperability, diagnostics, and performance/stability modding.
- **No DRM/entitlement bypass and no multiplayer exploits.**
- **Zero proprietary content:** This repository contains **no** Firaxis or Take-Two binaries, PDBs, IDA databases (`.idb`/`.i64`), game assets, raw machine-code/prologue byte sequences, disassembly, decompiled pseudocode, or pre-generated symbol databases (`*.symdb.json`, `*.symdb.bin*`).
- **Independent MIT implementation:** All headers, schemas, scripts, and Rust crates in this repository are clean-room MIT-licensed code. Any symbol database inspected by `tools/symdb_check.py`, `tools/symdb_merge.py`, or `tools/check_symdb_contracts.py` must be supplied externally (for example under the gitignored `artifacts/` directory).

## Layered Headers

All five headers are pure C++20+ `constexpr` (zero Windows headers, zero STL containers, zero static constructors/destructors, zero `.tls`). Include only the layers your project needs:

| Header | Namespace | Contents | When to Use |
|---|---|---|---|
| `include/civ6_xp2_abi/GameCoreXP2Abi.h` | `civ6_xp2_abi` (+ `game`, `map`, `plot`, `city_attr`, `player`, `city`, `district`, `unit`, `congress`, `lowland`, `visibility_layer`) | Core 64-bit POD ABI structs (`ComponentID`, `PlotCoord`, `PlayerCityId`, `TypedVariant`, `TrackedValue`, `MsvcRefCountBaseHeader`, `VisibilityLayerRaw`, `TypesVecHeader`, `EastlVecHeader`, `DefCollectionRaw`), core struct offsets, and `kTestedBuildVersion` (`"1.0.12.74"`). | **Always safe.** Include in any XP2 mod, including multi-build runtime loaders that resolve functions dynamically. |
| `include/civ6_xp2_abi/GameCoreXP2Offsets.h` | `civ6_xp2_abi::offsets` | Comprehensive struct field offsets, strides, sizes, bitmasks, enum/domain indices, vtable slot indices, and precomputed `MakeHash` parameter/value constants. Aliases offsets already defined in `GameCoreXP2Abi.h` (single source of truth). | Include when reading/inspecting GameCore object memory layouts without pulling in function RVAs. |
| `include/civ6_xp2_abi/GameCoreXP2HostAbi.h` | `civ6_xp2_abi::host` (+ `context_vtbl`, `game_vtbl`, `istream_vtbl`, `ostream_vtbl`, `engine_utility_vtbl`, `job_vtbl`) | Opt-in GameCore-side host & serialization POD structs (`Guid`, `MemoryBuffer`, `FastDelegate1MemBuf`, `StreamReadRequest`, `MemoryStreamHeader`, `TempHeap`), `IEngineUtility1` GUIDs, MSVC-x64 vtable slot indices (`IContext1`, `IGame1`, `IStream`, `OStream`, `IEngineUtility1`, `Platform::Job`), and verified host/turn enums (`ActionTypes`, `SlotStatus`, `DirectionTypes`, `FlowDirectionTypes`, `TurnPhaseTypes`, `VariantValueType`, `EndTurnBlockingTypes`). | **Opt-in.** Include when building a headless host, serializer, or custom loader interfacing with `DllCreateGameContext`. |
| `include/civ6_xp2_abi/GameCoreXP2Rvas.h` | `civ6_xp2_abi::rva` | Opt-in Relative Virtual Address (RVA) table for `GameCore_XP2_FinalRelease.dll` functions, vtables (`kVtbl*`), and static data/GUID slots (tested on build `1.0.12.74`). | **Opt-in only.** Include when targeting the tested binary RVA layout directly. Runtime mods targeting multi-build portability should resolve functions dynamically via symbols or patterns instead of hardcoding RVAs from this header. |
| `include/civ6_xp2_abi/CivHash.h` | `civ6_xp2_abi` | Clean-room C++20 `constexpr` and runtime Slicing-by-8 IEEE 802.3 CRC-32 (`MakeHash`, polynomial `0xEDB88320`, initial value `0xFFFFFFFF`, no final XOR; `nullptr -> 0u`). Optional `libdeflate` runtime acceleration via `CIV6_XP2_ABI_USE_LIBDEFLATE`. | Include whenever computing or verifying Civ VI identifier hashes at compile time or runtime. |

## CMake Usage

Add this repository as a subdirectory (or git submodule) and link against the `civ6_xp2_abi` header-only `INTERFACE` target:

```cmake
add_subdirectory(third-party/civ6-xp2-abi) # or your submodule path

target_link_libraries(my_mod PRIVATE civ6_xp2_abi)
```

To build and run the standalone ABI unit tests (including per-header standalone compilation under strict warnings, multi-TU ODR verification, and ELF/COFF zero-static-initializer / zero-TLS object inspection; pass `-DCMAKE_CXX_STANDARD=23` to also test C++23):

```bash
cmake -S . -B build -DCIV6_XP2_ABI_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure -V
```

GitHub Actions CI (`.github/workflows/ci.yml`) continuously verifies Linux GCC/Clang (C++20 and C++23), MinGW-w64 Win64 cross-compilation, native Windows MSVC x64, Python self-tests, and `cargo test --workspace`.

## Canonical Symbol Database (`civ6-symdb/1.0`)

`civ6-xp2-abi` defines two JSON Schema (draft 2020-12) contracts under `schema/` for self-contained, single-binary symbol databases and multi-source overlays:

- **`schema/symdb.schema.json` (`civ6-symdb/1.0`)**: Canonical per-binary database format containing `binary` metadata (module slug, arch/ABI, `size_of_image`, PE fingerprint, sections, dependencies), an interned `strings[]` pool, sparse `types{}` definitions (structs/enums), and ascending unique-RVA arrays for `functions[]` (with optional explicit Win64 `abi`, MSVC `mangled`, chunks, hook-safety metadata, and ICF `aliases[]`), `vtables[]` (with sorted `slots[]`), and `globals[]`. Every entry carries provenance `source` and monotonic `confidence` (`auto` < `inferred` < `verified`), and files may carry a canonical `content_sha256`.
- **`schema/symdb-overlay.schema.json` (`civ6-symdb-overlay/1.0`)**: Patch/overlay format emitted by secondary passes (Ghidra, Lua binding extraction, Linux reference matching, IDA `.i64` exports, or manual curation) and merged onto a base `civ6-symdb/1.0` file via `tools/symdb_merge.py`.

### SymDB Validator (`tools/symdb_check.py`)

Zero-dependency Python 3 validator enforcing contract rules `SYM001`–`SYM008` on a single `civ6-symdb/1.0` file (schema structure, `content_sha256`, section/RVA bounds, uniqueness and sorting, LL(1) type-expression grammar, Win64 ABI consistency, vtable/global invariants, and optional deep MSVC mangling checks):

```bash
# Run built-in synthetic self-tests (no external symdb required)
python3 tools/symdb_check.py --run-self-tests

# Validate a civ6-symdb/1.0 file (exit 0 = pass, 1 = errors, 2 = promoted warnings)
python3 tools/symdb_check.py /path/to/module.symdb.json

# Optional deep MSVC signature parse check (SYM008) and warning promotion
python3 tools/symdb_check.py --deep-mangled --warn-as-error SYM006 /path/to/module.symdb.json
```

### SymDB Merger & Legacy Converter (`tools/symdb_merge.py`)

Zero-dependency Python 3 CLI implementing `SYM009` overlay merging (target fingerprint verification, monotonic confidence precedence without downgrading `verified` entries unless `--allow-downgrade` is passed, tombstone handling, string-pool remapping, canonical sorting, `content_sha256` computation, and automatic post-merge `SYM001`–`SYM008` validation), plus legacy v4 conversion:

```bash
# Run built-in self-tests
python3 tools/symdb_merge.py --run-self-tests

# Merge a base civ6-symdb/1.0 file with one or more overlays in precedence order
python3 tools/symdb_merge.py merge base.symdb.json \
  --overlay ghidra.overlay.json \
  --overlay ida.overlay.json \
  --report merge-report.json \
  -o merged.symdb.json

# Convert a legacy v4 symdb JSON into canonical civ6-symdb/1.0
python3 tools/symdb_merge.py convert-legacy legacy.symdb.json \
  --module-id gamecore_xp2 \
  --module GameCore_XP2_FinalRelease.dll \
  --game-version 1.0.12.74 \
  -o gamecore_xp2.symdb.json
```

## Symbol Contract Validator (`tools/check_symdb_contracts.py`)

`tools/check_symdb_contracts.py` is a zero-dependency Python 3 CLI that cross-checks downstream target headers, profiler probe tables, hooked detour `typedef` signatures, and RVA headers (`GameCoreXP2Rvas.h` or downstream wrappers) against an externally supplied JSON symbol database (`--symdb`, supporting both native `civ6-symdb/1.0` explicit `abi` blocks and legacy v4 JSON):

```bash
# Run all 22 built-in self-tests (no external symdb required; pass -v / --verbose for informational notes)
python3 tools/check_symdb_contracts.py --run-self-tests

# Validate GameCoreXP2Rvas.h directly against an external symdb (add -v / --verbose for informational notes)
python3 tools/check_symdb_contracts.py \
  --symdb /path/to/symdb.json \
  --rvas-header include/civ6_xp2_abi/GameCoreXP2Rvas.h

# Validate downstream target headers, profiler probes, detour typedefs, and RVA header
python3 tools/check_symdb_contracts.py \
  --symdb /path/to/symdb.json \
  --gamecore-targets /path/to/GameCoreTargets.h \
  --profiler-targets /path/to/ProfilerTargets.h \
  --modules-dir /path/to/modules/gamecore \
  --rvas-header include/civ6_xp2_abi/GameCoreXP2Rvas.h

# Validate downstream RVA header, detours, and C++ RVA call-site typedefs
python3 tools/check_symdb_contracts.py \
  --symdb /path/to/symdb.json \
  --rvas-header /path/to/Rvas.h \
  --rva-detours /path/to/RulesSession.cpp \
  --rva-callsites /path/to/src
```

Checks performed:
1. Every named prologue RVA in `GameCoreTargets.h` resolves to a real `function` entry in `--symdb`.
2. Every probe RVA in `ProfilerTargets.h` resolves to a real `function` entry, its human-readable label matches the demangled symbol, and generic 4-arg integer profiler probes do not target functions with `> 4` arguments or floating-point parameters/returns.
3. Every hooked `__fastcall` detour `typedef` in `--modules-dir` (or `Detour*` function in `--rva-detours`) matches the Win64 ABI / MSVC x64 mangled signature in `--symdb` (argument arity including implicit `this` and hidden SRET output pointers, void/non-void and SRET pointer return conventions, plus floating-point and pointer-vs-scalar parameter conventions).
4. Every function RVA (and vtable RVA) in `--rvas-header` (`GameCoreXP2Rvas.h` or a wrapper forwarding it) resolves to a matching `function` (or `vtable`) entry in `--symdb`.
5. Every `reinterpret_cast<Fn*>(... + rva::k*)` call site in `--rva-callsites` (files or directories, tracking lexical brace scopes for `using Fn* = ... (CIV6_XP2_ABI_CALL*)`, `typedef`, and inline casts) matches the Win64 ABI / MSVC x64 mangled signature in `--symdb`.

## Optional Local Extraction Crates & Pipeline Tooling

The C++20 headers (`civ6_xp2_abi`) and Python validators have **zero Rust or Ghidra dependencies**. For local symbol-database generation and overlay extraction on Linux, this repository includes optional Rust crates and headless pipeline scripts:

### Default Cargo Workspace Crates

These crates build cleanly on a fresh clone with standard `cargo build --release` and `cargo test --workspace`:

| Crate | Purpose |
|---|---|
| `crates/symdb-extract` | Fast Linux-native PE32+ x86-64 extractor emitting canonical `civ6-symdb/1.0` JSON: PE fingerprint, sections, `.pdata` functions and chunks, exports, IAT imports, MSVC RTTI vtables, prologue hook-safety analysis (`--hook-info`), and optional verified Windows Lua C-closure bindings overlay (`--lua-overlay`). |
| `crates/symdb-refmatch` | Cross-compiler reference matcher (unstripped Linux ELF → Windows `civ6-symdb-overlay/1.0` inferred overlay and DWARF struct/enum reference catalog via `--dump-dwarf-types`), plus same-build MSVC Release/FinalRelease bridging (`--win-final-dll` / `--win-release-dll`). |

```bash
cargo build --release
cargo test --workspace
```

### Optional Standalone Crate: `crates/symdb-idb`

`crates/symdb-idb` is a pure-Rust headless IDA Pro (`.idb`/`.i64`, including IDA 9.x) inspector and `civ6-symdb-overlay/1.0` exporter powered by [`Vector35/idb-rs`](https://github.com/Vector35/idb-rs) (no IDA installation or license required). It supports `inspect`, `export-overlay` (functions, Win64 ABIs, vtables, globals, and x64-corrected TIL type dumps), and `probe` subcommands.

Because it depends on a project-local sparse checkout of `idb-rs` under gitignored `.tools/idb-rs/`, **`crates/symdb-idb` is excluded from the default Cargo workspace** so `cargo build` and `cargo test` never fail on a fresh clone. To fetch `idb-rs` and build `symdb-idb` locally:

```bash
./tools/fetch_idb_rs.sh
cargo build --release --manifest-path crates/symdb-idb/Cargo.toml
```

### Optional Ghidra Headless Pipeline

For automated PE + Ghidra extraction and merging on Linux:

- `tools/install_ghidra.sh`: Downloads and verifies a project-local NSA Ghidra release under gitignored `.tools/ghidra/current`.
- `tools/run_mixin.sh`: Runs the 4-pass pipeline (`symdb-extract` → Ghidra `tools/ghidra/ExportSymdbOverlay.java` → `symdb_merge.py` → `symdb_check.py`).
- Additional Ghidra headless scripts under `tools/ghidra/`: `ExportWinFeatures.java` (call-graph, immediate, and `/GR-` vtable feature extraction) and `ExportDecompiledAbiOverlay.java` (decompiled ABI overlay export).

## License

Licensed under the [MIT License](LICENSE).
