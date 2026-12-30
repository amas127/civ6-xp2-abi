# civ6-xp2-abi

Clean-room, header-only C++17 ABI definitions and external symbol-contract verification tooling for **Civilization VI: Gathering Storm (XP2)** single-player modding interoperability (`GameCore_XP2_FinalRelease.dll`, x86-64; tested on build `1.0.12.74`).

## Purpose

Multiple C++ native mods and performance modules targeting Civilization VI: Gathering Storm share the same binary data layouts, numeric struct field offsets, precomputed identifier hashes, and IEEE 802.3 CRC-32 hash routine (`MakeHash`). `civ6-xp2-abi` provides a single, dependency-free leaf package so downstream projects do not duplicate layout constants, hash routines, or symbol-contract validation logic.

`civ6-xp2-abi` targets Civilization VI: Gathering Storm (XP2, x86-64) across versions, with the current offset and RVA tables tested and verified on build `1.0.12.74` (`civ6_xp2_abi::kTestedBuildVersion`).

## Clean-Room & Legal Scope

- **Non-commercial single-player modding interoperability only.** This repository is intended strictly for single-player interoperability, diagnostics, and performance/stability modding.
- **No DRM/entitlement bypass and no multiplayer exploits.**
- **Zero proprietary content:** This repository contains **no** Firaxis or Take-Two binaries, PDBs, game assets, raw machine-code/prologue byte sequences, disassembly, decompiled pseudocode, or pre-generated symbol databases (`*.symdb.json`, `*.symdb.bin*`).
- **Independent MIT implementation:** All headers and scripts are clean-room MIT-licensed code with zero third-party license dependencies. Any symbol database inspected by `tools/check_symdb_contracts.py` must be supplied externally via `--symdb <path>`.

## Layered Headers

All four headers are pure C++17+ `constexpr` (zero Windows headers, zero STL containers, zero static constructors/destructors, zero `.tls`). Include only the layers your project needs:

| Header | Namespace | Contents | When to Use |
|---|---|---|---|
| `include/civ6_xp2_abi/GameCoreXP2Abi.h` | `civ6_xp2_abi` (+ `game`, `map`, `plot`, `city_attr`, `player`, `city`, `district`, `unit`, `congress`, `lowland`, `visibility_layer`) | Core 64-bit POD ABI structs (`ComponentID`, `PlotCoord`, `PlayerCityId`, `TypedVariant`, `TrackedValue`, `MsvcRefCountBaseHeader`, `VisibilityLayerRaw`, `TypesVecHeader`, `EastlVecHeader`, `DefCollectionRaw`), core struct offsets, and `kTestedBuildVersion` (`"1.0.12.74"`). | **Always safe.** Include in any XP2 mod, including multi-build runtime loaders that resolve functions dynamically. |
| `include/civ6_xp2_abi/GameCoreXP2Offsets.h` | `civ6_xp2_abi::offsets` | Comprehensive struct field offsets, strides, sizes, bitmasks, enum/domain indices, vtable slot indices, and precomputed `MakeHash` parameter/value constants. Aliases offsets already defined in `GameCoreXP2Abi.h` (single source of truth). | Include when reading/inspecting GameCore object memory layouts without pulling in function RVAs. |
| `include/civ6_xp2_abi/GameCoreXP2Rvas.h` | `civ6_xp2_abi::rva` | Opt-in Relative Virtual Address (RVA) table for `GameCore_XP2_FinalRelease.dll` functions, vtables (`kVtbl*`), and static data/GUID slots (tested on build `1.0.12.74`). | **Opt-in only.** Include when targeting the tested binary RVA layout directly. Runtime mods targeting multi-build portability should resolve functions dynamically via symbols or patterns instead of hardcoding RVAs from this header. |
| `include/civ6_xp2_abi/CivHash.h` | `civ6_xp2_abi` | Clean-room C++17/C++20 `constexpr` and runtime Slicing-by-8 IEEE 802.3 CRC-32 (`MakeHash`, polynomial `0xEDB88320`, initial value `0xFFFFFFFF`, no final XOR; `nullptr -> 0u`). Optional `libdeflate` runtime acceleration via `CIV6_XP2_ABI_USE_LIBDEFLATE`. | Include whenever computing or verifying Civ VI identifier hashes at compile time or runtime. |

## CMake Usage

Add this repository as a subdirectory (or git submodule) and link against the `civ6_xp2_abi` header-only `INTERFACE` target:

```cmake
add_subdirectory(third-party/civ6-xp2-abi) # or your submodule path

target_link_libraries(my_mod PRIVATE civ6_xp2_abi)
```

To build and run the standalone ABI unit tests:

```bash
cmake -S . -B build -DCIV6_XP2_ABI_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## Symbol Contract Validator (`tools/check_symdb_contracts.py`)

`tools/check_symdb_contracts.py` is a zero-dependency Python 3 CLI that cross-checks downstream target headers, profiler probe tables, hooked detour `typedef` signatures, and RVA headers (`GameCoreXP2Rvas.h` or downstream wrappers) against an externally supplied JSON symbol database (`--symdb`):

```bash
# Run all 20 built-in self-tests (no external symdb required; pass -v / --verbose for informational notes)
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
3. Every hooked `__fastcall` detour `typedef` in `--modules-dir` (or `Detour*` function in `--rva-detours`) matches the MSVC x64 mangled signature in `--symdb` (argument arity including implicit `this` and hidden SRET output pointers, void/non-void and SRET pointer return conventions, plus floating-point and pointer-vs-scalar parameter conventions).
4. Every function RVA (and vtable RVA) in `--rvas-header` (`GameCoreXP2Rvas.h` or a wrapper forwarding it) resolves to a matching `function` (or `vtable`) entry in `--symdb`.
5. Every `reinterpret_cast<Fn*>(... + rva::k*)` call site in `--rva-callsites` (files or directories, tracking lexical brace scopes for `using Fn* = ... (CIV6_XP2_ABI_CALL*)`, `typedef`, and inline casts) matches the MSVC x64 mangled signature in `--symdb`.

## License

Licensed under the [MIT License](LICENSE).
