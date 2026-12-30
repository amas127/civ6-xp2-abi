# civ6-xp2-abi

Clean-room, header-only C++17 ABI definitions and external symbol-contract verification tooling for **Civilization VI: Gathering Storm (XP2)** single-player modding interoperability (`GameCore_XP2_FinalRelease.dll`, Steam build `1.0.12.74`).

## Purpose

Multiple C++ native mods and performance modules targeting Civilization VI: Gathering Storm share the same binary data layouts, numeric struct field offsets, and IEEE 802.3 CRC-32 identifier hash (`MakeHash`). `civ6-xp2-abi` provides a single, dependency-free leaf package so downstream projects do not duplicate layout constants, hash routines, or symbol-contract validation logic.

## Clean-Room & Legal Scope

- **Non-commercial single-player modding interoperability only.** This repository is intended strictly for single-player interoperability, diagnostics, and performance/stability modding.
- **No DRM/entitlement bypass and no multiplayer exploits.**
- **Zero proprietary content:** This repository contains **no** Firaxis or Take-Two binaries, PDBs, game assets, raw machine-code/prologue byte sequences, disassembly, decompiled pseudocode, or pre-generated symbol databases (`GameCore.symdb.json`, `*.symdb.bin*`).
- **Independent MIT implementation:** All headers and scripts are clean-room MIT-licensed code with zero third-party license dependencies. Any symbol database inspected by `tools/check_symdb_contracts.py` must be supplied externally via `--symdb <path>`.

## Headers

- `include/civ6_xp2_abi/GameCoreXP2Abi.h`
  - Pure C++17 `constexpr` header (requires only `<cstddef>` and `<cstdint>`; zero Windows headers, zero STL, zero runtime code, zero static destructors).
  - Target baseline constant (`civ6_xp2_abi::kTargetBuildVersion = "1.0.12.74"`).
  - Verified numeric struct field offsets grouped under `civ6_xp2_abi::{game, map, plot, city_attr, player, city, district, unit, congress, lowland}`.
  - Verified 64-bit POD ABI layout structs (`ComponentID`, `PlotCoord`, `TypesVecHeader`, `EastlVecHeader`, `DefCollectionRaw`) with compile-time `static_assert` size and offset checks.
- `include/civ6_xp2_abi/CivHash.h`
  - Clean-room C++17/C++20 `constexpr` and runtime Slicing-by-8 IEEE 802.3 CRC-32 implementation (polynomial `0xEDB88320`, initial value `0xFFFFFFFF`, no final XOR; `nullptr -> 0u`).
  - Zero static destructors (tables live in `.rdata` as `inline constexpr`).
  - Optional `libdeflate` runtime acceleration when `CIV6_XP2_ABI_USE_LIBDEFLATE` is defined.

## CMake Usage

Add this repository as a subdirectory (or git submodule) and link against the `civ6_xp2_abi` header-only `INTERFACE` target:

```cmake
add_subdirectory(third_party/civ6-xp2-abi)

target_link_libraries(my_mod PRIVATE civ6_xp2_abi)
```

To build and run the standalone ABI unit tests:

```bash
cmake -S . -B build -DCIV6_XP2_ABI_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## Symbol Contract Validator (`tools/check_symdb_contracts.py`)

`tools/check_symdb_contracts.py` is a zero-dependency Python 3 CLI that cross-checks downstream target headers, profiler probe tables, hooked detour `typedef` signatures, and RVA headers against an externally supplied JSON symbol database (`--symdb`):

```bash
# Run built-in self-tests (no external symdb required)
python3 tools/check_symdb_contracts.py --run-self-tests

# Validate downstream target headers, profiler probes, detour typedefs, and RVA header
python3 tools/check_symdb_contracts.py \
  --symdb /path/to/GameCore.symdb.json \
  --gamecore-targets /path/to/GameCoreTargets.h \
  --profiler-targets /path/to/ProfilerTargets.h \
  --modules-dir /path/to/modules/gamecore \
  --rvas-header /path/to/Rvas.h
```

Checks performed:
1. Every named prologue RVA in `GameCoreTargets.h` resolves to a real `function` entry in `--symdb`.
2. Every probe RVA in `ProfilerTargets.h` resolves to a real `function` entry, its human-readable label matches the demangled symbol, and generic 4-arg integer profiler probes do not target functions with `> 4` arguments or floating-point parameters/returns.
3. Every hooked `__fastcall` detour `typedef` in `--modules-dir` matches the MSVC x64 mangled signature in `--symdb` (argument arity including implicit `this` and hidden SRET output pointers, plus floating-point argument/return conventions).
4. Every function RVA (and vtable RVA) in `--rvas-header` resolves to a matching `function` (or `vtable`) entry in `--symdb`.

## License

Licensed under the [MIT License](LICENSE).
