# civ6-xp2-abi

Clean-room, header-only C++20 ABI definitions, canonical symbol-database schemas, contract verification scripts, and optional local extraction tooling for **Civilization VI: Gathering Storm (Civ6-XP2)** single-player modding interoperability (`GameCore_XP2_FinalRelease.dll`, x86-64; tested on build `1.0.12.74`).

## Purpose

Multiple C++ native mods and performance modules targeting **Civ6-XP2** share the same binary data layouts, numeric struct field offsets, precomputed identifier hashes, and IEEE 802.3 CRC-32 hash routine (`MakeHash`). `civ6-xp2-abi` provides a single, dependency-free leaf package so downstream projects do not duplicate layout constants, hash routines, or symbol-contract validation logic.

`civ6-xp2-abi` targets **Civ6-XP2** (x86-64) across versions, with the current offset and RVA tables tested and verified on build `1.0.12.74` (`civ6_xp2_abi::kGameBuildVersion`).

## Scope

- **Non-commercial single-player modding interoperability only.** This repository is intended strictly for single-player interoperability, diagnostics, and performance/stability modding.
- **No DRM/entitlement bypass and no multiplayer exploits.**
- **Zero proprietary content:** This repository contains **no** Firaxis or Take-Two binaries, game assets, disassembly, or decompiled pseudocode.

## Layered Headers

All five headers are pure C++20 `constexpr`. Include only the layers your project needs:

| Header | Namespace | Contents | When to Use |
|---|---|---|---|
| `civ6_xp2_abi/GameCoreXP2Abi.h` | `civ6_xp2_abi::`(`game`/`map`/`plot`/`city_attr`/`player`/`city`/`district`/`unit`/`congress`/`lowland`/`visibility_layer`) | Core 64-bit POD ABI structs, core struct offsets, and `kGameBuildVersion`. | **Always safe.** Include in any XP2 mod, including multi-build runtime loaders that resolve functions dynamically. |
| `civ6_xp2_abi/GameCoreXP2Offsets.h` | `civ6_xp2_abi::offsets` | Comprehensive struct field offsets, strides, sizes, bitmasks, enum/domain indices, vtable slot indices, aliases, and precomputed `MakeHash` parameter/value constants. | Include when reading/inspecting GameCore object memory layouts without pulling in function RVAs. |
| `civ6_xp2_abi/GameCoreXP2HostAbi.h` | `civ6_xp2_abi::host::`(`context_vtbl`/`game_vtbl`/`istream_vtbl`/`ostream_vtbl`/`engine_utility_vtbl`/`job_vtbl`) | Opt-in GameCore-side host & serialization POD structs, `IEngineUtility1` GUIDs, MSVC-x64 vtable slot indices and verified host/turn enums. | **Opt-in.** Include when building a headless host, serializer, or custom loader interfacing with `DllCreateGameContext`. |
| `civ6_xp2_abi/GameCoreXP2Rvas.h` | `civ6_xp2_abi::rva` | Opt-in Relative Virtual Address (RVA) table for `GameCore_XP2_FinalRelease.dll` functions, vtables, and static data/GUID slots. | **Opt-in.** Include when targeting the tested binary RVA layout directly. |
| `civ6_xp2_abi/CivHash.h` | `civ6_xp2_abi` | `constexpr` and runtime Slicing-by-8 IEEE 802.3 CRC-32. Optional `libdeflate` runtime acceleration. | Include whenever computing or verifying Civ VI identifier hashes at compile time or runtime. |

## CMake Usage

Add this repository as a subdirectory and link against the `civ6_xp2_abi` header-only `INTERFACE` target:

```cmake
add_subdirectory(/path/to/civ6-xp2-abi)

target_link_libraries(my_mod PRIVATE civ6_xp2_abi)
```

To build and run the standalone ABI unit tests:

```bash
cmake -S . -B build -DCIV6_XP2_ABI_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure -V
```

## Canonical Symbol Database (`civ6-symdb/1.0`)

`civ6-xp2-abi` defines two JSON Schema contracts under `schema/` for self-contained, single-binary symbol databases and multi-source overlays:

- **`schema/symdb.schema.json` (`civ6-symdb/1.0`)**: Canonical per-binary database format containing `binary` metadata, an interned `strings[]` pool, sparse `types{}` definitions, and ascending unique-RVA arrays for `functions[]`, `vtables[]`, and `globals[]`. Every entry carries provenance `source` and monotonic `confidence` (`auto` < `inferred` < `verified`).
- **`schema/symdb-overlay.schema.json` (`civ6-symdb-overlay/1.0`)**: Patch/overlay format emitted by secondary passes and merged onto a base `civ6-symdb/1.0` file via `tools/symdb_merge.py`.

## Optional Tooling & Extraction Crates

The headers have **zero Rust, Python, or Ghidra dependencies**. For symbol-database validation, merging, contract verification, and local extraction on Linux:

- **[tools/README.md](tools/README.md)**: Zero-dependency Python validators/merger and optional Ghidra headless pipeline scripts.
- **[crates/README.md](crates/README.md)**: Optional Rust extraction crates.

## License

Licensed under the [MIT License](LICENSE).
