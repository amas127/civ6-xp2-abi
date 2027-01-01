# Optional Rust Extraction Crates

The C++20 headers (`include/civ6_xp2_abi/`) and Python validators (`tools/`) have **zero Rust dependencies**. These crates are optional local tooling on Linux for extracting `civ6-symdb/1.0` symbol databases and `civ6-symdb-overlay/1.0` overlays from external binaries and databases.

## Default Cargo Workspace Crates

These build cleanly on a fresh clone with standard Cargo commands from the repository root:

| Crate | Purpose |
|---|---|
| `symdb-extract` | Fast Linux-native PE32+ x86-64 extractor emitting canonical `civ6-symdb/1.0` JSON (PE fingerprint, sections, `.pdata` functions/chunks, exports, IAT, RTTI vtables, hook-safety metadata via `--hook-info`, and verified Windows Lua C-closures via `--lua-overlay`). |
| `symdb-refmatch` | Cross-compiler reference matcher (unstripped Linux ELF → Windows inferred overlay + DWARF struct/enum catalog via `--dump-dwarf-types`) and same-compiler MSVC Release/FinalRelease bridging. |

```bash
cargo build --release
cargo test --workspace
```

## Standalone Crate: `symdb-idb`

`crates/symdb-idb` is a pure-Rust headless IDA Pro (`.idb`/`.i64`, including IDA 9.x) inspector and `civ6-symdb-overlay/1.0` exporter powered by [`Vector35/idb-rs`](https://github.com/Vector35/idb-rs) (no IDA installation required). It supports `inspect`, `export-overlay` (functions, Win64 ABIs, NAM-bounded vtable slots, globals, and x64-corrected TIL type dumps via `--dump-til-types`), and `probe`.

Because it depends on a local sparse checkout of `idb-rs` under gitignored `.tools/idb-rs/`, it is excluded from the default Cargo workspace. To fetch `idb-rs`, build, and test `symdb-idb`:

```bash
./tools/fetch_idb_rs.sh
cargo build --release --manifest-path crates/symdb-idb/Cargo.toml
cargo test --manifest-path crates/symdb-idb/Cargo.toml
```
