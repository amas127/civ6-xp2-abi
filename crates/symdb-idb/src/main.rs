mod msvc_abi;
mod til_x64;

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use cpp_demangle::{DemangleOptions as CppDemOpts, Symbol as CppSym};
use idb_rs::addr_info::AddressInfo;
use idb_rs::id0::function::IDBFunctionType;
use idb_rs::id0::ID0Section;
use idb_rs::id1::ID1Section;
use idb_rs::id2::ID2Section;
use idb_rs::nam::NamSection;
use idb_rs::til::section::TILSection;
use idb_rs::til::TypeVariant;
use idb_rs::{identify_idb_file, IDAKind, IDAUsize, IDBFormat, IDBFormats};
use msvc_abi::{parse_msvc_to_win64_abi, tinfo_to_win64_abi, AbiOut};
use msvc_demangler::{demangle as msvc_demangle, DemangleFlags};
use pelite::pe64::{Pe, PeFile};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::Instant;
use til_x64::{extract_til_types, is_valid_type_key, SymdbTypeEntry, X64TilSolver};

#[derive(Parser, Debug)]
#[command(
    name = "symdb-idb",
    about = "Pure-Rust IDA 9.x .i64 inspector and civ6-symdb-overlay/1.0 exporter (no IDA installation required)"
)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Inspect .i64 binary fingerprint (SHA-256/MD5/image_base), function/name counts, and TIL struct/enum counts
    Inspect { input: PathBuf },
    /// Export named functions, Win64 ABIs, vtables, globals, and curated types from an .i64 into a civ6-symdb-overlay/1.0 JSON
    ExportOverlay {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Target binary module_id (e.g. gamecore_xp2, civ6_dx11)
        #[arg(long)]
        module_id: String,
        /// Confidence tag for exported IDA names (default: inferred; use verified only after audit)
        #[arg(long, default_value = "inferred")]
        confidence: String,
        /// Optional base symdb JSON so verified entries (PE exports, RTTI, IAT) are never downgraded and section/func bounds are checked
        #[arg(long)]
        base_symdb: Option<PathBuf>,
        /// Optional target PE64 binary (.dll/.exe) to scan exact NAM-bounded vtable slot lists and validate section permissions
        #[arg(long)]
        pe_binary: Option<PathBuf>,
        /// Optional output path to dump full x64-corrected IDA TIL structs & enums catalog JSON
        #[arg(long)]
        dump_til_types: Option<PathBuf>,
        /// Skip emitting Win64 abi blocks from MSVC mangled signatures
        #[arg(long, default_value_t = false)]
        no_abi: bool,
        /// Skip emitting curated non-template game types into overlay types{}
        #[arg(long, default_value_t = false)]
        no_types: bool,
    },
    /// Probe non-function NAM symbols (vtables/globals), specific RVAs, and key x64 TIL struct layouts
    Probe {
        input: PathBuf,
        /// Hex RVAs to look up in ID0/NAM (e.g. 0x9ca228)
        #[arg(long)]
        rva: Vec<String>,
        /// Exact TIL type names to dump x64 member layouts for
        #[arg(long)]
        til_type: Vec<String>,
    },
}

#[derive(Serialize)]
struct OverlayOut {
    schema: String,
    target: OverlayTarget,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    types: BTreeMap<String, SymdbTypeEntry>,
    functions: Vec<OverlayFunc>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    vtables: Vec<OverlayVtable>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    globals: Vec<OverlayGlobal>,
}

#[derive(Serialize)]
struct OverlayTarget {
    module_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Serialize)]
struct OverlayFunc {
    rva: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u32>,
    name: String,
    named: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    mangled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    abi: Option<AbiOut>,
    source: String,
    confidence: String,
}

#[derive(Serialize)]
struct OverlayVtable {
    rva: u32,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mangled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_type: Option<String>,
    source: String,
    confidence: String,
    slots_mode: String,
    slots: Vec<OverlayVtableSlot>,
}

#[derive(Serialize)]
struct OverlayVtableSlot {
    index: u32,
    rva: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    allow_unlisted: bool,
}

#[derive(Serialize)]
struct OverlayGlobal {
    rva: u32,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mangled: Option<String>,
    kind: String,
    source: String,
    confidence: String,
}

#[derive(Clone, Debug)]
struct PeSectionRange {
    rva: u32,
    end: u32,
    is_read: bool,
    is_write: bool,
    is_exec: bool,
}

struct PeContext {
    bytes: Vec<u8>,
    image_base: u64,
    size_of_image: u32,
    sections: Vec<PeSectionRange>,
}

impl PeContext {
    fn load(path: &PathBuf) -> Result<Self> {
        let bytes = fs::read(path)?;
        let pe = PeFile::from_bytes(&bytes).map_err(|e| anyhow!("pelite parse error: {}", e))?;
        let opt = pe.optional_header();
        let image_base = opt.ImageBase;
        let size_of_image = opt.SizeOfImage;
        let mut sections = Vec::new();
        for sh in pe.section_headers() {
            let rva = sh.VirtualAddress;
            let vsize = sh.VirtualSize.max(sh.SizeOfRawData);
            let ch = sh.Characteristics;
            sections.push(PeSectionRange {
                rva,
                end: rva.saturating_add(vsize),
                is_read: (ch & 0x4000_0000) != 0,
                is_write: (ch & 0x8000_0000) != 0,
                is_exec: (ch & 0x2000_0000) != 0,
            });
        }
        Ok(Self {
            bytes,
            image_base,
            size_of_image,
            sections,
        })
    }

    fn section_at(&self, rva: u32) -> Option<&PeSectionRange> {
        self.sections.iter().find(|s| rva >= s.rva && rva < s.end)
    }

    fn is_exec(&self, rva: u32) -> bool {
        self.section_at(rva).map(|s| s.is_exec).unwrap_or(false)
    }

    fn read_u64_at_rva(&self, rva: u32) -> Option<u64> {
        let pe = PeFile::from_bytes(&self.bytes).ok()?;
        let off = pe.rva_to_file_offset(rva).ok()?;
        let slice = self.bytes.get(off..off + 8)?;
        Some(u64::from_le_bytes(slice.try_into().ok()?))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn strip_ida_dup_suffix(raw: &str) -> &str {
    // Strip IDA `_0`, `_1`, ... appended to MSVC (`?...@Z_0`, `?..XZ_0`), Itanium (`_Z..._0`),
    // or already-demangled signatures (`Foo(void)_0`).
    if let Some(pos) = raw.rfind('_') {
        let tail = &raw[pos + 1..];
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            let head = &raw[..pos];
            if (head.starts_with('?') && (head.ends_with('Z') || head.ends_with('@') || head.ends_with('B')))
                || head.starts_with("_Z")
                || head.starts_with("._Z")
                || head.ends_with(')')
            {
                return head;
            }
        }
    }
    raw
}

fn is_valid_mangled_sym007(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let first = s.as_bytes()[0];
    if !(first == b'?' || first == b'_' || first.is_ascii_alphabetic()) {
        return false;
    }
    if !s.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return false;
    }
    // Check SYM007 IDA pollution pattern: (?(?:.*(?:Z|@))|_Z.*)_[0-9]+$
    if let Some(pos) = s.rfind('_') {
        let tail = &s[pos + 1..];
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            let head = &s[..pos];
            if (head.starts_with('?') && (head.ends_with('Z') || head.ends_with('@')))
                || head.starts_with("_Z")
            {
                return false;
            }
        }
    }
    true
}

fn clean_ida_name(raw: &str) -> (String, Option<String>, bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("sub_")
        || trimmed.starts_with("nullsub_")
        || trimmed.starts_with("j_nullsub_")
        || trimmed.starts_with("loc_")
        || trimmed.starts_with("def_")
        || trimmed.starts_with("unk_")
        || trimmed.starts_with("off_")
        || trimmed.starts_with("qword_")
        || trimmed.starts_with("dword_")
        || trimmed.starts_with("byte_")
        || trimmed.starts_with("word_")
        || trimmed.starts_with("xmmword_")
        || trimmed.starts_with("stru_")
    {
        return (trimmed.to_string(), None, false);
    }

    let stripped_dot = trimmed.strip_prefix("._Z").map(|rest| format!("_Z{}", rest));
    let work = stripped_dot.as_deref().unwrap_or(trimmed);
    let clean_m = strip_ida_dup_suffix(work);

    if clean_m.starts_with('?') {
        let dem = msvc_demangle(clean_m, DemangleFlags::NAME_ONLY).unwrap_or_else(|_| {
            // Friendly fallback for ??__F / ??__E atexit/dynamic init when msvc-demangler rejects nested '?'
            if let Some(inner) = clean_m.strip_prefix("??__F") {
                if let Some(end) = inner.find("@@YAXXZ") {
                    let inner_sym = &inner[..end];
                    if let Ok(d) = msvc_demangle(inner_sym, DemangleFlags::NAME_ONLY) {
                        return format!("`dynamic atexit destructor for '{}'`", d);
                    }
                }
            } else if let Some(inner) = clean_m.strip_prefix("??__E") {
                if let Some(end) = inner.find("@@YAXXZ") {
                    let inner_sym = &inner[..end];
                    if let Ok(d) = msvc_demangle(inner_sym, DemangleFlags::NAME_ONLY) {
                        return format!("`dynamic initializer for '{}'`", d);
                    }
                }
            }
            clean_m.to_string()
        });
        let mangled = if is_valid_mangled_sym007(clean_m) {
            Some(clean_m.to_string())
        } else {
            None
        };
        return (dem, mangled, true);
    }

    if clean_m.starts_with("_Z") {
        let dem = CppSym::new(clean_m)
            .ok()
            .and_then(|s| s.demangle(&CppDemOpts::new().no_params().no_return_type()).ok())
            .unwrap_or_else(|| clean_m.to_string());
        let mangled = if is_valid_mangled_sym007(clean_m) {
            Some(clean_m.to_string())
        } else {
            None
        };
        return (dem, mangled, true);
    }

    (clean_m.to_string(), None, true)
}

fn read_all_sections<K: IDAKind, F: IDBFormat<K>, I: BufRead + Seek>(
    idb: F,
    mut input: I,
) -> Result<(
    ID0Section<K>,
    ID1Section<K>,
    Option<ID2Section<K>>,
    Option<NamSection<K>>,
    Option<TILSection>,
)> {
    let id0_loc = idb
        .id0_location()
        .ok_or_else(|| anyhow!("IDB missing ID0 section"))?;
    let id1_loc = idb
        .id1_location()
        .ok_or_else(|| anyhow!("IDB missing ID1 section"))?;
    let id0 = idb.read_id0(&mut input, id0_loc)?;
    let id1 = idb.read_id1(&mut input, id1_loc)?;
    let id2 = idb.id2_location().map(|l| idb.read_id2(&mut input, l)).transpose()?;
    let nam = idb.nam_location().map(|l| idb.read_nam(&mut input, l)).transpose()?;
    let til = idb
        .til_location()
        .and_then(|l| idb.read_til(&mut input, l).ok());
    Ok((id0, id1, id2, nam, til))
}

fn run_inspect<K: IDAKind, F: IDBFormat<K>, I: BufRead + Seek>(
    path: &PathBuf,
    idb: F,
    input: I,
) -> Result<()> {
    let t0 = Instant::now();
    let (id0, id1, id2, nam, til) = read_all_sections(idb, input)?;
    let root_idx = id0.root_node()?;
    let root_info = id0.ida_info(root_idx)?;
    let image_base = id0
        .image_base(root_idx)?
        .map(|a| a.into_raw().into_u64())
        .unwrap_or(0);
    let netdelta = root_info.netdelta();

    println!("=== {} (parsed in {:.2}s) ===", path.display(), t0.elapsed().as_secs_f64());
    if let Some(f) = id0.input_file(root_idx) {
        println!("  input_file:       {}", f);
    }
    if let Some(sz) = id0.input_file_size(root_idx)? {
        println!("  input_file_size:  {} bytes", sz);
    }
    if let Some(sha) = id0.input_file_sha256(root_idx)? {
        println!("  input_sha256:     {}", hex_lower(sha));
    }
    if let Some(md5) = id0.input_file_md5(root_idx)? {
        println!("  input_md5:        {}", hex_lower(md5));
    }
    println!("  image_base:       0x{:X}", image_base);
    println!("  ida_version:      {:?}", id0.database_initial_version(root_idx)?);
    if let Some(ref n) = nam {
        println!("  nam_entries:      {}", n.names.len());
    }

    let mut total_funcs = 0usize;
    let mut named_funcs = 0usize;
    let mut with_tinfo = 0usize;
    let mut sample_names: Vec<(u64, String)> = Vec::new();

    if let Some(funcs_idx) = id0.funcs_idx()? {
        for chunk_res in id0.fchunks(funcs_idx) {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(_) => continue,
            };
            if !matches!(chunk.extra, IDBFunctionType::NonTail(_)) {
                continue;
            }
            total_funcs += 1;
            let addr = chunk.address.start;
            let info = AddressInfo::new(&id0, &id1, id2.as_ref(), netdelta, addr);
            if let Some(ref ai) = info {
                if let Ok(Some(lbl)) = ai.label() {
                    let lbl_str = lbl.as_utf8_lossy();
                    let (clean, _, is_named) = clean_ida_name(&lbl_str);
                    if is_named {
                        named_funcs += 1;
                        if sample_names.len() < 12 {
                            let start_u64 = chunk.address.start.into_raw().into_u64();
                            sample_names.push((start_u64.saturating_sub(image_base), clean));
                        }
                    }
                }
                if matches!(ai.tinfo(&root_info), Ok(Some(_))) {
                    with_tinfo += 1;
                }
            }
        }
    }

    println!(
        "  functions:        {} total, {} named ({:.1}%), {} with tinfo",
        total_funcs,
        named_funcs,
        if total_funcs > 0 { 100.0 * named_funcs as f64 / total_funcs as f64 } else { 0.0 },
        with_tinfo,
    );
    if let Some(ref t) = til {
        println!("  TIL:              {} types, {} symbols", t.types.len(), t.symbols.len());
    } else {
        println!("  TIL:              (unavailable or unsupported TIL revision)");
    }
    if !sample_names.is_empty() {
        println!("  sample functions:");
        for (rva, nm) in sample_names {
            println!("    0x{:06X}  {}", rva, nm);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_export_overlay<K: IDAKind, F: IDBFormat<K>, I: BufRead + Seek>(
    idb: F,
    input: I,
    output: &PathBuf,
    module_id: &str,
    confidence: &str,
    base_symdb: Option<&PathBuf>,
    pe_binary: Option<&PathBuf>,
    dump_til_types: Option<&PathBuf>,
    no_abi: bool,
    no_types: bool,
) -> Result<()> {
    let t0 = Instant::now();
    let (id0, id1, id2, nam, til) = read_all_sections(idb, input)?;
    let root_idx = id0.root_node()?;
    let root_info = id0.ida_info(root_idx)?;
    let image_base = id0
        .image_base(root_idx)?
        .map(|a| a.into_raw().into_u64())
        .unwrap_or(0);
    let netdelta = root_info.netdelta();
    let sha256_hex = id0.input_file_sha256(root_idx)?.map(|s| hex_lower(s));

    let pe_ctx = pe_binary.map(PeContext::load).transpose()?;

    // Load optional base symdb to preserve verified entries (PE exports, RTTI, IAT) & check section/func bounds.
    let mut base_verified_funcs: HashSet<u32> = HashSet::new();
    let mut base_all_funcs: HashSet<u32> = HashSet::new();
    let mut base_verified_vtbls: HashSet<u32> = HashSet::new();
    let mut base_verified_globals: HashSet<u32> = HashSet::new();
    let mut base_sections: Vec<PeSectionRange> = Vec::new();
    let mut size_of_image: Option<u32> = pe_ctx.as_ref().map(|p| p.size_of_image);

    if let Some(base_path) = base_symdb {
        let val: serde_json::Value = serde_json::from_str(&fs::read_to_string(base_path)?)?;
        if size_of_image.is_none() {
            size_of_image = val
                .get("binary")
                .and_then(|b| b.get("size_of_image"))
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok());
        }
        if let Some(secs) = val.get("binary").and_then(|b| b.get("sections")).and_then(|v| v.as_array()) {
            for s in secs {
                let rva = s.get("rva").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let vsize = s.get("vsize").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let perms = s.get("perms").and_then(|v| v.as_str()).unwrap_or("---");
                base_sections.push(PeSectionRange {
                    rva,
                    end: rva.saturating_add(vsize),
                    is_read: perms.starts_with('r'),
                    is_write: perms.get(1..2) == Some("w"),
                    is_exec: perms.get(2..3) == Some("x"),
                });
            }
        }
        if let Some(arr) = val.get("functions").and_then(|v| v.as_array()) {
            for f in arr {
                if let Some(rva) = f.get("rva").and_then(|v| v.as_u64()).and_then(|v| u32::try_from(v).ok()) {
                    base_all_funcs.insert(rva);
                    if f.get("confidence").and_then(|v| v.as_str()) == Some("verified") {
                        base_verified_funcs.insert(rva);
                    }
                }
            }
        }
        if let Some(arr) = val.get("vtables").and_then(|v| v.as_array()) {
            for vt in arr {
                if let Some(rva) = vt.get("rva").and_then(|v| v.as_u64()).and_then(|v| u32::try_from(v).ok()) {
                    if vt.get("confidence").and_then(|v| v.as_str()) == Some("verified") {
                        base_verified_vtbls.insert(rva);
                    }
                }
            }
        }
        if let Some(arr) = val.get("globals").and_then(|v| v.as_array()) {
            for g in arr {
                if let Some(rva) = g.get("rva").and_then(|v| v.as_u64()).and_then(|v| u32::try_from(v).ok()) {
                    if g.get("confidence").and_then(|v| v.as_str()) == Some("verified") {
                        base_verified_globals.insert(rva);
                    }
                }
            }
        }
    }

    let is_exec_rva = |rva: u32| -> bool {
        if let Some(ref pe) = pe_ctx {
            pe.is_exec(rva)
        } else if !base_sections.is_empty() {
            base_sections.iter().any(|s| rva >= s.rva && rva < s.end && s.is_exec)
        } else {
            true
        }
    };

    let section_at_rva = |rva: u32| -> Option<&PeSectionRange> {
        if let Some(ref pe) = pe_ctx {
            pe.section_at(rva)
        } else {
            base_sections.iter().find(|s| rva >= s.rva && rva < s.end)
        }
    };

    // 1. Solve x64 TIL types (ptr_size = 8)
    let mut til_solver = til.as_ref().map(|t| X64TilSolver::new(t, 8));
    let mut emitted_types: BTreeMap<String, SymdbTypeEntry> = BTreeMap::new();
    let mut allowed_type_keys: HashSet<String> = HashSet::new();

    if let Some(ref mut solver) = til_solver {
        let (catalog, symdb_types) = extract_til_types(solver);
        if let Some(cat_path) = dump_til_types {
            if let Some(parent) = cat_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(cat_path, format!("{}\n", serde_json::to_string_pretty(&catalog)?))?;
            println!(
                "symdb-idb: wrote TIL catalog {} (structs={}, enums={}, ptr_size={})",
                cat_path.display(),
                catalog.struct_count,
                catalog.enum_count,
                catalog.ptr_size
            );
        }
        if !no_types {
            for k in symdb_types.keys() {
                allowed_type_keys.insert(k.clone());
            }
            emitted_types = symdb_types;
        }
    }

    // 2. Extract functions & Win64 ABIs
    let mut funcs_by_rva: BTreeMap<u32, OverlayFunc> = BTreeMap::new();
    let mut all_ida_func_rvas: HashSet<u32> = HashSet::new();
    let mut func_name_by_rva: HashMap<u32, String> = HashMap::new();
    let mut skipped_verified = 0usize;
    let mut abi_emitted = 0usize;

    if let Some(funcs_idx) = id0.funcs_idx()? {
        for chunk_res in id0.fchunks(funcs_idx) {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(_) => continue,
            };
            if !matches!(chunk.extra, IDBFunctionType::NonTail(_)) {
                continue;
            }
            let start_u64 = chunk.address.start.into_raw().into_u64();
            let end_u64 = chunk.address.end.into_raw().into_u64();
            let Some(rva_u64) = start_u64.checked_sub(image_base) else { continue };
            let Ok(rva) = u32::try_from(rva_u64) else { continue };
            if rva == 0 || !is_exec_rva(rva) {
                continue;
            }
            if let Some(soi) = size_of_image {
                if rva >= soi {
                    continue;
                }
            }
            all_ida_func_rvas.insert(rva);

            let addr = chunk.address.start;
            let info = AddressInfo::new(&id0, &id1, id2.as_ref(), netdelta, addr);
            let Some(lbl) = info.as_ref().and_then(|ai| ai.label().ok().flatten()) else {
                continue;
            };
            let lbl_str = lbl.as_utf8_lossy();
            let (clean_name, mangled, is_named) = clean_ida_name(&lbl_str);
            if !is_named {
                continue;
            }
            func_name_by_rva.insert(rva, clean_name.clone());

            if confidence != "verified" && base_verified_funcs.contains(&rva) {
                skipped_verified += 1;
                continue;
            }

            let abi = if !no_abi {
                mangled
                    .as_deref()
                    .and_then(|m| parse_msvc_to_win64_abi(m, til_solver.as_mut(), &allowed_type_keys))
                    .or_else(|| {
                        info.as_ref()
                            .and_then(|ai| ai.tinfo(&root_info).ok().flatten())
                            .and_then(|ti| match &ti.type_variant {
                                TypeVariant::Function(tf) => {
                                    tinfo_to_win64_abi(tf, til_solver.as_ref(), &allowed_type_keys)
                                }
                                _ => None,
                            })
                    })
            } else {
                None
            };
            if abi.is_some() {
                abi_emitted += 1;
            }

            let sz = end_u64.saturating_sub(start_u64).min(u32::MAX as u64) as u32;
            funcs_by_rva.insert(
                rva,
                OverlayFunc {
                    rva,
                    size: if sz > 0 { Some(sz) } else { None },
                    name: clean_name,
                    named: true,
                    mangled,
                    abi,
                    source: "ida".to_string(),
                    confidence: confidence.to_string(),
                },
            );
        }
    }

    // Known function RVAs in the merged symdb (for vtable slot allow_unlisted checks)
    let mut known_merged_funcs: HashSet<u32> = base_all_funcs;
    for &rva in funcs_by_rva.keys() {
        known_merged_funcs.insert(rva);
    }

    // 3. Extract NAM-bounded vtables (??_7*) and named globals
    let mut vtables_by_rva: BTreeMap<u32, OverlayVtable> = BTreeMap::new();
    let mut globals_by_rva: BTreeMap<u32, OverlayGlobal> = BTreeMap::new();
    let mut total_vtable_slots = 0usize;
    let mut unlisted_vtable_slots = 0usize;

    if let Some(ref n) = nam {
        // Collect all NAM RVAs sorted ascending to bound adjacent vtables in .rdata
        let mut all_nam_rvas: Vec<u32> = Vec::with_capacity(n.names.len());
        let mut nam_entries: Vec<(u32, String)> = Vec::new();

        for &addr in &n.names {
            let va = addr.into_raw().into_u64();
            let Some(rva_u64) = va.checked_sub(image_base) else { continue };
            let Ok(rva) = u32::try_from(rva_u64) else { continue };
            if let Some(soi) = size_of_image {
                if rva >= soi {
                    continue;
                }
            }
            all_nam_rvas.push(rva);
            if all_ida_func_rvas.contains(&rva) {
                continue;
            }
            if let Some(ai) = AddressInfo::new(&id0, &id1, id2.as_ref(), netdelta, addr) {
                if let Ok(Some(lbl)) = ai.label() {
                    let s = lbl.as_utf8_lossy().into_owned();
                    nam_entries.push((rva, s));
                }
            }
        }
        all_nam_rvas.sort_unstable();
        all_nam_rvas.dedup();

        for (rva, raw_lbl) in nam_entries {
            let Some(sec) = section_at_rva(rva) else { continue };
            if !sec.is_read || sec.is_exec {
                continue;
            }

            if raw_lbl.starts_with("??_7") {
                if confidence != "verified" && base_verified_vtbls.contains(&rva) {
                    continue;
                }
                let clean_m = strip_ida_dup_suffix(raw_lbl.trim());
                let dem = msvc_demangle(clean_m, DemangleFlags::NAME_ONLY)
                    .unwrap_or_else(|_| clean_m.to_string());
                let mangled = if is_valid_mangled_sym007(clean_m) {
                    Some(clean_m.to_string())
                } else {
                    None
                };
                // Owner type if cleanly present in emitted_types
                let owner_type = dem
                    .strip_suffix("::`vftable'")
                    .filter(|o| is_valid_type_key(o) && allowed_type_keys.contains(*o))
                    .map(|o| o.to_string());

                // Scan slots directly from PE .rdata bounded by next NAM symbol or section end
                let mut slots = Vec::new();
                if let Some(ref pe) = pe_ctx {
                    let next_nam = match all_nam_rvas.binary_search(&rva) {
                        Ok(pos) => all_nam_rvas.get(pos + 1).copied().unwrap_or(sec.end),
                        Err(pos) => all_nam_rvas.get(pos).copied().unwrap_or(sec.end),
                    };
                    let bound_end = next_nam.min(sec.end);
                    let mut idx = 0u32;
                    let mut cur = rva;
                    while cur + 8 <= bound_end && idx < 512 {
                        let Some(ptr_va) = pe.read_u64_at_rva(cur) else { break };
                        let Some(target_rva_u64) = ptr_va.checked_sub(pe.image_base) else { break };
                        let Ok(target_rva) = u32::try_from(target_rva_u64) else { break };
                        if !pe.is_exec(target_rva) {
                            break;
                        }
                        let kind = func_name_by_rva.get(&target_rva).and_then(|nm| {
                            if nm.contains("_purecall") {
                                Some("purecall".to_string())
                            } else if nm.contains("deleting destructor") {
                                Some("deleting_dtor".to_string())
                            } else if nm.contains("adjustor{") || nm.starts_with("[thunk]:") {
                                Some("adjustor".to_string())
                            } else {
                                None
                            }
                        });
                        let allow_unlisted = !known_merged_funcs.contains(&target_rva);
                        if allow_unlisted {
                            unlisted_vtable_slots += 1;
                        }
                        slots.push(OverlayVtableSlot {
                            index: idx,
                            rva: target_rva,
                            kind,
                            allow_unlisted,
                        });
                        idx += 1;
                        cur += 8;
                    }
                }
                total_vtable_slots += slots.len();
                vtables_by_rva.insert(
                    rva,
                    OverlayVtable {
                        rva,
                        name: dem,
                        mangled,
                        owner_type,
                        source: "ida".to_string(),
                        confidence: confidence.to_string(),
                        slots_mode: "replace".to_string(),
                        slots,
                    },
                );
            } else {
                // Skip IDA string/auto labels, RTTI descriptors, string literals, and import stubs
                if raw_lbl.starts_with("??_R")
                    || raw_lbl.starts_with("??_C")
                    || raw_lbl.starts_with("__imp_")
                    || raw_lbl.starts_with("__IMPORT_")
                    || raw_lbl.starts_with("a")
                        && !raw_lbl.contains("::")
                        && !raw_lbl.starts_with("async_")
                {
                    continue;
                }
                if confidence != "verified" && base_verified_globals.contains(&rva) {
                    continue;
                }
                let (clean_name, mangled, is_named) = clean_ida_name(&raw_lbl);
                if !is_named {
                    continue;
                }
                // Only keep meaningful C++ / engine globals (mangled `?` or scoped `::` or GUID/g_/ms_/k)
                let looks_like_global = mangled.is_some()
                    || clean_name.contains("::")
                    || clean_name.starts_with("g_")
                    || clean_name.starts_with("ms_")
                    || clean_name.starts_with("GUID_")
                    || clean_name.starts_with("IID_")
                    || clean_name.starts_with("CLSID_")
                    || clean_name.contains("guid");
                if !looks_like_global {
                    continue;
                }
                // Avoid emitting CRT exception filter labels if any leak into .rdata
                if clean_name.contains("fin$") || clean_name.contains("filt$") {
                    continue;
                }
                let gkind = if clean_name.to_ascii_lowercase().contains("guid")
                    || clean_name.starts_with("IID_")
                    || clean_name.starts_with("CLSID_")
                {
                    "guid"
                } else if !sec.is_write {
                    "const"
                } else {
                    "data"
                };
                globals_by_rva.insert(
                    rva,
                    OverlayGlobal {
                        rva,
                        name: clean_name,
                        mangled,
                        kind: gkind.to_string(),
                        source: "ida".to_string(),
                        confidence: confidence.to_string(),
                    },
                );
            }
        }
    }

    let overlay = OverlayOut {
        schema: "civ6-symdb-overlay/1.0".to_string(),
        target: OverlayTarget {
            module_id: module_id.to_string(),
            sha256: sha256_hex,
        },
        types: emitted_types,
        functions: funcs_by_rva.into_values().collect(),
        vtables: vtables_by_rva.into_values().collect(),
        globals: globals_by_rva.into_values().collect(),
    };

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(output, format!("{}\n", serde_json::to_string_pretty(&overlay)?))?;

    println!(
        "symdb-idb: wrote {} in {:.2}s | funcs={} (abi={}, skipped_verified={}) | vtables={} (slots={}, unlisted={}) | globals={} | types={}",
        output.display(),
        t0.elapsed().as_secs_f64(),
        overlay.functions.len(),
        abi_emitted,
        skipped_verified,
        overlay.vtables.len(),
        total_vtable_slots,
        unlisted_vtable_slots,
        overlay.globals.len(),
        overlay.types.len(),
    );
    Ok(())
}

fn run_probe<K: IDAKind, F: IDBFormat<K>, I: BufRead + Seek>(
    idb: F,
    input: I,
    rvas: &[String],
    til_types: &[String],
) -> Result<()> {
    let (id0, id1, id2, nam, til) = read_all_sections(idb, input)?;
    let root_idx = id0.root_node()?;
    let root_info = id0.ida_info(root_idx)?;
    let image_base = id0
        .image_base(root_idx)?
        .map(|a| a.into_raw().into_u64())
        .unwrap_or(0);
    let netdelta = root_info.netdelta();

    let mut vtbl_count = 0usize;
    let mut rtti_count = 0usize;
    let mut data_named_count = 0usize;
    let mut func_addrs: HashSet<u64> = HashSet::new();
    if let Some(funcs_idx) = id0.funcs_idx()? {
        for chunk_res in id0.fchunks(funcs_idx) {
            if let Ok(c) = chunk_res {
                if matches!(c.extra, IDBFunctionType::NonTail(_)) {
                    func_addrs.insert(c.address.start.into_raw().into_u64());
                }
            }
        }
    }

    let mut nam_by_rva: HashMap<u64, String> = HashMap::new();
    if let Some(ref n) = nam {
        for &addr in &n.names {
            let va = addr.into_raw().into_u64();
            let rva = va.saturating_sub(image_base);
            if let Some(ai) = AddressInfo::new(&id0, &id1, id2.as_ref(), netdelta, addr) {
                if let Ok(Some(lbl)) = ai.label() {
                    let s = lbl.as_utf8_lossy().into_owned();
                    nam_by_rva.insert(rva, s.clone());
                    if !func_addrs.contains(&va) {
                        if s.starts_with("??_7") {
                            vtbl_count += 1;
                        } else if s.starts_with("??_R") {
                            rtti_count += 1;
                        } else if !s.starts_with("a")
                            && !s.starts_with("unk_")
                            && !s.starts_with("off_")
                            && !s.starts_with("stru_")
                            && !s.starts_with("qword_")
                            && !s.starts_with("dword_")
                            && !s.starts_with("byte_")
                            && !s.starts_with("word_")
                            && !s.starts_with("xmmword_")
                            && !s.starts_with("loc_")
                        {
                            data_named_count += 1;
                        }
                    }
                }
            }
        }
    }

    println!("=== NAM Non-Function Breakdown ===");
    println!("  vftables (??_7*):  {}", vtbl_count);
    println!("  RTTI (??_R*):      {}", rtti_count);
    println!("  other named data:  {}", data_named_count);

    if !rvas.is_empty() {
        println!("\n=== Specific RVA Lookups ===");
        for rs in rvas {
            let clean = rs.trim_start_matches("0x").trim_start_matches("0X");
            if let Ok(r) = u64::from_str_radix(clean, 16) {
                match nam_by_rva.get(&r) {
                    Some(raw) => {
                        let dem = if raw.starts_with('?') {
                            msvc_demangle(raw, DemangleFlags::NAME_ONLY).unwrap_or_else(|_| raw.clone())
                        } else {
                            raw.clone()
                        };
                        println!("  0x{:06X} -> {}  [raw={}]", r, dem, raw);
                    }
                    None => println!("  0x{:06X} -> (not in NAM)", r),
                }
            }
        }
    }

    if let Some(ref t) = til {
        let mut solver = X64TilSolver::new(t, 8);
        println!("\n=== TIL x64 (ptr_size=8) Struct Layout Probe ===");
        for want in til_types {
            let Some(idx) = solver.lookup_name(want) else {
                println!("  [MISS] {}", want);
                continue;
            };
            let u_opt = match &t.types[idx].tinfo.type_variant {
                TypeVariant::Struct(u) => Some(u.clone()),
                _ => None,
            };
            if let Some(u) = u_opt {
                let (total_sz, align, layout) = solver.layout_struct(&u);
                println!(
                    "  [TYPE] {}  x64_size={:?} (0x{:X})  align={}  members={}",
                    want,
                    total_sz,
                    total_sz.unwrap_or(0),
                    align,
                    u.members.len()
                );
                for (mi, off, msz) in layout.iter().take(45) {
                    let m = &u.members[*mi];
                    let mname = m
                        .name
                        .as_ref()
                        .map(|x| x.as_utf8_lossy().into_owned())
                        .unwrap_or_else(|| "<anon>".into());
                    let td = solver.format_type_display(&m.member_type);
                    println!("      +0x{:04X} (sz={:?})  {} : {}", off, msz, mname, td);
                }
            }
        }
    }
    Ok(())
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn decompress_inline_to_temp(
    compressed: idb_rs::InlineCompressedSections,
    rdr: &mut BufReader<File>,
) -> Result<(idb_rs::InlineUnCompressedSections, BufReader<File>, TempFileGuard)> {
    let base_dir = if std::path::Path::new("/var/tmp").is_dir() {
        PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    };
    let tmp_path = base_dir.join(format!("symdb-idb-{}.tmp", std::process::id()));
    let guard = TempFileGuard(tmp_path.clone());
    let mut out = BufWriter::new(File::create(&tmp_path)?);
    let sections = compressed.decompress_into_file(rdr, &mut out)?;
    drop(out);
    let mut f = File::open(&tmp_path)?;
    f.seek(SeekFrom::Start(0))?;
    Ok((sections, BufReader::new(f), guard))
}

fn main() -> Result<()> {
    let args = Args::parse();
    match args.cmd {
        Cmd::Inspect { input } => {
            let mut rdr = BufReader::new(File::open(&input)?);
            match identify_idb_file(&mut rdr)? {
                IDBFormats::Separated(idb_rs::IDAVariants::IDA32(f)) => run_inspect(&input, f, rdr),
                IDBFormats::Separated(idb_rs::IDAVariants::IDA64(f)) => run_inspect(&input, f, rdr),
                IDBFormats::InlineUncompressed(f) => run_inspect(&input, f, rdr),
                IDBFormats::InlineCompressed(c) => {
                    let (f, tmp_rdr, _guard) = decompress_inline_to_temp(c, &mut rdr)?;
                    run_inspect(&input, f, tmp_rdr)
                }
            }
        }
        Cmd::ExportOverlay {
            input,
            output,
            module_id,
            confidence,
            base_symdb,
            pe_binary,
            dump_til_types,
            no_abi,
            no_types,
        } => {
            let mut rdr = BufReader::new(File::open(&input)?);
            match identify_idb_file(&mut rdr)? {
                IDBFormats::Separated(idb_rs::IDAVariants::IDA32(f)) => run_export_overlay(
                    f, rdr, &output, &module_id, &confidence, base_symdb.as_ref(), pe_binary.as_ref(), dump_til_types.as_ref(), no_abi, no_types,
                ),
                IDBFormats::Separated(idb_rs::IDAVariants::IDA64(f)) => run_export_overlay(
                    f, rdr, &output, &module_id, &confidence, base_symdb.as_ref(), pe_binary.as_ref(), dump_til_types.as_ref(), no_abi, no_types,
                ),
                IDBFormats::InlineUncompressed(f) => run_export_overlay(
                    f, rdr, &output, &module_id, &confidence, base_symdb.as_ref(), pe_binary.as_ref(), dump_til_types.as_ref(), no_abi, no_types,
                ),
                IDBFormats::InlineCompressed(c) => {
                    let (f, tmp_rdr, _guard) = decompress_inline_to_temp(c, &mut rdr)?;
                    run_export_overlay(
                        f, tmp_rdr, &output, &module_id, &confidence, base_symdb.as_ref(), pe_binary.as_ref(), dump_til_types.as_ref(), no_abi, no_types,
                    )
                }
            }
        }
        Cmd::Probe { input, rva, til_type } => {
            let mut rdr = BufReader::new(File::open(&input)?);
            match identify_idb_file(&mut rdr)? {
                IDBFormats::Separated(idb_rs::IDAVariants::IDA32(f)) => run_probe(f, rdr, &rva, &til_type),
                IDBFormats::Separated(idb_rs::IDAVariants::IDA64(f)) => run_probe(f, rdr, &rva, &til_type),
                IDBFormats::InlineUncompressed(f) => run_probe(f, rdr, &rva, &til_type),
                IDBFormats::InlineCompressed(c) => {
                    let (f, tmp_rdr, _guard) = decompress_inline_to_temp(c, &mut rdr)?;
                    run_probe(f, tmp_rdr, &rva, &til_type)
                }
            }
        }
    }
}
