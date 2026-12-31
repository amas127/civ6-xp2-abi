mod dwarf;
mod release_bridge;

use clap::Parser;
use cpp_demangle::{DemangleOptions, Symbol as CppSymbol};
use dwarf::{extract_dwarf_catalog, extract_dwarf_file_lines};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionFlags, SymbolKind};
use release_bridge::{index_windows_pe, match_release_to_final};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(
    name = "symdb-refmatch",
    about = "Cross-compiler reference matcher (unstripped Linux ELF -> Windows civ6-symdb/1.0 inferred overlay + DWARF catalog)"
)]
struct Args {
    /// Path to unstripped Linux ELF reference binary (e.g. libGameCore_XP2.so)
    #[arg(long)]
    linux_elf: PathBuf,

    /// Path to target Windows civ6-symdb/1.0 JSON
    #[arg(long)]
    win_symdb: PathBuf,

    /// Optional Windows call-graph + imm32 + vtables features JSON (from ExportWinFeatures.java)
    #[arg(long)]
    win_features: Option<PathBuf>,

    /// Optional verified Windows overlay (e.g. Lua C-closure bindings) used as 1-to-1 exact-name seed anchors
    #[arg(long)]
    seed_overlay: Option<PathBuf>,

    /// Optional Windows FinalRelease PE DLL (used together with --win-release-dll for same-build MSVC bridging)
    #[arg(long)]
    win_final_dll: Option<PathBuf>,

    /// Optional Windows Release PE DLL (same build with extra .cpp asserts/line numbers bridged into FinalRelease)
    #[arg(long)]
    win_release_dll: Option<PathBuf>,

    /// Output path for civ6-symdb-overlay/1.0 JSON (all entries confidence="inferred")
    #[arg(short, long)]
    output: PathBuf,

    /// Optional audit/comparison report JSON path
    #[arg(long)]
    report: Option<PathBuf>,

    /// Optional output path to dump Linux DWARF struct/enum reference catalog JSON
    #[arg(long)]
    dump_dwarf_types: Option<PathBuf>,

    /// Maximum iterative vtable + call-graph propagation rounds
    #[arg(long, default_value_t = 6)]
    max_rounds: usize,
}

// ---------------------------------------------------------------------------
// Input / Output Models
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct WinSymDbIn {
    binary: WinBinaryIn,
    strings: Vec<String>,
    functions: Vec<WinFuncIn>,
    #[serde(default)]
    vtables: Vec<WinExistingVtableIn>,
}

#[derive(Deserialize)]
struct WinBinaryIn {
    module_id: String,
    sha256: Option<String>,
}

#[derive(Deserialize)]
struct WinFuncIn {
    rva: u32,
    size: u32,
    name: String,
    confidence: String,
    #[serde(default)]
    str_refs: Vec<usize>,
}

#[derive(Deserialize)]
struct WinExistingVtableIn {
    rva: u32,
    confidence: String,
}

#[derive(Deserialize)]
struct WinFeaturesIn {
    #[serde(default)]
    functions: Vec<WinFuncFeatIn>,
    #[serde(default)]
    vtables: Vec<WinVtableFeatIn>,
}

#[derive(Deserialize)]
struct WinFuncFeatIn {
    rva: u32,
    #[serde(default)]
    callees: Vec<u32>,
    #[serde(default)]
    imm32: Vec<i64>,
}

#[derive(Deserialize)]
struct WinVtableFeatIn {
    rva: u32,
    slots: Vec<u32>,
}

#[derive(Serialize)]
struct OverlayOut {
    schema: String,
    target: OverlayTarget,
    functions: Vec<OverlayFuncPatch>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    vtables: Vec<OverlayVtablePatch>,
}

#[derive(Serialize)]
struct OverlayTarget {
    module_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Serialize)]
struct OverlayFuncPatch {
    rva: u32,
    name: String,
    named: bool,
    source: String,
    confidence: String,
}

#[derive(Serialize)]
struct OverlayVtableSlot {
    index: usize,
    rva: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_unlisted: Option<bool>,
}

#[derive(Serialize)]
struct OverlayVtablePatch {
    rva: u32,
    name: String,
    source: String,
    confidence: String,
    slots_mode: String,
    slots: Vec<OverlayVtableSlot>,
}

#[derive(Serialize)]
struct MatchReportOut {
    linux_reference: String,
    windows_module_id: String,
    note: String,
    summary: BTreeMap<String, usize>,
    vtables_matched: usize,
    vtable_matches: Vec<VtableMatchRecord>,
    matches: Vec<MatchRecord>,
}

#[derive(Clone, Serialize)]
struct MatchRecord {
    win_rva: u32,
    win_rva_hex: String,
    linux_addr_hex: String,
    name: String,
    full_sig: String,
    linux_mangled: String,
    method: String,
    evidence: String,
}

#[derive(Clone, Serialize)]
struct VtableMatchRecord {
    win_rva: u32,
    win_rva_hex: String,
    linux_vtbl_name: String,
    slot_delta: isize,
    win_slots: usize,
    linux_slots: usize,
    agreeing_slots: usize,
}

// ---------------------------------------------------------------------------
// Feature Structures
// ---------------------------------------------------------------------------

struct LinuxFunc {
    size: u64,
    mangled: String,
    clean_name: String,
    full_sig: String,
    strings: HashSet<String>,
    imm32: HashSet<u32>,
    callees: Vec<u64>,
    callers: Vec<u64>,
}

struct LinuxVtable {
    id: usize,
    class_name: String, // e.g. "GameCore::City::Instance::vftable"
    slots: Vec<u64>,    // target Linux function addresses (0 for pure/unknown)
}

struct WinFunc {
    size: u32,
    name: String,
    is_verified: bool,
    strings: HashSet<String>,
    imm32: HashSet<u32>,
    file_lines: Vec<(String, u32, bool)>, // (basename.cpp, line, from_release_bridge)
    callees: Vec<u32>,
    callers: Vec<u32>,
}

fn is_distinctive_imm32(u: u32) -> bool {
    if u < 0x10000 || u > 0xFFFF_0000 {
        return false;
    }
    if (u & (u - 1)) == 0 {
        return false;
    }
    if ((u.wrapping_add(1)) & u) == 0 {
        return false;
    }
    if matches!(
        u,
        0x3F80_0000
            | 0xBF80_0000
            | 0x4000_0000
            | 0x7F80_0000
            | 0x8000_0000
            | 0x7FFF_FFFF
            | 0xDEAD_BEEF
            | 0xCCCC_CCCC
    ) {
        return false;
    }
    let pop = u.count_ones();
    (6..=26).contains(&pop)
}

fn is_runtime_or_boilerplate(name: &str, mangled: &str) -> bool {
    mangled.starts_with("__clang")
        || mangled.starts_with("__cxa")
        || mangled.starts_with("_Unwind")
        || mangled.starts_with("__gxx")
        || mangled.starts_with("_GLOBAL__sub_I")
        || name.starts_with("__clang")
        || name.starts_with("__cxa")
        || name.starts_with("operator new")
        || name.starts_with("operator delete")
}

fn is_dtor_or_pure(name: &str, mangled: &str) -> bool {
    mangled.contains("__cxa_pure_virtual")
        || name.contains('~')
        || mangled.ends_with("D0Ev")
        || mangled.ends_with("D1Ev")
        || mangled.ends_with("D2Ev")
}

fn demangle_itanium(raw: &str) -> (String, String) {
    if !raw.starts_with("_Z") {
        return (raw.to_string(), raw.to_string());
    }
    if let Ok(sym) = CppSymbol::new(raw) {
        let full = sym
            .demangle(&DemangleOptions::new())
            .unwrap_or_else(|_| raw.to_string());
        let clean = sym
            .demangle(&DemangleOptions::new().no_params().no_return_type())
            .unwrap_or_else(|_| full.clone());
        let clean = clean.trim().to_string();
        if !clean.is_empty() {
            return (clean, full);
        }
    }
    (raw.to_string(), raw.to_string())
}

fn demangle_ztv_class(raw_ztv: &str) -> String {
    if let Ok(sym) = CppSymbol::new(raw_ztv) {
        if let Ok(full) = sym.demangle(&DemangleOptions::new()) {
            // cpp_demangle formats _ZTV<T> as "vtable for <T>"
            if let Some(cls) = full.strip_prefix("vtable for ") {
                return format!("{}::vftable", cls.trim());
            }
            return full;
        }
    }
    raw_ztv.to_string()
}

struct SectionSlice<'a> {
    addr: u64,
    end: u64,
    data: &'a [u8],
    is_exec: bool,
    is_rodata: bool,
}

fn find_sec<'a>(secs: &'a [SectionSlice<'a>], addr: u64) -> Option<&'a SectionSlice<'a>> {
    let idx = secs.partition_point(|s| s.addr <= addr);
    if idx == 0 {
        return None;
    }
    let s = &secs[idx - 1];
    if addr < s.end {
        Some(s)
    } else {
        None
    }
}

fn read_u64_sec(secs: &[SectionSlice<'_>], addr: u64) -> Option<u64> {
    let s = find_sec(secs, addr)?;
    let off = (addr - s.addr) as usize;
    if off + 8 > s.data.len() {
        return None;
    }
    let b = &s.data[off..off + 8];
    Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

fn try_read_ro_string(secs: &[SectionSlice<'_>], addr: u64) -> Option<String> {
    let s = find_sec(secs, addr)?;
    if !s.is_rodata {
        return None;
    }
    let off = (addr - s.addr) as usize;
    let avail = s.data.len().saturating_sub(off).min(512);
    if avail < 4 {
        return None;
    }
    let slice = &s.data[off..off + avail];
    let nul = slice.iter().position(|&b| b == 0)?;
    if nul < 3 {
        return None;
    }
    let raw = &slice[..nul];
    for &b in raw {
        if !((0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r') {
            return None;
        }
    }
    std::str::from_utf8(raw).ok().map(|v| v.to_string())
}

fn extract_linux_elf(
    elf_bytes: &[u8],
) -> Result<(BTreeMap<u64, LinuxFunc>, Vec<LinuxVtable>), Box<dyn std::error::Error>> {
    let file = object::File::parse(elf_bytes)?;
    let mut secs: Vec<SectionSlice<'_>> = Vec::new();
    for sec in file.sections() {
        let addr = sec.address();
        let size = sec.size();
        if addr == 0 || size == 0 {
            continue;
        }
        let Ok(data) = sec.data() else { continue };
        if data.is_empty() {
            continue;
        }
        let flags = match sec.flags() {
            SectionFlags::Elf { sh_flags } => sh_flags,
            _ => 0,
        };
        const SHF_WRITE: u64 = 0x1;
        const SHF_ALLOC: u64 = 0x2;
        const SHF_EXECINSTR: u64 = 0x4;
        if (flags & SHF_ALLOC) == 0 {
            continue;
        }
        let is_exec = (flags & SHF_EXECINSTR) != 0;
        let is_rodata = !is_exec && (flags & SHF_WRITE) == 0;
        secs.push(SectionSlice {
            addr,
            end: addr.saturating_add(data.len() as u64),
            data,
            is_exec,
            is_rodata,
        });
    }
    secs.sort_by_key(|s| s.addr);

    // Build dynamic relocation map (addr -> resolved target address) so PIE .so _ZTV* slots resolve accurately!
    let mut dyn_sym_by_idx: HashMap<object::SymbolIndex, (String, u64)> = HashMap::new();
    for sym in file.dynamic_symbols() {
        let name = sym.name().unwrap_or("").to_string();
        let addr = if sym.is_undefined() { 0 } else { sym.address() };
        dyn_sym_by_idx.insert(sym.index(), (name, addr));
    }

    let mut reloc_targets: HashMap<u64, u64> = HashMap::new();
    let mut pure_virtual_slots: HashSet<u64> = HashSet::new();
    if let Some(dyn_relocs) = file.dynamic_relocations() {
        for (offset, reloc) in dyn_relocs {
            match reloc.target() {
                RelocationTarget::Absolute => {
                    // R_X86_64_RELATIVE: addend IS the target virtual address in a 0-based PIE .so.
                    let tgt = reloc.addend() as u64;
                    if tgt > 0 {
                        reloc_targets.insert(offset, tgt);
                    }
                }
                RelocationTarget::Symbol(sym_idx) => {
                    if let Some((name, addr)) = dyn_sym_by_idx.get(&sym_idx) {
                        if name == "__cxa_pure_virtual" {
                            pure_virtual_slots.insert(offset);
                        } else if *addr > 0 {
                            let tgt = (*addr as i64 + reloc.addend()) as u64;
                            reloc_targets.insert(offset, tgt);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Collect defined functions & _ZTV vtable symbols from .symtab + .dynsym.
    let mut funcs: BTreeMap<u64, LinuxFunc> = BTreeMap::new();
    let mut ztv_syms: BTreeMap<u64, (u64, String)> = BTreeMap::new();

    for sym in file.symbols().chain(file.dynamic_symbols()) {
        if sym.is_undefined() {
            continue;
        }
        let addr = sym.address();
        let size = sym.size();
        if addr == 0 || size == 0 {
            continue;
        }
        let Ok(raw_name) = sym.name() else { continue };
        if raw_name.is_empty() {
            continue;
        }

        if raw_name.starts_with("_ZTV") && size >= 24 {
            ztv_syms.entry(addr).or_insert_with(|| (size, raw_name.to_string()));
            continue;
        }

        if sym.kind() != SymbolKind::Text {
            continue;
        }
        let replace = match funcs.get(&addr) {
            None => true,
            Some(existing) => !existing.mangled.starts_with("_Z") && raw_name.starts_with("_Z"),
        };
        if !replace {
            continue;
        }
        let (clean_name, full_sig) = demangle_itanium(raw_name);
        funcs.insert(
            addr,
            LinuxFunc {
                size,
                mangled: raw_name.to_string(),
                clean_name,
                full_sig,
                strings: HashSet::new(),
                imm32: HashSet::new(),
                callees: Vec::new(),
                callers: Vec::new(),
            },
        );
    }

    let known_addrs: HashSet<u64> = funcs.keys().copied().collect();

    // Build .plt / .plt.got -> target function address map so PIC shared-library calls resolve!
    let mut plt_to_func: HashMap<u64, u64> = HashMap::new();
    for plt_sec_name in &[".plt", ".plt.got"] {
        if let Some(sec) = file.section_by_name(plt_sec_name) {
            let base = sec.address();
            if let Ok(data) = sec.data() {
                if data.len() >= 6 {
                    let mut pos = 0usize;
                    while pos + 6 <= data.len() {
                        if data[pos] == 0xFF && data[pos + 1] == 0x25 {
                            let disp = i32::from_le_bytes([
                                data[pos + 2],
                                data[pos + 3],
                                data[pos + 4],
                                data[pos + 5],
                            ]);
                            let insn_addr = base + pos as u64;
                            let got_addr = (insn_addr as i64 + 6 + disp as i64) as u64;
                            if let Some(&target_fn) = reloc_targets.get(&got_addr) {
                                if known_addrs.contains(&target_fn) {
                                    plt_to_func.insert(insn_addr, target_fn);
                                }
                            }
                            pos += 6;
                            continue;
                        }
                        pos += 1;
                    }
                }
            }
        }
    }
    eprintln!("  Resolved {} .plt/.plt.got stubs to internal Linux functions", plt_to_func.len());

    // Parse _ZTV* symbols into primary + secondary sub-vtables.
    let mut linux_vtables: Vec<LinuxVtable> = Vec::new();
    for (&vt_addr, (vt_size, raw_ztv)) in &ztv_syms {
        let base_class_vtbl = demangle_ztv_class(raw_ztv);
        let n_qwords = (*vt_size / 8) as usize;
        if n_qwords < 3 {
            continue;
        }
        // Walk qwords; Itanium sub-vtables begin with [offset_to_top (<= 0), rtti_ptr, fn0, fn1, ...].
        let mut sub_idx = 0usize;
        let mut cur_slots: Vec<u64> = Vec::new();
        let mut i = 2usize; // skip initial [offset_to_top, rtti_ptr]
        while i < n_qwords {
            let slot_addr = vt_addr + (i as u64) * 8;
            let raw_q = read_u64_sec(&secs, slot_addr).unwrap_or(0);
            let reloc_q = reloc_targets.get(&slot_addr).copied();
            let resolved = reloc_q.unwrap_or(raw_q);

            if pure_virtual_slots.contains(&slot_addr) {
                cur_slots.push(0); // pure virtual placeholder preserves exact slot index!
                i += 1;
                continue;
            }
            if known_addrs.contains(&resolved) {
                cur_slots.push(resolved);
                i += 1;
                continue;
            }

            // Not a function pointer: likely the [offset_to_top, rtti_ptr] header of a secondary sub-vtable.
            if !cur_slots.is_empty() {
                let id = linux_vtables.len();
                let name = if sub_idx == 0 {
                    base_class_vtbl.clone()
                } else {
                    format!("{}#{}", base_class_vtbl, sub_idx)
                };
                linux_vtables.push(LinuxVtable {
                    id,
                    class_name: name,
                    slots: std::mem::take(&mut cur_slots),
                });
                sub_idx += 1;
            }
            i += 1;
        }
        if !cur_slots.is_empty() {
            let id = linux_vtables.len();
            let name = if sub_idx == 0 {
                base_class_vtbl
            } else {
                format!("{}#{}", base_class_vtbl, sub_idx)
            };
            linux_vtables.push(LinuxVtable {
                id,
                class_name: name,
                slots: cur_slots,
            });
        }
    }

    // Disassemble Linux functions for strings, call graph, and imm32.
    let mut str_cache: HashMap<u64, Option<String>> = HashMap::new();
    let mut edges: Vec<(u64, u64)> = Vec::new();

    for (&addr, func) in funcs.iter_mut() {
        let Some(sec) = find_sec(&secs, addr) else { continue };
        if !sec.is_exec {
            continue;
        }
        let off = (addr - sec.addr) as usize;
        let len = (func.size as usize)
            .min(sec.data.len().saturating_sub(off))
            .min(0x40000);
        if len == 0 {
            continue;
        }
        let bytes = &sec.data[off..off + len];
        let fn_end = addr.saturating_add(len as u64);
        let mut dec = Decoder::with_ip(64, bytes, addr, DecoderOptions::NONE);
        let mut seen_callees: HashSet<u64> = HashSet::new();

        while dec.can_decode() {
            let insn = dec.decode();
            if insn.is_invalid() {
                break;
            }

            match insn.flow_control() {
                FlowControl::Call => {
                    let raw_tgt = insn.near_branch_target();
                    let tgt = plt_to_func.get(&raw_tgt).copied().unwrap_or(raw_tgt);
                    if tgt != addr && known_addrs.contains(&tgt) && seen_callees.insert(tgt) {
                        func.callees.push(tgt);
                        edges.push((addr, tgt));
                    }
                }
                FlowControl::UnconditionalBranch => {
                    let raw_tgt = insn.near_branch_target();
                    let tgt = plt_to_func.get(&raw_tgt).copied().unwrap_or(raw_tgt);
                    if (tgt < addr || tgt >= fn_end)
                        && tgt != addr
                        && known_addrs.contains(&tgt)
                        && seen_callees.insert(tgt)
                    {
                        func.callees.push(tgt);
                        edges.push((addr, tgt));
                    }
                }
                _ => {}
            }

            if insn.is_ip_rel_memory_operand()
                && matches!(insn.mnemonic(), Mnemonic::Lea | Mnemonic::Mov)
            {
                let target = insn.ip_rel_memory_address();
                // Resolve GOT function-pointer loads (e.g. Lua BasicLuaMethod passing &Class::Method)
                if insn.mnemonic() == Mnemonic::Mov {
                    if let Some(&fn_ptr) = reloc_targets.get(&target) {
                        if fn_ptr != addr
                            && known_addrs.contains(&fn_ptr)
                            && seen_callees.insert(fn_ptr)
                        {
                            func.callees.push(fn_ptr);
                            edges.push((addr, fn_ptr));
                        }
                    }
                } else if insn.mnemonic() == Mnemonic::Lea
                    && target != addr
                    && known_addrs.contains(&target)
                    && seen_callees.insert(target)
                {
                    func.callees.push(target);
                    edges.push((addr, target));
                }

                let s_opt = if let Some(cached) = str_cache.get(&target) {
                    cached.clone()
                } else {
                    let val = try_read_ro_string(&secs, target);
                    str_cache.insert(target, val.clone());
                    val
                };
                if let Some(s) = s_opt {
                    func.strings.insert(s);
                }
            }

            for op_idx in 0..insn.op_count() {
                match insn.op_kind(op_idx) {
                    OpKind::Immediate32 | OpKind::Immediate32to64 => {
                        let v = insn.immediate32();
                        if is_distinctive_imm32(v) {
                            func.imm32.insert(v);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    for (caller, callee) in edges {
        if let Some(f) = funcs.get_mut(&callee) {
            f.callers.push(caller);
        }
    }

    Ok((funcs, linux_vtables))
}

fn size_compatible(linux_sz: u64, win_sz: u32) -> bool {
    if linux_sz == 0 || win_sz == 0 {
        return true;
    }
    let a = linux_sz as f64;
    let b = win_sz as f64;
    let ratio = if a > b { a / b } else { b / a };
    ratio <= 6.0
}

fn strings_contradict(l_strs: &HashSet<String>, w_strs: &HashSet<String>) -> bool {
    if l_strs.len() >= 2 && w_strs.len() >= 2 {
        return l_strs.is_disjoint(w_strs);
    }
    false
}

struct MatchState {
    w_to_l: BTreeMap<u32, u64>,
    l_to_w: HashMap<u64, u32>,
    match_records: BTreeMap<u32, MatchRecord>,
    summary: BTreeMap<String, usize>,
}

impl MatchState {
    fn commit(
        &mut self,
        linux_funcs: &BTreeMap<u64, LinuxFunc>,
        w_rva: u32,
        l_addr: u64,
        method: &str,
        evidence: String,
    ) -> bool {
        if self.w_to_l.contains_key(&w_rva) || self.l_to_w.contains_key(&l_addr) {
            return false;
        }
        let Some(lf) = linux_funcs.get(&l_addr) else {
            return false;
        };
        self.w_to_l.insert(w_rva, l_addr);
        self.l_to_w.insert(l_addr, w_rva);
        *self.summary.entry(method.to_string()).or_insert(0) += 1;
        self.match_records.insert(
            w_rva,
            MatchRecord {
                win_rva: w_rva,
                win_rva_hex: format!("0x{:X}", w_rva),
                linux_addr_hex: format!("0x{:X}", l_addr),
                name: lf.clean_name.clone(),
                full_sig: lf.full_sig.clone(),
                linux_mangled: lf.mangled.clone(),
                method: method.to_string(),
                evidence,
            },
        );
        true
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let args = Args::parse();

    eprintln!("Loading Linux ELF reference: {} ...", args.linux_elf.display());
    let elf_bytes = fs::read(&args.linux_elf)?;

    if let Some(ref dwarf_out) = args.dump_dwarf_types {
        let td = Instant::now();
        let catalog = extract_dwarf_catalog(
            &elf_bytes,
            &args.linux_elf.display().to_string(),
            &["GameCore::", "GameEffects::", "Civ6::", "Data::", "AI::", "Rules::", "Plot::", "City::", "Unit::", "Player::"],
        )?;
        if let Some(parent) = dwarf_out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(dwarf_out, format!("{}\n", serde_json::to_string_pretty(&catalog)?))?;
        eprintln!(
            "  DWARF catalog written to {} in {:.2}s ({} structs, {} enums)",
            dwarf_out.display(),
            td.elapsed().as_secs_f64(),
            catalog.structs_count,
            catalog.enums_count
        );
    }

    let (linux_funcs, linux_vtables) = extract_linux_elf(&elf_bytes)?;
    let l_with_str = linux_funcs.values().filter(|f| !f.strings.is_empty()).count();
    let l_with_imm = linux_funcs.values().filter(|f| !f.imm32.is_empty()).count();
    eprintln!(
        "  Linux indexed in {:.2}s: {} funcs ({} strings, {} imm32), {} _ZTV sub-vtables",
        t0.elapsed().as_secs_f64(),
        linux_funcs.len(),
        l_with_str,
        l_with_imm,
        linux_vtables.len(),
    );

    // Reverse index: linux fn addr -> Vec<(linux_vtable_id, slot_index)>
    let mut l_fn_to_vtbls: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();
    for lvt in &linux_vtables {
        for (si, &fn_addr) in lvt.slots.iter().enumerate() {
            if fn_addr != 0 {
                l_fn_to_vtbls.entry(fn_addr).or_default().push((lvt.id, si));
            }
        }
    }

    let t1 = Instant::now();
    let win_db: WinSymDbIn = serde_json::from_str(&fs::read_to_string(&args.win_symdb)?)?;
    let verified_win_vtbls: HashSet<u32> = win_db
        .vtables
        .iter()
        .filter(|v| v.confidence == "verified")
        .map(|v| v.rva)
        .collect();

    let mut win_funcs: BTreeMap<u32, WinFunc> = BTreeMap::new();
    for wf in &win_db.functions {
        let mut sset = HashSet::new();
        for &idx in &wf.str_refs {
            if let Some(s) = win_db.strings.get(idx) {
                sset.insert(s.clone());
            }
        }
        win_funcs.insert(
            wf.rva,
            WinFunc {
                size: wf.size,
                name: wf.name.clone(),
                is_verified: wf.confidence == "verified",
                strings: sset,
                imm32: HashSet::new(),
                file_lines: Vec::new(),
                callees: Vec::new(),
                callers: Vec::new(),
            },
        );
    }

    let mut win_vtables: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut w_fn_to_vtbls: HashMap<u32, Vec<(u32, usize)>> = HashMap::new();

    if let Some(ref feat_path) = args.win_features {
        let feats: WinFeaturesIn = serde_json::from_str(&fs::read_to_string(feat_path)?)?;
        let mut win_edges: Vec<(u32, u32)> = Vec::new();
        for ff in feats.functions {
            if let Some(wf) = win_funcs.get_mut(&ff.rva) {
                for imm_raw in ff.imm32 {
                    if let Ok(imm) = u32::try_from(imm_raw) {
                        if is_distinctive_imm32(imm) {
                            wf.imm32.insert(imm);
                        }
                    }
                }
                for callee in ff.callees {
                    wf.callees.push(callee);
                    win_edges.push((ff.rva, callee));
                }
            }
        }
        for (caller, callee) in win_edges {
            if let Some(wf) = win_funcs.get_mut(&callee) {
                wf.callers.push(caller);
            }
        }
        for vt in feats.vtables {
            for (si, &fn_rva) in vt.slots.iter().enumerate() {
                w_fn_to_vtbls.entry(fn_rva).or_default().push((vt.rva, si));
            }
            win_vtables.insert(vt.rva, vt.slots);
        }
    }

    eprintln!(
        "  Windows loaded in {:.2}s: {} funcs, {} /GR- vtables",
        t1.elapsed().as_secs_f64(),
        win_funcs.len(),
        win_vtables.len(),
    );

    // --- Optional Same-Build Windows Release.dll <-> FinalRelease.dll Bridge ---
    let mut dwarf_by_file: HashMap<String, Vec<(u64, u32, u32)>> = HashMap::new();
    if let (Some(ref fin_path), Some(ref rel_path)) = (&args.win_final_dll, &args.win_release_dll) {
        let tb = Instant::now();
        let fin_bytes = fs::read(fin_path)?;
        let rel_bytes = fs::read(rel_path)?;
        let fin_pe = index_windows_pe(&fin_bytes)?;
        let rel_pe = index_windows_pe(&rel_bytes)?;
        let (fin_to_rel, br_stats) = match_release_to_final(&rel_pe, &fin_pe);
        let release_bridge_matched = fin_to_rel.len();

        let mut fl_from_fin = 0usize;
        let mut fl_from_rel = 0usize;
        for (&f_rva, f_feat) in &fin_pe.funcs {
            if let Some(wf) = win_funcs.get_mut(&f_rva) {
                for (fc, ln) in &f_feat.file_lines {
                    wf.file_lines.push((fc.clone(), *ln, false));
                    fl_from_fin += 1;
                }
            }
        }
        for (&f_rva, &r_rva) in &fin_to_rel {
            if let (Some(wf), Some(rf)) = (win_funcs.get_mut(&f_rva), rel_pe.funcs.get(&r_rva)) {
                for (fc, ln) in &rf.file_lines {
                    wf.file_lines.push((fc.clone(), *ln, true));
                    fl_from_rel += 1;
                }
            }
        }

        // Build Linux DWARF .debug_line index for (file.cpp, line) -> Linux function lookup.
        let mut linux_ranges: Vec<(u64, u64)> = linux_funcs
            .iter()
            .map(|(&addr, f)| (addr, addr.saturating_add(f.size)))
            .collect();
        linux_ranges.sort_unstable_by_key(|r| r.0);
        dwarf_by_file = extract_dwarf_file_lines(&elf_bytes, &linux_ranges)?;

        eprintln!(
            "  Release<->FinalRelease bridge in {:.2}s: matched={} {:?} | file:line sites (fin={}, rel={}) | DWARF files={}",
            tb.elapsed().as_secs_f64(),
            release_bridge_matched,
            br_stats,
            fl_from_fin,
            fl_from_rel,
            dwarf_by_file.len(),
        );
    }

    let mut st = MatchState {
        w_to_l: BTreeMap::new(),
        l_to_w: HashMap::new(),
        match_records: BTreeMap::new(),
        summary: BTreeMap::new(),
    };

    // --- Stage 0: Optional Verified Seed Overlay (exact-name 1-to-1 anchoring, e.g. Windows Lua C-closures) ---
    if let Some(ref seed_path) = args.seed_overlay {
        let seed_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(seed_path)?)?;
        let mut l_by_name: HashMap<&str, Vec<u64>> = HashMap::new();
        for (&addr, lf) in &linux_funcs {
            l_by_name.entry(lf.clean_name.as_str()).or_default().push(addr);
        }
        let mut seeded = 0usize;
        if let Some(arr) = seed_val.get("functions").and_then(|v| v.as_array()) {
            for item in arr {
                let (Some(rva), Some(name)) = (
                    item.get("rva").and_then(|v| v.as_u64()).and_then(|v| u32::try_from(v).ok()),
                    item.get("name").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                if !win_funcs.contains_key(&rva) {
                    continue;
                }
                if let Some(l_list) = l_by_name.get(name) {
                    if l_list.len() == 1 {
                        if st.commit(
                            &linux_funcs,
                            rva,
                            l_list[0],
                            "seed_exact_name",
                            format!("seed={}", name),
                        ) {
                            seeded += 1;
                        }
                    }
                }
            }
        }
        eprintln!("  Seeded {} exact-name anchors from {}", seeded, seed_path.display());
    }

    // --- Stage 1: Unique String 1-to-1 Anchor ---
    {
        let mut l_str_map: HashMap<&str, Vec<u64>> = HashMap::new();
        for (&addr, lf) in &linux_funcs {
            for s in &lf.strings {
                if s.len() >= 5 {
                    l_str_map.entry(s.as_str()).or_default().push(addr);
                }
            }
        }
        let mut w_str_map: HashMap<&str, Vec<u32>> = HashMap::new();
        for (&rva, wf) in &win_funcs {
            for s in &wf.strings {
                if s.len() >= 5 {
                    w_str_map.entry(s.as_str()).or_default().push(rva);
                }
            }
        }
        let mut candidates: Vec<(u32, u64, String)> = Vec::new();
        let mut w_votes: HashMap<u32, HashSet<u64>> = HashMap::new();
        let mut l_votes: HashMap<u64, HashSet<u32>> = HashMap::new();
        for (s, w_list) in &w_str_map {
            if w_list.len() != 1 {
                continue;
            }
            let Some(l_list) = l_str_map.get(s) else { continue };
            if l_list.len() != 1 {
                continue;
            }
            w_votes.entry(w_list[0]).or_default().insert(l_list[0]);
            l_votes.entry(l_list[0]).or_default().insert(w_list[0]);
            candidates.push((w_list[0], l_list[0], (*s).to_string()));
        }
        candidates.sort_by_key(|c| (c.0, c.1));
        for (w_rva, l_addr, anchor) in candidates {
            if w_votes.get(&w_rva).is_some_and(|v| v.len() == 1)
                && l_votes.get(&l_addr).is_some_and(|v| v.len() == 1)
            {
                st.commit(&linux_funcs, w_rva, l_addr, "unique_string", format!("str={:?}", anchor));
            }
        }
    }

    // --- Stage 2: Exact Multi-String Set Fingerprint ---
    {
        let mut l_sets: HashMap<Vec<String>, Vec<u64>> = HashMap::new();
        for (&addr, lf) in &linux_funcs {
            if st.l_to_w.contains_key(&addr) || lf.strings.len() < 2 {
                continue;
            }
            if !lf.strings.iter().any(|s| s.len() >= 6) {
                continue;
            }
            let mut key: Vec<String> = lf.strings.iter().cloned().collect();
            key.sort();
            l_sets.entry(key).or_default().push(addr);
        }
        let mut w_sets: HashMap<Vec<String>, Vec<u32>> = HashMap::new();
        for (&rva, wf) in &win_funcs {
            if st.w_to_l.contains_key(&rva) || wf.strings.len() < 2 {
                continue;
            }
            if !wf.strings.iter().any(|s| s.len() >= 6) {
                continue;
            }
            let mut key: Vec<String> = wf.strings.iter().cloned().collect();
            key.sort();
            w_sets.entry(key).or_default().push(rva);
        }
        let mut cands: Vec<(u32, u64, usize)> = Vec::new();
        for (k, w_list) in &w_sets {
            if w_list.len() == 1 {
                if let Some(l_list) = l_sets.get(k) {
                    if l_list.len() == 1 {
                        cands.push((w_list[0], l_list[0], k.len()));
                    }
                }
            }
        }
        cands.sort_by_key(|c| (c.0, c.1));
        for (w_rva, l_addr, n) in cands {
            st.commit(&linux_funcs, w_rva, l_addr, "string_set_exact", format!("strings_count={}", n));
        }
    }

    // --- Stage 3: Unique Distinctive imm32 (MakeHash CRC-32) Anchor ---
    {
        let mut l_imm_map: HashMap<u32, Vec<u64>> = HashMap::new();
        for (&addr, lf) in &linux_funcs {
            if st.l_to_w.contains_key(&addr) {
                continue;
            }
            for &imm in &lf.imm32 {
                l_imm_map.entry(imm).or_default().push(addr);
            }
        }
        let mut w_imm_map: HashMap<u32, Vec<u32>> = HashMap::new();
        for (&rva, wf) in &win_funcs {
            if st.w_to_l.contains_key(&rva) {
                continue;
            }
            for &imm in &wf.imm32 {
                w_imm_map.entry(imm).or_default().push(rva);
            }
        }
        let mut w_votes: HashMap<u32, HashSet<u64>> = HashMap::new();
        let mut l_votes: HashMap<u64, HashSet<u32>> = HashMap::new();
        let mut cands: Vec<(u32, u64, u32)> = Vec::new();
        for (&imm, w_list) in &w_imm_map {
            if w_list.len() != 1 {
                continue;
            }
            let Some(l_list) = l_imm_map.get(&imm) else { continue };
            if l_list.len() != 1 {
                continue;
            }
            let (w_rva, l_addr) = (w_list[0], l_list[0]);
            let (wf, lf) = (&win_funcs[&w_rva], &linux_funcs[&l_addr]);
            if !size_compatible(lf.size, wf.size) || strings_contradict(&lf.strings, &wf.strings) {
                continue;
            }
            w_votes.entry(w_rva).or_default().insert(l_addr);
            l_votes.entry(l_addr).or_default().insert(w_rva);
            cands.push((w_rva, l_addr, imm));
        }
        cands.sort_by_key(|c| (c.0, c.1));
        for (w_rva, l_addr, imm) in cands {
            if w_votes.get(&w_rva).is_some_and(|v| v.len() == 1)
                && l_votes.get(&l_addr).is_some_and(|v| v.len() == 1)
            {
                st.commit(&linux_funcs, w_rva, l_addr, "unique_imm32", format!("imm32=0x{:08X}", imm));
            }
        }
    }

    // --- Stage 3.5: DWARF (file.cpp, line_number) Anchor via Release.dll & FinalRelease.dll asserts ---
    if !dwarf_by_file.is_empty() {
        let mut w_votes: HashMap<u32, HashMap<u64, (usize, bool, String)>> = HashMap::new();
        let mut l_votes: HashMap<u64, HashSet<u32>> = HashMap::new();

        for (&w_rva, wf) in &win_funcs {
            if st.w_to_l.contains_key(&w_rva) || wf.file_lines.is_empty() {
                continue;
            }
            for (fname, wline, from_rel) in &wf.file_lines {
                let Some(lin_entries) = dwarf_by_file.get(fname) else {
                    continue;
                };
                // Prefer exact containment [min_line..=max_line]; fallback to unique hit within +/- 15 lines.
                let mut exact_hits: Vec<u64> = Vec::new();
                let mut near_hits: Vec<(u32, u64)> = Vec::new();
                for &(l_addr, min_l, max_l) in lin_entries {
                    if st.l_to_w.contains_key(&l_addr) {
                        continue;
                    }
                    let Some(lf) = linux_funcs.get(&l_addr) else { continue };
                    if is_runtime_or_boilerplate(&lf.clean_name, &lf.mangled) {
                        continue;
                    }
                    if !size_compatible(lf.size, wf.size) || strings_contradict(&lf.strings, &wf.strings) {
                        continue;
                    }
                    if *wline >= min_l && *wline <= max_l {
                        exact_hits.push(l_addr);
                    } else {
                        let dist = if *wline < min_l { min_l - *wline } else { *wline - max_l };
                        if dist <= 15 {
                            near_hits.push((dist, l_addr));
                        }
                    }
                }
                let chosen = if exact_hits.len() == 1 {
                    Some((exact_hits[0], format!("{}:{} (exact)", fname, wline)))
                } else if exact_hits.is_empty() && near_hits.len() == 1 {
                    Some((near_hits[0].1, format!("{}:{} (near+/-{})", fname, wline, near_hits[0].0)))
                } else {
                    None
                };
                if let Some((l_addr, ev)) = chosen {
                    w_votes
                        .entry(w_rva)
                        .or_default()
                        .entry(l_addr)
                        .and_modify(|e| {
                            e.0 += 1;
                            e.1 = e.1 || *from_rel;
                        })
                        .or_insert((1, *from_rel, ev));
                    l_votes.entry(l_addr).or_default().insert(w_rva);
                }
            }
        }

        let mut fl_cands: Vec<(u32, u64, bool, String)> = Vec::new();
        for (w_rva, lmap) in &w_votes {
            if lmap.len() == 1 {
                let (&l_addr, &(_, from_rel, ref ev)) = lmap.iter().next().unwrap();
                if l_votes.get(&l_addr).is_some_and(|ws| ws.len() == 1) {
                    fl_cands.push((*w_rva, l_addr, from_rel, ev.clone()));
                }
            }
        }
        fl_cands.sort_by_key(|x| x.0);
        for (w_rva, l_addr, from_rel, ev) in fl_cands {
            let meth = if from_rel {
                "release_dwarf_fileline"
            } else {
                "final_dwarf_fileline"
            };
            st.commit(&linux_funcs, w_rva, l_addr, meth, ev);
        }
    }

    // --- Stage 4 & 5 Alternating Loop: _ZTV Vtable Alignment + Sibling Slot Porting + Call-Graph Propagation ---
    let mut matched_vtbls_w: BTreeMap<u32, VtableMatchRecord> = BTreeMap::new();
    let mut matched_vtbls_l: HashSet<usize> = HashSet::new();

    for round in 0..args.max_rounds {
        let mut added_fns = 0usize;
        let mut added_vtbls = 0usize;

        // 4A. Align Windows /GR- vtables to Linux _ZTV* sub-vtables via matched virtual methods.
        if !win_vtables.is_empty() && !linux_vtables.is_empty() {
            // Vote (w_vt_rva, l_vt_id, delta = li - wi)
            let mut vt_votes: HashMap<(u32, usize, isize), usize> = HashMap::new();
            for (&w_fn, &l_fn) in &st.w_to_l {
                let (Some(w_hits), Some(l_hits)) = (w_fn_to_vtbls.get(&w_fn), l_fn_to_vtbls.get(&l_fn)) else {
                    continue;
                };
                // Skip overly generic base-class methods appearing in > 20 vtables for alignment voting.
                if w_hits.len() > 20 || l_hits.len() > 20 {
                    continue;
                }
                for &(w_vt, wi) in w_hits {
                    if matched_vtbls_w.contains_key(&w_vt) {
                        continue;
                    }
                    for &(l_vt_id, li) in l_hits {
                        if matched_vtbls_l.contains(&l_vt_id) {
                            continue;
                        }
                        let delta = li as isize - wi as isize;
                        if (-2..=3).contains(&delta) {
                            *vt_votes.entry((w_vt, l_vt_id, delta)).or_insert(0) += 1;
                        }
                    }
                }
            }

            // Pick strict mutual best (w_vt, l_vt_id, delta)
            let mut best_w: HashMap<u32, (usize, usize, isize, bool)> = HashMap::new();
            let mut best_l: HashMap<usize, (usize, u32, isize, bool)> = HashMap::new();
            for (&(w_vt, l_vt_id, delta), &votes) in &vt_votes {
                let w_len = win_vtables[&w_vt].len();
                let l_len = linux_vtables[l_vt_id].slots.len();
                let ok = votes >= 2 || (votes == 1 && w_len.abs_diff(l_len) <= 2 && w_len >= 2);
                if !ok {
                    continue;
                }
                best_w
                    .entry(w_vt)
                    .and_modify(|e| {
                        if votes > e.0 {
                            *e = (votes, l_vt_id, delta, false);
                        } else if votes == e.0 {
                            e.3 = true;
                        }
                    })
                    .or_insert((votes, l_vt_id, delta, false));
                best_l
                    .entry(l_vt_id)
                    .and_modify(|e| {
                        if votes > e.0 {
                            *e = (votes, w_vt, delta, false);
                        } else if votes == e.0 {
                            e.3 = true;
                        }
                    })
                    .or_insert((votes, w_vt, delta, false));
            }

            let mut new_vt_matches: Vec<(u32, usize, isize, usize)> = Vec::new();
            for (&w_vt, &(votes, l_vt_id, delta, w_tied)) in &best_w {
                if w_tied {
                    continue;
                }
                if let Some(&(_, back_w, back_delta, l_tied)) = best_l.get(&l_vt_id) {
                    if !l_tied && back_w == w_vt && back_delta == delta {
                        new_vt_matches.push((w_vt, l_vt_id, delta, votes));
                    }
                }
            }
            new_vt_matches.sort_by_key(|x| x.0);

            for (w_vt, l_vt_id, delta, votes) in new_vt_matches {
                let lvt = &linux_vtables[l_vt_id];
                let w_slots = &win_vtables[&w_vt];
                matched_vtbls_l.insert(l_vt_id);
                matched_vtbls_w.insert(
                    w_vt,
                    VtableMatchRecord {
                        win_rva: w_vt,
                        win_rva_hex: format!("0x{:X}", w_vt),
                        linux_vtbl_name: lvt.class_name.clone(),
                        slot_delta: delta,
                        win_slots: w_slots.len(),
                        linux_slots: lvt.slots.len(),
                        agreeing_slots: votes,
                    },
                );
                added_vtbls += 1;

                // Port sibling virtual slots at exact aligned offset `li = wi + delta`.
                for (wi, &w_fn) in w_slots.iter().enumerate() {
                    let li_signed = wi as isize + delta;
                    if li_signed < 0 || (li_signed as usize) >= lvt.slots.len() {
                        continue;
                    }
                    let l_fn = lvt.slots[li_signed as usize];
                    if l_fn == 0 || !win_funcs.contains_key(&w_fn) {
                        continue;
                    }
                    let Some(lf) = linux_funcs.get(&l_fn) else { continue };
                    if is_runtime_or_boilerplate(&lf.clean_name, &lf.mangled)
                        || is_dtor_or_pure(&lf.clean_name, &lf.mangled)
                    {
                        continue;
                    }
                    let wf = &win_funcs[&w_fn];
                    if !size_compatible(lf.size, wf.size)
                        || strings_contradict(&lf.strings, &wf.strings)
                    {
                        continue;
                    }
                    if st.commit(
                        &linux_funcs,
                        w_fn,
                        l_fn,
                        "vtable_sibling",
                        format!("vtbl={} slot[w={}->l={}]", lvt.class_name, wi, li_signed),
                    ) {
                        added_fns += 1;
                    }
                }
            }
        }

        // 4B. Call-graph multi-neighbor consensus (with hub fan-in <= 64 & runtime-stub filtering!).
        let mut pair_votes: HashMap<(u32, u64), usize> = HashMap::new();
        for (&w_p, &l_p) in &st.w_to_l {
            let wp = &win_funcs[&w_p];
            let lp = &linux_funcs[&l_p];

            let w_uc: Vec<u32> = wp
                .callees
                .iter()
                .copied()
                .filter(|c| !st.w_to_l.contains_key(c) && win_funcs.get(c).is_some_and(|f| f.callers.len() <= 64))
                .collect();
            let l_uc: Vec<u64> = lp
                .callees
                .iter()
                .copied()
                .filter(|c| {
                    !st.l_to_w.contains_key(c)
                        && linux_funcs
                            .get(c)
                            .is_some_and(|f| f.callers.len() <= 64 && !is_runtime_or_boilerplate(&f.clean_name, &f.mangled))
                })
                .collect();
            if !w_uc.is_empty() && !l_uc.is_empty() && w_uc.len() <= 6 && l_uc.len() <= 6 {
                for &wc in &w_uc {
                    for &lc in &l_uc {
                        *pair_votes.entry((wc, lc)).or_insert(0) += 1;
                    }
                }
            }

            let w_up: Vec<u32> = wp
                .callers
                .iter()
                .copied()
                .filter(|c| !st.w_to_l.contains_key(c) && win_funcs.get(c).is_some_and(|f| f.callees.len() <= 64))
                .collect();
            let l_up: Vec<u64> = lp
                .callers
                .iter()
                .copied()
                .filter(|c| {
                    !st.l_to_w.contains_key(c)
                        && linux_funcs
                            .get(c)
                            .is_some_and(|f| f.callees.len() <= 64 && !is_runtime_or_boilerplate(&f.clean_name, &f.mangled))
                })
                .collect();
            if !w_up.is_empty() && !l_up.is_empty() && w_up.len() <= 6 && l_up.len() <= 6 {
                for &wc in &w_up {
                    for &lc in &l_up {
                        *pair_votes.entry((wc, lc)).or_insert(0) += 1;
                    }
                }
            }
        }

        let mut best_for_w: HashMap<u32, (usize, u64, bool)> = HashMap::new();
        let mut best_for_l: HashMap<u64, (usize, u32, bool)> = HashMap::new();
        for (&(wc, lc), &votes) in &pair_votes {
            if votes < 2 {
                continue;
            }
            let wf = &win_funcs[&wc];
            let lf = &linux_funcs[&lc];
            if !size_compatible(lf.size, wf.size) || strings_contradict(&lf.strings, &wf.strings) {
                continue;
            }
            best_for_w
                .entry(wc)
                .and_modify(|e| {
                    if votes > e.0 {
                        *e = (votes, lc, false);
                    } else if votes == e.0 {
                        e.2 = true;
                    }
                })
                .or_insert((votes, lc, false));
            best_for_l
                .entry(lc)
                .and_modify(|e| {
                    if votes > e.0 {
                        *e = (votes, wc, false);
                    } else if votes == e.0 {
                        e.2 = true;
                    }
                })
                .or_insert((votes, wc, false));
        }

        let mut multi_cands: Vec<(u32, u64, usize)> = Vec::new();
        for (&wc, &(votes, lc, w_tied)) in &best_for_w {
            if w_tied {
                continue;
            }
            if let Some(&(_, back_w, l_tied)) = best_for_l.get(&lc) {
                if !l_tied && back_w == wc {
                    multi_cands.push((wc, lc, votes));
                }
            }
        }
        multi_cands.sort_by_key(|c| (c.0, c.1));
        for (wc, lc, votes) in multi_cands {
            if st.commit(
                &linux_funcs,
                wc,
                lc,
                "callgraph_multi_neighbor",
                format!("round={},agreeing_neighbors={}", round + 1, votes),
            ) {
                added_fns += 1;
            }
        }

        // 4C. Non-boilerplate 1-to-1 callee/caller propagation (filters out HavokScript/Lua helper hubs with fan-in > 25!).
        let is_win_boilerplate = |rva: u32| -> bool {
            let Some(f) = win_funcs.get(&rva) else { return true };
            f.callers.len() > 25
                || f.name.contains("HAVOKSCRIPT")
                || f.name.starts_with("hks")
                || f.name.starts_with("lua_")
        };
        let is_lin_boilerplate = |addr: u64| -> bool {
            let Some(f) = linux_funcs.get(&addr) else { return true };
            f.callers.len() > 25
                || is_runtime_or_boilerplate(&f.clean_name, &f.mangled)
                || f.clean_name.contains("LuaSupport::")
                || f.clean_name.starts_with("hks")
                || f.clean_name.starts_with("lua_")
        };

        let mut w_1to1: HashMap<u32, BTreeSet<u64>> = HashMap::new();
        let mut l_1to1: HashMap<u64, BTreeSet<u32>> = HashMap::new();
        let mut evidence_1to1: HashMap<(u32, u64), (&'static str, String)> = HashMap::new();

        for (&w_p, &l_p) in &st.w_to_l {
            let wp = &win_funcs[&w_p];
            let lp = &linux_funcs[&l_p];

            let wu_c: Vec<u32> = wp
                .callees
                .iter()
                .copied()
                .filter(|&c| !st.w_to_l.contains_key(&c) && !is_win_boilerplate(c))
                .collect();
            let lu_c: Vec<u64> = lp
                .callees
                .iter()
                .copied()
                .filter(|&c| !st.l_to_w.contains_key(&c) && !is_lin_boilerplate(c))
                .collect();

            // Special high-precision case: Lua wrapper `...::lMethodName` calling a single non-boilerplate Windows
            // target and a Linux callee whose method name matches `MethodName`!
            if wu_c.len() == 1 && !lu_c.is_empty() {
                if let Some((_, short_name)) = lp.clean_name.rsplit_once("::") {
                    if let Some(stem) = short_name.strip_prefix('l').filter(|s| s.len() >= 4 && s.as_bytes()[0].is_ascii_uppercase()) {
                        let suffix = format!("::{}", stem);
                        let stem_hits: Vec<u64> = lu_c
                            .iter()
                            .copied()
                            .filter(|&lc| linux_funcs.get(&lc).is_some_and(|f| f.clean_name.ends_with(&suffix)))
                            .collect();
                        if stem_hits.len() == 1 {
                            let (wc, lc) = (wu_c[0], stem_hits[0]);
                            let (wf, lf) = (&win_funcs[&wc], &linux_funcs[&lc]);
                            if size_compatible(lf.size, wf.size) && !strings_contradict(&lf.strings, &wf.strings) {
                                w_1to1.entry(wc).or_default().insert(lc);
                                l_1to1.entry(lc).or_default().insert(wc);
                                evidence_1to1.insert(
                                    (wc, lc),
                                    ("lua_wrapper_target", format!("round={},wrapper={}->{}", round + 1, lp.clean_name, stem)),
                                );
                                continue;
                            }
                        }
                    }
                }
            }

            if wu_c.len() == 1 && lu_c.len() == 1 {
                let (wc, lc) = (wu_c[0], lu_c[0]);
                let (wf, lf) = (&win_funcs[&wc], &linux_funcs[&lc]);
                if size_compatible(lf.size, wf.size) && !strings_contradict(&lf.strings, &wf.strings)
                {
                    w_1to1.entry(wc).or_default().insert(lc);
                    l_1to1.entry(lc).or_default().insert(wc);
                    evidence_1to1
                        .entry((wc, lc))
                        .or_insert_with(|| ("callgraph_unique_1to1", format!("round={},unique_callee_of=0x{:X}", round + 1, w_p)));
                }
            }

            let wu_p: Vec<u32> = wp
                .callers
                .iter()
                .copied()
                .filter(|&c| !st.w_to_l.contains_key(&c) && !is_win_boilerplate(c))
                .collect();
            let lu_p: Vec<u64> = lp
                .callers
                .iter()
                .copied()
                .filter(|&c| !st.l_to_w.contains_key(&c) && !is_lin_boilerplate(c))
                .collect();
            if wu_p.len() == 1 && lu_p.len() == 1 && wp.callers.len().abs_diff(lp.callers.len()) <= 2 {
                let (wc, lc) = (wu_p[0], lu_p[0]);
                let (wf, lf) = (&win_funcs[&wc], &linux_funcs[&lc]);
                if size_compatible(lf.size, wf.size) && !strings_contradict(&lf.strings, &wf.strings)
                {
                    w_1to1.entry(wc).or_default().insert(lc);
                    l_1to1.entry(lc).or_default().insert(wc);
                    evidence_1to1
                        .entry((wc, lc))
                        .or_insert_with(|| ("callgraph_unique_1to1", format!("round={},unique_caller_of=0x{:X}", round + 1, w_p)));
                }
            }
        }

        let mut single_cands: Vec<(u32, u64)> = Vec::new();
        for (&wc, lset) in &w_1to1 {
            if lset.len() == 1 {
                let lc = *lset.iter().next().unwrap();
                if l_1to1.get(&lc).is_some_and(|wset| wset.len() == 1) {
                    single_cands.push((wc, lc));
                }
            }
        }
        single_cands.sort_unstable();
        for (wc, lc) in single_cands {
            let (meth, ev) = evidence_1to1
                .remove(&(wc, lc))
                .unwrap_or(("callgraph_unique_1to1", String::new()));
            if st.commit(&linux_funcs, wc, lc, meth, ev) {
                added_fns += 1;
            }
        }

        eprintln!(
            "  Round {}: +{} vtables (total={}), +{} funcs (total={})",
            round + 1,
            added_vtbls,
            matched_vtbls_w.len(),
            added_fns,
            st.w_to_l.len()
        );
        if added_fns == 0 && added_vtbls == 0 {
            break;
        }
    }

    // Build civ6-symdb-overlay/1.0 (NEVER overwrite verified Windows entries!).
    let mut overlay_funcs: Vec<OverlayFuncPatch> = Vec::new();
    let mut skipped_verified = 0usize;
    let mut emitted_fn_rvas: HashSet<u32> = HashSet::new();
    for (&w_rva, rec) in &st.match_records {
        if win_funcs.get(&w_rva).is_some_and(|wf| wf.is_verified) {
            skipped_verified += 1;
            continue;
        }
        emitted_fn_rvas.insert(w_rva);
        overlay_funcs.push(OverlayFuncPatch {
            rva: w_rva,
            name: rec.name.clone(),
            named: true,
            source: "bindiff".to_string(),
            confidence: "inferred".to_string(),
        });
    }

    // Also include all Windows /GR- vtables from win_features (named if matched to Linux _ZTV*, else auto vftable_<HEX>)
    // and ensure any virtual-only leaf functions in their slots are present in functions[]!
    let mut overlay_vtables: Vec<OverlayVtablePatch> = Vec::new();
    let mut leaf_slot_rvas: BTreeSet<u32> = BTreeSet::new();
    for (&vt_rva, w_slots) in &win_vtables {
        if verified_win_vtbls.contains(&vt_rva) {
            continue;
        }
        let (vt_name, vt_src, vt_conf) = if let Some(vrec) = matched_vtbls_w.get(&vt_rva) {
            (vrec.linux_vtbl_name.clone(), "bindiff".to_string(), "inferred".to_string())
        } else {
            (format!("vftable_{:X}", vt_rva), "ghidra".to_string(), "auto".to_string())
        };
        let slots = w_slots
            .iter()
            .enumerate()
            .map(|(i, &fn_rva)| {
                if !win_funcs.contains_key(&fn_rva) && !emitted_fn_rvas.contains(&fn_rva) {
                    leaf_slot_rvas.insert(fn_rva);
                }
                OverlayVtableSlot {
                    index: i,
                    rva: fn_rva,
                    allow_unlisted: None,
                }
            })
            .collect();
        overlay_vtables.push(OverlayVtablePatch {
            rva: vt_rva,
            name: vt_name,
            source: vt_src,
            confidence: vt_conf,
            slots_mode: "replace".to_string(),
            slots,
        });
    }
    for leaf_rva in leaf_slot_rvas {
        overlay_funcs.push(OverlayFuncPatch {
            rva: leaf_rva,
            name: format!("sub_{:X}", leaf_rva),
            named: false,
            source: "ghidra".to_string(),
            confidence: "auto".to_string(),
        });
    }
    overlay_funcs.sort_by_key(|f| f.rva);

    let overlay = OverlayOut {
        schema: "civ6-symdb-overlay/1.0".to_string(),
        target: OverlayTarget {
            module_id: win_db.binary.module_id.clone(),
            sha256: win_db.binary.sha256.clone(),
        },
        functions: overlay_funcs,
        vtables: overlay_vtables,
    };

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.output, format!("{}\n", serde_json::to_string_pretty(&overlay)?))?;

    if let Some(ref rep_path) = args.report {
        if let Some(parent) = rep_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let report = MatchReportOut {
            linux_reference: args.linux_elf.display().to_string(),
            windows_module_id: win_db.binary.module_id.clone(),
            note: "Reference-only matches from older Linux build (Clang/libc++). All entries are confidence=inferred and must be verified on Windows before relying on ABI/layout.".to_string(),
            summary: st.summary.clone(),
            vtables_matched: matched_vtbls_w.len(),
            vtable_matches: matched_vtbls_w.into_values().collect(),
            matches: st.match_records.into_values().collect(),
        };
        fs::write(rep_path, format!("{}\n", serde_json::to_string_pretty(&report)?))?;
    }

    println!(
        "symdb-refmatch: wrote {} in {:.2}s | funcs={} (emitted={}, skipped_verified={}) | vtables={} | breakdown={:?}",
        args.output.display(),
        t0.elapsed().as_secs_f64(),
        st.w_to_l.len(),
        overlay.functions.len(),
        skipped_verified,
        overlay.vtables.len(),
        st.summary,
    );

    Ok(())
}
