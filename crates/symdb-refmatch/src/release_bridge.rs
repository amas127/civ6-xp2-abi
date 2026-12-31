use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
use pelite::pe64::imports::Import;
use pelite::pe64::{Pe, PeFile};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};

#[derive(Debug, Clone)]
pub struct PeSection {
    pub rva: u32,
    pub end: u32,
    pub is_exec: bool,
    pub is_ro: bool,
}

#[derive(Debug, Clone)]
pub struct PeFuncFeature {
    pub size: u32,
    pub code_hash: u64,
    pub insn_count: u32,
    pub strings: HashSet<String>,
    pub imm32: HashSet<u32>,
    /// Assert/log `(file_basename_lower, line_number)` sites extracted from `FAssertMsg` / `.cpp` refs.
    pub file_lines: Vec<(String, u32)>,
    pub assert_exprs: Vec<String>,
    pub callees: Vec<u32>,
    pub callers: Vec<u32>,
}

pub struct PeIndex {
    pub funcs: BTreeMap<u32, PeFuncFeature>,
    pub lua_by_name: HashMap<String, u32>, // Lua debug_name (within caller) or global unique
    pub vtables: BTreeMap<u32, Vec<u32>>,  // /GR- vtables (rva -> slot fn RVAs)
}

fn find_pe_sec(secs: &[PeSection], rva: u32) -> Option<&PeSection> {
    let idx = secs.partition_point(|s| s.rva <= rva);
    if idx == 0 {
        return None;
    }
    let s = &secs[idx - 1];
    if rva < s.end { Some(s) } else { None }
}

fn read_ro_str(pe: PeFile<'_>, secs: &[PeSection], rva: u32) -> Option<String> {
    let s = find_pe_sec(secs, rva)?;
    if !s.is_ro {
        return None;
    }
    let avail = ((s.end - rva) as usize).min(256);
    if avail < 4 {
        return None;
    }
    let slice = pe.derva_slice::<u8>(rva, avail).ok()?;
    let nul = slice.iter().position(|&b| b == 0)?;
    if nul < 3 {
        return None;
    }
    let raw = &slice[..nul];
    if raw
        .iter()
        .all(|&b| (0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r')
    {
        std::str::from_utf8(raw).ok().map(|v| v.to_string())
    } else {
        None
    }
}

fn is_distinctive_imm32(u: u32) -> bool {
    if u < 0x10000 || u > 0xFFFF_0000 {
        return false;
    }
    if (u & (u - 1)) == 0 || ((u.wrapping_add(1)) & u) == 0 {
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
    (6..=26).contains(&u.count_ones())
}

fn extract_cpp_basename(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.ends_with(".cpp") || trimmed.ends_with(".inl") || trimmed.ends_with(".h") {
        let base = trimmed.rsplit(['\\', '/']).next()?;
        if base.ends_with(".cpp") || base.ends_with(".inl") {
            return Some(base.to_ascii_lowercase());
        }
    }
    None
}

/// Fast PE32+ indexer for Release.dll / FinalRelease.dll:
/// - Extracts all .pdata functions + direct-call leaf functions
/// - Computes normalized MSVC opcode+struct-offset fingerprint (`code_hash`)
/// - Extracts strings, imm32, call graph, and exact `(file.cpp, line_number)` assert sites!
pub fn index_windows_pe(pe_bytes: &[u8]) -> Result<PeIndex, Box<dyn std::error::Error>> {
    let pe = PeFile::from_bytes(pe_bytes)?;
    let opt = pe.optional_header();
    let image_base = opt.ImageBase;
    let size_of_image = opt.SizeOfImage;

    let mut secs: Vec<PeSection> = Vec::new();
    for sh in pe.section_headers() {
        let rva = sh.VirtualAddress;
        let vsize = if sh.VirtualSize > 0 { sh.VirtualSize } else { sh.SizeOfRawData };
        if vsize == 0 || rva >= size_of_image {
            continue;
        }
        let ch = sh.Characteristics;
        let is_exec = (ch & 0x2000_0000) != 0;
        let is_read = (ch & 0x4000_0000) != 0;
        secs.push(PeSection {
            rva,
            end: rva.saturating_add(vsize.min(size_of_image - rva)),
            is_exec,
            is_ro: is_read && !is_exec,
        });
    }
    secs.sort_by_key(|s| s.rva);

    let mut funcs: BTreeMap<u32, PeFuncFeature> = BTreeMap::new();
    let mut pdata_ranges: Vec<(u32, u32)> = Vec::new();

    if let Ok(exc) = pe.exception() {
        for f in exc.functions() {
            let rf = f.image();
            if rf.BeginAddress == 0 || rf.EndAddress <= rf.BeginAddress || rf.BeginAddress >= size_of_image {
                continue;
            }
            if !find_pe_sec(&secs, rf.BeginAddress).is_some_and(|s| s.is_exec) {
                continue;
            }
            let is_chained = f
                .unwind_info()
                .ok()
                .is_some_and(|ui| (ui.flags() & 0x04) != 0);
            pdata_ranges.push((rf.BeginAddress, rf.EndAddress));
            if is_chained {
                continue;
            }
            funcs.entry(rf.BeginAddress).or_insert_with(|| PeFuncFeature {
                size: rf.EndAddress - rf.BeginAddress,
                code_hash: 0,
                insn_count: 0,
                strings: HashSet::new(),
                imm32: HashSet::new(),
                file_lines: Vec::new(),
                assert_exprs: Vec::new(),
                callees: Vec::new(),
                callers: Vec::new(),
            });
        }
    }
    pdata_ranges.sort_unstable_by_key(|r| r.0);

    let is_interior = |rva: u32| -> bool {
        let idx = pdata_ranges.partition_point(|r| r.0 < rva);
        if idx == 0 {
            return false;
        }
        let (b, e) = pdata_ranges[idx - 1];
        b < rva && rva < e
    };

    // Locate hks_pushnamedcclosure thunks for exact Lua binding matching across Release <-> FinalRelease.
    let mut hks_iat: HashSet<u32> = HashSet::new();
    if let Ok(imports) = pe.imports() {
        for desc in imports {
            let ft = desc.image().FirstThunk;
            if let Ok(int_iter) = desc.int() {
                for (i, imp_res) in int_iter.enumerate() {
                    if let Ok(Import::ByName { name, .. }) = imp_res {
                        if name.to_str().is_ok_and(|s| s.contains("hks_pushnamedcclosure")) {
                            hks_iat.insert(ft + (i as u32) * 8);
                        }
                    }
                }
            }
        }
    }
    let mut hks_thunks: HashSet<u32> = HashSet::new();
    for s in secs.iter().filter(|s| s.is_exec) {
        if let Ok(bytes) = pe.derva_slice::<u8>(s.rva, (s.end - s.rva) as usize) {
            if bytes.len() >= 6 {
                for pos in 0..=bytes.len() - 6 {
                    if bytes[pos] == 0xFF && bytes[pos + 1] == 0x25 {
                        let disp = i32::from_le_bytes([
                            bytes[pos + 2],
                            bytes[pos + 3],
                            bytes[pos + 4],
                            bytes[pos + 5],
                        ]);
                        let insn_rva = s.rva + pos as u32;
                        let tgt = (insn_rva as i64 + 6 + disp as i64) as u32;
                        if hks_iat.contains(&tgt) {
                            hks_thunks.insert(insn_rva);
                        }
                    }
                }
            }
        }
    }

    // Pass 1: Quick harvest of direct-call leaf functions not in .pdata.
    let mut leaf_cands: Vec<u32> = Vec::new();
    for (&fn_rva, f) in &funcs {
        let len = (f.size as usize).min(0x40000);
        let Ok(bytes) = pe.derva_slice::<u8>(fn_rva, len) else { continue };
        let mut dec = Decoder::with_ip(64, bytes, image_base + fn_rva as u64, DecoderOptions::NONE);
        while dec.can_decode() {
            let insn = dec.decode();
            if insn.is_invalid() {
                break;
            }
            if insn.flow_control() == FlowControl::Call {
                if let Some(tgt) = insn
                    .near_branch_target()
                    .checked_sub(image_base)
                    .and_then(|v| u32::try_from(v).ok())
                {
                    if !funcs.contains_key(&tgt)
                        && find_pe_sec(&secs, tgt).is_some_and(|s| s.is_exec)
                        && !is_interior(tgt)
                    {
                        leaf_cands.push(tgt);
                    }
                }
            }
        }
    }
    leaf_cands.sort_unstable();
    leaf_cands.dedup();
    for rva in leaf_cands {
        let Some(sec) = find_pe_sec(&secs, rva) else { continue };
        let next_p = {
            let idx = pdata_ranges.partition_point(|r| r.0 <= rva);
            pdata_ranges.get(idx).map(|r| r.0).unwrap_or(sec.end)
        };
        let max_len = (next_p.min(sec.end).saturating_sub(rva) as usize).min(256);
        let Ok(bytes) = pe.derva_slice::<u8>(rva, max_len) else { continue };
        let start_ip = image_base + rva as u64;
        let mut dec = Decoder::with_ip(64, bytes, start_ip, DecoderOptions::NONE);
        let mut sz = 0u32;
        while dec.can_decode() {
            let insn = dec.decode();
            if insn.is_invalid() || (sz > 0 && insn.mnemonic() == Mnemonic::Int3) {
                break;
            }
            sz = (insn.next_ip() - start_ip) as u32;
            if matches!(
                insn.flow_control(),
                FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
            ) {
                break;
            }
        }
        if sz > 0 {
            funcs.insert(
                rva,
                PeFuncFeature {
                    size: sz,
                    code_hash: 0,
                    insn_count: 0,
                    strings: HashSet::new(),
                    imm32: HashSet::new(),
                    file_lines: Vec::new(),
                    assert_exprs: Vec::new(),
                    callees: Vec::new(),
                    callers: Vec::new(),
                },
            );
        }
    }

    // Pass 2: Extract features, normalized MSVC opcode fingerprint, assert (file.cpp, line), Lua pairs, and /GR- vtable cands.
    let known_rvas: HashSet<u32> = funcs.keys().copied().collect();
    let mut str_cache: HashMap<u32, Option<String>> = HashMap::new();
    let mut edges: Vec<(u32, u32)> = Vec::new();
    let mut lua_counts: HashMap<String, Vec<u32>> = HashMap::new();
    let mut all_ro_xrefs: HashSet<u32> = HashSet::new();
    let mut vtbl_cands: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();

    for (&fn_rva, f) in funcs.iter_mut() {
        let len = (f.size as usize).min(0x40000);
        if len == 0 {
            continue;
        }
        let Ok(bytes) = pe.derva_slice::<u8>(fn_rva, len) else { continue };
        let fn_end = fn_rva.saturating_add(f.size);
        let mut dec = Decoder::with_ip(64, bytes, image_base + fn_rva as u64, DecoderOptions::NONE);
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        let mut insn_count = 0u32;
        let mut seen_callees: HashSet<u32> = HashSet::new();

        // Track recent register loads for assert (file.cpp in r8/rcx/rdx + line in r9d/edx/r8d) and Lua closures.
        let mut last_cpp_file: Option<String> = None;
        let mut last_line_imm: Option<u32> = None;
        let mut last_rdx_fn: Option<u32> = None;
        let mut last_r9_str: Option<u32> = None;

        while dec.can_decode() {
            let insn = dec.decode();
            if insn.is_invalid() {
                break;
            }
            insn_count += 1;

            // Normalized MSVC opcode fingerprint: mnemonic + op kinds + registers + non-RIP displacements + non-RIP imms.
            (insn.mnemonic() as u16).hash(&mut hasher);
            for oi in 0..insn.op_count() {
                let kind = insn.op_kind(oi);
                (kind as u8).hash(&mut hasher);
                match kind {
                    OpKind::Register => (insn.op_register(oi) as u16).hash(&mut hasher),
                    OpKind::Memory if !insn.is_ip_rel_memory_operand() => {
                        (insn.memory_base() as u16).hash(&mut hasher);
                        (insn.memory_index() as u16).hash(&mut hasher);
                        insn.memory_index_scale().hash(&mut hasher);
                        insn.memory_displacement64().hash(&mut hasher);
                    }
                    OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => {
                        insn.immediate8().hash(&mut hasher);
                    }
                    OpKind::Immediate16 => insn.immediate16().hash(&mut hasher),
                    OpKind::Immediate32 | OpKind::Immediate32to64 => {
                        let v = insn.immediate32();
                        v.hash(&mut hasher);
                        if is_distinctive_imm32(v) {
                            f.imm32.insert(v);
                        }
                    }
                    _ => {}
                }
            }

            // Detect small line-number loads into r9d / r8d / edx (`mov r9d, 1234` or `lea r9d, [reg+54]`).
            if insn.mnemonic() == Mnemonic::Mov
                && insn.op0_kind() == OpKind::Register
                && matches!(
                    insn.op0_register(),
                    Register::R9D | Register::R9 | Register::R8D | Register::EDX
                )
                && matches!(
                    insn.op1_kind(),
                    OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate8to32
                )
            {
                let v = insn.immediate32();
                if (1..=30000).contains(&v) {
                    last_line_imm = Some(v);
                }
            }

            // RIP-relative string / function-pointer loads
            if insn.is_ip_rel_memory_operand() && matches!(insn.mnemonic(), Mnemonic::Lea | Mnemonic::Mov) {
                if let Some(target_rva) = insn
                    .ip_rel_memory_address()
                    .checked_sub(image_base)
                    .and_then(|v| u32::try_from(v).ok())
                {
                    if find_pe_sec(&secs, target_rva).is_some_and(|s| s.is_ro) {
                        all_ro_xrefs.insert(target_rva);
                        if insn.mnemonic() == Mnemonic::Lea && (target_rva & 7) == 0 {
                            vtbl_cands.insert(target_rva);
                        }
                    }
                    if insn.mnemonic() == Mnemonic::Lea && insn.op0_kind() == OpKind::Register {
                        match insn.op0_register() {
                            Register::RDX if find_pe_sec(&secs, target_rva).is_some_and(|s| s.is_exec) => {
                                last_rdx_fn = Some(target_rva);
                            }
                            Register::R9 if find_pe_sec(&secs, target_rva).is_some_and(|s| s.is_ro) => {
                                last_r9_str = Some(target_rva);
                            }
                            _ => {}
                        }
                    }
                    let s_opt = if let Some(cached) = str_cache.get(&target_rva) {
                        cached.clone()
                    } else {
                        let val = read_ro_str(pe, &secs, target_rva);
                        str_cache.insert(target_rva, val.clone());
                        val
                    };
                    if let Some(s) = s_opt {
                        if let Some(cpp_base) = extract_cpp_basename(&s) {
                            last_cpp_file = Some(cpp_base);
                        } else if s.starts_with("!\"") {
                            f.assert_exprs.push(s.clone());
                        }
                        f.strings.insert(s);
                    }
                }
            }

            // Direct calls & tail jumps
            match insn.flow_control() {
                FlowControl::Call => {
                    if let Some(tgt) = insn
                        .near_branch_target()
                        .checked_sub(image_base)
                        .and_then(|v| u32::try_from(v).ok())
                    {
                        if hks_thunks.contains(&tgt) {
                            if let (Some(cl_rva), Some(str_rva)) = (last_rdx_fn, last_r9_str) {
                                if let Some(Some(nm)) = str_cache.get(&str_rva) {
                                    lua_counts.entry(nm.clone()).or_default().push(cl_rva);
                                }
                            }
                        }
                        if tgt != fn_rva && known_rvas.contains(&tgt) && seen_callees.insert(tgt) {
                            f.callees.push(tgt);
                            edges.push((fn_rva, tgt));
                        }
                    }
                    // Commit any pending (file.cpp, line_number) assert/log call!
                    if let (Some(file_cpp), Some(line)) = (last_cpp_file.take(), last_line_imm.take()) {
                        f.file_lines.push((file_cpp, line));
                    }
                    last_rdx_fn = None;
                    last_r9_str = None;
                }
                FlowControl::IndirectCall => {
                    if insn.is_ip_rel_memory_operand() {
                        if let Some(tgt) = insn
                            .ip_rel_memory_address()
                            .checked_sub(image_base)
                            .and_then(|v| u32::try_from(v).ok())
                        {
                            if hks_iat.contains(&tgt) {
                                if let (Some(cl_rva), Some(str_rva)) = (last_rdx_fn, last_r9_str) {
                                    if let Some(Some(nm)) = str_cache.get(&str_rva) {
                                        lua_counts.entry(nm.clone()).or_default().push(cl_rva);
                                    }
                                }
                            }
                        }
                    }
                    last_rdx_fn = None;
                    last_r9_str = None;
                }
                FlowControl::UnconditionalBranch => {
                    if let Some(tgt) = insn
                        .near_branch_target()
                        .checked_sub(image_base)
                        .and_then(|v| u32::try_from(v).ok())
                    {
                        if (tgt < fn_rva || tgt >= fn_end)
                            && tgt != fn_rva
                            && known_rvas.contains(&tgt)
                            && seen_callees.insert(tgt)
                        {
                            f.callees.push(tgt);
                            edges.push((fn_rva, tgt));
                        }
                    }
                }
                _ => {}
            }
        }

        f.code_hash = hasher.finish();
        f.insn_count = insn_count;
    }

    for (caller, callee) in edges {
        if let Some(f) = funcs.get_mut(&callee) {
            f.callers.push(caller);
        }
    }

    let mut lua_by_name: HashMap<String, u32> = HashMap::new();
    for (nm, mut list) in lua_counts {
        list.sort_unstable();
        list.dedup();
        if list.len() == 1 {
            lua_by_name.insert(nm, list[0]);
        }
    }

    // Pass 3: Extract /GR- vtables bounded by .rdata xrefs and executable targets.
    let mut vtables: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for cand_rva in vtbl_cands {
        let Some(sec) = find_pe_sec(&secs, cand_rva) else { continue };
        if !sec.is_ro { continue; }
        let mut slots = Vec::new();
        for i in 0..512usize {
            let slot_rva = cand_rva + (i as u32) * 8;
            if slot_rva + 8 > sec.end { break; }
            if i > 0 && all_ro_xrefs.contains(&slot_rva) { break; }
            let Ok(b) = pe.derva_slice::<u8>(slot_rva, 8) else { break };
            let va = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            let Some(tgt) = va.checked_sub(image_base).and_then(|v| u32::try_from(v).ok()) else { break };
            if !find_pe_sec(&secs, tgt).is_some_and(|s| s.is_exec) { break; }
            if i == 0 && !known_rvas.contains(&tgt) { break; }
            slots.push(tgt);
        }
        if !slots.is_empty() {
            vtables.insert(cand_rva, slots);
        }
    }

    Ok(PeIndex { funcs, lua_by_name, vtables })
}

/// Match `GameCore_XP2_Release.dll` <-> `GameCore_XP2_FinalRelease.dll` (same Windows 1.0.12.74 build!)
/// Returns bijection `final_rva -> release_rva`.
pub fn match_release_to_final(
    rel: &PeIndex,
    fin: &PeIndex,
) -> (BTreeMap<u32, u32>, BTreeMap<String, usize>) {
    struct BridgeState {
        fin_to_rel: BTreeMap<u32, u32>,
        rel_to_fin: HashMap<u32, u32>,
        stats: BTreeMap<String, usize>,
    }
    impl BridgeState {
        fn commit(&mut self, f_rva: u32, r_rva: u32, method: &str) -> bool {
            if self.fin_to_rel.contains_key(&f_rva) || self.rel_to_fin.contains_key(&r_rva) {
                return false;
            }
            self.fin_to_rel.insert(f_rva, r_rva);
            self.rel_to_fin.insert(r_rva, f_rva);
            *self.stats.entry(method.to_string()).or_insert(0) += 1;
            true
        }
    }
    let mut bs = BridgeState {
        fin_to_rel: BTreeMap::new(),
        rel_to_fin: HashMap::new(),
        stats: BTreeMap::new(),
    };

    // 1. Exact normalized MSVC opcode+struct-offset fingerprint (for functions >= 8 instructions).
    {
        let mut r_hash: HashMap<(u64, u32), Vec<u32>> = HashMap::new();
        for (&rva, f) in &rel.funcs {
            if f.insn_count >= 8 {
                r_hash.entry((f.code_hash, f.insn_count)).or_default().push(rva);
            }
        }
        let mut f_hash: HashMap<(u64, u32), Vec<u32>> = HashMap::new();
        for (&rva, f) in &fin.funcs {
            if f.insn_count >= 8 {
                f_hash.entry((f.code_hash, f.insn_count)).or_default().push(rva);
            }
        }
        let mut cands: Vec<(u32, u32)> = Vec::new();
        for (k, flist) in &f_hash {
            if flist.len() == 1 {
                if let Some(rlist) = r_hash.get(k) {
                    if rlist.len() == 1 {
                        cands.push((flist[0], rlist[0]));
                    }
                }
            }
        }
        cands.sort_unstable();
        for (fr, rr) in cands {
            bs.commit(fr, rr, "msvc_exact_opcode");
        }
    }

    // 2. Unique Lua closure debug_name match.
    {
        let mut cands: Vec<(u32, u32)> = Vec::new();
        for (nm, &fr) in &fin.lua_by_name {
            if let Some(&rr) = rel.lua_by_name.get(nm) {
                if fin.funcs.contains_key(&fr) && rel.funcs.contains_key(&rr) {
                    cands.push((fr, rr));
                }
            }
        }
        cands.sort_unstable();
        for (fr, rr) in cands {
            bs.commit(fr, rr, "msvc_unique_lua");
        }
    }

    // 3. Unique string (len >= 5) match between Release and FinalRelease.
    {
        let mut r_str: HashMap<&str, Vec<u32>> = HashMap::new();
        for (&rva, f) in &rel.funcs {
            if bs.rel_to_fin.contains_key(&rva) { continue; }
            for s in &f.strings {
                if s.len() >= 5 {
                    r_str.entry(s.as_str()).or_default().push(rva);
                }
            }
        }
        let mut f_str: HashMap<&str, Vec<u32>> = HashMap::new();
        for (&rva, f) in &fin.funcs {
            if bs.fin_to_rel.contains_key(&rva) { continue; }
            for s in &f.strings {
                if s.len() >= 5 {
                    f_str.entry(s.as_str()).or_default().push(rva);
                }
            }
        }
        let mut cands: Vec<(u32, u32)> = Vec::new();
        for (s, flist) in &f_str {
            if flist.len() == 1 {
                if let Some(rlist) = r_str.get(s) {
                    if rlist.len() == 1 {
                        cands.push((flist[0], rlist[0]));
                    }
                }
            }
        }
        cands.sort_unstable();
        for (fr, rr) in cands {
            bs.commit(fr, rr, "msvc_unique_string");
        }
    }

    // 4. Unique imm32 match between Release and FinalRelease.
    {
        let mut r_imm: HashMap<u32, Vec<u32>> = HashMap::new();
        for (&rva, f) in &rel.funcs {
            if bs.rel_to_fin.contains_key(&rva) { continue; }
            for &imm in &f.imm32 {
                r_imm.entry(imm).or_default().push(rva);
            }
        }
        let mut f_imm: HashMap<u32, Vec<u32>> = HashMap::new();
        for (&rva, f) in &fin.funcs {
            if bs.fin_to_rel.contains_key(&rva) { continue; }
            for &imm in &f.imm32 {
                f_imm.entry(imm).or_default().push(rva);
            }
        }
        let mut cands: Vec<(u32, u32)> = Vec::new();
        for (&imm, flist) in &f_imm {
            if flist.len() == 1 {
                if let Some(rlist) = r_imm.get(&imm) {
                    if rlist.len() == 1 {
                        cands.push((flist[0], rlist[0]));
                    }
                }
            }
        }
        cands.sort_unstable();
        for (fr, rr) in cands {
            bs.commit(fr, rr, "msvc_unique_imm32");
        }
    }

    // 5. Same-build MSVC vtable (delta == 0!) + call-graph propagation (8 rounds).
    let mut f_fn_to_vt: HashMap<u32, Vec<(u32, usize)>> = HashMap::new();
    for (&vt_rva, slots) in &fin.vtables {
        for (i, &fn_rva) in slots.iter().enumerate() {
            f_fn_to_vt.entry(fn_rva).or_default().push((vt_rva, i));
        }
    }
    let mut r_fn_to_vt: HashMap<u32, Vec<(u32, usize)>> = HashMap::new();
    for (&vt_rva, slots) in &rel.vtables {
        for (i, &fn_rva) in slots.iter().enumerate() {
            r_fn_to_vt.entry(fn_rva).or_default().push((vt_rva, i));
        }
    }
    let mut matched_f_vt: HashSet<u32> = HashSet::new();
    let mut matched_r_vt: HashSet<u32> = HashSet::new();

    for _ in 0..8 {
        let mut added = 0usize;

        // 5a. Exact delta == 0 MSVC vtable alignment + sibling slot transfer!
        let mut vt_votes: HashMap<(u32, u32), usize> = HashMap::new();
        for (&f_fn, &r_fn) in &bs.fin_to_rel {
            let (Some(f_hits), Some(r_hits)) = (f_fn_to_vt.get(&f_fn), r_fn_to_vt.get(&r_fn)) else { continue };
            if f_hits.len() > 20 || r_hits.len() > 20 { continue; }
            for &(f_vt, fi) in f_hits {
                if matched_f_vt.contains(&f_vt) { continue; }
                for &(r_vt, ri) in r_hits {
                    if fi == ri && !matched_r_vt.contains(&r_vt) {
                        if fin.vtables[&f_vt].len() == rel.vtables[&r_vt].len() {
                            *vt_votes.entry((f_vt, r_vt)).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        let mut best_fvt: HashMap<u32, (usize, u32, bool)> = HashMap::new();
        let mut best_rvt: HashMap<u32, (usize, u32, bool)> = HashMap::new();
        for (&(f_vt, r_vt), &votes) in &vt_votes {
            let ok = votes >= 2 || (votes == 1 && fin.vtables[&f_vt].len() >= 2);
            if !ok { continue; }
            best_fvt.entry(f_vt).and_modify(|e| {
                if votes > e.0 { *e = (votes, r_vt, false); } else if votes == e.0 { e.2 = true; }
            }).or_insert((votes, r_vt, false));
            best_rvt.entry(r_vt).and_modify(|e| {
                if votes > e.0 { *e = (votes, f_vt, false); } else if votes == e.0 { e.2 = true; }
            }).or_insert((votes, f_vt, false));
        }
        let mut vt_pairs: Vec<(u32, u32)> = Vec::new();
        for (&f_vt, &(_, r_vt, ft)) in &best_fvt {
            if !ft {
                if let Some(&(_, bf, rt)) = best_rvt.get(&r_vt) {
                    if !rt && bf == f_vt {
                        vt_pairs.push((f_vt, r_vt));
                    }
                }
            }
        }
        vt_pairs.sort_unstable();
        for (f_vt, r_vt) in vt_pairs {
            matched_f_vt.insert(f_vt);
            matched_r_vt.insert(r_vt);
            for (&f_fn, &r_fn) in fin.vtables[&f_vt].iter().zip(rel.vtables[&r_vt].iter()) {
                if fin.funcs.contains_key(&f_fn) && rel.funcs.contains_key(&r_fn) {
                    if bs.commit(f_fn, r_fn, "msvc_vtable_slot") {
                        added += 1;
                    }
                }
            }
        }

        // 5b. Same-build call-graph propagation
        let mut pair_votes: HashMap<(u32, u32), usize> = HashMap::new();
        for (&fp, &rp) in &bs.fin_to_rel {
            let (Some(wf), Some(rf)) = (fin.funcs.get(&fp), rel.funcs.get(&rp)) else { continue };

            let fu_c: Vec<u32> = wf.callees.iter().copied().filter(|c| !bs.fin_to_rel.contains_key(c)).collect();
            let ru_c: Vec<u32> = rf.callees.iter().copied().filter(|c| !bs.rel_to_fin.contains_key(c)).collect();
            if fu_c.len() == 1 && ru_c.len() == 1 {
                *pair_votes.entry((fu_c[0], ru_c[0])).or_insert(0) += 2;
            } else if !fu_c.is_empty() && !ru_c.is_empty() && fu_c.len() <= 5 && ru_c.len() <= 5 {
                for &fc in &fu_c {
                    for &rc in &ru_c {
                        *pair_votes.entry((fc, rc)).or_insert(0) += 1;
                    }
                }
            }

            let fu_p: Vec<u32> = wf.callers.iter().copied().filter(|c| !bs.fin_to_rel.contains_key(c)).collect();
            let ru_p: Vec<u32> = rf.callers.iter().copied().filter(|c| !bs.rel_to_fin.contains_key(c)).collect();
            if fu_p.len() == 1 && ru_p.len() == 1 {
                *pair_votes.entry((fu_p[0], ru_p[0])).or_insert(0) += 2;
            }
        }

        let mut best_f: HashMap<u32, (usize, u32, bool)> = HashMap::new();
        let mut best_r: HashMap<u32, (usize, u32, bool)> = HashMap::new();
        for (&(fc, rc), &votes) in &pair_votes {
            if votes < 2 {
                continue;
            }
            best_f
                .entry(fc)
                .and_modify(|e| {
                    if votes > e.0 { *e = (votes, rc, false); } else if votes == e.0 { e.2 = true; }
                })
                .or_insert((votes, rc, false));
            best_r
                .entry(rc)
                .and_modify(|e| {
                    if votes > e.0 { *e = (votes, fc, false); } else if votes == e.0 { e.2 = true; }
                })
                .or_insert((votes, fc, false));
        }

        let mut cands: Vec<(u32, u32)> = Vec::new();
        for (&fc, &(_, rc, ft)) in &best_f {
            if !ft {
                if let Some(&(_, bf, rt)) = best_r.get(&rc) {
                    if !rt && bf == fc {
                        cands.push((fc, rc));
                    }
                }
            }
        }
        cands.sort_unstable();
        for (fc, rc) in cands {
            if bs.commit(fc, rc, "msvc_callgraph") {
                added += 1;
            }
        }
        if added == 0 {
            break;
        }
    }

    (bs.fin_to_rel, bs.stats)
}
