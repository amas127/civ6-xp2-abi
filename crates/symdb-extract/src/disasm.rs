use crate::model::{
    find_section, ExternalRef, FunctionEntry, HookInfo, SectionInfo, VtableEntry,
};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use pelite::pe64::{Pe, PeFile};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookMode {
    None,
    Named,
    All,
}

pub struct DisasmStats {
    pub thunks_classified: usize,
    pub adjustors_classified: usize,
    pub import_thunks_classified: usize,
    pub rtti_slot_leaves_added: usize,
    pub hook_profiles_computed: usize,
}

fn classify_thunk_or_adjustor(
    bytes: &[u8],
    fn_rva: u32,
    image_base: u64,
    sections: &[SectionInfo],
    iat_map: &HashMap<u32, ExternalRef>,
) -> Option<(String, Option<u32>, Option<i64>, Option<ExternalRef>)> {
    let mut dec = Decoder::with_ip(64, bytes, image_base + fn_rva as u64, DecoderOptions::NONE);
    let mut insns = [Instruction::default(); 3];
    let mut count = 0usize;
    while dec.can_decode() && count < 3 {
        let i = dec.decode();
        if i.is_invalid() {
            break;
        }
        insns[count] = i;
        count += 1;
        if matches!(
            i.flow_control(),
            FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Return
                | FlowControl::Interrupt
        ) {
            break;
        }
    }
    if count == 0 {
        return None;
    }

    // Pattern 1: single `jmp [rip + disp]` targeting IAT -> import_thunk
    let i0 = insns[0];
    if count == 1 && i0.mnemonic() == Mnemonic::Jmp && i0.is_ip_rel_memory_operand() {
        if let Some(target) = i0
            .ip_rel_memory_address()
            .checked_sub(image_base)
            .and_then(|v| u32::try_from(v).ok())
        {
            if let Some(ext) = iat_map.get(&target) {
                return Some((
                    "import_thunk".to_string(),
                    Some(target),
                    None,
                    Some(ext.clone()),
                ));
            }
        }
    }

    // Pattern 2: single `jmp rel32` targeting exec section -> thunk
    if count == 1
        && i0.mnemonic() == Mnemonic::Jmp
        && i0.flow_control() == FlowControl::UnconditionalBranch
    {
        if let Some(target) = i0
            .near_branch_target()
            .checked_sub(image_base)
            .and_then(|v| u32::try_from(v).ok())
        {
            if find_section(sections, target).is_some_and(|s| s.is_exec()) {
                return Some(("thunk".to_string(), Some(target), None, None));
            }
        }
    }

    // Pattern 3: `sub/add rcx, imm; jmp rel32` -> MSVC multiple-inheritance adjustor thunk
    if count == 2
        && (i0.mnemonic() == Mnemonic::Sub || i0.mnemonic() == Mnemonic::Add)
        && i0.op0_kind() == OpKind::Register
        && i0.op0_register() == Register::RCX
        && matches!(
            i0.op1_kind(),
            OpKind::Immediate8to64
                | OpKind::Immediate32to64
                | OpKind::Immediate8
                | OpKind::Immediate32
        )
        && insns[1].mnemonic() == Mnemonic::Jmp
        && insns[1].flow_control() == FlowControl::UnconditionalBranch
    {
        let imm = i0.immediate64() as i64;
        let adj = if i0.mnemonic() == Mnemonic::Sub { -imm } else { imm };
        let target = insns[1]
            .near_branch_target()
            .checked_sub(image_base)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&t| find_section(sections, t).is_some_and(|s| s.is_exec()));
        return Some(("adjustor".to_string(), target, Some(adj), None));
    }

    None
}

fn analyze_hook_safety(bytes: &[u8], fn_rva: u32, image_base: u64) -> HookInfo {
    const MIN_DETOUR: u32 = 14;
    let start_ip = image_base + fn_rva as u64;
    let mut dec = Decoder::with_ip(64, bytes, start_ip, DecoderOptions::NONE);

    let mut reloc_bytes: u32 = 0;
    let mut rip_rel_offsets: Vec<u32> = Vec::new();
    let mut branch_in_prolog = false;
    let mut prolog_terminated_early = false;
    let mut prolog_done = false;

    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_invalid() {
            if !prolog_done {
                prolog_terminated_early = true;
            }
            break;
        }
        let off = (insn.ip() - start_ip) as u32;
        let end_off = off + insn.len() as u32;

        if !prolog_done {
            if insn.is_ip_rel_memory_operand() {
                rip_rel_offsets.push(off);
            }
            reloc_bytes = end_off;
            if reloc_bytes >= MIN_DETOUR {
                prolog_done = true;
            } else if matches!(
                insn.flow_control(),
                FlowControl::Return
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::Exception
            ) {
                prolog_terminated_early = true;
                prolog_done = true;
            }
        }

        if matches!(
            insn.flow_control(),
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        ) {
            let tgt = insn.near_branch_target();
            if tgt > start_ip && tgt < start_ip + reloc_bytes.max(MIN_DETOUR) as u64 {
                branch_in_prolog = true;
            }
        }
    }

    let safe = reloc_bytes >= MIN_DETOUR
        && !prolog_terminated_early
        && !branch_in_prolog
        && bytes.len() >= MIN_DETOUR as usize;

    HookInfo {
        reloc_bytes,
        branch_in_prolog: if branch_in_prolog { Some(true) } else { None },
        rip_rel_offsets,
        safe,
    }
}

/// Pruned, non-heuristic iced-x86 pass:
/// - Does NOT crawl leaf functions, guess /GR- vtables, or scan .rdata strings (Ghidra owns those).
/// - ONLY ensures RTTI vtable slots exist in functions[], classifies exact 1-2 insn thunks/adjustors,
///   and computes instruction-level prologue hook safety.
pub fn run_disasm_pass(
    pe: PeFile<'_>,
    sections: &[SectionInfo],
    image_base: u64,
    iat_map: &HashMap<u32, ExternalRef>,
    funcs_by_rva: &mut BTreeMap<u32, FunctionEntry>,
    vtables: &mut [VtableEntry],
    hook_mode: HookMode,
) -> DisasmStats {
    let mut stats = DisasmStats {
        thunks_classified: 0,
        adjustors_classified: 0,
        import_thunks_classified: 0,
        rtti_slot_leaves_added: 0,
        hook_profiles_computed: 0,
    };

    // Ensure exact RTTI vtable slot targets exist in functions[] so base symdb passes SYM006 cleanly.
    let mut vtable_targets: HashSet<u32> = HashSet::new();
    for vt in vtables.iter() {
        for sl in &vt.slots {
            vtable_targets.insert(sl.rva);
            if !funcs_by_rva.contains_key(&sl.rva) {
                funcs_by_rva.insert(
                    sl.rva,
                    FunctionEntry {
                        rva: sl.rva,
                        size: 0,
                        name: format!("sub_{:X}", sl.rva),
                        named: false,
                        source: "rtti".to_string(),
                        confidence: "auto".to_string(),
                        mangled: None,
                        aliases: Vec::new(),
                        role: None,
                        target_rva: None,
                        this_adj: None,
                        chunks: Vec::new(),
                        hook: None,
                        external: None,
                        str_refs: Vec::new(),
                    },
                );
                stats.rtti_slot_leaves_added += 1;
            }
        }
    }

    for (&fn_rva, func) in funcs_by_rva.iter_mut() {
        let len = (func.size as usize).min(0x40000);
        if len == 0 {
            continue;
        }
        let Ok(bytes) = pe.derva_slice::<u8>(fn_rva, len) else {
            continue;
        };

        if let Some((role, target_rva, this_adj, ext)) =
            classify_thunk_or_adjustor(bytes, fn_rva, image_base, sections, iat_map)
        {
            match role.as_str() {
                "import_thunk" => stats.import_thunks_classified += 1,
                "adjustor" => stats.adjustors_classified += 1,
                _ => stats.thunks_classified += 1,
            }
            if func.external.is_none() {
                if let Some(e) = ext {
                    if !func.named {
                        func.name = format!("{}!{}", e.module, e.symbol);
                        func.named = true;
                        func.confidence = "verified".to_string();
                    }
                    func.external = Some(e);
                }
            }
            func.role = Some(role);
            func.target_rva = target_rva;
            func.this_adj = this_adj;
        }

        let want_hook = match hook_mode {
            HookMode::None => false,
            HookMode::All => true,
            HookMode::Named => func.named || vtable_targets.contains(&fn_rva),
        };
        if want_hook {
            func.hook = Some(analyze_hook_safety(bytes, fn_rva, image_base));
            stats.hook_profiles_computed += 1;
        }
    }

    for vt in vtables.iter_mut() {
        for sl in &mut vt.slots {
            if let Some(f) = funcs_by_rva.get(&sl.rva) {
                if f.role.as_deref() == Some("adjustor") {
                    sl.kind = Some("adjustor".to_string());
                } else if f
                    .external
                    .as_ref()
                    .is_some_and(|e| e.symbol == "_purecall")
                    || f.name.contains("_purecall")
                {
                    sl.kind = Some("purecall".to_string());
                }
            }
        }
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hook_safety_clean_prolog() {
        let code: &[u8] = &[
            0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x20,
            0x5B, 0xC3,
        ];
        let info = analyze_hook_safety(code, 0x1000, 0x140000000);
        assert!(info.safe);
        assert!(info.reloc_bytes >= 14);
        assert!(info.rip_rel_offsets.is_empty());
        assert!(info.branch_in_prolog.is_none());
    }

    #[test]
    fn test_hook_safety_short_ret_unsafe() {
        let code: &[u8] = &[0x33, 0xC0, 0xC3];
        let info = analyze_hook_safety(code, 0x1000, 0x140000000);
        assert!(!info.safe);
        assert_eq!(info.reloc_bytes, 3);
    }

    #[test]
    fn test_adjustor_thunk_detection() {
        let code: &[u8] = &[0x48, 0x83, 0xE9, 0x08, 0xE9, 0x10, 0x00, 0x00, 0x00];
        let secs = vec![SectionInfo {
            name: ".text".into(),
            rva: 0x1000,
            vsize: 0x10000,
            perms: "r-x".into(),
        }];
        let iat = HashMap::new();
        let res = classify_thunk_or_adjustor(code, 0x2000, 0x140000000, &secs, &iat);
        let (role, target, adj, _) = res.expect("should classify adjustor");
        assert_eq!(role, "adjustor");
        assert_eq!(adj, Some(-8));
        assert_eq!(target, Some(0x2000 + 9 + 0x10));
    }
}
