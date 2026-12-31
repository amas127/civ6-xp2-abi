use crate::model::{find_section, ExternalRef, FunctionEntry, SectionInfo};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
use pelite::pe64::{Pe, PeFile};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Serialize)]
pub struct LuaOverlayOut {
    pub schema: String,
    pub target: LuaOverlayTarget,
    pub functions: Vec<LuaFuncPatch>,
}

#[derive(Serialize)]
pub struct LuaOverlayTarget {
    pub module_id: String,
    pub sha256: String,
}

#[derive(Serialize)]
pub struct LuaAbiRet {
    pub kind: &'static str,
    #[serde(rename = "type")]
    pub ty: &'static str,
}

#[derive(Serialize)]
pub struct LuaAbiParam {
    pub role: &'static str,
    pub kind: &'static str,
    #[serde(rename = "type")]
    pub ty: &'static str,
}

#[derive(Serialize)]
pub struct LuaAbi {
    pub cc: &'static str,
    pub this: bool,
    pub sret: bool,
    pub confidence: &'static str,
    pub ret: LuaAbiRet,
    pub params: Vec<LuaAbiParam>,
}

#[derive(Serialize)]
pub struct LuaFuncPatch {
    pub rva: u32,
    pub name: String,
    pub named: bool,
    pub source: &'static str,
    pub confidence: &'static str,
    pub abi: LuaAbi,
}

pub struct LuaExtractStats {
    pub call_sites: usize,
    pub unique_closures: usize,
    pub callers_with_bindings: usize,
}

fn read_ascii_ident(pe: PeFile<'_>, rva: u32, sections: &[SectionInfo]) -> Option<String> {
    let sec = find_section(sections, rva)?;
    if !sec.is_read_non_exec() {
        return None;
    }
    let avail = ((sec.end() - rva) as usize).min(128);
    if avail < 2 {
        return None;
    }
    let slice = pe.derva_slice::<u8>(rva, avail).ok()?;
    let nul = slice.iter().position(|&b| b == 0)?;
    if nul == 0 {
        return None;
    }
    let raw = &slice[..nul];
    if raw.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        std::str::from_utf8(raw).ok().map(|s| s.to_string())
    } else {
        None
    }
}

fn caller_scope_prefix(caller_name: &str) -> Option<String> {
    // Strip trailing `::PushMethods`, `::RegisterMembers`, `::Register`, etc.
    for suffix in &[
        "::PushMethods",
        "::RegisterMembers",
        "::Register",
        "::PushStaticMethods",
        "::RegisterFunctions",
    ] {
        if let Some(prefix) = caller_name.strip_suffix(suffix) {
            return Some(prefix.to_string());
        }
    }
    if let Some((prefix, _)) = caller_name.rsplit_once("::") {
        if !prefix.is_empty() {
            return Some(prefix.to_string());
        }
    }
    None
}

/// Extract exact Windows Lua C-closure bindings by scanning all calls to
/// `hks_pushnamedcclosure(lua_State* L, lua_CFunction fn, int n, const char* debug_name, int is_method)`
/// (both direct `call [rip+iat]` and via import thunks `jmp [rip+iat]`).
pub fn extract_lua_bindings(
    pe: PeFile<'_>,
    sections: &[SectionInfo],
    image_base: u64,
    iat_map: &HashMap<u32, ExternalRef>,
    funcs_by_rva: &BTreeMap<u32, FunctionEntry>,
    caller_name_hints: &HashMap<u32, String>,
    module_id: &str,
    sha256: &str,
) -> (LuaOverlayOut, LuaExtractStats) {
    let mut stats = LuaExtractStats {
        call_sites: 0,
        unique_closures: 0,
        callers_with_bindings: 0,
    };

    // 1. Locate hks_pushnamedcclosure IAT slot(s).
    let mut hks_iat_rvas: HashSet<u32> = HashSet::new();
    for (&iat_rva, ext) in iat_map {
        if ext.symbol.contains("hks_pushnamedcclosure") {
            hks_iat_rvas.insert(iat_rva);
        }
    }

    // 2. Locate any `jmp [rip + iat_slot]` import thunks anywhere in executable sections.
    let mut hks_thunk_rvas: HashSet<u32> = HashSet::new();
    for sec in sections.iter().filter(|s| s.is_exec()) {
        let Ok(bytes) = pe.derva_slice::<u8>(sec.rva, sec.vsize as usize) else {
            continue;
        };
        // Fast scan for `FF 25 <disp32>` (`jmp qword ptr [rip + disp32]`).
        if bytes.len() < 6 {
            continue;
        }
        for pos in 0..=bytes.len() - 6 {
            if bytes[pos] == 0xFF && bytes[pos + 1] == 0x25 {
                let disp = i32::from_le_bytes([
                    bytes[pos + 2],
                    bytes[pos + 3],
                    bytes[pos + 4],
                    bytes[pos + 5],
                ]);
                let insn_rva = sec.rva + pos as u32;
                let target = (insn_rva as i64 + 6 + disp as i64) as u32;
                if hks_iat_rvas.contains(&target) {
                    hks_thunk_rvas.insert(insn_rva);
                }
            }
        }
    }

    // 3. Scan every function in funcs_by_rva for calls to hks_pushnamedcclosure.
    // Keep: fn_rva -> (best_qualified_name, has_scoped_class)
    let mut bindings: BTreeMap<u32, (String, bool)> = BTreeMap::new();

    if !hks_iat_rvas.is_empty() || !hks_thunk_rvas.is_empty() {
        for (&caller_rva, func) in funcs_by_rva {
            let len = (func.size as usize).min(0x40000);
            if len == 0 {
                continue;
            }
            let Ok(bytes) = pe.derva_slice::<u8>(caller_rva, len) else {
                continue;
            };
            let caller_prefix = caller_name_hints
                .get(&caller_rva)
                .and_then(|n| caller_scope_prefix(n))
                .or_else(|| {
                    if func.named {
                        caller_scope_prefix(&func.name)
                    } else {
                        None
                    }
                });

            let mut dec = Decoder::with_ip(
                64,
                bytes,
                image_base + caller_rva as u64,
                DecoderOptions::NONE,
            );
            let mut last_rdx_fn: Option<u32> = None;
            let mut last_r9_str: Option<u32> = None;
            let mut found_in_caller = false;

            while dec.can_decode() {
                let insn = dec.decode();
                if insn.is_invalid() {
                    break;
                }

                // Track `lea rdx, [rip + fn_rva]` and `lea r9, [rip + str_rva]`.
                if insn.mnemonic() == Mnemonic::Lea
                    && insn.op0_kind() == OpKind::Register
                    && insn.is_ip_rel_memory_operand()
                {
                    if let Some(target_rva) = insn
                        .ip_rel_memory_address()
                        .checked_sub(image_base)
                        .and_then(|v| u32::try_from(v).ok())
                    {
                        match insn.op0_register() {
                            Register::RDX => {
                                if find_section(sections, target_rva).is_some_and(|s| s.is_exec()) {
                                    last_rdx_fn = Some(target_rva);
                                }
                            }
                            Register::R9 => {
                                if find_section(sections, target_rva)
                                    .is_some_and(|s| s.is_read_non_exec())
                                {
                                    last_r9_str = Some(target_rva);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
                    let is_hks_call = if insn.flow_control() == FlowControl::Call {
                        insn.near_branch_target()
                            .checked_sub(image_base)
                            .and_then(|v| u32::try_from(v).ok())
                            .is_some_and(|t| hks_thunk_rvas.contains(&t))
                    } else if insn.is_ip_rel_memory_operand() {
                        insn.ip_rel_memory_address()
                            .checked_sub(image_base)
                            .and_then(|v| u32::try_from(v).ok())
                            .is_some_and(|t| hks_iat_rvas.contains(&t))
                    } else {
                        false
                    };

                    if is_hks_call {
                        if let (Some(fn_rva), Some(str_rva)) = (last_rdx_fn, last_r9_str) {
                            if let Some(debug_name) = read_ascii_ident(pe, str_rva, sections) {
                                stats.call_sites += 1;
                                found_in_caller = true;
                                let (full_name, has_scope) = match &caller_prefix {
                                    Some(pref) => (format!("{}::{}", pref, debug_name), true),
                                    None => (format!("Lua::sub_{:X}::{}", caller_rva, debug_name), false),
                                };
                                let replace = match bindings.get(&fn_rva) {
                                    None => true,
                                    Some((_, existing_scoped)) => !existing_scoped && has_scope,
                                };
                                if replace {
                                    bindings.insert(fn_rva, (full_name, has_scope));
                                }
                            }
                        }
                    }
                    // Reset volatile argument registers across any call boundary.
                    last_rdx_fn = None;
                    last_r9_str = None;
                }
            }

            if found_in_caller {
                stats.callers_with_bindings += 1;
            }
        }
    }

    let mut functions = Vec::with_capacity(bindings.len());
    for (rva, (name, _)) in bindings {
        functions.push(LuaFuncPatch {
            rva,
            name,
            named: true,
            source: "lua",
            confidence: "verified",
            abi: LuaAbi {
                cc: "win64",
                this: false,
                sret: false,
                confidence: "verified",
                ret: LuaAbiRet {
                    kind: "int",
                    ty: "i32",
                },
                params: vec![LuaAbiParam {
                    role: "arg",
                    kind: "ptr",
                    ty: "ptr<unknown>",
                }],
            },
        });
    }
    stats.unique_closures = functions.len();

    let overlay = LuaOverlayOut {
        schema: "civ6-symdb-overlay/1.0".to_string(),
        target: LuaOverlayTarget {
            module_id: module_id.to_string(),
            sha256: sha256.to_string(),
        },
        functions,
    };

    (overlay, stats)
}
