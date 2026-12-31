mod disasm;
mod lua;
mod model;
mod rtti;

use clap::{Parser, ValueEnum};
use disasm::{run_disasm_pass, HookMode};
use lua::extract_lua_bindings;
use model::{
    find_section, hex_lower, AliasEntry, BinaryInfo, ChunkEntry, ExternalRef, FunctionEntry,
    GlobalEntry, SectionInfo, SymDb,
};
use msvc_demangler::{demangle, DemangleFlags};
use pelite::pe64::exports::Export;
use pelite::pe64::imports::Import;
use pelite::pe64::{Pe, PeFile};
use rtti::extract_rtti_vtables;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CliHookMode {
    None,
    Named,
    All,
}

impl From<CliHookMode> for HookMode {
    fn from(m: CliHookMode) -> Self {
        match m {
            CliHookMode::None => HookMode::None,
            CliHookMode::Named => HookMode::Named,
            CliHookMode::All => HookMode::All,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "symdb-extract",
    about = "Fast Linux-native PE32+ x86-64 extractor emitting canonical civ6-symdb/1.0 JSON"
)]
struct Args {
    /// Path to PE32+ x86-64 binary (.dll or .exe)
    input: PathBuf,

    /// Output path for civ6-symdb/1.0 JSON
    #[arg(short, long)]
    output: PathBuf,

    /// Logical module slug (defaults to sanitized filename stem)
    #[arg(long)]
    module_id: Option<String>,

    /// Optional game version string (e.g. 1.0.12.74)
    #[arg(long)]
    game_version: Option<String>,

    /// Which functions receive prologue hook-safety analysis
    #[arg(long, value_enum, default_value_t = CliHookMode::Named)]
    hook_info: CliHookMode,

    /// Optional output path for verified Windows Lua C-closure bindings overlay (civ6-symdb-overlay/1.0)
    #[arg(long)]
    lua_overlay: Option<PathBuf>,

    /// Optional symdb/overlay JSON supplying caller names (e.g. PushMethods/RegisterMembers) to scope Lua bindings
    #[arg(long)]
    caller_names: Option<PathBuf>,

    /// Pretty-print output JSON (larger file)
    #[arg(long)]
    pretty: bool,
}

fn sanitize_module_id(stem: &str) -> String {
    let mut out = String::new();
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(|c| c == '_' || c == '-');
    if trimmed.is_empty() {
        "module".to_string()
    } else {
        trimmed.to_string()
    }
}

fn demangle_export(raw: &str) -> (String, Option<String>) {
    if raw.starts_with('?') {
        let dem = demangle(raw, DemangleFlags::NAME_ONLY).unwrap_or_else(|_| raw.to_string());
        (dem, Some(raw.to_string()))
    } else {
        (raw.to_string(), None)
    }
}

fn extract_sections(pe: PeFile<'_>, size_of_image: u32) -> Vec<SectionInfo> {
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

    let mut raw_secs: Vec<(String, u32, u32, String)> = Vec::new();
    for (idx, sh) in pe.section_headers().iter().enumerate() {
        let name = sh
            .name()
            .map(|s| s.to_string())
            .unwrap_or_else(|_| format!(".sec{}", idx));
        let rva = sh.VirtualAddress;
        let vsize = if sh.VirtualSize > 0 {
            sh.VirtualSize
        } else {
            sh.SizeOfRawData
        };
        if vsize == 0 || rva >= size_of_image {
            continue;
        }
        let ch = sh.Characteristics;
        let perms = format!(
            "{}{}{}",
            if ch & IMAGE_SCN_MEM_READ != 0 { 'r' } else { '-' },
            if ch & IMAGE_SCN_MEM_WRITE != 0 { 'w' } else { '-' },
            if ch & IMAGE_SCN_MEM_EXECUTE != 0 { 'x' } else { '-' },
        );
        raw_secs.push((name, rva, vsize.min(size_of_image - rva), perms));
    }

    raw_secs.sort_by_key(|s| s.1);
    let mut secs: Vec<SectionInfo> = Vec::with_capacity(raw_secs.len());
    for i in 0..raw_secs.len() {
        let (ref name, rva, mut vsize, ref perms) = raw_secs[i];
        if i + 1 < raw_secs.len() {
            let next_rva = raw_secs[i + 1].1;
            if rva + vsize > next_rva {
                vsize = next_rva.saturating_sub(rva);
            }
        }
        if vsize > 0 {
            secs.push(SectionInfo {
                name: name.clone(),
                rva,
                vsize,
                perms: perms.clone(),
            });
        }
    }
    secs
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let args = Args::parse();

    let file_bytes = fs::read(&args.input)?;
    let bin_sha256 = hex_lower(&Sha256::digest(&file_bytes));
    let pe = PeFile::from_bytes(&file_bytes)?;

    let module_name = args
        .input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown.dll")
        .to_string();
    let module_id = args.module_id.unwrap_or_else(|| {
        let stem = args
            .input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module");
        sanitize_module_id(stem)
    });

    let opt = pe.optional_header();
    let size_of_image = opt.SizeOfImage;
    let image_base = opt.ImageBase;
    let pe_timestamp = pe.file_header().TimeDateStamp;
    let sections = extract_sections(pe, size_of_image);

    // --- Pass 1: .pdata functions + chained unwind chunks ---
    let mut funcs_by_rva: BTreeMap<u32, FunctionEntry> = BTreeMap::new();
    let mut chained_chunks: Vec<(u32, ChunkEntry)> = Vec::new();
    let mut pdata_count = 0usize;

    if let Ok(exc) = pe.exception() {
        for f in exc.functions() {
            pdata_count += 1;
            let rf = f.image();
            let begin = rf.BeginAddress;
            let end = rf.EndAddress;
            if begin == 0 || end <= begin || begin >= size_of_image {
                continue;
            }
            if !find_section(&sections, begin).is_some_and(|s| s.is_exec()) {
                continue;
            }
            let size = end - begin;

            // Detect chained unwind chunk (UNW_FLAG_CHAININFO = 0x04) pointing to a parent RUNTIME_FUNCTION.
            if let Ok(ui) = f.unwind_info() {
                const UNW_FLAG_CHAININFO: u8 = 0x04;
                if (ui.flags() & UNW_FLAG_CHAININFO) != 0 {
                    let unwind_rva = rf.UnwindData & !1;
                    let code_count = ui.unwind_codes().len();
                    let aligned_codes = (code_count + 1) & !1;
                    let chained_rf_rva = unwind_rva + 4 + (aligned_codes as u32) * 2;
                    if let Ok(bytes) = pe.derva_slice::<u8>(chained_rf_rva, 4) {
                        let parent_begin =
                            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                        if parent_begin != begin && parent_begin > 0 && parent_begin < size_of_image
                        {
                            chained_chunks.push((
                                parent_begin,
                                ChunkEntry {
                                    rva: begin,
                                    size,
                                    kind: "chained".to_string(),
                                },
                            ));
                            continue;
                        }
                    }
                }
            }

            funcs_by_rva.entry(begin).or_insert_with(|| FunctionEntry {
                rva: begin,
                size,
                name: format!("sub_{:X}", begin),
                named: false,
                source: "pdata".to_string(),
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
            });
        }
    }

    // Attach chained chunks to their primary function (or promote to standalone if parent missing).
    let mut chained_attached = 0usize;
    for (parent_rva, chunk) in chained_chunks {
        if let Some(parent) = funcs_by_rva.get_mut(&parent_rva) {
            parent.chunks.push(chunk);
            chained_attached += 1;
        } else {
            funcs_by_rva.entry(chunk.rva).or_insert_with(|| FunctionEntry {
                rva: chunk.rva,
                size: chunk.size,
                name: format!("sub_{:X}", chunk.rva),
                named: false,
                source: "pdata".to_string(),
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
            });
        }
    }

    // --- Pass 2: PE Exports ---
    let mut globals_by_rva: BTreeMap<u32, GlobalEntry> = BTreeMap::new();
    let mut export_funcs = 0usize;
    let mut export_globals = 0usize;

    if let Ok(exports) = pe.exports() {
        if let Ok(by) = exports.by() {
            for (name_res, exp_res) in by.iter_names() {
                let Ok(raw_cstr) = name_res else { continue };
                let Ok(raw_name) = raw_cstr.to_str() else { continue };
                let Ok(Export::Symbol(&rva)) = exp_res else { continue };
                if rva == 0 || rva >= size_of_image {
                    continue;
                }
                let Some(sec) = find_section(&sections, rva) else {
                    continue;
                };
                let (demangled, mangled) = demangle_export(raw_name);

                if sec.is_exec() {
                    export_funcs += 1;
                    if let Some(existing) = funcs_by_rva.get_mut(&rva) {
                        if !existing.named {
                            existing.name = demangled;
                            existing.named = true;
                            existing.mangled = mangled;
                            existing.source = "export".to_string();
                            existing.confidence = "verified".to_string();
                        } else if existing.name != demangled || existing.mangled != mangled {
                            let al = AliasEntry {
                                name: demangled,
                                mangled,
                                source: Some("export".to_string()),
                            };
                            if !existing.aliases.contains(&al) {
                                existing.aliases.push(al);
                            }
                        }
                    } else {
                        funcs_by_rva.insert(
                            rva,
                            FunctionEntry {
                                rva,
                                size: 0,
                                name: demangled,
                                named: true,
                                source: "export".to_string(),
                                confidence: "verified".to_string(),
                                mangled,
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
                    }
                } else {
                    export_globals += 1;
                    globals_by_rva.entry(rva).or_insert_with(|| GlobalEntry {
                        rva,
                        name: demangled,
                        mangled,
                        kind: "data".to_string(),
                        size: None,
                        external: None,
                        source: "export".to_string(),
                        confidence: "verified".to_string(),
                    });
                }
            }
        }
    }

    // --- Pass 3: PE Imports (IAT) & Dependencies ---
    let mut dependencies: Vec<String> = Vec::new();
    let mut iat_map: HashMap<u32, ExternalRef> = HashMap::new();

    if let Ok(imports) = pe.imports() {
        for desc in imports {
            let Ok(dll_cstr) = desc.dll_name() else { continue };
            let Ok(dll_name) = dll_cstr.to_str() else { continue };
            let dll = dll_name.to_string();
            dependencies.push(dll.clone());

            let first_thunk = desc.image().FirstThunk;
            if let Ok(int_iter) = desc.int() {
                for (slot_idx, imp_res) in int_iter.enumerate() {
                    let Ok(imp) = imp_res else { continue };
                    let sym_name = match imp {
                        Import::ByName { name, .. } => name.to_str().unwrap_or("?").to_string(),
                        Import::ByOrdinal { ord } => format!("#{}", ord),
                    };
                    let iat_rva = first_thunk + (slot_idx as u32) * 8;
                    if iat_rva == 0 || iat_rva >= size_of_image {
                        continue;
                    }
                    let ext = ExternalRef {
                        module: dll.clone(),
                        symbol: sym_name.clone(),
                    };
                    iat_map.insert(iat_rva, ext.clone());
                    globals_by_rva.entry(iat_rva).or_insert_with(|| GlobalEntry {
                        rva: iat_rva,
                        name: format!("__imp_{}!{}", dll, sym_name),
                        mangled: None,
                        kind: "iat".to_string(),
                        size: Some(8),
                        external: Some(ext),
                        source: "import".to_string(),
                        confidence: "verified".to_string(),
                    });
                }
            }
        }
    }

    // --- Pass 4: MSVC x64 RTTI Vtables ---
    let mut vtables = extract_rtti_vtables(pe, &sections, image_base, size_of_image);

    // --- Pass 5: Pruned iced-x86 pass (thunks/adjustors + prologue hook safety only) ---
    let disasm_stats = run_disasm_pass(
        pe,
        &sections,
        image_base,
        &iat_map,
        &mut funcs_by_rva,
        &mut vtables,
        args.hook_info.into(),
    );

    // --- Optional Pass 6: Windows Lua C-closure binding overlay (hks_pushnamedcclosure) ---
    if let Some(ref lua_out) = args.lua_overlay {
        let mut caller_hints: HashMap<u32, String> = HashMap::new();
        if let Some(ref hints_path) = args.caller_names {
            let val: serde_json::Value = serde_json::from_str(&fs::read_to_string(hints_path)?)?;
            if let Some(arr) = val.get("functions").and_then(|v| v.as_array()) {
                for item in arr {
                    if let (Some(r), Some(n)) = (
                        item.get("rva").and_then(|v| v.as_u64()),
                        item.get("name").and_then(|v| v.as_str()),
                    ) {
                        if item.get("named").and_then(|v| v.as_bool()).unwrap_or(true) {
                            caller_hints.insert(r as u32, n.to_string());
                        }
                    }
                }
            }
        }
        let (lua_overlay, lua_stats) = extract_lua_bindings(
            pe,
            &sections,
            image_base,
            &iat_map,
            &funcs_by_rva,
            &caller_hints,
            &module_id,
            &bin_sha256,
        );
        if let Some(parent) = lua_out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(lua_out, format!("{}\n", serde_json::to_string_pretty(&lua_overlay)?))?;
        println!(
            "symdb-extract (lua): wrote {} | call_sites={} unique_closures={} callers={}",
            lua_out.display(),
            lua_stats.call_sites,
            lua_stats.unique_closures,
            lua_stats.callers_with_bindings,
        );
    }

    // --- Assemble & Finalize ---
    let mut symdb = SymDb {
        schema: "civ6-symdb/1.0".to_string(),
        content_sha256: None,
        binary: BinaryInfo {
            module_id,
            module: module_name,
            game_version: args.game_version,
            arch: "x86_64".to_string(),
            abi: "msvc_x64".to_string(),
            sha256: bin_sha256,
            size_of_image,
            pe_timestamp,
            pdata_count,
            dependencies,
            sections,
        },
        strings: Vec::new(),
        types: BTreeMap::new(),
        functions: funcs_by_rva.into_values().collect(),
        vtables,
        globals: globals_by_rva.into_values().collect(),
    };

    symdb.finalize()?;

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json_text = if args.pretty {
        format!("{}\n", serde_json::to_string_pretty(&symdb)?)
    } else {
        format!("{}\n", serde_json::to_string(&symdb)?)
    };
    fs::write(&args.output, json_text)?;

    let elapsed = t0.elapsed();
    println!(
        "symdb-extract: wrote {} in {:.2}s | funcs={} (exports={}, chained={}, rtti_leaves={}) | vtables={} (rtti) | globals={} (iat={}, exp={}) | thunks={} adjustors={} imp_thunks={} hooks={}",
        args.output.display(),
        elapsed.as_secs_f64(),
        symdb.functions.len(),
        export_funcs,
        chained_attached,
        disasm_stats.rtti_slot_leaves_added,
        symdb.vtables.len(),
        symdb.globals.len(),
        iat_map.len(),
        export_globals,
        disasm_stats.thunks_classified,
        disasm_stats.adjustors_classified,
        disasm_stats.import_thunks_classified,
        disasm_stats.hook_profiles_computed,
    );

    Ok(())
}
