use gimli::{AttributeValue, DebuggingInformationEntry, Dwarf, EndianSlice, LittleEndian, Unit, UnitOffset};
use object::{Object, ObjectSection};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

type Reader<'a> = EndianSlice<'a, LittleEndian>;

#[derive(Debug, Clone, Serialize)]
pub struct DwarfTypeCatalog {
    pub linux_reference: String,
    pub note: String,
    pub structs_count: usize,
    pub enums_count: usize,
    pub structs: BTreeMap<String, DwarfStruct>,
    pub enums: BTreeMap<String, DwarfEnum>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DwarfStruct {
    pub linux_size: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bases: Vec<DwarfBase>,
    pub fields: Vec<DwarfField>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DwarfBase {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DwarfField {
    pub name: String,
    pub linux_offset: u64,
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DwarfEnum {
    pub linux_size: u64,
    pub values: BTreeMap<String, i64>,
}

fn attr_string<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    entry: &DebuggingInformationEntry<'_, '_, Reader<'a>>,
    attr: gimli::DwAt,
) -> Option<String> {
    let val = entry.attr_value(attr).ok()??;
    let s = dwarf.attr_string(unit, val).ok()?;
    Some(s.to_string_lossy().into_owned())
}

fn attr_u64<'a>(
    entry: &DebuggingInformationEntry<'_, '_, Reader<'a>>,
    attr: gimli::DwAt,
) -> Option<u64> {
    let val = entry.attr_value(attr).ok()??;
    val.udata_value()
}

fn attr_i64<'a>(
    entry: &DebuggingInformationEntry<'_, '_, Reader<'a>>,
    attr: gimli::DwAt,
) -> Option<i64> {
    let val = entry.attr_value(attr).ok()??;
    val.sdata_value().or_else(|| val.udata_value().map(|u| u as i64))
}

fn attr_unit_ref<'a>(
    entry: &DebuggingInformationEntry<'_, '_, Reader<'a>>,
    attr: gimli::DwAt,
) -> Option<UnitOffset> {
    match entry.attr_value(attr).ok()?? {
        AttributeValue::UnitRef(off) => Some(off),
        _ => None,
    }
}

fn resolve_type_name<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    off: UnitOffset,
    cache: &mut HashMap<UnitOffset, String>,
    depth: u8,
) -> String {
    if depth > 8 {
        return "...".to_string();
    }
    if let Some(cached) = cache.get(&off) {
        return cached.clone();
    }
    let Ok(entry) = unit.entry(off) else {
        return "unknown".to_string();
    };
    let res = match entry.tag() {
        gimli::DW_TAG_base_type
        | gimli::DW_TAG_structure_type
        | gimli::DW_TAG_class_type
        | gimli::DW_TAG_union_type
        | gimli::DW_TAG_enumeration_type
        | gimli::DW_TAG_typedef => attr_string(dwarf, unit, &entry, gimli::DW_AT_name)
            .unwrap_or_else(|| "<anon>".to_string()),
        gimli::DW_TAG_pointer_type => {
            if let Some(inner) = attr_unit_ref(&entry, gimli::DW_AT_type) {
                format!("{}*", resolve_type_name(dwarf, unit, inner, cache, depth + 1))
            } else {
                "void*".to_string()
            }
        }
        gimli::DW_TAG_reference_type => {
            if let Some(inner) = attr_unit_ref(&entry, gimli::DW_AT_type) {
                format!("{}&", resolve_type_name(dwarf, unit, inner, cache, depth + 1))
            } else {
                "void&".to_string()
            }
        }
        gimli::DW_TAG_const_type => {
            if let Some(inner) = attr_unit_ref(&entry, gimli::DW_AT_type) {
                format!("const {}", resolve_type_name(dwarf, unit, inner, cache, depth + 1))
            } else {
                "const void".to_string()
            }
        }
        gimli::DW_TAG_array_type => {
            let elem = attr_unit_ref(&entry, gimli::DW_AT_type)
                .map(|i| resolve_type_name(dwarf, unit, i, cache, depth + 1))
                .unwrap_or_else(|| "unknown".to_string());
            format!("{}[]", elem)
        }
        gimli::DW_TAG_subroutine_type => "fn(...)".to_string(),
        _ => attr_string(dwarf, unit, &entry, gimli::DW_AT_name)
            .unwrap_or_else(|| "unknown".to_string()),
    };
    cache.insert(off, res.clone());
    res
}

/// Extract a deduplicated reference catalog of C++ structs/classes/enums matching `prefix_filter`
/// (e.g. `GameCore::`, `GameEffects::`, `Civ6::`, `Data::`) from an unstripped Linux DWARF ELF.
pub fn extract_dwarf_catalog(
    elf_bytes: &[u8],
    linux_reference: &str,
    prefixes: &[&str],
) -> Result<DwarfTypeCatalog, Box<dyn std::error::Error>> {
    let file = object::File::parse(elf_bytes)?;
    let load_section = |id: gimli::SectionId| -> Result<Reader<'_>, gimli::Error> {
        let data = file
            .section_by_name(id.name())
            .and_then(|s| s.data().ok())
            .unwrap_or(&[]);
        Ok(EndianSlice::new(data, LittleEndian))
    };
    let dwarf = Dwarf::load(&load_section)?;

    let mut structs: BTreeMap<String, DwarfStruct> = BTreeMap::new();
    let mut enums: BTreeMap<String, DwarfEnum> = BTreeMap::new();

    let mut units = dwarf.units();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        let mut type_cache: HashMap<UnitOffset, String> = HashMap::new();
        let mut scope_stack: Vec<(isize, String)> = Vec::new();

        // Track active struct/enum being populated at depth d
        let mut active_struct: Option<(isize, String, DwarfStruct)> = None;
        let mut active_enum: Option<(isize, String, DwarfEnum)> = None;

        let mut entries = unit.entries();
        let mut depth: isize = 0;

        while let Some((delta_depth, entry)) = entries.next_dfs()? {
            depth += delta_depth;

            // Finalize any active struct/enum whose subtree we just exited.
            if let Some((sd, _, _)) = active_struct {
                if depth <= sd {
                    let (_, qname, st) = active_struct.take().unwrap();
                    if !st.fields.is_empty() || !st.bases.is_empty() {
                        let replace = structs
                            .get(&qname)
                            .map(|old| st.fields.len() > old.fields.len())
                            .unwrap_or(true);
                        if replace {
                            structs.insert(qname, st);
                        }
                    }
                }
            }
            if let Some((ed, _, _)) = active_enum {
                if depth <= ed {
                    let (_, qname, en) = active_enum.take().unwrap();
                    if !en.values.is_empty() {
                        let replace = enums
                            .get(&qname)
                            .map(|old| en.values.len() > old.values.len())
                            .unwrap_or(true);
                        if replace {
                            enums.insert(qname, en);
                        }
                    }
                }
            }

            while scope_stack.last().is_some_and(|&(d, _)| d >= depth) {
                scope_stack.pop();
            }

            match entry.tag() {
                gimli::DW_TAG_namespace => {
                    if let Some(name) = attr_string(&dwarf, &unit, entry, gimli::DW_AT_name) {
                        scope_stack.push((depth, name));
                    }
                }
                gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type => {
                    if let Some(name) = attr_string(&dwarf, &unit, entry, gimli::DW_AT_name) {
                        let qname = if scope_stack.is_empty() {
                            name.clone()
                        } else {
                            let mut parts: Vec<&str> = scope_stack.iter().map(|(_, s)| s.as_str()).collect();
                            parts.push(name.as_str());
                            parts.join("::")
                        };
                        scope_stack.push((depth, name));

                        let is_decl = matches!(
                            entry.attr_value(gimli::DW_AT_declaration).ok().flatten(),
                            Some(AttributeValue::Flag(true))
                        );
                        if !is_decl
                            && active_struct.is_none()
                            && prefixes.iter().any(|p| qname.starts_with(p))
                        {
                            if let Some(sz) = attr_u64(entry, gimli::DW_AT_byte_size) {
                                active_struct = Some((
                                    depth,
                                    qname,
                                    DwarfStruct {
                                        linux_size: sz,
                                        bases: Vec::new(),
                                        fields: Vec::new(),
                                    },
                                ));
                            }
                        }
                    }
                }
                gimli::DW_TAG_inheritance => {
                    if let Some((sd, _, ref mut st)) = active_struct {
                        if depth == sd + 1 {
                            let base_name = attr_unit_ref(entry, gimli::DW_AT_type)
                                .map(|o| resolve_type_name(&dwarf, &unit, o, &mut type_cache, 0))
                                .unwrap_or_else(|| "unknown".to_string());
                            let off = attr_u64(entry, gimli::DW_AT_data_member_location);
                            st.bases.push(DwarfBase {
                                name: base_name,
                                linux_offset: off,
                            });
                        }
                    }
                }
                gimli::DW_TAG_member => {
                    if let Some((sd, _, ref mut st)) = active_struct {
                        if depth == sd + 1 {
                            if let (Some(fname), Some(off)) = (
                                attr_string(&dwarf, &unit, entry, gimli::DW_AT_name),
                                attr_u64(entry, gimli::DW_AT_data_member_location),
                            ) {
                                let tname = attr_unit_ref(entry, gimli::DW_AT_type)
                                    .map(|o| resolve_type_name(&dwarf, &unit, o, &mut type_cache, 0))
                                    .unwrap_or_else(|| "unknown".to_string());
                                let bit_size = attr_u64(entry, gimli::DW_AT_bit_size);
                                let bit_offset = attr_u64(entry, gimli::DW_AT_data_bit_offset)
                                    .or_else(|| attr_u64(entry, gimli::DW_AT_bit_offset));
                                st.fields.push(DwarfField {
                                    name: fname,
                                    linux_offset: off,
                                    type_name: tname,
                                    bit_size,
                                    bit_offset,
                                });
                            }
                        }
                    }
                }
                gimli::DW_TAG_enumeration_type => {
                    if let Some(name) = attr_string(&dwarf, &unit, entry, gimli::DW_AT_name) {
                        let qname = if scope_stack.is_empty() {
                            name
                        } else {
                            let mut parts: Vec<&str> = scope_stack.iter().map(|(_, s)| s.as_str()).collect();
                            parts.push(name.as_str());
                            parts.join("::")
                        };
                        if active_enum.is_none() && prefixes.iter().any(|p| qname.starts_with(p)) {
                            let sz = attr_u64(entry, gimli::DW_AT_byte_size).unwrap_or(4);
                            active_enum = Some((
                                depth,
                                qname,
                                DwarfEnum {
                                    linux_size: sz,
                                    values: BTreeMap::new(),
                                },
                            ));
                        }
                    }
                }
                gimli::DW_TAG_enumerator => {
                    if let Some((ed, _, ref mut en)) = active_enum {
                        if depth == ed + 1 {
                            if let (Some(ename), Some(eval)) = (
                                attr_string(&dwarf, &unit, entry, gimli::DW_AT_name),
                                attr_i64(entry, gimli::DW_AT_const_value),
                            ) {
                                en.values.insert(ename, eval);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some((_, qname, st)) = active_struct.take() {
            if !st.fields.is_empty() || !st.bases.is_empty() {
                structs.entry(qname).or_insert(st);
            }
        }
        if let Some((_, qname, en)) = active_enum.take() {
            if !en.values.is_empty() {
                enums.entry(qname).or_insert(en);
            }
        }
    }

    Ok(DwarfTypeCatalog {
        linux_reference: linux_reference.to_string(),
        note: "Reference-only Linux DWARF types (older Clang/libc++ build). Field offsets and sizes MUST be re-verified on Windows MSVC x64 before relying on them.".to_string(),
        structs_count: structs.len(),
        enums_count: enums.len(),
        structs,
        enums,
    })
}

/// Maps `basename.cpp` (lowercased) -> list of `(linux_fn_addr, min_line, max_line)`
/// extracted from `.debug_line` for every known Linux function range `(addr, end)`.
pub fn extract_dwarf_file_lines(
    elf_bytes: &[u8],
    linux_func_ranges: &[(u64, u64)], // sorted by start addr: (begin, end)
) -> Result<HashMap<String, Vec<(u64, u32, u32)>>, Box<dyn std::error::Error>> {
    let file = object::File::parse(elf_bytes)?;
    let load_section = |id: gimli::SectionId| -> Result<Reader<'_>, gimli::Error> {
        let data = file
            .section_by_name(id.name())
            .and_then(|s| s.data().ok())
            .unwrap_or(&[]);
        Ok(EndianSlice::new(data, LittleEndian))
    };
    let dwarf = Dwarf::load(&load_section)?;

    // (fn_addr, file_basename_lower) -> (min_line, max_line)
    let mut fn_file_lines: HashMap<(u64, String), (u32, u32)> = HashMap::new();

    let mut units = dwarf.units();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        let Some(ref program) = unit.line_program else {
            continue;
        };
        let lp_header = program.header();
        // Pre-resolve file index -> lowercased basename (only for .cpp/.c/.inl files)
        let mut file_names: HashMap<u64, String> = HashMap::new();
        for (idx, fe) in lp_header.file_names().iter().enumerate() {
            // DWARF v4 file indices are 1-based; DWARF v5 are 0-based.
            let file_idx = if lp_header.version() >= 5 {
                idx as u64
            } else {
                (idx + 1) as u64
            };
            if let Ok(name_attr) = dwarf.attr_string(&unit, fe.path_name()) {
                let s = name_attr.to_string_lossy();
                let base = s.rsplit(['/', '\\']).next().unwrap_or(s.as_ref());
                if base.ends_with(".cpp") || base.ends_with(".c") || base.ends_with(".inl") {
                    file_names.insert(file_idx, base.to_ascii_lowercase());
                }
            }
        }
        if file_names.is_empty() {
            continue;
        }

        let mut rows = program.clone().rows();
        while let Ok(Some((_, row))) = rows.next_row() {
            if row.end_sequence() {
                continue;
            }
            let Some(line_nz) = row.line() else {
                continue;
            };
            let line = line_nz.get() as u32;
            let Some(fname) = file_names.get(&row.file_index()) else {
                continue;
            };
            let addr = row.address();
            // Binary search containing Linux function range
            let idx = linux_func_ranges.partition_point(|r| r.0 <= addr);
            if idx == 0 {
                continue;
            }
            let (f_begin, f_end) = linux_func_ranges[idx - 1];
            if addr >= f_begin && addr < f_end {
                fn_file_lines
                    .entry((f_begin, fname.clone()))
                    .and_modify(|e| {
                        e.0 = e.0.min(line);
                        e.1 = e.1.max(line);
                    })
                    .or_insert((line, line));
            }
        }
    }

    let mut by_file: HashMap<String, Vec<(u64, u32, u32)>> = HashMap::new();
    for ((fn_addr, fname), (min_l, max_l)) in fn_file_lines {
        by_file.entry(fname).or_default().push((fn_addr, min_l, max_l));
    }
    for v in by_file.values_mut() {
        v.sort_by_key(|x| (x.1, x.0));
    }
    Ok(by_file)
}
