use crate::model::{find_section, SectionInfo, VtableEntry, VtableSlot};
use msvc_demangler::{demangle, DemangleFlags};
use pelite::pe64::{Pe, PeFile};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone)]
struct ColRecord {
    col_rva: u32,
    this_offset: u32,
    type_name_raw: String, // e.g. ".?AVControlBase@ForgeUI@@"
}

fn read_u32_le(pe: PeFile<'_>, rva: u32) -> Option<u32> {
    let bytes = pe.derva_slice::<u8>(rva, 4).ok()?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_le(pe: PeFile<'_>, rva: u32) -> Option<u64> {
    let bytes = pe.derva_slice::<u8>(rva, 8).ok()?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_cstr_bounded(pe: PeFile<'_>, rva: u32, max_len: usize) -> Option<String> {
    // Read up to max_len bytes until NUL; fall back to smaller chunks near section end.
    let mut buf = Vec::new();
    let mut cur = rva;
    while buf.len() < max_len {
        let b = *pe.derva::<u8>(cur).ok()?;
        if b == 0 {
            break;
        }
        if b < 0x20 || b >= 0x7f {
            return None;
        }
        buf.push(b);
        cur = cur.checked_add(1)?;
    }
    if buf.is_empty() || buf.len() == max_len {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn rtti_type_to_vtable_names(raw_type: &str, this_offset: u32) -> (String, Option<String>) {
    // MSVC TypeDescriptor names look like ".?AVClass@Ns@@" or ".?AUData@Ns@@".
    let stripped = raw_type
        .strip_prefix(".?AV")
        .or_else(|| raw_type.strip_prefix(".?AU"))
        .or_else(|| raw_type.strip_prefix(".?AT"))
        .or_else(|| raw_type.strip_prefix(".?AW4"));

    if let Some(body) = stripped {
        let mangled_vtbl = format!("??_7{}6B@", body);
        let base_name = demangle(&mangled_vtbl, DemangleFlags::NAME_ONLY)
            .ok()
            .map(|s| s.replace("`vftable'", "vftable"))
            .unwrap_or_else(|| format!("{}::vftable", body.trim_end_matches('@')));
        if this_offset == 0 {
            return (base_name, Some(mangled_vtbl));
        } else {
            return (format!("{}[+0x{:X}]", base_name, this_offset), None);
        }
    }

    (format!("{}::vftable", raw_type), None)
}

/// Scan readable non-executable sections for MSVC x64 RTTI CompleteObjectLocators
/// and recover anchored vtables with exact slot boundaries.
pub fn extract_rtti_vtables(
    pe: PeFile<'_>,
    sections: &[SectionInfo],
    image_base: u64,
    size_of_image: u32,
) -> Vec<VtableEntry> {
    // Pass A: Find all valid x64 RTTICompleteObjectLocator structs (24 bytes, 4-byte aligned).
    let mut cols: HashMap<u32, ColRecord> = HashMap::new();

    for sec in sections.iter().filter(|s| s.is_read_non_exec()) {
        let Ok(bytes) = pe.derva_slice::<u8>(sec.rva, sec.vsize as usize) else {
            continue;
        };
        if bytes.len() < 24 {
            continue;
        }
        let limit = bytes.len() - 24;
        let mut off = 0usize;
        while off <= limit {
            let sig = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
            if sig == 1 {
                let col_rva = sec.rva + off as u32;
                let p_self = u32::from_le_bytes([
                    bytes[off + 20],
                    bytes[off + 21],
                    bytes[off + 22],
                    bytes[off + 23],
                ]);
                if p_self == col_rva {
                    let this_offset = u32::from_le_bytes([
                        bytes[off + 4],
                        bytes[off + 5],
                        bytes[off + 6],
                        bytes[off + 7],
                    ]);
                    let p_td = u32::from_le_bytes([
                        bytes[off + 12],
                        bytes[off + 13],
                        bytes[off + 14],
                        bytes[off + 15],
                    ]);
                    let p_chd = u32::from_le_bytes([
                        bytes[off + 16],
                        bytes[off + 17],
                        bytes[off + 18],
                        bytes[off + 19],
                    ]);

                    if this_offset < 0x100000
                        && p_td > 0
                        && p_td < size_of_image
                        && p_chd > 0
                        && p_chd < size_of_image
                        && find_section(sections, p_td).is_some_and(|s| s.is_read_non_exec())
                        && find_section(sections, p_chd).is_some_and(|s| s.is_read_non_exec())
                    {
                        // Validate ClassHierarchyDescriptor header
                        let chd_ok = read_u32_le(pe, p_chd) == Some(0)
                            && read_u32_le(pe, p_chd + 4).is_some_and(|attr| attr <= 7)
                            && read_u32_le(pe, p_chd + 8).is_some_and(|n| (1..=512).contains(&n));
                        if chd_ok {
                            if let Some(raw_name) = read_cstr_bounded(pe, p_td + 16, 512) {
                                if raw_name.starts_with(".?A") && raw_name.ends_with("@@") {
                                    cols.insert(
                                        col_rva,
                                        ColRecord {
                                            col_rva,
                                            this_offset,
                                            type_name_raw: raw_name,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
            off += 4;
        }
    }

    // Pass B: Find all 8-byte aligned meta pointers in readable non-exec sections pointing to a valid COL.
    // vtable_rva = meta_rva + 8.
    let mut meta_rvas: HashSet<u32> = HashSet::new();
    let mut vtable_anchors: BTreeMap<u32, ColRecord> = BTreeMap::new();

    for sec in sections.iter().filter(|s| s.is_read_non_exec()) {
        let Ok(bytes) = pe.derva_slice::<u8>(sec.rva, sec.vsize as usize) else {
            continue;
        };
        if bytes.len() < 16 {
            continue;
        }
        let mut off = 0usize;
        while off + 16 <= bytes.len() {
            let ptr_va = u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            if let Some(target_rva_u64) = ptr_va.checked_sub(image_base) {
                if let Ok(target_rva) = u32::try_from(target_rva_u64) {
                    if let Some(col) = cols.get(&target_rva) {
                        let meta_rva = sec.rva + off as u32;
                        let vtbl_rva = meta_rva + 8;
                        // Verify slot[0] points into an executable section so we only accept real vftables.
                        let slot0_va = u64::from_le_bytes([
                            bytes[off + 8],
                            bytes[off + 9],
                            bytes[off + 10],
                            bytes[off + 11],
                            bytes[off + 12],
                            bytes[off + 13],
                            bytes[off + 14],
                            bytes[off + 15],
                        ]);
                        if let Some(slot0_rva) = slot0_va
                            .checked_sub(image_base)
                            .and_then(|v| u32::try_from(v).ok())
                        {
                            if find_section(sections, slot0_rva).is_some_and(|s| s.is_exec()) {
                                meta_rvas.insert(meta_rva);
                                vtable_anchors.insert(vtbl_rva, col.clone());
                            }
                        }
                    }
                }
            }
            off += 8;
        }
    }

    // Pass C: Walk each anchored vtable's slots until hitting a non-exec pointer or the next vtable's COL meta slot.
    let mut out = Vec::with_capacity(vtable_anchors.len());
    for (vtbl_rva, col) in vtable_anchors {
        let Some(sec) = find_section(sections, vtbl_rva) else {
            continue;
        };
        let mut slots = Vec::new();
        let mut idx = 0usize;
        const MAX_SLOTS: usize = 1024;
        while idx < MAX_SLOTS {
            let slot_addr = vtbl_rva + (idx as u32) * 8;
            if slot_addr + 8 > sec.end() {
                break;
            }
            if idx > 0 && meta_rvas.contains(&slot_addr) {
                break;
            }
            let Some(fn_va) = read_u64_le(pe, slot_addr) else {
                break;
            };
            let Some(fn_rva) = fn_va
                .checked_sub(image_base)
                .and_then(|v| u32::try_from(v).ok())
            else {
                break;
            };
            if !find_section(sections, fn_rva).is_some_and(|s| s.is_exec()) {
                break;
            }
            slots.push(VtableSlot {
                index: idx,
                rva: fn_rva,
                kind: None,
                allow_unlisted: None,
            });
            idx += 1;
        }
        if slots.is_empty() {
            continue;
        }

        let (name, mangled) = rtti_type_to_vtable_names(&col.type_name_raw, col.this_offset);
        out.push(VtableEntry {
            rva: vtbl_rva,
            name,
            mangled,
            this_offset: Some(col.this_offset),
            rtti_col_rva: Some(col.col_rva),
            source: "rtti".to_string(),
            confidence: "verified".to_string(),
            slots,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rtti_vtable_name_formatting() {
        let (name0, m0) = rtti_type_to_vtable_names(".?AVControlBase@ForgeUI@@", 0);
        assert!(name0.contains("ControlBase"));
        assert!(name0.contains("vftable"));
        assert_eq!(m0.as_deref(), Some("??_7ControlBase@ForgeUI@@6B@"));

        let (name8, m8) = rtti_type_to_vtable_names(".?AVControlBase@ForgeUI@@", 8);
        assert!(name8.ends_with("[+0x8]"));
        assert!(m8.is_none());
    }
}
