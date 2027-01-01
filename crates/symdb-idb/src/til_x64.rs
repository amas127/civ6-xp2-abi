use idb_rs::til::r#enum::EnumMembers;
use idb_rs::til::section::TILSection;
use idb_rs::til::udt::UDT;
use idb_rs::til::{Basic, Type, TypeVariant, TyperefValue};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Reserved keywords in civ6-symdb/1.0 type_expr grammar.
const RESERVED_TYPE_KEYS: &[&str] = &[
    "void", "bool", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "f32", "f64", "m128",
    "unknown", "ptr", "ref", "array",
];

pub fn is_valid_type_key(s: &str) -> bool {
    if s.is_empty() || RESERVED_TYPE_KEYS.contains(&s) {
        return false;
    }
    for seg in s.split("::") {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    true
}

/// Proper x64 (or explicit pointer-size) TIL size & alignment solver.
/// Fixes idb-rs's default addr_size=4 fallback when TILSectionHeader::cn is None on 64-bit IDBs.
pub struct X64TilSolver<'a> {
    pub section: &'a TILSection,
    pub ptr_size: u64,
    by_name: HashMap<String, usize>,
    by_ord: HashMap<u32, usize>,
    size_cache: HashMap<usize, Option<u64>>,
    align_cache: HashMap<usize, Option<u64>>,
    visiting: HashSet<usize>,
}

impl<'a> X64TilSolver<'a> {
    pub fn new(section: &'a TILSection, ptr_size: u64) -> Self {
        let mut by_name = HashMap::with_capacity(section.types.len());
        let mut by_ord = HashMap::with_capacity(section.types.len());
        for (idx, ty) in section.types.iter().enumerate() {
            let name = ty.name.as_utf8_lossy().into_owned();
            // Prefer non-empty definitions if duplicate names exist
            let is_non_empty = !matches!(&ty.tinfo.type_variant, TypeVariant::Struct(u) if u.members.is_empty());
            if is_non_empty || !by_name.contains_key(&name) {
                by_name.insert(name, idx);
            }
            if ty.ordinal != 0 {
                if let Ok(o32) = u32::try_from(ty.ordinal) {
                    by_ord.insert(o32, idx);
                }
            }
        }
        Self {
            section,
            ptr_size,
            by_name,
            by_ord,
            size_cache: HashMap::new(),
            align_cache: HashMap::new(),
            visiting: HashSet::new(),
        }
    }

    pub fn lookup_name(&self, name: &str) -> Option<usize> {
        self.by_name.get(name).copied()
    }

    pub fn resolve_ref(&self, rv: &TyperefValue) -> Option<usize> {
        match rv {
            TyperefValue::Name(Some(n)) => self.by_name.get(n.as_utf8_lossy().as_ref()).copied(),
            TyperefValue::Name(None) => None,
            TyperefValue::Ordinal(o) => self.by_ord.get(o).copied(),
        }
    }

    pub fn resolve_ref_name(&self, rv: &TyperefValue) -> Option<String> {
        match rv {
            TyperefValue::Name(Some(n)) => Some(n.as_utf8_lossy().into_owned()),
            TyperefValue::Name(None) => None,
            TyperefValue::Ordinal(o) => self
                .by_ord
                .get(o)
                .map(|&idx| self.section.types[idx].name.as_utf8_lossy().into_owned()),
        }
    }

    pub fn size_of_idx(&mut self, idx: usize) -> Option<u64> {
        if let Some(&cached) = self.size_cache.get(&idx) {
            return cached;
        }
        if !self.visiting.insert(idx) {
            return None;
        }
        let ty = &self.section.types[idx].tinfo;
        let res = self.size_of_type(ty);
        self.visiting.remove(&idx);
        self.size_cache.insert(idx, res);
        res
    }

    pub fn align_of_idx(&mut self, idx: usize) -> Option<u64> {
        if let Some(&cached) = self.align_cache.get(&idx) {
            return cached;
        }
        if !self.visiting.insert(idx) {
            return None;
        }
        let ty = &self.section.types[idx].tinfo;
        let res = self.align_of_type(ty);
        self.visiting.remove(&idx);
        self.align_cache.insert(idx, res);
        res
    }

    pub fn size_of_type(&mut self, ty: &Type) -> Option<u64> {
        Some(match &ty.type_variant {
            TypeVariant::Basic(b) => match b {
                Basic::Void => 0,
                Basic::Char | Basic::SegReg => 1,
                Basic::Bool => self.section.header.size_bool.get() as u64,
                Basic::Short { .. } => self.section.sizeof_short().get() as u64,
                Basic::Int { .. } => self.section.header.size_int.get() as u64,
                Basic::Long { .. } => self.section.sizeof_long().get() as u64,
                Basic::LongLong { .. } => self.section.sizeof_long_long().get() as u64,
                Basic::IntSized { bytes, .. } | Basic::BoolSized { bytes } => bytes.get() as u64,
                Basic::Float { bytes } => bytes.get() as u64,
                Basic::LongDouble => self
                    .section
                    .header
                    .size_long_double
                    .map(|x| x.get() as u64)
                    .unwrap_or(8),
                Basic::Unknown { bytes } => *bytes as u64,
            },
            TypeVariant::Pointer(_) => self.ptr_size,
            TypeVariant::Function(_) => 0,
            TypeVariant::Array(arr) => {
                let elem_sz = self.size_of_type(&arr.elem_type)?;
                let cnt = arr.nelem.map(|n| n.get() as u64).unwrap_or(0);
                elem_sz.checked_mul(cnt)?
            }
            TypeVariant::Typeref(tr) => {
                let idx = self.resolve_ref(&tr.typeref_value)?;
                self.size_of_idx(idx)?
            }
            TypeVariant::Enum(e) => e
                .storage_size
                .or(self.section.header.size_enum)
                .map(|x| x.get() as u64)
                .unwrap_or(4),
            TypeVariant::Bitfield(bf) => bf.nbytes.get() as u64,
            TypeVariant::Struct(u) => self.layout_struct(u).0?,
            TypeVariant::Union(u) => {
                if u.members.is_empty() {
                    return Some(0);
                }
                let mut max_sz = 0u64;
                let mut max_al = u.alignment.map(|x| x.get() as u64).unwrap_or(1);
                for m in &u.members {
                    let s = self.size_of_type(&m.member_type)?;
                    let a = self.align_of_type(&m.member_type).unwrap_or(1);
                    max_sz = max_sz.max(s);
                    max_al = max_al.max(a);
                }
                if u.is_unaligned {
                    max_sz
                } else {
                    align_up(max_sz, max_al)
                }
            }
        })
    }

    pub fn align_of_type(&mut self, ty: &Type) -> Option<u64> {
        Some(match &ty.type_variant {
            TypeVariant::Basic(_) | TypeVariant::Enum(_) | TypeVariant::Bitfield(_) => {
                self.size_of_type(ty)?.clamp(1, 16)
            }
            TypeVariant::Pointer(_) => self.ptr_size,
            TypeVariant::Function(_) => 1,
            TypeVariant::Array(arr) => self.align_of_type(&arr.elem_type).unwrap_or(1),
            TypeVariant::Typeref(tr) => {
                let idx = self.resolve_ref(&tr.typeref_value)?;
                self.align_of_idx(idx).unwrap_or(1)
            }
            TypeVariant::Struct(u) | TypeVariant::Union(u) => {
                if u.is_unaligned {
                    return Some(1);
                }
                let mut al = u
                    .alignment
                    .or(u.effective_alignment)
                    .map(|x| x.get() as u64)
                    .unwrap_or(1);
                for m in &u.members {
                    let ma = m
                        .alignment
                        .map(|x| x.get() as u64)
                        .or_else(|| self.align_of_type(&m.member_type))
                        .unwrap_or(1);
                    al = al.max(ma);
                }
                al.clamp(1, 16)
            }
        })
    }

    /// Compute total size, overall alignment, and per-member (byte_offset, byte_size) for a UDT struct.
    pub fn layout_struct(&mut self, u: &UDT) -> (Option<u64>, u64, Vec<(usize, u64, Option<u64>)>) {
        if u.members.is_empty() {
            return (Some(0), 1, Vec::new());
        }
        let mut off = 0u64;
        let mut max_align = u
            .alignment
            .or(u.effective_alignment)
            .map(|x| x.get() as u64)
            .unwrap_or(1);
        let mut entries: Vec<(usize, u64, Option<u64>)> = Vec::with_capacity(u.members.len());
        let mut valid_total = true;

        let mut i = 0usize;
        while i < u.members.len() {
            let m = &u.members[i];
            if let TypeVariant::Bitfield(bf) = m.member_type.type_variant {
                let storage = bf.nbytes.get() as u64;
                let al = if u.is_unaligned { 1 } else { storage.clamp(1, 8) };
                max_align = max_align.max(al);
                off = align_up(off, al);
                let unit_off = off;
                let mut bits = bf.width as u32;
                entries.push((i, unit_off, Some(storage)));
                i += 1;
                while i < u.members.len() {
                    if let TypeVariant::Bitfield(bf2) = u.members[i].member_type.type_variant {
                        if bf2.nbytes == bf.nbytes && bits + bf2.width as u32 <= (storage as u32) * 8 {
                            bits += bf2.width as u32;
                            entries.push((i, unit_off, Some(storage)));
                            i += 1;
                            continue;
                        }
                    }
                    break;
                }
                off += storage;
                continue;
            }

            let msz = self.size_of_type(&m.member_type);
            let mal = if u.is_unaligned || m.is_unaligned {
                1
            } else {
                let a1 = m.alignment.map(|x| x.get() as u64);
                let a2 = self.align_of_type(&m.member_type);
                match (a1, a2) {
                    (Some(x), Some(y)) => x.max(y),
                    (Some(x), None) | (None, Some(x)) => x,
                    (None, None) => 1,
                }
                .clamp(1, 16)
            };
            max_align = max_align.max(mal);
            off = align_up(off, mal);
            entries.push((i, off, msz));
            if let Some(s) = msz {
                off += s;
            } else {
                valid_total = false;
            }
            i += 1;
        }

        if let Some(pad) = u.extra_padding {
            off += pad;
        }
        let total = if valid_total {
            if u.is_unaligned {
                Some(off)
            } else {
                Some(align_up(off, max_align))
            }
        } else {
            None
        };
        (total, max_align, entries)
    }

    /// Classify whether a named TIL UDT (struct, union, or typeref) returns via MSVC x64 hidden SRET.
    ///
    /// Under the MSVC x64 calling convention, a 1/2/4/8-byte UDT is returned in RAX
    /// ONLY if it is a trivial C++ aggregate (no user-defined constructor, destructor,
    /// or copy assignment operator; no private/protected non-static data members; no
    /// base classes; no virtual functions). Because IDA TIL struct/union entries do not
    /// record C++ constructors, destructors, copy-assignment operators, or access
    /// specifiers, we must NEVER infer RAX return from size alone.
    pub fn classify_udt_return(&mut self, cpp_name: &str) -> UdtReturnClass {
        if let Some(known) = classify_known_non_trivial_udt_return(cpp_name) {
            return known;
        }
        let Some(start_idx) = self.lookup_name(cpp_name) else {
            return UdtReturnClass::Unknown;
        };
        classify_udt_return_from_graph(start_idx, |idx| {
            let entry = self.section.types.get(idx)?;
            let name = entry.name.as_utf8_lossy().into_owned();
            let summary = match &entry.tinfo.type_variant {
                TypeVariant::Typeref(tr) => match self.resolve_ref(&tr.typeref_value) {
                    Some(next_idx) => UdtKindSummary::Typeref(next_idx),
                    None => match self.resolve_ref_name(&tr.typeref_value) {
                        Some(ref_name) => UdtKindSummary::UnresolvedTyperef(ref_name),
                        None => UdtKindSummary::Other,
                    },
                },
                TypeVariant::Struct(u) => {
                    if u.members.is_empty() {
                        UdtKindSummary::Struct {
                            non_empty: false,
                            size: None,
                            has_vft: false,
                            has_base: false,
                        }
                    } else {
                        let has_vft = u.members.iter().any(|m| {
                            m.is_vft
                                || m.name
                                    .as_ref()
                                    .map(|n| {
                                        let s = n.as_utf8_lossy();
                                        s.contains("vftable")
                                            || s.contains("vtable")
                                            || s == "__vftable"
                                    })
                                    .unwrap_or(false)
                        });
                        let has_base = u.members.iter().any(|m| m.is_baseclass);
                        let size = self.size_of_idx(idx);
                        UdtKindSummary::Struct {
                            non_empty: true,
                            size,
                            has_vft,
                            has_base,
                        }
                    }
                }
                TypeVariant::Union(u) => {
                    let non_empty = !u.members.is_empty();
                    let size = if non_empty { self.size_of_idx(idx) } else { None };
                    UdtKindSummary::Union { non_empty, size }
                }
                _ => UdtKindSummary::Other,
            };
            Some((Some(name), summary))
        })
    }

    pub fn format_type_display(&self, ty: &Type) -> String {
        match &ty.type_variant {
            TypeVariant::Basic(b) => match b {
                Basic::Void => "void".into(),
                Basic::Char => "char".into(),
                Basic::Bool => "bool".into(),
                Basic::Short { is_signed } => if *is_signed == Some(false) { "u16" } else { "i16" }.into(),
                Basic::Int { is_signed } => if *is_signed == Some(false) { "u32" } else { "i32" }.into(),
                Basic::Long { is_signed } => if *is_signed == Some(false) { "u32" } else { "i32" }.into(),
                Basic::LongLong { is_signed } => if *is_signed == Some(false) { "u64" } else { "i64" }.into(),
                Basic::IntSized { bytes, is_signed } => {
                    let bits = bytes.get() as u32 * 8;
                    let pref = if *is_signed == Some(false) { 'u' } else { 'i' };
                    format!("{}{}", pref, bits)
                }
                Basic::BoolSized { bytes } => format!("bool{}", bytes.get() as u32 * 8),
                Basic::Float { bytes } => if bytes.get() == 4 { "f32" } else { "f64" }.into(),
                Basic::LongDouble => "f64".into(),
                Basic::SegReg => "u16".into(),
                Basic::Unknown { bytes } => format!("unknown{}", bytes),
            },
            TypeVariant::Pointer(p) => format!("{}*", self.format_type_display(&p.typ)),
            TypeVariant::Array(a) => {
                let n = a.nelem.map(|x| x.get()).unwrap_or(0);
                format!("{}[{}]", self.format_type_display(&a.elem_type), n)
            }
            TypeVariant::Typeref(tr) => self
                .resolve_ref_name(&tr.typeref_value)
                .unwrap_or_else(|| "unknown".into()),
            TypeVariant::Struct(_) => "struct".into(),
            TypeVariant::Union(_) => "union".into(),
            TypeVariant::Enum(_) => "enum".into(),
            TypeVariant::Function(_) => "fn".into(),
            TypeVariant::Bitfield(bf) => format!("bitfield<{}:{}>", bf.nbytes.get(), bf.width),
        }
    }

    /// Convert a TIL type to a guaranteed-valid civ6-symdb/1.0 `type_expr`,
    /// only referencing type keys present in `allowed_keys`.
    pub fn to_symdb_type_expr(&self, ty: &Type, allowed_keys: &HashSet<String>) -> String {
        match &ty.type_variant {
            TypeVariant::Basic(b) => match b {
                Basic::Void => "void".into(),
                Basic::Char => "i8".into(),
                Basic::Bool | Basic::BoolSized { .. } => "bool".into(),
                Basic::Short { is_signed } => if *is_signed == Some(false) { "u16" } else { "i16" }.into(),
                Basic::Int { is_signed } | Basic::Long { is_signed } => {
                    if *is_signed == Some(false) { "u32" } else { "i32" }.into()
                }
                Basic::LongLong { is_signed } => {
                    if *is_signed == Some(false) { "u64" } else { "i64" }.into()
                }
                Basic::IntSized { bytes, is_signed } => {
                    let pref = if *is_signed == Some(false) { 'u' } else { 'i' };
                    match bytes.get() {
                        1 => format!("{}8", pref),
                        2 => format!("{}16", pref),
                        4 => format!("{}32", pref),
                        8 => format!("{}64", pref),
                        16 => "m128".into(),
                        _ => "unknown".into(),
                    }
                }
                Basic::Float { bytes } => match bytes.get() {
                    4 => "f32".into(),
                    8 => "f64".into(),
                    _ => "unknown".into(),
                },
                Basic::LongDouble => "f64".into(),
                Basic::SegReg => "u16".into(),
                Basic::Unknown { bytes } => match bytes {
                    1 => "u8".into(),
                    2 => "u16".into(),
                    4 => "u32".into(),
                    8 => "u64".into(),
                    16 => "m128".into(),
                    _ => "unknown".into(),
                },
            },
            TypeVariant::Pointer(p) => {
                let inner = self.to_symdb_type_expr(&p.typ, allowed_keys);
                format!("ptr<{}>", inner)
            }
            TypeVariant::Array(a) => {
                if let Some(n) = a.nelem {
                    let inner = self.to_symdb_type_expr(&a.elem_type, allowed_keys);
                    format!("array<{},{}>", inner, n.get())
                } else {
                    "unknown".into()
                }
            }
            TypeVariant::Typeref(tr) => {
                if let Some(name) = self.resolve_ref_name(&tr.typeref_value) {
                    if allowed_keys.contains(&name) {
                        return name;
                    }
                    // If it's a typedef to a primitive or enum, unwrap once
                    if let Some(idx) = self.resolve_ref(&tr.typeref_value) {
                        match &self.section.types[idx].tinfo.type_variant {
                            TypeVariant::Enum(e) => return enum_underlying_prim(e, self.section).into(),
                            TypeVariant::Basic(_) | TypeVariant::Pointer(_) => {
                                return self.to_symdb_type_expr(&self.section.types[idx].tinfo, allowed_keys);
                            }
                            _ => {}
                        }
                    }
                }
                "unknown".into()
            }
            TypeVariant::Enum(e) => enum_underlying_prim(e, self.section).into(),
            TypeVariant::Bitfield(bf) => match bf.nbytes.get() {
                1 => "u8".into(),
                2 => "u16".into(),
                4 => "u32".into(),
                8 => "u64".into(),
                _ => "u32".into(),
            },
            _ => "unknown".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdtReturnClass {
    Sret,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdtKindSummary {
    Struct {
        non_empty: bool,
        size: Option<u64>,
        has_vft: bool,
        has_base: bool,
    },
    Union {
        non_empty: bool,
        size: Option<u64>,
    },
    Typeref(usize),
    UnresolvedTyperef(String),
    Other,
}

/// Pure classifier for an indexed TIL type graph (testable without an `.i64` binary).
pub fn classify_udt_return_from_graph<F>(start_idx: usize, mut describe: F) -> UdtReturnClass
where
    F: FnMut(usize) -> Option<(Option<String>, UdtKindSummary)>,
{
    let mut visited = HashSet::new();
    let mut cur = start_idx;
    loop {
        if !visited.insert(cur) {
            return UdtReturnClass::Unknown;
        }
        let Some((name_opt, summary)) = describe(cur) else {
            return UdtReturnClass::Unknown;
        };
        if let Some(ref name) = name_opt {
            if let Some(known) = classify_known_non_trivial_udt_return(name) {
                return known;
            }
        }
        match summary {
            UdtKindSummary::Typeref(next_idx) => {
                cur = next_idx;
            }
            UdtKindSummary::UnresolvedTyperef(ref_name) => {
                return classify_known_non_trivial_udt_return(&ref_name)
                    .unwrap_or(UdtReturnClass::Unknown);
            }
            UdtKindSummary::Struct {
                non_empty,
                size,
                has_vft,
                has_base,
            } => {
                if !non_empty {
                    return UdtReturnClass::Unknown;
                }
                let Some(sz) = size else {
                    return UdtReturnClass::Unknown;
                };
                if sz == 0 {
                    return UdtReturnClass::Unknown;
                }
                if sz > 8 || has_vft || has_base || !matches!(sz, 1 | 2 | 4 | 8) {
                    return UdtReturnClass::Sret;
                }
                // 1/2/4/8-byte TIL structs without vftable/base may still have user-defined
                // constructors or private members (which force hidden SRET on MSVC x64).
                return UdtReturnClass::Unknown;
            }
            UdtKindSummary::Union { non_empty, size } => {
                if !non_empty {
                    return UdtReturnClass::Unknown;
                }
                let Some(sz) = size else {
                    return UdtReturnClass::Unknown;
                };
                if sz == 0 {
                    return UdtReturnClass::Unknown;
                }
                if sz > 8 || !matches!(sz, 1 | 2 | 4 | 8) {
                    return UdtReturnClass::Sret;
                }
                return UdtReturnClass::Unknown;
            }
            UdtKindSummary::Other => return UdtReturnClass::Unknown,
        }
    }
}

/// Known non-trivial STL and Civ6 engine UDTs that always return via hidden SRET
/// under MSVC x64 (including 4/8-byte types with user-defined constructors/bases).
pub fn classify_known_non_trivial_udt_return(cpp_name: &str) -> Option<UdtReturnClass> {
    if cpp_name.starts_with("std::")
        || cpp_name.starts_with("eastl::")
        || cpp_name.contains("Localization::String")
        || cpp_name.contains("FAutoVariable")
        || cpp_name.contains("basic_string")
        || cpp_name.contains("vector<")
        || cpp_name.contains("shared_ptr<")
        || cpp_name.contains("unique_ptr<")
        || cpp_name == "GameCore::PlotCoord"
        || cpp_name == "GameCore::Player::ComponentID"
        || cpp_name == "GameCore::Player::CityID"
        || cpp_name.contains("FixedPointT<")
    {
        return Some(UdtReturnClass::Sret);
    }
    None
}

fn align_up(v: u64, align: u64) -> u64 {
    let a = align.max(1);
    let rem = v % a;
    if rem == 0 { v } else { v + (a - rem) }
}

pub fn enum_underlying_prim(e: &idb_rs::til::r#enum::Enum, section: &TILSection) -> &'static str {
    let sz = e
        .storage_size
        .or(section.header.size_enum)
        .map(|x| x.get())
        .unwrap_or(4);
    let unsigned = e.is_unsigned && !e.is_signed;
    match (sz, unsigned) {
        (1, false) => "i8",
        (1, true) => "u8",
        (2, false) => "i16",
        (2, true) => "u16",
        (8, false) => "i64",
        (8, true) => "u64",
        (_, true) => "u32",
        _ => "i32",
    }
}

#[derive(Serialize)]
pub struct TilCatalogOut {
    pub ptr_size: u64,
    pub struct_count: usize,
    pub enum_count: usize,
    pub structs: BTreeMap<String, TilCatalogStruct>,
    pub enums: BTreeMap<String, TilCatalogEnum>,
}

#[derive(Serialize)]
pub struct TilCatalogStruct {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub align: u64,
    pub fields: Vec<TilCatalogField>,
}

#[derive(Serialize)]
pub struct TilCatalogField {
    pub name: String,
    pub offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub type_display: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_base: bool,
}

#[derive(Serialize)]
pub struct TilCatalogEnum {
    pub underlying: String,
    pub values: BTreeMap<String, i64>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum SymdbTypeEntry {
    Struct {
        kind: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        display: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        align: Option<u64>,
        fields: Vec<SymdbField>,
    },
    Enum {
        kind: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        display: Option<String>,
        underlying: String,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        values: BTreeMap<String, i64>,
    },
}

#[derive(Serialize)]
pub struct SymdbField {
    pub name: String,
    pub offset: u64,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// Extract standalone full TIL catalog (all non-empty structs & enums with x64 offsets)
/// AND curated clean non-template game types for civ6-symdb/1.0 `types{}`.
pub fn extract_til_types(
    solver: &mut X64TilSolver<'_>,
) -> (TilCatalogOut, BTreeMap<String, SymdbTypeEntry>) {
    let mut cat_structs: BTreeMap<String, TilCatalogStruct> = BTreeMap::new();
    let mut cat_enums: BTreeMap<String, TilCatalogEnum> = BTreeMap::new();

    // Pass 1: Identify candidate clean game type keys for symdb `types{}`
    let mut allowed_symdb_keys: HashSet<String> = HashSet::new();
    let mut candidate_indices: Vec<(String, usize)> = Vec::new();

    for (idx, ty) in solver.section.types.iter().enumerate() {
        let name = ty.name.as_utf8_lossy().into_owned();
        if !is_valid_type_key(&name) || name.ends_with("_vtbl") || name.starts_with("std::") || name.starts_with('_') {
            continue;
        }
        let is_game_ns = name.starts_with("GameCore::")
            || name.starts_with("GameEffects::")
            || name.starts_with("ForgeUI::")
            || name.starts_with("LuaSystem::")
            || name.starts_with("Localization::")
            || name.starts_with("Data::")
            || name.starts_with("Types::");
        if !is_game_ns {
            continue;
        }
        match &ty.tinfo.type_variant {
            TypeVariant::Struct(u) if !u.members.is_empty() => {
                if allowed_symdb_keys.insert(name.clone()) {
                    candidate_indices.push((name, idx));
                }
            }
            TypeVariant::Enum(_) => {
                if allowed_symdb_keys.insert(name.clone()) {
                    candidate_indices.push((name, idx));
                }
            }
            _ => {}
        }
    }

    // Build full catalog for ALL non-empty structs & enums (excluding huge std:: internals? keep GameCore/engine + non-std)
    for idx in 0..solver.section.types.len() {
        let name = solver.section.types[idx].name.as_utf8_lossy().into_owned();
        if name.is_empty() || name.starts_with("std::") || name.starts_with("_") {
            continue;
        }
        match &solver.section.types[idx].tinfo.type_variant {
            TypeVariant::Struct(u) if !u.members.is_empty() => {
                let u_clone = u.clone();
                let (total_sz, align, layout) = solver.layout_struct(&u_clone);
                let mut fields = Vec::with_capacity(layout.len());
                for (mi, off, msz) in layout {
                    let m = &u_clone.members[mi];
                    let mname = m
                        .name
                        .as_ref()
                        .map(|n| n.as_utf8_lossy().into_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("field_{:X}", off));
                    fields.push(TilCatalogField {
                        name: mname,
                        offset: off,
                        size: msz.filter(|&s| s > 0),
                        type_display: solver.format_type_display(&m.member_type),
                        is_base: m.is_baseclass,
                    });
                }
                cat_structs.insert(
                    name,
                    TilCatalogStruct {
                        kind: "struct".into(),
                        size: total_sz,
                        align,
                        fields,
                    },
                );
            }
            TypeVariant::Enum(e) => {
                let underlying = enum_underlying_prim(e, solver.section).to_string();
                let mut values = BTreeMap::new();
                collect_enum_values(&e.members, &mut values);
                cat_enums.insert(name, TilCatalogEnum { underlying, values });
            }
            _ => {}
        }
    }

    // Pass 2: Build symdb `types{}` entries for curated clean game types
    // Track by-value dependencies to break any pathological cycle before emission (SYM004).
    let mut raw_symdb: BTreeMap<String, SymdbTypeEntry> = BTreeMap::new();
    for (name, idx) in candidate_indices {
        match &solver.section.types[idx].tinfo.type_variant {
            TypeVariant::Struct(u) if !u.members.is_empty() => {
                let u_clone = u.clone();
                let (total_sz, align, layout) = solver.layout_struct(&u_clone);
                // Deduplicate offsets (symdb schema prefers ascending unique-ish offsets; bitfields share offset)
                let mut fields: Vec<SymdbField> = Vec::with_capacity(layout.len());
                let mut seen_offsets: HashSet<u64> = HashSet::new();
                for (mi, off, msz) in layout {
                    if !seen_offsets.insert(off) {
                        continue;
                    }
                    let m = &u_clone.members[mi];
                    let mname = m
                        .name
                        .as_ref()
                        .map(|n| n.as_utf8_lossy().into_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("field_{:X}", off));
                    let mut expr = solver.to_symdb_type_expr(&m.member_type, &allowed_symdb_keys);
                    // Prevent direct self-reference by value
                    if expr == name {
                        expr = "unknown".into();
                    }
                    fields.push(SymdbField {
                        name: mname,
                        offset: off,
                        ty: expr,
                        size: msz.filter(|&s| s > 0),
                    });
                }
                fields.sort_by_key(|f| f.offset);
                raw_symdb.insert(
                    name,
                    SymdbTypeEntry::Struct {
                        kind: "struct".into(),
                        display: None,
                        size: total_sz,
                        align: Some(align.max(1)),
                        fields,
                    },
                );
            }
            TypeVariant::Enum(e) => {
                let underlying = enum_underlying_prim(e, solver.section).to_string();
                let mut values = BTreeMap::new();
                collect_enum_values(&e.members, &mut values);
                raw_symdb.insert(
                    name,
                    SymdbTypeEntry::Enum {
                        kind: "enum".into(),
                        display: None,
                        underlying,
                        values,
                    },
                );
            }
            _ => {}
        }
    }

    // Break any transitive by-value cycle (SYM004 guard)
    break_by_value_cycles(&mut raw_symdb);

    let catalog = TilCatalogOut {
        ptr_size: solver.ptr_size,
        struct_count: cat_structs.len(),
        enum_count: cat_enums.len(),
        structs: cat_structs,
        enums: cat_enums,
    };
    (catalog, raw_symdb)
}

fn collect_enum_values(members: &EnumMembers, out: &mut BTreeMap<String, i64>) {
    match members {
        EnumMembers::Regular(list) => {
            for m in list {
                if let Some(ref n) = m.name {
                    let s = n.as_utf8_lossy().into_owned();
                    if !s.is_empty() {
                        out.insert(s, m.value as i64);
                    }
                }
            }
        }
        EnumMembers::Groups(groups) => {
            for g in groups {
                if let Some(ref n) = g.field.name {
                    let s = n.as_utf8_lossy().into_owned();
                    if !s.is_empty() {
                        out.insert(s, g.field.value as i64);
                    }
                }
                for sf in &g.sub_fields {
                    if let Some(ref n) = sf.name {
                        let s = n.as_utf8_lossy().into_owned();
                        if !s.is_empty() {
                            out.insert(s, sf.value as i64);
                        }
                    }
                }
            }
        }
    }
}

fn direct_by_value_ref(expr: &str) -> Option<&str> {
    if expr.starts_with("ptr<") || expr.starts_with("ref<") {
        return None;
    }
    if let Some(rest) = expr.strip_prefix("array<") {
        if let Some((inner, _)) = rest.rsplit_once(',') {
            return direct_by_value_ref(inner);
        }
        return None;
    }
    if RESERVED_TYPE_KEYS.contains(&expr) {
        None
    } else {
        Some(expr)
    }
}

fn break_by_value_cycles(types: &mut BTreeMap<String, SymdbTypeEntry>) {
    // 3-color DFS; any back-edge field is downgraded to `unknown`.
    let keys: Vec<String> = types.keys().cloned().collect();
    let mut edges: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    for (k, v) in types.iter() {
        if let SymdbTypeEntry::Struct { fields, .. } = v {
            let mut list = Vec::new();
            for (fi, f) in fields.iter().enumerate() {
                if let Some(target) = direct_by_value_ref(&f.ty) {
                    if types.contains_key(target) {
                        list.push((fi, target.to_string()));
                    }
                }
            }
            if !list.is_empty() {
                edges.insert(k.clone(), list);
            }
        }
    }

    let mut color: HashMap<String, u8> = HashMap::new();
    let mut to_break: Vec<(String, usize)> = Vec::new();

    fn dfs(
        node: &str,
        edges: &HashMap<String, Vec<(usize, String)>>,
        color: &mut HashMap<String, u8>,
        to_break: &mut Vec<(String, usize)>,
    ) {
        color.insert(node.to_string(), 1);
        if let Some(adj) = edges.get(node) {
            for (fi, nxt) in adj {
                match color.get(nxt).copied().unwrap_or(0) {
                    1 => to_break.push((node.to_string(), *fi)),
                    0 => dfs(nxt, edges, color, to_break),
                    _ => {}
                }
            }
        }
        color.insert(node.to_string(), 2);
    }

    for k in &keys {
        if color.get(k).copied().unwrap_or(0) == 0 {
            dfs(k, &edges, &mut color, &mut to_break);
        }
    }
    for (k, fi) in to_break {
        if let Some(SymdbTypeEntry::Struct { fields, .. }) = types.get_mut(&k) {
            if let Some(f) = fields.get_mut(fi) {
                f.ty = "unknown".into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_udt_return_struct_sizes_and_traits() {
        let types = vec![
            // 0: 16-byte struct -> Sret
            (
                Some("LargeStruct".to_string()),
                UdtKindSummary::Struct {
                    non_empty: true,
                    size: Some(16),
                    has_vft: false,
                    has_base: false,
                },
            ),
            // 1..4: 1/2/4/8-byte structs without proof -> Unknown
            (
                Some("Pod1".to_string()),
                UdtKindSummary::Struct {
                    non_empty: true,
                    size: Some(1),
                    has_vft: false,
                    has_base: false,
                },
            ),
            (
                Some("Pod2".to_string()),
                UdtKindSummary::Struct {
                    non_empty: true,
                    size: Some(2),
                    has_vft: false,
                    has_base: false,
                },
            ),
            (
                Some("Pod4".to_string()),
                UdtKindSummary::Struct {
                    non_empty: true,
                    size: Some(4),
                    has_vft: false,
                    has_base: false,
                },
            ),
            (
                Some("Pod8".to_string()),
                UdtKindSummary::Struct {
                    non_empty: true,
                    size: Some(8),
                    has_vft: false,
                    has_base: false,
                },
            ),
            // 5: 3-byte non-power-of-two struct -> Sret
            (
                Some("Odd3".to_string()),
                UdtKindSummary::Struct {
                    non_empty: true,
                    size: Some(3),
                    has_vft: false,
                    has_base: false,
                },
            ),
            // 6: 4-byte struct with base class -> Sret
            (
                Some("Derived4".to_string()),
                UdtKindSummary::Struct {
                    non_empty: true,
                    size: Some(4),
                    has_vft: false,
                    has_base: true,
                },
            ),
            // 7: 8-byte struct with vftable -> Sret
            (
                Some("Poly8".to_string()),
                UdtKindSummary::Struct {
                    non_empty: true,
                    size: Some(8),
                    has_vft: true,
                    has_base: false,
                },
            ),
            // 8: empty forward-declared struct -> Unknown
            (
                Some("EmptyFwd".to_string()),
                UdtKindSummary::Struct {
                    non_empty: false,
                    size: Some(16),
                    has_vft: false,
                    has_base: false,
                },
            ),
        ];
        let lookup = |idx: usize| types.get(idx).cloned();

        assert_eq!(classify_udt_return_from_graph(0, lookup), UdtReturnClass::Sret);
        assert_eq!(classify_udt_return_from_graph(1, lookup), UdtReturnClass::Unknown);
        assert_eq!(classify_udt_return_from_graph(2, lookup), UdtReturnClass::Unknown);
        assert_eq!(classify_udt_return_from_graph(3, lookup), UdtReturnClass::Unknown);
        assert_eq!(classify_udt_return_from_graph(4, lookup), UdtReturnClass::Unknown);
        assert_eq!(classify_udt_return_from_graph(5, lookup), UdtReturnClass::Sret);
        assert_eq!(classify_udt_return_from_graph(6, lookup), UdtReturnClass::Sret);
        assert_eq!(classify_udt_return_from_graph(7, lookup), UdtReturnClass::Sret);
        assert_eq!(classify_udt_return_from_graph(8, lookup), UdtReturnClass::Unknown);
    }

    #[test]
    fn classify_udt_return_union_and_typeref_unwrap_and_cycle() {
        let types = vec![
            // 0: 16-byte Union -> Sret
            (
                Some("BigUnion".to_string()),
                UdtKindSummary::Union {
                    non_empty: true,
                    size: Some(16),
                },
            ),
            // 1: 8-byte Union -> Unknown (not proven trivial)
            (
                Some("SmallUnion".to_string()),
                UdtKindSummary::Union {
                    non_empty: true,
                    size: Some(8),
                },
            ),
            // 2: 6-byte Union (non-power-of-two) -> Sret
            (
                Some("OddUnion".to_string()),
                UdtKindSummary::Union {
                    non_empty: true,
                    size: Some(6),
                },
            ),
            // 3: Typeref -> 0 (BigUnion) -> Sret
            (Some("AliasToBigUnion".to_string()), UdtKindSummary::Typeref(0)),
            // 4: Chained Typeref -> 3 -> 0 -> Sret
            (Some("Alias2".to_string()), UdtKindSummary::Typeref(3)),
            // 5: Typeref -> 1 (SmallUnion) -> Unknown
            (Some("AliasToSmallUnion".to_string()), UdtKindSummary::Typeref(1)),
            // 6 <-> 7: Typeref cycle -> Unknown (terminates safely)
            (Some("CycleA".to_string()), UdtKindSummary::Typeref(7)),
            (Some("CycleB".to_string()), UdtKindSummary::Typeref(6)),
            // 8: Unresolved typeref to known non-trivial UDT -> Sret
            (
                Some("FixedAlias".to_string()),
                UdtKindSummary::UnresolvedTyperef("Math::FixedPointT<8>".to_string()),
            ),
        ];
        let lookup = |idx: usize| types.get(idx).cloned();

        assert_eq!(classify_udt_return_from_graph(0, lookup), UdtReturnClass::Sret);
        assert_eq!(classify_udt_return_from_graph(1, lookup), UdtReturnClass::Unknown);
        assert_eq!(classify_udt_return_from_graph(2, lookup), UdtReturnClass::Sret);
        assert_eq!(classify_udt_return_from_graph(3, lookup), UdtReturnClass::Sret);
        assert_eq!(classify_udt_return_from_graph(4, lookup), UdtReturnClass::Sret);
        assert_eq!(classify_udt_return_from_graph(5, lookup), UdtReturnClass::Unknown);
        assert_eq!(classify_udt_return_from_graph(6, lookup), UdtReturnClass::Unknown);
        assert_eq!(classify_udt_return_from_graph(8, lookup), UdtReturnClass::Sret);
    }

    #[test]
    fn classify_known_non_trivial_udt_fixedpoint_and_city_id() {
        assert_eq!(
            classify_known_non_trivial_udt_return("FixedPointT<8>"),
            Some(UdtReturnClass::Sret)
        );
        assert_eq!(
            classify_known_non_trivial_udt_return("GameCore::FixedPointT<8,int>"),
            Some(UdtReturnClass::Sret)
        );
        assert_eq!(
            classify_known_non_trivial_udt_return("GameCore::Player::CityID"),
            Some(UdtReturnClass::Sret)
        );
        assert_eq!(
            classify_known_non_trivial_udt_return("GameCore::SomeOpaquePod"),
            None
        );
    }
}
