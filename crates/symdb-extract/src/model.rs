use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct SymDb {
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    pub binary: BinaryInfo,
    pub strings: Vec<String>,
    pub types: BTreeMap<String, serde_json::Value>,
    pub functions: Vec<FunctionEntry>,
    pub vtables: Vec<VtableEntry>,
    pub globals: Vec<GlobalEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BinaryInfo {
    pub module_id: String,
    pub module: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game_version: Option<String>,
    pub arch: String,
    pub abi: String,
    pub sha256: String,
    pub size_of_image: u32,
    pub pe_timestamp: u32,
    pub pdata_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    pub sections: Vec<SectionInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub rva: u32,
    pub vsize: u32,
    pub perms: String,
}

impl SectionInfo {
    pub fn end(&self) -> u32 {
        self.rva.saturating_add(self.vsize)
    }
    pub fn is_exec(&self) -> bool {
        self.perms.as_bytes().get(2) == Some(&b'x')
    }
    pub fn is_read_non_exec(&self) -> bool {
        self.perms.as_bytes().first() == Some(&b'r') && !self.is_exec()
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ExternalRef {
    pub module: String,
    pub symbol: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AliasEntry {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mangled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ChunkEntry {
    pub rva: u32,
    pub size: u32,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HookInfo {
    pub reloc_bytes: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_in_prolog: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rip_rel_offsets: Vec<u32>,
    pub safe: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionEntry {
    pub rva: u32,
    pub size: u32,
    pub name: String,
    pub named: bool,
    pub source: String,
    pub confidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mangled: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<AliasEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub this_adj: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<ChunkEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook: Option<HookInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalRef>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub str_refs: Vec<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VtableSlot {
    pub index: usize,
    pub rva: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_unlisted: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VtableEntry {
    pub rva: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mangled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub this_offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtti_col_rva: Option<u32>,
    pub source: String,
    pub confidence: String,
    pub slots: Vec<VtableSlot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlobalEntry {
    pub rva: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mangled: Option<String>,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalRef>,
    pub source: String,
    pub confidence: String,
}

impl SymDb {
    /// Sort all arrays canonically and compute SHA-256 matching tools/symdb_check.py.
    pub fn finalize(&mut self) -> Result<(), serde_json::Error> {
        self.binary.dependencies.sort();
        self.binary.dependencies.dedup();
        self.binary.sections.sort_by_key(|s| s.rva);

        self.functions.sort_by_key(|f| f.rva);
        for f in &mut self.functions {
            f.chunks.sort_by_key(|c| c.rva);
            f.str_refs.sort_unstable();
            f.str_refs.dedup();
        }
        self.vtables.sort_by_key(|v| v.rva);
        for v in &mut self.vtables {
            v.slots.sort_by_key(|s| s.index);
        }
        self.globals.sort_by_key(|g| g.rva);

        self.content_sha256 = None;
        // Convert to serde_json::Value (BTreeMap-backed sorted keys) and compact serialize
        // so the SHA-256 matches Python's json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False).
        let val = serde_json::to_value(&*self)?;
        let canonical = serde_json::to_string(&val)?;
        let digest = Sha256::digest(canonical.as_bytes());
        self.content_sha256 = Some(hex_lower(&digest));
        Ok(())
    }
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn find_section<'a>(sections: &'a [SectionInfo], rva: u32) -> Option<&'a SectionInfo> {
    let idx = sections.partition_point(|s| s.rva <= rva);
    if idx == 0 {
        return None;
    }
    let s = &sections[idx - 1];
    if rva < s.end() {
        Some(s)
    } else {
        None
    }
}
