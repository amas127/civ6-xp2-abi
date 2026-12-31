#!/usr/bin/env python3
"""Standalone validator for Civ VI SymDB v1.0 files (civ6-symdb/1.0).

Enforces SYM001-SYM008 on a single-binary *.symdb.json file without parsing C++
headers (C++ ABI/layout contract checks live in check_symdb_contracts.py;
multi-pass merge/conflict checks live in symdb_merge.py).

Zero external dependencies (Python 3 stdlib only, Linux-native).

Exit codes (strict precedence):
  1 - One or more ERROR diagnostics
  2 - Zero ERRORs, one or more WARN diagnostics promoted via --warn-as-error
  0 - Pass (non-promoted warnings may still be printed)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Contract constants & compiled regexes
# ---------------------------------------------------------------------------

SCHEMA_RE = re.compile(r"^civ6-symdb/1\.[0-9]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MODULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
PERMS_RE = re.compile(r"^[r-][w-][x-]$")
HEX_MASK_RE = re.compile(r"^0x[0-9a-fA-F]+$")
TYPE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*$")
IDA_MANGLED_POLLUTION_RE = re.compile(r"^(?:(\?.*(?:Z|@))|(_Z.*))_[0-9]+$")
MANGLED_START_RE = re.compile(r"^[?_A-Za-z]")

PRIMITIVES: Set[str] = {
    "void", "bool",
    "i8", "i16", "i32", "i64",
    "u8", "u16", "u32", "u64",
    "f32", "f64", "m128", "unknown",
}
INT_PRIMITIVES: Set[str] = {"i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64"}
RESERVED_TYPE_KEYWORDS: Set[str] = PRIMITIVES | {"ptr", "ref", "array"}

CONFIDENCES: Set[str] = {"auto", "inferred", "verified"}
SOURCES: Set[str] = {
    "pdata", "export", "import", "rtti", "disasm", "pdb", "ghidra", "ida",
    "binja", "bindiff", "lua", "legacy_v4", "manual",
}
FN_ROLES: Set[str] = {"normal", "thunk", "adjustor", "vtordisp", "import_thunk", "purecall"}
CHUNK_KINDS: Set[str] = {"cold", "funclet", "chained"}
SLOT_KINDS: Set[str] = {"normal", "purecall", "adjustor", "vtordisp", "deleting_dtor"}
GLOBAL_KINDS: Set[str] = {"data", "guid", "iat", "delay_iat", "tls", "rtti", "const"}
ABI_CC: Set[str] = {"win64", "vectorcall"}
ABI_RET_KINDS: Set[str] = {"void", "int", "float", "ptr", "sret"}
ABI_PARAM_ROLES: Set[str] = {"this", "sret", "arg"}
ABI_PARAM_KINDS: Set[str] = {"ptr", "int", "float", "udt"}
ABI_PARAM_PASS: Set[str] = {"reg_gpr", "reg_xmm", "stack", "by_hidden_ptr"}

ALL_WARN_RULES: Set[str] = {"SYM006", "SYM008"}


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------

@dataclass
class Diagnostic:
    rule: str
    severity: str  # "ERROR" or "WARN"
    path: str
    message: str


def canonical_content_sha256(doc: Dict[str, Any]) -> str:
    """Compute SHA-256 over canonical JSON payload excluding content_sha256."""
    payload = {k: v for k, v in doc.items() if k != "content_sha256"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# LL(1) Type Expression Parser
# Grammar:
#   type_expr := prim | type_key | ("ptr" | "ref") "<" type_expr ">" | "array<" type_expr "," [0-9]+ ">"
# ---------------------------------------------------------------------------

class TypeExprError(Exception):
    pass


class _TypeParser:
    def __init__(self, text: str) -> None:
        self.s = text
        self.n = len(text)
        self.pos = 0

    def parse(self) -> Tuple[str, Set[str], Set[str]]:
        """Return (root_kind, all_referenced_type_keys, direct_by_value_type_keys)."""
        all_refs: Set[str] = set()
        val_refs: Set[str] = set()
        root_kind = self._parse_expr(all_refs, val_refs, in_indirection=False)
        if self.pos != self.n:
            raise TypeExprError(f"unexpected trailing characters at {self.pos}: {self.s[self.pos:]!r}")
        return root_kind, all_refs, val_refs

    def _peek(self) -> str:
        return self.s[self.pos] if self.pos < self.n else ""

    def _consume(self, ch: str) -> None:
        if not self.s.startswith(ch, self.pos):
            raise TypeExprError(f"expected {ch!r} at {self.pos} in {self.s!r}")
        self.pos += len(ch)

    def _read_ident(self) -> str:
        start = self.pos
        while self.pos < self.n and (self.s[self.pos].isalnum() or self.s[self.pos] in ("_", ":")):
            self.pos += 1
        ident = self.s[start : self.pos]
        if not ident:
            raise TypeExprError(f"expected identifier at {start} in {self.s!r}")
        return ident

    def _parse_expr(
        self,
        all_refs: Set[str],
        val_refs: Set[str],
        in_indirection: bool,
    ) -> str:
        ident = self._read_ident()

        if ident in ("ptr", "ref"):
            self._consume("<")
            self._parse_expr(all_refs, val_refs, in_indirection=True)
            self._consume(">")
            return ident

        if ident == "array":
            self._consume("<")
            self._parse_expr(all_refs, val_refs, in_indirection=in_indirection)
            self._consume(",")
            start = self.pos
            while self.pos < self.n and self.s[self.pos].isdigit():
                self.pos += 1
            num = self.s[start : self.pos]
            if not num:
                raise TypeExprError(f"expected base-10 non-negative integer array count at {start} in {self.s!r}")
            self._consume(">")
            return "array"

        if ident in PRIMITIVES:
            if self._peek() == "<":
                raise TypeExprError(f"primitive {ident!r} cannot take type arguments in {self.s!r}")
            return "primitive"

        if not TYPE_KEY_RE.match(ident):
            raise TypeExprError(f"invalid type_key {ident!r} in {self.s!r}")
        if self._peek() == "<":
            raise TypeExprError(f"type_key {ident!r} cannot use template angle brackets in {self.s!r}")

        all_refs.add(ident)
        if not in_indirection:
            val_refs.add(ident)
        return "type_key"


def parse_type_expr(expr: str) -> Tuple[str, Set[str], Set[str]]:
    if not isinstance(expr, str) or not expr:
        raise TypeExprError("type expression must be a non-empty string")
    return _TypeParser(expr).parse()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _check_allowed_keys(
    diags: List[Diagnostic],
    obj: Dict[str, Any],
    allowed: Set[str],
    required: Set[str],
    path: str,
) -> bool:
    ok = True
    for k in required:
        if k not in obj:
            diags.append(Diagnostic("SYM001", "ERROR", path, f"missing required key {k!r}"))
            ok = False
    for k in obj:
        if k not in allowed:
            diags.append(Diagnostic("SYM001", "ERROR", path, f"unknown key {k!r}"))
            ok = False
    return ok


def _check_mangled_syntax(
    diags: List[Diagnostic],
    mangled: str,
    path: str,
    deep_mangled: bool,
    deep_parser: Any,
) -> None:
    if not mangled:
        return
    if any(ord(c) < 0x20 or ord(c) >= 0x7F or c.isspace() for c in mangled):
        diags.append(Diagnostic("SYM007", "ERROR", path, f"mangled name contains whitespace/non-ASCII: {mangled!r}"))
        return
    if IDA_MANGLED_POLLUTION_RE.search(mangled):
        diags.append(Diagnostic("SYM007", "ERROR", path, f"mangled name has IDA duplicate suffix: {mangled!r}"))
        return
    if not MANGLED_START_RE.match(mangled):
        diags.append(Diagnostic("SYM007", "ERROR", path, f"mangled name has invalid leading character: {mangled!r}"))
        return
    if deep_mangled and mangled.startswith("?") and not mangled.startswith("??_"):
        # Deep check applies to MSVC function mangled names (exclude vtables/RTTI ??_7 / ??_R / ??_C).
        if deep_parser is not None:
            try:
                deep_parser(mangled)
            except Exception as exc:
                diags.append(Diagnostic("SYM008", "WARN", path, f"deep MSVC parse failed for {mangled!r}: {exc}"))


@dataclass
class _Section:
    name: str
    rva: int
    end: int
    perms: str

    @property
    def is_exec(self) -> bool:
        return self.perms[2] == "x"

    @property
    def is_read(self) -> bool:
        return self.perms[0] == "r"


def _find_section(sections: Sequence[_Section], rva: int) -> Optional[_Section]:
    for s in sections:
        if s.rva <= rva < s.end:
            return s
    return None


def _load_deep_msvc_parser() -> Any:
    """Lazily reuse parse_msvc_mangled from sibling check_symdb_contracts.py if available."""
    here = pathlib.Path(__file__).resolve().parent
    sibling = here / "check_symdb_contracts.py"
    if not sibling.exists():
        return None
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))
    try:
        import check_symdb_contracts  # type: ignore
        return getattr(check_symdb_contracts, "parse_msvc_mangled", None)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Core Validator (SYM001 - SYM008)
# ---------------------------------------------------------------------------

def validate_symdb(doc: Any, *, deep_mangled: bool = False) -> List[Diagnostic]:
    diags: List[Diagnostic] = []
    if not isinstance(doc, dict):
        diags.append(Diagnostic("SYM001", "ERROR", "$", "root document must be a JSON object"))
        return diags

    _check_allowed_keys(
        diags,
        doc,
        allowed={"schema", "content_sha256", "binary", "strings", "types", "functions", "vtables", "globals"},
        required={"schema", "binary", "strings", "types", "functions", "vtables", "globals"},
        path="$",
    )

    schema_val = doc.get("schema")
    if not isinstance(schema_val, str) or not SCHEMA_RE.match(schema_val):
        diags.append(Diagnostic("SYM001", "ERROR", "$.schema", f"unsupported or invalid schema {schema_val!r} (expected civ6-symdb/1.x)"))

    if "content_sha256" in doc:
        csum = doc["content_sha256"]
        if not isinstance(csum, str) or not SHA256_RE.match(csum):
            diags.append(Diagnostic("SYM001", "ERROR", "$.content_sha256", "content_sha256 must be 64 lowercase hex chars"))
        else:
            expected_hash = canonical_content_sha256(doc)
            if csum != expected_hash:
                diags.append(Diagnostic("SYM001", "ERROR", "$.content_sha256", f"content_sha256 mismatch: got {csum}, expected {expected_hash}"))

    # --- Binary & Sections ---
    size_of_image: Optional[int] = None
    sections: List[_Section] = []
    binary = doc.get("binary")
    if not isinstance(binary, dict):
        diags.append(Diagnostic("SYM001", "ERROR", "$.binary", "binary must be an object"))
    else:
        _check_allowed_keys(
            diags,
            binary,
            allowed={
                "module_id", "module", "game_version", "arch", "abi",
                "sha256", "size_of_image", "pe_timestamp", "pdata_count",
                "dependencies", "sections",
            },
            required={"module_id", "module", "arch", "abi", "size_of_image"},
            path="$.binary",
        )
        mid = binary.get("module_id")
        if not isinstance(mid, str) or not MODULE_ID_RE.match(mid):
            diags.append(Diagnostic("SYM001", "ERROR", "$.binary.module_id", f"invalid module_id {mid!r}"))
        if not isinstance(binary.get("module"), str) or not binary.get("module"):
            diags.append(Diagnostic("SYM001", "ERROR", "$.binary.module", "module must be a non-empty string"))
        if binary.get("arch") != "x86_64":
            diags.append(Diagnostic("SYM001", "ERROR", "$.binary.arch", f"unsupported arch {binary.get('arch')!r}"))
        if binary.get("abi") != "msvc_x64":
            diags.append(Diagnostic("SYM001", "ERROR", "$.binary.abi", f"unsupported abi {binary.get('abi')!r}"))
        if "sha256" in binary and (not isinstance(binary["sha256"], str) or not SHA256_RE.match(binary["sha256"])):
            diags.append(Diagnostic("SYM001", "ERROR", "$.binary.sha256", "sha256 must be 64 lowercase hex chars"))
        soi = binary.get("size_of_image")
        if not _is_int(soi) or soi < 1:
            diags.append(Diagnostic("SYM001", "ERROR", "$.binary.size_of_image", "size_of_image must be a positive integer"))
        else:
            size_of_image = soi
        for opt_int in ("pe_timestamp", "pdata_count"):
            if opt_int in binary and (not _is_int(binary[opt_int]) or binary[opt_int] < 0):
                diags.append(Diagnostic("SYM001", "ERROR", f"$.binary.{opt_int}", f"{opt_int} must be a non-negative integer"))
        if "game_version" in binary and not isinstance(binary["game_version"], str):
            diags.append(Diagnostic("SYM001", "ERROR", "$.binary.game_version", "game_version must be a string"))
        if "dependencies" in binary:
            deps = binary["dependencies"]
            if not isinstance(deps, list) or any(not isinstance(x, str) or not x for x in deps):
                diags.append(Diagnostic("SYM001", "ERROR", "$.binary.dependencies", "dependencies must be a list of non-empty strings"))

        if "sections" in binary:
            raw_secs = binary["sections"]
            if not isinstance(raw_secs, list):
                diags.append(Diagnostic("SYM001", "ERROR", "$.binary.sections", "sections must be an array"))
            else:
                parsed_secs: List[_Section] = []
                for idx, sec in enumerate(raw_secs):
                    sp = f"$.binary.sections[{idx}]"
                    if not isinstance(sec, dict):
                        diags.append(Diagnostic("SYM001", "ERROR", sp, "section must be an object"))
                        continue
                    _check_allowed_keys(diags, sec, {"name", "rva", "vsize", "perms"}, {"name", "rva", "vsize", "perms"}, sp)
                    srva, svsize, sperms, sname = sec.get("rva"), sec.get("vsize"), sec.get("perms"), sec.get("name")
                    if not isinstance(sname, str) or not sname:
                        diags.append(Diagnostic("SYM001", "ERROR", sp, "section name must be non-empty string"))
                    if not _is_int(srva) or srva < 0 or not _is_int(svsize) or svsize < 1:
                        diags.append(Diagnostic("SYM001", "ERROR", sp, "section rva>=0 and vsize>=1 required"))
                        continue
                    if not isinstance(sperms, str) or not PERMS_RE.match(sperms):
                        diags.append(Diagnostic("SYM001", "ERROR", sp, f"invalid section perms {sperms!r}"))
                        continue
                    if size_of_image is not None and srva + svsize > size_of_image:
                        diags.append(Diagnostic("SYM002", "ERROR", sp, f"section {sname!r} exceeds size_of_image"))
                    parsed_secs.append(_Section(name=str(sname), rva=srva, end=srva + svsize, perms=sperms))
                parsed_secs.sort(key=lambda s: s.rva)
                for a, b in zip(parsed_secs, parsed_secs[1:]):
                    if a.end > b.rva:
                        diags.append(Diagnostic("SYM002", "ERROR", "$.binary.sections", f"overlapping sections {a.name!r} and {b.name!r}"))
                sections = parsed_secs

    # --- Strings ---
    strings = doc.get("strings")
    str_count = 0
    if not isinstance(strings, list) or any(not isinstance(s, str) for s in strings):
        diags.append(Diagnostic("SYM001", "ERROR", "$.strings", "strings must be an array of strings"))
    else:
        str_count = len(strings)

    # --- Types ---
    types_obj = doc.get("types")
    valid_type_keys: Set[str] = set()
    by_value_edges: Dict[str, Set[str]] = {}
    if not isinstance(types_obj, dict):
        diags.append(Diagnostic("SYM001", "ERROR", "$.types", "types must be an object"))
    else:
        for tkey in types_obj:
            tp = f"$.types[{tkey!r}]"
            if tkey in RESERVED_TYPE_KEYWORDS:
                diags.append(Diagnostic("SYM004", "ERROR", tp, f"reserved keyword {tkey!r} cannot be used as a type_key"))
            elif not TYPE_KEY_RE.match(tkey):
                diags.append(Diagnostic("SYM004", "ERROR", tp, f"invalid type_key {tkey!r}"))
            else:
                valid_type_keys.add(tkey)

        for tkey, tdef in types_obj.items():
            tp = f"$.types[{tkey!r}]"
            if not isinstance(tdef, dict):
                diags.append(Diagnostic("SYM001", "ERROR", tp, "type definition must be an object"))
                continue
            kind = tdef.get("kind")
            if kind == "enum":
                _check_allowed_keys(diags, tdef, {"kind", "display", "underlying", "values"}, {"kind", "underlying"}, tp)
                und = tdef.get("underlying")
                if und not in INT_PRIMITIVES:
                    diags.append(Diagnostic("SYM004", "ERROR", f"{tp}.underlying", f"enum underlying must be an integer primitive, got {und!r}"))
                if "values" in tdef:
                    vals = tdef["values"]
                    if not isinstance(vals, dict) or any(not isinstance(k, str) or not _is_int(v) for k, v in vals.items()):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{tp}.values", "enum values must map string -> int"))
            elif kind in ("struct", "class", "union"):
                _check_allowed_keys(
                    diags,
                    tdef,
                    allowed={"kind", "display", "size", "align", "trivially_copyable", "trivially_destructible", "bases", "fields"},
                    required={"kind", "fields"},
                    path=tp,
                )
                if "size" in tdef and (not _is_int(tdef["size"]) or tdef["size"] < 0):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{tp}.size", "size must be >= 0 int"))
                if "align" in tdef and (not _is_int(tdef["align"]) or tdef["align"] < 1):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{tp}.align", "align must be >= 1 int"))
                for bf in ("trivially_copyable", "trivially_destructible"):
                    if bf in tdef and not isinstance(tdef[bf], bool):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{tp}.{bf}", f"{bf} must be boolean"))

                edges = by_value_edges.setdefault(tkey, set())
                if "bases" in tdef:
                    bases = tdef["bases"]
                    if not isinstance(bases, list):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{tp}.bases", "bases must be an array"))
                    else:
                        for bi, base in enumerate(bases):
                            bp = f"{tp}.bases[{bi}]"
                            if not isinstance(base, dict):
                                diags.append(Diagnostic("SYM001", "ERROR", bp, "base must be an object"))
                                continue
                            _check_allowed_keys(diags, base, {"type", "offset", "virtual", "vbptr_offset", "vbtable_index"}, {"type", "offset"}, bp)
                            bt = base.get("type")
                            if not isinstance(bt, str) or bt not in valid_type_keys:
                                diags.append(Diagnostic("SYM004", "ERROR", f"{bp}.type", f"unresolved base type {bt!r}"))
                            else:
                                edges.add(bt)
                            if not _is_int(base.get("offset")) or base["offset"] < 0:
                                diags.append(Diagnostic("SYM001", "ERROR", f"{bp}.offset", "base offset must be >= 0 int"))

                fields = tdef.get("fields")
                if not isinstance(fields, list):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{tp}.fields", "fields must be an array"))
                else:
                    prev_off: Optional[int] = None
                    seen_fnames: Set[str] = set()
                    for fi, fld in enumerate(fields):
                        fp = f"{tp}.fields[{fi}]"
                        if not isinstance(fld, dict):
                            diags.append(Diagnostic("SYM001", "ERROR", fp, "field must be an object"))
                            continue
                        _check_allowed_keys(diags, fld, {"name", "offset", "type", "size", "bits"}, {"name", "offset", "type"}, fp)
                        fname, foff, ftype = fld.get("name"), fld.get("offset"), fld.get("type")
                        if not isinstance(fname, str) or not fname:
                            diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.name", "field name must be non-empty string"))
                        elif fname in seen_fnames:
                            diags.append(Diagnostic("SYM003", "ERROR", f"{fp}.name", f"duplicate field name {fname!r}"))
                        else:
                            seen_fnames.add(fname)
                        if not _is_int(foff) or foff < 0:
                            diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.offset", "field offset must be >= 0 int"))
                        else:
                            if prev_off is not None and foff < prev_off:
                                diags.append(Diagnostic("SYM003", "ERROR", fp, f"fields not sorted ascending by offset ({foff} < {prev_off})"))
                            prev_off = foff
                        try:
                            _, all_r, val_r = parse_type_expr(ftype)
                            for ref in all_r:
                                if ref not in valid_type_keys:
                                    diags.append(Diagnostic("SYM004", "ERROR", f"{fp}.type", f"unresolved type reference {ref!r} in {ftype!r}"))
                            edges.update(val_r & valid_type_keys)
                        except TypeExprError as exc:
                            diags.append(Diagnostic("SYM004", "ERROR", f"{fp}.type", str(exc)))
                        if "bits" in fld:
                            bits = fld["bits"]
                            if not isinstance(bits, dict):
                                diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.bits", "bits must be an object"))
                            else:
                                for bname, bval in bits.items():
                                    if _is_int(bval) and bval >= 1:
                                        continue
                                    if isinstance(bval, str) and HEX_MASK_RE.match(bval):
                                        continue
                                    if isinstance(bval, dict):
                                        _check_allowed_keys(diags, bval, {"bit_offset", "bit_width", "signed"}, {"bit_offset", "bit_width"}, f"{fp}.bits[{bname!r}]")
                                        if not _is_int(bval.get("bit_offset")) or bval["bit_offset"] < 0 or not _is_int(bval.get("bit_width")) or bval["bit_width"] < 1:
                                            diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.bits[{bname!r}]", "bit_offset>=0 and bit_width>=1 required"))
                                        continue
                                    diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.bits[{bname!r}]", f"invalid bit descriptor {bval!r}"))
            else:
                diags.append(Diagnostic("SYM001", "ERROR", f"{tp}.kind", f"invalid type kind {kind!r}"))

        # By-value cycle detection (3-color DFS: 0=unvisited, 1=visiting, 2=done)
        color: Dict[str, int] = {}

        def _dfs(node: str, stack: List[str]) -> None:
            color[node] = 1
            for nxt in sorted(by_value_edges.get(node, ())):
                c = color.get(nxt, 0)
                if c == 1:
                    cycle_path = " -> ".join(stack[stack.index(nxt) :] + [nxt]) if nxt in stack else f"{node} -> {nxt}"
                    diags.append(Diagnostic("SYM004", "ERROR", f"$.types[{node!r}]", f"by-value type cycle detected: {cycle_path}"))
                elif c == 0:
                    _dfs(nxt, stack + [nxt])
            color[node] = 2

        for tkey in sorted(valid_type_keys):
            if color.get(tkey, 0) == 0:
                _dfs(tkey, [tkey])

    # Helper to validate RVA against size_of_image + optional sections
    def _check_rva(rva: Any, path: str, *, rule: str = "SYM002", require_exec: bool = False, require_ro_data: bool = False) -> bool:
        if not _is_int(rva) or rva < 0:
            diags.append(Diagnostic("SYM001", "ERROR", path, f"rva must be non-negative int, got {rva!r}"))
            return False
        if size_of_image is not None and rva >= size_of_image:
            diags.append(Diagnostic(rule, "ERROR", path, f"rva 0x{rva:X} >= size_of_image 0x{size_of_image:X}"))
            return False
        if sections:
            sec = _find_section(sections, rva)
            if sec is None:
                diags.append(Diagnostic(rule, "ERROR", path, f"rva 0x{rva:X} does not fall inside any declared section"))
                return False
            if require_exec and not sec.is_exec:
                diags.append(Diagnostic(rule, "ERROR", path, f"rva 0x{rva:X} is in non-executable section {sec.name!r} ({sec.perms})"))
                return False
            if require_ro_data and (not sec.is_read or sec.is_exec):
                diags.append(Diagnostic(rule, "ERROR", path, f"rva 0x{rva:X} is in section {sec.name!r} ({sec.perms}), expected readable non-exec data"))
                return False
        return True

    def _check_type_expr_field(expr: Any, path: str) -> None:
        try:
            _, all_r, _ = parse_type_expr(expr)
            for ref in all_r:
                if ref not in valid_type_keys:
                    diags.append(Diagnostic("SYM004", "ERROR", path, f"unresolved type reference {ref!r} in {expr!r}"))
        except TypeExprError as exc:
            diags.append(Diagnostic("SYM004", "ERROR", path, str(exc)))

    deep_parser = _load_deep_msvc_parser() if deep_mangled else None

    # --- Functions ---
    fn_rvas: Set[int] = set()
    functions = doc.get("functions")
    if not isinstance(functions, list):
        diags.append(Diagnostic("SYM001", "ERROR", "$.functions", "functions must be an array"))
    else:
        prev_rva: Optional[int] = None
        for idx, fn in enumerate(functions):
            fp = f"$.functions[{idx}]"
            if not isinstance(fn, dict):
                diags.append(Diagnostic("SYM001", "ERROR", fp, "function must be an object"))
                continue
            _check_allowed_keys(
                diags,
                fn,
                allowed={
                    "rva", "size", "name", "named", "source", "confidence",
                    "mangled", "aliases", "role", "target_rva", "this_adj",
                    "chunks", "abi", "hook", "external", "str_refs",
                },
                required={"rva", "size", "name", "named", "source", "confidence"},
                path=fp,
            )
            rva = fn.get("rva")
            if _check_rva(rva, f"{fp}.rva", require_exec=True):
                if prev_rva is not None:
                    if rva == prev_rva:
                        diags.append(Diagnostic("SYM003", "ERROR", fp, f"duplicate function rva 0x{rva:X}"))
                    elif rva < prev_rva:
                        diags.append(Diagnostic("SYM003", "ERROR", fp, f"functions not sorted ascending by rva (0x{rva:X} < 0x{prev_rva:X})"))
                prev_rva = rva
                fn_rvas.add(rva)

            if not _is_int(fn.get("size")) or fn["size"] < 0:
                diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.size", "size must be >= 0 int"))
            if not isinstance(fn.get("name"), str) or not fn.get("name"):
                diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.name", "name must be non-empty string"))
            if not isinstance(fn.get("named"), bool):
                diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.named", "named must be boolean"))
            if fn.get("source") not in SOURCES:
                diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.source", f"invalid source {fn.get('source')!r}"))
            if fn.get("confidence") not in CONFIDENCES:
                diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.confidence", f"invalid confidence {fn.get('confidence')!r}"))

            if "mangled" in fn:
                if not isinstance(fn["mangled"], str):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.mangled", "mangled must be a string"))
                else:
                    _check_mangled_syntax(diags, fn["mangled"], f"{fp}.mangled", deep_mangled, deep_parser)

            if "aliases" in fn:
                aliases = fn["aliases"]
                if not isinstance(aliases, list):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.aliases", "aliases must be an array"))
                else:
                    for ai, al in enumerate(aliases):
                        ap = f"{fp}.aliases[{ai}]"
                        if not isinstance(al, dict):
                            diags.append(Diagnostic("SYM001", "ERROR", ap, "alias must be an object"))
                            continue
                        _check_allowed_keys(diags, al, {"name", "mangled", "source"}, {"name"}, ap)
                        if not isinstance(al.get("name"), str) or not al.get("name"):
                            diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.name", "alias name must be non-empty string"))
                        if "mangled" in al and al["mangled"] is not None:
                            if not isinstance(al["mangled"], str):
                                diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.mangled", "alias mangled must be string or null"))
                            else:
                                _check_mangled_syntax(diags, al["mangled"], f"{ap}.mangled", deep_mangled, deep_parser)
                        if "source" in al and al["source"] not in SOURCES:
                            diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.source", f"invalid alias source {al['source']!r}"))

            if "role" in fn and fn["role"] not in FN_ROLES:
                diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.role", f"invalid role {fn['role']!r}"))
            if "target_rva" in fn:
                _check_rva(fn["target_rva"], f"{fp}.target_rva")
            if "this_adj" in fn and not _is_int(fn["this_adj"]):
                diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.this_adj", "this_adj must be an int"))

            if "chunks" in fn:
                chunks = fn["chunks"]
                if not isinstance(chunks, list):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.chunks", "chunks must be an array"))
                else:
                    for ci, ch in enumerate(chunks):
                        cp = f"{fp}.chunks[{ci}]"
                        if not isinstance(ch, dict):
                            diags.append(Diagnostic("SYM001", "ERROR", cp, "chunk must be an object"))
                            continue
                        _check_allowed_keys(diags, ch, {"rva", "size", "kind"}, {"rva", "size", "kind"}, cp)
                        _check_rva(ch.get("rva"), f"{cp}.rva", require_exec=True)
                        if not _is_int(ch.get("size")) or ch["size"] < 1:
                            diags.append(Diagnostic("SYM001", "ERROR", f"{cp}.size", "chunk size must be >= 1 int"))
                        if ch.get("kind") not in CHUNK_KINDS:
                            diags.append(Diagnostic("SYM001", "ERROR", f"{cp}.kind", f"invalid chunk kind {ch.get('kind')!r}"))

            if "abi" in fn:
                abi = fn["abi"]
                ap = f"{fp}.abi"
                if not isinstance(abi, dict):
                    diags.append(Diagnostic("SYM001", "ERROR", ap, "abi must be an object"))
                else:
                    _check_allowed_keys(diags, abi, {"cc", "this", "sret", "variadic", "confidence", "ret", "params"}, {"cc", "this", "sret", "ret", "params"}, ap)
                    if abi.get("cc") not in ABI_CC:
                        diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.cc", f"invalid cc {abi.get('cc')!r}"))
                    if not isinstance(abi.get("this"), bool):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.this", "this must be boolean"))
                    if not isinstance(abi.get("sret"), bool):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.sret", "sret must be boolean"))
                    if "confidence" in abi and abi["confidence"] not in CONFIDENCES:
                        diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.confidence", f"invalid abi confidence {abi['confidence']!r}"))
                    ret = abi.get("ret")
                    if not isinstance(ret, dict):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.ret", "ret must be an object"))
                    else:
                        _check_allowed_keys(diags, ret, {"kind", "type"}, {"kind", "type"}, f"{ap}.ret")
                        if ret.get("kind") not in ABI_RET_KINDS:
                            diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.ret.kind", f"invalid ret kind {ret.get('kind')!r}"))
                        _check_type_expr_field(ret.get("type"), f"{ap}.ret.type")
                    params = abi.get("params")
                    if not isinstance(params, list):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{ap}.params", "params must be an array"))
                    else:
                        for pi, pm in enumerate(params):
                            pp = f"{ap}.params[{pi}]"
                            if not isinstance(pm, dict):
                                diags.append(Diagnostic("SYM001", "ERROR", pp, "param must be an object"))
                                continue
                            _check_allowed_keys(diags, pm, {"role", "kind", "type", "pass", "stack_offset"}, {"role", "kind", "type"}, pp)
                            if pm.get("role") not in ABI_PARAM_ROLES:
                                diags.append(Diagnostic("SYM001", "ERROR", f"{pp}.role", f"invalid param role {pm.get('role')!r}"))
                            if pm.get("kind") not in ABI_PARAM_KINDS:
                                diags.append(Diagnostic("SYM001", "ERROR", f"{pp}.kind", f"invalid param kind {pm.get('kind')!r}"))
                            if "pass" in pm and pm["pass"] not in ABI_PARAM_PASS:
                                diags.append(Diagnostic("SYM001", "ERROR", f"{pp}.pass", f"invalid param pass {pm['pass']!r}"))
                            if "stack_offset" in pm and (not _is_int(pm["stack_offset"]) or pm["stack_offset"] < 32):
                                diags.append(Diagnostic("SYM001", "ERROR", f"{pp}.stack_offset", "stack_offset must be >= 32"))
                            _check_type_expr_field(pm.get("type"), f"{pp}.type")

            if "hook" in fn:
                hk = fn["hook"]
                hp = f"{fp}.hook"
                if not isinstance(hk, dict):
                    diags.append(Diagnostic("SYM001", "ERROR", hp, "hook must be an object"))
                else:
                    _check_allowed_keys(diags, hk, {"reloc_bytes", "branch_in_prolog", "rip_rel_offsets", "safe"}, {"reloc_bytes", "safe"}, hp)
                    if not _is_int(hk.get("reloc_bytes")) or hk["reloc_bytes"] < 0:
                        diags.append(Diagnostic("SYM001", "ERROR", f"{hp}.reloc_bytes", "reloc_bytes must be >= 0 int"))
                    if not isinstance(hk.get("safe"), bool):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{hp}.safe", "safe must be boolean"))

            if "external" in fn:
                ext = fn["external"]
                ep = f"{fp}.external"
                if not isinstance(ext, dict):
                    diags.append(Diagnostic("SYM001", "ERROR", ep, "external must be an object"))
                else:
                    _check_allowed_keys(diags, ext, {"module", "symbol"}, {"module", "symbol"}, ep)

            if "str_refs" in fn:
                srefs = fn["str_refs"]
                if not isinstance(srefs, list):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{fp}.str_refs", "str_refs must be an array"))
                else:
                    for si, sidx in enumerate(srefs):
                        if not _is_int(sidx) or sidx < 0 or sidx >= str_count:
                            diags.append(Diagnostic("SYM004", "ERROR", f"{fp}.str_refs[{si}]", f"str_ref index {sidx!r} out of range [0, {str_count})"))

    # --- Vtables ---
    vtables = doc.get("vtables")
    if not isinstance(vtables, list):
        diags.append(Diagnostic("SYM001", "ERROR", "$.vtables", "vtables must be an array"))
    else:
        prev_rva = None
        for idx, vt in enumerate(vtables):
            vp = f"$.vtables[{idx}]"
            if not isinstance(vt, dict):
                diags.append(Diagnostic("SYM001", "ERROR", vp, "vtable must be an object"))
                continue
            _check_allowed_keys(
                diags,
                vt,
                allowed={"rva", "name", "mangled", "owner_type", "this_offset", "rtti_col_rva", "source", "confidence", "slots"},
                required={"rva", "name", "source", "confidence", "slots"},
                path=vp,
            )
            vrva = vt.get("rva")
            if _check_rva(vrva, f"{vp}.rva", require_ro_data=True):
                if prev_rva is not None:
                    if vrva == prev_rva:
                        diags.append(Diagnostic("SYM003", "ERROR", vp, f"duplicate vtable rva 0x{vrva:X}"))
                    elif vrva < prev_rva:
                        diags.append(Diagnostic("SYM003", "ERROR", vp, f"vtables not sorted ascending by rva (0x{vrva:X} < 0x{prev_rva:X})"))
                prev_rva = vrva

            if not isinstance(vt.get("name"), str) or not vt.get("name"):
                diags.append(Diagnostic("SYM001", "ERROR", f"{vp}.name", "vtable name must be non-empty string"))
            if vt.get("source") not in SOURCES:
                diags.append(Diagnostic("SYM001", "ERROR", f"{vp}.source", f"invalid source {vt.get('source')!r}"))
            if vt.get("confidence") not in CONFIDENCES:
                diags.append(Diagnostic("SYM001", "ERROR", f"{vp}.confidence", f"invalid confidence {vt.get('confidence')!r}"))
            if "mangled" in vt:
                if not isinstance(vt["mangled"], str):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{vp}.mangled", "mangled must be string"))
                else:
                    _check_mangled_syntax(diags, vt["mangled"], f"{vp}.mangled", deep_mangled, deep_parser)
            if "owner_type" in vt:
                ot = vt["owner_type"]
                if not isinstance(ot, str) or ot not in valid_type_keys:
                    diags.append(Diagnostic("SYM004", "ERROR", f"{vp}.owner_type", f"unresolved owner_type {ot!r}"))
            if "this_offset" in vt and (not _is_int(vt["this_offset"]) or vt["this_offset"] < 0):
                diags.append(Diagnostic("SYM001", "ERROR", f"{vp}.this_offset", "this_offset must be >= 0 int"))
            if "rtti_col_rva" in vt:
                _check_rva(vt["rtti_col_rva"], f"{vp}.rtti_col_rva", require_ro_data=True)

            slots = vt.get("slots")
            if not isinstance(slots, list):
                diags.append(Diagnostic("SYM001", "ERROR", f"{vp}.slots", "slots must be an array"))
            else:
                prev_slot_idx: Optional[int] = None
                for si, sl in enumerate(slots):
                    sp = f"{vp}.slots[{si}]"
                    if not isinstance(sl, dict):
                        diags.append(Diagnostic("SYM001", "ERROR", sp, "slot must be an object"))
                        continue
                    _check_allowed_keys(diags, sl, {"index", "rva", "kind", "allow_unlisted"}, {"index", "rva"}, sp)
                    sidx = sl.get("index")
                    srva = sl.get("rva")
                    if not _is_int(sidx) or sidx < 0:
                        diags.append(Diagnostic("SYM001", "ERROR", f"{sp}.index", "slot index must be >= 0 int"))
                    else:
                        if prev_slot_idx is not None:
                            if sidx == prev_slot_idx:
                                diags.append(Diagnostic("SYM003", "ERROR", sp, f"duplicate slot index {sidx}"))
                            elif sidx < prev_slot_idx:
                                diags.append(Diagnostic("SYM003", "ERROR", sp, f"slots not sorted ascending by index ({sidx} < {prev_slot_idx})"))
                        prev_slot_idx = sidx
                    if "kind" in sl and sl["kind"] not in SLOT_KINDS:
                        diags.append(Diagnostic("SYM001", "ERROR", f"{sp}.kind", f"invalid slot kind {sl['kind']!r}"))
                    allow_unlisted = sl.get("allow_unlisted", False)
                    if not isinstance(allow_unlisted, bool):
                        diags.append(Diagnostic("SYM001", "ERROR", f"{sp}.allow_unlisted", "allow_unlisted must be boolean"))
                        allow_unlisted = False
                    if _check_rva(srva, f"{sp}.rva", rule="SYM005", require_exec=True):
                        if srva not in fn_rvas and not allow_unlisted:
                            diags.append(Diagnostic("SYM006", "WARN", sp, f"slot[{sidx}] target 0x{srva:X} not listed in functions[]"))

    # --- Globals ---
    globals_list = doc.get("globals")
    if not isinstance(globals_list, list):
        diags.append(Diagnostic("SYM001", "ERROR", "$.globals", "globals must be an array"))
    else:
        prev_rva = None
        for idx, gl in enumerate(globals_list):
            gp = f"$.globals[{idx}]"
            if not isinstance(gl, dict):
                diags.append(Diagnostic("SYM001", "ERROR", gp, "global must be an object"))
                continue
            _check_allowed_keys(
                diags,
                gl,
                allowed={"rva", "name", "mangled", "kind", "size", "type", "external", "source", "confidence"},
                required={"rva", "name", "kind", "source", "confidence"},
                path=gp,
            )
            grva = gl.get("rva")
            if _check_rva(grva, f"{gp}.rva"):
                if prev_rva is not None:
                    if grva == prev_rva:
                        diags.append(Diagnostic("SYM003", "ERROR", gp, f"duplicate global rva 0x{grva:X}"))
                    elif grva < prev_rva:
                        diags.append(Diagnostic("SYM003", "ERROR", gp, f"globals not sorted ascending by rva (0x{grva:X} < 0x{prev_rva:X})"))
                prev_rva = grva
            if not isinstance(gl.get("name"), str) or not gl.get("name"):
                diags.append(Diagnostic("SYM001", "ERROR", f"{gp}.name", "global name must be non-empty string"))
            if gl.get("kind") not in GLOBAL_KINDS:
                diags.append(Diagnostic("SYM001", "ERROR", f"{gp}.kind", f"invalid global kind {gl.get('kind')!r}"))
            if gl.get("source") not in SOURCES:
                diags.append(Diagnostic("SYM001", "ERROR", f"{gp}.source", f"invalid source {gl.get('source')!r}"))
            if gl.get("confidence") not in CONFIDENCES:
                diags.append(Diagnostic("SYM001", "ERROR", f"{gp}.confidence", f"invalid confidence {gl.get('confidence')!r}"))
            if "size" in gl and (not _is_int(gl["size"]) or gl["size"] < 1):
                diags.append(Diagnostic("SYM001", "ERROR", f"{gp}.size", "size must be >= 1 int"))
            if "mangled" in gl:
                if not isinstance(gl["mangled"], str):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{gp}.mangled", "mangled must be string"))
                else:
                    _check_mangled_syntax(diags, gl["mangled"], f"{gp}.mangled", deep_mangled, deep_parser)
            if "type" in gl:
                _check_type_expr_field(gl["type"], f"{gp}.type")
            if "external" in gl:
                ext = gl["external"]
                if not isinstance(ext, dict):
                    diags.append(Diagnostic("SYM001", "ERROR", f"{gp}.external", "external must be an object"))
                else:
                    _check_allowed_keys(diags, ext, {"module", "symbol"}, {"module", "symbol"}, f"{gp}.external")

    return diags


def compute_exit_code(diags: Sequence[Diagnostic], warn_as_error: Set[str]) -> int:
    has_error = any(d.severity == "ERROR" for d in diags)
    if has_error:
        return 1
    has_promoted = any(d.severity == "WARN" and ("ALL" in warn_as_error or d.rule in warn_as_error) for d in diags)
    if has_promoted:
        return 2
    return 0


# ---------------------------------------------------------------------------
# Built-in Synthetic Self-Tests
# ---------------------------------------------------------------------------

def _make_valid_base() -> Dict[str, Any]:
    return {
        "schema": "civ6-symdb/1.0",
        "binary": {
            "module_id": "example_mod",
            "module": "Example.dll",
            "game_version": "1.0.12.74",
            "arch": "x86_64",
            "abi": "msvc_x64",
            "sha256": "0" * 64,
            "size_of_image": 0x300000,
            "sections": [
                {"name": ".text", "rva": 0x1000, "vsize": 0x100000, "perms": "r-x"},
                {"name": ".rdata", "rva": 0x101000, "vsize": 0x100000, "perms": "r--"},
                {"name": ".data", "rva": 0x201000, "vsize": 0x80000, "perms": "rw-"},
            ],
        },
        "strings": ["Hello", "World"],
        "types": {
            "Example::Node": {
                "kind": "struct",
                "size": 16,
                "align": 8,
                "fields": [
                    {"name": "next", "offset": 0, "type": "ptr<Example::Node>"},
                    {"name": "flags", "offset": 8, "type": "u8", "bits": {"active": "0x01"}},
                ],
            },
            "Example::Yield": {
                "kind": "enum",
                "underlying": "i32",
                "values": {"FOOD": 0},
            },
        },
        "functions": [
            {
                "rva": 0x10000,
                "size": 64,
                "name": "Example::Node::Update",
                "named": True,
                "mangled": "?Update@Node@Example@@QEAAX_N@Z",
                "source": "manual",
                "confidence": "verified",
                "abi": {
                    "cc": "win64",
                    "this": True,
                    "sret": False,
                    "confidence": "verified",
                    "ret": {"kind": "void", "type": "void"},
                    "params": [
                        {"role": "this", "kind": "ptr", "type": "ptr<Example::Node>"},
                        {"role": "arg", "kind": "int", "type": "bool"},
                    ],
                },
                "str_refs": [0, 1],
            }
        ],
        "vtables": [
            {
                "rva": 0x120000,
                "name": "Example::Node::vftable",
                "mangled": "??_7Node@Example@@6B@",
                "owner_type": "Example::Node",
                "this_offset": 0,
                "rtti_col_rva": 0x11FFF8,
                "source": "rtti",
                "confidence": "verified",
                "slots": [
                    {"index": 0, "rva": 0x10000, "kind": "normal"},
                ],
            }
        ],
        "globals": [
            {
                "rva": 0x202000,
                "name": "Example::g_root",
                "kind": "data",
                "size": 8,
                "type": "ptr<Example::Node>",
                "source": "manual",
                "confidence": "verified",
            }
        ],
    }


def run_self_tests() -> int:
    import copy

    def expect_rule(name: str, doc: Dict[str, Any], rule: str, expected_rc: int, *, warn_as_error: Optional[Set[str]] = None, deep: bool = False) -> bool:
        diags = validate_symdb(doc, deep_mangled=deep)
        rc = compute_exit_code(diags, warn_as_error or set())
        rules = {d.rule for d in diags}
        if rc != expected_rc or (rule and rule not in rules):
            print(f"SELF-TEST FAIL [{name}]: rc={rc} (exp {expected_rc}), rules={sorted(rules)} (exp {rule})", file=sys.stderr)
            return False
        return True

    # 1. Valid baseline + content_sha256
    base = _make_valid_base()
    base["content_sha256"] = canonical_content_sha256(base)
    diags = validate_symdb(base, deep_mangled=True)
    if diags or compute_exit_code(diags, {"ALL"}) != 0:
        print(f"SELF-TEST FAIL [baseline]: unexpected diagnostics {diags}", file=sys.stderr)
        return 1

    # 2. SYM001: bad schema version & tampered content_sha256
    d = copy.deepcopy(base)
    d["schema"] = "civ6-symdb/2.0"
    if not expect_rule("SYM001-schema", d, "SYM001", 1):
        return 1

    d = copy.deepcopy(base)
    d["content_sha256"] = "f" * 64
    if not expect_rule("SYM001-sha256", d, "SYM001", 1):
        return 1

    # 3. SYM002: function in non-exec section (.rdata)
    d = _make_valid_base()
    d["functions"][0]["rva"] = 0x110000
    if not expect_rule("SYM002-nonexec", d, "SYM002", 1):
        return 1

    # 4. SYM003: unsorted functions & duplicate rva
    d = _make_valid_base()
    f2 = copy.deepcopy(d["functions"][0])
    f2["rva"] = 0x09000
    d["functions"].append(f2)
    if not expect_rule("SYM003-unsorted", d, "SYM003", 1):
        return 1

    # 5. SYM004: invalid type_key (foo::, a:::b), reserved keyword, template angle bracket, by-value cycle, non-int enum
    for bad_key in ("foo:", "foo::", "a:::b", "ptr", "i32", "eastl::vector<i32>"):
        d = _make_valid_base()
        d["types"][bad_key] = {"kind": "struct", "fields": []}
        if not expect_rule(f"SYM004-key-{bad_key}", d, "SYM004", 1):
            return 1

    d = _make_valid_base()
    d["types"]["Example::A"] = {"kind": "struct", "fields": [{"name": "b", "offset": 0, "type": "array<Example::B,2>"}]}
    d["types"]["Example::B"] = {"kind": "struct", "fields": [{"name": "a", "offset": 0, "type": "Example::A"}]}
    if not expect_rule("SYM004-value-cycle", d, "SYM004", 1):
        return 1

    d = _make_valid_base()
    d["types"]["Example::BadEnum"] = {"kind": "enum", "underlying": "f32"}
    if not expect_rule("SYM004-enum-float", d, "SYM004", 1):
        return 1

    d = _make_valid_base()
    d["functions"][0]["str_refs"] = [99]
    if not expect_rule("SYM004-strref-oob", d, "SYM004", 1):
        return 1

    # 6. SYM005: vtable slot targeting non-executable .data section
    d = _make_valid_base()
    d["vtables"][0]["slots"][0]["rva"] = 0x202000
    if not expect_rule("SYM005-slot-nonexec", d, "SYM005", 1):
        return 1

    # 7. SYM006: unlisted vtable slot -> WARN (rc 0), promoted -> rc 2, suppressed by slot allow_unlisted -> rc 0
    d = _make_valid_base()
    d["vtables"][0]["slots"].append({"index": 1, "rva": 0x10500})
    if not expect_rule("SYM006-warn", d, "SYM006", 0):
        return 1
    if not expect_rule("SYM006-promoted", d, "SYM006", 2, warn_as_error={"SYM006"}):
        return 1
    d["vtables"][0]["slots"][1]["allow_unlisted"] = True
    diags = validate_symdb(d)
    if compute_exit_code(diags, {"ALL"}) != 0:
        print(f"SELF-TEST FAIL [SYM006-allow-unlisted]: {diags}", file=sys.stderr)
        return 1

    # 8. Exit code precedence: ERROR (1) must beat promoted WARN (2)
    d = _make_valid_base()
    d["vtables"][0]["slots"].append({"index": 1, "rva": 0x10500})  # SYM006 WARN
    d["functions"][0]["mangled"] = "?Update@Node@Example@@QEAAX_N@Z_0"  # SYM007 ERROR
    if not expect_rule("exit-precedence-1-over-2", d, "SYM007", 1, warn_as_error={"SYM006"}):
        return 1

    # 9. SYM007: IDA suffix & whitespace
    d = _make_valid_base()
    d["functions"][0]["mangled"] = "?Foo@Bar@@QEAAXXZ_0"
    if not expect_rule("SYM007-ida-suffix", d, "SYM007", 1):
        return 1

    # 10. SYM008: deep mangled only fires with --deep-mangled
    d = _make_valid_base()
    d["functions"][0]["mangled"] = "?BrokenSymbolWithoutTerminator"
    diags_no_deep = validate_symdb(d, deep_mangled=False)
    if any(x.rule == "SYM008" for x in diags_no_deep):
        print("SELF-TEST FAIL [SYM008-off]: fired without --deep-mangled", file=sys.stderr)
        return 1
    if _load_deep_msvc_parser() is not None:
        if not expect_rule("SYM008-on", d, "SYM008", 2, warn_as_error={"SYM008"}, deep=True):
            return 1

    print("symdb_check.py self-tests PASSED (all SYM001-SYM008 + precedence checks)")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Validate a civ6-symdb/1.0 JSON file (SYM001-SYM008).")
    ap.add_argument("symdb", nargs="?", type=pathlib.Path, help="Path to *.symdb.json")
    ap.add_argument("--deep-mangled", action="store_true", help="Enable SYM008 deep MSVC signature syntax check")
    ap.add_argument(
        "--warn-as-error",
        default="",
        help="Comma-separated warning rules to promote to exit code 2 (e.g. SYM006,SYM008 or ALL)",
    )
    ap.add_argument("--max-diags", type=int, default=50, help="Maximum diagnostics to print per severity (default 50, 0=unlimited)")
    ap.add_argument("--run-self-tests", action="store_true", help="Run built-in clean-room synthetic self-tests")
    args = ap.parse_args(argv)

    if args.run_self_tests:
        return run_self_tests()

    if args.symdb is None:
        ap.error("path to symdb JSON is required (or pass --run-self-tests)")

    warn_as_error = {x.strip().upper() for x in args.warn_as_error.split(",") if x.strip()}
    unknown_rules = warn_as_error - (ALL_WARN_RULES | {"ALL"})
    if unknown_rules:
        ap.error(f"unknown warning rule(s) in --warn-as-error: {', '.join(sorted(unknown_rules))}")
    if "SYM008" in warn_as_error and not args.deep_mangled:
        ap.error("--warn-as-error SYM008 requires --deep-mangled")

    try:
        doc = json.loads(args.symdb.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"ERROR SYM001 $: failed to read/parse JSON: {exc}", file=sys.stderr)
        return 1

    diags = validate_symdb(doc, deep_mangled=args.deep_mangled)
    errors = [d for d in diags if d.severity == "ERROR"]
    warns = [d for d in diags if d.severity == "WARN"]

    limit = args.max_diags
    for label, group in (("ERROR", errors), ("WARN", warns)):
        shown = group if limit == 0 else group[:limit]
        for d in shown:
            print(f"{label} {d.rule} {d.path}: {d.message}", file=sys.stderr if label == "ERROR" else sys.stdout)
        if limit and len(group) > limit:
            print(f"... and {len(group) - limit} more {label}(s)", file=sys.stderr if label == "ERROR" else sys.stdout)

    rc = compute_exit_code(diags, warn_as_error)
    status = "PASS" if rc == 0 else ("FAIL(promoted-warn)" if rc == 2 else "FAIL")
    print(f"symdb_check: {status} ({len(errors)} error(s), {len(warns)} warning(s))")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
