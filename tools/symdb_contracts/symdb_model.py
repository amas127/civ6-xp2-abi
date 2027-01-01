"""SymDB data model, loader (civ6-symdb/1.0 and legacy v4), and C++ scope helpers."""

from __future__ import annotations

import json
import pathlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .msvc_mangle import (
    MsvcMangleParseError,
    MsvcParam,
    MsvcSignature,
    parse_msvc_mangled,
)

# ---------------------------------------------------------------------------
# SymDB loading & label matching helpers
# ---------------------------------------------------------------------------

@dataclass
class SymEntry:
    rva: int
    kind: str
    demangled: str
    mangled: str
    abi: Optional[Dict[str, object]] = None
    confidence: str = "verified"


@dataclass
class VtableEntry:
    rva: int
    name: str
    mangled: str
    slots: List[Tuple[int, int]] = field(default_factory=list)
    confidence: str = "auto"


@dataclass
class GlobalEntry:
    rva: int
    name: str
    kind: str
    mangled: str = ""
    size: Optional[int] = None
    confidence: str = "auto"


def _strip_vftable_suffix(name: str) -> str:
    cleaned = name.strip()
    for suffix in ("::`vftable'", "::vftable"):
        if cleaned.endswith(suffix):
            cleaned = cleaned[: -len(suffix)]
            break
    return cleaned


@dataclass
class SymDb:
    by_rva: Dict[int, List[SymEntry]]
    base_size_of_image: Optional[int]
    schema: str = "legacy-v4"
    types: Dict[str, Dict[str, object]] = field(default_factory=dict)
    vtables_by_rva: Dict[int, VtableEntry] = field(default_factory=dict)
    vtables_by_name: Dict[str, List[VtableEntry]] = field(default_factory=dict)
    globals_by_rva: Dict[int, List[GlobalEntry]] = field(default_factory=dict)

    def functions_at(self, rva: int) -> List[SymEntry]:
        return [e for e in self.by_rva.get(rva, []) if e.kind == "function"]

    def vtables_at(self, rva: int) -> List[SymEntry]:
        return [e for e in self.by_rva.get(rva, []) if e.kind == "vtable"]

    def globals_at(self, rva: int) -> List[GlobalEntry]:
        return self.globals_by_rva.get(rva, [])


def _sig_from_symdb_abi(
    abi: Dict[str, object],
    demangled: str,
    mangled: str = "",
) -> MsvcSignature:
    """Convert an explicit civ6-symdb/1.0 `abi` object into an exact MsvcSignature (sret_ambiguous=False)."""
    has_this = bool(abi.get("this", False))
    has_sret = bool(abi.get("sret", False))
    abi_conf = str(abi.get("confidence", "auto"))
    ret_obj = abi.get("ret", {})
    ret_kind = ret_obj.get("kind", "int") if isinstance(ret_obj, dict) else "int"
    raw_params = abi.get("params", [])
    explicit_params: List[MsvcParam] = []
    kind_to_raw = {"ptr": "PEAX", "float": "M", "udt": "VUDT@@", "int": "H"}
    if isinstance(raw_params, list):
        for p in raw_params:
            if not isinstance(p, dict):
                continue
            role = p.get("role", "arg")
            if role in ("this", "sret"):
                continue
            pkind = str(p.get("kind", "int"))
            ptype = str(p.get("type", ""))
            inferred_gpr64 = (
                not mangled
                and abi_conf != "verified"
                and pkind == "int"
                and ptype in ("u64", "i64")
            )
            explicit_params.append(
                MsvcParam(
                    raw=kind_to_raw.get(pkind, "H"),
                    is_float=(pkind == "float"),
                    is_inferred_gpr64=inferred_gpr64,
                )
            )
    sret_ambiguous = False
    if mangled:
        try:
            msig = parse_msvc_mangled(mangled)
        except MsvcMangleParseError:
            msig = None
        if msig is not None:
            if abi_conf != "verified" and msig.sret_ambiguous:
                sret_ambiguous = True
            if len(msig.params) == len(explicit_params):
                for ep, mp in zip(explicit_params, msig.params):
                    if mp.is_integral_constant_tag:
                        ep.is_integral_constant_tag = True

    return MsvcSignature(
        mangled=f"abi:{demangled}",
        has_this=has_this,
        has_sret=has_sret,
        sret_ambiguous=sret_ambiguous,
        return_is_float=(ret_kind == "float"),
        return_is_void=(ret_kind == "void"),
        return_is_class_or_struct=(ret_kind == "sret"),
        params=explicit_params,
    )


def _entry_signature(entry: SymEntry) -> Optional[MsvcSignature]:
    """Resolve ABI signature from explicit civ6-symdb/1.0 `abi` first, falling back to MSVC `mangled`."""
    if entry.abi is not None:
        return _sig_from_symdb_abi(entry.abi, entry.demangled, mangled=entry.mangled)
    if entry.mangled:
        return parse_msvc_mangled(entry.mangled)
    return None


def _is_msvc_ctor(entry: SymEntry) -> bool:
    """Return True if a SymEntry represents an MSVC C++ constructor (`??0...` or Class::Class)."""
    if entry.mangled.startswith("??0"):
        return True
    if entry.demangled and (entry.abi is None or entry.abi.get("this")):
        parts = _split_cpp_scope(entry.demangled)
        if len(parts) >= 2:
            cls = _strip_overload_and_templates(parts[-2])
            method = _strip_overload_and_templates(parts[-1])
            if cls and method == cls:
                return True
    return False


def load_symdb(path: pathlib.Path) -> SymDb:
    data = json.loads(path.read_text(encoding="utf-8"))
    by_rva: Dict[int, List[SymEntry]] = {}
    vtables_by_rva: Dict[int, VtableEntry] = {}
    vtables_by_name: Dict[str, List[VtableEntry]] = {}
    globals_by_rva: Dict[int, List[GlobalEntry]] = {}

    schema_val = data.get("schema")
    if isinstance(schema_val, str) and schema_val.startswith("civ6-symdb/1."):
        binary = data.get("binary", {})
        img_sz = binary.get("size_of_image") if isinstance(binary, dict) else None
        base_size = int(img_sz) if img_sz is not None else None

        for fn in data.get("functions", []):
            rva = int(fn["rva"])
            abi = fn.get("abi") if isinstance(fn.get("abi"), dict) else None
            conf = str(fn.get("confidence", "auto"))
            entry = SymEntry(
                rva=rva,
                kind="function",
                demangled=str(fn.get("name", "")),
                mangled=str(fn.get("mangled", "")),
                abi=abi,
                confidence=conf,
            )
            by_rva.setdefault(rva, []).append(entry)
            for al in fn.get("aliases", []):
                if isinstance(al, dict) and al.get("name"):
                    by_rva[rva].append(
                        SymEntry(
                            rva=rva,
                            kind="function",
                            demangled=str(al["name"]),
                            mangled=str(al.get("mangled") or ""),
                            abi=abi,
                            confidence=conf,
                        )
                    )

        for vt in data.get("vtables", []):
            rva = int(vt["rva"])
            vname = str(vt.get("name", ""))
            vmangled = str(vt.get("mangled", ""))
            vconf = str(vt.get("confidence", "auto"))
            raw_slots = vt.get("slots", [])
            slots: List[Tuple[int, int]] = []
            if isinstance(raw_slots, list):
                for s in raw_slots:
                    if isinstance(s, dict) and "index" in s and "rva" in s:
                        slots.append((int(s["index"]), int(s["rva"])))
                slots.sort(key=lambda pair: pair[0])
            ventry = VtableEntry(
                rva=rva,
                name=vname,
                mangled=vmangled,
                slots=slots,
                confidence=vconf,
            )
            vtables_by_rva[rva] = ventry
            clean_vname = _strip_vftable_suffix(vname)
            if clean_vname:
                vtables_by_name.setdefault(clean_vname, []).append(ventry)
            if vname and vname != clean_vname:
                vtables_by_name.setdefault(vname, []).append(ventry)
            by_rva.setdefault(rva, []).append(
                SymEntry(
                    rva=rva,
                    kind="vtable",
                    demangled=vname,
                    mangled=vmangled,
                    confidence=vconf,
                )
            )

        for gl in data.get("globals", []):
            rva = int(gl["rva"])
            gname = str(gl.get("name", ""))
            gkind = str(gl.get("kind", "data"))
            gmangled = str(gl.get("mangled", ""))
            gconf = str(gl.get("confidence", "auto"))
            gsize = int(gl["size"]) if gl.get("size") is not None else None
            globals_by_rva.setdefault(rva, []).append(
                GlobalEntry(
                    rva=rva,
                    name=gname,
                    kind=gkind,
                    mangled=gmangled,
                    size=gsize,
                    confidence=gconf,
                )
            )
            by_rva.setdefault(rva, []).append(
                SymEntry(
                    rva=rva,
                    kind="global",
                    demangled=gname,
                    mangled=gmangled,
                    confidence=gconf,
                )
            )

        return SymDb(
            by_rva=by_rva,
            base_size_of_image=base_size,
            schema=schema_val,
            types=data.get("types", {}) if isinstance(data.get("types"), dict) else {},
            vtables_by_rva=vtables_by_rva,
            vtables_by_name=vtables_by_name,
            globals_by_rva=globals_by_rva,
        )

    for sym in data.get("symbols", []):
        rva_val = sym["rva"]
        rva = int(rva_val, 16) if isinstance(rva_val, str) else int(rva_val)
        entry = SymEntry(
            rva=rva,
            kind=sym.get("kind", ""),
            demangled=sym.get("demangled", ""),
            mangled=sym.get("mangled", ""),
        )
        by_rva.setdefault(rva, []).append(entry)
    img_sz = data.get("baseSizeOfImage")
    base_size = int(img_sz, 16) if isinstance(img_sz, str) else (int(img_sz) if img_sz is not None else None)
    return SymDb(by_rva=by_rva, base_size_of_image=base_size)


def _split_cpp_scope(name: str) -> List[str]:
    """Split a C++ qualified name by '::' outside of '<...>' and '(...)'."""
    parts: List[str] = []
    buf: List[str] = []
    angle = 0
    paren = 0
    i = 0
    n = len(name)
    while i < n:
        ch = name[i]
        if ch == "<":
            angle += 1
            buf.append(ch)
            i += 1
        elif ch == ">" and angle > 0:
            angle -= 1
            buf.append(ch)
            i += 1
        elif ch == "(":
            paren += 1
            buf.append(ch)
            i += 1
        elif ch == ")" and paren > 0:
            paren -= 1
            buf.append(ch)
            i += 1
        elif angle == 0 and paren == 0 and ch == ":" and i + 1 < n and name[i + 1] == ":":
            parts.append("".join(buf).strip())
            buf = []
            i += 2
        else:
            buf.append(ch)
            i += 1
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _strip_overload_and_templates(method: str) -> str:
    # Strip template args <...> and numeric overload suffix _1, _2, ...
    out = re.sub(r"<.*>$", "", method)
    out = re.sub(r"_\d+$", "", out)
    return out


_LABEL_NS_ALIASES = {
    "GE": "GameEffects",
}


def probe_label_matches_demangled(label: str, demangled: str) -> bool:
    """Verify a profiler probe's human-readable label matches the demangled symdb name."""
    label_parts = _split_cpp_scope(label)
    dem_parts = _split_cpp_scope(demangled)
    if not label_parts or not dem_parts:
        return False

    label_method = _strip_overload_and_templates(label_parts[-1])
    dem_method = _strip_overload_and_templates(dem_parts[-1])
    if label_method != dem_method:
        return False

    # Every namespace/class component before the method must appear in order in the
    # demangled scope (either as an exact segment or as a word/prefix inside a templated segment).
    dem_scope = dem_parts[:-1]
    cursor = 0
    for seg in label_parts[:-1]:
        expanded = _LABEL_NS_ALIASES.get(seg, seg)
        found = False
        for idx in range(cursor, len(dem_scope)):
            cand = dem_scope[idx]
            cand_base = re.sub(r"<.*>$", "", cand)
            if cand_base == expanded or re.search(rf"(?<![A-Za-z0-9_]){re.escape(expanded)}", cand):
                # Allow multiple label segments to match inside the same templated segment
                # (e.g. Message::OffTurnProcessing::Dispatch -> ProtoSignal<...OffTurnProcessingStatus...>).
                cursor = idx + 1 if cand_base == expanded else idx
                found = True
                break
        if not found:
            return False
    return True


