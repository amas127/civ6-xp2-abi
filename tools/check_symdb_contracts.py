#!/usr/bin/env python3
"""Clean-room external symbol-contract validator for Civ VI XP2 modding targets.

Cross-checks downstream C++ target headers, profiler probe tables, hooked detour
typedef signatures, and RVA headers against an externally supplied JSON symbol
database (--symdb). Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# MSVC x64 mangled function signature parser (recursive descent)
# ---------------------------------------------------------------------------

@dataclass
class MsvcParam:
    raw: str
    is_float: bool = False
    is_integral_constant_tag: bool = False


@dataclass
class MsvcSignature:
    mangled: str
    has_this: bool
    has_sret: bool
    sret_ambiguous: bool
    return_is_float: bool
    return_is_void: bool
    return_is_class_or_struct: bool
    params: List[MsvcParam] = field(default_factory=list)

    @property
    def expected_abi_arg_count(self) -> int:
        return (1 if self.has_this else 0) + (1 if self.has_sret else 0) + len(self.params)

    def abi_param_is_float(self) -> List[bool]:
        flags: List[bool] = []
        if self.has_this:
            flags.append(False)
        if self.has_sret:
            flags.append(False)
        for p in self.params:
            flags.append(p.is_float)
        return flags

    def abi_param_kinds(self) -> List[str]:
        """Classify each x64 ABI parameter slot as 'ptr', 'float', 'int', or 'udt'."""
        kinds: List[str] = []
        if self.has_this:
            kinds.append("ptr")
        if self.has_sret:
            kinds.append("ptr")
        for p in self.params:
            kinds.append(_msvc_param_abi_kind(p.raw))
        return kinds


def _msvc_param_abi_kind(raw: str) -> str:
    r = raw
    if r.startswith("?") and len(r) >= 2 and r[1] in ("A", "B", "C", "D"):
        r = r[2:]
    if r.startswith("$$C") and len(r) >= 4:
        r = r[4:]
    if not r:
        return "int"
    if r.startswith(("$$Q", "$$A6")) or r[0] in ("P", "Q", "R", "S", "A", "B"):
        return "ptr"
    if r[0] in ("M", "N", "O"):
        return "float"
    if r[0] in ("V", "U", "T"):
        return "udt"
    return "int"


class MsvcMangleParseError(Exception):
    pass


class _MsvcParser:
    """Minimal, accurate MSVC x64 mangled function signature parser."""

    # Non-static member access/storage codes (implicit `this` in RCX).
    _MEMBER_WITH_THIS = set("ABEFIJMNQRUV")
    # Static member access/storage codes (no `this`).
    _STATIC_MEMBER = set("CDKLST")
    # Free/global function codes (no `this`).
    _FREE_FUNC = set("YZ")

    # Single-char primitive type codes in MSVC mangling.
    _SINGLE_PRIMS = set("CDEFGHIJKMNOXZ")
    _FLOAT_PRIMS = set("MNO")

    def __init__(self, s: str) -> None:
        self.s = s
        self.n = len(s)
        self.pos = 0
        self.is_ctor_or_dtor = False
        self.is_lambda_call_op = False

    def peek(self, k: int = 0) -> str:
        idx = self.pos + k
        return self.s[idx] if idx < self.n else ""

    def consume(self, count: int = 1) -> str:
        if self.pos + count > self.n:
            raise MsvcMangleParseError(f"unexpected EOF at {self.pos} in {self.s}")
        out = self.s[self.pos : self.pos + count]
        self.pos += count
        return out

    def expect(self, ch: str) -> None:
        got = self.consume(len(ch))
        if got != ch:
            raise MsvcMangleParseError(
                f"expected {ch!r} at {self.pos - len(ch)}, got {got!r} in {self.s}"
            )

    def _skip_identifier_until_at(self) -> str:
        start = self.pos
        while self.pos < self.n and self.s[self.pos] != "@":
            self.pos += 1
        if self.pos >= self.n:
            raise MsvcMangleParseError(f"unterminated identifier at {start} in {self.s}")
        out = self.s[start : self.pos]
        self.pos += 1  # consume '@'
        return out

    def _skip_template_number(self) -> None:
        # Encoded integer literal inside template args: $0<hex_digits>@ or $0<digit>
        # $0A@ -> 0, $00 -> 1, $07 -> 8, $0? -> negative, etc.
        if self.peek() == "?":
            self.consume(1)
        ch = self.peek()
        if ch.isdigit():
            self.consume(1)
            return
        while self.pos < self.n and self.s[self.pos] != "@":
            self.pos += 1
        if self.pos < self.n:
            self.pos += 1

    def _skip_template_name(self) -> str:
        # Current position is right after "?$"
        name = self._skip_identifier_until_at()
        # Template argument list runs until '@'
        while self.pos < self.n and self.peek() != "@":
            if self.peek() == "$" and self.peek(1) == "0":
                self.consume(2)
                self._skip_template_number()
            elif self.peek() == "$" and self.peek(1) == "1":
                self.consume(2)
                self._skip_symbol_ref()
            elif self.peek() == "$" and self.peek(1) == "$":
                self._parse_type([])
            else:
                self._parse_type([])
        self.expect("@")
        return name

    def _skip_symbol_ref(self) -> None:
        # Rare non-type template pointer argument (?sym@scope@@...)
        if self.peek() == "?":
            self.consume(1)
            self._skip_qualified_name()

    def _skip_operator_or_name(self) -> str:
        if self.peek() == "?":
            self.consume(1)
            c = self.peek()
            if c == "$":
                self.consume(1)
                return self._skip_template_name()
            if c in ("0", "1"):
                self.is_ctor_or_dtor = True
                self.consume(1)
                return f"?{c}"
            if c == "R":
                self.consume(1)
                return "?R"
            if c == "_":
                self.consume(2)
                return "?_"
            if c.isalnum() or c in "?":
                self.consume(1)
                return f"?{c}"
            raise MsvcMangleParseError(f"unsupported special name ?{c} at {self.pos} in {self.s}")
        return self._skip_identifier_until_at()

    def _skip_qualified_name(self, is_top_level: bool = False) -> List[str]:
        parts: List[str] = []
        first = True
        while self.pos < self.n:
            ch = self.peek()
            if ch == "@":
                self.consume(1)
                break
            if ch.isdigit():
                parts.append(self.consume(1))
                first = False
                continue
            if ch == "?" and self.peek(1) == "$":
                self.consume(2)
                parts.append(self._skip_template_name())
                first = False
                continue
            if first and is_top_level and ch == "?":
                part = self._skip_operator_or_name()
                parts.append(part)
                first = False
                continue
            if ch == "?" and self.peek(1) == "?":
                # Nested/local scope (e.g., ?foo@?1??bar@@...)
                self.consume(2)
                self._skip_qualified_name(is_top_level=False)
                first = False
                continue
            if ch == "?" and self.peek(1).isdigit():
                # Local static/lambda numbering ?1? or ?A0x...@
                self.consume(1)
                self._skip_identifier_until_at()
                first = False
                continue
            parts.append(self._skip_identifier_until_at())
            first = False
        if is_top_level and parts and parts[0] == "?R":
            if any("_lambda_" in p for p in parts[1:]):
                self.is_lambda_call_op = True
        return parts

    def _skip_cv_and_ptr64(self) -> None:
        # Optional 'E' (__ptr64), 'F' (__unaligned), 'I' (__restrict)
        while self.peek() in ("E", "F", "I"):
            self.consume(1)
        if self.peek() in ("A", "B", "C", "D"):
            self.consume(1)

    def _skip_calling_conv(self) -> None:
        if self.peek() in ("A", "B", "C", "D", "E", "F", "G", "H", "I", "Q"):
            self.consume(1)
        else:
            raise MsvcMangleParseError(f"unexpected calling conv {self.peek()!r} at {self.pos} in {self.s}")

    def _parse_func_type(self) -> None:
        # Function signature after $$A6 (or P6): <cc> <ret> <params> @Z (or XZ)
        self._skip_calling_conv()
        if self.peek() == "@":
            self.consume(1)
        else:
            self._parse_type([], is_return=True)
        # Params
        if self.peek() == "X":
            self.consume(1)
        else:
            local_refs: List[MsvcParam] = []
            while self.pos < self.n and self.peek() not in ("@", "Z"):
                self._parse_type(local_refs)
            if self.peek() == "@":
                self.consume(1)
        if self.peek() == "Z":
            self.consume(1)

    def _parse_type(
        self,
        backrefs: List[MsvcParam],
        is_return: bool = False,
        record_backref: bool = False,
    ) -> Tuple[MsvcParam, bool]:
        """Parse one MSVC type encoding. Returns (MsvcParam, is_class_or_struct_val)."""
        start = self.pos
        ch = self.peek()
        if not ch:
            raise MsvcMangleParseError(f"EOF expecting type at {self.pos} in {self.s}")

        # Backreference to previous parameter type (0..9)
        if ch.isdigit() and not is_return:
            idx = int(self.consume(1))
            if idx < len(backrefs):
                ref = backrefs[idx]
                return MsvcParam(raw=ref.raw, is_float=ref.is_float, is_integral_constant_tag=ref.is_integral_constant_tag), False
            return MsvcParam(raw=str(idx), is_float=False), False

        # Return-value cv qualifier: ?A / ?B / ?C / ?D before UDT or enum
        if ch == "?" and self.peek(1) in ("A", "B", "C", "D"):
            self.consume(2)
            ch = self.peek()

        # Special $$ prefixes: $$Q (rvalue ref), $$A6 (function type), $$CB / $$CC (const/vol)
        if ch == "$" and self.peek(1) == "$":
            self.consume(2)
            tag = self.peek()
            if tag == "Q":
                self.consume(1)
                self._skip_cv_and_ptr64()
                self._parse_type(backrefs, is_return=False, record_backref=False)
                raw = self.s[start : self.pos]
                p = MsvcParam(raw=raw, is_float=False)
                if record_backref and len(backrefs) < 10:
                    backrefs.append(p)
                return p, False
            if tag == "A" and self.peek(1) == "6":
                self.consume(2)
                self._parse_func_type()
                raw = self.s[start : self.pos]
                p = MsvcParam(raw=raw, is_float=False)
                if record_backref and len(backrefs) < 10:
                    backrefs.append(p)
                return p, False
            if tag == "C":
                self.consume(2)
                inner, is_udt = self._parse_type(backrefs, is_return=is_return, record_backref=False)
                raw = self.s[start : self.pos]
                p = MsvcParam(raw=raw, is_float=inner.is_float, is_integral_constant_tag=inner.is_integral_constant_tag)
                if record_backref and len(backrefs) < 10:
                    backrefs.append(p)
                return p, is_udt
            if tag == "T":
                # std::nullptr_t
                self.consume(1)
                raw = self.s[start : self.pos]
                p = MsvcParam(raw=raw, is_float=False)
                if record_backref and len(backrefs) < 10:
                    backrefs.append(p)
                return p, False
            raise MsvcMangleParseError(f"unsupported $$ type tag {tag!r} at {self.pos} in {self.s}")

        # Pointer / reference / array modifiers: P, Q, R, S, A, B
        if ch in ("P", "Q", "R", "S", "A", "B"):
            self.consume(1)
            # Function pointer: P6... or Q6...
            if self.peek() == "6":
                self.consume(1)
                self._parse_func_type()
            elif self.peek() == "8":
                # Member function pointer: P8Class@@...
                self.consume(1)
                self._skip_qualified_name()
                self._skip_cv_and_ptr64()
                self._parse_func_type()
            else:
                self._skip_cv_and_ptr64()
                self._parse_type(backrefs, is_return=False, record_backref=False)
            raw = self.s[start : self.pos]
            p = MsvcParam(raw=raw, is_float=False)
            if record_backref and len(backrefs) < 10:
                backrefs.append(p)
            return p, False

        # Enum: W4<qualified_name>
        if ch == "W":
            self.consume(2)  # W + underlying size digit (usually 4)
            self._skip_qualified_name()
            raw = self.s[start : self.pos]
            p = MsvcParam(raw=raw, is_float=False)
            if record_backref and len(backrefs) < 10:
                backrefs.append(p)
            return p, False

        # Class / Struct / Union by value: V, U, T
        if ch in ("V", "U", "T"):
            kind_ch = self.consume(1)
            parts = self._skip_qualified_name()
            raw = self.s[start : self.pos]
            is_ic_tag = (
                kind_ch == "U"
                and len(parts) >= 2
                and parts[0] == "integral_constant"
                and parts[-1] == "std"
            )
            p = MsvcParam(raw=raw, is_float=False, is_integral_constant_tag=is_ic_tag)
            if record_backref and len(backrefs) < 10:
                backrefs.append(p)
            return p, True

        # Extended primitives: _N (bool), _J (__int64), _K (unsigned __int64), _W (wchar_t), _S, _U, etc.
        if ch == "_":
            self.consume(2)
            raw = self.s[start : self.pos]
            p = MsvcParam(raw=raw, is_float=False)
            if record_backref and len(backrefs) < 10:
                backrefs.append(p)
            return p, False

        # Single-char primitive
        if ch in self._SINGLE_PRIMS:
            self.consume(1)
            return MsvcParam(raw=ch, is_float=(ch in self._FLOAT_PRIMS)), False

        raise MsvcMangleParseError(f"unrecognized type code {ch!r} at {self.pos} in {self.s}")

    def parse(self) -> MsvcSignature:
        if not self.s.startswith("?"):
            raise MsvcMangleParseError(f"not an MSVC mangled name: {self.s}")
        self.consume(1)
        self._skip_qualified_name(is_top_level=True)

        if self.pos >= self.n:
            raise MsvcMangleParseError(f"truncated after qualified name: {self.s}")

        access = self.consume(1)
        if access in self._MEMBER_WITH_THIS:
            has_this = True
            self._skip_cv_and_ptr64()
            self._skip_calling_conv()
        elif access in self._STATIC_MEMBER:
            has_this = False
            self._skip_calling_conv()
        elif access in self._FREE_FUNC:
            has_this = False
            self._skip_calling_conv()
        else:
            raise MsvcMangleParseError(f"unsupported access code {access!r} in {self.s}")

        # Return type
        has_sret = False
        sret_ambiguous = False
        ret_is_float = False
        ret_is_void = False
        ret_is_udt = False

        if self.peek() == "@":
            self.consume(1)
            if self.is_ctor_or_dtor:
                ret_is_void = True
            elif self.is_lambda_call_op:
                # MSVC omits lambda operator() return type; caller may or may not pass SRET.
                sret_ambiguous = True
            else:
                ret_is_void = True
        else:
            ret_param, is_udt = self._parse_type([], is_return=True, record_backref=False)
            ret_is_float = ret_param.is_float
            ret_is_void = (ret_param.raw == "X")
            ret_is_udt = is_udt
            if is_udt:
                # On x64 MSVC ABI, classes/structs with user ctors or >8B use hidden SRET.
                # Mark as SRET for class ('V') / struct ('U') returns.
                has_sret = True

        # Parameters
        params: List[MsvcParam] = []
        if self.peek() == "X":
            self.consume(1)
        else:
            backrefs: List[MsvcParam] = []
            while self.pos < self.n and self.peek() not in ("@", "Z"):
                p, _ = self._parse_type(backrefs, is_return=False, record_backref=True)
                params.append(p)
            if self.peek() == "@":
                self.consume(1)

        if self.peek() == "Z":
            self.consume(1)

        return MsvcSignature(
            mangled=self.s,
            has_this=has_this,
            has_sret=has_sret,
            sret_ambiguous=sret_ambiguous,
            return_is_float=ret_is_float,
            return_is_void=ret_is_void,
            return_is_class_or_struct=ret_is_udt,
            params=params,
        )


def parse_msvc_mangled(mangled: str) -> Optional[MsvcSignature]:
    if not mangled or not mangled.startswith("?"):
        return None
    return _MsvcParser(mangled).parse()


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
class SymDb:
    by_rva: Dict[int, List[SymEntry]]
    base_size_of_image: Optional[int]
    schema: str = "legacy-v4"
    types: Dict[str, Dict[str, object]] = field(default_factory=dict)

    def functions_at(self, rva: int) -> List[SymEntry]:
        return [e for e in self.by_rva.get(rva, []) if e.kind == "function"]

    def vtables_at(self, rva: int) -> List[SymEntry]:
        return [e for e in self.by_rva.get(rva, []) if e.kind == "vtable"]


def _sig_from_symdb_abi(abi: Dict[str, object], demangled: str) -> MsvcSignature:
    """Convert an explicit civ6-symdb/1.0 `abi` object into an exact MsvcSignature (sret_ambiguous=False)."""
    has_this = bool(abi.get("this", False))
    has_sret = bool(abi.get("sret", False))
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
            explicit_params.append(
                MsvcParam(raw=kind_to_raw.get(pkind, "H"), is_float=(pkind == "float"))
            )
    return MsvcSignature(
        mangled=f"abi:{demangled}",
        has_this=has_this,
        has_sret=has_sret,
        sret_ambiguous=False,
        return_is_float=(ret_kind == "float"),
        return_is_void=(ret_kind == "void"),
        return_is_class_or_struct=(ret_kind == "sret"),
        params=explicit_params,
    )


def _entry_signature(entry: SymEntry) -> Optional[MsvcSignature]:
    """Resolve ABI signature from explicit civ6-symdb/1.0 `abi` first, falling back to MSVC `mangled`."""
    if entry.abi is not None:
        return _sig_from_symdb_abi(entry.abi, entry.demangled)
    if entry.mangled:
        return parse_msvc_mangled(entry.mangled)
    return None


def load_symdb(path: pathlib.Path) -> SymDb:
    data = json.loads(path.read_text(encoding="utf-8"))
    by_rva: Dict[int, List[SymEntry]] = {}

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
            by_rva.setdefault(rva, []).append(
                SymEntry(
                    rva=rva,
                    kind="vtable",
                    demangled=str(vt.get("name", "")),
                    mangled=str(vt.get("mangled", "")),
                    confidence=str(vt.get("confidence", "auto")),
                )
            )

        for gl in data.get("globals", []):
            rva = int(gl["rva"])
            by_rva.setdefault(rva, []).append(
                SymEntry(
                    rva=rva,
                    kind="global",
                    demangled=str(gl.get("name", "")),
                    mangled=str(gl.get("mangled", "")),
                    confidence=str(gl.get("confidence", "auto")),
                )
            )

        return SymDb(
            by_rva=by_rva,
            base_size_of_image=base_size,
            schema=schema_val,
            types=data.get("types", {}) if isinstance(data.get("types"), dict) else {},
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


# ---------------------------------------------------------------------------
# C++ header & module detour parsers
# ---------------------------------------------------------------------------

def _strip_cpp_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _strip_cpp_comments_keep_lines(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _mask_cpp_strings_keep_lines(text: str) -> str:
    def _repl(m: re.Match) -> str:
        s = m.group(0)
        return '"' + "".join("\n" if ch == "\n" else " " for ch in s[1:-1]) + '"'

    return re.sub(r'"(?:\\.|[^"\\])*"', _repl, text)


def parse_gamecore_targets(path: pathlib.Path) -> List[Tuple[str, str, int]]:
    text = _strip_cpp_comments(path.read_text(encoding="utf-8"))
    entries: List[Tuple[str, str, int]] = []
    for m in re.finditer(
        r'\bP\(\s*([A-Za-z0-9_]+)\s*,\s*"([^"]+)"\s*,\s*(0x[0-9a-fA-F]+)',
        text,
    ):
        entries.append((m.group(1), m.group(2), int(m.group(3), 16)))
    return entries


def parse_profiler_targets(path: pathlib.Path) -> List[Tuple[int, str, str, int, str]]:
    text = _strip_cpp_comments(path.read_text(encoding="utf-8"))
    entries: List[Tuple[int, str, str, int, str]] = []
    for m in re.finditer(
        r'\bX\(\s*(\d+)\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*([A-Za-z0-9_|]+)',
        text,
    ):
        entries.append((int(m.group(1)), m.group(2), m.group(3), int(m.group(4), 16), m.group(5)))
    return entries


def _parse_rvas_header_impl(
    path: pathlib.Path,
    visited: set,
    func_rvas: List[Tuple[str, int]],
    vtbl_rvas: List[Tuple[str, int]],
    data_rvas: List[Tuple[str, int]],
    known_vals: Dict[str, int],
) -> None:
    resolved = path.resolve()
    if resolved in visited or not resolved.is_file():
        return
    visited.add(resolved)

    text = _strip_cpp_comments(resolved.read_text(encoding="utf-8"))
    abi_include_dir = pathlib.Path(__file__).resolve().parent.parent / "include"

    for raw_line in text.splitlines():
        line = raw_line.strip()
        inc_m = re.match(r'^#\s*include\s+["<]([^">]+)[">]', line)
        if inc_m:
            inc_rel = inc_m.group(1)
            if "rva" in pathlib.Path(inc_rel).name.lower():
                for base in (resolved.parent, abi_include_dir):
                    cand = base / inc_rel
                    if cand.is_file():
                        _parse_rvas_header_impl(cand, visited, func_rvas, vtbl_rvas, data_rvas, known_vals)
                        break
            continue

        m = re.match(
            r"^(?:inline\s+|static\s+)?constexpr\s+(?:std::)?uintptr_t\s+(k[A-Za-z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+|k[A-Za-z0-9_]+)[uUlL]*\s*;",
            line,
        )
        if not m:
            continue
        name, rhs = m.group(1), m.group(2)
        if rhs.startswith(("0x", "0X")):
            val = int(rhs, 16)
        elif rhs in known_vals:
            val = known_vals[rhs]
        else:
            continue
        known_vals[name] = val
        if name.startswith("kVtbl"):
            vtbl_rvas.append((name, val))
            continue
        if name.startswith("kGuid") or (name.startswith("kGlobal") and name.endswith("Ptr")):
            data_rvas.append((name, val))
            continue
        # Skip struct offsets, strides, sizes, and small constants in legacy mixed headers.
        if (
            name.startswith("kOff")
            or name.startswith("kSize")
            or name.endswith("Stride")
            or val < 0x1000
        ):
            continue
        func_rvas.append((name, val))


def parse_rvas_header(
    path: pathlib.Path,
) -> Tuple[List[Tuple[str, int]], List[Tuple[str, int]], List[Tuple[str, int]]]:
    """Return (function_rvas, vtable_rvas, data_rvas) extracted from GameCoreXP2Rvas.h or a wrapper Rvas.h."""
    func_rvas: List[Tuple[str, int]] = []
    vtbl_rvas: List[Tuple[str, int]] = []
    data_rvas: List[Tuple[str, int]] = []
    known_vals: Dict[str, int] = {}
    _parse_rvas_header_impl(path, set(), func_rvas, vtbl_rvas, data_rvas, known_vals)
    return func_rvas, vtbl_rvas, data_rvas


@dataclass
class CppTypedef:
    name: str
    ret_type: str
    params: List[str]

    @property
    def ret_is_float(self) -> bool:
        return _cpp_type_is_float(self.ret_type)

    @property
    def ret_is_pointer(self) -> bool:
        return "*" in self.ret_type

    @property
    def ret_is_void(self) -> bool:
        return _cpp_type_abi_kind(self.ret_type) == "void"

    def param_is_float(self) -> List[bool]:
        return [_cpp_type_is_float(p) for p in self.params]

    def param_abi_kinds(self) -> List[str]:
        return [_cpp_type_abi_kind(p) for p in self.params]


def _cpp_type_is_float(t: str) -> bool:
    if "*" in t or "&" in t:
        return False
    return bool(re.search(r"\b(?:float|double)\b", t))


def _cpp_type_abi_kind(t: str) -> str:
    cleaned = re.sub(r"\b(?:const|volatile|struct|class|enum)\b", "", t).strip()
    if cleaned == "void":
        return "void"
    if "*" in cleaned or "&" in cleaned:
        return "ptr"
    if re.search(r"\b(?:float|double)\b", cleaned):
        return "float"
    if re.search(
        r"\b(?:bool|char|wchar_t|short|int|long|signed|unsigned|"
        r"int8_t|uint8_t|int16_t|uint16_t|int32_t|uint32_t|int64_t|uint64_t|"
        r"size_t|ssize_t|ptrdiff_t|uintptr_t|intptr_t|DWORD|WORD|BYTE|BOOL|HRESULT)\b",
        cleaned,
    ):
        return "int"
    return "udt"


def _split_cpp_params(param_str: str) -> List[str]:
    s = param_str.strip()
    if not s or s == "void":
        return []
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    for ch in s:
        if ch in "(<[":
            depth += 1
            buf.append(ch)
        elif ch in ")>]":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _extract_balanced_calls(text: str, fn_pattern: str) -> List[str]:
    out: List[str] = []
    for m in re.finditer(fn_pattern + r"\s*\(", text):
        i = m.end()
        depth = 1
        while i < len(text) and depth > 0:
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
            i += 1
        out.append(text[m.end() : i - 1])
    return out


def parse_module_hooks(
    modules_dir: pathlib.Path,
) -> List[Tuple[pathlib.Path, str, str, CppTypedef]]:
    """Find hooked detour registrations referencing kP_<ID> and resolve their C++ typedefs."""
    results: List[Tuple[pathlib.Path, str, str, CppTypedef]] = []
    for cpp in sorted(modules_dir.rglob("*.cpp")):
        text = _strip_cpp_comments(cpp.read_text(encoding="utf-8"))

        typedefs: Dict[str, CppTypedef] = {}
        for m in re.finditer(
            r"\btypedef\s+([^;]+?)\(\s*(?:__fastcall|__cdecl|__stdcall)?\s*\*\s*([A-Za-z0-9_]+)\s*\)\s*\(([^)]*)\)\s*;",
            text,
            flags=re.S,
        ):
            ret_t = " ".join(m.group(1).split())
            name = m.group(2)
            params = _split_cpp_params(" ".join(m.group(3).split()))
            typedefs[name] = CppTypedef(name=name, ret_type=ret_t, params=params)

        for m in re.finditer(
            r"\busing\s+([A-Za-z0-9_]+)\s*=\s*([^;]+?)\(\s*(?:__fastcall|__cdecl|__stdcall)?\s*\*\s*\)\s*\(([^)]*)\)\s*;",
            text,
            flags=re.S,
        ):
            name = m.group(1)
            ret_t = " ".join(m.group(2).split())
            params = _split_cpp_params(" ".join(m.group(3).split()))
            typedefs[name] = CppTypedef(name=name, ret_type=ret_t, params=params)

        if not typedefs:
            continue

        var_types: Dict[str, str] = {}
        for m in re.finditer(r"\b([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s*(?:=|;)", text):
            tname, vname = m.group(1), m.group(2)
            if tname in typedefs:
                var_types[vname] = tname

        seen_pairs = set()
        # Match direct InstallExclusive/InstallShared/InstallHook(...) and helper lambdas like hook(kP_..., ..., &g_orig...)
        for body in _extract_balanced_calls(text, r"(?:Install(?:Exclusive|Shared|Hook)?|\bhook)"):
            mp = re.search(r"\bkP_([A-Za-z0-9_]+)\b", body)
            if not mp:
                continue
            pid = mp.group(1)
            # Find any referenced variable whose declared type is a parsed function typedef
            matched_var = None
            for mv in re.finditer(r"&\s*([A-Za-z0-9_]+)\b", body):
                vname = mv.group(1)
                if vname in var_types:
                    matched_var = vname
                    break
            if not matched_var:
                continue
            key = (cpp, pid, matched_var)
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            results.append((cpp, pid, matched_var, typedefs[var_types[matched_var]]))

    return results


# ---------------------------------------------------------------------------
# Contract checks
# ---------------------------------------------------------------------------

def check_gamecore_targets(
    symdb: SymDb,
    targets_path: pathlib.Path,
) -> Tuple[List[str], List[str], Dict[str, Tuple[str, int]]]:
    errors: List[str] = []
    notes: List[str] = []
    prologues = parse_gamecore_targets(targets_path)
    by_id: Dict[str, Tuple[str, int]] = {}

    for pid, label, rva in prologues:
        by_id[pid] = (label, rva)
        funcs = symdb.functions_at(rva)
        if funcs:
            continue
        # Explicitly unnamed parenthesized internal helpers (e.g. "(helper)") have no PDB symbol name;
        # still check image bounds if baseSizeOfImage is known.
        if label.startswith("(") and label.endswith(")"):
            if symdb.base_size_of_image is not None and (rva < 0x1000 or rva >= symdb.base_size_of_image):
                errors.append(
                    f"[GameCoreTargets] {pid} ({label}) RVA 0x{rva:x} is outside image bounds "
                    f"(0x1000..0x{symdb.base_size_of_image:x})"
                )
            else:
                notes.append(f"[GameCoreTargets] skipped unnamed helper {pid} ({label}) at 0x{rva:x}")
            continue

        entries = symdb.by_rva.get(rva, [])
        if entries:
            kinds = ", ".join(sorted({e.kind for e in entries}))
            errors.append(
                f"[GameCoreTargets] {pid} ({label}) at 0x{rva:x} is not a function in symdb (found kind={kinds})"
            )
        else:
            errors.append(
                f"[GameCoreTargets] {pid} ({label}) RVA 0x{rva:x} is not a function start in symdb"
            )

    return errors, notes, by_id


def check_profiler_targets(
    symdb: SymDb,
    profiler_path: pathlib.Path,
) -> Tuple[List[str], int]:
    errors: List[str] = []
    probes = parse_profiler_targets(profiler_path)

    for idx, name, _group, rva, flags in probes:
        funcs = symdb.functions_at(rva)
        if not funcs:
            errors.append(
                f"[ProfilerTargets] probe #{idx} ({name}) RVA 0x{rva:x} is not a function start in symdb"
            )
            continue

        # 1. Verify probe label matches at least one demangled symbol at this RVA (handles COMDAT folding)
        if not any(probe_label_matches_demangled(name, f.demangled) for f in funcs):
            dem_list = " | ".join(f.demangled for f in funcs)
            errors.append(
                f"[ProfilerTargets] probe #{idx} label mismatch at 0x{rva:x}: "
                f"label={name!r}, symdb={dem_list!r}"
            )

        # 2. Verify generic 4-arg integer trampoline compatibility (unless custom signature flag is set)
        if "PathSig" not in flags:
            for f in funcs:
                if f.abi is None and not f.mangled:
                    continue
                try:
                    sig = _entry_signature(f)
                except MsvcMangleParseError:
                    continue
                if sig is None:
                    continue
                if sig.return_is_float or any(sig.abi_param_is_float()):
                    errors.append(
                        f"[ProfilerTargets] probe #{idx} ({name}) at 0x{rva:x} uses floating-point ABI "
                        f"but is registered as a generic integer-only probe ({sig.mangled})"
                    )
                if sig.expected_abi_arg_count > 4:
                    errors.append(
                        f"[ProfilerTargets] probe #{idx} ({name}) at 0x{rva:x} takes "
                        f"{sig.expected_abi_arg_count} ABI args (>4) without custom signature flag ({sig.mangled})"
                    )
                break

    return errors, len(probes)


def check_module_detours(
    symdb: SymDb,
    modules_dir: pathlib.Path,
    prologues_by_id: Dict[str, Tuple[str, int]],
) -> Tuple[List[str], int, int]:
    errors: List[str] = []
    hooks = parse_module_hooks(modules_dir)
    checked_sigs = 0

    for cpp, pid, var_name, td in hooks:
        if pid not in prologues_by_id:
            errors.append(
                f"[ModuleDetours] {cpp.name}: hook references unknown prologue kP_{pid} ({td.name} {var_name})"
            )
            continue

        _label, rva = prologues_by_id[pid]
        funcs = symdb.functions_at(rva)
        if not funcs:
            errors.append(
                f"[ModuleDetours] {cpp.name}: kP_{pid} RVA 0x{rva:x} not found as function in symdb"
            )
            continue

        sig_funcs = [f for f in funcs if f.abi is not None or f.mangled]
        if not sig_funcs:
            continue

        # A COMDAT-folded RVA may have multiple symbols; pass if any symbol matches.
        parsed_sigs: List[Tuple[SymEntry, MsvcSignature]] = []
        for f in sig_funcs:
            try:
                sig = _entry_signature(f)
            except MsvcMangleParseError as exc:
                errors.append(
                    f"[ModuleDetours] {cpp.name}: failed to parse MSVC mangled symbol for kP_{pid} "
                    f"(0x{rva:x}): {exc}"
                )
                continue
            if sig is not None:
                parsed_sigs.append((f, sig))

        if not parsed_sigs:
            continue

        checked_sigs += 1
        cpp_argc = len(td.params)
        cpp_floats = td.param_is_float()

        best_err: Optional[str] = None
        matched_any = False
        for sym_entry, sig in parsed_sigs:
            err = _compare_typedef_to_sig(cpp.name, pid, rva, td, cpp_argc, cpp_floats, sym_entry, sig)
            if err is None:
                matched_any = True
                break
            if best_err is None:
                best_err = err

        if not matched_any and best_err is not None:
            errors.append(best_err)

    return errors, len(hooks), checked_sigs


def _compare_typedef_to_sig(
    filename: str,
    pid: str,
    rva: int,
    td: CppTypedef,
    cpp_argc: int,
    cpp_floats: List[bool],
    sym_entry: SymEntry,
    sig: MsvcSignature,
) -> Optional[str]:
    expected = sig.expected_abi_arg_count

    # Allow omitting trailing empty std::integral_constant<...> tag-dispatch params in x64 register slots (<=4).
    trailing_tags = 0
    for p in reversed(sig.params):
        if p.is_integral_constant_tag:
            trailing_tags += 1
        else:
            break

    allowed_counts = {expected}
    if sig.sret_ambiguous:
        allowed_counts.add(expected + 1)
    if expected <= 4 and trailing_tags > 0:
        for k in range(1, trailing_tags + 1):
            allowed_counts.add(expected - k)

    if cpp_argc not in allowed_counts:
        return (
            f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
            f"typedef {td.name} has {cpp_argc} param(s), but MSVC x64 ABI expects {expected} "
            f"(this={int(sig.has_this)}, sret={int(sig.has_sret)}, explicit={len(sig.params)}) "
            f"[{sym_entry.mangled}]"
        )

    # Check SRET pointer convention when MSVC returns a class/struct by value.
    if sig.has_sret and not td.ret_is_pointer:
        return (
            f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
            f"typedef {td.name} returns non-pointer {td.ret_type!r}, but MSVC returns UDT via hidden SRET "
            f"[{sym_entry.mangled}]"
        )

    # Check void return convention: calling a void MSVC function as non-void reads garbage RAX.
    if sig.return_is_void and not sig.sret_ambiguous and not td.ret_is_void:
        return (
            f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
            f"typedef {td.name} returns non-void {td.ret_type!r}, but MSVC returns void "
            f"[{sym_entry.mangled}]"
        )

    # Check floating-point return convention.
    if not sig.sret_ambiguous and (td.ret_is_float != sig.return_is_float):
        return (
            f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
            f"typedef {td.name} return float={td.ret_is_float} mismatches MSVC return float={sig.return_is_float} "
            f"[{sym_entry.mangled}]"
        )

    # Check per-parameter floating-point & pointer-vs-scalar ABI conventions.
    msvc_floats = sig.abi_param_is_float()
    msvc_kinds = sig.abi_param_kinds()
    if sig.sret_ambiguous and cpp_argc == expected + 1:
        # Insert hidden SRET slot right after `this` (or at 0 if static/free)
        insert_idx = 1 if sig.has_this else 0
        msvc_floats = msvc_floats[:insert_idx] + [False] + msvc_floats[insert_idx:]
        msvc_kinds = msvc_kinds[:insert_idx] + ["ptr"] + msvc_kinds[insert_idx:]

    cpp_kinds = td.param_abi_kinds()
    compare_len = min(len(cpp_floats), len(msvc_floats))
    for i in range(compare_len):
        if cpp_floats[i] != msvc_floats[i]:
            return (
                f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
                f"typedef {td.name} arg[{i}] float={cpp_floats[i]} mismatches MSVC arg[{i}] float={msvc_floats[i]} "
                f"[{sym_entry.mangled}]"
            )
        mk = msvc_kinds[i]
        ck = cpp_kinds[i]
        if mk == "ptr" and ck == "int":
            return (
                f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
                f"typedef {td.name} arg[{i}] ({td.params[i]!r}) is scalar int, but MSVC expects pointer/ref "
                f"[{sym_entry.mangled}]"
            )
        if mk == "int" and ck == "ptr":
            return (
                f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
                f"typedef {td.name} arg[{i}] ({td.params[i]!r}) is pointer/ref, but MSVC expects scalar int/enum/bool "
                f"[{sym_entry.mangled}]"
            )

    return None


def check_rvas_header(
    symdb: SymDb,
    rvas_path: pathlib.Path,
) -> Tuple[List[str], int, int, int]:
    errors: List[str] = []
    func_rvas, vtbl_rvas, data_rvas = parse_rvas_header(rvas_path)

    if not func_rvas and not vtbl_rvas and not data_rvas:
        errors.append(
            f"[RvasHeader] parsed 0 RVAs from {rvas_path} (empty header or unresolved wrapper #include)"
        )
        return errors, 0, 0, 0

    for name, rva in func_rvas:
        if not symdb.functions_at(rva):
            entries = symdb.by_rva.get(rva, [])
            if entries:
                kinds = ", ".join(sorted({e.kind for e in entries}))
                errors.append(
                    f"[RvasHeader] {name} = 0x{rva:x} is not a function in symdb (found kind={kinds})"
                )
            else:
                errors.append(
                    f"[RvasHeader] {name} = 0x{rva:x} is not a function start in symdb"
                )

    for name, rva in vtbl_rvas:
        if not symdb.vtables_at(rva):
            entries = symdb.by_rva.get(rva, [])
            if entries:
                kinds = ", ".join(sorted({e.kind for e in entries}))
                errors.append(
                    f"[RvasHeader] {name} = 0x{rva:x} is not a vtable in symdb (found kind={kinds})"
                )
            else:
                errors.append(
                    f"[RvasHeader] {name} = 0x{rva:x} is not found in symdb"
                )

    for name, rva in data_rvas:
        if rva < 0x1000 or (symdb.base_size_of_image and rva >= symdb.base_size_of_image):
            errors.append(
                f"[RvasHeader] data RVA {name} = 0x{rva:x} out of image bounds (size=0x{symdb.base_size_of_image:x})"
            )

    return errors, len(func_rvas), len(vtbl_rvas), len(data_rvas)


def parse_rva_detours_file(
    cpp_path: pathlib.Path,
    rva_by_name: Dict[str, int],
) -> List[Tuple[str, int, CppTypedef]]:
    """Extract (rva_name, rva, CppTypedef) for detours hooked directly via rva::k* constants.

    Supports both:
      - RulesSession-style hook table rows: `{rva::kFoo, reinterpret_cast<void*>(&DetourFoo), ...}`
      - Single-hook plugin style: `static constexpr uintptr_t kLocal = ...::rva::kFoo;` paired
        with `InstallHook(..., &DetourFoo, ...)` where `DetourFoo` is defined in the same TU.
    """
    text = _strip_cpp_comments(cpp_path.read_text(encoding="utf-8"))

    # Parse local RVA aliases: `constexpr uintptr_t kLocal = ...::kTarget;` or `= 0x...;`
    local_rvas: Dict[str, Tuple[str, int]] = {}
    for m in re.finditer(
        r"\bconstexpr\s+(?:std::)?uintptr_t\s+(k[A-Za-z0-9_]+)\s*=\s*(?:[A-Za-z0-9_:]*::)?(k[A-Za-z0-9_]+|0x[0-9a-fA-F]+)[uUlL]*\s*;",
        text,
    ):
        lname, rhs = m.group(1), m.group(2)
        if rhs.startswith(("0x", "0X")):
            local_rvas[lname] = (lname, int(rhs, 16))
        elif rhs in rva_by_name:
            local_rvas[lname] = (rhs, rva_by_name[rhs])

    # Parse Detour* function definitions in the TU
    detours: Dict[str, CppTypedef] = {}
    for m in re.finditer(
        r"(?:^|\n)\s*(?:static\s+)?([A-Za-z0-9_\s\*]+?)\s+(?:__cdecl|__fastcall|__stdcall|CIV6_XP2_ABI_CALL)\s+(Detour[A-Za-z0-9_]+)\s*\(([^)]*)\)\s*\{",
        text,
        flags=re.S,
    ):
        ret_t = " ".join(m.group(1).split())
        dname = m.group(2)
        params = _split_cpp_params(" ".join(m.group(3).split()))
        detours[dname] = CppTypedef(name=dname, ret_type=ret_t, params=params)

    results: List[Tuple[str, int, CppTypedef]] = []
    seen = set()

    # Pattern 1: HookDesc rows `{rva::kName, reinterpret_cast<void*>(&DetourName), ...}`
    for m in re.finditer(
        r"\{\s*(?:[A-Za-z0-9_:]*::)?rva::(k[A-Za-z0-9_]+)\s*,\s*reinterpret_cast<void\s*\*>\(\s*&\s*(Detour[A-Za-z0-9_]+)\s*\)",
        text,
    ):
        rname, dname = m.group(1), m.group(2)
        if dname in detours and (rname, dname) not in seen:
            seen.add((rname, dname))
            results.append((rname, rva_by_name.get(rname, -1), detours[dname]))

    # Pattern 2: InstallHook(target, ...&DetourName...) with a single local RVA target in the TU
    for body in _extract_balanced_calls(text, r"InstallHook"):
        md = re.search(r"&\s*(Detour[A-Za-z0-9_]+)\b", body)
        if not md:
            continue
        dname = md.group(1)
        if dname not in detours:
            continue
        # Look for an rva::k* or local kRva* referenced in the call or in `base + kLocal` in the TU
        mr = re.search(r"\brva::(k[A-Za-z0-9_]+)\b", body)
        if mr:
            rname = mr.group(1)
            if (rname, dname) not in seen:
                seen.add((rname, dname))
                results.append((rname, rva_by_name.get(rname, -1), detours[dname]))
            continue
        # Check `info.base + kLocal` or `gcBase + kLocal` earlier in the TU
        matched_local = None
        for ml in re.finditer(r"\+\s*(k[A-Za-z0-9_]+)\b", text):
            cand = ml.group(1)
            if cand in local_rvas:
                matched_local = local_rvas[cand]
                break
        if matched_local is not None:
            rname, rval = matched_local
            if (rname, dname) not in seen:
                seen.add((rname, dname))
                results.append((rname, rval, detours[dname]))

    return results


def check_rva_detours(
    symdb: SymDb,
    detour_files: Sequence[pathlib.Path],
    rva_by_name: Dict[str, int],
) -> Tuple[List[str], int, int]:
    errors: List[str] = []
    total_hooks = 0
    checked_sigs = 0

    for cpp in detour_files:
        hooks = parse_rva_detours_file(cpp, rva_by_name)
        if not hooks:
            errors.append(f"[RvaDetours] {cpp.name}: parsed 0 detour hooks")
            continue
        for rname, rva, td in hooks:
            total_hooks += 1
            if rva < 0:
                errors.append(f"[RvaDetours] {cpp.name}: unknown RVA symbol {rname} for {td.name}")
                continue
            funcs = symdb.functions_at(rva)
            if not funcs:
                errors.append(f"[RvaDetours] {cpp.name}: {rname} (0x{rva:x}) is not a function in symdb")
                continue
            sig_funcs = [f for f in funcs if f.abi is not None or f.mangled]
            if not sig_funcs:
                continue
            parsed_sigs: List[Tuple[SymEntry, MsvcSignature]] = []
            for f in sig_funcs:
                try:
                    sig = _entry_signature(f)
                except MsvcMangleParseError as exc:
                    errors.append(
                        f"[RvaDetours] {cpp.name}: failed to parse MSVC mangled symbol for {rname} (0x{rva:x}): {exc}"
                    )
                    continue
                if sig is not None:
                    parsed_sigs.append((f, sig))
            if not parsed_sigs:
                continue
            checked_sigs += 1
            cpp_argc = len(td.params)
            cpp_floats = td.param_is_float()
            best_err: Optional[str] = None
            matched_any = False
            for sym_entry, sig in parsed_sigs:
                err = _compare_typedef_to_sig(cpp.name, rname, rva, td, cpp_argc, cpp_floats, sym_entry, sig)
                if err is None:
                    matched_any = True
                    break
                if best_err is None:
                    best_err = err
            if not matched_any and best_err is not None:
                errors.append(best_err.replace("[ModuleDetours]", "[RvaDetours]"))

    return errors, total_hooks, checked_sigs


_CALLSITE_USING_RE = re.compile(
    r"\busing\s+([A-Za-z0-9_]+)\s*=\s*([^;={}]+?)\(\s*(?:CIV6_XP2_ABI_CALL|__cdecl|__fastcall|__stdcall)?\s*\*\s*\)\s*\(([^)]*)\)\s*;",
    re.S,
)
_CALLSITE_TYPEDEF_RE = re.compile(
    r"\btypedef\s+([^;={}]+?)\(\s*(?:CIV6_XP2_ABI_CALL|__cdecl|__fastcall|__stdcall)?\s*\*\s*([A-Za-z0-9_]+)\s*\)\s*\(([^)]*)\)\s*;",
    re.S,
)
_CALLSITE_CAST_RE = re.compile(
    r"\breinterpret_cast<\s*([^>]+?)\s*>\s*\(([^;{}]*?\brva::(k[A-Za-z0-9_]+)[^;{}]*?)\)",
    re.S,
)
_CALLSITE_INLINE_FN_RE = re.compile(
    r"^(.+?)\(\s*(?:CIV6_XP2_ABI_CALL|__cdecl|__fastcall|__stdcall)?\s*\*\s*\)\s*\(([^)]*)\)$",
    re.S,
)


def parse_rva_callsites_file(
    cpp_path: pathlib.Path,
    rva_by_name: Dict[str, int],
) -> Tuple[List[Tuple[int, str, int, CppTypedef]], List[str]]:
    """Extract (line_no, rva_name, rva, CppTypedef) for `reinterpret_cast<Fn*>(... + rva::k*)` sites.

    Tracks C++ lexical brace scopes so locally shadowed `using Fn*` / `typedef` aliases inside
    different functions resolve to their enclosing scope's definition.
    """
    raw = cpp_path.read_text(encoding="utf-8")
    clean = _mask_cpp_strings_keep_lines(_strip_cpp_comments_keep_lines(raw))

    events: List[Tuple[int, int, str, object]] = []
    for m in re.finditer(r"[{}]", clean):
        events.append((m.start(), 0, "brace", m.group(0)))
    for m in _CALLSITE_USING_RE.finditer(clean):
        name = m.group(1)
        ret_t = " ".join(m.group(2).split())
        params = _split_cpp_params(" ".join(m.group(3).split()))
        events.append((m.start(), 1, "td", (name, CppTypedef(name=name, ret_type=ret_t, params=params))))
    for m in _CALLSITE_TYPEDEF_RE.finditer(clean):
        ret_t = " ".join(m.group(1).split())
        name = m.group(2)
        params = _split_cpp_params(" ".join(m.group(3).split()))
        events.append((m.start(), 1, "td", (name, CppTypedef(name=name, ret_type=ret_t, params=params))))
    for m in _CALLSITE_CAST_RE.finditer(clean):
        line_no = clean.count("\n", 0, m.start()) + 1
        cast_type = " ".join(m.group(1).split())
        expr = m.group(2)
        rva_names = re.findall(r"\brva::(k[A-Za-z0-9_]+)\b", expr)
        if rva_names:
            events.append((m.start(), 2, "cast", (line_no, cast_type, rva_names)))

    events.sort(key=lambda x: (x[0], x[1]))
    scopes: List[Dict[str, CppTypedef]] = [{}]
    results: List[Tuple[int, str, int, CppTypedef]] = []
    unresolved_errors: List[str] = []

    def _lookup_td(tname: str) -> Optional[CppTypedef]:
        for sc in reversed(scopes):
            if tname in sc:
                return sc[tname]
        return None

    for _pos, _prio, kind, payload in events:
        if kind == "brace":
            if payload == "{":
                scopes.append({})
            elif len(scopes) > 1:
                scopes.pop()
        elif kind == "td":
            name, td = payload  # type: ignore[misc]
            scopes[-1][name] = td
        elif kind == "cast":
            line_no, cast_type, rva_names = payload  # type: ignore[misc]
            td = _lookup_td(cast_type)
            if td is None:
                im = _CALLSITE_INLINE_FN_RE.match(cast_type)
                if im:
                    td = CppTypedef(
                        name="<inline>",
                        ret_type=" ".join(im.group(1).split()),
                        params=_split_cpp_params(" ".join(im.group(2).split())),
                    )
            if td is None:
                continue
            for rname in rva_names:
                if rname in rva_by_name:
                    results.append((line_no, rname, rva_by_name[rname], td))
                elif not (
                    rname.startswith(("kOff", "kSize", "kVtbl", "kGuid", "kHash"))
                    or rname.endswith(("Stride", "Slot", "Mask", "Count", "Ptr"))
                ):
                    unresolved_errors.append(
                        f"[RvaCallsites] {cpp_path.name}:{line_no}: unknown function RVA symbol rva::{rname} for {td.name}"
                    )

    return results, unresolved_errors


def _expand_callsite_paths(paths: Sequence[pathlib.Path]) -> List[pathlib.Path]:
    expanded: List[pathlib.Path] = []
    seen = set()
    for p in paths:
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix in (".cpp", ".cc", ".cxx", ".h", ".hpp"):
                    rp = child.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        expanded.append(child)
        else:
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                expanded.append(p)
    return expanded


def _parse_rva_doc_sigs_impl(
    path: pathlib.Path,
    visited: set,
    doc_sigs: Dict[str, CppTypedef],
) -> None:
    resolved = path.resolve()
    if resolved in visited or not resolved.is_file():
        return
    visited.add(resolved)

    abi_include_dir = pathlib.Path(__file__).resolve().parent.parent / "include"
    for raw_line in resolved.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        inc_m = re.match(r'^#\s*include\s+["<]([^">]+)[">]', line)
        if inc_m:
            inc_rel = inc_m.group(1)
            if "rva" in pathlib.Path(inc_rel).name.lower():
                for base in (resolved.parent, abi_include_dir):
                    cand = base / inc_rel
                    if cand.is_file():
                        _parse_rva_doc_sigs_impl(cand, visited, doc_sigs)
                        break
            continue

        m = re.match(
            r"^(?:inline\s+|static\s+)?constexpr\s+(?:std::)?uintptr_t\s+(k[A-Za-z0-9_]+)\s*=\s*(?:0x[0-9a-fA-F]+|k[A-Za-z0-9_]+)[uUlL]*\s*;\s*//\s*(.+)$",
            line,
        )
        if not m:
            continue
        name, comment = m.group(1), m.group(2).strip()
        # Strip optional leading `Qualified::Name: ` prefix, `[TAG]` prefixes (e.g. `[SRET]`),
        # inline `/* ... */` comments, and return-value notes like `ValidationResult (1 == VALID) (Args...)`.
        comment_clean = re.sub(r"^[A-Za-z_][A-Za-z0-9_:~]*:\s+", "", comment)
        comment_clean = re.sub(r"^(?:\[[^\]]+\]\s*)+", "", comment_clean)
        comment_clean = re.sub(r"/\*.*?\*/", "", comment_clean)
        comment_clean = re.sub(r"\([^)]*(?:==|!=|<=|>=)[^)]*\)\s*(?=\()", "", comment_clean)
        cm = re.match(r"^([A-Za-z0-9_:<>\s\*&]+?)\s*\(([^)]*)\)", comment_clean)
        if not cm:
            continue
        ret_t = " ".join(cm.group(1).split())
        params = _split_cpp_params(" ".join(cm.group(2).split()))
        if ret_t and (
            " " not in ret_t
            or any(
                tok in ret_t
                for tok in (
                    "void",
                    "bool",
                    "int",
                    "uint",
                    "float",
                    "double",
                    "char",
                    "size_t",
                    "const",
                    "*",
                    "&",
                    "PlotCoord",
                    "ComponentID",
                    "DefCollection",
                    "FixedPoint",
                )
            )
        ):
            doc_sigs[name] = CppTypedef(name=f"header:{name}", ret_type=ret_t, params=params)


def parse_rva_doc_sigs(path: pathlib.Path) -> Dict[str, CppTypedef]:
    """Extract documented C++ signature comments (`// Ret (Arg0, ...)`) from an RVA header."""
    doc_sigs: Dict[str, CppTypedef] = {}
    _parse_rva_doc_sigs_impl(path, set(), doc_sigs)
    return doc_sigs


def check_rva_callsites(
    symdb: SymDb,
    callsite_paths: Sequence[pathlib.Path],
    rva_by_name: Dict[str, int],
    doc_sigs: Optional[Dict[str, CppTypedef]] = None,
) -> Tuple[List[str], int, int, int]:
    errors: List[str] = []
    total_sites = 0
    mangled_checked = 0
    doc_checked = 0

    files = _expand_callsite_paths(callsite_paths)
    for cpp in files:
        sites, unresolved = parse_rva_callsites_file(cpp, rva_by_name)
        errors.extend(unresolved)
        for line_no, rname, rva, td in sites:
            total_sites += 1
            funcs = symdb.functions_at(rva)
            if not funcs:
                errors.append(
                    f"[RvaCallsites] {cpp.name}:{line_no}: {rname} (0x{rva:x}) is not a function in symdb"
                )
                continue
            sig_funcs = [f for f in funcs if f.abi is not None or f.mangled]
            if not sig_funcs:
                # Fallback: validate unmangled symdb functions against verified header signature comments.
                if doc_sigs and rname in doc_sigs:
                    doc_checked += 1
                    ds = doc_sigs[rname]
                    if len(td.params) != len(ds.params):
                        errors.append(
                            f"[RvaCallsites] {cpp.name}:{line_no}: {rname} (0x{rva:x}, {funcs[0].demangled}) "
                            f"typedef {td.name} has {len(td.params)} param(s), but verified header contract expects "
                            f"{len(ds.params)} ({ds.ret_type} ({', '.join(ds.params)}))"
                        )
                    elif td.ret_is_float != ds.ret_is_float:
                        errors.append(
                            f"[RvaCallsites] {cpp.name}:{line_no}: {rname} (0x{rva:x}, {funcs[0].demangled}) "
                            f"typedef {td.name} return float={td.ret_is_float} mismatches header contract float={ds.ret_is_float}"
                        )
                    elif td.param_is_float() != ds.param_is_float():
                        errors.append(
                            f"[RvaCallsites] {cpp.name}:{line_no}: {rname} (0x{rva:x}, {funcs[0].demangled}) "
                            f"typedef {td.name} param float flags mismatch header contract ({ds.ret_type} ({', '.join(ds.params)}))"
                        )
                    elif ds.ret_is_void and not td.ret_is_void:
                        errors.append(
                            f"[RvaCallsites] {cpp.name}:{line_no}: {rname} (0x{rva:x}, {funcs[0].demangled}) "
                            f"typedef {td.name} returns non-void {td.ret_type!r}, but header contract returns void"
                        )
                continue
            parsed_sigs: List[Tuple[SymEntry, MsvcSignature]] = []
            for f in sig_funcs:
                try:
                    sig = _entry_signature(f)
                except MsvcMangleParseError as exc:
                    errors.append(
                        f"[RvaCallsites] {cpp.name}:{line_no}: failed to parse MSVC mangled symbol "
                        f"for {rname} (0x{rva:x}): {exc}"
                    )
                    continue
                if sig is not None:
                    parsed_sigs.append((f, sig))
            if not parsed_sigs:
                continue
            mangled_checked += 1
            cpp_argc = len(td.params)
            cpp_floats = td.param_is_float()
            best_err: Optional[str] = None
            matched_any = False
            for sym_entry, sig in parsed_sigs:
                err = _compare_typedef_to_sig(
                    f"{cpp.name}:{line_no}", rname, rva, td, cpp_argc, cpp_floats, sym_entry, sig
                )
                if err is None:
                    matched_any = True
                    break
                if best_err is None:
                    best_err = err
            if not matched_any and best_err is not None:
                errors.append(best_err.replace("[ModuleDetours]", "[RvaCallsites]").replace(f"kP_{rname}", rname))

    if total_sites == 0 and not errors:
        errors.append("[RvaCallsites] parsed 0 RVA call sites from --rva-callsites inputs")

    return errors, total_sites, mangled_checked, doc_checked


# ---------------------------------------------------------------------------
# Built-in self-tests (100% synthetic clean-room fixtures)
# ---------------------------------------------------------------------------

def run_self_tests() -> int:
    """Prove the validator passes valid fixtures and catches all 3+ regression classes."""
    synthetic_symdb = {
        "version": 4,
        "baseSizeOfImage": "0x200000",
        "symbols": [
            {
                "rva": "0x10000",
                "kind": "function",
                "demangled": "Example::City::Queue::GetBuildCost",
                "mangled": "?GetBuildCost@Queue@City@Example@@QEBAHW4ItemTypes@3@W4FeatTypes@3@W4ResTypes@3@@Z",
            },
            {
                "rva": "0x10100",
                "kind": "function",
                "demangled": "Example::AI::Planner::DoTurnActivate",
                "mangled": "?DoTurnActivate@Planner@AI@Example@@QEAAX_N@Z",
            },
            {
                "rva": "0x10200",
                "kind": "function",
                "demangled": "Example::Weather::CalcTempDelta",
                "mangled": "?CalcTempDelta@Weather@Example@@QEBAMH@Z",
            },
            {
                "rva": "0x10300",
                "kind": "function",
                "demangled": "Example::Economy::CalcYield",
                "mangled": "?CalcYield@Economy@Example@@QEBA?AVFixedVal@2@H@Z",
            },
            {
                "rva": "0x10400",
                "kind": "function",
                "demangled": "Example::Detail::AssignDo",
                "mangled": "??$AssignDo@H@@YAXAEAH0U?$integral_constant@_N$00@std@@@Z",
            },
            {
                "rva": "0x10500",
                "kind": "function",
                "demangled": "Example::Player::Techs::GetNumResearched",
                "mangled": "",
            },
            {
                "rva": "0x180000",
                "kind": "vtable",
                "demangled": "Example::City::Queue::vftable",
                "mangled": "??_7Queue@City@Example@@6B@",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="civ6_xp2_abi_selftest_") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        symdb_path = tmp / "synthetic.symdb.json"
        symdb_path.write_text(json.dumps(synthetic_symdb), encoding="utf-8")

        good_targets = tmp / "GameCoreTargets_good.h"
        good_targets.write_text(
            '#define GC_PROLOGUES(P) \\\n'
            '    P(GetBuildCost, "City::Queue::GetBuildCost", 0x10000, 0x90, 0xC3) \\\n'
            '    P(CalcTemp, "Weather::CalcTempDelta", 0x10200, 0x90, 0xC3) \\\n'
            '    P(CalcYield, "Economy::CalcYield", 0x10300, 0x90, 0xC3) \\\n'
            '    P(AssignDo, "Detail::AssignDo", 0x10400, 0x90, 0xC3) \\\n'
            '    P(Helper, "(internal helper)", 0x10600, 0x90, 0xC3)\n',
            encoding="utf-8",
        )

        good_probes = tmp / "ProfilerTargets_good.h"
        good_probes.write_text(
            '#define EXAMPLE_PROBES(X) \\\n'
            '    X(0, "AI::Planner::DoTurnActivate", "ai", 0x10100, kProbeFlagNone, 0x90, 0xC3)\n',
            encoding="utf-8",
        )

        good_rvas = tmp / "GameCoreXP2Rvas.h"
        good_rvas.write_text(
            "namespace civ6_xp2_abi::rva {\n"
            "inline constexpr std::uintptr_t kGetBuildCost = 0x10000;\n"
            "inline constexpr std::uintptr_t kVtblQueue = 0x180000;\n"
            "inline constexpr std::uintptr_t kGuidExample = 0x190000;\n"
            "inline constexpr std::uintptr_t kGlobalParamsPtr = 0x190010;\n"
            "inline constexpr std::uintptr_t kOffQueueCount = 0x010;\n"
            "}\n",
            encoding="utf-8",
        )

        good_wrapper_rvas = tmp / "Rvas_wrapper.h"
        good_wrapper_rvas.write_text(
            '#include "GameCoreXP2Rvas.h"\n'
            "namespace wrapper { using namespace civ6_xp2_abi::rva; }\n",
            encoding="utf-8",
        )

        good_mod_dir = tmp / "mod_good"
        good_mod_dir.mkdir()
        (good_mod_dir / "GoodModule.cpp").write_text(
            "typedef int32_t(__fastcall* FnGetBuildCost)(void* q, int32_t item, int32_t feat, int32_t res);\n"
            "typedef float(__fastcall* FnCalcTemp)(void* w, int32_t idx);\n"
            "typedef int32_t*(__fastcall* FnCalcYield)(void* e, int32_t* outVal, int32_t y);\n"
            "typedef void(__fastcall* FnAssignDo)(void* dst, const void* src);\n"
            "static FnGetBuildCost g_origBuildCost = nullptr;\n"
            "static FnCalcTemp g_origCalcTemp = nullptr;\n"
            "static FnCalcYield g_origCalcYield = nullptr;\n"
            "static FnAssignDo g_origAssignDo = nullptr;\n"
            "void install() {\n"
            "    mux->InstallExclusive(img.MutPtr(kPrologues[kP_GetBuildCost].rva), &d1, &g_origBuildCost);\n"
            "    mux->InstallExclusive(img.MutPtr(kPrologues[kP_CalcTemp].rva), &d2, &g_origCalcTemp);\n"
            "    mux->InstallExclusive(img.MutPtr(kPrologues[kP_CalcYield].rva), &d3, &g_origCalcYield);\n"
            "    hook(kP_AssignDo, &d4, &g_origAssignDo);\n"
            "}\n",
            encoding="utf-8",
        )

        # Baseline: all valid contracts must pass (exit code 0).
        rc = run_checks(
            symdb_path=symdb_path,
            gamecore_targets=good_targets,
            profiler_targets=good_probes,
            modules_dir=good_mod_dir,
            rvas_header=good_rvas,
            quiet=True,
        )
        if rc != 0:
            print("SELF-TEST FAIL: valid synthetic contracts failed unexpectedly", file=sys.stderr)
            return 1

        # Test 1: Wrong RVA in GameCoreTargets.h must fail with exit code 1.
        bad_rva_targets = tmp / "GameCoreTargets_bad_rva.h"
        bad_rva_targets.write_text(
            '#define GC_PROLOGUES(P) \\\n'
            '    P(GetBuildCost, "City::Queue::GetBuildCost", 0x10004, 0x90, 0xC3)\n',
            encoding="utf-8",
        )
        rc1 = run_checks(symdb_path=symdb_path, gamecore_targets=bad_rva_targets, quiet=True)
        if rc1 != 1:
            print(f"SELF-TEST FAIL: wrong RVA returned {rc1}, expected 1", file=sys.stderr)
            return 1

        # Test 2: Wrong probe label in ProfilerTargets.h must fail with exit code 1.
        bad_label_probes = tmp / "ProfilerTargets_bad_label.h"
        bad_label_probes.write_text(
            '#define EXAMPLE_PROBES(X) \\\n'
            '    X(0, "AI::WrongClass::WrongMethod", "ai", 0x10100, kProbeFlagNone, 0x90, 0xC3)\n',
            encoding="utf-8",
        )
        rc2 = run_checks(symdb_path=symdb_path, profiler_targets=bad_label_probes, quiet=True)
        if rc2 != 1:
            print(f"SELF-TEST FAIL: wrong probe label returned {rc2}, expected 1", file=sys.stderr)
            return 1

        # Test 3: Dropped-argument detour typedef (3 args instead of 4) must fail with exit code 1.
        bad_arity_dir = tmp / "mod_bad_arity"
        bad_arity_dir.mkdir()
        (bad_arity_dir / "BadArity.cpp").write_text(
            "typedef int32_t(__fastcall* FnGetBuildCost)(void* q, int32_t item, int32_t feat);\n"
            "static FnGetBuildCost g_origBuildCost = nullptr;\n"
            "void install() {\n"
            "    mux->InstallExclusive(img.MutPtr(kPrologues[kP_GetBuildCost].rva), &d1, &g_origBuildCost);\n"
            "}\n",
            encoding="utf-8",
        )
        rc3 = run_checks(
            symdb_path=symdb_path,
            gamecore_targets=good_targets,
            modules_dir=bad_arity_dir,
            quiet=True,
        )
        if rc3 != 1:
            print(f"SELF-TEST FAIL: dropped-argument detour returned {rc3}, expected 1", file=sys.stderr)
            return 1

        # Test 4: Float return treated as integer return must fail with exit code 1.
        bad_float_dir = tmp / "mod_bad_float"
        bad_float_dir.mkdir()
        (bad_float_dir / "BadFloat.cpp").write_text(
            "typedef int32_t(__fastcall* FnCalcTemp)(void* w, int32_t idx);\n"
            "static FnCalcTemp g_origCalcTemp = nullptr;\n"
            "void install() {\n"
            "    mux->InstallExclusive(img.MutPtr(kPrologues[kP_CalcTemp].rva), &d1, &g_origCalcTemp);\n"
            "}\n",
            encoding="utf-8",
        )
        rc4 = run_checks(
            symdb_path=symdb_path,
            gamecore_targets=good_targets,
            modules_dir=bad_float_dir,
            quiet=True,
        )
        if rc4 != 1:
            print(f"SELF-TEST FAIL: float mismatch returned {rc4}, expected 1", file=sys.stderr)
            return 1

        # Test 5: Missing SRET pointer on UDT return must fail with exit code 1.
        bad_sret_dir = tmp / "mod_bad_sret"
        bad_sret_dir.mkdir()
        (bad_sret_dir / "BadSret.cpp").write_text(
            "typedef int32_t(__fastcall* FnCalcYield)(void* e, int32_t y);\n"
            "static FnCalcYield g_origCalcYield = nullptr;\n"
            "void install() {\n"
            "    mux->InstallExclusive(img.MutPtr(kPrologues[kP_CalcYield].rva), &d1, &g_origCalcYield);\n"
            "}\n",
            encoding="utf-8",
        )
        rc5 = run_checks(
            symdb_path=symdb_path,
            gamecore_targets=good_targets,
            modules_dir=bad_sret_dir,
            quiet=True,
        )
        if rc5 != 1:
            print(f"SELF-TEST FAIL: missing SRET returned {rc5}, expected 1", file=sys.stderr)
            return 1

        # Test 6: Wrong function RVA in GameCoreXP2Rvas.h / Rvas.h must fail with exit code 1.
        bad_rvas = tmp / "Rvas_bad.h"
        bad_rvas.write_text("inline constexpr std::uintptr_t kBrokenFn = 0x10008;\n", encoding="utf-8")
        rc6 = run_checks(symdb_path=symdb_path, rvas_header=bad_rvas, quiet=True)
        if rc6 != 1:
            print(f"SELF-TEST FAIL: bad Rvas.h entry returned {rc6}, expected 1", file=sys.stderr)
            return 1

        # Test 7: Wrapper Rvas.h forwarding GameCoreXP2Rvas.h (both "..." and <...>) must resolve entries.
        wrapper_fns, wrapper_vtbls, wrapper_data = parse_rvas_header(good_wrapper_rvas)
        if len(wrapper_fns) != 1 or len(wrapper_vtbls) != 1 or len(wrapper_data) != 2:
            print(
                f"SELF-TEST FAIL: wrapper Rvas.h parsed {len(wrapper_fns)} funcs + {len(wrapper_vtbls)} vtables + {len(wrapper_data)} data, expected 1+1+2",
                file=sys.stderr,
            )
            return 1
        rc7 = run_checks(symdb_path=symdb_path, rvas_header=good_wrapper_rvas, quiet=True)
        if rc7 != 0:
            print(f"SELF-TEST FAIL: valid wrapper Rvas.h returned {rc7}, expected 0", file=sys.stderr)
            return 1

        angle_wrapper = tmp / "Rvas_angle_wrapper.h"
        angle_wrapper.write_text("#include <GameCoreXP2Rvas.h>\n", encoding="utf-8")
        afns, avtbls, adata = parse_rvas_header(angle_wrapper)
        if len(afns) != 1 or len(avtbls) != 1 or len(adata) != 2:
            print(
                f"SELF-TEST FAIL: angle-bracket wrapper parsed {len(afns)}+{len(avtbls)}+{len(adata)}, expected 1+1+2",
                file=sys.stderr,
            )
            return 1

        # Test 8: Wrong vtable RVA in RVA header must fail with exit code 1.
        bad_vtbl = tmp / "Rvas_bad_vtbl.h"
        bad_vtbl.write_text("inline constexpr std::uintptr_t kVtblBroken = 0x180008;\n", encoding="utf-8")
        rc8 = run_checks(symdb_path=symdb_path, rvas_header=bad_vtbl, quiet=True)
        if rc8 != 1:
            print(f"SELF-TEST FAIL: bad vtable RVA returned {rc8}, expected 1", file=sys.stderr)
            return 1

        # Test 9: Empty / unresolved RVA header must fail (no silent 0-RVA pass).
        empty_rvas = tmp / "Rvas_empty.h"
        empty_rvas.write_text('#include "NonExistentRvas.h"\n', encoding="utf-8")
        rc9 = run_checks(symdb_path=symdb_path, rvas_header=empty_rvas, quiet=True)
        if rc9 != 1:
            print(f"SELF-TEST FAIL: empty RVA header returned {rc9}, expected 1", file=sys.stderr)
            return 1

        # Test 10: Out-of-bounds data RVA must fail with exit code 1.
        oob_data_rvas = tmp / "Rvas_oob_data.h"
        oob_data_rvas.write_text("inline constexpr std::uintptr_t kGlobalParamsPtr = 0x300000;\n", encoding="utf-8")
        rc10 = run_checks(symdb_path=symdb_path, rvas_header=oob_data_rvas, quiet=True)
        if rc10 != 1:
            print(f"SELF-TEST FAIL: OOB data RVA returned {rc10}, expected 1", file=sys.stderr)
            return 1

        # Test 11: RVA symbolic alias + valid & invalid --rva-detours files (table & single-hook plugin).
        alias_rvas = tmp / "Rvas_alias.h"
        alias_rvas.write_text(
            "inline constexpr std::uintptr_t kGetBuildCost = 0x10000;\n"
            "inline constexpr std::uintptr_t kGetBuildCostAlias = kGetBuildCost;\n"
            "inline constexpr std::uintptr_t kDoTurn = 0x10100;\n",
            encoding="utf-8",
        )
        afns2, _, _ = parse_rvas_header(alias_rvas)
        if len(afns2) != 3:
            print(f"SELF-TEST FAIL: symbolic alias RVA header parsed {len(afns2)}, expected 3", file=sys.stderr)
            return 1

        good_detour_cpp = tmp / "GoodRulesDetours.cpp"
        good_detour_cpp.write_text(
            "void __cdecl DetourDoTurn(void* self, bool f) {}\n"
            "int32_t __cdecl DetourGetBuildCost(void* q, int32_t a, int32_t b, int32_t c) { return 0; }\n"
            "const HookDesc hooks[] = {\n"
            "    {rva::kDoTurn, reinterpret_cast<void*>(&DetourDoTurn)},\n"
            "    {rva::kGetBuildCostAlias, reinterpret_cast<void*>(&DetourGetBuildCost)},\n"
            "};\n",
            encoding="utf-8",
        )
        rc11 = run_checks(
            symdb_path=symdb_path,
            rvas_header=alias_rvas,
            rva_detours=[good_detour_cpp],
            quiet=True,
        )
        if rc11 != 0:
            print(f"SELF-TEST FAIL: valid --rva-detours returned {rc11}, expected 0", file=sys.stderr)
            return 1

        bad_detour_cpp = tmp / "BadPluginDetour.cpp"
        bad_detour_cpp.write_text(
            "static constexpr uintptr_t kRvaTarget = civ6::rules::rva::kDoTurn;\n"
            "static void __fastcall Detour_DoTurn(void* self) {}\n"
            "void init() {\n"
            "    uint8_t* targetPtr = reinterpret_cast<uint8_t*>(info.base + kRvaTarget);\n"
            "    api->InstallHook(targetPtr, reinterpret_cast<void*>(&Detour_DoTurn), &orig);\n"
            "}\n",
            encoding="utf-8",
        )
        rc12 = run_checks(
            symdb_path=symdb_path,
            rvas_header=alias_rvas,
            rva_detours=[bad_detour_cpp],
            quiet=True,
        )
        if rc12 != 1:
            print(f"SELF-TEST FAIL: mismatched plugin detour returned {rc12}, expected 1", file=sys.stderr)
            return 1

        # Test 12: Valid --rva-callsites (scoped shadowed using Fn*, inline cast, SRET, float, void, unmangled header contract).
        callsite_rvas = tmp / "Rvas_callsites.h"
        callsite_rvas.write_text(
            "inline constexpr std::uintptr_t kGetBuildCost = 0x10000;\n"
            "inline constexpr std::uintptr_t kDoTurn       = 0x10100;\n"
            "inline constexpr std::uintptr_t kCalcTemp     = 0x10200;\n"
            "inline constexpr std::uintptr_t kCalcYield    = 0x10300;\n"
            "inline constexpr std::uintptr_t kAssignDo     = 0x10400;\n"
            "inline constexpr std::uintptr_t kNumRes       = 0x10500; // int32_t (const Player::Techs*, bool bIncludeRepeatables)\n"
            "inline constexpr std::uintptr_t kDealValid    = 0x10500; // ValidationResult (1 == VALID) (const Deal*, void* out)\n",
            encoding="utf-8",
        )
        good_cs_dir = tmp / "callsites_good"
        good_cs_dir.mkdir()
        (good_cs_dir / "GoodCalls.cpp").write_text(
            "void f1(uintptr_t gcBase, void* q, void* e, void* dst, const void* src) {\n"
            "    using Fn = int32_t (CIV6_XP2_ABI_CALL*)(void*, int32_t, int32_t, int32_t);\n"
            "    (void)reinterpret_cast<Fn>(gcBase + rva::kGetBuildCost)(q, 1, 2, 3);\n"
            "    int32_t out = 0;\n"
            "    using FnSret = int32_t* (CIV6_XP2_ABI_CALL*)(void*, int32_t*, int32_t);\n"
            "    reinterpret_cast<FnSret>(gcBase + rva::kCalcYield)(e, &out, 0);\n"
            "    reinterpret_cast<void (CIV6_XP2_ABI_CALL*)(void*, const void*)>(gcBase + rva::kAssignDo)(dst, src);\n"
            "}\n"
            "void f2(uintptr_t gcBase, void* w, void* p, const void* t) {\n"
            "    // Shadow `using Fn` with a different signature in a sibling scope.\n"
            "    using Fn = float (CIV6_XP2_ABI_CALL*)(void*, int32_t);\n"
            "    (void)reinterpret_cast<Fn>(gcBase + rva::kCalcTemp)(w, 0);\n"
            "    using FnVoid = void (CIV6_XP2_ABI_CALL*)(void*, bool);\n"
            "    reinterpret_cast<FnVoid>(gcBase + rva::kDoTurn)(p, true);\n"
            "    using FnUnmangled = int32_t (CIV6_XP2_ABI_CALL*)(const void*, bool);\n"
            "    (void)reinterpret_cast<FnUnmangled>(gcBase + rva::kNumRes)(t, false);\n"
            "    using FnDealValid = int32_t (CIV6_XP2_ABI_CALL*)(const void*, void*);\n"
            "    (void)reinterpret_cast<FnDealValid>(gcBase + rva::kDealValid)(t, p);\n"
            "}\n",
            encoding="utf-8",
        )
        rc13 = run_checks(
            symdb_path=symdb_path,
            rvas_header=callsite_rvas,
            rva_callsites=[good_cs_dir],
            quiet=True,
        )
        if rc13 != 0:
            print(f"SELF-TEST FAIL: valid --rva-callsites returned {rc13}, expected 0", file=sys.stderr)
            return 1

        # Test 13: Dropped argument at --rva-callsites (e.g. 1 arg instead of 4) must fail.
        bad_cs_arity = tmp / "BadCallArity.cpp"
        bad_cs_arity.write_text(
            "void f(uintptr_t gcBase, void* q) {\n"
            "    using FnBad = int32_t (CIV6_XP2_ABI_CALL*)(void*);\n"
            "    (void)reinterpret_cast<FnBad>(gcBase + rva::kGetBuildCost)(q);\n"
            "}\n",
            encoding="utf-8",
        )
        rc14 = run_checks(
            symdb_path=symdb_path,
            rvas_header=callsite_rvas,
            rva_callsites=[bad_cs_arity],
            quiet=True,
        )
        if rc14 != 1:
            print(f"SELF-TEST FAIL: dropped-arg callsite returned {rc14}, expected 1", file=sys.stderr)
            return 1

        # Test 14: Missing SRET at --rva-callsites must fail.
        bad_cs_sret = tmp / "BadCallSret.cpp"
        bad_cs_sret.write_text(
            "void f(uintptr_t gcBase, void* e) {\n"
            "    using FnBad = int32_t (CIV6_XP2_ABI_CALL*)(void*, int32_t);\n"
            "    (void)reinterpret_cast<FnBad>(gcBase + rva::kCalcYield)(e, 0);\n"
            "}\n",
            encoding="utf-8",
        )
        rc15 = run_checks(
            symdb_path=symdb_path,
            rvas_header=callsite_rvas,
            rva_callsites=[bad_cs_sret],
            quiet=True,
        )
        if rc15 != 1:
            print(f"SELF-TEST FAIL: missing-SRET callsite returned {rc15}, expected 1", file=sys.stderr)
            return 1

        # Test 15: Calling void MSVC function via non-void typedef at --rva-callsites must fail.
        bad_cs_void = tmp / "BadCallVoid.cpp"
        bad_cs_void.write_text(
            "void f(uintptr_t gcBase, void* p) {\n"
            "    using FnBad = bool (CIV6_XP2_ABI_CALL*)(void*, bool);\n"
            "    (void)reinterpret_cast<FnBad>(gcBase + rva::kDoTurn)(p, true);\n"
            "}\n",
            encoding="utf-8",
        )
        rc16 = run_checks(
            symdb_path=symdb_path,
            rvas_header=callsite_rvas,
            rva_callsites=[bad_cs_void],
            quiet=True,
        )
        if rc16 != 1:
            print(f"SELF-TEST FAIL: void-return mismatch callsite returned {rc16}, expected 1", file=sys.stderr)
            return 1

        # Test 16: Passing scalar int where MSVC expects pointer/ref at --rva-callsites must fail.
        bad_cs_ptr = tmp / "BadCallPtr.cpp"
        bad_cs_ptr.write_text(
            "void f(uintptr_t gcBase) {\n"
            "    using FnBad = void (CIV6_XP2_ABI_CALL*)(int32_t, const void*);\n"
            "    reinterpret_cast<FnBad>(gcBase + rva::kAssignDo)(0, nullptr);\n"
            "}\n",
            encoding="utf-8",
        )
        rc17 = run_checks(
            symdb_path=symdb_path,
            rvas_header=callsite_rvas,
            rva_callsites=[bad_cs_ptr],
            quiet=True,
        )
        if rc17 != 1:
            print(f"SELF-TEST FAIL: ptr-vs-scalar mismatch callsite returned {rc17}, expected 1", file=sys.stderr)
            return 1

        # Test 17: Float return mismatch at --rva-callsites must fail.
        bad_cs_float = tmp / "BadCallFloat.cpp"
        bad_cs_float.write_text(
            "void f(uintptr_t gcBase, void* w) {\n"
            "    using FnBad = int32_t (CIV6_XP2_ABI_CALL*)(void*, int32_t);\n"
            "    (void)reinterpret_cast<FnBad>(gcBase + rva::kCalcTemp)(w, 0);\n"
            "}\n",
            encoding="utf-8",
        )
        rc18 = run_checks(
            symdb_path=symdb_path,
            rvas_header=callsite_rvas,
            rva_callsites=[bad_cs_float],
            quiet=True,
        )
        if rc18 != 1:
            print(f"SELF-TEST FAIL: float-return mismatch callsite returned {rc18}, expected 1", file=sys.stderr)
            return 1

        # Test 18: Dropped arg on unmangled symdb function caught via verified header signature comment.
        bad_cs_unmangled = tmp / "BadCallUnmangled.cpp"
        bad_cs_unmangled.write_text(
            "void f(uintptr_t gcBase, const void* t) {\n"
            "    using FnBad = int32_t (CIV6_XP2_ABI_CALL*)(const void*);\n"
            "    (void)reinterpret_cast<FnBad>(gcBase + rva::kNumRes)(t);\n"
            "}\n",
            encoding="utf-8",
        )
        rc19 = run_checks(
            symdb_path=symdb_path,
            rvas_header=callsite_rvas,
            rva_callsites=[bad_cs_unmangled],
            quiet=True,
        )
        if rc19 != 1:
            print(f"SELF-TEST FAIL: unmangled dropped-arg callsite returned {rc19}, expected 1", file=sys.stderr)
            return 1

        # Test 19-21: Native civ6-symdb/1.0 loading + explicit ABI (unmangled!) positive & negative checks.
        v1_symdb = {
            "schema": "civ6-symdb/1.0",
            "binary": {
                "module_id": "example_v1",
                "module": "Example.dll",
                "arch": "x86_64",
                "abi": "msvc_x64",
                "size_of_image": 0x200000,
            },
            "strings": [],
            "types": {},
            "functions": [
                {
                    "rva": 0x10200,
                    "size": 32,
                    "name": "Example::Weather::CalcTempDelta",
                    "named": True,
                    "source": "manual",
                    "confidence": "verified",
                    "abi": {
                        "cc": "win64",
                        "this": True,
                        "sret": False,
                        "confidence": "verified",
                        "ret": {"kind": "float", "type": "f32"},
                        "params": [
                            {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                            {"role": "arg", "kind": "int", "type": "i32"},
                        ],
                    },
                },
            ],
            "vtables": [
                {
                    "rva": 0x180000,
                    "name": "Example::City::Queue::vftable",
                    "source": "rtti",
                    "confidence": "verified",
                    "slots": [{"index": 0, "rva": 0x10200}],
                },
            ],
            "globals": [],
        }
        v1_path = tmp / "synthetic_v1.symdb.json"
        v1_path.write_text(json.dumps(v1_symdb), encoding="utf-8")

        v1_rvas = tmp / "Rvas_v1.h"
        v1_rvas.write_text(
            "inline constexpr std::uintptr_t kCalcTemp = 0x10200;\n"
            "inline constexpr std::uintptr_t kVtblQueue = 0x180000;\n",
            encoding="utf-8",
        )
        v1_good_cs = tmp / "V1GoodCall.cpp"
        v1_good_cs.write_text(
            "void f(uintptr_t gcBase, void* w) {\n"
            "    using Fn = float (CIV6_XP2_ABI_CALL*)(void*, int32_t);\n"
            "    (void)reinterpret_cast<Fn>(gcBase + rva::kCalcTemp)(w, 0);\n"
            "}\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=v1_path, rvas_header=v1_rvas, rva_callsites=[v1_good_cs], quiet=True) != 0:
            print("SELF-TEST FAIL: valid civ6-symdb/1.0 explicit ABI callsite failed", file=sys.stderr)
            return 1

        v1_bad_cs = tmp / "V1BadCall.cpp"
        v1_bad_cs.write_text(
            "void f(uintptr_t gcBase, void* w) {\n"
            "    using Fn = int32_t (CIV6_XP2_ABI_CALL*)(void*, int32_t);\n"
            "    (void)reinterpret_cast<Fn>(gcBase + rva::kCalcTemp)(w, 0);\n"
            "}\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=v1_path, rvas_header=v1_rvas, rva_callsites=[v1_bad_cs], quiet=True) != 1:
            print("SELF-TEST FAIL: mismatched civ6-symdb/1.0 explicit ABI float return passed unexpectedly", file=sys.stderr)
            return 1

    print("check_symdb_contracts.py self-tests PASSED (22/22 cases: legacy v4 + native civ6-symdb/1.0 explicit ABI + negative contract checks)")
    return 0


# ---------------------------------------------------------------------------
# CLI orchestration
# ---------------------------------------------------------------------------

def run_checks(
    symdb_path: pathlib.Path,
    gamecore_targets: Optional[pathlib.Path] = None,
    profiler_targets: Optional[pathlib.Path] = None,
    modules_dir: Optional[pathlib.Path] = None,
    rvas_header: Optional[pathlib.Path] = None,
    rva_detours: Optional[Sequence[pathlib.Path]] = None,
    rva_callsites: Optional[Sequence[pathlib.Path]] = None,
    verbose: bool = False,
    quiet: bool = False,
) -> int:
    symdb = load_symdb(symdb_path)
    all_errors: List[str] = []
    all_notes: List[str] = []
    summary_parts: List[str] = []
    prologues_by_id: Dict[str, Tuple[str, int]] = {}
    rva_by_name: Dict[str, int] = {}

    if gamecore_targets is not None:
        errs, notes, prologues_by_id = check_gamecore_targets(symdb, gamecore_targets)
        all_errors.extend(errs)
        all_notes.extend(notes)
        summary_parts.append(f"GameCoreTargets={len(prologues_by_id)}")

    if profiler_targets is not None:
        errs, count = check_profiler_targets(symdb, profiler_targets)
        all_errors.extend(errs)
        summary_parts.append(f"ProfilerTargets={count}")

    if modules_dir is not None:
        if not prologues_by_id:
            all_errors.append("[ModuleDetours] --modules-dir requires --gamecore-targets to map kP_<ID> to RVAs")
        else:
            errs, hook_cnt, sig_cnt = check_module_detours(symdb, modules_dir, prologues_by_id)
            all_errors.extend(errs)
            summary_parts.append(f"ModuleDetours={hook_cnt} (mangled_checked={sig_cnt})")

    rva_doc_sigs: Dict[str, CppTypedef] = {}
    if rvas_header is not None:
        func_rvas, _, _ = parse_rvas_header(rvas_header)
        rva_by_name = {name: val for name, val in func_rvas}
        rva_doc_sigs = parse_rva_doc_sigs(rvas_header)
        errs, fn_cnt, vtbl_cnt, data_cnt = check_rvas_header(symdb, rvas_header)
        all_errors.extend(errs)
        summary_parts.append(f"RvasHeader={fn_cnt} funcs + {vtbl_cnt} vtables + {data_cnt} data")

    if rva_detours:
        if not rva_by_name:
            all_errors.append("[RvaDetours] --rva-detours requires --rvas-header to map rva::k* symbols to RVAs")
        else:
            errs, hook_cnt, sig_cnt = check_rva_detours(symdb, rva_detours, rva_by_name)
            all_errors.extend(errs)
            summary_parts.append(f"RvaDetours={hook_cnt} (mangled_checked={sig_cnt})")

    if rva_callsites:
        if not rva_by_name:
            all_errors.append("[RvaCallsites] --rva-callsites requires --rvas-header to map rva::k* symbols to RVAs")
        else:
            errs, site_cnt, sig_cnt, doc_cnt = check_rva_callsites(symdb, rva_callsites, rva_by_name, rva_doc_sigs)
            all_errors.extend(errs)
            summary_parts.append(f"RvaCallsites={site_cnt} (mangled_checked={sig_cnt}, doc_checked={doc_cnt})")

    if not quiet:
        if verbose:
            for note in all_notes:
                print(f"NOTE: {note}")
        if all_errors:
            for err in all_errors:
                print(f"ERROR: {err}", file=sys.stderr)
            print(
                f"FAILED: {len(all_errors)} contract violation(s) ({', '.join(summary_parts)})",
                file=sys.stderr,
            )
            return 1
        print(f"OK: 0 contract violations ({', '.join(summary_parts)})")
    return 1 if all_errors else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Civ VI XP2 target headers, profiler probes, detour typedefs, and RVAs against an external symdb JSON."
    )
    parser.add_argument("--symdb", type=pathlib.Path, help="Path to external symdb JSON")
    parser.add_argument("--gamecore-targets", type=pathlib.Path, help="Path to GameCoreTargets.h")
    parser.add_argument("--profiler-targets", type=pathlib.Path, help="Path to ProfilerTargets.h")
    parser.add_argument("--modules-dir", type=pathlib.Path, help="Directory of module .cpp files with detour typedefs")
    parser.add_argument("--rvas-header", type=pathlib.Path, help="Path to GameCoreXP2Rvas.h or downstream Rvas.h header")
    parser.add_argument(
        "--rva-detours",
        type=pathlib.Path,
        action="append",
        help="Path to C++ source file(s) registering detours via rva::k* constants (may be repeated)",
    )
    parser.add_argument(
        "--rva-callsites",
        type=pathlib.Path,
        action="append",
        help="Path to C++ source file(s) or directory(ies) calling RVAs via reinterpret_cast<Fn*>(... + rva::k*) (may be repeated)",
    )
    parser.add_argument("--run-self-tests", action="store_true", help="Run built-in unit tests and exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print informational notes")
    args = parser.parse_args(argv)

    if args.run_self_tests:
        return run_self_tests()

    if args.symdb is None:
        parser.error("--symdb is required unless --run-self-tests is specified")

    if not any(
        [
            args.gamecore_targets,
            args.profiler_targets,
            args.modules_dir,
            args.rvas_header,
            args.rva_detours,
            args.rva_callsites,
        ]
    ):
        parser.error(
            "at least one of --gamecore-targets, --profiler-targets, --modules-dir, --rvas-header, --rva-detours, or --rva-callsites is required"
        )

    return run_checks(
        symdb_path=args.symdb,
        gamecore_targets=args.gamecore_targets,
        profiler_targets=args.profiler_targets,
        modules_dir=args.modules_dir,
        rvas_header=args.rvas_header,
        rva_detours=args.rva_detours,
        rva_callsites=args.rva_callsites,
        verbose=args.verbose,
    )


if __name__ == "__main__":
    sys.exit(main())
