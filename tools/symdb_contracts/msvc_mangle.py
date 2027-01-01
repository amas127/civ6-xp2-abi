"""MSVC x64 mangled function signature parser (recursive descent)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# ---------------------------------------------------------------------------
# MSVC x64 mangled function signature parser (recursive descent)
# ---------------------------------------------------------------------------

@dataclass
class MsvcParam:
    raw: str
    is_float: bool = False
    is_integral_constant_tag: bool = False
    is_inferred_gpr64: bool = False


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

    def abi_param_inferred_gpr64(self) -> List[bool]:
        """Mark ABI parameter slots where an inferred symdb ABI typed a 64-bit GPR as u64/i64."""
        flags: List[bool] = []
        if self.has_this:
            flags.append(False)
        if self.has_sret:
            flags.append(False)
        for p in self.params:
            flags.append(p.is_inferred_gpr64)
        return flags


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


