"""C++ header, constexpr, enum, static_assert, detour, and callsite parsers."""

from __future__ import annotations

import pathlib
import re
import zlib
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

_REPO_INCLUDE_DIR = pathlib.Path(__file__).resolve().parent.parent.parent / "include"


def _split_camel_tokens(ident: str) -> List[str]:
    """Split a CamelCase/snake_case identifier into lowercase word tokens."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", ident)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", s) if tok]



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


def _split_code_and_line_comments(text: str) -> List[Tuple[str, str]]:
    """Strip C++ `/* ... */` block comments and split trailing `//` comments per line.

    Respects string (`"..."`) and character (`'...'`) literals so `//` or `/*` inside
    literals (e.g. `MakeHash("http://...")`) are never misidentified as comments.
    """
    result: List[Tuple[str, str]] = []
    in_block = False
    for raw_line in text.splitlines():
        code_chars: List[str] = []
        comment = ""
        in_str: Optional[str] = None
        i = 0
        n = len(raw_line)
        while i < n:
            ch = raw_line[i]
            nxt = raw_line[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    code_chars.append(" ")
                    i += 2
                else:
                    i += 1
                continue
            if in_str is not None:
                code_chars.append(ch)
                if ch == "\\" and i + 1 < n:
                    code_chars.append(nxt)
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
                code_chars.append(ch)
                i += 1
                continue
            if ch == "/" and nxt == "*":
                in_block = True
                code_chars.append(" ")
                i += 2
                continue
            if ch == "/" and nxt == "/":
                comment = raw_line[i + 2 :].strip()
                break
            code_chars.append(ch)
            i += 1
        result.append(("".join(code_chars), comment))
    return result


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
    abi_include_dir = _REPO_INCLUDE_DIR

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
    doc_sret: bool = False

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


_DOC_SIG_RET_TYPE_RE = re.compile(
    r"(?:[*&]|\b(?:void|bool|char|short|int|long|unsigned|signed|float|double|"
    r"u?int(?:8|16|32|64|ptr)_t|size_t|ptrdiff_t|const|struct|class|enum|"
    r"PlotCoord|ComponentID|PlayerCityId|DefCollection|FixedPoint|"
    r"UnitInitializationParameters)\b)"
)


def _strip_leading_doc_tags_and_qualname(comment: str) -> Tuple[str, bool]:
    """Strip leading `[TAG]` blocks, bare `sret `, and `Qualified::Name<T, U>: ` prefixes."""
    s = comment.strip()
    doc_sret = False
    changed = True
    while changed and s:
        changed = False
        tm = re.match(r"^\[([^\]]+)\]\s*", s)
        if tm:
            if tm.group(1).strip().upper() == "SRET":
                doc_sret = True
            s = s[tm.end() :].strip()
            changed = True
            continue
        bm = re.match(r"^sret\s+(?=[A-Za-z_])", s, flags=re.I)
        if bm:
            doc_sret = True
            s = s[bm.end() :].strip()
            changed = True
            continue
        angle = 0
        colon_idx: Optional[int] = None
        i = 0
        n = len(s)
        while i < n:
            if s.startswith("operator<<", i) or s.startswith("operator>>", i):
                i += 10
                continue
            ch = s[i]
            if ch == "<":
                angle += 1
            elif ch == ">" and angle > 0:
                angle -= 1
            elif angle == 0:
                if ch in ("(", "["):
                    break
                if (
                    ch == ":"
                    and (i == 0 or s[i - 1] != ":")
                    and (i + 1 < n and s[i + 1].isspace())
                ):
                    colon_idx = i
                    break
            i += 1
        if colon_idx is not None:
            prefix = s[:colon_idx].strip()
            if prefix and re.match(r"^[A-Za-z_~]", prefix):
                s = s[colon_idx + 1 :].strip()
                changed = True
    return s, doc_sret


def _parse_doc_sig_comment(name: str, comment: str) -> Optional[CppTypedef]:
    s, doc_sret = _strip_leading_doc_tags_and_qualname(comment)
    s = re.sub(r"/\*.*?\*/", "", s)
    s = re.sub(r"\([^)]*(?:==|!=|<=|>=)[^)]*\)\s*(?=\()", "", s)

    angle = 0
    open_paren = -1
    for i, ch in enumerate(s):
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0:
            angle -= 1
        elif ch == "(" and angle == 0:
            open_paren = i
            break
    if open_paren <= 0:
        return None

    depth = 0
    close_paren = -1
    for i in range(open_paren, len(s)):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
            if depth == 0:
                close_paren = i
                break
    if close_paren < 0:
        return None

    ret_t = " ".join(s[:open_paren].split())
    params = _split_cpp_params(" ".join(s[open_paren + 1 : close_paren].split()))
    if (
        ret_t
        and not ret_t[0].isdigit()
        and ret_t.count("<") == ret_t.count(">")
        and (" " not in ret_t or _DOC_SIG_RET_TYPE_RE.search(ret_t) is not None)
    ):
        return CppTypedef(
            name=f"header:{name}",
            ret_type=ret_t,
            params=params,
            doc_sret=doc_sret,
        )
    return None


def _parse_rva_doc_sigs_impl(
    path: pathlib.Path,
    visited: set,
    doc_sigs: Dict[str, CppTypedef],
) -> None:
    resolved = path.resolve()
    if resolved in visited or not resolved.is_file():
        return
    visited.add(resolved)

    abi_include_dir = _REPO_INCLUDE_DIR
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
        td = _parse_doc_sig_comment(name, comment)
        if td is not None:
            doc_sigs[name] = td


def parse_rva_doc_sigs(path: pathlib.Path) -> Dict[str, CppTypedef]:
    """Extract documented C++ signature comments (`// Ret (Arg0, ...)`) from an RVA header."""
    doc_sigs: Dict[str, CppTypedef] = {}
    _parse_rva_doc_sigs_impl(path, set(), doc_sigs)
    return doc_sigs


def _parse_vtbl_doc_claims_impl(
    path: pathlib.Path,
    visited: set,
    claims: Dict[str, str],
) -> None:
    resolved = path.resolve()
    if resolved in visited or not resolved.is_file():
        return
    visited.add(resolved)

    abi_include_dir = _REPO_INCLUDE_DIR
    for raw_line in resolved.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        inc_m = re.match(r'^#\s*include\s+["<]([^">]+)[">]', line)
        if inc_m:
            inc_rel = inc_m.group(1)
            if "rva" in pathlib.Path(inc_rel).name.lower():
                for base in (resolved.parent, abi_include_dir):
                    cand = base / inc_rel
                    if cand.is_file():
                        _parse_vtbl_doc_claims_impl(cand, visited, claims)
                        break
            continue

        m = re.match(
            r"^(?:inline\s+|static\s+)?constexpr\s+(?:std::)?uintptr_t\s+(kVtbl[A-Za-z0-9_]+)\s*=\s*(?:0x[0-9a-fA-F]+|k[A-Za-z0-9_]+)[uUlL]*\s*;\s*//\s*(.+)$",
            line,
        )
        if not m:
            continue
        vname, comm = m.group(1), m.group(2).strip()
        cm = re.search(r"([A-Za-z_][A-Za-z0-9_:<>,\s\*&]*?)::`?vftable'?", comm)
        if cm:
            claims[vname] = " ".join(cm.group(1).split())


def parse_vtbl_doc_claims(path: pathlib.Path) -> Dict[str, str]:
    """Extract documented `<ClassName>` from `// <ClassName>::vftable` comments on `kVtbl*` constants."""
    claims: Dict[str, str] = {}
    _parse_vtbl_doc_claims_impl(path, set(), claims)
    return claims



# ---------------------------------------------------------------------------
# Shared C++ constexpr / enum / static_assert header parsers
# ---------------------------------------------------------------------------

def _civ_make_hash(s: str) -> int:
    """IEEE 802.3 CRC-32 without final XOR (matches CivHash.h MakeHash)."""
    return (~zlib.crc32(s.encode("utf-8"))) & 0xFFFFFFFF


def _has_outer_balanced_parens(s: str, open_idx: int = 0) -> bool:
    if open_idx >= len(s) or s[open_idx] != "(" or not s.endswith(")"):
        return False
    depth = 0
    for i in range(open_idx, len(s)):
        ch = s[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and i != len(s) - 1:
                return False
    return depth == 0


def _eval_cpp_int_expr(
    expr: str,
    known_vals: Dict[str, int],
    current_ns: str = "",
) -> Optional[int]:
    """Evaluate a simple C++ constexpr integer expression (literals, MakeHash, aliases, +, -, *, /, <<)."""
    s = expr.strip()
    if not s:
        return None
    # Unwrap static_cast<T>(inner) only when its outer parens span the full expression.
    sc = re.match(r"^static_cast<[^>]+>\s*(\()", s)
    if sc and _has_outer_balanced_parens(s, sc.start(1)):
        return _eval_cpp_int_expr(s[sc.start(1) + 1 : -1], known_vals, current_ns=current_ns)
    # Strip outer parens
    if _has_outer_balanced_parens(s, 0):
        return _eval_cpp_int_expr(s[1:-1], known_vals, current_ns=current_ns)

    # MakeHash("...")
    mh = re.match(r'^MakeHash\(\s*"([^"]*)"\s*\)$', s)
    if mh:
        return _civ_make_hash(mh.group(1))

    # Direct integer literal (hex or dec, optional sign and u/U/l/L suffix)
    lit = re.match(r"^([+-]?)(0[xX][0-9a-fA-F]+|\d+)[uUlL]*$", s)
    if lit:
        sign = -1 if lit.group(1) == "-" else 1
        return sign * int(lit.group(2), 0)

    # Identifier / scoped identifier lookup (inner namespace shadows outer scope)
    if re.match(r"^[A-Za-z_][A-Za-z0-9_:]*$", s):
        if "::" not in s and current_ns:
            scoped = f"{current_ns}::{s}"
            if scoped in known_vals:
                return known_vals[scoped]
        if s in known_vals:
            return known_vals[s]
        parts = s.split("::")
        if len(parts) >= 2:
            short_qname = f"{parts[-2]}::{parts[-1]}"
            if short_qname in known_vals:
                return known_vals[short_qname]
        tail = parts[-1]
        if tail in known_vals:
            return known_vals[tail]
        return None

    # Binary operations in ascending C++ precedence, scanning each equal-precedence
    # group together right-to-left for proper left-associativity (e.g. `10 * 3 / 2 == 15`).
    # Track only `()` depth here so `<<` is never confused with template angle brackets.
    for ops in (("<<",), ("+", "-"), ("*", "/")):
        depth = 0
        for idx in range(len(s) - 1, 0, -1):
            ch = s[idx]
            if ch == ")":
                depth += 1
                continue
            if ch == "(":
                depth -= 1
                continue
            if depth != 0:
                continue
            for op in ops:
                if s.startswith(op, idx):
                    lhs_str = s[:idx].strip()
                    rhs_str = s[idx + len(op) :].strip()
                    if not lhs_str or not rhs_str:
                        continue
                    lhs = _eval_cpp_int_expr(lhs_str, known_vals, current_ns=current_ns)
                    rhs = _eval_cpp_int_expr(rhs_str, known_vals, current_ns=current_ns)
                    if lhs is None or rhs is None:
                        continue
                    if op == "<<":
                        if rhs < 0 or rhs > 128:
                            continue
                        return lhs << rhs
                    if op == "+":
                        return lhs + rhs
                    if op == "-":
                        return lhs - rhs
                    if op == "*":
                        return lhs * rhs
                    if op == "/" and rhs != 0:
                        return -(abs(lhs) // abs(rhs)) if (lhs < 0) ^ (rhs < 0) else lhs // rhs
    return None


def _parse_header_constexpr_ints_impl(
    path: pathlib.Path,
    visited: set,
    vals: Dict[str, int],
    comments: Dict[str, str],
    own_only_vals: Optional[Dict[str, int]] = None,
    is_root: bool = True,
) -> None:
    resolved = path.resolve()
    if resolved in visited or not resolved.is_file():
        return
    visited.add(resolved)

    abi_include_dir = _REPO_INCLUDE_DIR
    parsed_lines = _split_code_and_line_comments(resolved.read_text(encoding="utf-8"))
    ns_stack: List[Tuple[str, int]] = []
    brace_depth = 0

    for code, comment in parsed_lines:
        code_stripped = code.strip()

        inc_m = re.match(r'^#\s*include\s+["<]([^">]+)[">]', code_stripped)
        if inc_m:
            inc_rel = inc_m.group(1)
            inc_base_name = pathlib.Path(inc_rel).name.lower()
            if "abi" in inc_base_name or "offsets" in inc_base_name:
                for base in (resolved.parent, abi_include_dir):
                    cand = base / inc_rel
                    if cand.is_file():
                        _parse_header_constexpr_ints_impl(
                            cand, visited, vals, comments, own_only_vals=None, is_root=False
                        )
                        break
            continue

        ns_m = re.match(r"^namespace\s+([A-Za-z0-9_:]+)\s*\{", code_stripped)
        if ns_m:
            ns_name = ns_m.group(1).split("::")[-1]
            brace_depth += code_stripped.count("{") - code_stripped.count("}")
            ns_stack.append((ns_name, brace_depth))
            continue

        cm = re.match(
            r"^(?:inline\s+|static\s+)?constexpr\s+(?:[A-Za-z0-9_:]+\s+)+?(k[A-Za-z0-9_]+)\s*=\s*([^;]+);",
            code_stripped,
        )
        if cm:
            cname, rhs = cm.group(1), cm.group(2).strip()
            cur_ns = ns_stack[-1][0] if ns_stack else ""
            is_sub_ns = bool(cur_ns and cur_ns not in ("civ6_xp2_abi", "offsets", "host"))
            val = _eval_cpp_int_expr(rhs, vals, current_ns=cur_ns if is_sub_ns else "")
            if val is not None:
                if is_sub_ns:
                    qname = f"{cur_ns}::{cname}"
                    vals[qname] = val
                    if is_root and own_only_vals is not None:
                        own_only_vals[qname] = val
                    if comment:
                        comments[qname] = comment
                else:
                    vals[cname] = val
                    if is_root and own_only_vals is not None:
                        own_only_vals[cname] = val
                    if comment:
                        comments[cname] = comment

        brace_depth += code_stripped.count("{") - code_stripped.count("}")
        while ns_stack and brace_depth < ns_stack[-1][1]:
            ns_stack.pop()


def parse_header_constexpr_ints(
    path: pathlib.Path,
    extra_vals: Optional[Dict[str, int]] = None,
) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, str]]:
    """Parse constexpr integer constants from a C++ header.

    Returns (all_vals_including_includes, own_header_vals, comments_by_name).
    """
    vals: Dict[str, int] = dict(extra_vals or {})
    own_vals: Dict[str, int] = {}
    comments: Dict[str, str] = {}
    _parse_header_constexpr_ints_impl(path, set(), vals, comments, own_only_vals=own_vals, is_root=True)
    return vals, own_vals, comments


def parse_host_abi_vtables(
    path: pathlib.Path,
) -> Dict[str, Tuple[Optional[int], List[Tuple[str, int]]]]:
    """Parse `namespace *_vtbl { ... }` blocks from a host ABI header."""
    text = _strip_cpp_comments(path.read_text(encoding="utf-8"))
    result: Dict[str, Tuple[Optional[int], List[Tuple[str, int]]]] = {}
    for m in re.finditer(r"\bnamespace\s+([A-Za-z0-9_]+_vtbl)\s*\{([^}]*)\}", text, flags=re.S):
        ns_name = m.group(1)
        body = m.group(2)
        slot_count: Optional[int] = None
        slots: List[Tuple[str, int]] = []
        local_vals: Dict[str, int] = {}
        for cm in re.finditer(
            r"(?:inline\s+|static\s+)?constexpr\s+(?:[A-Za-z0-9_:]+\s+)+?(k[A-Za-z0-9_]+)\s*=\s*([^;]+);",
            body,
        ):
            cname = cm.group(1)
            val = _eval_cpp_int_expr(cm.group(2), local_vals)
            if val is None:
                continue
            local_vals[cname] = val
            if cname == "kSlotCount":
                slot_count = val
            else:
                slots.append((cname, val))
        result[ns_name] = (slot_count, slots)
    return result



def _scan_static_assert_rhs(text: str, pos: int) -> Optional[str]:
    """Scan the RHS expression of a `static_assert(lhs == <rhs> [, msg])` up to top-level `,` or `)`."""
    depth = 0
    i = pos
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return text[pos:i].strip()
            depth -= 1
        elif ch == "," and depth == 0:
            return text[pos:i].strip()
        i += 1
    return None


def _parse_header_pod_asserts(
    path: pathlib.Path,
    known_vals: Dict[str, int],
) -> Dict[str, Dict[str, Any]]:
    """Extract sizeof, alignof, and offsetof static_asserts for POD structs from a C++ header."""
    text = _strip_cpp_comments(path.read_text(encoding="utf-8"))
    structs: Dict[str, Dict[str, Any]] = {}

    for m in re.finditer(r"static_assert\s*\(\s*sizeof\s*\(\s*([A-Za-z0-9_]+)\s*\)\s*==\s*", text):
        sname = m.group(1)
        rhs = _scan_static_assert_rhs(text, m.end())
        val = _eval_cpp_int_expr(rhs, known_vals) if rhs is not None else None
        if val is not None:
            structs.setdefault(sname, {"size": None, "align": None, "offsets": {}})["size"] = val

    for m in re.finditer(r"static_assert\s*\(\s*alignof\s*\(\s*([A-Za-z0-9_]+)\s*\)\s*==\s*", text):
        sname = m.group(1)
        rhs = _scan_static_assert_rhs(text, m.end())
        val = _eval_cpp_int_expr(rhs, known_vals) if rhs is not None else None
        if val is not None:
            structs.setdefault(sname, {"size": None, "align": None, "offsets": {}})["align"] = val

    for m in re.finditer(
        r"static_assert\s*\(\s*offsetof\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)\s*==\s*",
        text,
    ):
        sname, field_name = m.group(1), m.group(2)
        rhs = _scan_static_assert_rhs(text, m.end())
        val = _eval_cpp_int_expr(rhs, known_vals) if rhs is not None else None
        if val is not None:
            structs.setdefault(sname, {"size": None, "align": None, "offsets": {}})["offsets"][field_name] = val

    return structs


def _parse_header_enums(
    path: pathlib.Path,
    known_vals: Dict[str, int],
) -> Dict[str, List[Tuple[str, int, Optional[str]]]]:
    """Extract `enum [class] Name [: Underlying] { ... };` entries as (enumerator, value, optional_hash_str)."""
    text = _strip_cpp_comments(path.read_text(encoding="utf-8"))
    enums: Dict[str, List[Tuple[str, int, Optional[str]]]] = {}

    for m in re.finditer(
        r"\benum(?:\s+class)?\s+([A-Za-z0-9_]+)(?:\s*:\s*[A-Za-z0-9_:\s]+)?\s*\{([^}]*)\}\s*;",
        text,
        flags=re.S,
    ):
        ename = m.group(1)
        body = m.group(2)
        entries: List[Tuple[str, int, Optional[str]]] = []
        local_vals = dict(known_vals)
        next_val: Optional[int] = 0
        for raw_item in body.split(","):
            item = raw_item.strip()
            if not item:
                continue
            if "=" in item:
                lhs, rhs = item.split("=", 1)
                k = lhs.strip()
                rhs_s = rhs.strip()
                mh = re.match(r'^MakeHash\(\s*"([^"]*)"\s*\)$', rhs_s)
                hash_str = mh.group(1) if mh else None
                val = _eval_cpp_int_expr(rhs_s, local_vals)
                if val is None:
                    # Unknown explicit initializer invalidates implicit continuation until next explicit value.
                    next_val = None
                    continue
                next_val = val + 1
            else:
                k = item
                if next_val is None:
                    continue
                val = next_val
                next_val += 1
                hash_str = None
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
                local_vals[k] = val
                entries.append((k, val, hash_str))
        if entries:
            enums[ename] = entries
    return enums


