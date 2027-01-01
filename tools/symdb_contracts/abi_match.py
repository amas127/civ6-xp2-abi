"""Target header, profiler probe, detour typedef, RVA, callsite, and doc-sig ABI validators."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Tuple

from .cpp_parse import (
    CppTypedef,
    _expand_callsite_paths,
    _split_camel_tokens,
    parse_gamecore_targets,
    parse_module_hooks,
    parse_profiler_targets,
    parse_rva_callsites_file,
    parse_rva_detours_file,
    parse_rva_doc_sigs,
    parse_rvas_header,
)
from .msvc_mangle import (
    MsvcMangleParseError,
    MsvcSignature,
    parse_msvc_mangled,
)
from .symdb_model import (
    SymDb,
    SymEntry,
    _entry_signature,
    _is_msvc_ctor,
    _sig_from_symdb_abi,
    probe_label_matches_demangled,
)
from .vtable_til import check_vtbl_rva_owners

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
    allow_ctor_this_return: bool = False,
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
    if td.doc_sret and not sig.has_sret and not sig.sret_ambiguous:
        return (
            f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
            f"typedef {td.name} has [SRET] annotation, but MSVC x64 ABI has sret=0 "
            f"[{sym_entry.mangled}]"
        )

    # Check void return convention: calling a void MSVC function as non-void reads garbage RAX.
    # For MSVC x64 constructors (`??0...`), RAX returns `this`, so allow `T* (T*, ...)` when enabled.
    if sig.return_is_void and not sig.sret_ambiguous and not td.ret_is_void:
        if not (allow_ctor_this_return and _is_msvc_ctor(sym_entry) and td.ret_is_pointer):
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
    msvc_inferred_gpr64 = sig.abi_param_inferred_gpr64()
    if sig.sret_ambiguous and cpp_argc == expected + 1:
        # Insert hidden SRET slot right after `this` (or at 0 if static/free)
        insert_idx = 1 if sig.has_this else 0
        msvc_floats = msvc_floats[:insert_idx] + [False] + msvc_floats[insert_idx:]
        msvc_kinds = msvc_kinds[:insert_idx] + ["ptr"] + msvc_kinds[insert_idx:]
        msvc_inferred_gpr64 = msvc_inferred_gpr64[:insert_idx] + [False] + msvc_inferred_gpr64[insert_idx:]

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
        if mk == "int" and ck == "ptr" and not msvc_inferred_gpr64[i]:
            return (
                f"[ModuleDetours] {filename}: kP_{pid} (0x{rva:x}, {sym_entry.demangled}) "
                f"typedef {td.name} arg[{i}] ({td.params[i]!r}) is pointer/ref, but MSVC expects scalar int/enum/bool "
                f"[{sym_entry.mangled}]"
            )

    return None



_GUID_GENERIC_TOKENS = frozenset({"guid", "subject", "interface", "id", "instance", "ptr", "rva"})
_UNSCOPED_AUTO_GLOBAL_RE = re.compile(r"^(?:unk|off|byte|word|dword|qword|xmmword|asc|stru|loc)_[0-9a-fA-F]+$")


def _guid_name_compatible(const_name: str, global_name: str) -> bool:
    if not global_name or _UNSCOPED_AUTO_GLOBAL_RE.match(global_name):
        return True
    stem = const_name[len("kGuid") :] if const_name.startswith("kGuid") else const_name
    tokens = [t for t in _split_camel_tokens(stem) if t not in _GUID_GENERIC_TOKENS and len(t) >= 2]
    if not tokens:
        return "guid" in global_name.lower()
    g_low = global_name.lower()
    return any(tok in g_low for tok in tokens)


def check_rvas_header(
    symdb: SymDb,
    rvas_path: pathlib.Path,
    parsed_rvas: Optional[
        Tuple[List[Tuple[str, int]], List[Tuple[str, int]], List[Tuple[str, int]]]
    ] = None,
    win_features_vtables: Optional[Dict[int, List[int]]] = None,
    notes_out: Optional[List[str]] = None,
) -> Tuple[List[str], int, int, int]:
    errors: List[str] = []
    if parsed_rvas is not None:
        func_rvas, vtbl_rvas, data_rvas = parsed_rvas
    else:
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

    vtbl_errs, vtbl_notes = check_vtbl_rva_owners(
        symdb,
        rvas_path,
        vtbl_rvas,
        win_features_vtables=win_features_vtables,
    )
    errors.extend(vtbl_errs)
    if notes_out is not None:
        notes_out.extend(vtbl_notes)

    for name, rva in data_rvas:
        if rva < 0x1000 or (symdb.base_size_of_image is not None and rva >= symdb.base_size_of_image):
            size_desc = (
                f"0x{symdb.base_size_of_image:x}"
                if symdb.base_size_of_image is not None
                else "unknown"
            )
            errors.append(
                f"[RvasHeader] data RVA {name} = 0x{rva:x} out of image bounds (size={size_desc})"
            )
            continue

        globs = symdb.globals_at(rva)
        if globs:
            if name.startswith("kGuid"):
                compat = [
                    g
                    for g in globs
                    if g.kind == "guid"
                    or (g.kind == "const" and "guid" in (g.name + g.mangled).lower())
                ]
                if not compat:
                    kinds = ", ".join(sorted({g.kind for g in globs}))
                    names = ", ".join(g.name for g in globs if g.name) or "<unnamed>"
                    errors.append(
                        f"[RvasHeader] GUID RVA {name} = 0x{rva:x} mismatches symdb global kind={kinds} ({names})"
                    )
                elif not any(_guid_name_compatible(name, g.name) for g in compat):
                    names = ", ".join(g.name for g in compat if g.name)
                    errors.append(
                        f"[RvasHeader] GUID RVA {name} = 0x{rva:x} name mismatches symdb global ({names})"
                    )
            elif name.startswith("kGlobal"):
                compat = [g for g in globs if g.kind in ("data", "const")]
                if not compat:
                    kinds = ", ".join(sorted({g.kind for g in globs}))
                    names = ", ".join(g.name for g in globs if g.name) or "<unnamed>"
                    errors.append(
                        f"[RvasHeader] global RVA {name} = 0x{rva:x} expected data/const global in symdb (found kind={kinds}, {names})"
                    )
        else:
            funcs = symdb.functions_at(rva)
            if funcs:
                errors.append(
                    f"[RvasHeader] data RVA {name} = 0x{rva:x} points to a function in symdb ({funcs[0].demangled}), not global data/GUID"
                )
            else:
                vtbls = symdb.vtables_at(rva)
                if vtbls:
                    errors.append(
                        f"[RvasHeader] data RVA {name} = 0x{rva:x} points to a vtable in symdb ({vtbls[0].demangled}), not global data/GUID"
                    )

    return errors, len(func_rvas), len(vtbl_rvas), len(data_rvas)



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
# Extension 1: Direct RVA header doc-sig verification (--check-rva-doc-sigs)
# ---------------------------------------------------------------------------

def check_rva_doc_sigs(
    symdb: SymDb,
    rvas_path: pathlib.Path,
    func_rvas: Optional[Sequence[Tuple[str, int]]] = None,
    doc_sigs: Optional[Dict[str, CppTypedef]] = None,
    allow_unparsed: bool = False,
) -> Tuple[List[str], List[str], List[str], Dict[str, int]]:
    """Validate every parseable doc-comment signature in --rvas-header against symdb abi/mangled."""
    errors: List[str] = []
    warnings: List[str] = []
    notes: List[str] = []
    stats: Dict[str, int] = {
        "checked": 0,
        "matched": 0,
        "skipped_untyped": 0,
        "unparsed": 0,
        "violations": 0,
        "sret_warnings": 0,
    }

    if func_rvas is None:
        func_rvas, _, _ = parse_rvas_header(rvas_path)
    if doc_sigs is None:
        doc_sigs = parse_rva_doc_sigs(rvas_path)

    for name, rva in func_rvas:
        if name not in doc_sigs:
            stats["unparsed"] += 1
            if not allow_unparsed:
                stats["violations"] += 1
                errors.append(
                    f"[RvaDocSigs] {rvas_path.name}: {name} (0x{rva:x}) is missing a parseable "
                    f"'Ret (Args...)' doc-comment signature"
                )
            continue
        td = doc_sigs[name]
        funcs = symdb.functions_at(rva)
        if not funcs:
            stats["skipped_untyped"] += 1
            continue
        sig_funcs = [f for f in funcs if f.abi is not None or f.mangled]
        if not sig_funcs:
            stats["skipped_untyped"] += 1
            continue

        stats["checked"] += 1
        cpp_argc = len(td.params)
        cpp_floats = td.param_is_float()
        matched_any = False
        best_err: Optional[str] = None
        pending_warning: Optional[str] = None

        for f in sig_funcs:
            abi_sig: Optional[MsvcSignature] = None
            mangled_sig: Optional[MsvcSignature] = None
            if f.abi is not None:
                abi_sig = _sig_from_symdb_abi(f.abi, f.demangled, mangled=f.mangled)
            if f.mangled:
                try:
                    mangled_sig = parse_msvc_mangled(f.mangled)
                except MsvcMangleParseError as exc:
                    if abi_sig is None:
                        if best_err is None:
                            best_err = (
                                f"[RvaDocSigs] {name} (0x{rva:x}, {f.demangled}): "
                                f"failed to parse MSVC mangled symbol: {exc}"
                            )
                        continue
                    notes.append(
                        f"[RvaDocSigs] {name} (0x{rva:x}): skipped unparseable mangled fallback ({exc}); using symdb abi"
                    )

            primary_sig = abi_sig if abi_sig is not None else mangled_sig
            if primary_sig is None:
                continue

            sret_disagree = (
                abi_sig is not None
                and mangled_sig is not None
                and abi_sig.has_sret != mangled_sig.has_sret
            )
            abi_conf = str(f.abi.get("confidence", "auto")) if f.abi is not None else ""

            err = _compare_typedef_to_sig(
                rvas_path.name,
                name,
                rva,
                td,
                cpp_argc,
                cpp_floats,
                f,
                primary_sig,
                allow_ctor_this_return=True,
            )
            if err is None:
                matched_any = True
                if sret_disagree and abi_sig is not None and mangled_sig is not None:
                    pending_warning = (
                        f"[RvaDocSigs] {name} (0x{rva:x}, {f.demangled}): "
                        f"SRET disagreement between symdb abi (sret={abi_sig.has_sret}, {abi_sig.expected_abi_arg_count} args) "
                        f"and mangled heuristic (sret={mangled_sig.has_sret}, {mangled_sig.expected_abi_arg_count} args); "
                        f"doc-sig matches abi"
                    )
                break

            if sret_disagree and abi_sig is not None and mangled_sig is not None:
                mangled_err = _compare_typedef_to_sig(
                    rvas_path.name,
                    name,
                    rva,
                    td,
                    cpp_argc,
                    cpp_floats,
                    f,
                    mangled_sig,
                    allow_ctor_this_return=True,
                )
                if mangled_err is None:
                    if abi_conf == "verified":
                        best_err = (
                            f"[RvaDocSigs] {name} (0x{rva:x}, {f.demangled}): "
                            f"SRET mismatch — verified symdb abi expects sret={abi_sig.has_sret} "
                            f"({abi_sig.expected_abi_arg_count} args), while mangled heuristic expects "
                            f"sret={mangled_sig.has_sret} ({mangled_sig.expected_abi_arg_count} args); "
                            f"doc-sig ({td.ret_type} ({', '.join(td.params)})) matches mangled but disagrees with verified abi"
                        )
                    else:
                        matched_any = True
                        pending_warning = (
                            f"[RvaDocSigs] {name} (0x{rva:x}, {f.demangled}): "
                            f"SRET disagreement — inferred symdb abi expects sret={abi_sig.has_sret} "
                            f"({abi_sig.expected_abi_arg_count} args), while mangled heuristic expects "
                            f"sret={mangled_sig.has_sret} ({mangled_sig.expected_abi_arg_count} args); "
                            f"doc-sig matches mangled (verify disassembly)"
                        )
                        break
                    continue

            if best_err is None:
                best_err = err.replace("[ModuleDetours]", "[RvaDocSigs]").replace(f"kP_{name}", name)

        if matched_any:
            stats["matched"] += 1
            if pending_warning is not None:
                stats["sret_warnings"] += 1
                warnings.append(pending_warning)
        elif best_err is not None:
            stats["violations"] += 1
            errors.append(best_err)

    return errors, warnings, notes, stats


