#!/usr/bin/env python3
"""Clean-room external symbol-contract validator for Civ VI XP2 modding targets.

Cross-checks downstream C++ target headers, profiler probe tables, hooked detour
typedef signatures, RVA headers, vtable slots, and optional IDA TIL dumps against
an externally supplied JSON symbol database (--symdb). Zero external dependencies
(Python 3 stdlib only).

Implementation lives in the sibling `symdb_contracts` package; this file provides
the executable CLI entrypoint and re-exports all public symbols for backward-compatible
imports (e.g. `symdb_check.py` importing `parse_msvc_mangled`).
"""

from __future__ import annotations

import pathlib
import sys

_TOOLS_DIR = str(pathlib.Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from symdb_contracts import (  # noqa: E402
    CppTypedef,
    GlobalEntry,
    MsvcMangleParseError,
    MsvcParam,
    MsvcSignature,
    SymDb,
    SymEntry,
    VtableEntry,
    _check_unit_offsets_against_til,
    _civ_make_hash,
    _compare_typedef_to_sig,
    _entry_signature,
    _eval_cpp_int_expr,
    _guid_name_compatible,
    _is_msvc_ctor,
    _match_til_enum_key,
    _parse_header_enums,
    _parse_header_pod_asserts,
    _sig_from_symdb_abi,
    _split_camel_tokens,
    _split_code_and_line_comments,
    _split_cpp_scope,
    _vtable_slot_compatible,
    check_gamecore_targets,
    check_module_detours,
    check_profiler_targets,
    check_rva_callsites,
    check_rva_detours,
    check_rva_doc_sigs,
    check_rvas_header,
    check_til_types,
    check_vtable_contracts,
    load_symdb,
    load_til_types,
    main,
    parse_gamecore_targets,
    parse_header_constexpr_ints,
    parse_host_abi_vtables,
    parse_module_hooks,
    parse_msvc_mangled,
    parse_profiler_targets,
    parse_rva_callsites_file,
    parse_rva_detours_file,
    parse_rva_doc_sigs,
    parse_rvas_header,
    probe_label_matches_demangled,
    run_checks,
    run_self_tests,
)

__all__ = [
    "CppTypedef",
    "GlobalEntry",
    "MsvcMangleParseError",
    "MsvcParam",
    "MsvcSignature",
    "SymDb",
    "SymEntry",
    "VtableEntry",
    "check_gamecore_targets",
    "check_module_detours",
    "check_profiler_targets",
    "check_rva_callsites",
    "check_rva_detours",
    "check_rva_doc_sigs",
    "check_rvas_header",
    "check_til_types",
    "check_vtable_contracts",
    "load_symdb",
    "load_til_types",
    "main",
    "parse_gamecore_targets",
    "parse_header_constexpr_ints",
    "parse_host_abi_vtables",
    "parse_module_hooks",
    "parse_msvc_mangled",
    "parse_profiler_targets",
    "parse_rva_callsites_file",
    "parse_rva_detours_file",
    "parse_rva_doc_sigs",
    "parse_rvas_header",
    "probe_label_matches_demangled",
    "run_checks",
    "run_self_tests",
]

if __name__ == "__main__":
    sys.exit(main())
