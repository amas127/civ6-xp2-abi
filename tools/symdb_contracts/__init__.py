"""Clean-room external symbol-contract validator package for Civ VI XP2 modding targets.

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

from .abi_match import (
    _compare_typedef_to_sig,
    _guid_name_compatible,
    check_gamecore_targets,
    check_module_detours,
    check_profiler_targets,
    check_rva_callsites,
    check_rva_detours,
    check_rva_doc_sigs,
    check_rvas_header,
)
from .cli import main, run_checks
from .cpp_parse import (
    CppTypedef,
    _civ_make_hash,
    _eval_cpp_int_expr,
    _parse_header_enums,
    _parse_header_pod_asserts,
    _split_camel_tokens,
    _split_code_and_line_comments,
    parse_gamecore_targets,
    parse_header_constexpr_ints,
    parse_host_abi_vtables,
    parse_module_hooks,
    parse_profiler_targets,
    parse_rva_callsites_file,
    parse_rva_detours_file,
    parse_rva_doc_sigs,
    parse_rvas_header,
)
from .msvc_mangle import (
    MsvcMangleParseError,
    MsvcParam,
    MsvcSignature,
    parse_msvc_mangled,
)
from .self_tests import run_self_tests
from .symdb_model import (
    GlobalEntry,
    SymDb,
    SymEntry,
    VtableEntry,
    _entry_signature,
    _is_msvc_ctor,
    _sig_from_symdb_abi,
    _split_cpp_scope,
    load_symdb,
    probe_label_matches_demangled,
)
from .vtable_til import (
    _check_unit_offsets_against_til,
    _match_til_enum_key,
    _vtable_slot_compatible,
    check_til_types,
    check_vtable_contracts,
    load_til_types,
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
