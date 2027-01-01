"""CLI orchestration for civ6-xp2-abi symbol-contract validation."""

from __future__ import annotations

import argparse
import pathlib
import sys
from typing import Dict, List, Optional, Sequence, Tuple

from .abi_match import (
    check_gamecore_targets,
    check_module_detours,
    check_profiler_targets,
    check_rva_callsites,
    check_rva_detours,
    check_rva_doc_sigs,
    check_rvas_header,
)
from .cpp_parse import (
    CppTypedef,
    parse_rva_doc_sigs,
    parse_rvas_header,
)
from .symdb_model import SymDb, load_symdb
from .vtable_til import (
    check_dwarf_types,
    check_game_rules_doc,
    check_header_hash_comments,
    check_til_types,
    check_vtable_contracts,
    load_dwarf_types,
    load_til_types,
    load_win_features_vtables,
)

# ---------------------------------------------------------------------------
# CLI orchestration
# ---------------------------------------------------------------------------

def run_checks(
    symdb_path: Optional[pathlib.Path],
    gamecore_targets: Optional[pathlib.Path] = None,
    profiler_targets: Optional[pathlib.Path] = None,
    modules_dir: Optional[pathlib.Path] = None,
    rvas_header: Optional[pathlib.Path] = None,
    rva_detours: Optional[Sequence[pathlib.Path]] = None,
    rva_callsites: Optional[Sequence[pathlib.Path]] = None,
    check_doc_sigs: bool = False,
    host_abi_header: Optional[pathlib.Path] = None,
    offsets_header: Optional[pathlib.Path] = None,
    abi_header: Optional[pathlib.Path] = None,
    til_types_path: Optional[pathlib.Path] = None,
    win_features_path: Optional[pathlib.Path] = None,
    dwarf_types_path: Optional[pathlib.Path] = None,
    game_rules_doc: Optional[pathlib.Path] = None,
    verbose: bool = False,
    quiet: bool = False,
) -> int:
    symdb: Optional[SymDb] = load_symdb(symdb_path) if symdb_path is not None else None
    wf_vtables: Optional[Dict[int, List[int]]] = (
        load_win_features_vtables(win_features_path) if win_features_path is not None else None
    )
    all_errors: List[str] = []
    all_warnings: List[str] = []
    all_notes: List[str] = []
    summary_parts: List[str] = []
    prologues_by_id: Dict[str, Tuple[str, int]] = {}
    rva_by_name: Dict[str, int] = {}
    vtbl_rvas_by_name: Dict[str, int] = {}

    if gamecore_targets is not None:
        if symdb is None:
            all_errors.append("[GameCoreTargets] --gamecore-targets requires --symdb")
        else:
            errs, notes, prologues_by_id = check_gamecore_targets(symdb, gamecore_targets)
            all_errors.extend(errs)
            all_notes.extend(notes)
            summary_parts.append(f"GameCoreTargets={len(prologues_by_id)}")

    if profiler_targets is not None:
        if symdb is None:
            all_errors.append("[ProfilerTargets] --profiler-targets requires --symdb")
        else:
            errs, count = check_profiler_targets(symdb, profiler_targets)
            all_errors.extend(errs)
            summary_parts.append(f"ProfilerTargets={count}")

    if modules_dir is not None:
        if symdb is None:
            all_errors.append("[ModuleDetours] --modules-dir requires --symdb")
        elif not prologues_by_id:
            all_errors.append("[ModuleDetours] --modules-dir requires --gamecore-targets to map kP_<ID> to RVAs")
        else:
            errs, hook_cnt, sig_cnt = check_module_detours(symdb, modules_dir, prologues_by_id)
            all_errors.extend(errs)
            summary_parts.append(f"ModuleDetours={hook_cnt} (mangled_checked={sig_cnt})")

    rva_doc_sigs: Dict[str, CppTypedef] = {}
    parsed_func_rvas: Optional[List[Tuple[str, int]]] = None
    if rvas_header is not None:
        if symdb is None:
            all_errors.append("[RvasHeader] --rvas-header requires --symdb")
        else:
            func_rvas, vtbl_rvas, data_rvas = parse_rvas_header(rvas_header)
            parsed_func_rvas = func_rvas
            rva_by_name = {name: val for name, val in func_rvas}
            vtbl_rvas_by_name = {name: val for name, val in vtbl_rvas}
            if check_doc_sigs or rva_callsites:
                rva_doc_sigs = parse_rva_doc_sigs(rvas_header)
            vtbl_notes: List[str] = []
            errs, fn_cnt, vtbl_cnt, data_cnt = check_rvas_header(
                symdb,
                rvas_header,
                parsed_rvas=(func_rvas, vtbl_rvas, data_rvas),
                win_features_vtables=wf_vtables,
                notes_out=vtbl_notes,
            )
            all_errors.extend(errs)
            all_notes.extend(vtbl_notes)
            summary_parts.append(f"RvasHeader={fn_cnt} funcs + {vtbl_cnt} vtables + {data_cnt} data")

    if check_doc_sigs:
        if symdb is None:
            all_errors.append("[RvaDocSigs] --check-rva-doc-sigs requires --symdb")
        elif rvas_header is None:
            all_errors.append("[RvaDocSigs] --check-rva-doc-sigs requires --rvas-header")
        else:
            errs, warns, notes, stats = check_rva_doc_sigs(
                symdb,
                rvas_header,
                func_rvas=parsed_func_rvas,
                doc_sigs=rva_doc_sigs,
            )
            all_errors.extend(errs)
            all_warnings.extend(warns)
            all_notes.extend(notes)
            sret_part = f", sret_warnings={stats['sret_warnings']}" if stats["sret_warnings"] else ""
            summary_parts.append(
                f"RvaDocSigs={stats['checked']} checked (matched={stats['matched']}, "
                f"skipped_untyped={stats['skipped_untyped']}, unparsed={stats['unparsed']}, "
                f"violations={stats['violations']}{sret_part})"
            )

    if rva_detours:
        if symdb is None:
            all_errors.append("[RvaDetours] --rva-detours requires --symdb")
        elif not rva_by_name:
            all_errors.append("[RvaDetours] --rva-detours requires --rvas-header to map rva::k* symbols to RVAs")
        else:
            errs, hook_cnt, sig_cnt = check_rva_detours(symdb, rva_detours, rva_by_name)
            all_errors.extend(errs)
            summary_parts.append(f"RvaDetours={hook_cnt} (mangled_checked={sig_cnt})")

    if rva_callsites:
        if symdb is None:
            all_errors.append("[RvaCallsites] --rva-callsites requires --symdb")
        elif not rva_by_name:
            all_errors.append("[RvaCallsites] --rva-callsites requires --rvas-header to map rva::k* symbols to RVAs")
        else:
            errs, site_cnt, sig_cnt, doc_cnt = check_rva_callsites(symdb, rva_callsites, rva_by_name, rva_doc_sigs)
            all_errors.extend(errs)
            summary_parts.append(f"RvaCallsites={site_cnt} (mangled_checked={sig_cnt}, doc_checked={doc_cnt})")

    if symdb is not None and any((host_abi_header, offsets_header, abi_header)):
        errs, notes, vstats = check_vtable_contracts(
            symdb,
            host_abi_header=host_abi_header,
            offsets_header=offsets_header,
            abi_header=abi_header,
            vtbl_rvas_by_name=vtbl_rvas_by_name,
            win_features_vtables=wf_vtables,
        )
        all_errors.extend(errs)
        all_notes.extend(notes)
        summary_parts.append(
            f"Vtables={vstats['vtables_checked']} checked "
            f"(skipped={vstats['vtables_skipped']}, slots={vstats['slots_checked']})"
        )

    if til_types_path is not None:
        if not any((host_abi_header, abi_header, offsets_header)):
            all_errors.append(
                "[TilTypes] --til-types requires at least one of --host-abi-header, --abi-header, or --offsets-header"
            )
        else:
            til_data = load_til_types(til_types_path)
            errs, notes, tstats = check_til_types(
                til_data,
                host_abi_header=host_abi_header,
                abi_header=abi_header,
                offsets_header=offsets_header,
            )
            all_errors.extend(errs)
            all_notes.extend(notes)
            summary_parts.append(
                f"TilTypes={tstats['structs_checked']} structs + {tstats['offsets_checked']} offsets + "
                f"{tstats['enums_checked']} enums ({tstats['enum_values_checked']} vals)"
            )

    if dwarf_types_path is not None:
        if not any((host_abi_header, abi_header, offsets_header)):
            all_errors.append(
                "[DwarfTypes] --dwarf-types requires at least one of --host-abi-header, --abi-header, or --offsets-header"
            )
        else:
            dwarf_data = load_dwarf_types(dwarf_types_path)
            errs, notes, dstats = check_dwarf_types(
                dwarf_data,
                host_abi_header=host_abi_header,
                abi_header=abi_header,
                offsets_header=offsets_header,
            )
            all_errors.extend(errs)
            all_notes.extend(notes)
            summary_parts.append(
                f"DwarfTypes={dstats['structs_checked']} structs + {dstats['offsets_checked']} offsets + "
                f"{dstats['enums_checked']} enums ({dstats['enum_values_checked']} vals)"
            )

    if host_abi_header is not None or offsets_header is not None:
        hash_errs = check_header_hash_comments(
            host_abi_header=host_abi_header,
            offsets_header=offsets_header,
        )
        all_errors.extend(hash_errs)

    if game_rules_doc is not None:
        errs, notes, gstats = check_game_rules_doc(
            game_rules_doc,
            rvas_header=rvas_header,
            offsets_header=offsets_header,
            abi_header=abi_header,
            host_abi_header=host_abi_header,
            symdb=symdb,
        )
        all_errors.extend(errs)
        all_notes.extend(notes)
        summary_parts.append(
            f"GameRulesDoc={gstats['detours_checked']} detours + {gstats['refs_checked']} refs"
        )

    if not quiet:
        if verbose:
            for note in all_notes:
                print(f"NOTE: {note}")
        for warn in all_warnings:
            print(f"WARNING: {warn}", file=sys.stderr)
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
        description="Validate Civ VI XP2 target headers, profiler probes, detour typedefs, RVAs, vtables, and TIL layouts against external symdb / TIL JSON."
    )
    parser.add_argument("--symdb", type=pathlib.Path, help="Path to external symdb JSON")
    parser.add_argument("--gamecore-targets", type=pathlib.Path, help="Path to GameCoreTargets.h")
    parser.add_argument("--profiler-targets", type=pathlib.Path, help="Path to ProfilerTargets.h")
    parser.add_argument("--modules-dir", type=pathlib.Path, help="Directory of module .cpp files with detour typedefs")
    parser.add_argument("--rvas-header", type=pathlib.Path, help="Path to GameCoreXP2Rvas.h or downstream Rvas.h header")
    parser.add_argument(
        "--check-rva-doc-sigs",
        action="store_true",
        help="Validate parseable doc-comment signatures in --rvas-header directly against symdb abi/mangled",
    )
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
    parser.add_argument(
        "--host-abi-header",
        type=pathlib.Path,
        help="Path to GameCoreXP2HostAbi.h (vtable slot & TIL POD/enum checks)",
    )
    parser.add_argument(
        "--offsets-header",
        type=pathlib.Path,
        help="Path to GameCoreXP2Offsets.h (vtable slot & TIL offset/enum checks)",
    )
    parser.add_argument(
        "--abi-header",
        type=pathlib.Path,
        help="Path to GameCoreXP2Abi.h (optional vtable slot & TIL POD/offset checks)",
    )
    parser.add_argument(
        "--til-types",
        type=pathlib.Path,
        help="Path to companion ida_til_types.json dump for struct/offset/enum cross-checks",
    )
    parser.add_argument(
        "--win-features",
        type=pathlib.Path,
        help="Path to Ghidra win_features.json dump for /GR- vtable boundary & slot recovery",
    )
    parser.add_argument(
        "--dwarf-types",
        type=pathlib.Path,
        help="Path to Linux DWARF types JSON for enum and pure-POD prefix struct offset checks",
    )
    parser.add_argument(
        "--game-rules-doc",
        type=pathlib.Path,
        help="Path to GAME_RULES.md for detour table, constant, and function RVA cross-checks",
    )
    parser.add_argument("--run-self-tests", action="store_true", help="Run built-in unit tests and exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print informational notes")
    args = parser.parse_args(argv)

    if args.run_self_tests:
        from .self_tests import run_self_tests

        return run_self_tests()

    if args.symdb is None and args.til_types is None and args.dwarf_types is None and args.game_rules_doc is None:
        parser.error("--symdb is required unless --run-self-tests (or standalone --til-types/--dwarf-types/--game-rules-doc) is specified")

    if not any(
        [
            args.gamecore_targets,
            args.profiler_targets,
            args.modules_dir,
            args.rvas_header,
            args.rva_detours,
            args.rva_callsites,
            args.check_rva_doc_sigs,
            args.host_abi_header,
            args.offsets_header,
            args.abi_header,
            args.til_types,
            args.dwarf_types,
            args.game_rules_doc,
        ]
    ):
        parser.error(
            "at least one of --gamecore-targets, --profiler-targets, --modules-dir, --rvas-header, "
            "--rva-detours, --rva-callsites, --host-abi-header, --offsets-header, --abi-header, "
            "--til-types, --dwarf-types, or --game-rules-doc is required"
        )

    return run_checks(
        symdb_path=args.symdb,
        gamecore_targets=args.gamecore_targets,
        profiler_targets=args.profiler_targets,
        modules_dir=args.modules_dir,
        rvas_header=args.rvas_header,
        rva_detours=args.rva_detours,
        rva_callsites=args.rva_callsites,
        check_doc_sigs=args.check_rva_doc_sigs,
        host_abi_header=args.host_abi_header,
        offsets_header=args.offsets_header,
        abi_header=args.abi_header,
        til_types_path=args.til_types,
        win_features_path=args.win_features,
        dwarf_types_path=args.dwarf_types,
        game_rules_doc=args.game_rules_doc,
        verbose=args.verbose,
    )

