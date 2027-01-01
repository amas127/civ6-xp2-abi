"""Built-in synthetic self-tests for symdb_contracts."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile

from .abi_match import _compare_typedef_to_sig, check_rva_doc_sigs, check_rvas_header
from .cli import run_checks
from .cpp_parse import (
    CppTypedef,
    _civ_make_hash,
    _eval_cpp_int_expr,
    _parse_header_enums,
    _parse_header_pod_asserts,
    parse_header_constexpr_ints,
    parse_rva_doc_sigs,
    parse_rvas_header,
)
from .symdb_model import SymDb, SymEntry, _sig_from_symdb_abi, load_symdb
from .vtable_til import (
    _check_unit_offsets_against_til,
    _match_til_enum_key,
    _vtable_slot_compatible,
    check_dwarf_types,
    check_game_rules_doc,
    check_header_hash_comments,
    check_til_types,
    check_vtable_contracts,
    check_vtbl_rva_owners,
)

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
                    "slots": [],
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

        # ------------------------------------------------------------------
        # New tests (cases 23-41): doc-sigs, vtables, globals, and TIL types
        # ------------------------------------------------------------------
        rich_v1 = {
            "schema": "civ6-symdb/1.0",
            "binary": {
                "module_id": "rich_v1",
                "module": "RichExample.dll",
                "arch": "x86_64",
                "abi": "msvc_x64",
                "size_of_image": 0x300000,
            },
            "strings": [],
            "types": {},
            "functions": [
                {
                    "rva": 0x20000,
                    "size": 32,
                    "name": "Example::Map::GetValue",
                    "mangled": "?GetValue@Map@Example@@QEBAHH@Z",
                    "confidence": "verified",
                    "abi": {
                        "cc": "win64",
                        "this": True,
                        "sret": False,
                        "confidence": "verified",
                        "ret": {"kind": "int", "type": "i32"},
                        "params": [
                            {"role": "this", "kind": "ptr", "type": "ptr<Example::Map>"},
                            {"role": "arg", "kind": "int", "type": "i32"},
                        ],
                    },
                },
                {
                    "rva": 0x20100,
                    "size": 24,
                    "name": "Data::TypedVariantMap::TypedVariantMap",
                    "mangled": "??0TypedVariantMap@Data@@QEAA@XZ",
                    "confidence": "inferred",
                    "abi": {
                        "cc": "win64",
                        "this": True,
                        "sret": False,
                        "confidence": "inferred",
                        "ret": {"kind": "void", "type": "void"},
                        "params": [{"role": "this", "kind": "ptr", "type": "ptr<Data::TypedVariantMap>"}],
                    },
                },
                {
                    "rva": 0x20200,
                    "size": 48,
                    "name": "GameCore::Map::IInstance::GetAdjacentPlotLocation",
                    "mangled": "?GetAdjacentPlotLocation@IInstance@Map@GameCore@@QEBA?AUPlotCoord@3@AEBU43@W4DirectionTypes@3@@Z",
                    "confidence": "inferred",
                    "abi": {
                        "cc": "win64",
                        "this": True,
                        "sret": False,
                        "confidence": "inferred",
                        "ret": {"kind": "int", "type": "GameCore::PlotCoord"},
                        "params": [
                            {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                            {"role": "arg", "kind": "ptr", "type": "ref<unknown>"},
                            {"role": "arg", "kind": "int", "type": "i32"},
                        ],
                    },
                },
                {
                    "rva": 0x20280,
                    "size": 48,
                    "name": "GameCore::Map::IInstance::GetAdjacentVerified",
                    "mangled": "?GetAdjacentVerified@IInstance@Map@GameCore@@QEBA?AUPlotCoord@3@AEBU43@W4DirectionTypes@3@@Z",
                    "confidence": "verified",
                    "abi": {
                        "cc": "win64",
                        "this": True,
                        "sret": False,
                        "confidence": "verified",
                        "ret": {"kind": "int", "type": "GameCore::PlotCoord"},
                        "params": [
                            {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                            {"role": "arg", "kind": "ptr", "type": "ref<unknown>"},
                            {"role": "arg", "kind": "int", "type": "i32"},
                        ],
                    },
                },
                {
                    "rva": 0x20300,
                    "size": 16,
                    "name": "Example::Untyped::Helper",
                    "mangled": "",
                    "confidence": "inferred",
                },
                # Vtable target functions
                {"rva": 0x30000, "size": 16, "name": "GameCore::Exports::Game::QueryInterface"},
                {"rva": 0x30010, "size": 16, "name": "GameCore::Exports::Game::Destroy"},
                {"rva": 0x30020, "size": 16, "name": "GameCore::Exports::Game::IsAiProcessing"},
                {"rva": 0x30030, "size": 16, "name": "GameCore::Exports::Game::GetCurrentTurn"},
                {"rva": 0x30040, "size": 16, "name": "j_GameCore::Game::Processor::NeedsTurnAdvance"},
                {"rva": 0x30100, "size": 16, "name": "Serialization::MemoryIStream::`scalar deleting destructor'"},
                {"rva": 0x30110, "size": 16, "name": "Unrelated::Other::IsInitialized"},
                {"rva": 0x30120, "size": 16, "name": "Serialization::MemoryIStream::Read"},
                {"rva": 0x30130, "size": 16, "name": "_guard_check_icall_nop"},
                {"rva": 0x30200, "size": 16, "name": "Platform::Job::`scalar deleting destructor'"},
                {"rva": 0x30210, "size": 16, "name": "_purecall"},
                {"rva": 0x30300, "size": 16, "name": "GameCore::Map::Plot::Instance::GetAppeal"},
                {"rva": 0x30310, "size": 16, "name": "GameCore::Map::Plot::Instance::GetCityAttributes"},
                {"rva": 0x30400, "size": 16, "name": "Data::TypedVariantMap::FindVariant"},
                {"rva": 0x30410, "size": 16, "name": "Data::TypedVariantMap::SetVariant"},
                {"rva": 0x30500, "size": 16, "name": "GameCore::Diplomacy::Deal::Item::Instance::GetValueType"},
                {"rva": 0x30510, "size": 16, "name": "GameCore::Diplomacy::Deal::Item::Instance::SetValueType"},
                {"rva": 0x30520, "size": 16, "name": "GameCore::Diplomacy::Deal::Item::Instance::GetParameters"},
            ],
            "vtables": [
                {
                    "rva": 0x180000,
                    "name": "GameCore::Exports::Game::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x30000},
                        {"index": 1, "rva": 0x30010},
                        {"index": 2, "rva": 0x30020},
                        {"index": 3, "rva": 0x30030},
                        {"index": 4, "rva": 0x30040},
                    ],
                },
                {
                    "rva": 0x180100,
                    "name": "Serialization::MemoryIStream::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x30100},
                        {"index": 1, "rva": 0x30110},
                        {"index": 2, "rva": 0x30120},
                        {"index": 3, "rva": 0x30130},
                    ],
                },
                {
                    "rva": 0x180200,
                    "name": "Platform::Job::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x30200},
                        {"index": 1, "rva": 0x30210},
                    ],
                },
                {
                    "rva": 0x180300,
                    "name": "GameCore::Map::Plot::Instance::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x30300},
                        {"index": 1, "rva": 0x30310},
                    ],
                },
                {
                    "rva": 0x180400,
                    "name": "Data::TypedVariantMap::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x30400},
                        {"index": 1, "rva": 0x30410},
                    ],
                },
                {
                    "rva": 0x180500,
                    "name": "GameCore::Diplomacy::Deal::Item::Instance::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x30500},
                        {"index": 1, "rva": 0x30510},
                        {"index": 2, "rva": 0x30520},
                        {"index": 3, "rva": 0x30520},
                    ],
                },
            ],
            "globals": [
                {
                    "rva": 0x200000,
                    "name": "GameEffects::guidPlayerInterface",
                    "kind": "guid",
                    "mangled": "?guidPlayerInterface@GameEffects@@3Uguid_t@Types@@B",
                },
                {
                    "rva": 0x200010,
                    "name": "GameEffects::guidUnitInterface",
                    "kind": "guid",
                    "mangled": "?guidUnitInterface@GameEffects@@3Uguid_t@Types@@B",
                },
                {
                    "rva": 0x210000,
                    "name": "GameCore::Cache::Context::ms_pkInstance",
                    "kind": "data",
                },
                {
                    "rva": 0x210010,
                    "name": "__imp_SomeDll!SomeFunc",
                    "kind": "iat",
                },
            ],
        }
        rich_symdb_path = tmp / "rich_v1.symdb.json"
        rich_symdb_path.write_text(json.dumps(rich_v1), encoding="utf-8")
        rich_symdb = load_symdb(rich_symdb_path)

        # Case 23: Valid --check-rva-doc-sigs (ctor T*(T*), untyped skip, unparsed=0, inferred SRET warning)
        good_doc_rvas = tmp / "Rvas_doc_good.h"
        good_doc_rvas.write_text(
            "inline constexpr std::uintptr_t kGetValue = 0x20000; // int32_t (const Map*, int32_t idx)\n"
            "inline constexpr std::uintptr_t kVariantMapCtor = 0x20100; // Data::TypedVariantMap* (Data::TypedVariantMap*) [constructor]\n"
            "inline constexpr std::uintptr_t kMapGetAdjacentLoc = 0x20200; // PlotCoord* (Map*, PlotCoord* out, const PlotCoord* in, int32_t dir)\n"
            "inline constexpr std::uintptr_t kUntyped = 0x20300; // int32_t (void*)\n",
            encoding="utf-8",
        )
        errs_ds, warns_ds, _notes_ds, stats_ds = check_rva_doc_sigs(rich_symdb, good_doc_rvas)
        if (
            errs_ds
            or stats_ds["checked"] != 3
            or stats_ds["matched"] != 3
            or stats_ds["skipped_untyped"] != 1
            or stats_ds["unparsed"] != 0
            or stats_ds["sret_warnings"] != 1
            or len(warns_ds) != 1
        ):
            print(f"SELF-TEST FAIL: valid doc-sigs check got errs={errs_ds}, warns={warns_ds}, stats={stats_ds}", file=sys.stderr)
            return 1

        # Case 23b: Unparsed doc-sig comment must fail when allow_unparsed=False (default)
        unparsed_doc_rvas = tmp / "Rvas_doc_unparsed.h"
        unparsed_doc_rvas.write_text(
            "inline constexpr std::uintptr_t kUnparsed = 0x20000; // Example::Map::GetValue\n",
            encoding="utf-8",
        )
        errs_unp, _, _, stats_unp = check_rva_doc_sigs(rich_symdb, unparsed_doc_rvas)
        if not errs_unp or stats_unp["unparsed"] != 1 or stats_unp["violations"] != 1:
            print(f"SELF-TEST FAIL: unparsed doc-sig should fail, got errs={errs_unp}, stats={stats_unp}", file=sys.stderr)
            return 1
        if run_checks(symdb_path=rich_symdb_path, rvas_header=unparsed_doc_rvas, check_doc_sigs=True, quiet=True) != 1:
            print("SELF-TEST FAIL: run_checks with unparsed doc-sig returned 0, expected 1", file=sys.stderr)
            return 1

        # Case 24: Invalid doc-sig arity mismatch caught by --check-rva-doc-sigs
        bad_doc_arity = tmp / "Rvas_doc_bad_arity.h"
        bad_doc_arity.write_text(
            "inline constexpr std::uintptr_t kGetValue = 0x20000; // int32_t (const Map*)\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=rich_symdb_path, rvas_header=bad_doc_arity, check_doc_sigs=True, quiet=True) != 1:
            print("SELF-TEST FAIL: mismatched doc-sig arity passed unexpectedly", file=sys.stderr)
            return 1

        # Case 25: Verified ABI sret=False vs mangled sret=True must fail when doc-sig uses SRET
        bad_doc_verified_sret = tmp / "Rvas_doc_verified_sret.h"
        bad_doc_verified_sret.write_text(
            "inline constexpr std::uintptr_t kAdjVer = 0x20280; // PlotCoord* (Map*, PlotCoord* out, const PlotCoord* in, int32_t dir)\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=rich_symdb_path, rvas_header=bad_doc_verified_sret, check_doc_sigs=True, quiet=True) != 1:
            print("SELF-TEST FAIL: verified SRET mismatch passed unexpectedly", file=sys.stderr)
            return 1

        # Case 26: Doc-sig matching neither abi nor mangled on SRET-disagreeing entry must fail
        bad_doc_neither_sret = tmp / "Rvas_doc_neither_sret.h"
        bad_doc_neither_sret.write_text(
            "inline constexpr std::uintptr_t kMapGetAdjacentLoc = 0x20200; // PlotCoord* (Map*, int32_t dir)\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=rich_symdb_path, rvas_header=bad_doc_neither_sret, check_doc_sigs=True, quiet=True) != 1:
            print("SELF-TEST FAIL: doc-sig matching neither abi nor mangled passed unexpectedly", file=sys.stderr)
            return 1

        # Case 27: --check-rva-doc-sigs without --rvas-header must fail cleanly
        if run_checks(symdb_path=rich_symdb_path, check_doc_sigs=True, quiet=True) != 1:
            print("SELF-TEST FAIL: --check-rva-doc-sigs without --rvas-header passed unexpectedly", file=sys.stderr)
            return 1

        # Case 28: Valid vtable slot contracts across host-abi, abi, and offsets headers
        good_host_hdr = tmp / "HostAbi_good.h"
        good_host_hdr.write_text(
            "namespace game_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 5;\n"
            "inline constexpr std::size_t kQueryInterface = 0;\n"
            "inline constexpr std::size_t kDestroy = 1;\n"
            "inline constexpr std::size_t kIsAiProcessing = 2;\n"
            "inline constexpr std::size_t kGetCurrentTurn = 3;\n"
            "inline constexpr std::size_t kNeedsTurnAdvance = 4;\n"
            "}\n"
            "namespace istream_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 4;\n"
            "inline constexpr std::size_t kScalarDeletingDtor = 0;\n"
            "inline constexpr std::size_t kIsOpen = 1;\n"
            "inline constexpr std::size_t kReadBuffer = 2;\n"
            "inline constexpr std::size_t kFlush = 3;\n"
            "}\n"
            "namespace job_vtbl {\n"
            "inline constexpr std::size_t kScalarDeletingDtor = 0;\n"
            "inline constexpr std::size_t kExecute = 1;\n"
            "}\n"
            "namespace engine_utility_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 46;\n"
            "inline constexpr std::size_t kQueryInterface = 0;\n"
            "}\n",
            encoding="utf-8",
        )
        good_abi_hdr = tmp / "Abi_good.h"
        good_abi_hdr.write_text(
            "namespace plot {\n"
            "inline constexpr std::size_t kVtGetCityAttrs = 0x08;\n"
            "}\n",
            encoding="utf-8",
        )
        good_off_hdr = tmp / "Offsets_good.h"
        good_off_hdr.write_text(
            '#include "Abi_good.h"\n'
            "inline constexpr std::size_t kPlotVtblGetCityAttrsSlot = plot::kVtGetCityAttrs / 8;\n"
            "inline constexpr std::size_t kVariantMapVtblFindSlot = 0;\n"
            "inline constexpr std::size_t kVariantMapVtblSetUInt32Slot = 1;\n"
            "inline constexpr std::size_t kDealItemVtblGetValTypeSlot = 0;\n"
            "inline constexpr std::size_t kDealItemVtblSetValTypeSlot = 1;\n"
            "inline constexpr std::size_t kDealItemVtblGetParamsSlot = 2;\n"
            "inline constexpr std::size_t kDealItemVtblEditParamsSlot = 3;\n",
            encoding="utf-8",
        )
        if (
            run_checks(
                symdb_path=rich_symdb_path,
                host_abi_header=good_host_hdr,
                abi_header=good_abi_hdr,
                offsets_header=good_off_hdr,
                quiet=True,
            )
            != 0
        ):
            print("SELF-TEST FAIL: valid vtable slot contracts failed unexpectedly", file=sys.stderr)
            return 1

        # Case 29: Wrong kSlotCount in host_abi_header must fail
        bad_vt_count = tmp / "HostAbi_bad_count.h"
        bad_vt_count.write_text(
            "namespace game_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 4;\n"
            "inline constexpr std::size_t kQueryInterface = 0;\n"
            "}\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=rich_symdb_path, host_abi_header=bad_vt_count, quiet=True) != 1:
            print("SELF-TEST FAIL: wrong vtable kSlotCount passed unexpectedly", file=sys.stderr)
            return 1

        # Case 30: Out-of-bounds vtable slot index must fail
        bad_vt_oob = tmp / "HostAbi_bad_oob.h"
        bad_vt_oob.write_text(
            "namespace game_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 5;\n"
            "inline constexpr std::size_t kGetCurrentTurn = 5;\n"
            "}\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=rich_symdb_path, host_abi_header=bad_vt_oob, quiet=True) != 1:
            print("SELF-TEST FAIL: OOB vtable slot index passed unexpectedly", file=sys.stderr)
            return 1

        # Case 31: Same-class wrong vtable slot target must fail
        bad_vt_name = tmp / "HostAbi_bad_name.h"
        bad_vt_name.write_text(
            "namespace game_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 5;\n"
            "inline constexpr std::size_t kGetCurrentTurn = 2;\n"
            "}\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=rich_symdb_path, host_abi_header=bad_vt_name, quiet=True) != 1:
            print("SELF-TEST FAIL: wrong same-class vtable slot target passed unexpectedly", file=sys.stderr)
            return 1

        # Case 32: Offsets header Get vs Set slot mismatch must fail
        bad_off_vt = tmp / "Offsets_bad_vt.h"
        bad_off_vt.write_text(
            "inline constexpr std::size_t kDealItemVtblGetValTypeSlot = 1;\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=rich_symdb_path, offsets_header=bad_off_vt, quiet=True) != 1:
            print("SELF-TEST FAIL: mismatched offsets vtable slot passed unexpectedly", file=sys.stderr)
            return 1

        # Case 33-37: Global RVA verification in check_rvas_header()
        good_globals_rvas = tmp / "Rvas_globals_good.h"
        good_globals_rvas.write_text(
            "inline constexpr std::uintptr_t kGuidPlayerSubject = 0x200000;\n"
            "inline constexpr std::uintptr_t kGlobalContextPtr = 0x210000;\n"
            "inline constexpr std::uintptr_t kGlobalSparseUnlistedPtr = 0x220000;\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=rich_symdb_path, rvas_header=good_globals_rvas, quiet=True) != 0:
            print("SELF-TEST FAIL: valid global/GUID RVAs failed unexpectedly", file=sys.stderr)
            return 1

        bad_guid_kind = tmp / "Rvas_bad_guid_kind.h"
        bad_guid_kind.write_text("inline constexpr std::uintptr_t kGuidPlayerSubject = 0x210000;\n", encoding="utf-8")
        if run_checks(symdb_path=rich_symdb_path, rvas_header=bad_guid_kind, quiet=True) != 1:
            print("SELF-TEST FAIL: kGuid* pointing to data global passed unexpectedly", file=sys.stderr)
            return 1

        bad_guid_name = tmp / "Rvas_bad_guid_name.h"
        bad_guid_name.write_text("inline constexpr std::uintptr_t kGuidPlayerSubject = 0x200010;\n", encoding="utf-8")
        if run_checks(symdb_path=rich_symdb_path, rvas_header=bad_guid_name, quiet=True) != 1:
            print("SELF-TEST FAIL: kGuid* pointing to mismatched GUID name passed unexpectedly", file=sys.stderr)
            return 1

        bad_global_iat = tmp / "Rvas_bad_global_iat.h"
        bad_global_iat.write_text("inline constexpr std::uintptr_t kGlobalParamsPtr = 0x210010;\n", encoding="utf-8")
        if run_checks(symdb_path=rich_symdb_path, rvas_header=bad_global_iat, quiet=True) != 1:
            print("SELF-TEST FAIL: kGlobal* pointing to IAT entry passed unexpectedly", file=sys.stderr)
            return 1

        bad_global_fn = tmp / "Rvas_bad_global_fn.h"
        bad_global_fn.write_text("inline constexpr std::uintptr_t kGlobalParamsPtr = 0x20000;\n", encoding="utf-8")
        if run_checks(symdb_path=rich_symdb_path, rvas_header=bad_global_fn, quiet=True) != 1:
            print("SELF-TEST FAIL: kGlobal* pointing to function RVA passed unexpectedly", file=sys.stderr)
            return 1

        # Case 38-41: Companion --til-types cross-checks (POD structs, offsets, enums, partial struct skip)
        synthetic_til = {
            "ptr_size": 8,
            "struct_count": 5,
            "enum_count": 5,
            "structs": {
                "Types::guid_t": {
                    "kind": "struct",
                    "size": 16,
                    "align": 4,
                    "fields": [
                        {"name": "data1", "offset": 0, "size": 4, "type_display": "u32"},
                        {"name": "data2", "offset": 4, "size": 2, "type_display": "u16"},
                        {"name": "data3", "offset": 6, "size": 2, "type_display": "u16"},
                        {"name": "data4", "offset": 8, "size": 8, "type_display": "u8[8]"},
                    ],
                },
                "GameCore::PlotCoord": {
                    "kind": "struct",
                    "size": 8,
                    "align": 4,
                    "fields": [
                        {"name": "x", "offset": 0, "size": 4, "type_display": "i32"},
                        {"name": "y", "offset": 4, "size": 4, "type_display": "i32"},
                    ],
                },
                "GlobalParameters": {
                    "kind": "struct",
                    "size": 0x800,
                    "align": 4,
                    "fields": [
                        {"name": "FAVOR_COST_FOR_EMERGENCY", "offset": 0x348, "size": 4, "type_display": "i32"},
                        {"name": "GREATWORK_ART_LOCK_TIME", "offset": 0x3B4, "size": 4, "type_display": "i32"},
                    ],
                },
                "GameCore::Unit::Instance": {
                    "kind": "struct",
                    "size": 0x500,
                    "align": 8,
                    "fields": [
                        {"name": "m_id", "offset": 0x0A0, "size": 24, "type_display": "FAutoVariableBase"},
                        {"name": "m_kLocation", "offset": 0x0E8, "size": 24, "type_display": "FAutoVariableBase"},
                        {"name": "m_iDamage", "offset": 0x4B0, "size": 24, "type_display": "FAutoVariableBase"},
                        {"name": "m_iFortifyTurns", "offset": 0x4C8, "size": 24, "type_display": "FAutoVariableBase"},
                    ],
                },
                "PartialStub": {
                    "kind": "struct",
                    "size": 0x1000,
                    "align": 8,
                    "fields": [
                        {"name": "a", "offset": 0, "size": 0xF00, "type_display": "char[3840]"},
                        {"name": "m_id", "offset": 0xF00, "size": 4, "type_display": "i32"},
                    ],
                },
            },
            "enums": {
                "ActionTypes": {
                    "underlying": "i32",
                    "values": {
                        "ACTION_ENDTURN": _civ_make_hash("ACTION_ENDTURN"),
                        "NO_ACTION": 4294967295,
                    },
                },
                "DirectionTypes": {
                    "underlying": "i32",
                    "values": {
                        "NO_DIRECTION": 4294967295,
                        "DIRECTION_NORTHEAST": 0,
                        "DIRECTION_EAST": 1,
                        "NUM_DIRECTION_TYPES": 6,
                    },
                },
                "DealProposalAction": {
                    "underlying": "i32",
                    "values": {"ACCEPTED": 1, "REJECTED": 2},
                },
                "DomainTypes": {
                    "underlying": "i32",
                    "values": {"DOMAIN_SEA": 0, "DOMAIN_LAND": 2},
                },
                "UnitOperationMoveModifiers": {
                    "underlying": "i32",
                    "values": {"ATTACK": 16},
                },
                "TurnPhaseTypes": {
                    "underlying": "i32",
                    "values": {},
                },
            },
        }
        til_path = tmp / "synthetic_til.json"
        til_path.write_text(json.dumps(synthetic_til), encoding="utf-8")

        til_host_good = tmp / "TilHost_good.h"
        til_host_good.write_text(
            "static_assert(sizeof(Guid) == 16, \"ok\");\n"
            "static_assert(offsetof(Guid, data1) == 0x00, \"ok\");\n"
            "static_assert(offsetof(Guid, data4) == 0x08, \"ok\");\n"
            "static_assert(sizeof(PartialStub) == 0x2000, \"partial skipped\");\n"
            "enum class ActionTypes : uint32_t {\n"
            "    EndTurn = MakeHash(\"ACTION_ENDTURN\"),\n"
            "    None = 0xFFFFFFFFu,\n"
            "};\n"
            "enum class DirectionTypes : int32_t {\n"
            "    None = -1,\n"
            "    Northeast = 0,\n"
            "    East = 1,\n"
            "    Count = 6,\n"
            "};\n"
            "enum class TurnPhaseTypes : uint32_t { None = 0xFFFFFFFFu };\n",
            encoding="utf-8",
        )
        til_abi_good = tmp / "TilAbi_good.h"
        til_abi_good.write_text(
            "namespace unit {\n"
            "inline constexpr std::size_t kId = 0x0B0;\n"
            "}\n"
            "static_assert(sizeof(PlotCoord) == 8, \"ok\");\n"
            "static_assert(offsetof(PlotCoord, x) == 0x00, \"ok\");\n"
            "static_assert(offsetof(PlotCoord, y) == 0x04, \"ok\");\n",
            encoding="utf-8",
        )
        til_off_good = tmp / "TilOff_good.h"
        til_off_good.write_text(
            "inline constexpr std::size_t kOffGlobalParamEmergFavor = 0x348; // int32_t FAVOR_COST_FOR_EMERGENCY\n"
            "inline constexpr std::size_t kOffGlobalParamGwArtLock = 0x3B4; // int32_t GREATWORK_ART_LOCK_TIME\n"
            "inline constexpr std::size_t kOffUnitId = 0x0B0; // int32_t\n"
            "inline constexpr std::size_t kOffUnitX = 0x0F8; // int32_t\n"
            "inline constexpr std::size_t kOffUnitY = 0x0FC; // int32_t\n"
            "inline constexpr std::size_t kOffUnitDamage = 0x4C0; // int32_t\n"
            "inline constexpr int32_t kDomainSea = 0;\n"
            "inline constexpr int32_t kDomainLand = 2;\n"
            "inline constexpr uint32_t kMoveToModifierAttack = 0x10u;\n"
            "enum class DealProposalAction : int32_t { Accepted = 1, Rejected = 2 };\n",
            encoding="utf-8",
        )
        if (
            run_checks(
                symdb_path=None,
                host_abi_header=til_host_good,
                abi_header=til_abi_good,
                offsets_header=til_off_good,
                til_types_path=til_path,
                quiet=True,
            )
            != 0
        ):
            print("SELF-TEST FAIL: valid --til-types cross-check failed unexpectedly", file=sys.stderr)
            return 1

        # Case 39: Wrong POD struct size vs TIL must fail
        til_abi_bad_pod = tmp / "TilAbi_bad_pod.h"
        til_abi_bad_pod.write_text("static_assert(sizeof(PlotCoord) == 12, \"bad\");\n", encoding="utf-8")
        if run_checks(symdb_path=None, abi_header=til_abi_bad_pod, til_types_path=til_path, quiet=True) != 1:
            print("SELF-TEST FAIL: mismatched POD sizeof vs TIL passed unexpectedly", file=sys.stderr)
            return 1

        # Case 40: Wrong kOffUnit* offset (pointing to m_iFortifyTurns instead of m_iDamage) must fail
        til_off_bad_unit = tmp / "TilOff_bad_unit.h"
        til_off_bad_unit.write_text("inline constexpr std::size_t kOffUnitDamage = 0x4D8; // wrong!\n", encoding="utf-8")
        if run_checks(symdb_path=None, offsets_header=til_off_bad_unit, til_types_path=til_path, quiet=True) != 1:
            print("SELF-TEST FAIL: mismatched kOffUnitDamage vs TIL passed unexpectedly", file=sys.stderr)
            return 1

        # Case 41: Wrong enum value vs TIL must fail
        til_off_bad_enum = tmp / "TilOff_bad_enum.h"
        til_off_bad_enum.write_text(
            "enum class DealProposalAction : int32_t { Accepted = 99, Rejected = 2 };\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=None, offsets_header=til_off_bad_enum, til_types_path=til_path, quiet=True) != 1:
            print("SELF-TEST FAIL: mismatched enum value vs TIL passed unexpectedly", file=sys.stderr)
            return 1

        # Case 42: _eval_cpp_int_expr shift, left-associativity, static_cast, and _parse_header_enums failure safety
        if _eval_cpp_int_expr("1u << 29u", {}) != (1 << 29):
            print("SELF-TEST FAIL: _eval_cpp_int_expr('1u << 29u') failed", file=sys.stderr)
            return 1
        if _eval_cpp_int_expr("(1u << kTypedVariantArrayBit)", {"kTypedVariantArrayBit": 29}) != (1 << 29):
            print("SELF-TEST FAIL: _eval_cpp_int_expr('(1u << kTypedVariantArrayBit)') failed", file=sys.stderr)
            return 1
        if _eval_cpp_int_expr("10 * 3 / 2", {}) != 15:
            print("SELF-TEST FAIL: _eval_cpp_int_expr('10 * 3 / 2') did not evaluate left-associatively to 15", file=sys.stderr)
            return 1
        if _eval_cpp_int_expr("10 - 3 - 2", {}) != 5:
            print("SELF-TEST FAIL: _eval_cpp_int_expr('10 - 3 - 2') did not evaluate left-associatively to 5", file=sys.stderr)
            return 1
        if _eval_cpp_int_expr("static_cast<int>(1) + static_cast<int>(2)", {}) != 3:
            print("SELF-TEST FAIL: _eval_cpp_int_expr with two static_casts failed", file=sys.stderr)
            return 1
        enum_shift_hdr = tmp / "EnumShift.h"
        enum_shift_hdr.write_text(
            "enum class ShiftFlags : uint32_t {\n"
            "    Bit29 = 1u << 29u,\n"
            "    AfterBit29,\n"
            "    Broken = UNKNOWN_MACRO_XYZ,\n"
            "    MustNotBeCorrupted,\n"
            "    Recovered = 100,\n"
            "    AfterRecovered,\n"
            "};\n",
            encoding="utf-8",
        )
        parsed_shift_enums = _parse_header_enums(enum_shift_hdr, {})
        shift_map = {k: v for k, v, _ in parsed_shift_enums.get("ShiftFlags", [])}
        if (
            shift_map.get("Bit29") != (1 << 29)
            or shift_map.get("AfterBit29") != (1 << 29) + 1
            or "MustNotBeCorrupted" in shift_map
            or shift_map.get("Recovered") != 100
            or shift_map.get("AfterRecovered") != 101
        ):
            print(f"SELF-TEST FAIL: _parse_header_enums shift/failure handling got {shift_map}", file=sys.stderr)
            return 1

        # Case 43: _match_til_enum_key shortest suffix preference (VARIANT_TYPE_TYPED_VARIANT_MAP vs VARIANT_TYPE_VARIANT_MAP)
        variant_til_vals = {
            "VARIANT_TYPE_TYPED_VARIANT_MAP": 12,
            "VARIANT_TYPE_VARIANT_MAP": 11,
            "VARIANT_TYPE_INT": 1,
        }
        if _match_til_enum_key("VariantValueType", "VariantMap", None, variant_til_vals) != "VARIANT_TYPE_VARIANT_MAP":
            print("SELF-TEST FAIL: _match_til_enum_key shadowed VARIANT_TYPE_VARIANT_MAP", file=sys.stderr)
            return 1
        if _match_til_enum_key("VariantValueType", "TypedVariantMap", None, variant_til_vals) != "VARIANT_TYPE_TYPED_VARIANT_MAP":
            print("SELF-TEST FAIL: _match_til_enum_key failed exact TypedVariantMap match", file=sys.stderr)
            return 1

        # Case 44: parse_header_constexpr_ints sub-namespace isolation, qualified lookup, block comments, string literals
        ns_hdr = tmp / "SubNsAndComments.h"
        ns_hdr.write_text(
            "namespace civ6_xp2_abi {\n"
            "/*\n"
            "inline constexpr std::size_t kCommentedOut = 999;\n"
            "*/\n"
            "namespace plot {\n"
            "inline constexpr std::size_t kStride = /* inline */ 0x50;\n"
            "inline constexpr std::size_t kDoubleStride = kStride * 2;\n"
            "}\n"
            "namespace lowland {\n"
            "inline constexpr std::size_t kStride = 0x20;\n"
            "}\n"
            "inline constexpr std::size_t kPlotStrideCopy = civ6_xp2_abi::plot::kStride;\n"
            "inline constexpr std::size_t kLowlandStrideCopy = civ6_xp2_abi::lowland::kStride;\n"
            'inline constexpr uint32_t kUrlHash = MakeHash("http://civ6.local/*x*/"); // trailing note\n'
            "}\n",
            encoding="utf-8",
        )
        ns_all, ns_own, ns_comm = parse_header_constexpr_ints(ns_hdr)
        if (
            "kCommentedOut" in ns_all
            or "kStride" in ns_all
            or ns_all.get("plot::kStride") != 0x50
            or ns_all.get("plot::kDoubleStride") != 0xA0
            or ns_all.get("lowland::kStride") != 0x20
            or ns_all.get("kPlotStrideCopy") != 0x50
            or ns_all.get("kLowlandStrideCopy") != 0x20
            or ns_own.get("kUrlHash") != _civ_make_hash("http://civ6.local/*x*/")
            or ns_comm.get("kUrlHash") != "trailing note"
        ):
            print(f"SELF-TEST FAIL: parse_header_constexpr_ints isolation/comments got {ns_all}, {ns_comm}", file=sys.stderr)
            return 1

        # Case 45: Sparse vtable slots (valid high index, missing intermediate slot, OOB) & misaligned plot::kVtGetCityAttrs
        sparse_v1 = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0x400000},
            "functions": [
                {"rva": 0x40000, "size": 16, "name": "GameCore::Exports::Game::QueryInterface"},
                {"rva": 0x40050, "size": 16, "name": "GameCore::Exports::Game::GetCurrentTurn"},
                {"rva": 0x40100, "size": 16, "name": "GameCore::Map::Plot::Instance::GetCityAttributes"},
            ],
            "vtables": [
                {
                    "rva": 0x190000,
                    "name": "GameCore::Exports::Game::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x40000},
                        {"index": 5, "rva": 0x40050},
                    ],
                },
                {
                    "rva": 0x190100,
                    "name": "GameCore::Map::Plot::Instance::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x40000},
                        {"index": 6, "rva": 0x40100},
                    ],
                },
            ],
            "globals": [],
        }
        sparse_symdb_path = tmp / "sparse_v1.symdb.json"
        sparse_symdb_path.write_text(json.dumps(sparse_v1), encoding="utf-8")
        sparse_symdb = load_symdb(sparse_symdb_path)

        sparse_host_ok = tmp / "HostAbi_sparse_ok.h"
        sparse_host_ok.write_text(
            "namespace game_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 6;\n"
            "inline constexpr std::size_t kQueryInterface = 0;\n"
            "inline constexpr std::size_t kGetCurrentTurn = 5;\n"
            "}\n",
            encoding="utf-8",
        )
        errs_sp_ok, _, _ = check_vtable_contracts(sparse_symdb, host_abi_header=sparse_host_ok)
        if errs_sp_ok:
            print(f"SELF-TEST FAIL: valid sparse vtable high slot failed: {errs_sp_ok}", file=sys.stderr)
            return 1

        sparse_host_gap = tmp / "HostAbi_sparse_gap.h"
        sparse_host_gap.write_text(
            "namespace game_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 6;\n"
            "inline constexpr std::size_t kIsAiProcessing = 3;\n"
            "}\n",
            encoding="utf-8",
        )
        errs_sp_gap, _, _ = check_vtable_contracts(sparse_symdb, host_abi_header=sparse_host_gap)
        if not errs_sp_gap or "missing" not in errs_sp_gap[0]:
            print(f"SELF-TEST FAIL: missing intermediate sparse slot not reported: {errs_sp_gap}", file=sys.stderr)
            return 1

        misaligned_abi = tmp / "Abi_misaligned_vt.h"
        misaligned_abi.write_text(
            "namespace plot {\n"
            "inline constexpr std::size_t kVtGetCityAttrs = 0x34;\n"
            "}\n",
            encoding="utf-8",
        )
        errs_misalign, _, _ = check_vtable_contracts(sparse_symdb, abi_header=misaligned_abi)
        if not errs_misalign or "not 8-byte aligned" not in errs_misalign[0]:
            print(f"SELF-TEST FAIL: misaligned plot::kVtGetCityAttrs not rejected: {errs_misalign}", file=sys.stderr)
            return 1

        # Case 46: Swapped adjacent sibling vtable slots (kRequestAction <-> kRequestActionWithParams) must fail
        swap_v1 = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0x400000},
            "functions": [
                {"rva": 0x50000, "size": 16, "name": "GameCore::Exports::Context::RequestActionWithParameters"},
                {"rva": 0x50010, "size": 16, "name": "GameCore::Exports::Context::RequestAction"},
                {"rva": 0x50100, "size": 16, "name": "Serialization::MemoryIStream::Read"},
            ],
            "vtables": [
                {
                    "rva": 0x1A0000,
                    "name": "GameCore::Exports::Context::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x50000},
                        {"index": 1, "rva": 0x50010},
                    ],
                },
                {
                    "rva": 0x1A0100,
                    "name": "Serialization::MemoryIStream::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x50100},
                        {"index": 1, "rva": 0x50100},
                    ],
                },
            ],
            "globals": [],
        }
        swap_symdb_path = tmp / "swap_v1.symdb.json"
        swap_symdb_path.write_text(json.dumps(swap_v1), encoding="utf-8")
        swap_symdb = load_symdb(swap_symdb_path)

        swap_host_good = tmp / "HostAbi_swap_good.h"
        swap_host_good.write_text(
            "namespace context_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 2;\n"
            "inline constexpr std::size_t kRequestActionWithParams = 0;\n"
            "inline constexpr std::size_t kRequestAction = 1;\n"
            "}\n"
            "namespace istream_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 2;\n"
            "inline constexpr std::size_t kReadBuffer = 0;\n"
            "inline constexpr std::size_t kReadWithAllocator = 1;\n"
            "}\n",
            encoding="utf-8",
        )
        errs_sw_good, _, _ = check_vtable_contracts(swap_symdb, host_abi_header=swap_host_good)
        if errs_sw_good:
            print(f"SELF-TEST FAIL: valid sibling vtable slots failed: {errs_sw_good}", file=sys.stderr)
            return 1

        swap_host_bad = tmp / "HostAbi_swap_bad.h"
        swap_host_bad.write_text(
            "namespace context_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 2;\n"
            "inline constexpr std::size_t kRequestAction = 0;\n"
            "inline constexpr std::size_t kRequestActionWithParams = 1;\n"
            "}\n",
            encoding="utf-8",
        )
        errs_sw_bad, _, _ = check_vtable_contracts(swap_symdb, host_abi_header=swap_host_bad)
        if len(errs_sw_bad) != 2:
            print(f"SELF-TEST FAIL: swapped kRequestAction/kRequestActionWithParams expected 2 violations, got {errs_sw_bad}", file=sys.stderr)
            return 1

        # Case 47: is_inferred_gpr64 positive and negative contract tests
        ptr_td = CppTypedef(name="FnPtr", ret_type="void", params=["void*", "const Foo*"])
        sym_inferred_u64 = SymEntry(
            rva=0x60000,
            kind="function",
            demangled="Unmangled::Func",
            mangled="",
            abi={
                "this": True,
                "sret": False,
                "confidence": "inferred",
                "ret": {"kind": "void", "type": "void"},
                "params": [
                    {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                    {"role": "arg", "kind": "int", "type": "u64"},
                ],
            },
        )
        sig_inf_u64 = _sig_from_symdb_abi(sym_inferred_u64.abi, sym_inferred_u64.demangled, mangled="")
        if not sig_inf_u64.params[0].is_inferred_gpr64:
            print("SELF-TEST FAIL: inferred unmangled u64 should set is_inferred_gpr64=True", file=sys.stderr)
            return 1
        if _compare_typedef_to_sig("test.h", "Fn", 0x60000, ptr_td, 2, [False, False], sym_inferred_u64, sig_inf_u64) is not None:
            print("SELF-TEST FAIL: ptr arg against inferred unmangled u64 should be allowed", file=sys.stderr)
            return 1

        sym_verified_u64 = SymEntry(
            rva=0x60010,
            kind="function",
            demangled="Verified::Func",
            mangled="",
            abi={
                "this": True,
                "sret": False,
                "confidence": "verified",
                "ret": {"kind": "void", "type": "void"},
                "params": [
                    {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                    {"role": "arg", "kind": "int", "type": "u64"},
                ],
            },
        )
        sig_ver_u64 = _sig_from_symdb_abi(sym_verified_u64.abi, sym_verified_u64.demangled, mangled="")
        if sig_ver_u64.params[0].is_inferred_gpr64 or _compare_typedef_to_sig(
            "test.h", "Fn", 0x60010, ptr_td, 2, [False, False], sym_verified_u64, sig_ver_u64
        ) is None:
            print("SELF-TEST FAIL: ptr arg against verified u64 must be rejected", file=sys.stderr)
            return 1

        sig_mangled_u64 = _sig_from_symdb_abi(sym_inferred_u64.abi, "Mangled::Func", mangled="?Func@Mangled@@QEAAX_K@Z")
        if sig_mangled_u64.params[0].is_inferred_gpr64 or _compare_typedef_to_sig(
            "test.h", "Fn", 0x60000, ptr_td, 2, [False, False], sym_inferred_u64, sig_mangled_u64
        ) is None:
            print("SELF-TEST FAIL: ptr arg against mangled u64 must be rejected", file=sys.stderr)
            return 1

        sym_inferred_u32 = SymEntry(
            rva=0x60020,
            kind="function",
            demangled="Unmangled::Func32",
            mangled="",
            abi={
                "this": True,
                "sret": False,
                "confidence": "inferred",
                "ret": {"kind": "void", "type": "void"},
                "params": [
                    {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                    {"role": "arg", "kind": "int", "type": "u32"},
                ],
            },
        )
        sig_inf_u32 = _sig_from_symdb_abi(sym_inferred_u32.abi, sym_inferred_u32.demangled, mangled="")
        if sig_inf_u32.params[0].is_inferred_gpr64 or _compare_typedef_to_sig(
            "test.h", "Fn", 0x60020, ptr_td, 2, [False, False], sym_inferred_u32, sig_inf_u32
        ) is None:
            print("SELF-TEST FAIL: ptr arg against inferred 32-bit u32 must be rejected", file=sys.stderr)
            return 1

        # Case 48: Minor parser/bounds edge cases & TIL misalignment single-violation guard
        prose_rvas = tmp / "Rvas_prose.h"
        prose_rvas.write_text(
            "inline constexpr std::uintptr_t kHelper = 0x20000; // internal helper (0x1234)\n"
            "inline constexpr std::uintptr_t kReal = 0x20010; // const char* (void*)\n",
            encoding="utf-8",
        )
        prose_sigs = parse_rva_doc_sigs(prose_rvas)
        if "kHelper" in prose_sigs or "kReal" not in prose_sigs:
            print(f"SELF-TEST FAIL: doc-sig word-boundary filter got {list(prose_sigs)}", file=sys.stderr)
            return 1

        cpp20_asserts = tmp / "PodCpp20.h"
        cpp20_asserts.write_text(
            "static_assert(sizeof(PlotCoord) == 8);\n"
            "static_assert(alignof(PlotCoord) == 4);\n"
            "static_assert(offsetof(PlotCoord, y) == (2 + 2));\n",
            encoding="utf-8",
        )
        pod_parsed = _parse_header_pod_asserts(cpp20_asserts, {})
        if (
            pod_parsed.get("PlotCoord", {}).get("size") != 8
            or pod_parsed.get("PlotCoord", {}).get("align") != 4
            or pod_parsed.get("PlotCoord", {}).get("offsets", {}).get("y") != 4
        ):
            print(f"SELF-TEST FAIL: C++20 single-arg static_assert parsing got {pod_parsed}", file=sys.stderr)
            return 1

        # base_size_of_image=None + rva < 0x1000 + data RVA pointing to vtable
        none_size_symdb = SymDb(
            by_rva=dict(rich_symdb.by_rva),
            base_size_of_image=None,
            schema="civ6-symdb/1.0",
            vtables_by_rva=rich_symdb.vtables_by_rva,
            vtables_by_name=rich_symdb.vtables_by_name,
            globals_by_rva=rich_symdb.globals_by_rva,
        )
        edge_data_rvas = tmp / "Rvas_edge_data.h"
        edge_data_rvas.write_text(
            "inline constexpr std::uintptr_t kGlobalLowPtr = 0x100;\n"
            "inline constexpr std::uintptr_t kGlobalVtblPtr = 0x180000;\n",
            encoding="utf-8",
        )
        edge_errs, _, _, _ = check_rvas_header(none_size_symdb, edge_data_rvas)
        if len(edge_errs) != 2 or "size=unknown" not in edge_errs[0] or "points to a vtable" not in edge_errs[1]:
            print(f"SELF-TEST FAIL: data RVA bounds/vtable edge checks got {edge_errs}", file=sys.stderr)
            return 1

        # Misaligned unit offset + malformed TIL field without 'offset' -> exactly 1 violation, no KeyError
        unit_errs: list = []
        unit_notes: list = []
        unit_stats = {"offsets_checked": 0, "violations": 0}
        _check_unit_offsets_against_til(
            "Offsets_test.h",
            [("kOffUnitDamage", 0x4B4, "misaligned inside m_iDamage")],
            {
                "size": 0x500,
                "fields": [
                    {"name": "malformed_no_offset"},
                    {"name": "m_iDamage", "offset": 0x4B0, "size": 24, "type_display": "FAutoVariableBase"},
                ],
            },
            unit_errs,
            unit_notes,
            unit_stats,
        )
        if len(unit_errs) != 1 or unit_stats["violations"] != 1:
            print(f"SELF-TEST FAIL: misaligned unit offset expected 1 violation, got {unit_errs} ({unit_stats})", file=sys.stderr)
            return 1

        # Case 49: Scrambled .i64 ??_7 vtable vs derived slot overrides & single-child inheritance
        scr_v1 = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0x400000},
            "functions": [
                {"rva": 0x70000, "size": 16, "name": "GameCore::Congress::ResolutionPolicyTarget::`scalar deleting destructor'"},
                {"rva": 0x70010, "size": 16, "name": "GameCore::Congress::ResolutionPlayerTarget::OverrideA"},
                {"rva": 0x70020, "size": 16, "name": "GameCore::Congress::ResolutionPlayerTarget::OverrideB"},
                {"rva": 0x70030, "size": 16, "name": "GameCore::Congress::ResolutionPlayerTarget::OverrideC"},
                {"rva": 0x70040, "size": 16, "name": "GameCore::Congress::ResolutionTarget::SharedBaseA"},
                {"rva": 0x70050, "size": 16, "name": "GameCore::Congress::ResolutionTarget::SharedBaseB"},
                {"rva": 0x70100, "size": 16, "name": "GameCore::Congress::ResolutionReligionTarget::`scalar deleting destructor'"},
                {"rva": 0x70110, "size": 16, "name": "GameCore::Congress::ResolutionReligionTarget::OverrideA"},
                {"rva": 0x70200, "size": 16, "name": "Example::Foo<int>::`scalar deleting destructor'"},
                {"rva": 0x70210, "size": 16, "name": "Example::FooBase<int>::MethodA"},
                {"rva": 0x70220, "size": 16, "name": "Example::FooBase<int>::MethodB"},
            ],
            "vtables": [
                {
                    "rva": 0x190000,
                    "name": "GameCore::Congress::ResolutionPolicyTarget::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x70000},
                        {"index": 1, "rva": 0x70010},
                        {"index": 2, "rva": 0x70020},
                        {"index": 3, "rva": 0x70030},
                        {"index": 4, "rva": 0x70040},
                        {"index": 5, "rva": 0x70050},
                    ],
                },
                {
                    "rva": 0x190178,
                    "name": "GameCore::Congress::ResolutionReligionTarget::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x70100},
                        {"index": 1, "rva": 0x70110},
                        {"index": 2, "rva": 0x70040},
                        {"index": 3, "rva": 0x70050},
                    ],
                },
                {
                    "rva": 0x191000,
                    "name": "Example::Foo<int>::`vftable'",
                    "slots": [
                        {"index": 0, "rva": 0x70200},
                        {"index": 1, "rva": 0x70210},
                        {"index": 2, "rva": 0x70220},
                    ],
                },
            ],
            "globals": [],
        }
        scr_path = tmp / "scr_v1.symdb.json"
        scr_path.write_text(json.dumps(scr_v1), encoding="utf-8")
        scr_symdb = load_symdb(scr_path)

        scr_good_rvas = tmp / "Rvas_scr_good.h"
        scr_good_rvas.write_text(
            "inline constexpr std::uintptr_t kVtblResPlayerTarget = 0x190000; // ResolutionPlayerTarget::vftable\n",
            encoding="utf-8",
        )
        scr_errs, scr_notes = check_vtbl_rva_owners(
            scr_symdb, scr_good_rvas, parse_rvas_header(scr_good_rvas)[1]
        )
        if scr_errs or not any("scrambled" in n for n in scr_notes):
            print(f"SELF-TEST FAIL: Case 49 scrambled good failed: errs={scr_errs}, notes={scr_notes}", file=sys.stderr)
            return 1

        scr_bad_name = tmp / "Rvas_scr_bad_name.h"
        scr_bad_name.write_text(
            "inline constexpr std::uintptr_t kVtblResPolicyTarget = 0x190000; // ResolutionPolicyTarget::vftable\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=scr_path, rvas_header=scr_bad_name, quiet=True) != 1:
            print("SELF-TEST FAIL: Case 49 wrong kVtblResPolicyTarget passed unexpectedly", file=sys.stderr)
            return 1

        scr_bad_claim = tmp / "Rvas_scr_bad_claim.h"
        scr_bad_claim.write_text(
            "inline constexpr std::uintptr_t kVtblResTargetBase = 0x190000; // ResolutionPolicyTarget::vftable\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=scr_path, rvas_header=scr_bad_claim, quiet=True) != 1:
            print("SELF-TEST FAIL: Case 49 wrong doc-comment claim passed unexpectedly", file=sys.stderr)
            return 1

        scr_child_ok = tmp / "Rvas_scr_child.h"
        scr_child_ok.write_text(
            "inline constexpr std::uintptr_t kVtblFoo = 0x191000; // Example::Foo<int>::vftable\n",
            encoding="utf-8",
        )
        child_errs, child_notes = check_vtbl_rva_owners(
            scr_symdb, scr_child_ok, parse_rvas_header(scr_child_ok)[1]
        )
        if child_errs or any("scrambled" in n for n in child_notes):
            print(f"SELF-TEST FAIL: Case 49 single-child inheritance got errs={child_errs}, notes={child_notes}", file=sys.stderr)
            return 1

        # Case 50: NAM-overrun vtable split (standalone & with --win-features) and interior non-vtable rejection
        ovr_v1 = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0x400000},
            "functions": [
                {"rva": 0x80000, "size": 16, "name": "GameCore::Congress::ResolutionGovernorTarget::`scalar deleting destructor'"},
                {"rva": 0x80010, "size": 16, "name": "GameCore::Congress::ResolutionGovernorTarget::A"},
                {"rva": 0x80020, "size": 16, "name": "GameCore::Congress::ResolutionGovernorTarget::B"},
                {"rva": 0x80030, "size": 16, "name": "GameCore::Congress::ResolutionGovernorTarget::C"},
                {"rva": 0x80100, "size": 16, "name": "GameCore::Congress::ResolutionYieldTarget::`scalar deleting destructor'"},
                {"rva": 0x80110, "size": 16, "name": "GameCore::Congress::ResolutionYieldTarget::A"},
                {"rva": 0x80120, "size": 16, "name": "GameCore::Congress::ResolutionYieldTarget::B"},
                {"rva": 0x80130, "size": 16, "name": "GameCore::Congress::ResolutionYieldTarget::C"},
            ],
            "vtables": [
                {
                    "rva": 0x1A0000,
                    "name": "GameCore::Congress::ResolutionGovernorTarget::`vftable'",
                    "confidence": "auto",
                    "slots": [
                        {"index": 0, "rva": 0x80000},
                        {"index": 1, "rva": 0x80010},
                        {"index": 2, "rva": 0x80020},
                        {"index": 3, "rva": 0x80030},
                        {"index": 4, "rva": 0x80100},
                        {"index": 5, "rva": 0x80110},
                        {"index": 6, "rva": 0x80120},
                        {"index": 7, "rva": 0x80130},
                    ],
                }
            ],
            "globals": [],
        }
        ovr_path = tmp / "ovr_v1.symdb.json"
        ovr_path.write_text(json.dumps(ovr_v1), encoding="utf-8")
        wf_path = tmp / "ovr_wf.json"
        wf_path.write_text(
            json.dumps({
                "vtables": [
                    {"rva": "0x1A0000", "slots": ["0x80000", "0x80010", "0x80020", "0x80030"]},
                    {"rva": "0x1A0020", "slots": ["0x80100", "0x80110", "0x80120", "0x80130"]},
                ]
            }),
            encoding="utf-8",
        )
        ovr_rvas = tmp / "Rvas_ovr.h"
        ovr_rvas.write_text(
            "inline constexpr std::uintptr_t kVtblResGovernorTarget = 0x1A0000; // ResolutionGovernorTarget::vftable\n"
            "inline constexpr std::uintptr_t kVtblResYieldTarget = 0x1A0020; // ResolutionYieldTarget::vftable\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=ovr_path, rvas_header=ovr_rvas, quiet=True) != 0:
            print("SELF-TEST FAIL: Case 50 standalone NAM-overrun split failed", file=sys.stderr)
            return 1
        if run_checks(symdb_path=ovr_path, rvas_header=ovr_rvas, win_features_path=wf_path, quiet=True) != 0:
            print("SELF-TEST FAIL: Case 50 --win-features NAM-overrun split failed", file=sys.stderr)
            return 1
        ovr_bad_rvas = tmp / "Rvas_ovr_bad.h"
        ovr_bad_rvas.write_text(
            "inline constexpr std::uintptr_t kVtblResGovernorTarget = 0x1A0008;\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=ovr_path, rvas_header=ovr_bad_rvas, quiet=True) != 1:
            print("SELF-TEST FAIL: Case 50 interior misaligned RVA passed standalone", file=sys.stderr)
            return 1
        if run_checks(symdb_path=ovr_path, rvas_header=ovr_bad_rvas, win_features_path=wf_path, quiet=True) != 1:
            print("SELF-TEST FAIL: Case 50 interior misaligned RVA passed with --win-features", file=sys.stderr)
            return 1

        # Case 51: World Congress 16-vtable anti-diagonal & ResolutionTargetType cross-check
        def _make_res_vt_slots(idx: int, owner_fn_base: int) -> list:
            slots = [{"index": 0, "rva": owner_fn_base}]
            for k in range(1, 6):
                slots.append({"index": k, "rva": owner_fn_base + k * 0x10})
            for k in range(6, 22):
                slots.append({"index": k, "rva": 0x99000 if k == (21 - idx) else 0x98000})
            slots.append({"index": 22, "rva": 0x98100})
            slots.append({"index": 23, "rva": 0x98200})
            for k in range(24, 40):
                slots.append({"index": k, "rva": 0x99100 if k == (39 - idx) else 0x98300})
            for k in range(40, 47):
                slots.append({"index": k, "rva": owner_fn_base + k * 0x10})
            return slots

        wc_funcs = [
            {"rva": 0x98000, "size": 16, "name": "GameCore::Congress::ResolutionTarget::SubmitTarget"},
            {"rva": 0x98100, "size": 16, "name": "GameCore::Congress::ResolutionTarget::Noop"},
            {"rva": 0x98200, "size": 16, "name": "GameCore::Congress::ResolutionTarget::SetPlayerChoiceToDefault"},
            {"rva": 0x98300, "size": 16, "name": "GameCore::Congress::ResolutionTarget::GetPossibleResolutionTargetsFor"},
            {"rva": 0x99000, "size": 16, "name": "GameCore::Congress::ResolutionTarget::SubmitTargetActive"},
            {"rva": 0x99100, "size": 16, "name": "GameCore::Congress::ResolutionTarget::GetPossActive"},
        ]
        for idx, cls_name, fn_base in ((0, "ResolutionPlayerTarget", 0xA0000), (1, "ResolutionReligionTarget", 0xA1000)):
            wc_funcs.append({"rva": fn_base, "size": 16, "name": f"GameCore::Congress::{cls_name}::`scalar deleting destructor'"})
            for k in list(range(1, 6)) + list(range(40, 47)):
                wc_funcs.append({"rva": fn_base + k * 0x10, "size": 16, "name": f"GameCore::Congress::{cls_name}::M{k}"})
        wc_v1 = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0x400000},
            "functions": wc_funcs,
            "vtables": [
                {"rva": 0x1B0000, "name": "GameCore::Congress::ResolutionPlayerTarget::`vftable'", "slots": _make_res_vt_slots(0, 0xA0000)},
                {"rva": 0x1B0178, "name": "GameCore::Congress::ResolutionReligionTarget::`vftable'", "slots": _make_res_vt_slots(1, 0xA1000)},
            ],
            "globals": [],
        }
        wc_path = tmp / "wc_v1.symdb.json"
        wc_path.write_text(json.dumps(wc_v1), encoding="utf-8")
        wc_symdb = load_symdb(wc_path)
        wc_off_ok = tmp / "Offsets_wc_ok.h"
        wc_off_ok.write_text(
            "inline constexpr int32_t kResTargetTypePlayer = 0;\n"
            "enum class ResolutionTargetType : int32_t { Player = 0, Religion = 1 };\n"
            "inline constexpr std::size_t kResTargetVtblSetDefaultSlot = 23;\n",
            encoding="utf-8",
        )
        wc_rva_map = {
            "kVtblResTargetBase": 0x1B0000,
            "kVtblResPlayerTarget": 0x1B0000,
            "kVtblResReligionTarget": 0x1B0178,
        }
        wc_errs_ok, _, _ = check_vtable_contracts(wc_symdb, offsets_header=wc_off_ok, vtbl_rvas_by_name=wc_rva_map)
        if wc_errs_ok:
            print(f"SELF-TEST FAIL: Case 51 valid anti-diagonal/enum check failed: {wc_errs_ok}", file=sys.stderr)
            return 1
        wc_off_bad = tmp / "Offsets_wc_bad.h"
        wc_off_bad.write_text(
            "inline constexpr int32_t kResTargetTypePlayer = 1;\n",
            encoding="utf-8",
        )
        wc_errs_bad, _, _ = check_vtable_contracts(wc_symdb, offsets_header=wc_off_bad, vtbl_rvas_by_name=wc_rva_map)
        if not wc_errs_bad:
            print("SELF-TEST FAIL: Case 51 swapped kResTargetTypePlayer=1 passed unexpectedly", file=sys.stderr)
            return 1

        # Case 52: Template doc-sig prefixes, multi-arg template return types & [SRET] honesty
        tmpl_v1 = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0x400000},
            "functions": [
                {
                    "rva": 0xB0000,
                    "size": 16,
                    "name": "SubmitResolutionDecision<GovernorTypes>",
                    "confidence": "verified",
                    "abi": {
                        "this": True,
                        "sret": False,
                        "confidence": "verified",
                        "ret": {"kind": "int", "type": "bool"},
                        "params": [
                            {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                            {"role": "arg", "kind": "int", "type": "i32"},
                            {"role": "arg", "kind": "int", "type": "i32"},
                            {"role": "arg", "kind": "ptr", "type": "ptr<i32>"},
                            {"role": "arg", "kind": "int", "type": "i32"},
                        ],
                    },
                },
                {
                    "rva": 0xB0010,
                    "size": 16,
                    "name": "FAutoVariable<Data::VariantMap,Game::Instance>::edit",
                    "confidence": "verified",
                    "abi": {
                        "this": True,
                        "sret": False,
                        "confidence": "verified",
                        "ret": {"kind": "ptr", "type": "ptr<unknown>"},
                        "params": [{"role": "this", "kind": "ptr", "type": "ptr<unknown>"}],
                    },
                },
                {
                    "rva": 0xB0020,
                    "size": 16,
                    "name": "Example::VecSret",
                    "confidence": "verified",
                    "abi": {
                        "this": True,
                        "sret": True,
                        "confidence": "verified",
                        "ret": {"kind": "sret", "type": "vec"},
                        "params": [
                            {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                            {"role": "sret", "kind": "ptr", "type": "ptr<unknown>"},
                            {"role": "arg", "kind": "int", "type": "i32"},
                        ],
                    },
                },
                {
                    "rva": 0xB0030,
                    "size": 16,
                    "name": "Example::NotSret",
                    "confidence": "verified",
                    "abi": {
                        "this": True,
                        "sret": False,
                        "confidence": "verified",
                        "ret": {"kind": "ptr", "type": "ptr<i32>"},
                        "params": [{"role": "this", "kind": "ptr", "type": "ptr<unknown>"}],
                    },
                },
            ],
            "vtables": [],
            "globals": [],
        }
        tmpl_path = tmp / "tmpl_v1.symdb.json"
        tmpl_path.write_text(json.dumps(tmpl_v1), encoding="utf-8")
        tmpl_good_rvas = tmp / "Rvas_tmpl_good.h"
        tmpl_good_rvas.write_text(
            "inline constexpr std::uintptr_t kSubGov = 0xB0000; // SubmitResolutionDecision<GovernorTypes>: bool (void*, int32_t, int32_t, const int32_t*, int32_t)\n"
            "inline constexpr std::uintptr_t kAutoEdit = 0xB0010; // FAutoVariable<Data::VariantMap, Game::Instance>::edit: void* (void*)\n"
            "inline constexpr std::uintptr_t kVecSret = 0xB0020; // [SRET] std::vector<std::pair<int32_t, void*>>* (void*, void* out, int32_t)\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=tmpl_path, rvas_header=tmpl_good_rvas, check_doc_sigs=True, quiet=True) != 0:
            print("SELF-TEST FAIL: Case 52 valid template/SRET doc-sigs failed", file=sys.stderr)
            return 1
        tmpl_bad_sret = tmp / "Rvas_tmpl_bad_sret.h"
        tmpl_bad_sret.write_text(
            "inline constexpr std::uintptr_t kNotSret = 0xB0030; // [SRET] int32_t* (const void*)\n",
            encoding="utf-8",
        )
        if run_checks(symdb_path=tmpl_path, rvas_header=tmpl_bad_sret, check_doc_sigs=True, quiet=True) != 1:
            print("SELF-TEST FAIL: Case 52 dishonest [SRET] annotation passed unexpectedly", file=sys.stderr)
            return 1

        # Case 53: _sig_from_symdb_abi propagates is_integral_constant_tag & inferred lambda sret_ambiguous
        sym_tag = SymEntry(
            rva=0xC0000,
            kind="function",
            demangled="Example::Detail::AssignDo",
            mangled="??$AssignDo@H@@YAXAEAH0U?$integral_constant@_N$00@std@@@Z",
            abi={
                "this": False,
                "sret": False,
                "confidence": "inferred",
                "ret": {"kind": "void", "type": "void"},
                "params": [
                    {"role": "arg", "kind": "ptr", "type": "ref<int>"},
                    {"role": "arg", "kind": "ptr", "type": "ref<int>"},
                    {"role": "arg", "kind": "udt", "type": "tag"},
                ],
            },
        )
        sig_tag = _sig_from_symdb_abi(sym_tag.abi, sym_tag.demangled, mangled=sym_tag.mangled)
        td_no_tag = CppTypedef(name="FnNoTag", ret_type="void", params=["void*", "const void*"])
        if not sig_tag.params[2].is_integral_constant_tag:
            print("SELF-TEST FAIL: Case 53 is_integral_constant_tag was not propagated", file=sys.stderr)
            return 1
        if _compare_typedef_to_sig("t.h", "AssignDo", 0xC0000, td_no_tag, 2, [False, False], sym_tag, sig_tag) is not None:
            print("SELF-TEST FAIL: Case 53 omitted integral_constant tag arg was rejected", file=sys.stderr)
            return 1

        sym_lam = SymEntry(
            rva=0xC0010,
            kind="function",
            demangled="Example::<lambda_1>::operator()",
            mangled="??R_lambda_1_@Example@@QEBA@H@Z",
            abi={
                "this": True,
                "sret": False,
                "confidence": "inferred",
                "ret": {"kind": "int", "type": "i32"},
                "params": [
                    {"role": "this", "kind": "ptr", "type": "ptr<unknown>"},
                    {"role": "arg", "kind": "int", "type": "i32"},
                ],
            },
        )
        sig_lam = _sig_from_symdb_abi(sym_lam.abi, sym_lam.demangled, mangled=sym_lam.mangled)
        td_lam_sret = CppTypedef(name="FnLam", ret_type="void*", params=["void*", "void*", "int32_t"])
        if not sig_lam.sret_ambiguous:
            print("SELF-TEST FAIL: Case 53 inferred lambda sret_ambiguous was not propagated", file=sys.stderr)
            return 1
        if _compare_typedef_to_sig("t.h", "Lam", 0xC0010, td_lam_sret, 3, [False, False, False], sym_lam, sig_lam) is not None:
            print("SELF-TEST FAIL: Case 53 inferred lambda SRET form was rejected", file=sys.stderr)
            return 1

        # Case 54: _vtable_slot_compatible ordered CamelCase token subsequence
        ok_sub, rsn_sub = _vtable_slot_compatible(
            "SetDefault", ["GameCore::Congress::ResolutionGovernmentTarget::SetPlayerChoiceToDefault"], "ResolutionGovernmentTarget"
        )
        bad_sub, _ = _vtable_slot_compatible(
            "GetDefault", ["GameCore::Congress::ResolutionGovernmentTarget::SetPlayerChoiceToDefault"], "ResolutionGovernmentTarget"
        )
        bad_sib, _ = _vtable_slot_compatible(
            "RequestAction",
            ["GameCore::Exports::Context::RequestActionWithParameters"],
            "GameCore::Exports::Context",
            sibling_stems=["RequestAction", "RequestActionWithParams"],
        )
        if not ok_sub or rsn_sub != "token_subseq" or bad_sub or bad_sib:
            print(f"SELF-TEST FAIL: Case 54 token_subseq got ok={ok_sub}/{rsn_sub}, bad_sub={bad_sub}, bad_sib={bad_sib}", file=sys.stderr)
            return 1

        # Case 55: --dwarf-types enum & pure-POD prefix struct checks
        dw_json = {
            "enums": {
                "Data::VariantValueType": {"values": {"dvt_None": 0, "dvt_Bool": 1, "dvt_Int32": 2}},
                "GameCore::DiplomaticVisibilityTypes": {
                    "values": {"NO_VISIBILITY": -1, "VISIBILITY_NONE": 0, "VISIBILITY_LIMITED": 1}
                },
                "GameCore::Rules::EspionageResultTypes": {
                    "values": {"NO_ESPIONAGE_RESULT": -1, "NUM_ESPIONAGE_RESULTS": 6}
                },
            },
            "structs": {
                "GameCore::Unit::InitializationParameters": {
                    "linux_size": 32,
                    "fields": [
                        {"name": "m_eTemplate", "linux_offset": 0},
                        {"name": "m_eUnitTypeHash", "linux_offset": 4},
                        {"name": "m_uiID", "linux_offset": 8},
                    ],
                }
            },
        }
        dw_off_ok = tmp / "DwOff_ok.h"
        dw_off_ok.write_text(
            "enum class VariantValueType : uint16_t { None = 0, Bool = 1, Int32 = 2 };\n"
            "enum class DiplomaticVisibilityType : int32_t { None = 0, Limited = 1 };\n"
            "enum class EspionageResultType : int32_t { None = -1, Count = 6 };\n"
            "static_assert(sizeof(UnitInitializationParameters) == 32);\n"
            "static_assert(offsetof(UnitInitializationParameters, unitType) == 0x04);\n",
            encoding="utf-8",
        )
        dw_errs_ok, _, dw_stats_ok = check_dwarf_types(dw_json, offsets_header=dw_off_ok)
        if dw_errs_ok or dw_stats_ok["enums_checked"] != 3 or dw_stats_ok["offsets_checked"] != 1:
            print(f"SELF-TEST FAIL: Case 55 valid dwarf check got errs={dw_errs_ok}, stats={dw_stats_ok}", file=sys.stderr)
            return 1
        dw_off_bad_size = tmp / "DwOff_bad_size.h"
        dw_off_bad_size.write_text(
            "static_assert(sizeof(UnitInitializationParameters) == 28);\n"
            "static_assert(offsetof(UnitInitializationParameters, unitType) == 0x04);\n",
            encoding="utf-8",
        )
        dw_errs_bad_size, _, _ = check_dwarf_types(dw_json, offsets_header=dw_off_bad_size)
        if not dw_errs_bad_size:
            print("SELF-TEST FAIL: Case 55 wrong sizeof(UnitInitializationParameters) passed unexpectedly", file=sys.stderr)
            return 1
        dw_off_bad = tmp / "DwOff_bad.h"
        dw_off_bad.write_text(
            "static_assert(offsetof(UnitInitializationParameters, unitType) == 0x08);\n",
            encoding="utf-8",
        )
        dw_errs_bad, _, _ = check_dwarf_types(dw_json, offsets_header=dw_off_bad)
        if not dw_errs_bad:
            print("SELF-TEST FAIL: Case 55 wrong offsetof(UnitInitializationParameters) passed unexpectedly", file=sys.stderr)
            return 1

        # Case 55b: ComponentID Win64 alignof override (8) over stale TIL align (4)
        cid_til_json = {
            "structs": {
                "GameCore::Player::ComponentID": {
                    "size": 8,
                    "align": 4,
                    "fields": [
                        {"name": "playerId", "offset": 0},
                        {"name": "componentType", "offset": 2},
                        {"name": "id", "offset": 4},
                    ],
                }
            },
            "enums": {},
        }
        cid_hdr_ok = tmp / "Cid_ok.h"
        cid_hdr_ok.write_text(
            "static_assert(sizeof(ComponentID) == 8);\n"
            "static_assert(alignof(ComponentID) == 8);\n"
            "static_assert(offsetof(ComponentID, playerId) == 0x00);\n"
            "static_assert(offsetof(ComponentID, componentType) == 0x02);\n"
            "static_assert(offsetof(ComponentID, id) == 0x04);\n",
            encoding="utf-8",
        )
        cid_errs_ok, _, _ = check_til_types(cid_til_json, abi_header=cid_hdr_ok)
        if cid_errs_ok:
            print(f"SELF-TEST FAIL: Case 55b valid ComponentID alignof==8 failed: {cid_errs_ok}", file=sys.stderr)
            return 1
        cid_hdr_bad = tmp / "Cid_bad.h"
        cid_hdr_bad.write_text(
            "static_assert(sizeof(ComponentID) == 8);\n"
            "static_assert(alignof(ComponentID) == 4);\n"
            "static_assert(offsetof(ComponentID, playerId) == 0x00);\n",
            encoding="utf-8",
        )
        cid_errs_bad, _, _ = check_til_types(cid_til_json, abi_header=cid_hdr_bad)
        if not cid_errs_bad:
            print("SELF-TEST FAIL: Case 55b wrong ComponentID alignof==4 passed unexpectedly", file=sys.stderr)
            return 1

        # Case 56: check_header_hash_comments
        hash_ok = tmp / "Hash_ok.h"
        h_val = _civ_make_hash("ACTION_ENDTURN")
        hash_ok.write_text(
            f'inline constexpr uint32_t kHashEndTurn = 0x{h_val:08X}u; // MakeHash("ACTION_ENDTURN")\n'
            f"inline constexpr uint32_t kHashHexOk = 0x{h_val:08X}u; // 0x{h_val:08X}u\n",
            encoding="utf-8",
        )
        if check_header_hash_comments(offsets_header=hash_ok):
            print("SELF-TEST FAIL: Case 56 valid kHash* comments failed", file=sys.stderr)
            return 1
        hash_bad = tmp / "Hash_bad.h"
        hash_bad.write_text(
            'inline constexpr uint32_t kHashDrift = 0x12345678u; // MakeHash("ACTION_ENDTURN")\n'
            "inline constexpr uint32_t kHashHexDrift = 0x12345678u; // 0x87654321u\n",
            encoding="utf-8",
        )
        if len(check_header_hash_comments(offsets_header=hash_bad)) != 2:
            print("SELF-TEST FAIL: Case 56 drifted kHash* comments not caught", file=sys.stderr)
            return 1

        # Case 57: --game-rules-doc
        doc_symdb_json = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0x400000},
            "functions": [
                {"rva": 0x0372F0, "size": 16, "name": "GameCore::Messages::Process"},
                {"rva": 0x041000, "size": 16, "name": "GameCore::Unit::Operations::CanStart"},
            ],
            "vtables": [],
            "globals": [],
        }
        doc_symdb_path = tmp / "doc_v1.symdb.json"
        doc_symdb_path.write_text(json.dumps(doc_symdb_json), encoding="utf-8")
        doc_symdb = load_symdb(doc_symdb_path)
        doc_rvas = tmp / "DocRvas.h"
        doc_rvas.write_text(
            "inline constexpr std::uintptr_t kMessagesProcess = 0x0372F0;\n"
            "inline constexpr std::uintptr_t kUnitOpCanStart = 0x041000;\n",
            encoding="utf-8",
        )
        doc_offs = tmp / "DocOffs.h"
        doc_offs.write_text("inline constexpr std::size_t kOffGameCurrentTurn = 0x0C0;\n", encoding="utf-8")
        doc_ok = tmp / "GAME_RULES_ok.md"
        doc_ok.write_text(
            "| 1 | `UnitOp::CanStart` | `0x041000` |\n"
            "Calls `kMessagesProcess` (`0x0372F0`) and `kOffGameCurrentTurn` (`0x0C0`).\n"
            "Also `GameCore::Messages::Process` (`0x0372F0`).\n",
            encoding="utf-8",
        )
        g_errs_ok, _, g_stats_ok = check_game_rules_doc(
            doc_ok, rvas_header=doc_rvas, offsets_header=doc_offs, symdb=doc_symdb
        )
        if g_errs_ok or g_stats_ok["detours_checked"] != 1 or g_stats_ok["refs_checked"] != 3:
            print(f"SELF-TEST FAIL: Case 57 valid GAME_RULES.md failed: errs={g_errs_ok}, stats={g_stats_ok}", file=sys.stderr)
            return 1
        doc_bad = tmp / "GAME_RULES_bad.md"
        doc_bad.write_text(
            "| 1 | `Wrong::Method` | `0x041000` |\n"
            "Calls `kOffGameCurrentTurn` (`0x0C4`).\n",
            encoding="utf-8",
        )
        g_errs_bad, _, _ = check_game_rules_doc(
            doc_bad, rvas_header=doc_rvas, offsets_header=doc_offs, symdb=doc_symdb
        )
        if len(g_errs_bad) != 2:
            print(f"SELF-TEST FAIL: Case 57 bad GAME_RULES.md expected 2 errors, got {g_errs_bad}", file=sys.stderr)
            return 1

        # Case 58: Unlabeled vftable_<HEX> tolerance in sparse symdbs
        sparse_unlab_json = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0xC00000},
            "functions": [
                {"rva": 0x10000, "size": 16, "name": "sub_10000"},
                {"rva": 0x10010, "size": 16, "name": "Some::Stray::Helper"},
            ],
            "vtables": [
                {
                    "rva": 0xAC0000,
                    "name": "vftable_AC0000",
                    "slots": [
                        {"index": 0, "rva": 0x10000},
                        {"index": 1, "rva": 0x10010},
                    ],
                }
            ],
            "globals": [],
        }
        su_path = tmp / "sparse_unlab.symdb.json"
        su_path.write_text(json.dumps(sparse_unlab_json), encoding="utf-8")
        su_symdb = load_symdb(su_path)
        su_rvas = tmp / "Rvas_su.h"
        su_rvas.write_text(
            "inline constexpr std::uintptr_t kVtblMemoryOStream = 0xAC0000; // Serialization::MemoryOStream::vftable\n",
            encoding="utf-8",
        )
        su_errs, su_notes = check_vtbl_rva_owners(su_symdb, su_rvas, parse_rvas_header(su_rvas)[1])
        if su_errs or not any("tolerated unlabeled" in n for n in su_notes):
            print(f"SELF-TEST FAIL: Case 58 unlabeled vtable tolerance failed: errs={su_errs}, notes={su_notes}", file=sys.stderr)
            return 1

        # Case 59: Unlabeled auto vtable overrun tolerance (header < symdb allowed; header > symdb & named/non-auto rejected)
        ovr_auto_json = {
            "schema": "civ6-symdb/1.0",
            "binary": {"size_of_image": 0xC00000},
            "functions": [{"rva": 0x10000 + i * 0x10, "size": 16, "name": f"sub_{0x10000 + i * 0x10:X}"} for i in range(11)],
            "vtables": [
                {
                    "rva": 0xAC0000,
                    "name": "vftable_AC0000",
                    "confidence": "auto",
                    "slots": [{"index": i, "rva": 0x10000 + i * 0x10} for i in range(11)],
                },
                {
                    "rva": 0xAC0100,
                    "name": "Serialization::MemoryIStream::`vftable'",
                    "confidence": "inferred",
                    "slots": [{"index": i, "rva": 0x10000 + i * 0x10} for i in range(11)],
                },
            ],
            "globals": [],
        }
        oa_path = tmp / "ovr_auto.symdb.json"
        oa_path.write_text(json.dumps(ovr_auto_json), encoding="utf-8")
        oa_symdb = load_symdb(oa_path)

        oa_host_ok = tmp / "HostAbi_oa_ok.h"
        oa_host_ok.write_text(
            "namespace ostream_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 7;\n"
            "inline constexpr std::size_t kScalarDeletingDtor = 0;\n"
            "}\n",
            encoding="utf-8",
        )
        oa_errs_ok, oa_notes_ok, _ = check_vtable_contracts(
            oa_symdb, host_abi_header=oa_host_ok, vtbl_rvas_by_name={"kVtblMemoryOStream": 0xAC0000}
        )
        if oa_errs_ok or not any("overrun" in n for n in oa_notes_ok):
            print(f"SELF-TEST FAIL: Case 59 auto unlabeled overrun (7 <= 11) failed: errs={oa_errs_ok}, notes={oa_notes_ok}", file=sys.stderr)
            return 1

        oa_host_underrun = tmp / "HostAbi_oa_underrun.h"
        oa_host_underrun.write_text(
            "namespace ostream_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 12;\n"
            "}\n",
            encoding="utf-8",
        )
        oa_errs_under, _, _ = check_vtable_contracts(
            oa_symdb, host_abi_header=oa_host_underrun, vtbl_rvas_by_name={"kVtblMemoryOStream": 0xAC0000}
        )
        if not oa_errs_under:
            print("SELF-TEST FAIL: Case 59 auto underrun (12 > 11) passed unexpectedly", file=sys.stderr)
            return 1

        oa_host_named = tmp / "HostAbi_oa_named.h"
        oa_host_named.write_text(
            "namespace istream_vtbl {\n"
            "inline constexpr std::size_t kSlotCount = 7;\n"
            "}\n",
            encoding="utf-8",
        )
        oa_errs_named, _, _ = check_vtable_contracts(
            oa_symdb, host_abi_header=oa_host_named, vtbl_rvas_by_name={"kVtblMemoryIStream": 0xAC0100}
        )
        if not oa_errs_named:
            print("SELF-TEST FAIL: Case 59 named inferred vtable mismatch (7 != 11) passed unexpectedly", file=sys.stderr)
            return 1

    print(
        "check_symdb_contracts.py self-tests PASSED "
        "(59/59 cases: legacy v4 + native civ6-symdb/1.0 ABI/doc-sigs/vtables/globals + TIL/DWARF types + hash/doc + negative & edge contract checks)"
    )
    return 0


