"""Vtable slot contract checks and companion IDA TIL struct/offset/enum validators."""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .cpp_parse import (
    _parse_header_enums,
    _parse_header_pod_asserts,
    _split_camel_tokens,
    parse_header_constexpr_ints,
    parse_host_abi_vtables,
)
from .symdb_model import (
    SymDb,
    VtableEntry,
    _split_cpp_scope,
    _strip_overload_and_templates,
    _strip_vftable_suffix,
)

# ---------------------------------------------------------------------------
# Extension 2: Vtable slot contract checks
# ---------------------------------------------------------------------------

_HOST_VTBL_MAP: Dict[str, Tuple[Optional[str], Tuple[str, ...]]] = {
    "context_vtbl": ("kVtblExportsContext", ("GameCore::Exports::Context",)),
    "game_vtbl": ("kVtblExportsGame", ("GameCore::Exports::Game",)),
    "istream_vtbl": ("kVtblMemoryIStream", ("Serialization::MemoryIStream", "Serialization::IStream")),
    "ostream_vtbl": ("kVtblMemoryOStream", ("Serialization::MemoryOStream", "Serialization::OStream")),
    "engine_utility_vtbl": (None, ("GameCore::Interfaces::IEngineUtility1", "IEngineUtility1")),
    "job_vtbl": (None, ("Platform::Job",)),
}

_OFFSET_VTBL_PREFIX_MAP: Dict[str, Tuple[Optional[str], Tuple[str, ...]]] = {
    "kVariantMapVtbl": (None, ("Data::TypedVariantMap", "Data::TypedVariantVectorMap")),
    "kSubjectVtbl": (None, ("GameEffects::ISubject",)),
    "kSubjectHolderVtbl": (None, ("GameEffects::IPlayerSubject",)),
    "kPlotVtbl": (None, ("GameCore::Map::Plot::Instance",)),
    "kDealItemVtbl": (
        None,
        ("GameCore::Diplomacy::Deal::Item::Gold", "GameCore::Diplomacy::Deal::Item::Instance"),
    ),
    "kResTargetVtbl": (
        "kVtblResTargetBase",
        ("GameCore::Congress::ResolutionPolicyTarget", "GameCore::Congress::ResolutionPlayerTarget"),
    ),
    "kRefCountVtbl": (None, ("std::_Ref_count_base",)),
}

_VTBL_STUB_NAME_RE = re.compile(
    r"^(?:_purecall|_guard_check_icall_nop|return_\d+|nullsub_[0-9a-fA-F]+|"
    r"sub_[0-9a-fA-F]+|FUN_[0-9a-fA-F]+|__except_[A-Za-z0-9_]+)$"
)

_VTBL_ABBREV_MAP = (
    ("Attrs", "Attributes"),
    ("Params", "Parameters"),
    ("Val", "Value"),
    ("Mgr", "Manager"),
    ("Rel", "Religion"),
    ("Loc", "Location"),
    ("Comp", "Complete"),
)


def _expand_vtbl_abbrevs(s: str) -> str:
    out = s
    for short, full in _VTBL_ABBREV_MAP:
        out = re.sub(rf"{short}(?=[A-Z]|$)", full, out)
    return out


def _resolve_vtable_in_symdb(
    symdb: SymDb,
    rva_const_name: Optional[str],
    candidate_classes: Sequence[str],
    vtbl_rvas_by_name: Dict[str, int],
    fallback_stem: Optional[str] = None,
) -> Optional[VtableEntry]:
    if rva_const_name and rva_const_name in vtbl_rvas_by_name:
        vt = symdb.vtables_by_rva.get(vtbl_rvas_by_name[rva_const_name])
        if vt is not None:
            return vt
    for cls in candidate_classes:
        entries = symdb.vtables_by_name.get(cls)
        if entries:
            return entries[0]
    if fallback_stem:
        norm = fallback_stem.replace("_", "").lower()
        for rname, rrva in vtbl_rvas_by_name.items():
            if rname.startswith("kVtbl") and rname[5:].lower() == norm:
                vt = symdb.vtables_by_rva.get(rrva)
                if vt is not None:
                    return vt
        for cname, entries in symdb.vtables_by_name.items():
            last_seg = _split_cpp_scope(cname)[-1].lower() if cname else ""
            if last_seg == norm and entries:
                return entries[0]
    return None


def _same_vtable_class_family(vt_class: str, fn_scope_parts: List[str]) -> bool:
    """Return True if a slot target's owning scope belongs to the same class family as vt_class."""
    vt_parts = _split_cpp_scope(_strip_vftable_suffix(vt_class))
    if not vt_parts or not fn_scope_parts:
        return False
    # Exact class match or base-prefix match (e.g. Exports::Game vs Exports::GameAsynch)
    if vt_parts[-1] == fn_scope_parts[-1]:
        if len(vt_parts) >= 2 and len(fn_scope_parts) >= 2:
            return vt_parts[-2] == fn_scope_parts[-2]
        return True
    # Shared owning namespace with related class name (e.g., MemoryIStream / MemoryOStream,
    # ResolutionPolicyTarget / ResolutionPlayerTarget / ResolutionTarget, Exports::Game / Exports::GameAsynch,
    # Deal::Item::Gold / Deal::Item::Instance).
    if len(vt_parts) >= 2 and len(fn_scope_parts) >= 2 and vt_parts[:-1] == fn_scope_parts[:-1]:
        return True
    return False


def _has_better_sibling_match(
    stem_lo: str,
    method: str,
    method_lo: str,
    sibling_stems_exp: Sequence[str],
) -> bool:
    """Return True if another sibling slot constant in the same vtable is an exact or strictly closer match."""
    method_clean = method_lo.lstrip("_")
    for sib_exp in sibling_stems_exp:
        sib_lo = sib_exp.lower()
        if sib_lo == stem_lo:
            continue
        if sib_lo == method_lo or sib_lo == method_clean:
            return True
        if method_lo.startswith(stem_lo) and method_lo.startswith(sib_lo) and sib_lo.startswith(stem_lo):
            if len(sib_lo) > len(stem_lo):
                next_ch = method[len(sib_lo) : len(sib_lo) + 1]
                if not next_ch or next_ch.isupper():
                    return True
        if stem_lo.startswith(method_lo) and stem_lo.startswith(sib_lo) and sib_lo.startswith(method_lo):
            if len(sib_lo) < len(stem_lo):
                next_ch = sib_exp[len(method_lo) : len(method_lo) + 1]
                if not next_ch or next_ch.isupper():
                    return True
    return False


def _vtable_slot_compatible(
    slot_stem: str,
    fn_names: Sequence[str],
    vt_class: str,
    sibling_stems: Sequence[str] = (),
) -> Tuple[bool, str]:
    """Check whether a vtable slot constant stem is semantically compatible with target symdb function(s)."""
    if not fn_names:
        return True, "unnamed"

    stem_exp = _expand_vtbl_abbrevs(slot_stem)
    stem_lo = stem_exp.lower()
    sibling_stems_exp = [_expand_vtbl_abbrevs(s) for s in sibling_stems if s]
    is_dtor_const = any(tok in stem_lo for tok in ("dtor", "destructor", "destroy", "deletethis"))

    saw_same_family = False
    for raw_name in fn_names:
        name = raw_name[2:] if raw_name.startswith("j_") else raw_name
        if not name or _VTBL_STUB_NAME_RE.match(name):
            return True, "stub"

        name_lo = name.lower()
        if is_dtor_const and (
            "deleting destructor" in name_lo
            or "~" in name
            or "::destroy" in name_lo
            or "::_destroy" in name_lo
            or "::_delete_this" in name_lo
        ):
            return True, "dtor"

        parts = _split_cpp_scope(name)
        if not parts:
            continue
        method = _strip_overload_and_templates(parts[-1])
        method_lo = method.lower()
        scope_parts = parts[:-1]

        # Exact method match (case-insensitive, with or without leading underscore for STL _Destroy/_Delete_this)
        if method_lo == stem_lo or method_lo.lstrip("_") == stem_lo:
            return True, "exact"

        # Prefix match on CamelCase word boundary (e.g. ReadBuffer -> Read, Find -> FindVariant, GetChosen -> GetChosenTargetIndices),
        # rejected if another sibling constant in the same vtable is an exact or strictly closer match
        # (catches swapped adjacent slots like kRequestAction <-> kRequestActionWithParams).
        if len(method_lo) >= 4 and stem_lo.startswith(method_lo):
            next_ch = stem_exp[len(method_lo) : len(method_lo) + 1]
            if (not next_ch or next_ch.isupper()) and not _has_better_sibling_match(
                stem_lo, method, method_lo, sibling_stems_exp
            ):
                return True, "prefix"
        if len(stem_lo) >= 4 and method_lo.startswith(stem_lo):
            next_ch = method[len(stem_lo) : len(stem_lo) + 1]
            if (not next_ch or next_ch.isupper()) and not _has_better_sibling_match(
                stem_lo, method, method_lo, sibling_stems_exp
            ):
                return True, "prefix"

        # TypedVariantMap SetInt32 / SetUInt32 -> SetVariant overload family
        if method_lo == "setvariant" and stem_lo.startswith("set") and len(stem_lo) > 3:
            return True, "variant_overload"

        # Const-overload ICF folding: Edit<Noun> folded onto Get<Noun> (never Get vs Set!)
        if stem_lo.startswith("edit") and method_lo.startswith("get") and stem_lo[4:] == method_lo[3:]:
            return True, "const_overload_icf"

        if _same_vtable_class_family(vt_class, scope_parts):
            saw_same_family = True

    if not saw_same_family:
        return True, "icf_cross_class"
    return False, "mismatch"


def check_vtable_contracts(
    symdb: SymDb,
    host_abi_header: Optional[pathlib.Path] = None,
    offsets_header: Optional[pathlib.Path] = None,
    abi_header: Optional[pathlib.Path] = None,
    vtbl_rvas_by_name: Optional[Dict[str, int]] = None,
) -> Tuple[List[str], List[str], Dict[str, int]]:
    """Validate vtable slot counts, bounds, and semantic slot targets against symdb vtables."""
    errors: List[str] = []
    notes: List[str] = []
    stats = {"vtables_checked": 0, "vtables_skipped": 0, "slots_checked": 0, "violations": 0}
    rva_map = vtbl_rvas_by_name or {}

    # Collect (group_label, rva_const, candidate_classes, fallback_stem, slot_count, [(const_name, slot_idx, stem)])
    groups: List[
        Tuple[str, Optional[str], Tuple[str, ...], Optional[str], Optional[int], List[Tuple[str, int, str]]]
    ] = []

    if host_abi_header is not None:
        host_vtbls = parse_host_abi_vtables(host_abi_header)
        for ns_name, (slot_count, slot_entries) in host_vtbls.items():
            rva_const, cand_classes = _HOST_VTBL_MAP.get(ns_name, (None, ()))
            fallback_stem = ns_name[: -len("_vtbl")] if ns_name.endswith("_vtbl") else ns_name
            items = [
                (cname, idx, cname[1:] if cname.startswith("k") else cname)
                for cname, idx in slot_entries
            ]
            groups.append((f"{host_abi_header.name}::{ns_name}", rva_const, cand_classes, fallback_stem, slot_count, items))

    abi_vals: Dict[str, int] = {}
    if abi_header is not None:
        abi_vals, abi_own, _ = parse_header_constexpr_ints(abi_header)
        abi_groups: Dict[str, List[Tuple[str, int, str]]] = {}
        if "plot::kVtGetCityAttrs" in abi_own:
            raw_vt_off = abi_own["plot::kVtGetCityAttrs"]
            if raw_vt_off < 0 or raw_vt_off % 8 != 0:
                stats["slots_checked"] += 1
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {abi_header.name}::plot::kVtGetCityAttrs = {raw_vt_off} "
                    f"(0x{raw_vt_off:x}) is not 8-byte aligned"
                )
            else:
                abi_groups.setdefault("kPlotVtbl", []).append(
                    ("plot::kVtGetCityAttrs", raw_vt_off // 8, "GetCityAttrs")
                )
        if "congress::kVtblGetChosenSlot" in abi_own:
            abi_groups.setdefault("kResTargetVtbl", []).append(
                ("congress::kVtblGetChosenSlot", abi_own["congress::kVtblGetChosenSlot"], "GetChosen")
            )
        for cname, val in abi_own.items():
            if "::" in cname:
                continue
            for prefix in _OFFSET_VTBL_PREFIX_MAP:
                if cname.startswith(prefix) and cname.endswith("Slot"):
                    stem = cname[len(prefix) : -len("Slot")]
                    abi_groups.setdefault(prefix, []).append((cname, val, stem))
                    break
        for prefix, items in abi_groups.items():
            rva_const, cand_classes = _OFFSET_VTBL_PREFIX_MAP[prefix]
            groups.append((f"{abi_header.name}::{prefix}", rva_const, cand_classes, None, None, items))

    if offsets_header is not None:
        _, off_own, _ = parse_header_constexpr_ints(offsets_header, extra_vals=abi_vals)
        off_groups: Dict[str, List[Tuple[str, int, str]]] = {}
        for cname, val in off_own.items():
            if "::" in cname:
                continue
            for prefix in _OFFSET_VTBL_PREFIX_MAP:
                if cname.startswith(prefix) and cname.endswith("Slot"):
                    stem = cname[len(prefix) : -len("Slot")]
                    off_groups.setdefault(prefix, []).append((cname, val, stem))
                    break
        for prefix, items in off_groups.items():
            rva_const, cand_classes = _OFFSET_VTBL_PREFIX_MAP[prefix]
            groups.append((f"{offsets_header.name}::{prefix}", rva_const, cand_classes, None, None, items))

    for group_label, rva_const, cand_classes, fallback_stem, slot_count, items in groups:
        vt = _resolve_vtable_in_symdb(symdb, rva_const, cand_classes, rva_map, fallback_stem=fallback_stem)
        if vt is None or not vt.slots:
            stats["vtables_skipped"] += 1
            reason = "not present in symdb" if vt is None else "has 0 slots in symdb"
            notes.append(f"[VtableContracts] skipped {group_label} ({reason})")
            continue

        stats["vtables_checked"] += 1
        slot_rva_by_idx = {idx: srva for idx, srva in vt.slots}
        max_slot_idx = max(slot_rva_by_idx)
        min_slot_idx = min(slot_rva_by_idx)
        upper_bound = max_slot_idx + 1
        is_dense = min_slot_idx == 0 and len(slot_rva_by_idx) == upper_bound

        if slot_count is not None:
            if is_dense and slot_count != upper_bound:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {group_label} kSlotCount={slot_count} mismatches "
                    f"symdb {vt.name} (0x{vt.rva:x}) slot count {upper_bound}"
                )
            elif not is_dense and slot_count < upper_bound:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {group_label} kSlotCount={slot_count} is smaller than "
                    f"sparse symdb {vt.name} (0x{vt.rva:x}) max slot bound {upper_bound}"
                )
            elif not is_dense:
                notes.append(
                    f"[VtableContracts] {group_label} uses sparse symdb vtable {vt.name} "
                    f"({len(slot_rva_by_idx)} populated slots, max index {max_slot_idx})"
                )

        sibling_stems = [stem for _, _, stem in items]
        for cname, slot_idx, stem in items:
            stats["slots_checked"] += 1
            if slot_idx < 0 or slot_idx >= upper_bound:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {group_label}::{cname} = {slot_idx} out of range "
                    f"for symdb {vt.name} (0x{vt.rva:x}, bound={upper_bound}, populated={len(slot_rva_by_idx)})"
                )
                continue
            target_rva = slot_rva_by_idx.get(slot_idx)
            if target_rva is None:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {group_label}::{cname} (slot {slot_idx}) is missing "
                    f"from sparse symdb vtable {vt.name} (0x{vt.rva:x}, populated={len(slot_rva_by_idx)}, bound={upper_bound})"
                )
                continue
            funcs = symdb.functions_at(target_rva)
            fn_names = [f.demangled for f in funcs if f.demangled]
            ok, reason = _vtable_slot_compatible(stem, fn_names, vt.name, sibling_stems=sibling_stems)
            if not ok:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {group_label}::{cname} (slot {slot_idx}) mismatches "
                    f"symdb {vt.name}[{slot_idx}] -> 0x{target_rva:x} ({' | '.join(fn_names)})"
                )
            elif reason in ("stub", "icf_cross_class", "const_overload_icf"):
                notes.append(
                    f"[VtableContracts] {group_label}::{cname} (slot {slot_idx}) tolerated ({reason}: {fn_names[0]})"
                )

    return errors, notes, stats


# ---------------------------------------------------------------------------
# Extension 4: Companion IDA TIL JSON cross-check (--til-types)
# ---------------------------------------------------------------------------

_TIL_PLACEHOLDER_FIELD_RE = re.compile(
    r"^(?:gap|pad|padd|pada|padb|padding|unk|field_|final_padding|[ab]\d?|a[b-f]|bbb|ccc)$",
    re.I,
)

_POD_STRUCT_TIL_MAP: Dict[str, Tuple[str, ...]] = {
    "Guid": ("Types::guid_t", "GUID"),
    "MemoryBuffer": ("Platform::MemoryBuffer",),
    "MemoryStreamHeader": ("Serialization::MemoryIStream", "Serialization::MemoryOStream"),
    "TempHeap": ("Platform::TempHeap",),
    "PlotCoord": ("GameCore::PlotCoord",),
    "ComponentID": ("GameCore::Player::ComponentID",),
}

_ENUM_TIL_MAP: Dict[str, str] = {
    "ActionTypes": "ActionTypes",
    "SlotStatus": "SlotStatus",
    "DirectionTypes": "DirectionTypes",
    "FlowDirectionTypes": "FlowDirectionTypes",
    "TurnPhaseTypes": "TurnPhaseTypes",
    "VariantValueType": "Data::VariantValueType",
    "EndTurnBlockingTypes": "EndTurnBlockingTypes",
    "DealProposalAction": "DealProposalAction",
    "DealValidationResult": "DealValidationResult",
    "DealDirection": "DealDirection",
    "CityDestroyDirective": "CityDestroyDirectives",
    "EspionageResultType": "EspionageResultTypes",
    "YieldType": "YieldTypes",
    "MilitaryFormationType": "MilitaryFormationTypes",
    "PlayerOpReqMode": "QueueInsertMode",
    "BuildQueueInsertMode": "InsertMode",
}

_ENUM_SYNONYMS: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("CityDestroyDirective", "Refuse"): ("REJECT",),
    ("EspionageResultType", "FailEscape"): ("FAIL_MUST_ESCAPE",),
    ("EspionageResultType", "SuccessDetected"): ("SUCCESS_MUST_ESCAPE",),
    ("MilitaryFormationType", "Standard"): ("STANDARD_FORMATION", "STANDARD_MILITARY_FORMATION"),
    ("MilitaryFormationType", "CorpsOrFleet"): ("CORPS_FORMATION", "CORPS_MILITARY_FORMATION"),
    ("MilitaryFormationType", "ArmyOrArmada"): ("ARMY_FORMATION", "ARMY_MILITARY_FORMATION"),
}

_UNIT_SUBOBJECT_PREFIXES = (
    "kOffUnitArchState",
    "kOffUnitExp",
    "kOffUnitGp",
    "kOffUnitEspOp",
    "kOffUnitEspEscape",
    "kOffUnitEspStolen",
    "kOffUnitEspSiphoned",
    "kOffUnitEspCounter",
    "kOffUnitEspIsEscaping",
    "kOffUnitDefPurchase",
    "kOffUnitDefFlags",
)

_UNIT_FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "defptr": ("unitcombatinfo", "def"),
    "x": ("location", "x"),
    "y": ("location", "y"),
    "militaryform": ("militaryformation", "formation"),
    "movesfixed": ("movesremaining", "moves"),
    "airslotmod": ("airslotmodifier", "airslot"),
    "attackaftermove": ("attackaftermoving", "attackaftermove"),
    "hashiddenvis": ("hashiddenvisibility", "hiddenvisibility"),
    "hiddenvisforfeit": ("hiddenvisibilityforfeited", "hiddenvisibility"),
    "extramoves": ("movementmodifiers", "extramoves"),
    "attackrange": ("attackrangemodifiers", "attackrange"),
    "archcomp": ("archaeology",),
    "espautovar": ("espionage",),
    "religionautovar": ("religion",),
    "propertiesmap": ("properties",),
    "activitytype": ("activity",),
    "type": ("typeindex", "type"),
    "heroclasstype": ("hero",),
}


def load_til_types(path: pathlib.Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or ("structs" not in data and "enums" not in data):
        raise ValueError(f"invalid TIL types JSON schema in {path} (expected 'structs'/'enums')")
    return data


def _is_til_placeholder_field(name: str) -> bool:
    if not name:
        return True
    if _TIL_PLACEHOLDER_FIELD_RE.match(name):
        return True
    if name.startswith(("gap", "pad", "unk_", "field_")):
        return True
    if re.search(r"111$", name):
        return True
    return False


def _is_til_struct_partial(st: Dict[str, Any]) -> bool:
    """Detect forward-declared or mostly-unmapped partial IDA TIL structs."""
    size = int(st.get("size", 0) or 0)
    fields = st.get("fields", [])
    if size <= 0 or not isinstance(fields, list) or not fields:
        return True
    pad_bytes = 0
    real_fields = 0
    for fld in fields:
        if not isinstance(fld, dict):
            continue
        fname = str(fld.get("name", ""))
        fsize = int(fld.get("size", 0) or 0)
        if _is_til_placeholder_field(fname):
            pad_bytes += fsize
        else:
            real_fields += 1
    if real_fields == 0:
        return True
    if pad_bytes > size * 0.60 and real_fields < 15:
        return True
    return False


def _strip_hungarian_prefix(name: str) -> str:
    s = name
    if s.startswith("m_"):
        s = s[2:]
    m = re.match(r"^(?:p|n|ui|dw|i|b|e|k|x|ab|ai|sz|h)([A-Z].*)$", s)
    if m:
        s = m.group(1)
    return s



def _camel_to_upper_snake(name: str) -> str:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return s.upper()


def _match_til_enum_key(
    header_enum: str,
    enumerator: str,
    hash_str: Optional[str],
    til_vals: Dict[str, int],
) -> Optional[str]:
    if hash_str and hash_str in til_vals:
        return hash_str

    upper = _camel_to_upper_snake(enumerator)
    if upper in til_vals:
        return upper

    for syn in _ENUM_SYNONYMS.get((header_enum, enumerator), ()):
        if syn in til_vals:
            return syn

    # Handle None -> NO_* and Count -> NUM_*_TYPES
    if enumerator == "None":
        no_matches = sorted((k for k in til_vals if k.startswith("NO_")), key=lambda k: (len(k), k))
        if no_matches:
            return no_matches[0]
    if enumerator == "Count":
        cnt_matches = sorted(
            (k for k in til_vals if k.startswith("NUM_") and k.endswith("_TYPES")),
            key=lambda k: (len(k), k),
        )
        if cnt_matches:
            return cnt_matches[0]

    # Prefix-stripped match (e.g. DIRECTION_NORTHEAST, SS_OPEN, DOMAIN_SEA, ENDTURN_BLOCKING_UNITS).
    # Prefer the shortest matching key so VARIANT_TYPE_TYPED_VARIANT_MAP never shadows VARIANT_TYPE_VARIANT_MAP.
    suffix_matches = [
        k
        for k in til_vals
        if not (k.endswith("_MASK") and not upper.endswith("_MASK"))
        and k.endswith("_" + upper)
    ]
    if suffix_matches:
        suffix_matches.sort(key=lambda k: (len(k), k))
        return suffix_matches[0]
    return None


def _pod_field_name_compatible(header_field: str, til_field: str) -> bool:
    if _is_til_placeholder_field(til_field):
        return True
    h_lo = header_field.lower()
    t_lo = _strip_hungarian_prefix(til_field).lower()
    if h_lo == t_lo or h_lo in t_lo or t_lo in h_lo:
        return True
    # Common POD field aliases (ComponentID::playerId <-> PlayerType, ComponentID::id <-> UnitID)
    if h_lo == "playerid" and "player" in t_lo:
        return True
    if h_lo == "id" and t_lo.endswith("id"):
        return True
    if h_lo == "vtable" and ("vtable" in t_lo or "vfptr" in t_lo or "field_0" in til_field.lower()):
        return True
    return False


def _unit_offset_name_compatible(const_name: str, comment: str, til_field_name: str) -> bool:
    if _is_til_placeholder_field(til_field_name):
        return True
    stem = const_name
    for prefix in ("kOffUnit", "unit::k", "k"):
        if stem.startswith(prefix):
            stem = stem[len(prefix) :]
            break
    stem_lo = stem.lower()
    t_clean = _strip_hungarian_prefix(til_field_name).lower()
    t_raw = til_field_name.lower()

    if stem_lo == t_clean or stem_lo in t_clean or t_clean in stem_lo:
        return True
    for alias in _UNIT_FIELD_ALIASES.get(stem_lo, ()):
        if alias in t_clean or alias in t_raw:
            return True
    # Also check explicit member name in comment (e.g. `m_iDamage`, `m_eDomain`)
    for cm in re.finditer(r"\b(m_[A-Za-z0-9_]+)\b", comment):
        if _strip_hungarian_prefix(cm.group(1)).lower() == t_clean or cm.group(1).lower() == t_raw:
            return True
    # Token overlap fallback for multi-word names (e.g. `AttacksRemaining` vs `AttacksRemaining`)
    stem_tokens = [t for t in _split_camel_tokens(stem) if len(t) >= 3 and t not in ("is", "has", "num", "off", "unit")]
    til_tokens = set(_split_camel_tokens(_strip_hungarian_prefix(til_field_name)))
    if stem_tokens and any(tok in til_tokens or tok in t_clean for tok in stem_tokens):
        return True
    return False


def check_til_types(
    til_data: Dict[str, Any],
    host_abi_header: Optional[pathlib.Path] = None,
    abi_header: Optional[pathlib.Path] = None,
    offsets_header: Optional[pathlib.Path] = None,
) -> Tuple[List[str], List[str], Dict[str, int]]:
    """Cross-check header POD structs, offset tables, and enums against an IDA TIL JSON dump."""
    errors: List[str] = []
    notes: List[str] = []
    stats = {
        "structs_checked": 0,
        "offsets_checked": 0,
        "enums_checked": 0,
        "enum_values_checked": 0,
        "violations": 0,
    }

    til_structs: Dict[str, Any] = til_data.get("structs", {}) if isinstance(til_data.get("structs"), dict) else {}
    til_enums: Dict[str, Any] = til_data.get("enums", {}) if isinstance(til_data.get("enums"), dict) else {}

    # Parse constexpr tables once for resolving static_assert & enum expressions.
    shared_vals: Dict[str, int] = {}
    header_vals: Dict[pathlib.Path, Tuple[Dict[str, int], Dict[str, int], Dict[str, str]]] = {}
    for hdr in (abi_header, host_abi_header, offsets_header):
        if hdr is not None:
            all_v, own_v, comm = parse_header_constexpr_ints(hdr, extra_vals=shared_vals)
            shared_vals.update(all_v)
            header_vals[hdr] = (all_v, own_v, comm)

    # 1. POD struct sizes, alignments, and member offsets
    for hdr in (host_abi_header, abi_header):
        if hdr is None:
            continue
        all_v = header_vals[hdr][0]
        pod_asserts = _parse_header_pod_asserts(hdr, all_v)
        for sname, info in pod_asserts.items():
            candidates = _POD_STRUCT_TIL_MAP.get(sname, (sname,))
            til_name: Optional[str] = None
            til_st: Optional[Dict[str, Any]] = None
            for cand in candidates:
                st = til_structs.get(cand)
                if isinstance(st, dict):
                    til_name = cand
                    til_st = st
                    break
            if til_st is None or til_name is None:
                notes.append(f"[TilTypes] skipped POD struct {hdr.name}::{sname} (not in TIL)")
                continue
            if _is_til_struct_partial(til_st):
                notes.append(f"[TilTypes] skipped partial/forward-declared TIL struct {til_name} for {sname}")
                continue

            stats["structs_checked"] += 1
            til_size = int(til_st.get("size", 0))
            til_align = int(til_st.get("align", 0) or 0)
            if info["size"] is not None and info["size"] != til_size:
                stats["violations"] += 1
                errors.append(
                    f"[TilTypes] {hdr.name} sizeof({sname}) == {info['size']} (0x{info['size']:x}) "
                    f"mismatches TIL {til_name} size {til_size} (0x{til_size:x})"
                )
            if info["align"] is not None and til_align > 0 and info["align"] != til_align:
                stats["violations"] += 1
                errors.append(
                    f"[TilTypes] {hdr.name} alignof({sname}) == {info['align']} "
                    f"mismatches TIL {til_name} align {til_align}"
                )

            fields_by_off = {
                int(f["offset"]): f
                for f in til_st.get("fields", [])
                if isinstance(f, dict) and "offset" in f
            }
            for fname, foff in info["offsets"].items():
                if fname.lower().startswith("pad"):
                    continue
                stats["offsets_checked"] += 1
                tfld = fields_by_off.get(foff)
                if tfld is None:
                    stats["violations"] += 1
                    errors.append(
                        f"[TilTypes] {hdr.name} offsetof({sname}, {fname}) == 0x{foff:x} "
                        f"has no matching field offset in TIL {til_name}"
                    )
                else:
                    tname = str(tfld.get("name", ""))
                    if not _pod_field_name_compatible(fname, tname):
                        stats["violations"] += 1
                        errors.append(
                            f"[TilTypes] {hdr.name} {sname}::{fname} (+0x{foff:x}) "
                            f"mismatches TIL {til_name}::{tname} (+0x{foff:x})"
                        )

    # 2. Offset tables: kOffGlobalParam* -> GlobalParameters, kOffUnit* / unit::* -> GameCore::Unit::Instance
    gp_st = til_structs.get("GlobalParameters")
    gp_ok = isinstance(gp_st, dict) and not _is_til_struct_partial(gp_st)
    unit_st = til_structs.get("GameCore::Unit::Instance")
    unit_ok = isinstance(unit_st, dict) and not _is_til_struct_partial(unit_st)

    if offsets_header is not None:
        _, off_own, off_comm = header_vals[offsets_header]
        if gp_ok and isinstance(gp_st, dict):
            gp_size = int(gp_st.get("size", 0))
            gp_by_off = {
                int(f["offset"]): f
                for f in gp_st.get("fields", [])
                if isinstance(f, dict) and "offset" in f
            }
            for cname, val in off_own.items():
                if "::" in cname or not cname.startswith("kOffGlobalParam"):
                    continue
                stats["offsets_checked"] += 1
                if val < 0 or val >= gp_size:
                    stats["violations"] += 1
                    errors.append(
                        f"[TilTypes] {offsets_header.name} {cname} = 0x{val:x} out of bounds for TIL GlobalParameters (size=0x{gp_size:x})"
                    )
                    continue
                tfld = gp_by_off.get(val)
                if tfld is None:
                    stats["violations"] += 1
                    errors.append(
                        f"[TilTypes] {offsets_header.name} {cname} = 0x{val:x} has no field at +0x{val:x} in TIL GlobalParameters"
                    )
                    continue
                tname = str(tfld.get("name", ""))
                comm = off_comm.get(cname, "")
                # If comment mentions an ALL_CAPS GlobalParameters name, verify exact match.
                caps = re.findall(r"\b([A-Z][A-Z0-9_]{4,})\b", comm)
                if caps and tname not in caps:
                    stats["violations"] += 1
                    errors.append(
                        f"[TilTypes] {offsets_header.name} {cname} = 0x{val:x} ({caps[0]}) "
                        f"mismatches TIL GlobalParameters::{tname}"
                    )

        # Unit::Instance offsets from GameCoreXP2Offsets.h
        if unit_ok and isinstance(unit_st, dict):
            _check_unit_offsets_against_til(
                offsets_header.name,
                [
                    (cname, val, off_comm.get(cname, ""))
                    for cname, val in off_own.items()
                    if "::" not in cname
                    and cname.startswith("kOffUnit")
                    and not cname.startswith(_UNIT_SUBOBJECT_PREFIXES)
                ],
                unit_st,
                errors,
                notes,
                stats,
            )

    if abi_header is not None and unit_ok and isinstance(unit_st, dict):
        _, abi_own, abi_comm = header_vals[abi_header]
        unit_abi_items = [
            (cname, val, abi_comm.get(cname, ""))
            for cname, val in abi_own.items()
            if cname.startswith("unit::k")
        ]
        if unit_abi_items:
            _check_unit_offsets_against_til(abi_header.name, unit_abi_items, unit_st, errors, notes, stats)

    # 3. Enums across headers (+ kDomain* / kMoveToModifier* constant groups in offsets_header)
    for hdr in (host_abi_header, abi_header, offsets_header):
        if hdr is None:
            continue
        all_v = header_vals[hdr][0]
        hdr_enums = _parse_header_enums(hdr, all_v)
        for ename, entries in hdr_enums.items():
            til_ename = _ENUM_TIL_MAP.get(ename)
            if til_ename is None:
                for cand in (ename, f"{ename}s", f"{ename}Types"):
                    if cand in til_enums:
                        til_ename = cand
                        break
            if til_ename is None or til_ename not in til_enums:
                notes.append(f"[TilTypes] skipped enum {hdr.name}::{ename} (not in TIL)")
                continue
            tenum = til_enums[til_ename]
            tvals = tenum.get("values", {}) if isinstance(tenum, dict) else {}
            if not isinstance(tvals, dict) or not tvals:
                notes.append(f"[TilTypes] skipped empty/forward-declared TIL enum {til_ename} for {ename}")
                continue

            stats["enums_checked"] += 1
            for item_name, item_val, hash_str in entries:
                tkey = _match_til_enum_key(ename, item_name, hash_str, tvals)
                if tkey is None:
                    notes.append(f"[TilTypes] skipped {ename}::{item_name} (no matching key in TIL {til_ename})")
                    continue
                stats["enum_values_checked"] += 1
                tval = int(tvals[tkey])
                if (item_val & 0xFFFFFFFF) != (tval & 0xFFFFFFFF):
                    stats["violations"] += 1
                    errors.append(
                        f"[TilTypes] {hdr.name} enum {ename}::{item_name} = {item_val} (0x{item_val & 0xFFFFFFFF:x}) "
                        f"mismatches TIL {til_ename}::{tkey} = {tval} (0x{tval & 0xFFFFFFFF:x})"
                    )

    # Check standalone enum-constant groups in offsets_header (kDomain*, kMoveToModifier*)
    if offsets_header is not None:
        _, off_own, _ = header_vals[offsets_header]
        const_enum_groups = (
            ("kDomain", "DomainTypes"),
            ("kMoveToModifier", "UnitOperationMoveModifiers"),
        )
        for prefix, til_ename in const_enum_groups:
            tenum = til_enums.get(til_ename)
            tvals = tenum.get("values", {}) if isinstance(tenum, dict) else {}
            if not isinstance(tvals, dict) or not tvals:
                continue
            matched_any = False
            for cname, cval in off_own.items():
                if "::" in cname or not cname.startswith(prefix):
                    continue
                stem = cname[len(prefix) :]
                tkey = _match_til_enum_key(til_ename, stem, None, tvals)
                if tkey is None:
                    continue
                if not matched_any:
                    stats["enums_checked"] += 1
                    matched_any = True
                stats["enum_values_checked"] += 1
                tval = int(tvals[tkey])
                if (cval & 0xFFFFFFFF) != (tval & 0xFFFFFFFF):
                    stats["violations"] += 1
                    errors.append(
                        f"[TilTypes] {offsets_header.name} {cname} = {cval} (0x{cval & 0xFFFFFFFF:x}) "
                        f"mismatches TIL {til_ename}::{tkey} = {tval} (0x{tval & 0xFFFFFFFF:x})"
                    )

    return errors, notes, stats


def _check_unit_offsets_against_til(
    header_name: str,
    items: Sequence[Tuple[str, int, str]],
    unit_st: Dict[str, Any],
    errors: List[str],
    notes: List[str],
    stats: Dict[str, int],
) -> None:
    unit_size = int(unit_st.get("size", 0))
    fields = [f for f in unit_st.get("fields", []) if isinstance(f, dict) and "offset" in f]
    by_off = {int(f["offset"]): f for f in fields}
    by_autovar = {
        int(f["offset"]) + 0x10: f
        for f in fields
        if "FAutoVariable" in str(f.get("type_display", ""))
        or str(f.get("name", "")) in ("m_kExperience", "m_kGreatPerson", "m_kMovementModifiers")
    }

    for cname, val, comm in items:
        # Skip sub-object comments if any slipped through prefix filtering
        if re.search(r"\binside\s+(?:Unit::(?:Experience|Espionage|GreatPerson|Archaeology)|Definition::Unit)\b", comm):
            continue
        stats["offsets_checked"] += 1
        if val < 0 or val >= unit_size:
            stats["violations"] += 1
            errors.append(
                f"[TilTypes] {header_name} {cname} = 0x{val:x} out of bounds for TIL GameCore::Unit::Instance (size=0x{unit_size:x})"
            )
            continue

        direct = by_off.get(val)
        autovar = by_autovar.get(val)
        matched_fld = direct or autovar

        # Check PlotCoord.y (+0x14 inside FAutoVariable<PlotCoord> m_kLocation) or interior of char[N] embedded component
        misaligned = False
        if matched_fld is None:
            for fld in fields:
                fo = int(fld["offset"])
                fs = int(fld.get("size", 0) or 0)
                if fo <= val < fo + fs:
                    fname = str(fld.get("name", ""))
                    ftype = str(fld.get("type_display", ""))
                    if _is_til_placeholder_field(fname):
                        matched_fld = fld
                        break
                    # Allow +0x14 inside FAutoVariableBase for 2nd field of embedded 8B PlotCoord (kOffUnitY)
                    if "FAutoVariable" in ftype and val == fo + 0x14 and cname.endswith("Y"):
                        matched_fld = fld
                        break
                    # Allow interior offset inside opaque char[N] blob (e.g. m_formationID, m_kHero)
                    if ftype.startswith("char["):
                        matched_fld = fld
                        break
                    # Otherwise, misaligned inside a typed FAutoVariableBase / scalar field!
                    stats["violations"] += 1
                    errors.append(
                        f"[TilTypes] {header_name} {cname} = 0x{val:x} lands at +0x{val - fo:x} inside "
                        f"TIL GameCore::Unit::Instance::{fname} (+0x{fo:x}, {ftype}) instead of direct or +0x10 FAutoVariable value offset"
                    )
                    misaligned = True
                    break

        if misaligned:
            continue

        if matched_fld is None:
            stats["violations"] += 1
            errors.append(
                f"[TilTypes] {header_name} {cname} = 0x{val:x} does not match any field in TIL GameCore::Unit::Instance"
            )
            continue

        tname = str(matched_fld.get("name", ""))
        if _is_til_placeholder_field(tname):
            notes.append(f"[TilTypes] {header_name} {cname} = 0x{val:x} falls in TIL placeholder {tname}")
            continue
        if not _unit_offset_name_compatible(cname, comm, tname):
            stats["violations"] += 1
            errors.append(
                f"[TilTypes] {header_name} {cname} = 0x{val:x} mismatches TIL GameCore::Unit::Instance::{tname} "
                f"(+0x{int(matched_fld['offset']):x}, {matched_fld.get('type_display', '')})"
            )


