"""Vtable slot contract checks and companion IDA TIL struct/offset/enum validators."""

from __future__ import annotations

import collections
import json
import pathlib
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .cpp_parse import (
    _civ_make_hash,
    _parse_header_enums,
    _parse_header_pod_asserts,
    _split_camel_tokens,
    parse_header_constexpr_ints,
    parse_host_abi_vtables,
    parse_rvas_header,
    parse_vtbl_doc_claims,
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
        ("GameCore::Congress::ResolutionPlayerTarget", "GameCore::Congress::ResolutionTarget"),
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


_AUTO_VTBL_LABEL_RE = re.compile(r"^(?:vftable|off|unk|qword|stru)_[0-9a-fA-F]+$")
_NON_OWNER_SLOT_FN_RE = re.compile(
    r"^(?:_purecall|_guard_check_icall_nop|return_\d+|nullsub_[0-9a-fA-F]+|"
    r"sub_[0-9a-fA-F]+|FUN_[0-9a-fA-F]+|__except_[A-Za-z0-9_]+|__acrt_[A-Za-z0-9_]+|__pxcptinfoptrs)$"
)

_VTBL_CLASS_ABBREV_MAP = (
    ("FAutoVar", "FAutoVariable"),
    ("Bldg", "Building"),
    ("Dist", "District"),
    ("Feat", "Feature"),
    ("Govt", "Government"),
    ("Gov", "Governor"),
    ("GpCls", "GreatPersonClass"),
    ("GpClass", "GreatPersonClass"),
    ("GwObj", "GreatWorkObject"),
    ("Minor", "MinorCivBonus"),
    ("Proj", "Project"),
    ("Relig", "Religion"),
    ("Rel", "Religion"),
    ("UnitOp", "UnitOperation"),
    ("PromoC", "UnitPromotion"),
    ("UnitPromo", "UnitPromotion"),
    ("UnitPromotionClass", "UnitPromotion"),
)

_CONGRESS_RES_VTBL_STRIDE = 0x178
_CONGRESS_RES_VTBL_COUNT = 16


def load_win_features_vtables(path: pathlib.Path) -> Dict[int, List[int]]:
    """Load `/GR-` vtable slot RVA arrays from a Ghidra `win_features.json` export."""
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_vtables = data.get("vtables") if isinstance(data, dict) else None
    if not isinstance(raw_vtables, list):
        raise ValueError(f"invalid win_features JSON schema in {path} (expected 'vtables' list)")
    out: Dict[int, List[int]] = {}
    for item in raw_vtables:
        if not isinstance(item, dict) or "rva" not in item or "slots" not in item:
            continue
        rva_raw = item["rva"]
        rva = int(rva_raw, 16) if isinstance(rva_raw, str) else int(rva_raw)
        slots_raw = item["slots"]
        if isinstance(slots_raw, list):
            out[rva] = [int(s, 16) if isinstance(s, str) else int(s) for s in slots_raw]
    return out


def _extract_slot_fn_owner_class(fn_name: str) -> str:
    s = fn_name.strip()
    if s.startswith("j_"):
        s = s[2:].strip()
    if s.startswith("[thunk]:"):
        s = s[len("[thunk]:") :].strip()
    if not s or _NON_OWNER_SLOT_FN_RE.match(s):
        return ""
    parts = _split_cpp_scope(s)
    if len(parts) < 2:
        return ""
    return "::".join(parts[:-1])


def _normalize_cpp_class_for_match(cls_name: str) -> str:
    s = cls_name.strip()
    if s.startswith("{vtable(") and s.endswith(")}"):
        s = s[len("{vtable(") : -2].strip()
    s = _strip_vftable_suffix(s)
    s = re.sub(r"\b(?:class|struct|enum)\s+", "", s)
    s = re.sub(r"\s+", "", s)
    return s


def _is_base_or_same_class_relation(cls_a: str, cls_b: str) -> bool:
    na = _normalize_cpp_class_for_match(cls_a)
    nb = _normalize_cpp_class_for_match(cls_b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    pa = _split_cpp_scope(na)
    pb = _split_cpp_scope(nb)
    if not pa or not pb:
        return False
    la, lb = re.sub(r"<.*>$", "", pa[-1]), re.sub(r"<.*>$", "", pb[-1])
    ta = na[na.find("<") :] if "<" in na else ""
    tb = nb[nb.find("<") :] if "<" in nb else ""
    if ta == tb:
        for short, long_ in ((la, lb), (lb, la)):
            if long_ in (f"{short}Base", f"I{short}", f"{short}Asynch"):
                return True
    return False


def _class_matches_claim(proven_cls: str, claim_cls: str) -> bool:
    p_norm = _normalize_cpp_class_for_match(proven_cls)
    c_norm = _normalize_cpp_class_for_match(claim_cls)
    if not p_norm or not c_norm:
        return False
    if p_norm == c_norm or p_norm.endswith("::" + c_norm):
        return True
    p_parts = _split_cpp_scope(p_norm)
    c_parts = _split_cpp_scope(c_norm)
    if not p_parts or not c_parts:
        return False
    p_leaf_base = re.sub(r"<.*>$", "", p_parts[-1])
    c_leaf_base = re.sub(r"<.*>$", "", c_parts[-1])
    if p_leaf_base != c_leaf_base:
        return False
    cursor = 0
    for seg in c_parts[:-1]:
        seg_base = re.sub(r"<.*>$", "", seg)
        found = False
        for idx in range(cursor, len(p_parts) - 1):
            if re.sub(r"<.*>$", "", p_parts[idx]) == seg_base:
                cursor = idx + 1
                found = True
                break
        if not found:
            return False
    if "<" in c_parts[-1]:
        if "<" not in p_parts[-1]:
            return False
        p_targs = p_parts[-1][p_parts[-1].find("<") :]
        c_targs = c_parts[-1][c_parts[-1].find("<") :]
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", c_targs):
            if tok in ("class", "struct", "enum", "const"):
                continue
            if not re.search(rf"\b{re.escape(tok)}\b", p_targs):
                return False
    return True


def _expand_kvtbl_stem(const_name: str) -> Tuple[str, bool]:
    stem = const_name[len("kVtbl") :] if const_name.startswith("kVtbl") else const_name
    is_base_anchor = stem.endswith("Base") and len(stem) > 4
    if is_base_anchor:
        stem = stem[: -len("Base")]
    out = re.sub(r"^Res(?!olution)(?=[A-Z0-9_]|$)", "Resolution", stem)
    if out.startswith("Resolution"):
        out = "Resolution" + re.sub(r"^Res(?!ource)(?=[A-Z0-9_]|$)", "Resource", out[len("Resolution") :])
    for short, full in sorted(_VTBL_CLASS_ABBREV_MAP, key=lambda kv: -len(kv[0])):
        if full.startswith(short) and len(full) > len(short):
            tail = re.escape(full[len(short) :])
            out = re.sub(rf"{re.escape(short)}(?!{tail})(?=[A-Z0-9_]|$)", full, out)
        else:
            out = re.sub(rf"{re.escape(short)}(?=[A-Z0-9_]|$)", full, out)
    return out, is_base_anchor


def _kvtbl_const_matches_owner(const_name: str, proven_cls: str) -> bool:
    expanded, is_base_anchor = _expand_kvtbl_stem(const_name)
    p_norm = _normalize_cpp_class_for_match(proven_cls)
    p_nocolon = re.sub(r"[^A-Za-z0-9]", "", p_norm).lower()
    exp_clean = re.sub(r"[^A-Za-z0-9]", "", expanded).lower()
    if not exp_clean:
        return True
    if not is_base_anchor:
        p_parts = _split_cpp_scope(p_norm)
        p_leaf_base = re.sub(r"<.*>$", "", p_parts[-1])
        p_leaf_clean = re.sub(r"[^A-Za-z0-9]", "", p_leaf_base).lower()
        if p_leaf_clean == exp_clean or p_nocolon.endswith(exp_clean):
            return True
        if "<" in p_parts[-1] and exp_clean.startswith(p_leaf_clean):
            rem_tokens = _split_camel_tokens(expanded[len(p_leaf_base) :])
            p_low = p_norm.lower()
            return all(tok in p_low for tok in rem_tokens)
        return False
    tokens = _split_camel_tokens(expanded)
    p_low = p_norm.lower()
    return all(tok in p_low for tok in tokens)


def build_effective_vtables(
    symdb: SymDb,
    win_features_vtables: Optional[Dict[int, List[int]]] = None,
    header_vtbl_rvas: Sequence[int] = (),
) -> Tuple[Dict[int, VtableEntry], Dict[int, int]]:
    """Build start-bounded VtableEntry map and global slot-target vtable frequency table."""
    wf_map = win_features_vtables or {}
    base_vts = dict(symdb.vtables_by_rva)
    raw_slot_freq: Dict[int, int] = collections.Counter()
    for pvt in base_vts.values():
        for _, srva in set(pvt.slots):
            raw_slot_freq[srva] += 1

    split_starts = set()
    for hrva in header_vtbl_rvas:
        if hrva in base_vts or hrva in wf_map:
            continue
        for prva, pvt in base_vts.items():
            if pvt.confidence == "verified" or not pvt.slots:
                continue
            slot_map = dict(pvt.slots)
            n = len(slot_map)
            if not (min(slot_map) == 0 and max(slot_map) == n - 1):
                continue
            if prva < hrva < prva + n * 8 and (hrva - prva) % 8 == 0:
                split_idx = (hrva - prva) // 8
                pre_owners: Dict[str, int] = collections.Counter()
                post_owners: Dict[str, int] = collections.Counter()
                for i in range(1, split_idx):
                    if raw_slot_freq[slot_map[i]] != 1:
                        continue
                    for f in symdb.functions_at(slot_map[i]):
                        c = _extract_slot_fn_owner_class(f.demangled)
                        if c:
                            pre_owners[c] += 1
                for i in range(split_idx + 1, n):
                    if raw_slot_freq[slot_map[i]] != 1:
                        continue
                    for f in symdb.functions_at(slot_map[i]):
                        c = _extract_slot_fn_owner_class(f.demangled)
                        if c:
                            post_owners[c] += 1
                if pre_owners and post_owners:
                    c1, cnt1 = pre_owners.most_common(1)[0]
                    c2, cnt2 = post_owners.most_common(1)[0]
                    if cnt1 >= 2 and cnt2 >= 2 and not _is_base_or_same_class_relation(c1, c2):
                        split_starts.add(hrva)
                break

    # Include legacy-v4 kind=='vtable' entries that lacked slots in vtables_by_rva
    for rva, entries in symdb.by_rva.items():
        if rva not in base_vts:
            for e in entries:
                if e.kind == "vtable":
                    base_vts[rva] = VtableEntry(
                        rva=rva, name=e.demangled, mangled=e.mangled, slots=[], confidence=e.confidence
                    )
                    break

    all_starts = sorted(set(base_vts) | set(wf_map) | split_starts)
    next_start = {all_starts[i]: all_starts[i + 1] for i in range(len(all_starts) - 1)}

    effective: Dict[int, VtableEntry] = {}
    for rva in all_starts:
        max_slots = (next_start[rva] - rva) // 8 if rva in next_start else None
        if rva in base_vts:
            orig = base_vts[rva]
            slots = [(idx, srva) for idx, srva in orig.slots if max_slots is None or idx < max_slots]
            if not slots and rva in wf_map:
                raw_wf = wf_map[rva][:max_slots] if max_slots is not None else wf_map[rva]
                slots = list(enumerate(raw_wf))
            effective[rva] = VtableEntry(
                rva=rva, name=orig.name, mangled=orig.mangled, slots=slots, confidence=orig.confidence
            )
        elif rva in wf_map:
            raw_wf = wf_map[rva][:max_slots] if max_slots is not None else wf_map[rva]
            effective[rva] = VtableEntry(
                rva=rva, name=f"vftable_{rva:X}", mangled="", slots=list(enumerate(raw_wf)), confidence="auto"
            )
        else:
            for prva, pvt in base_vts.items():
                n = len(pvt.slots)
                if prva < rva < prva + n * 8 and (rva - prva) % 8 == 0:
                    split_idx = (rva - prva) // 8
                    end_idx = split_idx + max_slots if max_slots is not None else n
                    sub_slots = [(i - split_idx, pvt.slots[i][1]) for i in range(split_idx, min(n, end_idx))]
                    effective[rva] = VtableEntry(
                        rva=rva, name=f"vftable_{rva:X}", mangled="", slots=sub_slots, confidence="inferred"
                    )
                    break

    slot_freq: Dict[int, int] = collections.Counter()
    for vt in effective.values():
        for _, srva in set(vt.slots):
            slot_freq[srva] += 1
    return effective, slot_freq


def resolve_vtable_owner(
    symdb: SymDb,
    vt: VtableEntry,
    slot_freq: Dict[int, int],
) -> Tuple[Optional[str], str, bool]:
    """Resolve authoritative C++ owning class of a vtable from derived slot overrides."""
    raw_vt_cls = _strip_vftable_suffix(vt.name)
    if raw_vt_cls.startswith("{vtable(") and raw_vt_cls.endswith(")}"):
        raw_vt_cls = raw_vt_cls[len("{vtable(") : -2].strip()
    has_named_label = bool(raw_vt_cls and not _AUTO_VTBL_LABEL_RE.match(raw_vt_cls))

    tier1_non0: Dict[str, int] = collections.Counter()
    tier2_unique_all: Dict[str, int] = collections.Counter()
    tier2_low_freq: Dict[str, int] = collections.Counter()
    slot0_classes = set()

    for idx, srva in vt.slots:
        freq = slot_freq.get(srva, 1)
        for f in symdb.functions_at(srva):
            c = _extract_slot_fn_owner_class(f.demangled)
            if not c:
                continue
            if idx == 0:
                slot0_classes.add(c)
            if freq == 1:
                tier2_unique_all[c] += 1
                if idx > 0:
                    tier1_non0[c] += 1
            if freq <= 4:
                tier2_low_freq[c] += 1

    if tier1_non0:
        top_cls, top_cnt = tier1_non0.most_common(1)[0]
        if top_cnt >= 2:
            if (
                has_named_label
                and _is_base_or_same_class_relation(raw_vt_cls, top_cls)
                and any(_normalize_cpp_class_for_match(c) == _normalize_cpp_class_for_match(raw_vt_cls) for c in slot0_classes)
            ):
                return raw_vt_cls, "slot_overrides", False
            scrambled = bool(
                has_named_label
                and not _is_base_or_same_class_relation(raw_vt_cls, top_cls)
                and top_cnt > tier1_non0.get(raw_vt_cls, 0)
            )
            return top_cls, "slot_overrides", scrambled

    if tier2_unique_all and has_named_label:
        top_cls, _ = tier2_unique_all.most_common(1)[0]
        scrambled = not _is_base_or_same_class_relation(raw_vt_cls, top_cls)
        return top_cls, "slot_family", scrambled

    if tier2_low_freq and has_named_label:
        top_cls, top_cnt = tier2_low_freq.most_common(1)[0]
        if top_cnt >= 2:
            scrambled = not _is_base_or_same_class_relation(raw_vt_cls, top_cls)
            return top_cls, "slot_family", scrambled

    if has_named_label:
        return raw_vt_cls, "symdb_label", False
    return None, "untyped", False


def check_vtbl_rva_owners(
    symdb: SymDb,
    rvas_path: pathlib.Path,
    vtbl_rvas: Sequence[Tuple[str, int]],
    win_features_vtables: Optional[Dict[int, List[int]]] = None,
) -> Tuple[List[str], List[str]]:
    """Verify every `kVtbl*` RVA exists as a vtable and matches its proven derived-override owner."""
    errors: List[str] = []
    notes: List[str] = []
    doc_claims = parse_vtbl_doc_claims(rvas_path)
    eff_vts, slot_freq = build_effective_vtables(
        symdb,
        win_features_vtables=win_features_vtables,
        header_vtbl_rvas=[r for _, r in vtbl_rvas],
    )
    for name, rva in vtbl_rvas:
        vt = eff_vts.get(rva)
        if vt is None:
            entries = symdb.by_rva.get(rva, [])
            if entries:
                kinds = ", ".join(sorted({e.kind for e in entries}))
                errors.append(
                    f"[RvasHeader] {name} = 0x{rva:x} is not a vtable in symdb (found kind={kinds})"
                )
            else:
                errors.append(f"[RvasHeader] {name} = 0x{rva:x} is not found in symdb")
            continue

        proven_cls, prov_kind, is_scrambled = resolve_vtable_owner(symdb, vt, slot_freq)
        if is_scrambled and proven_cls:
            notes.append(
                f"[VtableOwner] symdb 0x{rva:x} has scrambled ??_7 label {vt.name!r}; "
                f"derived slot overrides prove owner {proven_cls!r}"
            )
        if proven_cls is None:
            notes.append(f"[VtableOwner] {name} (0x{rva:x}) tolerated unlabeled vtable {vt.name!r}")
            continue

        if not _kvtbl_const_matches_owner(name, proven_cls):
            errors.append(
                f"[RvasHeader] {name} = 0x{rva:x} constant name mismatches proven vtable owner "
                f"{proven_cls!r} ({prov_kind}, symdb label={vt.name!r})"
            )
            continue

        claim = doc_claims.get(name)
        if claim and not _class_matches_claim(proven_cls, claim):
            errors.append(
                f"[RvasHeader] {name} = 0x{rva:x} doc-comment claims {claim + '::vftable'!r}, "
                f"but proven vtable owner is {proven_cls!r} ({prov_kind}, symdb label={vt.name!r})"
            )
    return errors, notes


def _resolve_vtable_in_symdb(
    symdb: SymDb,
    rva_const_name: Optional[str],
    candidate_classes: Sequence[str],
    vtbl_rvas_by_name: Dict[str, int],
    fallback_stem: Optional[str] = None,
    effective_vtables: Optional[Dict[int, VtableEntry]] = None,
) -> Optional[VtableEntry]:
    vt_by_rva = effective_vtables if effective_vtables is not None else symdb.vtables_by_rva
    if rva_const_name and rva_const_name in vtbl_rvas_by_name:
        vt = vt_by_rva.get(vtbl_rvas_by_name[rva_const_name])
        if vt is not None:
            return vt
    for cls in candidate_classes:
        entries = symdb.vtables_by_name.get(cls)
        if entries:
            cand = entries[0]
            return vt_by_rva.get(cand.rva, cand)
    if fallback_stem:
        norm = fallback_stem.replace("_", "").lower()
        for rname, rrva in vtbl_rvas_by_name.items():
            if rname.startswith("kVtbl") and rname[5:].lower() == norm:
                vt = vt_by_rva.get(rrva)
                if vt is not None:
                    return vt
        for cname, entries in symdb.vtables_by_name.items():
            last_seg = _split_cpp_scope(cname)[-1].lower() if cname else ""
            if last_seg == norm and entries:
                cand = entries[0]
                return vt_by_rva.get(cand.rva, cand)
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


def _is_ordered_token_subseq(short_toks: Sequence[str], long_toks: Sequence[str]) -> bool:
    if len(short_toks) < 2 or len(short_toks) >= len(long_toks):
        return False
    if short_toks[0] != long_toks[0]:
        return False
    it = iter(long_toks)
    return all(t in it for t in short_toks)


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

        # Ordered CamelCase token subsequence (e.g. SetDefault -> SetPlayerChoiceToDefault),
        # requiring >= 2 tokens, matching leading verb token, and no closer sibling constant.
        stem_toks = _split_camel_tokens(stem_exp)
        method_toks = _split_camel_tokens(method)
        if _is_ordered_token_subseq(stem_toks, method_toks):
            sib_toks_list = [_split_camel_tokens(s) for s in sibling_stems_exp]
            better_sib = any(
                sib_t != stem_toks
                and (
                    sib_t == method_toks
                    or (_is_ordered_token_subseq(sib_t, method_toks) and len(sib_t) > len(stem_toks))
                )
                for sib_t in sib_toks_list
            )
            if not better_sib:
                return True, "token_subseq"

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
    win_features_vtables: Optional[Dict[int, List[int]]] = None,
) -> Tuple[List[str], List[str], Dict[str, int]]:
    """Validate vtable slot counts, bounds, and semantic slot targets against symdb vtables."""
    errors: List[str] = []
    notes: List[str] = []
    stats = {"vtables_checked": 0, "vtables_skipped": 0, "slots_checked": 0, "violations": 0}
    rva_map = vtbl_rvas_by_name or {}
    eff_vts, slot_freq = build_effective_vtables(
        symdb,
        win_features_vtables=win_features_vtables,
        header_vtbl_rvas=list(rva_map.values()),
    )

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

    all_off_vals: Dict[str, int] = {}
    off_own: Dict[str, int] = {}
    if offsets_header is not None:
        all_off_vals, off_own, _ = parse_header_constexpr_ints(offsets_header, extra_vals=abi_vals)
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
        vt = _resolve_vtable_in_symdb(
            symdb,
            rva_const,
            cand_classes,
            rva_map,
            fallback_stem=fallback_stem,
            effective_vtables=eff_vts,
        )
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
                if (
                    slot_count < upper_bound
                    and vt.confidence == "auto"
                    and _AUTO_VTBL_LABEL_RE.match(_strip_vftable_suffix(vt.name))
                ):
                    notes.append(
                        f"[VtableContracts] {group_label} kSlotCount={slot_count} tolerated unlabeled "
                        f"auto vtable overrun against symdb {vt.name} (0x{vt.rva:x}) slot count {upper_bound}"
                    )
                else:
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

    # World Congress 16-vtable array, anti-diagonal override & ResolutionTargetType cross-check
    if "kVtblResTargetBase" in rva_map:
        base_rva = rva_map["kVtblResTargetBase"]
        submit_active_rvas = set()
        getposs_active_rvas = set()
        checked_congress_vts = 0
        for vname, vrva in sorted(rva_map.items()):
            if not (vname.startswith("kVtblRes") and vname.endswith("Target") and vname != "kVtblResTargetBase"):
                continue
            stats["slots_checked"] += 1
            if vrva < base_rva or (vrva - base_rva) % _CONGRESS_RES_VTBL_STRIDE != 0:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {vname} = 0x{vrva:x} is not aligned to "
                    f"kVtblResTargetBase (0x{base_rva:x}) + i * 0x{_CONGRESS_RES_VTBL_STRIDE:x}"
                )
                continue
            idx = (vrva - base_rva) // _CONGRESS_RES_VTBL_STRIDE
            if not (0 <= idx < _CONGRESS_RES_VTBL_COUNT):
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {vname} = 0x{vrva:x} yields out-of-range "
                    f"ResolutionTargetType index {idx} (expected 0..{_CONGRESS_RES_VTBL_COUNT - 1})"
                )
                continue
            vt = eff_vts.get(vrva)
            if vt is None or len(vt.slots) != 47:
                continue
            smap = dict(vt.slots)
            if not all(k in smap for k in range(47)):
                continue
            checked_congress_vts += 1
            sub_idx = 21 - idx
            gp_idx = 39 - idx
            sub_target = smap[sub_idx]
            gp_target = smap[gp_idx]
            other_subs = {smap[k] for k in range(6, 22) if k != sub_idx}
            other_gps = {smap[k] for k in range(24, 40) if k != gp_idx}
            if sub_target in other_subs:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {vname} (index {idx}, 0x{vrva:x}) fails SubmitTarget "
                    f"anti-diagonal check: slot[{sub_idx}] (0x{sub_target:x}) is not unique in slots[6..21]"
                )
            else:
                submit_active_rvas.add(sub_target)
            if gp_target in other_gps:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] {vname} (index {idx}, 0x{vrva:x}) fails GetPossibleResolutionTargetsFor "
                    f"anti-diagonal check: slot[{gp_idx}] (0x{gp_target:x}) is not unique in slots[24..39]"
                )
            else:
                getposs_active_rvas.add(gp_target)

        if checked_congress_vts >= 2:
            if len(submit_active_rvas) > 1:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] Resolution*Target vtables disagree on SubmitTarget "
                    f"anti-diagonal override RVAs: {[hex(x) for x in sorted(submit_active_rvas)]}"
                )
            if len(getposs_active_rvas) > 1:
                stats["violations"] += 1
                errors.append(
                    f"[VtableContracts] Resolution*Target vtables disagree on GetPossibleResolutionTargetsFor "
                    f"anti-diagonal override RVAs: {[hex(x) for x in sorted(getposs_active_rvas)]}"
                )

        if offsets_header is not None:
            res_type_items: List[Tuple[str, int]] = []
            for cname, val in off_own.items():
                if "::" not in cname and cname.startswith("kResTargetType") and len(cname) > len("kResTargetType"):
                    res_type_items.append((cname[len("kResTargetType") :], val))
            hdr_enums = _parse_header_enums(offsets_header, all_off_vals)
            for item_name, item_val, _ in hdr_enums.get("ResolutionTargetType", []):
                res_type_items.append((item_name, item_val))
            for item_name, idx in res_type_items:
                if item_name in ("None", "Invalid", "Count") or not (0 <= idx < _CONGRESS_RES_VTBL_COUNT):
                    continue
                target_vrva = base_rva + idx * _CONGRESS_RES_VTBL_STRIDE
                vt = eff_vts.get(target_vrva)
                if vt is None:
                    continue
                proven_cls, prov_kind, _ = resolve_vtable_owner(symdb, vt, slot_freq)
                if proven_cls is None or prov_kind == "untyped":
                    continue
                stats["slots_checked"] += 1
                if not _kvtbl_const_matches_owner(f"kVtblRes{item_name}Target", proven_cls):
                    stats["violations"] += 1
                    errors.append(
                        f"[VtableContracts] {offsets_header.name} ResolutionTargetType::{item_name} = {idx} "
                        f"(0x{target_vrva:x}) mismatches proven vtable owner {proven_cls!r}"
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

# Verified Win64 x64 alignment overrides where IDA TIL metadata disagrees with
# actual 1.0.12.74 machine code (e.g. ComponentID is 8-byte aligned in MSVC x64:
# CityPlots 0x04BE50, ObjectPairing::Add 0x0B0890, GameModifierAnalysis 0x48C8B0).
_POD_STRUCT_TIL_ALIGN_OVERRIDES: Dict[str, int] = {
    "ComponentID": 8,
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
    "CityTransferType": "CityTransferTypes",
    "DiplomaticVisibilityType": "DiplomaticVisibilityTypes",
}

_ENUM_SYNONYMS: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("CityDestroyDirective", "Refuse"): ("REJECT",),
    ("EspionageResultType", "FailEscape"): ("FAIL_MUST_ESCAPE",),
    ("EspionageResultType", "SuccessDetected"): ("SUCCESS_MUST_ESCAPE",),
    ("MilitaryFormationType", "Standard"): ("STANDARD_FORMATION", "STANDARD_MILITARY_FORMATION"),
    ("MilitaryFormationType", "CorpsOrFleet"): ("CORPS_FORMATION", "CORPS_MILITARY_FORMATION"),
    ("MilitaryFormationType", "ArmyOrArmada"): ("ARMY_FORMATION", "ARMY_MILITARY_FORMATION"),
    ("BuildQueueInsertMode", "Default"): ("APPEND",),
    ("ArtifactType", "GoodyHut"): ("GOODY_HUT_TRIGGERED",),
    ("ArtifactType", "BarbarianCamp"): ("BARBARIAN_CAMP_DESTROYED",),
    ("ArtifactType", "HeroicRelic"): ("HERO_DIED",),
    ("QuestState", "None"): ("INACTIVE",),
}

_DWARF_ENUM_MAP: Dict[str, str] = {
    "ActionTypes": "GameCore::ActionTypes",
    "SlotStatus": "GameCore::SlotStatus",
    "DirectionTypes": "GameCore::DirectionTypes",
    "FlowDirectionTypes": "GameCore::FlowDirectionTypes",
    "TurnPhaseTypes": "GameCore::TurnPhaseTypes",
    "VariantValueType": "Data::VariantValueType",
    "EndTurnBlockingTypes": "GameCore::EndTurnBlockingTypes",
    "DealProposalAction": "GameCore::Diplomacy::Deal::ProposalAction",
    "DealValidationResult": "GameCore::Diplomacy::Deal::ValidationResult",
    "DealDirection": "GameCore::AI::DealDirection",
    "BuildQueueInsertMode": "GameCore::City::Operations::Request::InsertMode",
    "PlayerOpReqMode": "GameCore::Player::Operations::Request::InsertMode",
    "CityDestroyDirective": "GameCore::City::Commands::XP1::Destroy::DirectiveTypes",
    "EspionageResultType": "GameCore::Rules::EspionageResultTypes",
    "ArtifactType": "GameCore::Game::ArtifactType",
    "QuestState": "GameCore::Quests::QuestStates",
    "YieldType": "GameCore::YieldTypes",
    "MilitaryFormationType": "GameCore::MilitaryFormationTypes",
    "RequirementResult": "GameEffects::RequirementState",
    "CityTransferType": "GameCore::CityTransferTypes",
    "DiplomaticVisibilityType": "GameCore::DiplomaticVisibilityTypes",
    "ResourceAmountSource": "GameCore::ResourceOwnershipTypes",
}

_DWARF_POD_PREFIX_STRUCT_MAP: Dict[str, str] = {
    "UnitInitializationParameters": "GameCore::Unit::InitializationParameters",
}

# Pure-POD DWARF structs whose proven Win64 sizeof matches linux_size.
_DWARF_POD_EXACT_SIZE_STRUCTS = frozenset({
    "UnitInitializationParameters",
})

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

    if enumerator in til_vals:
        return enumerator

    dvt_candidates = [f"dvt_{enumerator}"]
    if enumerator:
        dvt_candidates.append(f"dvt_{enumerator[0].lower() + enumerator[1:]}")
    for dvt_key in dvt_candidates:
        if dvt_key in til_vals:
            return dvt_key

    upper = _camel_to_upper_snake(enumerator)
    if upper in til_vals:
        return upper

    for syn in _ENUM_SYNONYMS.get((header_enum, enumerator), ()):
        if syn in til_vals:
            return syn

    # Handle Invalid -> NO_*, None -> *_NONE (preferred) then NO_*, Count -> NUM_* (prefer *_TYPES)
    if enumerator == "Invalid":
        no_matches = sorted((k for k in til_vals if k.startswith("NO_")), key=lambda k: (len(k), k))
        if no_matches:
            return no_matches[0]
    if enumerator == "None":
        none_suffix = sorted((k for k in til_vals if k.endswith("_NONE")), key=lambda k: (len(k), k))
        if none_suffix:
            return none_suffix[0]
        no_matches = sorted((k for k in til_vals if k.startswith("NO_")), key=lambda k: (len(k), k))
        if no_matches:
            return no_matches[0]
    if enumerator == "Count":
        cnt_matches = sorted(
            (k for k in til_vals if k.startswith("NUM_")),
            key=lambda k: (0 if k.endswith("_TYPES") else 1, len(k), k),
        )
        if cnt_matches:
            return cnt_matches[0]

    # Prefix-stripped match (e.g. DIRECTION_NORTHEAST, SS_OPEN, DOMAIN_SEA, ENDTURN_BLOCKING_UNITS).
    # Prefer the shortest matching key so VARIANT_TYPE_TYPED_VARIANT_MAP never shadows VARIANT_TYPE_VARIANT_MAP.
    suffix_matches = [
        k
        for k in til_vals
        if not (k.endswith("_MASK") and not upper.endswith("_MASK"))
        and not k.startswith("HASH_")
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
            expected_align = _POD_STRUCT_TIL_ALIGN_OVERRIDES.get(sname, til_align)
            if info["size"] is not None and info["size"] != til_size:
                stats["violations"] += 1
                errors.append(
                    f"[TilTypes] {hdr.name} sizeof({sname}) == {info['size']} (0x{info['size']:x}) "
                    f"mismatches TIL {til_name} size {til_size} (0x{til_size:x})"
                )
            if info["align"] is not None and expected_align > 0 and info["align"] != expected_align:
                stats["violations"] += 1
                errors.append(
                    f"[TilTypes] {hdr.name} alignof({sname}) == {info['align']} "
                    f"mismatches expected {til_name} align {expected_align}"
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


# ---------------------------------------------------------------------------
# Extension 5: MakeHash comment verification, Linux DWARF types & GAME_RULES.md
# ---------------------------------------------------------------------------

def check_header_hash_comments(
    host_abi_header: Optional[pathlib.Path] = None,
    offsets_header: Optional[pathlib.Path] = None,
) -> List[str]:
    """Verify `kHash*` constant values match `MakeHash("...")` or `0xXXXXXXXX` doc-comments."""
    errors: List[str] = []
    for hdr in (host_abi_header, offsets_header):
        if hdr is None:
            continue
        _, own_vals, own_comms = parse_header_constexpr_ints(hdr)
        for cname, val in own_vals.items():
            if "::" in cname or not cname.startswith("kHash"):
                continue
            comm = own_comms.get(cname, "").strip()
            if not comm:
                continue
            mh = re.search(r'MakeHash\(\s*"([^"]*)"\s*\)', comm)
            if mh:
                expected = _civ_make_hash(mh.group(1))
                if (val & 0xFFFFFFFF) != expected:
                    errors.append(
                        f"[HashComments] {hdr.name} {cname} = 0x{val & 0xFFFFFFFF:08x} "
                        f"mismatches comment MakeHash({mh.group(1)!r}) = 0x{expected:08x}"
                    )
                continue
            hm = re.match(r"^0x([0-9a-fA-F]{8})[uU]?\b", comm)
            if hm:
                expected = int(hm.group(1), 16)
                if (val & 0xFFFFFFFF) != expected:
                    errors.append(
                        f"[HashComments] {hdr.name} {cname} = 0x{val & 0xFFFFFFFF:08x} "
                        f"mismatches comment hex literal 0x{expected:08x}"
                    )
    return errors


def load_dwarf_types(path: pathlib.Path) -> Dict[str, Any]:
    """Load Linux DWARF reference types JSON (`enums` and `structs` with `linux_offset`)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or ("structs" not in data and "enums" not in data):
        raise ValueError(f"invalid DWARF types JSON schema in {path} (expected 'structs'/'enums')")
    return data


def check_dwarf_types(
    dwarf_data: Dict[str, Any],
    host_abi_header: Optional[pathlib.Path] = None,
    abi_header: Optional[pathlib.Path] = None,
    offsets_header: Optional[pathlib.Path] = None,
) -> Tuple[List[str], List[str], Dict[str, int]]:
    """Cross-check header enums and pure-POD prefix struct offsets against Linux DWARF JSON.

    Never compares `linux_size` on structs with platform-dependent tail padding or STL containers.
    """
    errors: List[str] = []
    notes: List[str] = []
    stats = {
        "structs_checked": 0,
        "offsets_checked": 0,
        "enums_checked": 0,
        "enum_values_checked": 0,
        "violations": 0,
    }

    dw_structs: Dict[str, Any] = dwarf_data.get("structs", {}) if isinstance(dwarf_data.get("structs"), dict) else {}
    dw_enums: Dict[str, Any] = dwarf_data.get("enums", {}) if isinstance(dwarf_data.get("enums"), dict) else {}

    shared_vals: Dict[str, int] = {}
    header_vals: Dict[pathlib.Path, Tuple[Dict[str, int], Dict[str, int], Dict[str, str]]] = {}
    for hdr in (abi_header, host_abi_header, offsets_header):
        if hdr is not None:
            all_v, own_v, comm = parse_header_constexpr_ints(hdr, extra_vals=shared_vals)
            shared_vals.update(all_v)
            header_vals[hdr] = (all_v, own_v, comm)

    # 1. Enums across headers
    for hdr in (host_abi_header, abi_header, offsets_header):
        if hdr is None:
            continue
        all_v = header_vals[hdr][0]
        hdr_enums = _parse_header_enums(hdr, all_v)
        for ename, entries in hdr_enums.items():
            dw_ename = _DWARF_ENUM_MAP.get(ename)
            if dw_ename is None or dw_ename not in dw_enums:
                notes.append(f"[DwarfTypes] skipped enum {hdr.name}::{ename} (not in DWARF map)")
                continue
            denum = dw_enums[dw_ename]
            dvals = denum.get("values", {}) if isinstance(denum, dict) else {}
            if not isinstance(dvals, dict) or not dvals:
                notes.append(f"[DwarfTypes] skipped empty DWARF enum {dw_ename} for {ename}")
                continue
            stats["enums_checked"] += 1
            for item_name, item_val, hash_str in entries:
                dkey = _match_til_enum_key(ename, item_name, hash_str, dvals)
                if dkey is None:
                    notes.append(f"[DwarfTypes] skipped {ename}::{item_name} (no matching key in DWARF {dw_ename})")
                    continue
                stats["enum_values_checked"] += 1
                dval = int(dvals[dkey])
                if (item_val & 0xFFFFFFFF) != (dval & 0xFFFFFFFF):
                    stats["violations"] += 1
                    errors.append(
                        f"[DwarfTypes] {hdr.name} enum {ename}::{item_name} = {item_val} (0x{item_val & 0xFFFFFFFF:x}) "
                        f"mismatches DWARF {dw_ename}::{dkey} = {dval} (0x{dval & 0xFFFFFFFF:x})"
                    )

    # 2. Pure-POD prefix struct offset allowlist (no linux_size comparison!)
    for hdr in (host_abi_header, abi_header, offsets_header):
        if hdr is None:
            continue
        all_v = header_vals[hdr][0]
        pod_asserts = _parse_header_pod_asserts(hdr, all_v)
        for sname, dw_sname in _DWARF_POD_PREFIX_STRUCT_MAP.items():
            info = pod_asserts.get(sname)
            if not info or not info.get("offsets"):
                continue
            dw_st = dw_structs.get(dw_sname)
            if not isinstance(dw_st, dict):
                notes.append(f"[DwarfTypes] skipped POD prefix struct {sname} ({dw_sname} not in DWARF)")
                continue
            dw_by_off = {
                int(f["linux_offset"]): f
                for f in dw_st.get("fields", [])
                if isinstance(f, dict) and "linux_offset" in f
            }
            stats["structs_checked"] += 1
            if sname in _DWARF_POD_EXACT_SIZE_STRUCTS and info.get("size") is not None:
                dw_size = dw_st.get("linux_size")
                if dw_size is not None and int(info["size"]) != int(dw_size):
                    stats["violations"] += 1
                    errors.append(
                        f"[DwarfTypes] {hdr.name} sizeof({sname}) == {info['size']} (0x{info['size']:x}) "
                        f"mismatches DWARF {dw_sname} size {int(dw_size)} (0x{int(dw_size):x})"
                    )
            for fname, foff in info["offsets"].items():
                if fname.lower().startswith("pad"):
                    continue
                stats["offsets_checked"] += 1
                dfld = dw_by_off.get(foff)
                if dfld is None:
                    stats["violations"] += 1
                    errors.append(
                        f"[DwarfTypes] {hdr.name} offsetof({sname}, {fname}) == 0x{foff:x} "
                        f"has no matching linux_offset in DWARF {dw_sname}"
                    )
                else:
                    dname = str(dfld.get("name", ""))
                    if not _pod_field_name_compatible(fname, dname):
                        stats["violations"] += 1
                        errors.append(
                            f"[DwarfTypes] {hdr.name} {sname}::{fname} (+0x{foff:x}) "
                            f"mismatches DWARF {dw_sname}::{dname} (+0x{foff:x})"
                        )

    # 3. Trade::Route pure-POD prefix (< 0x28, excluding sub-field .id at +0x0C inside m_kTraderUnit)
    if offsets_header is not None:
        tr_st = dw_structs.get("GameCore::Trade::Route")
        if isinstance(tr_st, dict):
            _, off_own, _ = header_vals[offsets_header]
            tr_by_off = {
                int(f["linux_offset"]): f
                for f in tr_st.get("fields", [])
                if isinstance(f, dict) and "linux_offset" in f
            }
            tr_items = [
                (cname, val)
                for cname, val in off_own.items()
                if "::" not in cname
                and cname.startswith("kOffTradeRoute")
                and 0 <= val < 0x28
                and not (val == 0x0C and cname.endswith("UnitId"))
            ]
            if tr_items:
                stats["structs_checked"] += 1
                for cname, val in tr_items:
                    stats["offsets_checked"] += 1
                    dfld = tr_by_off.get(val)
                    if dfld is None:
                        stats["violations"] += 1
                        errors.append(
                            f"[DwarfTypes] {offsets_header.name} {cname} = 0x{val:x} "
                            f"has no matching linux_offset in DWARF GameCore::Trade::Route"
                        )
                        continue
                    dname = str(dfld.get("name", ""))
                    stem = cname[len("kOffTradeRoute") :]
                    if not _pod_field_name_compatible(stem, dname):
                        stem_toks = [t for t in _split_camel_tokens(stem) if len(t) >= 3]
                        d_clean = _strip_hungarian_prefix(dname).lower()
                        if not (stem_toks and any(tok in d_clean for tok in stem_toks)):
                            stats["violations"] += 1
                            errors.append(
                                f"[DwarfTypes] {offsets_header.name} {cname} = 0x{val:x} "
                                f"mismatches DWARF GameCore::Trade::Route::{dname} (+0x{val:x})"
                            )

    return errors, notes, stats


_DOC_LABEL_EXPAND_MAP = (
    ("UnitOp", "Unit::Operations"),
    ("ResolutionGov", "ResolutionGovernmentTarget"),
)


def _doc_label_matches_symdb(doc_label: str, symdb_names: Sequence[str]) -> bool:
    if not symdb_names:
        return False
    exp_label = doc_label
    for short, full in _DOC_LABEL_EXPAND_MAP:
        if short in exp_label and full not in exp_label:
            exp_label = exp_label.replace(short, full)
    doc_parts = _split_cpp_scope(exp_label)
    if not doc_parts:
        return False
    doc_method = _strip_overload_and_templates(doc_parts[-1]).lower()
    for raw_name in symdb_names:
        cand = raw_name[2:] if raw_name.startswith("j_") else raw_name
        sym_parts = _split_cpp_scope(cand)
        if not sym_parts:
            continue
        sym_method = _strip_overload_and_templates(sym_parts[-1]).lower()
        if sym_method == doc_method:
            return True
        if len(doc_method) >= 6 and (sym_method.startswith(doc_method) or doc_method.startswith(sym_method)):
            return True
        # Allow short class alias matching last scope segment (e.g. Unit::Operations::CanStart vs CanStart)
        if len(doc_parts) >= 2 and sym_method == doc_method:
            return True
    return False


def check_game_rules_doc(
    doc_path: pathlib.Path,
    rvas_header: Optional[pathlib.Path] = None,
    offsets_header: Optional[pathlib.Path] = None,
    abi_header: Optional[pathlib.Path] = None,
    host_abi_header: Optional[pathlib.Path] = None,
    symdb: Optional[SymDb] = None,
) -> Tuple[List[str], List[str], Dict[str, int]]:
    """Cross-check GAME_RULES.md detour table rows, inline k* constants, and function RVAs."""
    errors: List[str] = []
    notes: List[str] = []
    stats = {"detours_checked": 0, "refs_checked": 0, "violations": 0}

    func_rvas_set = set()
    const_map: Dict[str, int] = {}
    if rvas_header is not None:
        frvas, vrvas, drvas = parse_rvas_header(rvas_header)
        for n, v in frvas:
            func_rvas_set.add(v)
            const_map[n] = v
        for n, v in vrvas:
            const_map[n] = v
        for n, v in drvas:
            const_map[n] = v
    shared_vals: Dict[str, int] = dict(const_map)
    for hdr in (abi_header, host_abi_header, offsets_header):
        if hdr is not None:
            all_v, own_v, _ = parse_header_constexpr_ints(hdr, extra_vals=shared_vals)
            shared_vals.update(all_v)
            for k, v in own_v.items():
                const_map[k] = v
                if "::" in k:
                    const_map.setdefault(k.split("::")[-1], v)

    text = doc_path.read_text(encoding="utf-8")
    ignored_consts = frozenset({"kChoiceAbort", "kChoiceBack", "kChoiceEndTurn"})

    detour_row_re = re.compile(
        r"^\|\s*[^|]*\|\s*`([A-Za-z0-9_:]+)`\s*\|\s*`(0x[0-9A-Fa-f]{5,6})`\s*\|",
        re.M,
    )
    const_cite_re = re.compile(
        r"`(k[A-Za-z0-9_]+)`\s*(?:[^`\n]{0,20})?\(`(0x[0-9A-Fa-f]+)u?`\)"
    )
    fn_cite_re = re.compile(
        r"`([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)`\s*\(`(0x[0-9A-Fa-f]{5,6})`\)"
    )

    for m in detour_row_re.finditer(text):
        label, hex_rva = m.group(1), m.group(2)
        rva = int(hex_rva, 16)
        stats["detours_checked"] += 1
        if rvas_header is not None and rva not in func_rvas_set:
            stats["violations"] += 1
            errors.append(
                f"[GameRulesDoc] detour table {label} ({hex_rva}) is not in {rvas_header.name}"
            )
        if symdb is not None:
            funcs = symdb.functions_at(rva)
            if not funcs:
                stats["violations"] += 1
                errors.append(
                    f"[GameRulesDoc] detour table {label} ({hex_rva}) is not a function in symdb"
                )
            elif not _doc_label_matches_symdb(label, [f.demangled for f in funcs if f.demangled]):
                stats["violations"] += 1
                errors.append(
                    f"[GameRulesDoc] detour table {label} ({hex_rva}) mismatches symdb "
                    f"{' | '.join(f.demangled for f in funcs[:3])!r}"
                )

    for m in const_cite_re.finditer(text):
        cname, hex_val = m.group(1), m.group(2)
        if cname in ignored_consts:
            continue
        doc_val = int(hex_val, 16)
        stats["refs_checked"] += 1
        if cname not in const_map:
            notes.append(f"[GameRulesDoc] skipped unknown inline constant {cname} ({hex_val})")
            continue
        if (const_map[cname] & 0xFFFFFFFFFFFFFFFF) != doc_val:
            stats["violations"] += 1
            errors.append(
                f"[GameRulesDoc] constant {cname} documented as {hex_val}, "
                f"but header defines 0x{const_map[cname]:x}"
            )

    for m in fn_cite_re.finditer(text):
        label, hex_rva = m.group(1), m.group(2)
        rva = int(hex_rva, 16)
        stats["refs_checked"] += 1
        if rvas_header is not None and rva not in func_rvas_set:
            stats["violations"] += 1
            errors.append(
                f"[GameRulesDoc] function citation {label} ({hex_rva}) is not in {rvas_header.name}"
            )
        if symdb is not None:
            funcs = symdb.functions_at(rva)
            if not funcs:
                stats["violations"] += 1
                errors.append(
                    f"[GameRulesDoc] function citation {label} ({hex_rva}) is not a function in symdb"
                )
            elif not _doc_label_matches_symdb(label, [f.demangled for f in funcs if f.demangled]):
                stats["violations"] += 1
                errors.append(
                    f"[GameRulesDoc] function citation {label} ({hex_rva}) mismatches symdb "
                    f"{' | '.join(f.demangled for f in funcs[:3])!r}"
                )

    return errors, notes, stats


