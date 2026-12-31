#!/usr/bin/env python3
"""SymDB v1.0 legacy converter and overlay merger (SYM009).

Subcommands:
  convert-legacy  Convert a legacy v4 *.symdb.json into canonical civ6-symdb/1.0
  merge           Merge base civ6-symdb/1.0 + one or more overlay JSON files

Zero external dependencies (Python 3 stdlib only, Linux-native).

Exit codes (strict precedence):
  1 - One or more ERROR diagnostics (SYM009 or post-merge SYM001-SYM008)
  2 - Zero ERRORs, one or more promoted WARN diagnostics (--warn-as-error)
  0 - Pass
"""

from __future__ import annotations

import argparse
import copy
import json
import pathlib
import re
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from symdb_check import (  # noqa: E402
    ALL_WARN_RULES,
    CONFIDENCES,
    Diagnostic,
    IDA_MANGLED_POLLUTION_RE,
    canonical_content_sha256,
    compute_exit_code,
    validate_symdb,
)

CONF_RANK: Dict[str, int] = {"auto": 0, "inferred": 1, "verified": 2}
OVERLAY_SCHEMA_RE = re.compile(r"^civ6-symdb-overlay/1\.[0-9]+$")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_int_or_hex(val: Any) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    raise ValueError(f"cannot parse int/hex from {val!r}")


def _clean_ida_mangled(mangled: str) -> Tuple[str, bool]:
    """Strip IDA leading-dot thunk prefix (._Z...) and duplicate suffix (_0, _1, ...)."""
    if not mangled:
        return "", False
    cleaned = mangled
    if cleaned.startswith("._Z"):
        cleaned = cleaned[1:]
    m = IDA_MANGLED_POLLUTION_RE.match(cleaned)
    if m:
        cleaned = m.group(1) or m.group(2)
    return cleaned, (cleaned != mangled)


def _canonical_finalize(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Sort all canonical arrays and compute content_sha256."""
    doc["functions"] = sorted(doc.get("functions", []), key=lambda x: x["rva"])
    doc["vtables"] = sorted(doc.get("vtables", []), key=lambda x: x["rva"])
    for vt in doc["vtables"]:
        vt["slots"] = sorted(vt.get("slots", []), key=lambda s: s["index"])
    doc["globals"] = sorted(doc.get("globals", []), key=lambda x: x["rva"])
    if "types" in doc and isinstance(doc["types"], dict):
        sorted_types: Dict[str, Any] = {}
        for k in sorted(doc["types"]):
            td = doc["types"][k]
            if isinstance(td, dict) and "fields" in td and isinstance(td["fields"], list):
                td["fields"] = sorted(td["fields"], key=lambda f: (f["offset"], f["name"]))
            sorted_types[k] = td
        doc["types"] = sorted_types
    doc.pop("content_sha256", None)
    doc["content_sha256"] = canonical_content_sha256(doc)
    return doc


def _write_canonical_json(path: pathlib.Path, doc: Dict[str, Any], *, pretty: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if pretty:
        text = json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    else:
        text = json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------
# Legacy v4 -> civ6-symdb/1.0 Converter
# ---------------------------------------------------------------------------

def convert_legacy_v4(
    legacy_doc: Dict[str, Any],
    *,
    module_id: str,
    module_name: str,
    game_version: Optional[str] = None,
    sha256: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Convert a legacy version-4 symdb.json into canonical civ6-symdb/1.0."""
    size_of_image = _parse_int_or_hex(legacy_doc["baseSizeOfImage"])
    binary: Dict[str, Any] = {
        "module_id": module_id,
        "module": module_name,
        "arch": "x86_64",
        "abi": "msvc_x64",
        "size_of_image": size_of_image,
    }
    if game_version:
        binary["game_version"] = game_version
    if sha256:
        binary["sha256"] = sha256
    if "pdataCount" in legacy_doc:
        binary["pdata_count"] = int(legacy_doc["pdataCount"])

    strings = list(legacy_doc.get("strings", []))

    funcs_by_rva: Dict[int, Dict[str, Any]] = {}
    vtbls_by_rva: Dict[int, Dict[str, Any]] = {}
    stats = {
        "input_symbols": len(legacy_doc.get("symbols", [])),
        "functions": 0,
        "vtables": 0,
        "ida_mangled_cleaned": 0,
        "duplicate_rvas_merged_as_aliases": 0,
        "suspect_large_vtables_gt256": 0,
    }

    for sym in legacy_doc.get("symbols", []):
        kind = sym.get("kind", "")
        rva = _parse_int_or_hex(sym["rva"])
        name = sym.get("demangled") or f"sub_{rva:X}"
        raw_mangled = sym.get("mangled") or ""
        mangled, was_cleaned = _clean_ida_mangled(raw_mangled)
        if was_cleaned:
            stats["ida_mangled_cleaned"] += 1

        if kind == "function":
            named = not name.startswith("sub_")
            if rva in funcs_by_rva:
                stats["duplicate_rvas_merged_as_aliases"] += 1
                existing = funcs_by_rva[rva]
                aliases = existing.setdefault("aliases", [])
                al: Dict[str, Any] = {"name": name, "source": "legacy_v4"}
                if mangled:
                    al["mangled"] = mangled
                if al not in aliases:
                    aliases.append(al)
                continue

            entry: Dict[str, Any] = {
                "rva": rva,
                "size": int(sym.get("size", 0)),
                "name": name,
                "named": named,
                "source": "legacy_v4",
                "confidence": "inferred" if named else "auto",
            }
            if mangled:
                entry["mangled"] = mangled
            if sym.get("strRefs"):
                entry["str_refs"] = [int(i) for i in sym["strRefs"]]
            funcs_by_rva[rva] = entry

        elif kind == "vtable":
            slots_map: Dict[int, Dict[str, Any]] = {}
            for raw_sl in sym.get("slots", []):
                off = int(raw_sl.get("offset", 0))
                sidx = off // 8
                srva = _parse_int_or_hex(raw_sl["funcRva"])
                slots_map[sidx] = {"index": sidx, "rva": srva}
            slots = [slots_map[k] for k in sorted(slots_map)]
            if len(slots) > 256:
                stats["suspect_large_vtables_gt256"] += 1
            vt: Dict[str, Any] = {
                "rva": rva,
                "name": name,
                "source": "legacy_v4",
                "confidence": "inferred" if mangled else "auto",
                "slots": slots,
            }
            if mangled:
                vt["mangled"] = mangled
            vtbls_by_rva[rva] = vt

    stats["functions"] = len(funcs_by_rva)
    stats["vtables"] = len(vtbls_by_rva)

    out_doc: Dict[str, Any] = {
        "schema": "civ6-symdb/1.0",
        "binary": binary,
        "strings": strings,
        "types": {},
        "functions": list(funcs_by_rva.values()),
        "vtables": list(vtbls_by_rva.values()),
        "globals": [],
    }
    _canonical_finalize(out_doc)
    return out_doc, stats


# ---------------------------------------------------------------------------
# Overlay Merger (SYM009)
# ---------------------------------------------------------------------------

def _resolve_target_rva(
    records_by_rva: Dict[int, Dict[str, Any]],
    patch: Dict[str, Any],
    kind_label: str,
    path: str,
    diags: List[Diagnostic],
    report: Dict[str, Any],
) -> Tuple[Optional[int], bool]:
    """Return (target_rva_or_None, is_new_insert). Emits SYM009 on ambiguity/missing."""
    has_rva = "rva" in patch
    has_match = "match" in patch
    is_optional = bool(patch.get("optional", False))

    if has_rva and has_match:
        diags.append(Diagnostic("SYM009", "ERROR", path, "patch cannot specify both 'rva' and 'match'"))
        return None, False
    if not has_rva and not has_match:
        diags.append(Diagnostic("SYM009", "ERROR", path, "patch must specify either 'rva' or 'match'"))
        return None, False

    if has_rva:
        rva = patch["rva"]
        if not isinstance(rva, int) or isinstance(rva, bool) or rva < 0:
            diags.append(Diagnostic("SYM009", "ERROR", f"{path}.rva", f"invalid rva {rva!r}"))
            return None, False
        return rva, (rva not in records_by_rva)

    sel = patch["match"]
    if not isinstance(sel, dict) or len(sel) != 1:
        diags.append(Diagnostic("SYM009", "ERROR", f"{path}.match", "match selector must have exactly 1 key ('name' or 'mangled')"))
        return None, False

    sel_key, sel_val = next(iter(sel.items()))
    if sel_key not in ("name", "mangled") or not isinstance(sel_val, str) or not sel_val:
        diags.append(Diagnostic("SYM009", "ERROR", f"{path}.match", f"unsupported match selector {sel!r}"))
        return None, False

    hits = [rva for rva, rec in records_by_rva.items() if rec.get(sel_key) == sel_val]
    if len(hits) > 1:
        diags.append(Diagnostic("SYM009", "ERROR", path, f"ambiguous {kind_label} match {sel!r}: matched {len(hits)} RVAs {[hex(h) for h in sorted(hits)[:5]]}"))
        return None, False
    if len(hits) == 0:
        if is_optional:
            report["unresolved_optional"].append({"path": path, "kind": kind_label, "match": sel})
            return None, False
        diags.append(Diagnostic("SYM009", "ERROR", path, f"unresolved {kind_label} match {sel!r} (0 hits; set optional: true to allow)"))
        return None, False

    resolved = hits[0]
    report["resolved_matches"].append({"path": path, "kind": kind_label, "match": sel, "resolved_rva": resolved})
    return resolved, False


def _check_conf_downgrade(
    old_conf: Optional[str],
    new_conf: Optional[str],
    path: str,
    allow_downgrade: bool,
    diags: List[Diagnostic],
) -> bool:
    if old_conf in CONF_RANK and new_conf in CONF_RANK:
        if CONF_RANK[new_conf] < CONF_RANK[old_conf] and not allow_downgrade:
            diags.append(
                Diagnostic(
                    "SYM009",
                    "ERROR",
                    path,
                    f"confidence downgrade from {old_conf!r} to {new_conf!r} rejected (pass --allow-downgrade to force)",
                )
            )
            return False
    return True


def merge_overlays(
    base_doc: Dict[str, Any],
    overlays: Sequence[Tuple[str, Dict[str, Any]]],
    *,
    allow_downgrade: bool = False,
) -> Tuple[Dict[str, Any], List[Diagnostic], Dict[str, Any]]:
    """Apply ordered overlays onto a copy of base_doc. Returns (merged_doc, sym009_diags, report)."""
    doc = copy.deepcopy(base_doc)
    diags: List[Diagnostic] = []
    report: Dict[str, Any] = {
        "overlays_applied": [name for name, _ in overlays],
        "resolved_matches": [],
        "unresolved_optional": [],
        "field_provenance": {},
    }

    funcs_by_rva: Dict[int, Dict[str, Any]] = {f["rva"]: f for f in doc.get("functions", [])}
    vtbls_by_rva: Dict[int, Dict[str, Any]] = {v["rva"]: v for v in doc.get("vtables", [])}
    globs_by_rva: Dict[int, Dict[str, Any]] = {g["rva"]: g for g in doc.get("globals", [])}
    types_map: Dict[str, Dict[str, Any]] = doc.setdefault("types", {})

    def _record_prov(entity_key: str, field: str, source: str, conf: str, ov_name: str) -> None:
        report["field_provenance"].setdefault(entity_key, {})[field] = {
            "source": source,
            "confidence": conf,
            "overlay": ov_name,
        }

    for ov_idx, (ov_name, ov) in enumerate(overlays):
        op = f"overlay[{ov_idx}:{ov_name}]"
        if not isinstance(ov, dict) or not isinstance(ov.get("schema"), str) or not OVERLAY_SCHEMA_RE.match(ov["schema"]):
            diags.append(Diagnostic("SYM009", "ERROR", op, f"invalid overlay schema {ov.get('schema') if isinstance(ov, dict) else None!r}"))
            continue

        # Target binary guard
        target = ov.get("target")
        if isinstance(target, dict):
            b = doc.get("binary", {})
            for tk in ("module_id", "game_version", "sha256"):
                if tk in target and b.get(tk) != target[tk]:
                    diags.append(
                        Diagnostic(
                            "SYM009",
                            "ERROR",
                            f"{op}.target.{tk}",
                            f"overlay targets {tk}={target[tk]!r}, but base binary has {b.get(tk)!r}",
                        )
                    )

        # Partial binary metadata override
        if "binary" in ov and isinstance(ov["binary"], dict):
            for bk, bv in ov["binary"].items():
                doc["binary"][bk] = copy.deepcopy(bv)

        # Optional overlay string pool (interned into doc["strings"] with automatic index remapping)
        str_remap: Optional[List[int]] = None
        if "strings" in ov and isinstance(ov["strings"], list):
            base_strings: List[str] = doc.setdefault("strings", [])
            str_to_idx: Dict[str, int] = {s: i for i, s in enumerate(base_strings)}
            str_remap = []
            for s in ov["strings"]:
                idx = str_to_idx.get(s)
                if idx is None:
                    idx = len(base_strings)
                    base_strings.append(s)
                    str_to_idx[s] = idx
                str_remap.append(idx)

        # --- Types (merge fields by offset, with tombstone delete) ---
        for tkey, tpatch in ov.get("types", {}).items():
            tp = f"{op}.types[{tkey!r}]"
            if not isinstance(tpatch, dict):
                diags.append(Diagnostic("SYM009", "ERROR", tp, "type patch must be an object"))
                continue
            if tpatch.get("delete") is True:
                types_map.pop(tkey, None)
                continue
            if tkey not in types_map:
                # New type insertion
                new_t = {k: copy.deepcopy(v) for k, v in tpatch.items() if k not in ("fields_mode", "delete") and v is not None}
                if "fields" in new_t:
                    new_t["fields"] = [f for f in new_t["fields"] if not f.get("delete")]
                types_map[tkey] = new_t
                continue

            cur = types_map[tkey]
            fields_mode = tpatch.get("fields_mode", "by_offset")
            for k, v in tpatch.items():
                if k in ("fields_mode", "delete"):
                    continue
                if k == "fields":
                    if fields_mode == "replace":
                        cur["fields"] = [copy.deepcopy(f) for f in v if not f.get("delete")]
                    else:
                        by_off: Dict[int, Dict[str, Any]] = {f["offset"]: f for f in cur.get("fields", [])}
                        for fp_item in v:
                            off = fp_item["offset"]
                            if fp_item.get("delete") is True:
                                by_off.pop(off, None)
                            else:
                                by_off[off] = copy.deepcopy(fp_item)
                        cur["fields"] = [by_off[o] for o in sorted(by_off)]
                elif v is None:
                    cur.pop(k, None)
                else:
                    cur[k] = copy.deepcopy(v)

        # --- Functions ---
        for fi, fpatch in enumerate(ov.get("functions", [])):
            fp = f"{op}.functions[{fi}]"
            if not isinstance(fpatch, dict):
                diags.append(Diagnostic("SYM009", "ERROR", fp, "function patch must be an object"))
                continue
            rva, is_new = _resolve_target_rva(funcs_by_rva, fpatch, "function", fp, diags, report)
            if rva is None:
                continue
            if fpatch.get("delete") is True:
                funcs_by_rva.pop(rva, None)
                continue

            patch_conf = fpatch.get("confidence")
            patch_src = fpatch.get("source", "manual")
            if patch_conf is not None and patch_conf not in CONFIDENCES:
                diags.append(Diagnostic("SYM009", "ERROR", f"{fp}.confidence", f"invalid confidence {patch_conf!r}"))
                continue

            ekey = f"fn:0x{rva:X}"
            if is_new:
                new_fn: Dict[str, Any] = {
                    "rva": rva,
                    "size": fpatch.get("size", 0),
                    "name": fpatch.get("name", f"sub_{rva:X}"),
                    "named": fpatch.get("named", not fpatch.get("name", f"sub_{rva:X}").startswith("sub_")),
                    "source": patch_src,
                    "confidence": patch_conf or "verified",
                }
                for k, v in fpatch.items():
                    if k in ("rva", "match", "optional", "delete", "aliases_mode", "resolvers") or k in new_fn:
                        continue
                    if v is not None:
                        if k == "str_refs" and str_remap is not None:
                            new_fn[k] = [str_remap[i] for i in v if 0 <= i < len(str_remap)]
                        else:
                            new_fn[k] = copy.deepcopy(v)
                if "abi" in new_fn and "confidence" not in new_fn["abi"]:
                    new_fn["abi"]["confidence"] = new_fn["confidence"]
                funcs_by_rva[rva] = new_fn
                _record_prov(ekey, "*", new_fn["source"], new_fn["confidence"], ov_name)
                continue

            cur = funcs_by_rva[rva]
            cur_conf = cur.get("confidence", "auto")
            # Do not let an unnamed auto-stub (named=False) clobber an already-named/verified symbol.
            skip_auto_identity = (
                fpatch.get("named") is False
                and cur.get("named") is True
            )
            touches_identity = (not skip_auto_identity) and (("name" in fpatch) or ("mangled" in fpatch))

            if touches_identity:
                _check_conf_downgrade(cur_conf, patch_conf, fp, allow_downgrade, diags)

            # Critical invariant: preserve existing abi's confidence if overlay does NOT touch abi!
            if "abi" in cur and "abi" not in fpatch and "confidence" not in cur["abi"]:
                cur["abi"]["confidence"] = cur_conf

            aliases_mode = fpatch.get("aliases_mode", "union")
            for k, v in fpatch.items():
                if k in ("rva", "match", "optional", "delete", "aliases_mode", "resolvers"):
                    continue
                if skip_auto_identity and k in ("name", "named", "mangled", "source", "confidence"):
                    continue
                if k == "size" and v == 0 and cur.get("size", 0) > 0:
                    continue
                if k == "confidence":
                    # Only update record identity confidence if identity was touched
                    if touches_identity:
                        cur["confidence"] = v
                        _record_prov(ekey, "confidence", patch_src, v, ov_name)
                    continue
                if k == "source":
                    if touches_identity:
                        cur["source"] = v
                    continue
                if k == "str_refs":
                    if v is None:
                        cur.pop("str_refs", None)
                    elif str_remap is not None:
                        cur["str_refs"] = sorted({str_remap[i] for i in v if 0 <= i < len(str_remap)})
                    else:
                        cur["str_refs"] = sorted({int(i) for i in v})
                    _record_prov(ekey, "str_refs", patch_src, patch_conf or cur_conf, ov_name)
                    continue
                if k == "aliases":
                    if v is None:
                        cur.pop("aliases", None)
                    elif aliases_mode == "replace":
                        cur["aliases"] = copy.deepcopy(v)
                    else:
                        existing_al = cur.setdefault("aliases", [])
                        seen = {(a.get("name"), a.get("mangled")) for a in existing_al}
                        for item in v:
                            sig = (item.get("name"), item.get("mangled"))
                            if sig not in seen:
                                existing_al.append(copy.deepcopy(item))
                                seen.add(sig)
                    _record_prov(ekey, "aliases", patch_src, patch_conf or cur_conf, ov_name)
                    continue
                if k == "abi":
                    if v is None:
                        cur.pop("abi", None)
                    else:
                        old_abi_conf = cur.get("abi", {}).get("confidence", cur_conf) if "abi" in cur else None
                        new_abi = copy.deepcopy(v)
                        eff_abi_conf = new_abi.get("confidence") or patch_conf or cur_conf
                        if old_abi_conf is not None:
                            _check_conf_downgrade(old_abi_conf, eff_abi_conf, f"{fp}.abi", allow_downgrade, diags)
                        new_abi["confidence"] = eff_abi_conf
                        cur["abi"] = new_abi
                        _record_prov(ekey, "abi", patch_src, eff_abi_conf, ov_name)
                    continue
                if v is None:
                    cur.pop(k, None)
                else:
                    cur[k] = copy.deepcopy(v)
                    if k == "name" and "named" not in fpatch:
                        cur["named"] = not v.startswith("sub_")
                    _record_prov(ekey, k, patch_src, patch_conf or cur_conf, ov_name)

        # --- Vtables (merge slots by index, with tombstone delete) ---
        for vi, vpatch in enumerate(ov.get("vtables", [])):
            vp = f"{op}.vtables[{vi}]"
            if not isinstance(vpatch, dict):
                diags.append(Diagnostic("SYM009", "ERROR", vp, "vtable patch must be an object"))
                continue
            rva, is_new = _resolve_target_rva(vtbls_by_rva, vpatch, "vtable", vp, diags, report)
            if rva is None:
                continue
            if vpatch.get("delete") is True:
                vtbls_by_rva.pop(rva, None)
                continue

            patch_conf = vpatch.get("confidence")
            patch_src = vpatch.get("source", "manual")
            ekey = f"vtbl:0x{rva:X}"
            if is_new:
                new_vt: Dict[str, Any] = {
                    "rva": rva,
                    "name": vpatch.get("name", f"vftable_{rva:X}"),
                    "source": patch_src,
                    "confidence": patch_conf or "verified",
                    "slots": [copy.deepcopy(s) for s in vpatch.get("slots", []) if not s.get("delete")],
                }
                for k, v in vpatch.items():
                    if k in ("rva", "match", "optional", "delete", "slots_mode", "resolvers") or k in new_vt:
                        continue
                    if v is not None:
                        new_vt[k] = copy.deepcopy(v)
                vtbls_by_rva[rva] = new_vt
                _record_prov(ekey, "*", new_vt["source"], new_vt["confidence"], ov_name)
                continue

            cur = vtbls_by_rva[rva]
            cur_conf = cur.get("confidence", "auto")
            touches_identity = ("name" in vpatch) or ("mangled" in vpatch) or ("owner_type" in vpatch)
            if touches_identity:
                _check_conf_downgrade(cur_conf, patch_conf, vp, allow_downgrade, diags)

            slots_mode = vpatch.get("slots_mode", "by_index")
            for k, v in vpatch.items():
                if k in ("rva", "match", "optional", "delete", "slots_mode", "resolvers"):
                    continue
                if k == "confidence":
                    if touches_identity:
                        cur["confidence"] = v
                    continue
                if k == "source":
                    if touches_identity:
                        cur["source"] = v
                    continue
                if k == "slots":
                    if slots_mode == "replace":
                        cur["slots"] = [copy.deepcopy(s) for s in v if not s.get("delete")]
                    else:
                        by_idx: Dict[int, Dict[str, Any]] = {s["index"]: s for s in cur.get("slots", [])}
                        for sp_item in v:
                            sidx = sp_item["index"]
                            if sp_item.get("delete") is True:
                                by_idx.pop(sidx, None)
                            else:
                                by_idx[sidx] = copy.deepcopy(sp_item)
                        cur["slots"] = [by_idx[i] for i in sorted(by_idx)]
                    _record_prov(ekey, "slots", patch_src, patch_conf or cur_conf, ov_name)
                    continue
                if v is None:
                    cur.pop(k, None)
                else:
                    cur[k] = copy.deepcopy(v)
                    _record_prov(ekey, k, patch_src, patch_conf or cur_conf, ov_name)

        # --- Globals ---
        for gi, gpatch in enumerate(ov.get("globals", [])):
            gp = f"{op}.globals[{gi}]"
            if not isinstance(gpatch, dict):
                diags.append(Diagnostic("SYM009", "ERROR", gp, "global patch must be an object"))
                continue
            rva, is_new = _resolve_target_rva(globs_by_rva, gpatch, "global", gp, diags, report)
            if rva is None:
                continue
            if gpatch.get("delete") is True:
                globs_by_rva.pop(rva, None)
                continue

            patch_conf = gpatch.get("confidence")
            patch_src = gpatch.get("source", "manual")
            ekey = f"glob:0x{rva:X}"
            if is_new:
                new_gl: Dict[str, Any] = {
                    "rva": rva,
                    "name": gpatch.get("name", f"g_{rva:X}"),
                    "kind": gpatch.get("kind", "data"),
                    "source": patch_src,
                    "confidence": patch_conf or "verified",
                }
                for k, v in gpatch.items():
                    if k in ("rva", "match", "optional", "delete", "resolvers") or k in new_gl:
                        continue
                    if v is not None:
                        new_gl[k] = copy.deepcopy(v)
                globs_by_rva[rva] = new_gl
                _record_prov(ekey, "*", new_gl["source"], new_gl["confidence"], ov_name)
                continue

            cur = globs_by_rva[rva]
            cur_conf = cur.get("confidence", "auto")
            _check_conf_downgrade(cur_conf, patch_conf, gp, allow_downgrade, diags)
            for k, v in gpatch.items():
                if k in ("rva", "match", "optional", "delete", "resolvers"):
                    continue
                if v is None:
                    cur.pop(k, None)
                else:
                    cur[k] = copy.deepcopy(v)
                    _record_prov(ekey, k, patch_src, patch_conf or cur_conf, ov_name)

    doc["functions"] = list(funcs_by_rva.values())
    doc["vtables"] = list(vtbls_by_rva.values())
    doc["globals"] = list(globs_by_rva.values())
    _canonical_finalize(doc)
    return doc, diags, report


# ---------------------------------------------------------------------------
# Built-in Synthetic Self-Tests
# ---------------------------------------------------------------------------

def run_self_tests() -> int:
    # 1. Legacy v4 -> v1 conversion (including IDA _0 suffix cleanup)
    legacy = {
        "version": 4,
        "baseSizeOfImage": "0x300000",
        "pdataCount": 2,
        "strings": ["Hello"],
        "symbols": [
            {
                "rva": "0x20000",
                "kind": "function",
                "size": 16,
                "demangled": "sub_140020000",
                "mangled": "",
            },
            {
                "rva": "0x10000",
                "kind": "function",
                "size": 32,
                "demangled": "Example::UI::Test",
                "mangled": "?Test@UI@Example@@UEAAXXZ_0",
                "strRefs": [0],
            },
            {
                "rva": "0x150000",
                "kind": "vtable",
                "demangled": "Example::UI::vftable",
                "mangled": "??_7UI@Example@@6B@",
                "slotCount": 2,
                "slots": [
                    {"offset": 8, "funcRva": "0x20000"},
                    {"offset": 0, "funcRva": "0x10000"},
                ],
            },
        ],
    }
    v1, stats = convert_legacy_v4(legacy, module_id="example", module_name="Example.dll", game_version="1.0.0.0")
    if stats["ida_mangled_cleaned"] != 1:
        print(f"SELF-TEST FAIL [legacy-ida-clean]: {stats}", file=sys.stderr)
        return 1
    diags = validate_symdb(v1)
    if compute_exit_code(diags, {"ALL"}) != 0:
        print(f"SELF-TEST FAIL [legacy-v1-valid]: {diags}", file=sys.stderr)
        return 1

    # Add an inferred ABI to 0x10000 so we can test ABI confidence preservation!
    v1["functions"][0]["abi"] = {
        "cc": "win64",
        "this": True,
        "sret": False,
        "ret": {"kind": "void", "type": "void"},
        "params": [{"role": "this", "kind": "ptr", "type": "ptr<unknown>"}],
    }
    v1["types"]["Example::Obj"] = {
        "kind": "struct",
        "size": 16,
        "fields": [
            {"name": "a", "offset": 0, "type": "i32"},
            {"name": "bad_field", "offset": 4, "type": "i32"},
        ],
    }

    # 2. Overlay merge: match by name, aliases union, ABI confidence preserved, slot delete, field delete, optional missing
    ov1 = {
        "schema": "civ6-symdb-overlay/1.0",
        "target": {"module_id": "example"},
        "types": {
            "Example::Obj": {
                "fields": [
                    {"offset": 4, "delete": True},
                    {"name": "b", "offset": 8, "type": "u32"},
                ]
            }
        },
        "functions": [
            {
                "match": {"name": "Example::UI::Test"},
                "name": "Example::UI::TestRenamed",
                "confidence": "verified",
                "source": "manual",
                "aliases": [{"name": "kUiTest"}],
            },
            {
                "match": {"name": "Does::Not::Exist"},
                "optional": True,
                "name": "Ignored",
            },
        ],
        "vtables": [
            {
                "match": {"mangled": "??_7UI@Example@@6B@"},
                "owner_type": "Example::Obj",
                "slots": [
                    {"index": 1, "delete": True},
                ],
            }
        ],
    }
    merged, m_diags, report = merge_overlays(v1, [("ov1.json", ov1)])
    if m_diags:
        print(f"SELF-TEST FAIL [merge-good]: {m_diags}", file=sys.stderr)
        return 1
    chk = validate_symdb(merged)
    if compute_exit_code(chk, {"ALL"}) != 0:
        print(f"SELF-TEST FAIL [merge-good-validate]: {chk}", file=sys.stderr)
        return 1
    fn0 = merged["functions"][0]
    if fn0["confidence"] != "verified" or fn0["abi"]["confidence"] != "inferred":
        print(f"SELF-TEST FAIL [abi-conf-preserved]: fn={fn0}", file=sys.stderr)
        return 1
    if len(merged["vtables"][0]["slots"]) != 1:
        print(f"SELF-TEST FAIL [slot-delete]: {merged['vtables'][0]['slots']}", file=sys.stderr)
        return 1
    f_names = [f["name"] for f in merged["types"]["Example::Obj"]["fields"]]
    if f_names != ["a", "b"]:
        print(f"SELF-TEST FAIL [field-delete]: {f_names}", file=sys.stderr)
        return 1
    if len(report["unresolved_optional"]) != 1 or len(report["resolved_matches"]) != 2:
        print(f"SELF-TEST FAIL [report]: {report}", file=sys.stderr)
        return 1

    # 3. SYM009: confidence downgrade rejected unless --allow-downgrade
    ov_down = {
        "schema": "civ6-symdb-overlay/1.0",
        "functions": [{"rva": 0x10000, "name": "Example::UI::Downgraded", "confidence": "auto"}],
    }
    _, d_down, _ = merge_overlays(merged, [("down.json", ov_down)])
    if not any(d.rule == "SYM009" for d in d_down):
        print("SELF-TEST FAIL [conf-downgrade]: expected SYM009", file=sys.stderr)
        return 1
    _, d_down_ok, _ = merge_overlays(merged, [("down.json", ov_down)], allow_downgrade=True)
    if d_down_ok:
        print(f"SELF-TEST FAIL [allow-downgrade]: unexpected {d_down_ok}", file=sys.stderr)
        return 1

    # 4. SYM009: ambiguous match selector must fail
    ambig_base = copy.deepcopy(merged)
    ambig_base["functions"][1]["name"] = "Example::UI::TestRenamed"
    ov_ambig = {
        "schema": "civ6-symdb-overlay/1.0",
        "functions": [{"match": {"name": "Example::UI::TestRenamed"}, "size": 99}],
    }
    _, d_amb, _ = merge_overlays(ambig_base, [("amb.json", ov_ambig)])
    if not any(d.rule == "SYM009" for d in d_amb):
        print("SELF-TEST FAIL [ambiguous-match]: expected SYM009", file=sys.stderr)
        return 1

    # 5. SYM009: target binary mismatch must fail
    ov_bad_target = {
        "schema": "civ6-symdb-overlay/1.0",
        "target": {"module_id": "wrong_module"},
    }
    _, d_tgt, _ = merge_overlays(merged, [("bad_tgt.json", ov_bad_target)])
    if not any(d.rule == "SYM009" for d in d_tgt):
        print("SELF-TEST FAIL [bad-target]: expected SYM009", file=sys.stderr)
        return 1

    print("symdb_merge.py self-tests PASSED (legacy conversion + SYM009 merge/tombstone/confidence checks)")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Convert legacy v4 symdb or merge overlays into canonical civ6-symdb/1.0.")
    ap.add_argument("--run-self-tests", action="store_true", help="Run built-in clean-room synthetic self-tests")
    sub = ap.add_subparsers(dest="cmd")

    p_conv = sub.add_parser("convert-legacy", help="Convert legacy v4 *.symdb.json to civ6-symdb/1.0")
    p_conv.add_argument("input", type=pathlib.Path, help="Legacy v4 JSON path")
    p_conv.add_argument("-o", "--output", required=True, type=pathlib.Path, help="Output v1.0 JSON path")
    p_conv.add_argument("--module-id", required=True, help="Logical module slug (e.g. gamecore_xp2, civ6_dx11)")
    p_conv.add_argument("--module", required=True, help="Binary filename (e.g. GameCore_XP2_FinalRelease.dll)")
    p_conv.add_argument("--game-version", default=None, help="Game version string (e.g. 1.0.12.74)")
    p_conv.add_argument("--sha256", default=None, help="Optional binary SHA-256")
    p_conv.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")

    p_mrg = sub.add_parser("merge", help="Merge base civ6-symdb/1.0 with one or more overlay files")
    p_mrg.add_argument("base", type=pathlib.Path, help="Base civ6-symdb/1.0 JSON path")
    p_mrg.add_argument("--overlay", action="append", default=[], type=pathlib.Path, help="Overlay JSON path (repeatable, applied in order)")
    p_mrg.add_argument("-o", "--output", required=True, type=pathlib.Path, help="Output merged JSON path")
    p_mrg.add_argument("--report", type=pathlib.Path, default=None, help="Optional merge provenance/resolution report JSON path")
    p_mrg.add_argument("--allow-downgrade", action="store_true", help="Allow overlay to downgrade existing confidence")
    p_mrg.add_argument("--warn-as-error", default="", help="Promote post-merge warning rules to exit code 2 (e.g. SYM006 or ALL)")
    p_mrg.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")

    args = ap.parse_args(argv)

    if args.run_self_tests:
        return run_self_tests()

    if args.cmd == "convert-legacy":
        legacy_doc = json.loads(args.input.read_text(encoding="utf-8"))
        out_doc, stats = convert_legacy_v4(
            legacy_doc,
            module_id=args.module_id,
            module_name=args.module,
            game_version=args.game_version,
            sha256=args.sha256,
        )
        diags = validate_symdb(out_doc)
        errors = [d for d in diags if d.severity == "ERROR"]
        warns = [d for d in diags if d.severity == "WARN"]
        for d in errors[:20]:
            print(f"ERROR {d.rule} {d.path}: {d.message}", file=sys.stderr)
        _write_canonical_json(args.output, out_doc, pretty=args.pretty)
        print(
            f"convert-legacy: wrote {args.output} "
            f"(funcs={stats['functions']}, vtables={stats['vtables']}, "
            f"ida_mangled_cleaned={stats['ida_mangled_cleaned']}, "
            f"suspect_vtables_gt256={stats['suspect_large_vtables_gt256']}, "
            f"errors={len(errors)}, warnings={len(warns)})"
        )
        return 1 if errors else 0

    if args.cmd == "merge":
        warn_as_error = {x.strip().upper() for x in args.warn_as_error.split(",") if x.strip()}
        unknown = warn_as_error - (ALL_WARN_RULES | {"ALL"})
        if unknown:
            ap.error(f"unknown warning rule(s): {', '.join(sorted(unknown))}")
        base_doc = json.loads(args.base.read_text(encoding="utf-8"))
        ov_list: List[Tuple[str, Dict[str, Any]]] = []
        for ov_path in args.overlay:
            ov_list.append((ov_path.name, json.loads(ov_path.read_text(encoding="utf-8"))))
        merged, m_diags, report = merge_overlays(base_doc, ov_list, allow_downgrade=args.allow_downgrade)
        v_diags = validate_symdb(merged)
        all_diags = m_diags + v_diags
        errors = [d for d in all_diags if d.severity == "ERROR"]
        warns = [d for d in all_diags if d.severity == "WARN"]
        for d in errors[:50]:
            print(f"ERROR {d.rule} {d.path}: {d.message}", file=sys.stderr)
        for d in warns[:20]:
            print(f"WARN {d.rule} {d.path}: {d.message}")
        if args.report is not None:
            _write_canonical_json(args.report, report, pretty=True)
        rc = compute_exit_code(all_diags, warn_as_error)
        if rc != 1:
            _write_canonical_json(args.output, merged, pretty=args.pretty)
        print(f"symdb_merge: {'PASS' if rc == 0 else 'FAIL'} ({len(errors)} error(s), {len(warns)} warning(s))")
        return rc

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
