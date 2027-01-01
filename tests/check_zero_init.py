#!/usr/bin/env python3
"""Verify compiled ELF/COFF object files contain zero static initializers and zero TLS.

Inspects section headers of object files (.o / .obj) using readelf, objdump,
llvm-readelf, llvm-objdump, or MSVC dumpbin and fails if any forbidden static
constructor/destructor or thread-local storage section is present.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from typing import Iterable, List, Optional, Tuple

FORBIDDEN_EXACT = frozenset({
    ".init_array",
    ".fini_array",
    ".ctors",
    ".dtors",
    ".CRT$XCC",
    ".CRT$XCL",
    ".CRT$XCU",
    ".CRT$XTU",
    ".CRT$XTX",
    ".tdata",
    ".tbss",
    ".tls",
})

FORBIDDEN_PREFIXES = (
    ".init_array.",
    ".fini_array.",
    ".ctors.",
    ".dtors.",
    ".CRT$XCC.",
    ".CRT$XCC$",
    ".CRT$XCL.",
    ".CRT$XCL$",
    ".CRT$XCU.",
    ".CRT$XCU$",
    ".CRT$XTU.",
    ".CRT$XTU$",
    ".CRT$XTX.",
    ".CRT$XTX$",
    ".tdata.",
    ".tbss.",
    ".tls.",
    ".tls$",
)

ELF_MAGIC = b"\x7fELF"

_READELF_SEC_RE = re.compile(r"^\s*\[\s*(\d+)\]\s+(\S+)\s+\S+")
_OBJDUMP_SEC_RE = re.compile(r"^\s*(\d+)\s+(\S+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+")
_DUMPBIN_HEADER_RE = re.compile(r"^SECTION HEADER #[0-9A-Fa-f]+")
_DUMPBIN_NAME_RE = re.compile(r"^\s*(\S+)\s+name(?:\s+\(([^)]+)\))?\b")


def is_forbidden_section(name: str) -> bool:
    if name in FORBIDDEN_EXACT:
        return True
    return any(name.startswith(prefix) for prefix in FORBIDDEN_PREFIXES)


def parse_readelf_sections(output: str) -> List[str]:
    sections: List[str] = []
    for line in output.splitlines():
        m = _READELF_SEC_RE.match(line)
        if not m:
            continue
        idx = int(m.group(1))
        name = m.group(2)
        if idx == 0:
            # Section 0 is always SHT_NULL with an empty name.
            continue
        sections.append(name)
    return sections


def parse_objdump_sections(output: str) -> List[str]:
    sections: List[str] = []
    for line in output.splitlines():
        m = _OBJDUMP_SEC_RE.match(line)
        if not m:
            continue
        sections.append(m.group(2))
    return sections


def parse_dumpbin_sections(output: str) -> List[str]:
    sections: List[str] = []
    expect_name = False
    for line in output.splitlines():
        if _DUMPBIN_HEADER_RE.match(line.strip()):
            expect_name = True
            continue
        if expect_name:
            m = _DUMPBIN_NAME_RE.match(line)
            if m:
                sections.append(m.group(2) if m.group(2) else m.group(1))
                expect_name = False
    return sections


def detect_tool_kind(tool_path: str) -> str:
    base = os.path.basename(tool_path).lower()
    if "readelf" in base:
        return "readelf"
    if "objdump" in base:
        return "objdump"
    if "dumpbin" in base:
        return "dumpbin"
    raise ValueError(f"Unsupported inspection tool '{tool_path}' (expected readelf, objdump, or dumpbin)")


def is_elf_file(path: str) -> bool:
    with open(path, "rb") as f:
        return f.read(4) == ELF_MAGIC


def resolve_tool(requested_tool: Optional[str], obj_path: str) -> Tuple[str, str]:
    if requested_tool:
        resolved = shutil.which(requested_tool) or (requested_tool if os.path.isfile(requested_tool) else None)
        if not resolved:
            raise FileNotFoundError(f"Requested inspection tool not found: {requested_tool}")
        return resolved, detect_tool_kind(resolved)

    elf = is_elf_file(obj_path)
    candidates = (
        ["readelf", "llvm-readelf", "objdump", "llvm-objdump"]
        if elf
        else ["objdump", "x86_64-w64-mingw32-objdump", "llvm-objdump", "dumpbin"]
    )
    for cand in candidates:
        found = shutil.which(cand)
        if found:
            return found, detect_tool_kind(found)

    raise FileNotFoundError(
        f"No supported ELF/COFF inspection tool found on PATH for '{obj_path}' (tried {', '.join(candidates)})"
    )


def list_sections(obj_path: str, requested_tool: Optional[str] = None) -> Tuple[str, List[str]]:
    tool_path, kind = resolve_tool(requested_tool, obj_path)
    if kind == "readelf":
        cmd = [tool_path, "-S", "-W", obj_path]
        parser = parse_readelf_sections
    elif kind == "objdump":
        cmd = [tool_path, "-h", obj_path]
        parser = parse_objdump_sections
    elif kind == "dumpbin":
        cmd = [tool_path, "/NOLOGO", "/HEADERS", obj_path]
        parser = parse_dumpbin_sections
    else:
        raise ValueError(f"Unhandled tool kind: {kind}")

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Inspection tool failed ({' '.join(cmd)}), exit={proc.returncode}:\n{proc.stderr.strip()}"
        )

    sections = parser(proc.stdout)
    if not sections:
        raise RuntimeError(
            f"Parsed 0 sections from '{obj_path}' using '{tool_path}' ({kind}); refusing false pass.\n"
            f"Output preview:\n{proc.stdout[:400]}"
        )
    return tool_path, sections


def expand_object_args(raw_args: Iterable[str]) -> List[str]:
    paths: List[str] = []
    for item in raw_args:
        for part in item.split(";"):
            part = part.strip()
            if part:
                paths.append(part)
    return paths


def run_self_tests() -> int:
    readelf_clean = """
There are 5 section headers, starting at offset 0x100:

Section Headers:
  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al
  [ 0]                   NULL            0000000000000000 000000 000000 00      0   0  0
  [ 1] .text             PROGBITS        0000000000000000 000040 000010 00  AX  0   0  1
  [ 2] .rodata           PROGBITS        0000000000000000 000050 000020 00   A  0   0  8
  [ 3] .comment          PROGBITS        0000000000000000 000070 000018 01  MS  0   0  1
  [ 4] .note.GNU-stack   PROGBITS        0000000000000000 000088 000000 00      0   0  1
"""
    secs = parse_readelf_sections(readelf_clean)
    assert secs == [".text", ".rodata", ".comment", ".note.GNU-stack"], secs
    assert not any(is_forbidden_section(s) for s in secs)

    readelf_dirty = readelf_clean + (
        "  [ 5] .init_array.00101 INIT_ARRAY      0000000000000000 000090 000008 08  WA  0   0  8\n"
        "  [ 6] .tbss             NOBITS          0000000000000000 000098 000004 00 WAT  0   0  4\n"
    )
    dirty_secs = [s for s in parse_readelf_sections(readelf_dirty) if is_forbidden_section(s)]
    assert dirty_secs == [".init_array.00101", ".tbss"], dirty_secs

    objdump_coff_dirty = """
foo.o:     file format pe-x86-64

Sections:
Idx Name          Size      VMA               LMA               File off  Algn
  0 .text         00000020  0000000000000000  0000000000000000  00000100  2**4
                  CONTENTS, ALLOC, LOAD, RELOC, READONLY, CODE
  1 .rdata        00000040  0000000000000000  0000000000000000  00000120  2**4
  2 .CRT$XCU      00000008  0000000000000000  0000000000000000  00000160  2**3
  3 .ctors        00000008  0000000000000000  0000000000000000  00000168  2**3
  4 .tls$         00000004  0000000000000000  0000000000000000  00000170  2**2
"""
    coff_secs = parse_objdump_sections(objdump_coff_dirty)
    assert coff_secs == [".text", ".rdata", ".CRT$XCU", ".ctors", ".tls$"], coff_secs
    coff_bad = [s for s in coff_secs if is_forbidden_section(s)]
    assert coff_bad == [".CRT$XCU", ".ctors", ".tls$"], coff_bad

    dumpbin_dirty = """
SECTION HEADER #1
   .text$mn name
       0 physical address

SECTION HEADER #2
  .CRT$XCU name
       0 physical address

SECTION HEADER #3
   .rdata name
       0 physical address
"""
    db_secs = parse_dumpbin_sections(dumpbin_dirty)
    assert db_secs == [".text$mn", ".CRT$XCU", ".rdata"], db_secs
    db_bad = [s for s in db_secs if is_forbidden_section(s)]
    assert db_bad == [".CRT$XCU"], db_bad

    for expected_bad in (
        ".init_array",
        ".fini_array",
        ".ctors",
        ".dtors",
        ".CRT$XCC",
        ".CRT$XCC$0",
        ".CRT$XCL",
        ".CRT$XCL.1",
        ".CRT$XCU",
        ".CRT$XTU",
        ".CRT$XTU$A",
        ".CRT$XTX",
        ".CRT$XTX.0",
        ".tdata",
        ".tbss",
        ".tls",
        ".tls$ZZZ",
        ".fini_array.00100",
    ):
        assert is_forbidden_section(expected_bad), expected_bad

    for expected_ok in (".text", ".text$mn", ".rodata", ".rdata", ".data", ".bss", ".pdata", ".xdata", ".drectve"):
        assert not is_forbidden_section(expected_ok), expected_ok

    print("check_zero_init.py self-tests passed")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", help="Path or name of readelf/objdump/dumpbin tool to use")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print sections inspected per object file")
    parser.add_argument("--run-self-tests", action="store_true", help="Run built-in parser and rule self-tests")
    parser.add_argument("objects", nargs="*", help="Object files (.o / .obj) to inspect")
    args = parser.parse_args(argv)

    if args.run_self_tests:
        return run_self_tests()

    obj_paths = expand_object_args(args.objects)
    if not obj_paths:
        print("FAIL: no object files specified", file=sys.stderr)
        return 2

    failures = 0
    for obj_path in obj_paths:
        if not os.path.isfile(obj_path):
            print(f"FAIL: object file does not exist: {obj_path}", file=sys.stderr)
            failures += 1
            continue
        if os.path.getsize(obj_path) == 0:
            print(f"FAIL: object file is empty: {obj_path}", file=sys.stderr)
            failures += 1
            continue

        try:
            tool_used, sections = list_sections(obj_path, args.tool)
        except Exception as exc:
            print(f"FAIL: {obj_path}: {exc}", file=sys.stderr)
            failures += 1
            continue

        bad = [s for s in sections if is_forbidden_section(s)]
        if bad:
            print(
                f"FAIL: {obj_path} contains forbidden static-init/TLS section(s): {', '.join(bad)}",
                file=sys.stderr,
            )
            failures += 1
        elif args.verbose:
            print(f"OK: {obj_path} ({os.path.basename(tool_used)}, {len(sections)} sections): {', '.join(sections)}")

    if failures == 0:
        print(f"civ6_xp2_abi zero-init/zero-TLS check passed ({len(obj_paths)} object files)")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
