#!/usr/bin/env python3
"""Fail if a Windows program imports the Visual C++ runtime (#1378).

A clean Windows 11 has no VCRUNTIME140.dll, so a program that imports it cannot
start there (the MSI's first custom action died that way: error 1722). The C
runtime is linked in (crt-static) instead. This reads each PE file's import
table and delay-load table and refuses vcruntime*, msvcp*, and the
other redistributable runtime DLLs (concrt*, vccorlib*, msvcr*).

  python3 -I scripts/ci/check-no-vcruntime.py FILE.exe [FILE.exe ...]

Exit 0: none imports one. Exit 1: some does (each is named). Exit 2: a file
could not be read as a PE file, or no file was given: never a pass.
The api-ms-win-crt-*.dll imports are fine: the Universal CRT ships with Windows 10+.
"""

from __future__ import annotations

import re
import struct
import sys

BAD = re.compile(r"^(vcruntime|msvcp|msvcr|concrt|vccorlib|vcomp)[0-9_a-z]*\.dll$", re.I)


class NotPE(Exception):
    pass


def _u(data: bytes, fmt: str, off: int):
    try:
        return struct.unpack_from(fmt, data, off)[0]
    except struct.error:
        raise NotPE(f"cut short at offset {off:#x}")


def _cstr(data: bytes, off: int) -> str:
    if not 0 <= off < len(data):
        raise NotPE(f"name offset {off:#x} is outside the file")
    end = data.find(b"\0", off)
    if end < 0:
        raise NotPE("unterminated name")
    return data[off:end].decode("ascii", "replace")


def imported_dlls(data: bytes) -> list[str]:
    """Every DLL name in the import and delay-load tables."""
    if data[:2] != b"MZ":
        raise NotPE("no MZ header")
    pe = _u(data, "<I", 0x3C)
    if data[pe : pe + 4] != b"PE\0\0":
        raise NotPE("no PE signature")
    nsec = _u(data, "<H", pe + 6)
    opt_size = _u(data, "<H", pe + 20)
    opt = pe + 24
    magic = _u(data, "<H", opt)
    if magic == 0x10B:
        dd = opt + 96
    elif magic == 0x20B:
        dd = opt + 112
    else:
        raise NotPE(f"unknown optional header magic {magic:#x}")
    ndirs = _u(data, "<I", dd - 4)
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + 40 * i
        vsize = _u(data, "<I", o + 8)
        va = _u(data, "<I", o + 12)
        rawsize = _u(data, "<I", o + 16)
        raw = _u(data, "<I", o + 20)
        sections.append((va, max(vsize, rawsize), raw, rawsize))

    def rva(r: int) -> int:
        for va, size, raw, rawsize in sections:
            if va <= r < va + size:
                if r - va >= rawsize:
                    raise NotPE(f"RVA {r:#x} is not backed by file data")
                return raw + (r - va)
        raise NotPE(f"RVA {r:#x} is in no section")

    names: list[str] = []
    # Directory 1: imports (20-byte descriptors, name RVA at +12).
    if ndirs > 1:
        r = _u(data, "<I", dd + 8)
        if r:
            o = rva(r)
            while True:
                desc = data[o : o + 20]
                if len(desc) < 20:
                    raise NotPE("import table cut short")
                if desc == b"\0" * 20:
                    break
                names.append(_cstr(data, rva(struct.unpack_from("<I", desc, 12)[0])))
                o += 20
    # Directory 13: delay-load imports (32-byte descriptors; attrs, name RVA).
    if ndirs > 13:
        r = _u(data, "<I", dd + 13 * 8)
        if r:
            o = rva(r)
            while True:
                desc = data[o : o + 32]
                if len(desc) < 32:
                    raise NotPE("delay-load table cut short")
                if desc == b"\0" * 32:
                    break
                attrs, name = struct.unpack_from("<II", desc, 0)
                if name == 0:
                    raise NotPE("delay-load entry without a name")
                # Attribute bit 0: fields are RVAs (always, in a modern linker's output).
                names.append(_cstr(data, rva(name)))
                o += 32
    return names


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: check-no-vcruntime.py FILE.exe [FILE.exe ...]", file=sys.stderr)
        return 2
    bad = unreadable = 0
    for path in argv:
        try:
            with open(path, "rb") as f:
                dlls = imported_dlls(f.read())
        except (OSError, NotPE) as e:
            print(f"::error::{path}: can't read its imports: {e}", file=sys.stderr)
            unreadable += 1
            continue
        hit = sorted({d for d in dlls if BAD.match(d)}, key=str.lower)
        if hit:
            print(
                f"::error::{path} imports {', '.join(hit)}: a clean Windows has no such DLL, "
                "so the program can't start there. Link the C runtime statically (crt-static, #1378).",
                file=sys.stderr,
            )
            bad += 1
        else:
            print(f"ok: {path} imports no Visual C++ runtime ({len(dlls)} DLLs)")
    return 2 if unreadable else (1 if bad else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
