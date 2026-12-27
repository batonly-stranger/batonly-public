#!/usr/bin/env python3
"""Tests of check-no-vcruntime.py on small PE files built here: one that imports
VCRUNTIME140.dll fails, one that does not passes.

  python3 -I scripts/ci/test_check_no_vcruntime.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import struct
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("chk", HERE / "check-no-vcruntime.py")
assert spec and spec.loader
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)

VA = 0x1000  # the one section: RVA 0x1000 at file offset 0x200
RAW = 0x200


def make_pe(imports=(), delay=(), pe32plus=True) -> bytes:
    """A PE file whose one section holds an import table and a delay-load table."""
    body = bytearray(0x400)
    off = 0
    names_at = {}

    def put_name(n):
        nonlocal off
        names_at[n] = VA + off
        body[off : off + len(n) + 1] = n.encode() + b"\0"
        off += len(n) + 2

    for n in (*imports, *delay):
        put_name(n)
    off = (off + 7) & ~7
    imp_rva = VA + off
    for n in imports:
        body[off : off + 20] = struct.pack("<5I", 0, 0, 0, names_at[n], 0)
        off += 20
    off += 20  # terminator
    del_rva = VA + off
    for n in delay:
        body[off : off + 32] = struct.pack("<8I", 1, names_at[n], 0, 0, 0, 0, 0, 0)
        off += 32
    off += 32
    opt_size = 0xF0 if pe32plus else 0xE0
    dd_off = 112 if pe32plus else 96
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if pe32plus else 0x10B)
    struct.pack_into("<I", opt, dd_off - 4, 16)
    if imports:
        struct.pack_into("<II", opt, dd_off + 8, imp_rva, 20 * (len(imports) + 1))
    if delay:
        struct.pack_into("<II", opt, dd_off + 13 * 8, del_rva, 32 * (len(delay) + 1))
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, opt_size, 0x22)
    sec = struct.pack("<8sIIIIIIHHI", b".rdata", len(body), VA, len(body), RAW, 0, 0, 0, 0, 0x40000040)
    hdr = bytearray(RAW)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    pe = b"PE\0\0" + coff + bytes(opt) + sec
    hdr[0x80 : 0x80 + len(pe)] = pe
    return bytes(hdr) + bytes(body)


def run(*blobs: bytes):
    """Run the check on each blob as a file; (exit code, stdout, stderr)."""
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for i, b in enumerate(blobs):
            p = os.path.join(d, f"prog{i}.exe")
            Path(p).write_bytes(b)
            paths.append(p)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = chk.main(paths)
        return code, out.getvalue(), err.getvalue()


class Check(unittest.TestCase):
    def test_clean_program_passes(self):
        code, out, _ = run(make_pe(["KERNEL32.dll", "api-ms-win-crt-runtime-l1-1-0.dll"]))
        self.assertEqual(code, 0)
        self.assertIn("ok:", out)

    def test_vcruntime_import_fails_and_names_the_file(self):
        code, _, err = run(make_pe(["KERNEL32.dll", "VCRUNTIME140.dll"]))
        self.assertEqual(code, 1)
        self.assertIn("prog0.exe", err)
        self.assertIn("VCRUNTIME140.dll", err)

    def test_other_runtime_dlls_fail(self):
        for dll in ("vcruntime140_1.dll", "MSVCP140.dll", "msvcr120.dll", "CONCRT140.dll", "VCRUNTIME140D.dll"):
            with self.subTest(dll=dll):
                self.assertEqual(run(make_pe([dll]))[0], 1)

    def test_delay_load_import_fails(self):
        self.assertEqual(run(make_pe(["KERNEL32.dll"], delay=["VCRUNTIME140.dll"]))[0], 1)

    def test_32_bit_header(self):
        self.assertEqual(run(make_pe(["VCRUNTIME140.dll"], pe32plus=False))[0], 1)
        self.assertEqual(run(make_pe(["KERNEL32.dll"], pe32plus=False))[0], 0)

    def test_one_bad_file_among_good_ones_fails(self):
        code, out, err = run(make_pe(["KERNEL32.dll"]), make_pe(["VCRUNTIME140.dll"]))
        self.assertEqual(code, 1)
        self.assertIn("prog1.exe", err)
        self.assertNotIn("prog1.exe", out)

    def test_no_imports_at_all_passes(self):
        self.assertEqual(run(make_pe())[0], 0)

    def test_unreadable_files_never_pass(self):
        good = make_pe(["KERNEL32.dll"])
        for name, blob in (("empty", b""), ("text", b"hello"), ("cut", good[:0x90]), ("body cut", good[:0x210])):
            with self.subTest(name):
                self.assertEqual(run(blob)[0], 2)

    def test_missing_file_and_no_arguments(self):
        self.assertEqual(chk.main(["/no/such/file.exe"]), 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(chk.main([]), 2)


if __name__ == "__main__":
    unittest.main()
