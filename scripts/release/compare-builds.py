#!/usr/bin/env python3
"""Compare two release builds of the same commit (#264).

Usage: compare-builds.py <first-dir> <second-dir>

Each directory is the <out-dir> of one scripts/release/build.sh run: the three
unsigned binaries (".exe" for a Windows target) and BUILDINFO.txt. The check
passes only when:

- both BUILDINFO.txt files describe the same build: target, commit,
  SOURCE_DATE_EPOCH, update channel and every toolchain line (rustc, cargo,
  Xcode and SDK, MSVC and Windows SDK). Only cargo_target_dir may differ, and
  that is printed as a note: on macOS it changes the bytes, so a difference
  there explains a mismatch;
- each BUILDINFO.txt lists exactly the expected binaries, and each
  binary's SHA-256 is the one its BUILDINFO.txt lists (a stale BUILDINFO or a
  swapped file fails here, before the two builds are compared);
- the binaries of the two builds are byte-identical.

When two binaries differ it prints how many bytes differ and where, and names
the place when the file is a PE (Windows) or Mach-O/ELF image and the offset
is a known header field: the first round of a new platform is usually spent
finding which field moves.

Exit status: 0 identical, 1 the builds differ or don't match their
BUILDINFO.txt, 2 bad usage, an unreadable input, or both arguments naming
the same directory (a build compared with itself proves nothing). Standard library only; runs
under Python 3.9 or later on Windows, macOS and Linux.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

BINS = ("batonly", "batonly-connector", "batonly-relay")
# Lines that may differ between two builds of one commit without making the
# comparison meaningless.
# Built on Windows only: the windowless connector and the sharing icon (#1316).
WINDOWS_ONLY = ("batonly-connectorw", "batonly-sharing")
MAY_DIFFER = {"cargo_target_dir"}
MAX_OFFSETS = 8


class InputError(Exception):
    """An input that can't be read or parsed (exit 2)."""


def expected_names(target: str) -> list[str]:
    exe = ".exe" if "windows" in target else ""
    bins = BINS + (WINDOWS_ONLY if exe else ())
    return [b + exe for b in bins]


def parse_buildinfo(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """The `key: value` lines and the `unsigned_sha256:` entries (name -> hash)."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise InputError(f"can't read {path}: {e}") from e
    fields: dict[str, str] = {}
    hashes: dict[str, str] = {}
    in_hashes = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        if in_hashes and line.startswith(" "):
            parts = line.split()
            if len(parts) != 2 or len(parts[0]) != 64 or any(c not in "0123456789abcdef" for c in parts[0]):
                raise InputError(f"{path}:{n}: not a '<sha256>  <file>' line: {line!r}")
            name = parts[1].lstrip("*")
            if name in hashes:
                raise InputError(f"{path}:{n}: {name} is listed twice")
            hashes[name] = parts[0]
            continue
        in_hashes = False
        key, sep, value = line.partition(":")
        if not sep or not key or key != key.strip():
            raise InputError(f"{path}:{n}: not a 'key: value' line: {line!r}")
        if key in fields:
            raise InputError(f"{path}:{n}: {key} appears twice")
        if key == "unsigned_sha256":
            if value.strip():
                raise InputError(f"{path}:{n}: unsigned_sha256 takes no value on its own line")
            in_hashes = True
            fields[key] = ""
            continue
        fields[key] = value.strip()
    for required in ("target", "commit", "source_date_epoch", "rustc", "unsigned_sha256"):
        if required not in fields:
            raise InputError(f"{path}: no {required} line")
    return fields, hashes


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError as e:
        raise InputError(f"can't read {path}: {e}") from e
    return h.hexdigest()


def known_fields(data: bytes) -> list[tuple[int, int, str]]:
    """(start, end, name) of header fields that commonly move between builds."""
    out: list[tuple[int, int, str]] = []
    if data[:2] == b"MZ" and len(data) >= 0x40:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe : pe + 4] == b"PE\0\0" and len(data) >= pe + 24 + 68:
            coff = pe + 4
            out.append((coff + 4, coff + 8, "PE COFF TimeDateStamp (link.exe /Brepro sets a hash instead)"))
            opt = coff + 20
            out.append((opt + 64, opt + 68, "PE optional header CheckSum"))
    elif data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        out.append((0, 0, "Mach-O: look for LC_UUID (the target dir) or the code signature"))
    elif data[:4] == b"\x7fELF":
        out.append((0, 0, "ELF: look for .note.gnu.build-id or an embedded path"))
    return out


def describe_difference(a: bytes, b: bytes) -> list[str]:
    lines = []
    if len(a) != len(b):
        lines.append(f"sizes differ: {len(a)} vs {len(b)} bytes")
    common = min(len(a), len(b))
    offsets = [i for i in range(common) if a[i] != b[i]]
    lines.append(f"{len(offsets)} differing bytes in the first {common}")
    if offsets:
        # Runs of adjacent differing bytes, so a 4-byte field is one entry.
        runs: list[tuple[int, int]] = []
        for off in offsets:
            if runs and off == runs[-1][1]:
                runs[-1] = (runs[-1][0], off + 1)
            else:
                runs.append((off, off + 1))
        fields = known_fields(a)
        for start, end in runs[:MAX_OFFSETS]:
            names = [name for fs, fe, name in fields if fs < fe and start < fe and fs < end]
            where = f" ({'; '.join(names)})" if names else ""
            lines.append(f"  0x{start:x}..0x{end:x}{where}")
        if len(runs) > MAX_OFFSETS:
            lines.append(f"  ... and {len(runs) - MAX_OFFSETS} more ranges")
        hints = [name for fs, fe, name in fields if fs == fe]
        lines.extend(f"  hint: {h}" for h in hints)
    return lines


def check_one(label: str, d: Path) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Parse one build's BUILDINFO.txt and check it against its own binaries."""
    problems: list[str] = []
    if not d.is_dir():
        raise InputError(f"{label}: {d} is not a directory")
    fields, hashes = parse_buildinfo(d / "BUILDINFO.txt")
    names = expected_names(fields["target"])
    if sorted(hashes) != sorted(names):
        problems.append(f"{label}: BUILDINFO.txt lists {sorted(hashes)}, expected {sorted(names)}")
    for name in names:
        f = d / name
        if not f.is_file():
            problems.append(f"{label}: {name} is missing")
            continue
        actual = sha256_file(f)
        if name in hashes and hashes[name] != actual:
            problems.append(f"{label}: {name} is {actual}, but BUILDINFO.txt says {hashes[name]}")
    return fields, hashes, problems


def same_dir(first: Path, second: Path) -> bool:
    """True when both arguments name one directory (a symlink, another
    spelling of the path, or a hard-linked mount point)."""
    try:
        return first.resolve() == second.resolve() or first.samefile(second)
    except OSError:
        return False


def compare(first: Path, second: Path, out=sys.stdout) -> int:
    if same_dir(first, second):
        # A build compared with itself always "matches".
        raise InputError(f"{first} and {second} are the same directory; give the two builds' output dirs")
    f1, _, problems = check_one("first", first)
    f2, _, p2 = check_one("second", second)
    problems += p2
    for key in sorted(set(f1) | set(f2)):
        if key == "unsigned_sha256":
            continue
        v1, v2 = f1.get(key), f2.get(key)
        if v1 == v2:
            continue
        msg = f"{key}: {v1 if v1 is not None else '(missing)'} vs {v2 if v2 is not None else '(missing)'}"
        if key in MAY_DIFFER:
            print(f"note: {msg}", file=out)
        else:
            problems.append(f"the two builds aren't of the same inputs: {msg}")
    names = expected_names(f1["target"])
    differing = []
    if not problems:
        for name in names:
            a = (first / name).read_bytes()
            b = (second / name).read_bytes()
            if a == b:
                print(f"same      {hashlib.sha256(a).hexdigest()}  {name}", file=out)
            else:
                differing.append(name)
                print(f"DIFFERENT {name}", file=out)
                for line in describe_difference(a, b):
                    print(f"  {line}", file=out)
    for p in problems:
        print(f"error: {p}", file=out)
    if problems:
        return 1
    if differing:
        print(f"error: {f1['target']} at {f1['commit']}: {len(differing)} of {len(names)} binaries differ; the build is not reproducible", file=out)
        return 1
    print(f"ok: {f1['target']} at {f1['commit']}: both builds are byte-identical", file=out)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        return compare(Path(argv[1]), Path(argv[2]))
    except InputError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
