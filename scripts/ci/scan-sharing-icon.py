#!/usr/bin/env python3
"""A backstop for the sharing icon (#1316): the built program contains no
key material and no trace of another Batonly crate.

The proof that the icon holds no Batonly code is check-sharing-icon-deps.py
(its whole tree is a reviewed list of crates.io crates). This scan looks at
the bytes that ship, because a release build is stripped and LTO-inlined, so
names can vanish but string data stays. It fails on:

  * key material and the key store's own markers: an OpenSSH or PEM private
    key's armour, the marker Batonly writes over moved keys, the key store's
    file and keychain names;
  * any source path `crates/batonly-<name>/` (either slash) but the icon's
    own `crates/batonly-sharing-icon/`, and the desktop app's
    `apps/desktop/src-tauri/`: panic locations and debug strings carry them;
  * the Rust names of the other workspace crates (`batonly_core`, also
    inside mangled symbols, where no `::` follows) and of the key types,
    which an unstripped build or its symbols carry.

Each is looked for as bytes, as UTF-8 and as UTF-16LE (Windows strings).

  scripts/ci/scan-sharing-icon.py <program> [<program>...]

It runs on the release program before signing (#1316 PR 3, release.yml).
Standard library only (any Python 3.8+).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ICON_DIR = "crates/batonly-sharing-icon"

# Key material and the key store's own markers (crates/batonly-core).
KEY_STRINGS = (
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN PRIVATE KEY-----",
    "BEGIN ENCRYPTED PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    # crypto/device_store.rs OLD_BUILD_MARKER, written over moved key files.
    "this device's secret keys were moved to the OS key store",
    # The key store's location file, and its keychain / credential service.
    "key-location.key",
    "batonly-keys",
    # Key store entries: a pending identity rotation, the legacy key file.
    "identity-pending",
    "device-key",
)

# Any Batonly crate's source path except the icon's own, either slash. (Not
# just the members': a crate directory that is not a member counts too.)
PATH_PATTERN = r"crates[/\\]batonly-(?!sharing-icon[/\\])"

# Rust names of the key and identity code (seen in symbols and unstripped
# builds; a stripped build may drop them, which the dependency check covers).
RUST_NAMES = (
    "DeviceKeyStore",
    "DeviceIdentity",
    "StoredIdentity",
    "starter_key",
    "identity_handle",
)


def members(cargo_toml: str) -> list[str]:
    """The workspace members' paths, from the root Cargo.toml (comments,
    which may hold brackets, are dropped line by line first)."""
    text = "\n".join(line.split("#", 1)[0] for line in cargo_toml.splitlines())
    m = re.search(r"^members\s*=\s*\[(.*?)\]", text, flags=re.S | re.M)
    if not m:
        raise ValueError("no workspace members in Cargo.toml")
    found = re.findall(r'"([^"]+)"', m.group(1))
    if not found:
        raise ValueError("no workspace members in Cargo.toml")
    return found


def needles(member_paths: list[str]) -> list[str]:
    """Everything the program must not contain."""
    out = list(KEY_STRINGS) + list(RUST_NAMES)
    for path in member_paths:
        path = path.strip("/")
        if path == ICON_DIR:
            continue
        if not path.startswith("crates/"):
            # apps/desktop/src-tauri: its path in both slash forms.
            out.append(path + "/")
            out.append(path.replace("/", "\\") + "\\")
        name = path.rsplit("/", 1)[-1]
        if name.startswith("batonly"):
            # The crate's Rust name: in paths (`batonly_core::`) and in
            # mangled symbols (`12batonly_core`). The icon's own
            # `batonly_sharing_icon` contains none of them.
            out.append(name.replace("-", "_"))
            # Its package name, as in a panic location or a log line.
            out.append(name)
    # The desktop app's crate.
    out.append("batonly_desktop")
    return out


def _u16(literal: str) -> bytes:
    """A literal ASCII string as a UTF-16LE regex."""
    return b"".join(re.escape(bytes([c])) + b"\\x00" for c in literal.encode("ascii"))


_SLASH16 = rb"[/\\]\x00"
# PATH_PATTERN for UTF-16LE text.
PATH16 = _u16("crates") + _SLASH16 + _u16("batonly-") + b"(?!" + _u16("sharing-icon") + _SLASH16 + b")"


# The desktop app's package and program name, with the hyphen: never in the
# icon, except as the name of the program it opens (`batonly-desktop.exe`,
# launch.rs APP_EXE). (#1346)
DESKTOP_PATTERN = rb"batonly-desktop(?!\.exe)"
DESKTOP16 = _u16("batonly-desktop") + b"(?!" + _u16(".exe") + b")"


def find(data: bytes, wanted: list[str]) -> list[str]:
    hits = []
    for w in wanted:
        if w.encode("utf-8") in data or w.encode("utf-16-le") in data:
            hits.append(w)
    if re.search(PATH_PATTERN.encode("ascii"), data):
        hits.append("a crates/batonly-* path other than the icon's own")
    elif re.search(PATH16, data):
        hits.append("a crates/batonly-* path other than the icon's own (UTF-16)")
    if re.search(DESKTOP_PATTERN, data) or re.search(DESKTOP16, data):
        hits.append("batonly-desktop other than the program the icon opens")
    return hits


# The version resource build.rs links into the Windows program (#1316,
# src/version_res.rs): its block name, the fixed part's signature and the
# description taskbar settings show.
VERSION_RESOURCE = (
    "VS_VERSION_INFO".encode("utf-16-le"),
    (0xFEEF04BD).to_bytes(4, "little"),
    "FileDescription".encode("utf-16-le") + b"\x00\x00",
    "Batonly sharing".encode("utf-16-le"),
)


def has_version_resource(data: bytes) -> bool:
    """Whether the program carries the icon's version resource."""
    return all(part in data for part in VERSION_RESOURCE)


def main(argv: list[str]) -> int:
    want_resource = "--expect-version-resource" in argv
    argv = [a for a in argv if a != "--expect-version-resource"]
    if not argv:
        print("usage: scan-sharing-icon.py [--expect-version-resource] <program> [<program>...]", file=sys.stderr)
        return 2
    wanted = needles(members((ROOT / "Cargo.toml").read_text(encoding="utf-8")))
    bad = 0
    for arg in argv:
        data = Path(arg).read_bytes()
        hits = find(data, wanted)
        if want_resource and not has_version_resource(data):
            hits.append('no version resource ("Batonly sharing"): build.rs did not reach this program')
        if hits:
            bad += 1
            print(f"error: {arg} contains what the sharing icon must not:", file=sys.stderr)
            for h in hits:
                print(f"  {h!r}", file=sys.stderr)
        else:
            print(f"ok: {arg} ({len(data)} bytes) holds no key string and no other Batonly crate")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
