#!/usr/bin/env python3
"""Tests of scan-sharing-icon.py on real programs: a clean one passes, the
same program with a key string, a key-store marker or another Batonly
crate's path put into it fails.

  python3 -I scripts/ci/test_scan_sharing_icon.py
"""

from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("scan", HERE / "scan-sharing-icon.py")
assert spec and spec.loader
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)

# A real program to plant into: this Python. (Resolved, so a launcher
# script or link is not what is read.)
PROGRAM = Path(sys.executable).resolve()


class Scan(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def program_with(self, extra: bytes) -> Path:
        p = self.dir / "program"
        data = PROGRAM.read_bytes()
        # In the middle, not only at the end.
        mid = len(data) // 2
        p.write_bytes(data[:mid] + extra + data[mid:])
        return p

    def run_scan(self, path: Path) -> int:
        return scan.main([str(path)])

    def test_a_clean_program_passes(self):
        self.assertEqual(self.run_scan(self.program_with(b"")), 0)

    def test_key_material_and_the_key_stores_markers_fail(self):
        plants = [
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n",
            "-----BEGIN OPENSSH PRIVATE KEY-----".encode("utf-16-le"),
            b"batonly: this device's secret keys were moved to the OS key store (see key-location.key).",
            b"\x00key-location.key\x00",
            "batonly-keys".encode("utf-16-le"),
            b"identity-pending",
            b"device-key",
            b"_ZN12batonly_core6crypto14DeviceKeyStore4open17h",
        ]
        for plant in plants:
            with self.subTest(plant=plant[:40]):
                self.assertEqual(self.run_scan(self.program_with(plant)), 1)

    def test_another_batonly_crates_path_or_name_fails_and_the_icons_own_does_not(self):
        for plant in [
            b"crates/batonly-core/src/crypto.rs",
            b"crates\\batonly-connector\\src\\daemon\\mod.rs",
            b"crates/batonly-relay-client/src/device_dir.rs",
            # Not a workspace member: still a Batonly crate's path.
            b"crates/batonly-something-new/src/lib.rs",
            "crates\\batonly-core\\src".encode("utf-16-le"),
            b"apps/desktop/src-tauri/src/lib.rs",
            b"batonly_client::requester",
            # A mangled symbol: no `::` after the crate name.
            b"_ZN11batonly_core6crypto4seal17h0123456789abcdefE",
            b"panicked in batonly-connector",
            b"batonly_desktop",
            # The app's package name with the hyphen, not as the program the icon opens (#1346).
            b"batonly-desktop v0.1.0",
            "batonly-desktop/src".encode("utf-16-le"),
            b"batonly-desktop.ex",
        ]:
            with self.subTest(plant=plant):
                self.assertEqual(self.run_scan(self.program_with(plant)), 1)
        for own in [
            b"crates/batonly-sharing-icon/src/windows.rs",
            b"crates\\batonly-sharing-icon\\src\\state.rs",
            "crates\\batonly-sharing-icon\\src".encode("utf-16-le"),
            b"batonly_sharing_icon::state",
            b"_ZN20batonly_sharing_icon5state6Belief5shown17h0123456789abcdefE",
            b"batonly-desktop.exe Local\\ai.batonly.desktop.running connector sharing-icon.lock",
            "batonly-desktop.exe".encode("utf-16-le"),
        ]:
            with self.subTest(own=own):
                self.assertEqual(self.run_scan(self.program_with(own)), 0)

    def test_every_other_member_is_looked_for(self):
        members = scan.members((HERE.parents[1] / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertIn(scan.ICON_DIR, members)
        wanted = scan.needles(members)
        for m in members:
            name = m.rsplit("/", 1)[-1]
            if m == scan.ICON_DIR:
                self.assertNotIn(name.replace("-", "_"), wanted)
            elif name.startswith("batonly"):
                self.assertIn(name.replace("-", "_"), wanted)
                self.assertIn(name, wanted)
        for w in wanted:
            self.assertNotIn(w, "batonly_sharing_icon batonly-sharing-icon batonly-sharing", w)
        self.assertIn("apps/desktop/src-tauri/", wanted)
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", wanted)


# What build.rs links into the Windows program, as the scan looks for it.
RESOURCE = (
    "VS_VERSION_INFO".encode("utf-16-le") + b"\x00\x00\x00\x00"
    + (0xFEEF04BD).to_bytes(4, "little") + b"\x00" * 48
    + "FileDescription".encode("utf-16-le") + b"\x00\x00" + "Batonly sharing".encode("utf-16-le")
)


class VersionResource(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def program(self, extra: bytes) -> str:
        p = self.dir / "program"
        p.write_bytes(PROGRAM.read_bytes() + extra)
        return str(p)

    def test_a_program_without_the_resource_fails_when_it_is_expected(self):
        self.assertEqual(scan.main(["--expect-version-resource", self.program(b"")]), 1)
        # Each part is needed.
        for drop in scan.VERSION_RESOURCE:
            self.assertEqual(scan.main(["--expect-version-resource", self.program(RESOURCE.replace(drop, b""))]), 1, drop)
        # Without the flag the resource is not asked for.
        self.assertEqual(scan.main([self.program(b"")]), 0)

    def test_a_program_with_the_resource_passes_and_a_key_still_fails(self):
        self.assertEqual(scan.main(["--expect-version-resource", self.program(RESOURCE)]), 0)
        self.assertEqual(
            scan.main(["--expect-version-resource", self.program(RESOURCE + b"-----BEGIN OPENSSH PRIVATE KEY-----")]), 1
        )

    def test_the_resource_markers_are_what_build_rs_writes(self):
        src = (HERE.parents[1] / "crates/batonly-sharing-icon/src/version_res.rs").read_text()
        self.assertIn('FILE_DESCRIPTION: &str = "Batonly sharing"', src)
        self.assertIn("0xFEEF_04BD", src)
        self.assertIn('"VS_VERSION_INFO"', src)
        self.assertIn('string("FileDescription", FILE_DESCRIPTION)', src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
