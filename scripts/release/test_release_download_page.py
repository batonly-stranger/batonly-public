#!/usr/bin/env python3
"""download-page.py (#404): what it writes for a beta, and what it refuses.

Run: python3 -I scripts/release/test_release_download_page.py
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent / "download-page.py"
TAG = "v0.9.3"
NAMES = [
    "Batonly_0.9.3_universal.dmg",
    "Batonly_0.9.3_x64_en-US.msi",
    "Batonly_0.9.3_amd64.AppImage",
    "Batonly_0.9.3_amd64.deb",
]


def digest(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


def sums(names: list[str]) -> str:
    return "".join(f"{digest(n)}  {n}\n" for n in names)


def run(tag: str, sums_text: str | bytes, out: Path) -> subprocess.CompletedProcess:
    f = out.parent / "SHA256SUMS"
    f.write_bytes(sums_text if isinstance(sums_text, bytes) else sums_text.encode())
    return subprocess.run([sys.executable, "-I", str(SCRIPT), tag, str(f), str(out)], capture_output=True, text=True)


class DownloadPage(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "site"

    def test_links_and_checksums_for_every_installer(self) -> None:
        r = run(TAG, sums(NAMES + ["batonly-0.9.3-linux-x86_64.tar.gz"]), self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        page = (self.out / "index.html").read_text()
        for n in NAMES:
            self.assertIn(
                f'href="https://github.com/rehatch-ai/batonly-releases/releases/download/{TAG}/{n}"', page
            )
            self.assertIn(f"<code>{digest(n)}</code>", page)
        # The archives aren't the testers' download.
        self.assertNotIn("linux-x86_64.tar.gz", page)

    def test_the_page_loads_nothing_and_runs_nothing(self) -> None:
        self.assertEqual(run(TAG, sums(NAMES), self.out).returncode, 0)
        page = (self.out / "index.html").read_text()
        self.assertNotRegex(page, r"(?i)<script|<link|<img|<iframe|src=|@import|url\(")
        for href in re.findall(r'href="([^"]+)"', page):
            self.assertTrue(href.startswith("https://github.com/rehatch-ai/batonly-releases/releases/"), href)

    def test_headers_allow_only_the_pages_own_style(self) -> None:
        self.assertEqual(run(TAG, sums(NAMES), self.out).returncode, 0)
        page = (self.out / "index.html").read_text()
        headers = (self.out / "_headers").read_text()
        style = re.search(r"<style>(.*?)</style>", page).group(1)
        want = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
        self.assertIn(f"style-src 'sha256-{want}'", headers)
        self.assertIn("default-src 'none'", headers)
        self.assertNotIn("Robots", headers)
        self.assertFalse((self.out / "robots.txt").exists())
        self.assertNotIn("noindex", page)
        self.assertNotIn("private", page.lower())
        self.assertNotIn("invite", page.lower())
        self.assertIn("<title>Download Batonly 0.9.3</title>", page)
        self.assertIn("<h1>Download Batonly 0.9.3</h1>", page)
        self.assertIn("Fingerprint (SHA-256): <code>", page)
        self.assertNotIn("SHA-256: <code>Check", page)
        self.assertNotIn("Check your download\"; then", page)
        self.assertIn("with the one shown below; then choose More info, then Run anyway.", page)
        self.assertIn("check the fingerprint shown below instead.", page)
        self.assertIn("Check the fingerprint shown below first.", page)

    def test_same_input_same_bytes(self) -> None:
        other = Path(self.tmp.name) / "again"
        run(TAG, sums(NAMES), self.out)
        run(TAG, sums(NAMES), other)
        read = lambda d: {p.name: p.read_bytes() for p in d.iterdir()}  # noqa: E731
        self.assertEqual(read(self.out), read(other))

    def test_refuses_what_is_not_a_complete_beta(self) -> None:
        for name in NAMES:
            r = run(TAG, sums([n for n in NAMES if n != name]), self.out)
            self.assertNotEqual(r.returncode, 0, name)
            self.assertIn(name, r.stderr)
        for tag in ["v0.2.0", "0.9.3", "v0.9", "v0.9.03", "v0.9.3-rc1", "v0.9.3/../x", "", "v0.9.3\n"]:
            r = run(tag, sums(NAMES), self.out)
            self.assertNotEqual(r.returncode, 0, tag)
            self.assertIn("isn't a beta tag", r.stderr)
        self.assertFalse(self.out.exists())

    def test_refuses_a_damaged_list(self) -> None:
        good = sums(NAMES)
        for bad in [good[:-1], good + good.splitlines()[0] + "\n", "xyz  a\n", good.upper(), good.replace("  ", " ", 1)]:
            r = run(TAG, bad, self.out)
            self.assertNotEqual(r.returncode, 0, bad[:30])
        self.assertFalse(self.out.exists())

    def test_a_name_outside_the_alphabet_refuses_the_list(self) -> None:
        r = run(TAG, sums(NAMES) + f"{digest('x')}  <b>.msi\n", self.out)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.out.exists())

    def test_a_listed_name_that_isnt_an_installer_is_not_shown(self) -> None:
        r = run(TAG, sums(NAMES + ["Batonly_0.9.3_universal.app.tar.gz", "evil.exe"]), self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        page = (self.out / "index.html").read_text()
        self.assertNotIn("evil.exe", page)
        self.assertNotIn("app.tar.gz", page)

    def test_a_list_for_another_tag_is_refused(self) -> None:
        r = run("v0.9.4", sums(NAMES), self.out)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Batonly_0.9.4_universal.dmg", r.stderr)
        self.assertFalse(self.out.exists())

    def test_a_file_that_isnt_text_or_isnt_there_is_an_error_line(self) -> None:
        r = run(TAG, b"\xff\xfe\x00 not a list", self.out)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(r.stderr.startswith("error:"), r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        r = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), TAG, str(self.out.parent / "nope"), str(self.out)],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(r.stderr.startswith("error:"), r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertFalse(self.out.exists())

    def test_an_output_folder_with_something_in_it_is_left_alone(self) -> None:
        self.out.mkdir()
        (self.out / "index.html").write_text("an earlier beta")
        r = run(TAG, sums(NAMES), self.out)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("already exists", r.stderr)
        self.assertEqual((self.out / "index.html").read_text(), "an earlier beta")
        self.assertEqual(sorted(p.name for p in self.out.parent.iterdir()), ["SHA256SUMS", "site"])
        # An empty folder is fine, and nothing is left beside it.
        (self.out / "index.html").unlink()
        self.assertEqual(run(TAG, sums(NAMES), self.out).returncode, 0)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["_headers", "index.html"])
        self.assertEqual(sorted(p.name for p in self.out.parent.iterdir()), ["SHA256SUMS", "site"])

    def test_an_output_folder_that_cant_be_read_is_an_error_line(self) -> None:
        if os.name != "posix" or os.geteuid() == 0:
            self.skipTest("this user ignores folder modes")
        self.out.mkdir()
        self.out.chmod(0o000)
        self.addCleanup(self.out.chmod, 0o755)
        r = run(TAG, sums(NAMES), self.out)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(r.stderr.startswith("error: can't write"), r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_the_windows_way_of_placing_the_folder(self) -> None:
        spec = importlib.util.spec_from_file_location("download_page", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for windows in (True, False) if os.name == "posix" else (True,):
            base = Path(self.tmp.name) / f"place-{windows}"
            tmp, out = base / "tmp", base / "out"
            tmp.mkdir(parents=True)
            (tmp / "index.html").write_text("new")
            out.mkdir()
            module.place(tmp, out, windows=windows)
            self.assertEqual((out / "index.html").read_text(), "new")
            self.assertFalse(tmp.exists())
        # A failed rename: the POSIX way leaves the empty folder and never
        # removes it; the Windows way has removed it, and says so.
        for windows in (True, False) if os.name == "posix" else (True,):
            base = Path(self.tmp.name) / f"fail-{windows}"
            tmp, out = base / "tmp", base / "out"
            tmp.mkdir(parents=True)
            out.mkdir()
            with mock.patch.object(module.os, "replace", side_effect=PermissionError(13, "no", str(tmp))):
                with self.assertRaises(OSError) as raised:
                    module.place(tmp, out, windows=windows)
            self.assertIs(type(raised.exception), PermissionError)
            self.assertEqual(raised.exception.errno, 13)
            self.assertEqual(raised.exception.filename, str(tmp))
            self.assertEqual(out.exists(), not windows)
            self.assertEqual("removed first" in str(raised.exception), windows)
        # An error that carries no message: where the note is added it gets fixed words in the message's place;
        # where it isn't, the message stays missing.
        for windows in (True, False) if os.name == "posix" else (True,):
            base = Path(self.tmp.name) / f"fail-no-message-{windows}"
            tmp, out = base / "tmp", base / "out"
            tmp.mkdir(parents=True)
            out.mkdir()
            with mock.patch.object(module.os, "replace", side_effect=PermissionError(13, None, str(tmp))):
                with self.assertRaises(PermissionError) as raised:
                    module.place(tmp, out, windows=windows)
            note = raised.exception.strerror
            if windows:
                self.assertTrue(note.startswith("the rename failed ("), note)
                self.assertIn("removed first", note)
            else:
                self.assertIsNone(note)
            self.assertEqual(raised.exception.errno, 13)
            self.assertEqual(raised.exception.filename, str(tmp))
            self.assertEqual(out.exists(), not windows)

    def test_the_files_are_readable_by_the_host(self) -> None:
        old = os.umask(0o077)
        try:
            self.assertEqual(run(TAG, sums(NAMES), self.out).returncode, 0)
        finally:
            os.umask(old)
        self.assertEqual(oct(self.out.stat().st_mode & 0o777), "0o755")
        for p in self.out.iterdir():
            self.assertEqual(oct(p.stat().st_mode & 0o777), "0o644", p.name)

    def test_the_files_are_utf8_with_unix_line_ends(self) -> None:
        self.assertEqual(run(TAG, sums(NAMES), self.out).returncode, 0)
        for p in self.out.iterdir():
            data = p.read_bytes()
            self.assertNotIn(b"\r", data, p.name)
            data.decode("utf-8")


if __name__ == "__main__":
    unittest.main()
