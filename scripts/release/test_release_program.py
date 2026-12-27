#!/usr/bin/env python3
"""Tests for how build-desktop.sh puts the `batonly` program into the apps (G5).

Run: python3 -I scripts/release/test_release_program.py

`build-desktop.sh compile <platform>` runs in a made-up repository, with a
stand-in for pnpm that records its arguments. It needs `bash` and is skipped
on Windows. What is checked: the program is checked against BUILDINFO.txt,
copied to the name Tauri looks for, the overlay config is passed, Linux gets
neither, and every wrong input stops before Tauri runs.
"""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
OVERLAY = REPO / "apps/desktop/src-tauri/tauri.bundle-program.conf.json"
PNPM = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_LOG"
case "$*" in
  *"tauri build"*) mkdir -p "$FAKE_APP_DIR"; printf 'batonly-update-channel:beta' > "$FAKE_APP_DIR/$FAKE_APP" ;;
esac
"""


# The version resource the icon's build.rs links in (#1316), as the scan looks for it.
ICON_RESOURCE = (
    "VS_VERSION_INFO".encode("utf-16-le") + (0xFEEF04BD).to_bytes(4, "little")
    + "FileDescription".encode("utf-16-le") + b"\x00\x00" + "Batonly sharing".encode("utf-16-le")
)


@unittest.skipUnless(os.name != "nt" and shutil.which("bash"), "needs bash")
class ProgramInTheApp(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        (self.repo / "scripts/release").mkdir(parents=True)
        shutil.copy(HERE / "build-desktop.sh", self.repo / "scripts/release/build-desktop.sh")
        # The sharing icon's scan (#1316) and what it reads.
        (self.repo / "scripts/ci").mkdir(parents=True)
        shutil.copy(HERE.parent / "ci/scan-sharing-icon.py", self.repo / "scripts/ci/scan-sharing-icon.py")
        shutil.copy(HERE.parents[1] / "Cargo.toml", self.repo / "Cargo.toml")
        (self.repo / "apps/desktop").mkdir(parents=True)
        (self.tmp / "bin").mkdir()
        pnpm = self.tmp / "bin/pnpm"
        pnpm.write_text(PNPM)
        pnpm.chmod(pnpm.stat().st_mode | stat.S_IXUSR)
        self.log = self.tmp / "pnpm.log"
        self.program = self.tmp / "program"
        self.program.mkdir()

    def make_program(self, name: str, data: bytes = b"the program", recorded: bytes | None = b"the program") -> None:
        (self.program / name).write_bytes(data)
        if recorded is not None:
            sha = hashlib.sha256(recorded).hexdigest()
            (self.program / "BUILDINFO.txt").write_text(f"unsigned_sha256:\n  {sha}  {name}\n")

    def compile(self, platform: str, *, program: bool = True) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k not in ("BATONLY_PROGRAM_DIR", "RUST_TOOLCHAIN")}
        env["PATH"] = f"{self.tmp / 'bin'}{os.pathsep}{env['PATH']}"
        env["BATONLY_UPDATE_CHANNEL"] = "beta"
        env["FAKE_LOG"] = str(self.log)
        target = {
            "macos-universal": ("target/universal-apple-darwin/release", "batonly-desktop"),
            "windows-x86_64": ("target/release", "batonly-desktop.exe"),
            "linux-x86_64": ("target/release", "batonly-desktop"),
        }[platform]
        env["FAKE_APP_DIR"] = str(self.repo / target[0])
        env["FAKE_APP"] = target[1]
        if program:
            env["BATONLY_PROGRAM_DIR"] = str(self.program)
        return subprocess.run(
            ["bash", str(self.repo / "scripts/release/build-desktop.sh"), "compile", platform],
            env=env, cwd=self.tmp, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        )

    def placed(self) -> list[str]:
        d = self.repo / "target/bundle-program"
        return sorted(p.name for p in d.iterdir()) if d.exists() else []

    def build_line(self) -> str:
        return next(line for line in self.log.read_text().splitlines() if "tauri build" in line)

    def test_the_overlay_adds_only_the_program(self) -> None:
        data = json.loads(OVERLAY.read_text())
        self.assertEqual(set(data) - {"$schema"}, {"bundle"})
        self.assertEqual(data["bundle"], {"externalBin": ["../../../target/bundle-program/batonly"]})
        # The checked-in config does not name it: ordinary builds need no program.
        self.assertNotIn("externalBin", (REPO / "apps/desktop/src-tauri/tauri.conf.json").read_text())

    def test_macos_places_the_program_by_target_triple_and_passes_the_overlay(self) -> None:
        self.make_program("batonly")
        done = self.compile("macos-universal")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.placed(), ["batonly-aarch64-apple-darwin", "batonly-universal-apple-darwin", "batonly-x86_64-apple-darwin"])
        placed = self.repo / "target/bundle-program/batonly-universal-apple-darwin"
        self.assertEqual(placed.read_bytes(), b"the program")
        self.assertTrue(os.access(placed, os.X_OK))
        self.assertIn("--config src-tauri/tauri.bundle-program.conf.json", self.build_line())

    def test_macos_places_only_copies_of_the_recorded_program(self) -> None:
        """Files named for an architecture in the program folder are never
        used: all three placed names are copies of the one `batonly`
        BUILDINFO.txt records (Tauri's per-architecture compile wants the
        names; the app gets the universal one)."""
        self.make_program("batonly")
        for extra in ("batonly-aarch64-apple-darwin", "batonly-x86_64-apple-darwin", "batonly-universal-apple-darwin"):
            (self.program / extra).write_bytes(b"not the program")
        done = self.compile("macos-universal")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.placed(), ["batonly-aarch64-apple-darwin", "batonly-universal-apple-darwin", "batonly-x86_64-apple-darwin"])
        for name in self.placed():
            self.assertEqual((self.repo / "target/bundle-program" / name).read_bytes(), b"the program")

    def test_macos_without_the_plain_program_stops_even_with_named_ones(self) -> None:
        shutil.rmtree(self.repo / "target", ignore_errors=True)
        (self.program / "batonly-universal-apple-darwin").write_bytes(b"the program")
        sha = hashlib.sha256(b"the program").hexdigest()
        (self.program / "BUILDINFO.txt").write_text(f"unsigned_sha256:\n  {sha}  batonly-universal-apple-darwin\n")
        done = self.compile("macos-universal")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.placed(), [])
        self.assertFalse(self.log.exists())

    def make_windows_programs(self, *, windowless_recorded: bytes = b"the program", icon: bytes = b"the program" + ICON_RESOURCE) -> None:
        lines = "unsigned_sha256:\n"
        for name, data, recorded in (
            ("batonly.exe", b"the program", b"the program"),
            ("batonly-connectorw.exe", b"the program", windowless_recorded),
            ("batonly-sharing.exe", icon, icon),
        ):
            (self.program / name).write_bytes(data)
            lines += f"  {hashlib.sha256(recorded).hexdigest()}  {name}\n"
        (self.program / "BUILDINFO.txt").write_text(lines)

    def test_windows_places_the_three_programs_and_passes_its_overlay(self) -> None:
        self.make_windows_programs()
        done = self.compile("windows-x86_64")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.placed(), [
            "batonly-connectorw-x86_64-pc-windows-msvc.exe",
            "batonly-sharing-x86_64-pc-windows-msvc.exe",
            "batonly-x86_64-pc-windows-msvc.exe",
        ])
        self.assertIn("batonly-sharing.exe", done.stderr + done.stdout)
        self.assertIn("--config src-tauri/tauri.bundle-program-windows.conf.json", self.build_line())

    def test_a_sharing_icon_without_its_version_resource_places_nothing(self) -> None:
        """#1316: the scan proves build.rs's version resource is in the shipped bytes."""
        self.make_windows_programs(icon=b"MZ the program without a resource")
        done = self.compile("windows-x86_64")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("no version resource", done.stderr)
        self.assertIn("batonly-sharing.exe holds what the sharing icon must not", done.stderr)
        self.assertEqual(self.placed(), [])
        self.assertFalse(self.log.exists())

    def test_a_sharing_icon_with_a_key_string_or_another_crate_in_it_places_nothing(self) -> None:
        """#1316: the scan runs on the exact bytes that ship, recorded or not."""
        for planted in (
            ICON_RESOURCE + b"MZ ... -----BEGIN OPENSSH PRIVATE KEY----- ...",
            ICON_RESOURCE + "batonly: this device's secret keys were moved to the OS key store".encode("utf-16-le"),
            ICON_RESOURCE + b"MZ crates/batonly-core/src/crypto.rs",
        ):
            with self.subTest(planted=planted[:30]):
                shutil.rmtree(self.repo / "target", ignore_errors=True)
                self.make_windows_programs(icon=planted)
                done = self.compile("windows-x86_64")
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("batonly-sharing.exe holds what the sharing icon must not", done.stderr)
                self.assertEqual(self.placed(), [])
                self.assertFalse(self.log.exists())

    def test_a_windowless_program_that_is_not_the_recorded_one_places_nothing(self) -> None:
        self.make_windows_programs(windowless_recorded=b"another")
        done = self.compile("windows-x86_64")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("batonly-connectorw.exe in", done.stderr)
        self.assertEqual(self.placed(), [])
        self.assertFalse(self.log.exists())

    def test_the_windows_overlay_and_installer_fragment_agree(self) -> None:
        src = REPO / "apps/desktop/src-tauri"
        bundle = json.loads((src / "tauri.bundle-program-windows.conf.json").read_text())["bundle"]
        self.assertEqual(bundle["externalBin"], [
            "../../../target/bundle-program/batonly",
            "../../../target/bundle-program/batonly-connectorw",
            "../../../target/bundle-program/batonly-sharing",
        ])
        wix = bundle["windows"]["wix"]
        ns = {"w": "http://schemas.microsoft.com/wix/2006/wi"}
        root = ElementTree.parse(src / wix["fragmentPaths"][0]).getroot()
        self.assertEqual([c.get("Id") for c in root.iterfind(".//w:Component", ns)], wix["componentRefs"])
        every = {a.get("Id"): a for a in root.iterfind(".//w:CustomAction", ns)}
        # #1494: two actions only set the words of message 1722; the rest run
        # the program.
        words = {k: a for k, a in every.items() if a.get("Property") == "BATONLY_ERROR_1722"}
        self.assertEqual(set(words), {"BatonlyStopRefusalWords", "BatonlyPlainErrorWords"})
        # And one sets the UILevel "stop" gets: the real one only in the app's
        # own update (msiexec /passive shows no error box), else 2.
        own_box = every["BatonlyStopOwnBox"]
        self.assertEqual((own_box.get("Property"), own_box.get("Value")), ("BATONLY_STOP_UI", "[UILevel]"))
        stop_ui = root.find(".//w:Property[@Id='BATONLY_STOP_UI']", ns)
        self.assertEqual(stop_ui.get("Value"), "2")
        # C109 (#1943): one action turns the close-app ask off for the app's
        # own update; the property defaults to 1 (close on a manual install).
        no_close = every["BatonlyNoCloseApp"]
        self.assertEqual(
            (no_close.get("Property"), no_close.get("Value")),
            ("BATONLY_CLOSE_APP", "0"),
        )
        close_app = root.find(".//w:Property[@Id='BATONLY_CLOSE_APP']", ns)
        self.assertEqual(close_app.get("Value"), "1")
        actions = {k: a for k, a in every.items() if k not in words and k not in {"BatonlyStopOwnBox", "BatonlyNoCloseApp"}}
        for name, a in actions.items():
            self.assertEqual(a.get("BinaryKey"), "BatonlyConnectorW", name)
            # Only a connector that is still running stops an installation.
            returns = "check" if name == "BatonlyTaskStop" else "ignore"
            self.assertEqual((a.get("Execute"), a.get("Return")), ("immediate", returns), name)
        custom = list(root.iterfind(".//w:InstallExecuteSequence/w:Custom", ns))
        when = {c.get("Action"): c.text for c in custom}
        self.assertEqual(set(when), set(every))
        # A refused "stop" is told in message 1722, in Batonly's words, set
        # just before it under the same condition and set back to the
        # generic words just after it succeeds; nothing else of ours sets it.
        error = root.findall(".//w:UI/w:Error", ns)
        self.assertEqual([(e.get("Id"), e.text) for e in error], [("1722", "[BATONLY_ERROR_1722]")])
        place = {c.get("Action"): (c.get("Before"), c.get("After")) for c in custom}
        self.assertEqual(place["BatonlyStopRefusalWords"], ("BatonlyTaskStop", None))
        self.assertEqual(place["BatonlyPlainErrorWords"], (None, "BatonlyTaskStop"))
        for name in words:
            self.assertEqual(when[name], when["BatonlyTaskStop"], name)
        self.assertEqual(place["BatonlyStopOwnBox"], ("BatonlyStopRefusalWords", None))
        self.assertEqual(when["BatonlyStopOwnBox"], "(NOT UPGRADINGPRODUCTCODE) AND BATONLY_APP_UPDATE")
        self.assertEqual(place["BatonlyNoCloseApp"], ("BatonlyTaskStop", None))
        self.assertEqual(when["BatonlyNoCloseApp"], "BATONLY_APP_UPDATE")
        updater = json.loads((src / "tauri.conf.json").read_text())["plugins"]["updater"]["windows"]
        self.assertEqual(updater, {"installMode": "passive", "installerArgs": ["BATONLY_APP_UPDATE=1"]})
        self.assertEqual(
            words["BatonlyStopRefusalWords"].get("Value"),
            "Batonly is still sharing an agent on this computer, so it can't be removed or "
            "updated yet. Turn sharing off in Batonly in every account on this computer that "
            "shares, then try again. For another account, sign in to it or ask the person who "
            "uses it.\r\n\r\n"
            "Details: [LocalAppDataFolder]BatonlyConnector\\installer.log",
        )
        generic = (
            "There is a problem with this Windows Installer package. A program run as part "
            "of the setup did not finish as expected. Contact your support personnel or "
            "package vendor."
        )
        self.assertEqual(words["BatonlyPlainErrorWords"].get("Value"), generic)
        default = root.find(".//w:Property[@Id='BATONLY_ERROR_1722']", ns)
        self.assertEqual(default.get("Value"), generic)
        self.assertEqual(
            {k: actions[k].get("ExeCommand") for k in actions},
            {
                "BatonlyTaskStop": "--installer stop [BATONLY_STOP_UI] [BATONLY_CLOSE_APP]",
                "BatonlyTaskFresh": "--installer fresh",
                "BatonlyTaskStart": "--installer start",
                "BatonlyTaskRemove": "--installer remove [UILevel]",
            },
        )
        # #1319: the installer registers no task (the first "Turn on" in each
        # account does); its steps only stop, switch off, start or remove.
        self.assertEqual(
            {c.split()[1] for c in (a.get("ExeCommand") for a in actions.values())},
            {"stop", "fresh", "start", "remove"},
        )
        # An upgrade does not remove the task, and does not switch it off.
        self.assertIn("NOT UPGRADINGPRODUCTCODE", when["BatonlyTaskRemove"])
        self.assertIn("NOT WIX_UPGRADE_DETECTED", when["BatonlyTaskFresh"])
        self.assertIn("NOT Installed", when["BatonlyTaskFresh"])
        # The installation's mark: kept while the program is there, new when
        # it is not.
        mark = root.find(".//w:IniFile", ns)
        self.assertEqual((mark.get("Name"), mark.get("Value")), ("install-mark.ini", "[BATONLY_MARK]"))
        new_mark = root.find(".//w:SetProperty[@Id='BATONLY_MARK']", ns)
        self.assertIn("NOT BATONLY_PROGRAM_THERE", new_mark.text)

    def test_the_installers_close_targets_the_desktop_app_program(self) -> None:
        """C109 follow-up: the stop step ends an older app by the full path of
        this install's desktop app — the install folder plus `batonly-desktop.exe`
        (DESKTOP_APP), the program the sharing icon launches — so the end
        reaches only the right program, never the `batonly.exe` command-line
        program."""
        src = (REPO / "crates/batonly-connector/src/service/windows.rs").read_text()
        m = re.search(r'const DESKTOP_APP: &str = "([^"]+)";', src)
        self.assertIsNotNone(m, "the connector names the desktop app it closes")
        self.assertEqual(m.group(1), "batonly-desktop.exe")
        # The same program the sharing icon launches.
        icon = (REPO / "crates/batonly-sharing-icon/src/launch.rs").read_text()
        im = re.search(r'pub const APP_EXE: &str = "([^"]+)";', icon)
        self.assertIsNotNone(im, "the sharing icon names the desktop app")
        self.assertEqual(im.group(1), "batonly-desktop.exe")

    def test_wix_gets_only_variables_the_bundler_passes_on(self) -> None:
        # tauri-bundler runs candle and light with the environment cleared but
        # for SYSTEMROOT, TMP, TEMP and names that start with TAURI.
        script = (HERE / "build-desktop.sh").read_text()
        used = [
            name
            for wxs in (REPO / "apps/desktop/src-tauri/windows").glob("*.wxs")
            for name in re.findall(r"\$\(env\.([A-Za-z0-9_]+)\)", wxs.read_text())
        ]
        self.assertTrue(used)
        for name in used:
            self.assertTrue(name.startswith("TAURI"), name)
            self.assertIn(f"export {name}\n", script)
            # Set from the checked copy before it is exported, with no
            # fallback that would let the job's own value stand (#1222 X-N1).
            first = re.search(rf'^\s*{name}="\$\{{dest\}}/', script, re.M)
            self.assertIsNotNone(first, name)
            # Nor an `if` just above that would skip the assignment.
            above = script[: first.start()].rstrip("\n").split("\n")[-1]
            self.assertNotRegex(above, r"^\s*if\b.*\b%s\b" % name)
            self.assertLess(first.start(), script.index(f"export {name}\n"))
            self.assertNotRegex(script, rf"\$\{{{name}:?[-=]")

    def test_linux_gets_no_program_and_no_overlay(self) -> None:
        done = self.compile("linux-x86_64", program=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.placed(), [])
        self.assertNotIn("--config", self.build_line())

    def test_a_program_that_is_not_the_recorded_one_stops_before_tauri(self) -> None:
        self.make_program("batonly", data=b"swapped", recorded=b"the program")
        done = self.compile("macos-universal")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("isn't the one BUILDINFO.txt records", done.stderr)
        self.assertFalse(self.log.exists())

    def test_missing_pieces_stop_before_tauri(self) -> None:
        cases = {
            "no folder named": lambda: self.compile("macos-universal", program=False),
            "no program": lambda: self.compile("macos-universal"),
        }
        done = cases["no folder named"]()
        self.assertIn("BATONLY_PROGRAM_DIR must name", done.stderr)
        self.assertNotEqual(done.returncode, 0)
        done = cases["no program"]()
        self.assertIn("no batonly (a plain file)", done.stderr)
        self.make_program("batonly", recorded=None)
        done = self.compile("macos-universal")
        self.assertIn("no BUILDINFO.txt", done.stderr)
        (self.program / "BUILDINFO.txt").write_text("unsigned_sha256:\n  nothing\n")
        done = self.compile("macos-universal")
        self.assertIn("no single SHA-256 line", done.stderr)
        self.assertFalse(self.log.exists())

    def test_a_link_in_place_of_the_program_is_refused(self) -> None:
        (self.tmp / "elsewhere").write_bytes(b"the program")
        (self.program / "batonly").symlink_to(self.tmp / "elsewhere")
        sha = hashlib.sha256(b"the program").hexdigest()
        (self.program / "BUILDINFO.txt").write_text(f"unsigned_sha256:\n  {sha}  batonly\n")
        done = self.compile("macos-universal")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("no batonly (a plain file)", done.stderr)


if __name__ == "__main__":
    unittest.main()
