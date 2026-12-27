#!/usr/bin/env python3
"""Tests for the channel checks of updater.py and verify-release.py (#404).

Run: python3 -I scripts/release/test_release_channel.py

The first part needs nothing: the channel build.sh records in BUILDINFO.txt,
the marker of the channel the desktop app was compiled for, read from the
macOS update package and the .deb, and the Windows desktop job's channel file
(desktop-channel-windows.txt, which stands in for the .msi nothing can open).

The second part runs `build-desktop.sh bundle windows-x86_64` in a made-up
repository, with a stand-in for the Tauri CLI, to see the channel file it
writes. It needs `bash` and is skipped on Windows.

The third part runs the scripts as a release does (package.py, minisign,
updater.py, verify-release.py) on a made-up release, once per channel, and
then with one thing wrong at a time: a package signed for the other channel,
binaries compiled for the other channel, a Windows channel file that is
missing, unsigned, changed, malformed or for the other channel, no channel
given, and a SHA256SUMS signature without a signing time or with a malformed
or far-future one (SC-07). It needs the `minisign` command and is skipped without it; with
BATONLY_REQUIRE_MINISIGN=1 (CI sets it) it fails instead. Every key is a
throwaway one made for the test; no real key is read.
"""

import gzip
import hashlib
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
COMMIT = "0123456789abcdef0123456789abcdef01234567"
VERSION = "0.9.3"
EPOCH = "1794587655"
# The signing time of SHA256SUMS (SC-07): a day after EPOCH, in the past.
SIGNING_TIME = "1794674055"


def load(channel: str):
    spec = importlib.util.spec_from_file_location("verify_release", HERE / "verify-release.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {"BATONLY_UPDATE_CHANNEL": channel}):
        spec.loader.exec_module(module)
    return module


vr = load("stable")


def load_updater():
    spec = importlib.util.spec_from_file_location("updater", HERE / "updater.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PackageSigningTime(unittest.TestCase):
    """updater.py stamps packages with the run's SIGNING_TIME (SHA256SUMS's);
    a missing or malformed value stops it, with no fallback."""

    def stamp(self, env: dict[str, str]) -> int:
        updater = load_updater()
        keep = {k: v for k, v in os.environ.items() if k not in ("SIGNING_TIME", "SOURCE_DATE_EPOCH")}
        with mock.patch.dict(os.environ, {**keep, **env}, clear=True):
            return updater.signing_time()

    def test_the_run_s_signing_time_is_used(self) -> None:
        self.assertEqual(self.stamp({"SIGNING_TIME": SIGNING_TIME, "SOURCE_DATE_EPOCH": EPOCH}), int(SIGNING_TIME))
        self.assertEqual(self.stamp({"SIGNING_TIME": SIGNING_TIME}), int(SIGNING_TIME))

    def test_a_missing_or_malformed_time_stops_it(self) -> None:
        # Missing: no fallback to the commit time or the clock.
        for env in ({}, {"SOURCE_DATE_EPOCH": EPOCH}, {"SIGNING_TIME": "", "SOURCE_DATE_EPOCH": EPOCH}):
            with self.subTest(env=env), self.assertRaises(SystemExit):
                self.stamp(env)
        for value in ("0", "01794674055", "-1", "1.5", "17946 74055", "١٧٩٤"):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                self.stamp({"SIGNING_TIME": value})


def marker(channel: str) -> bytes:
    return f"batonly-update-channel:{channel}".encode()


def app_binary(*channels: str) -> bytes:
    """Stand-in for the compiled app: bytes with the given channels' markers."""
    return b"\x7fELF\x00" + b"".join(b"\x00pad\x00" + marker(c) for c in channels) + b"\x00end"


def tar_gz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def ar(members: list[tuple[str, bytes]]) -> bytes:
    out = b"!<arch>\n"
    for name, data in members:
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}".encode() + b"`\n" + data
        out += b"\n" * (len(data) & 1)
    return out


def app_tar_gz(*channels: str) -> bytes:
    return tar_gz(
        {
            "Batonly.app/Contents/Info.plist": b"<plist/>",
            "Batonly.app/Contents/MacOS/batonly-desktop": app_binary(*channels),
        }
    )


def deb(*channels: str, data_name: str = "data.tar.gz") -> bytes:
    return ar(
        [
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", tar_gz({"control": b"Package: batonly\n"})),
            (data_name, tar_gz({"usr/bin/batonly-desktop": app_binary(*channels), "usr/share/doc/x": b"odd"})),
        ]
    )


WINDOWS_FILE = "desktop-channel-windows.txt"
# For EndToEnd.release: the file as build-desktop.sh writes it for the
# release's own channel.
AS_BUILT = b"\x00as built\x00"
MSI = f"Batonly_{VERSION}_x64_en-US.msi"


def windows_file(channel: str) -> bytes:
    """desktop-channel-windows.txt as build-desktop.sh writes it."""
    return f"update_channel: {channel}\n".encode()


# Not the one line, each for its own reason.
MALFORMED_WINDOWS_FILES = (
    b"",
    b"\n",
    b"update_channel: stable",  # no newline
    b"update_channel: stable\r\n",
    b"update_channel: stable\n\n",
    b"\nupdate_channel: stable\n",
    b"update_channel: stable\nupdate_channel: stable\n",
    b"update_channel: stable\nupdate_channel: beta\n",
    b"update_channel: beta\nupdate_channel: stable\n",
    b" update_channel: stable\n",
    b"update_channel:stable\n",
    b"update_channel:  stable\n",
    b"update_channel: stable \n",
    b"update_channel: Stable\n",
    b"update_channel: nightly\n",
    b"update_channel: \n",
    b"channel: stable\n",
    b"\xef\xbb\xbfupdate_channel: stable\n",  # a byte order mark
    "update_channel: stable\n".encode("utf-16"),
    b"update_channel: stable\n" + b"x" * 100,
    b"update_channel: stable\x00\n",
)


def buildinfo(*channels: str) -> str:
    lines = ["target: x86_64-unknown-linux-gnu", f"commit: {COMMIT}", f"source_date_epoch: {EPOCH}"]
    lines += [f"update_channel: {c}" for c in channels]
    lines += ["rustc: rustc 1.99.1", "unsigned_sha256:", "  00  batonly"]
    return "\n".join(lines) + "\n"


class BuildinfoChannel(unittest.TestCase):
    def test_reads_the_one_update_channel_line(self) -> None:
        self.assertEqual(vr.buildinfo_channel(buildinfo("stable")), "stable")
        self.assertEqual(vr.buildinfo_channel(buildinfo("beta")), "beta")

    def test_missing_repeated_or_malformed_is_none(self) -> None:
        self.assertIsNone(vr.buildinfo_channel(buildinfo()))
        self.assertIsNone(vr.buildinfo_channel(buildinfo("beta", "beta")))
        self.assertIsNone(vr.buildinfo_channel(buildinfo("stable", "beta")))
        self.assertIsNone(vr.buildinfo_channel("update_channel:beta\n"))
        self.assertIsNone(vr.buildinfo_channel(""))
        # Only at the start of a line.
        self.assertIsNone(vr.buildinfo_channel("  update_channel: beta\n"))

    def test_the_value_is_taken_exactly(self) -> None:
        # Whatever isn't exactly the channel's name won't equal it.
        self.assertEqual(vr.buildinfo_channel("update_channel: beta \n"), "beta ")
        self.assertEqual(vr.buildinfo_channel("update_channel: beta\r\n"), "beta\r")
        self.assertEqual(vr.buildinfo_channel("update_channel: \n"), "")

    def test_build_sh_writes_that_line_and_requires_the_channel(self) -> None:
        text = (HERE / "build.sh").read_text()
        self.assertIn('echo "update_channel: ${BATONLY_UPDATE_CHANNEL}"', text)
        self.assertNotIn("BATONLY_UPDATE_CHANNEL:-stable", text)


class AppChannel(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def write(self, name: str, data: bytes) -> Path:
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def test_marked_channels(self) -> None:
        self.assertEqual(vr.marked_channels(app_binary("stable")), {"stable"})
        self.assertEqual(vr.marked_channels(app_binary("beta")), {"beta"})
        self.assertEqual(vr.marked_channels(app_binary("stable", "beta")), {"stable", "beta"})
        self.assertEqual(vr.marked_channels(app_binary()), set())
        self.assertEqual(vr.marked_channels(b"batonly-update-channel:nightly"), set())

    def test_the_marker_is_the_one_the_app_and_build_desktop_use(self) -> None:
        self.assertEqual(vr.CHANNEL_MARKER, "batonly-update-channel:")
        self.assertIn(vr.CHANNEL_MARKER, (HERE / "build-desktop.sh").read_text())
        updates = (HERE / "../../apps/desktop/src-tauri/src/updates.rs").read_text()
        for channel in ("stable", "beta"):
            self.assertIn(f'"{vr.CHANNEL_MARKER}{channel}"', updates)

    def test_reads_the_macos_update_package(self) -> None:
        for channels in (("stable",), ("beta",), ("stable", "beta"), ()):
            with self.subTest(channels=channels):
                path = self.write("Batonly_0.9.3_universal.app.tar.gz", app_tar_gz(*channels))
                self.assertEqual(vr.app_channels(path), set(channels))

    def test_reads_the_deb(self) -> None:
        for channels in (("stable",), ("beta",), ("stable", "beta"), ()):
            # Both spellings of an ar member name (GNU ar ends it with "/").
            for data_name in ("data.tar.gz", "data.tar.gz/"):
                with self.subTest(channels=channels, data_name=data_name):
                    path = self.write("Batonly_0.9.3_amd64.deb", deb(*channels, data_name=data_name))
                    self.assertEqual(vr.app_channels(path), set(channels))

    def test_a_package_that_cannot_be_read_stops(self) -> None:
        bad = {
            "Batonly_0.9.3_universal.app.tar.gz": [b"", b"not a tar", gzip.compress(b"not a tar either")],
            "Batonly_0.9.3_amd64.deb": [
                b"",
                b"not a deb",
                ar([("debian-binary", b"2.0\n")]),
                ar([("data.tar.gz", b"not a tar")]),
                deb("stable")[:-40],
                b"!<arch>\n" + b"data.tar.gz     " + b"x" * 44,
            ],
        }
        for name, cases in bad.items():
            for data in cases:
                with self.subTest(name=name, data=data[:24]):
                    with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                        vr.app_channels(self.write(name, data))

    def test_archive_buildinfo(self) -> None:
        root = f"batonly-{VERSION}-linux-x86_64"
        info = buildinfo("beta").encode()
        tgz = self.write(f"{root}.tar.gz", tar_gz({f"{root}/batonly": b"bin", f"{root}/BUILDINFO.txt": info}))
        self.assertEqual(vr.archive_buildinfo(tgz), info.decode())
        wroot = f"batonly-{VERSION}-windows-x86_64"
        zpath = self.tmp / f"{wroot}.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            z.writestr(f"{wroot}/batonly.exe", b"bin")
            z.writestr(f"{wroot}/BUILDINFO.txt", info)
        self.assertEqual(vr.archive_buildinfo(zpath), info.decode())
        # None, one under another folder, or two: refused.
        for files in (
            {f"{root}/batonly": b"bin"},
            {f"other/BUILDINFO.txt": info},
            {"BUILDINFO.txt": info},
        ):
            with self.subTest(files=sorted(files)):
                path = self.write(f"{root}.tar.gz", tar_gz(files))
                with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                    vr.archive_buildinfo(path)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for _ in range(2):
                member = tarfile.TarInfo(f"{root}/BUILDINFO.txt")
                member.size = len(info)
                tar.addfile(member, io.BytesIO(info))
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
            vr.archive_buildinfo(self.write(f"{root}.tar.gz", buf.getvalue()))
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
            vr.archive_buildinfo(self.write(f"{root}.tar.gz", b"not an archive"))


class WindowsChannelFile(unittest.TestCase):
    """verify-release.py's reading of desktop-channel-windows.txt, and its
    pairing with the Windows desktop package in SHA256SUMS."""

    def test_the_name_and_the_package_suffix(self) -> None:
        self.assertEqual(vr.WINDOWS_CHANNEL_FILE, WINDOWS_FILE)
        self.assertEqual(vr.WINDOWS_PACKAGE, ".msi")
        # A name SHA256SUMS may list (verify-release.py and the command line's
        # parser accept the same names).
        self.assertTrue(vr.NAME.match(WINDOWS_FILE))
        # The scripts that write it and list it call it the same.
        self.assertIn(f'WINDOWS_CHANNEL_FILE="{WINDOWS_FILE}"', (HERE / "build-desktop.sh").read_text())
        self.assertIn(WINDOWS_FILE, (HERE / "package.py").read_text())

    def test_reads_exactly_the_one_line(self) -> None:
        self.assertEqual(vr.windows_channel(windows_file("stable")), "stable")
        self.assertEqual(vr.windows_channel(windows_file("beta")), "beta")
        self.assertEqual(vr.windows_channel(b"update_channel: stable\n"), "stable")
        self.assertEqual(vr.windows_channel(b"update_channel: beta\n"), "beta")

    def test_anything_else_is_none(self) -> None:
        for data in MALFORMED_WINDOWS_FILES + tuple(d.replace(b"stable", b"beta") for d in MALFORMED_WINDOWS_FILES):
            with self.subTest(data=data):
                self.assertIsNone(vr.windows_channel(data))

    def test_a_package_and_the_file_come_together(self) -> None:
        digest = "0" * 64
        other = {f"batonly-{VERSION}-windows-x86_64.zip": digest, f"Batonly_{VERSION}_amd64.deb": digest}
        self.assertEqual(vr.windows_packages(other), [])
        self.assertEqual(vr.windows_packages({**other, MSI: digest, WINDOWS_FILE: digest}), [MSI])
        # Any .msi counts, whatever its name or the case of its suffix.
        for msi in (MSI, "other.msi", "Batonly_0.9.3_x64_en-US.MSI"):
            with self.subTest(msi=msi):
                self.assertEqual(vr.windows_packages({**other, msi: digest, WINDOWS_FILE: digest}), [msi])
                with self.assertRaises(SystemExit), mock.patch("sys.stderr") as err:
                    vr.windows_packages({**other, msi: digest})
                self.assertIn(f"but not {WINDOWS_FILE}", "".join(c.args[0] for c in err.write.call_args_list))
        with self.assertRaises(SystemExit), mock.patch("sys.stderr") as err:
            vr.windows_packages({**other, WINDOWS_FILE: digest})
        self.assertIn("but no Windows desktop package", "".join(c.args[0] for c in err.write.call_args_list))
        # Another spelling of the name is not the file.
        for name in ("Desktop-Channel-Windows.txt", "desktop-channel-windows.txt.bak", "x-desktop-channel-windows.txt"):
            with self.subTest(name=name):
                with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                    vr.windows_packages({**other, MSI: digest, name: digest})


# Stands in for `pnpm tauri bundle --bundles msi`: makes the .msi where
# Tauri's bundler does (the script runs it from apps/desktop). With
# FAKE_BUNDLER=fail it fails; with FAKE_BUNDLER=other-channel it also swaps
# the compiled app for one of another channel, as nothing should.
FAKE_PNPM = f"""#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == "tauri bundle --config src-tauri/tauri.bundle-program-windows.conf.json --bundles msi" ]] || {{ echo "unexpected: pnpm $*" >&2; exit 64; }}
[[ "${{FAKE_BUNDLER:-}}" != fail ]] || exit 1
mkdir -p ../../target/release/bundle/msi
printf msi >"../../target/release/bundle/msi/{MSI}"
if [[ "${{FAKE_BUNDLER:-}}" == other-channel ]]; then
  cp ../../other-app ../../target/release/batonly-desktop.exe
fi
"""


@unittest.skipUnless(os.name != "nt" and shutil.which("bash"), "needs bash")
class BuildDesktopWindowsFile(unittest.TestCase):
    """`build-desktop.sh bundle windows-x86_64` writes the channel file next
    to the .msi: run in a made-up repository, with FAKE_PNPM as the Tauri CLI."""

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
        (self.repo / "apps/desktop/node_modules").mkdir(parents=True)
        (self.repo / "target/release").mkdir(parents=True)
        (self.tmp / "bin").mkdir()
        pnpm = self.tmp / "bin/pnpm"
        pnpm.write_text(FAKE_PNPM)
        pnpm.chmod(pnpm.stat().st_mode | stat.S_IXUSR)
        self.out = self.tmp / "out"

    def bundle(self, channel: str | None, *, app: tuple[str, ...], faking: str = "") -> subprocess.CompletedProcess:
        (self.repo / "target/release/batonly-desktop.exe").write_bytes(app_binary(*app))
        env = {k: v for k, v in os.environ.items() if k not in ("BATONLY_UPDATE_CHANNEL", "RUST_TOOLCHAIN")}
        env["PATH"] = f"{self.tmp / 'bin'}{os.pathsep}{env['PATH']}"
        env["FAKE_BUNDLER"] = faking
        # The batonly program the installer carries (G5): checked against its BUILDINFO.txt.
        program = self.tmp / "program"
        program.mkdir(exist_ok=True)
        sha = hashlib.sha256(b"program").hexdigest()
        lines = "unsigned_sha256:\n"
        for name in ("batonly.exe", "batonly-connectorw.exe"):
            (program / name).write_bytes(b"program")
            lines += f"  {sha}  {name}\n"
        # The sharing icon with its version resource, as the scan wants it (#1316).
        icon = b"program" + "VS_VERSION_INFO".encode("utf-16-le") + (0xFEEF04BD).to_bytes(4, "little") \
            + "FileDescription".encode("utf-16-le") + b"\x00\x00" + "Batonly sharing".encode("utf-16-le")
        (program / "batonly-sharing.exe").write_bytes(icon)
        lines += f"  {hashlib.sha256(icon).hexdigest()}  batonly-sharing.exe\n"
        (program / "BUILDINFO.txt").write_text(lines)
        env["BATONLY_PROGRAM_DIR"] = str(program)
        if channel is not None:
            env["BATONLY_UPDATE_CHANNEL"] = channel
        return subprocess.run(
            ["bash", str(self.repo / "scripts/release/build-desktop.sh"), "bundle", "windows-x86_64", str(self.out)],
            env=env,
            cwd=self.tmp,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )

    def test_writes_the_one_line_for_the_channel_next_to_the_msi(self) -> None:
        for channel in ("stable", "beta"):
            with self.subTest(channel=channel):
                done = self.bundle(channel, app=(channel,))
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(sorted(p.name for p in self.out.iterdir()), [MSI, WINDOWS_FILE])
                data = (self.out / WINDOWS_FILE).read_bytes()
                self.assertEqual(data, f"update_channel: {channel}\n".encode())
                # What verify-release.py reads back.
                self.assertEqual(vr.windows_channel(data), channel)
                self.assertIn(f"wrote {WINDOWS_FILE} (update_channel: {channel})", done.stdout)

    def test_an_app_of_another_channel_gets_no_file(self) -> None:
        for channel, other in (("stable", "beta"), ("beta", "stable")):
            for app in ((other,), (), (channel, other)):
                with self.subTest(channel=channel, app=app):
                    # An earlier run's file, for this very channel, must not survive.
                    self.out.mkdir(exist_ok=True)
                    (self.out / WINDOWS_FILE).write_bytes(windows_file(channel))
                    done = self.bundle(channel, app=app)
                    self.assertNotEqual(done.returncode, 0, done.stdout)
                    self.assertFalse((self.out / WINDOWS_FILE).exists())

    def test_a_failed_bundle_leaves_no_file(self) -> None:
        self.out.mkdir()
        (self.out / WINDOWS_FILE).write_bytes(windows_file("stable"))
        done = self.bundle("stable", app=("stable",), faking="fail")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("tauri bundle failed", done.stderr)
        self.assertFalse((self.out / WINDOWS_FILE).exists())

    def test_the_app_is_checked_again_after_bundling(self) -> None:
        (self.repo / "other-app").write_bytes(app_binary("beta"))
        done = self.bundle("stable", app=("stable",), faking="other-channel")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("wasn't compiled for the stable channel", done.stderr)
        self.assertFalse((self.out / WINDOWS_FILE).exists())

    def test_no_channel_writes_nothing(self) -> None:
        for value in (None, "", "nightly"):
            with self.subTest(value=value):
                done = self.bundle(value, app=("stable",))
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assertIn("BATONLY_UPDATE_CHANNEL must be set", done.stderr)
                self.assertFalse((self.out / WINDOWS_FILE).exists())


def run(
    script: str, *args: object, channel: str | None, signing_time: str | None = SIGNING_TIME
) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("BATONLY_UPDATE_CHANNEL", "SIGNING_TIME")}
    env["SOURCE_DATE_EPOCH"] = EPOCH
    # As release.yml's package jobs have it: the run's signing time.
    if signing_time is not None:
        env["SIGNING_TIME"] = signing_time
    if channel is not None:
        env["BATONLY_UPDATE_CHANNEL"] = channel
    return subprocess.run(
        [sys.executable, "-I", str(HERE / script), *map(str, args)],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )


# CI sets BATONLY_REQUIRE_MINISIGN=1: without minisign the end-to-end tests
# then fail instead of being skipped, so the job can't pass without them.
REQUIRE_MINISIGN = os.environ.get("BATONLY_REQUIRE_MINISIGN") == "1"


@unittest.skipUnless(REQUIRE_MINISIGN or shutil.which("minisign"), "needs the minisign command")
class EndToEnd(unittest.TestCase):
    """A made-up release, through the scripts a release runs."""

    @classmethod
    def setUpClass(cls) -> None:
        if not shutil.which("minisign"):
            raise AssertionError("BATONLY_REQUIRE_MINISIGN=1, but there is no minisign command on PATH")
        cls.keys = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.keys)
        cls.pub, cls.key = cls.keys / "test.pub", cls.keys / "test.key"
        # A throwaway key without a password, as the release dry run makes.
        subprocess.run(
            ["minisign", "-G", "-W", "-p", str(cls.pub), "-s", str(cls.key)],
            stdin=subprocess.DEVNULL,
            check=True,
            capture_output=True,
        )

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def release(
        self,
        channel: str,
        *,
        built: str | None = None,
        app: tuple[str, ...] | None = None,
        deb_app: tuple[str, ...] | None = None,
        signed_as: str | None = None,
        sums_as: str | None = None,
        windows: bytes | None = AS_BUILT,
        stamped: str = SIGNING_TIME,
    ) -> Path:
        """A `channel` release in a new folder, made by package.py and
        updater.py. The keyword arguments make one part belong to another
        channel: the BUILDINFO.txt of the archives (`built`), the markers in
        the app of the macOS package (`app`) and of the .deb (`deb_app`), the
        channel updater.py signs the packages for (`signed_as`; the manifest
        is then renamed to `channel`'s), the SHA256SUMS comment (`sums_as`).
        `windows` is the Windows job's channel file as the package job gets
        it, next to the .msi: other bytes than build-desktop.sh's, or None
        for no file."""
        built = channel if built is None else built
        app = (channel,) if app is None else app
        deb_app = (channel,) if deb_app is None else deb_app
        signed_as = signed_as or channel
        windows = windows_file(channel) if windows is AS_BUILT else windows
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        dist, installers, out = work / "dist", work / "installers", work / "out"
        for platform, exe in (("macos-universal", ""), ("linux-x86_64", ""), ("windows-x86_64", ".exe")):
            (dist / platform).mkdir(parents=True)
            (dist / platform / f"batonly{exe}").write_bytes(b"cli " + platform.encode())
            (dist / platform / "BUILDINFO.txt").write_text(buildinfo(built))
        installers.mkdir()
        (installers / f"Batonly_{VERSION}_universal.dmg").write_bytes(b"dmg")
        (installers / f"Batonly_{VERSION}_universal.app.tar.gz").write_bytes(app_tar_gz(*app))
        (installers / f"Batonly_{VERSION}_amd64.AppImage").write_bytes(b"appimage")
        (installers / f"Batonly_{VERSION}_amd64.deb").write_bytes(deb(*deb_app))
        (installers / MSI).write_bytes(b"msi")
        if windows is not None:
            (installers / WINDOWS_FILE).write_bytes(windows)
        packed = run("package.py", VERSION, EPOCH, dist, out, installers, channel=None)
        self.assertEqual(packed.returncode, 0, packed.stderr)
        self.sign_sums(out, sums_as or channel)
        base = f"https://github.com/rehatch-ai/batonly-releases/releases/download/v{VERSION}"
        signed = run("updater.py", VERSION, out, self.key, self.pub, base, channel=signed_as, signing_time=stamped)
        self.assertEqual(signed.returncode, 0, signed.stderr)
        names ={"stable": "latest.json", "beta": "latest-beta.json"}
        self.assertTrue((out / names[signed_as]).is_file())
        if signed_as != channel:
            (out / names[signed_as]).rename(out / names[channel])
        return out

    def sign_sums(self, out: Path, channel: str, signed: str = f"timestamp:{SIGNING_TIME}") -> None:
        """Sign SHA256SUMS as release.yml does for `channel`: `batonly`, the
        tag, the commit, ` beta` on beta, then `signed` (the signing time
        field; empty for none)."""
        comment = f"batonly v{VERSION} {COMMIT}" + (" beta" if channel == "beta" else "")
        comment += f" {signed}" if signed else ""
        subprocess.run(
            ["minisign", "-S", "-s", str(self.key), "-m", str(out / "SHA256SUMS"), "-t", comment],
            stdin=subprocess.DEVNULL,
            check=True,
            capture_output=True,
        )

    def verify(self, out: Path, channel: str | None) -> subprocess.CompletedProcess:
        listed = out.parent / "publish.txt"
        listed.unlink(missing_ok=True)
        result = run("verify-release.py", VERSION, out, self.pub, listed, channel=channel)
        # The list of files to publish exists only for a release that passed.
        self.assertEqual(listed.exists(), result.returncode == 0, result.stderr)
        return result

    def assertRefused(self, result: subprocess.CompletedProcess, why: str) -> None:
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(why, result.stderr)

    def test_a_release_passes_on_its_own_channel_only(self) -> None:
        for channel, other in (("stable", "beta"), ("beta", "stable")):
            with self.subTest(channel=channel):
                out = self.release(channel)
                good = self.verify(out, channel)
                self.assertEqual(good.returncode, 0, good.stderr)
                self.assertIn(f"batonly-{VERSION}-linux-x86_64.tar.gz: built for {channel}", good.stdout)
                self.assertIn(f"batonly-{VERSION}-windows-x86_64.zip: built for {channel}", good.stdout)
                self.assertIn(f"Batonly_{VERSION}_universal.app.tar.gz: app compiled for {channel}", good.stdout)
                self.assertIn(f"Batonly_{VERSION}_amd64.deb: app compiled for {channel}", good.stdout)
                self.assertIn(f"{WINDOWS_FILE}: Windows desktop app ({MSI}) compiled for {channel}", good.stdout)
                # The Windows channel file is in the signed list, with its
                # hash, and among the files to publish.
                digest = hashlib.sha256(windows_file(channel)).hexdigest()
                self.assertIn(f"{digest}  {WINDOWS_FILE}\n", (out / "SHA256SUMS").read_text())
                self.assertEqual((out / WINDOWS_FILE).read_bytes(), windows_file(channel))
                self.assertIn(f"{WINDOWS_FILE}\n", (out.parent / "publish.txt").read_text())
                self.assertNotEqual(self.verify(out, other).returncode, 0)

    def test_the_sums_signature_needs_a_good_signing_time(self) -> None:
        # SC-07: on both channels, the release above passes with its signing
        # time; without one, or with a malformed, zero or far-future one,
        # it is refused.
        far = str(int(time.time()) + 2 * 86400)
        for channel in ("stable", "beta"):
            out = self.release(channel)
            good = self.verify(out, channel)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertIn("SHA256SUMS.minisig: OK", good.stdout)
            self.assertIn("signed 2026-11-14T16:34:15Z", good.stdout)
            for signed, why in (
                ("", "isn't the"),
                ("timestamp:", "isn't the"),
                ("timestamp:0", "isn't the"),
                (f"timestamp:0{SIGNING_TIME}", "isn't the"),
                (f"timestamp:{SIGNING_TIME}.0", "isn't the"),
                (f"timestamp:{SIGNING_TIME} timestamp:{SIGNING_TIME}", "isn't the"),
                ("timestamp:1", "before 2026-01-01"),
                (f"timestamp:{far}", "past this computer's clock"),
            ):
                with self.subTest(channel=channel, signed=signed):
                    self.sign_sums(out, channel, signed)
                    self.assertRefused(self.verify(out, channel), why)

    def test_packages_are_signed_for_the_channel(self) -> None:
        import base64

        for channel, field in (("stable", False), ("beta", True)):
            out = self.release(channel)
            sigs = sorted(out.glob("Batonly_*.sig"))
            self.assertEqual(len(sigs), 4)
            for sig in sigs:
                comment = base64.b64decode(sig.read_text()).decode().split("\n")[2]
                with self.subTest(channel=channel, sig=sig.name):
                    # SHA256SUMS's signing time, not the commit's (SC-07):
                    # the desktop app and the CLI share one record of it.
                    self.assertTrue(comment.startswith(f"trusted comment: timestamp:{SIGNING_TIME}\t"))
                    self.assertIn(f"\tversion:{VERSION}", comment)
                    self.assertEqual(comment.endswith("\tchannel:beta"), field)
                    self.assertEqual("channel:" in comment, field)

    def test_a_package_signed_at_another_time_is_refused(self) -> None:
        # The packages stamped with the commit time (or any other) instead of
        # SHA256SUMS's signing time: the app and the CLI would disagree.
        for channel in ("stable", "beta"):
            for stamp in (EPOCH, str(int(SIGNING_TIME) + 1)):
                with self.subTest(channel=channel, stamp=stamp):
                    out = self.release(channel, stamped=stamp)
                    self.assertRefused(self.verify(out, channel), "isn't the release's signing time")

    def test_updater_stops_without_the_signing_time(self) -> None:
        out = self.release("stable")
        base = f"https://github.com/rehatch-ai/batonly-releases/releases/download/v{VERSION}"
        signed = run("updater.py", VERSION, out, self.key, self.pub, base, channel="stable", signing_time=None)
        self.assertRefused(signed, "SIGNING_TIME must be set")

    def test_a_beta_signed_package_cannot_be_in_a_stable_release(self) -> None:
        # Everything else stable: only the packages' signatures say beta.
        out = self.release("stable", signed_as="beta")
        self.assertRefused(self.verify(out, "stable"), "isn't a stable package's")

    def test_a_package_without_the_channel_cannot_be_in_a_beta(self) -> None:
        # Every stable app would install it.
        out = self.release("beta", signed_as="stable")
        self.assertRefused(self.verify(out, "beta"), "isn't a beta package's")

    def test_the_command_line_archives_must_be_built_for_the_channel(self) -> None:
        for channel, built in (("stable", "beta"), ("beta", "stable")):
            with self.subTest(channel=channel):
                out = self.release(channel, built=built)
                self.assertRefused(
                    self.verify(out, channel), f"BUILDINFO.txt says update_channel '{built}', but this is a {channel}"
                )

    def test_the_desktop_app_must_be_compiled_for_the_channel(self) -> None:
        for channel, other in (("stable", "beta"), ("beta", "stable")):
            for wrong in ((other,), (), (channel, other)):
                with self.subTest(channel=channel, wrong=wrong, package="app.tar.gz"):
                    out = self.release(channel, app=wrong)
                    self.assertRefused(self.verify(out, channel), "universal.app.tar.gz: the app inside was compiled for")
                with self.subTest(channel=channel, wrong=wrong, package="deb"):
                    out = self.release(channel, deb_app=wrong)
                    self.assertRefused(self.verify(out, channel), "amd64.deb: the app inside was compiled for")

    def test_a_windows_package_needs_its_channel_file(self) -> None:
        for channel in ("stable", "beta"):
            with self.subTest(channel=channel):
                out = self.release(channel, windows=None)
                self.assertNotIn(WINDOWS_FILE, (out / "SHA256SUMS").read_text())
                self.assertRefused(self.verify(out, channel), f"{MSI} but not {WINDOWS_FILE}")

    def test_the_windows_channel_file_must_be_in_the_signed_list(self) -> None:
        # In the folder, with the right line, but not in SHA256SUMS: nothing
        # signed says what it holds.
        for channel in ("stable", "beta"):
            with self.subTest(channel=channel):
                out = self.release(channel, windows=None)
                (out / WINDOWS_FILE).write_bytes(windows_file(channel))
                self.assertRefused(self.verify(out, channel), f"{MSI} but not {WINDOWS_FILE}")

    def test_the_windows_channel_file_must_have_its_signed_hash(self) -> None:
        for channel, other in (("stable", "beta"), ("beta", "stable")):
            # Signed as the other channel's, then swapped for this one's; and
            # the right one, then changed.
            for signed, swapped in ((windows_file(other), windows_file(channel)), (AS_BUILT, windows_file(other))):
                with self.subTest(channel=channel, swapped=swapped):
                    out = self.release(channel, windows=signed)
                    (out / WINDOWS_FILE).write_bytes(swapped)
                    self.assertRefused(self.verify(out, channel), f"{WINDOWS_FILE}: SHA-256 doesn't match")

    def test_a_listed_windows_channel_file_must_be_there(self) -> None:
        out = self.release("stable")
        (out / WINDOWS_FILE).unlink()
        self.assertRefused(self.verify(out, "stable"), f"files missing: ['{WINDOWS_FILE}']")

    def test_the_windows_app_must_be_compiled_for_the_channel(self) -> None:
        # The Windows job ran with the other channel; everything else is right.
        for channel, other in (("stable", "beta"), ("beta", "stable")):
            with self.subTest(channel=channel):
                out = self.release(channel, windows=windows_file(other))
                self.assertRefused(
                    self.verify(out, channel),
                    f"{WINDOWS_FILE}: the Windows desktop app ({MSI}) was compiled for {other}, "
                    f"but this is a {channel} release",
                )

    def test_the_windows_channel_file_must_be_exactly_the_one_line(self) -> None:
        # A few of MALFORMED_WINDOWS_FILES (WindowsChannelFile tries them all).
        few = (b"", b"update_channel: stable", b"update_channel: stable\r\n", b"update_channel: nightly\n")
        both = b"update_channel: stable\nupdate_channel: beta\n"
        for channel in ("stable", "beta"):
            for data in (*few, both, both[23:] + both[:23]):
                self.assertIn(data, MALFORMED_WINDOWS_FILES)
                data = data.replace(b"stable", channel.encode())
                with self.subTest(channel=channel, data=data):
                    out = self.release(channel, windows=data)
                    self.assertRefused(self.verify(out, channel), f"{WINDOWS_FILE}: must be exactly one line")

    def test_a_windows_channel_file_without_a_windows_package_is_refused(self) -> None:
        # updater.py makes no release without an .msi, so this one is put
        # together by hand: package.py's output without the .msi, signed.
        for channel in ("stable", "beta"):
            with self.subTest(channel=channel):
                out = self.release(channel)
                (out / MSI).unlink()
                (out / (MSI + ".sig")).unlink()
                sums = out / "SHA256SUMS"
                lines = sums.read_text().split("\n")
                self.assertEqual(len([line for line in lines if line.endswith(f"  {MSI}")]), 1)
                sums.write_text("\n".join(line for line in lines if not line.endswith(f"  {MSI}")))
                self.assertIn(f"  {WINDOWS_FILE}\n", sums.read_text())
                (out / "SHA256SUMS.minisig").unlink()
                self.sign_sums(out, channel)
                self.assertRefused(
                    self.verify(out, channel), f"SHA256SUMS lists {WINDOWS_FILE}, but no Windows desktop package"
                )

    def test_package_py_lists_the_windows_channel_file_only_when_given(self) -> None:
        # package.py takes the file as it comes and doesn't judge it:
        # verify-release.py does.
        for data in (windows_file("stable"), windows_file("beta"), b"anything", None):
            with self.subTest(data=data):
                out = self.release("stable", windows=data)
                listed = [line for line in (out / "SHA256SUMS").read_text().split("\n") if line.endswith(WINDOWS_FILE)]
                if data is None:
                    self.assertEqual(listed, [])
                    self.assertFalse((out / WINDOWS_FILE).exists())
                else:
                    self.assertEqual(listed, [f"{hashlib.sha256(data).hexdigest()}  {WINDOWS_FILE}"])
                    self.assertEqual((out / WINDOWS_FILE).read_bytes(), data)

    def test_signing_time_script_reads_the_verified_time(self) -> None:
        # S1: what publish-update.yml compares. The time comes from the
        # verified comment; a signature that doesn't verify is an error.
        for channel in ("stable", "beta"):
            with self.subTest(channel=channel):
                out = self.release(channel)
                got = subprocess.run(
                    [sys.executable, "-I", str(HERE / "signing-time.py"), str(self.pub), str(out), f"v{VERSION}"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual((got.returncode, got.stdout.strip()), (0, SIGNING_TIME), got.stderr)
                other = subprocess.run(
                    [sys.executable, "-I", str(HERE / "signing-time.py"), str(self.pub), str(out), "v9.9.9"],
                    capture_output=True,
                    text=True,
                )
                self.assertRefused(other, "isn't a release comment for v9.9.9")
                (out / "SHA256SUMS").write_bytes((out / "SHA256SUMS").read_bytes() + b"x")
                bad = subprocess.run(
                    [sys.executable, "-I", str(HERE / "signing-time.py"), str(self.pub), str(out), f"v{VERSION}"],
                    capture_output=True,
                    text=True,
                )
                self.assertRefused(bad, "doesn't verify")

    def test_the_sums_comment_must_be_the_channel_s(self) -> None:
        out = self.release("stable", sums_as="beta")
        self.assertRefused(self.verify(out, "stable"), "isn't the stable form")

    def test_no_channel_stops_both_scripts(self) -> None:
        out = self.release("stable")
        for value in (None, "", "nightly"):
            with self.subTest(value=value):
                self.assertRefused(self.verify(out, value), "BATONLY_UPDATE_CHANNEL must be set")
                base = f"https://github.com/rehatch-ai/batonly-releases/releases/download/v{VERSION}"
                signed = run("updater.py", VERSION, out, self.key, self.pub, base, channel=value)
                self.assertRefused(signed, "BATONLY_UPDATE_CHANNEL must be set")


if __name__ == "__main__":
    unittest.main()
