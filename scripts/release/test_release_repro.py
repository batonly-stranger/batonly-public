#!/usr/bin/env python3
"""The reproducibility check's logic (#264), on any OS: compare-builds.py
against hand-made build outputs, repro-check.sh end to end against a fake
build.sh in a throwaway git repository, and build.sh's Windows branch (path
remapping, /Brepro, the MSVC lines in BUILDINFO.txt) with a fake `uname`,
`cygpath`, `cargo`, `rustc` and `vswhere` on PATH. Nothing here compiles Rust
or needs Windows; whether MSVC output is really byte-identical is only shown
by running repro-check.sh on Windows (docs/dev/reproducible-builds.md).

Run: python3 -I scripts/release/test_release_repro.py (bash 3.2 or later, git).
"""

import hashlib
import importlib.util
import io
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
BINS = ("batonly", "batonly-connector", "batonly-relay")
COMMIT = "0123456789abcdef0123456789abcdef01234567"

_spec = importlib.util.spec_from_file_location("compare_builds", HERE / "compare-builds.py")
cb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cb)


def fake_pe(stamp: int, body: bytes = b"code" * 64) -> bytes:
    """A minimal PE-shaped image: MZ header, e_lfanew, PE signature, COFF and
    enough optional header for the CheckSum field."""
    pe = 0x80
    data = bytearray(pe + 24 + 96)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe)
    data[pe : pe + 4] = b"PE\0\0"
    struct.pack_into("<HHI", data, pe + 4, 0x8664, 3, stamp)
    return bytes(data) + body


def write_build(d: Path, target="x86_64-pc-windows-msvc", content=None, extra=None, hashes=None, drop=()):
    """A build.sh-shaped output dir: binaries plus BUILDINFO.txt (LF, like Git Bash)."""
    d.mkdir(parents=True)
    exe = ".exe" if "windows" in target else ""
    content = content or {}
    lines = [
        f"target: {target}",
        f"commit: {COMMIT}",
        "source_date_epoch: 1764547200",
        "update_channel: stable",
        "cargo_target_dir: C:/batonly-release-target",
        "rustc: rustc 1.99.1 (aaaaaaaaa 2026-10-01)",
        "cargo: cargo 1.99.1 (bbbbbbbbb 2026-09-20)",
    ]
    if "windows" in target:
        lines += [
            "msvc_vs: 17.14.36429.23",
            "msvc_tools: 14.44.35207",
            "msvc_link: Microsoft (R) Incremental Linker Version 14.44.35217.0",
            "windows_sdk: 10.0.26100.0",
        ]
    for k, v in (extra or {}).items():
        lines = [ln for ln in lines if not ln.startswith(f"{k}:")] + ([f"{k}: {v}"] if v is not None else [])
    lines.append("unsigned_sha256:")
    for b in BINS + (cb.WINDOWS_ONLY if exe else ()):
        name = b + exe
        data = content.get(b, fake_pe(0xB0B0B0B0, name.encode()) if exe else name.encode() * 50)
        if b not in drop:
            (d / name).write_bytes(data)
        h = (hashes or {}).get(b, hashlib.sha256(data).hexdigest())
        lines.append(f"  {h}  {name}")
    (d / "BUILDINFO.txt").write_text("\n".join(lines) + "\n", newline="")


def run_compare(a: Path, b: Path):
    out = io.StringIO()
    try:
        rc = cb.compare(a, b, out)
    except cb.InputError as e:
        return 2, str(e)
    return rc, out.getvalue()


class CompareBuilds(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.a, self.b = self.tmp / "a", self.tmp / "b"

    def test_identical_windows_builds_pass(self):
        write_build(self.a)
        write_build(self.b)
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 0, out)
        self.assertIn("both builds are byte-identical", out)
        self.assertEqual(out.count("same "), 5)
        self.assertIn("batonly-relay.exe", out)

    def test_identical_unix_builds_pass(self):
        write_build(self.a, target="x86_64-unknown-linux-gnu")
        write_build(self.b, target="x86_64-unknown-linux-gnu")
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 0, out)

    def test_pe_timestamp_difference_is_named(self):
        write_build(self.a, content={"batonly": fake_pe(1)})
        write_build(self.b, content={"batonly": fake_pe(2)})
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 1, out)
        self.assertIn("DIFFERENT batonly.exe", out)
        self.assertIn("TimeDateStamp", out)
        self.assertIn("1 of 5 binaries differ", out)
        self.assertIn("not reproducible", out)

    def test_embedded_path_difference_reports_size_and_ranges(self):
        write_build(self.a, content={"batonly-relay": fake_pe(7, b"D:\\a\\src\\lib.rs" + b"x" * 40)})
        write_build(self.b, content={"batonly-relay": fake_pe(7, b"D:\\a\\other-path\\src\\lib.rs" + b"x" * 40)})
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 1, out)
        self.assertIn("sizes differ", out)
        self.assertIn("differing bytes", out)
        self.assertNotIn("TimeDateStamp", out)

    def test_many_ranges_are_capped(self):
        a = bytes(range(256)) * 4
        b = bytes((x ^ 1) if i % 3 == 0 else x for i, x in enumerate(a))
        write_build(self.a, target="x86_64-unknown-linux-gnu", content={"batonly": a})
        write_build(self.b, target="x86_64-unknown-linux-gnu", content={"batonly": b})
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 1)
        self.assertIn("more ranges", out)

    def test_toolchain_mismatch_fails_before_bytes(self):
        write_build(self.a)
        write_build(self.b, extra={"msvc_tools": "14.43.34808"})
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 1, out)
        self.assertIn("aren't of the same inputs: msvc_tools", out)
        self.assertNotIn("same ", out.replace("same inputs", ""))

    def test_line_missing_on_one_side_fails(self):
        write_build(self.a)
        write_build(self.b, extra={"windows_sdk": None})
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 1, out)
        self.assertIn("windows_sdk: 10.0.26100.0 vs (missing)", out)

    def test_commit_and_epoch_mismatch_fail(self):
        for key, value in (("commit", "f" * 40), ("source_date_epoch", "1"), ("update_channel", "beta")):
            with self.subTest(key=key):
                a, b = self.tmp / f"a-{key}", self.tmp / f"b-{key}"
                write_build(a)
                write_build(b, extra={key: value})
                rc, out = run_compare(a, b)
                self.assertEqual(rc, 1, out)
                self.assertIn(f"same inputs: {key}", out)

    def test_target_dir_may_differ(self):
        write_build(self.a)
        write_build(self.b, extra={"cargo_target_dir": "D:/other"})
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 0, out)
        self.assertIn("note: cargo_target_dir", out)

    def test_stale_buildinfo_hash_fails(self):
        write_build(self.a)
        write_build(self.b, hashes={"batonly-connector": "0" * 64})
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 1, out)
        self.assertIn("second: batonly-connector.exe is", out)
        self.assertIn("but BUILDINFO.txt says 0000", out)

    def test_missing_binary_fails(self):
        write_build(self.a)
        write_build(self.b, drop=("batonly-relay",))
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 1, out)
        self.assertIn("second: batonly-relay.exe is missing", out)

    def test_unexpected_binary_list_fails(self):
        # A Windows target whose BUILDINFO lists names without .exe.
        write_build(self.a)
        write_build(self.b)
        text = (self.b / "BUILDINFO.txt").read_text().replace(".exe", "")
        (self.b / "BUILDINFO.txt").write_text(text)
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 1, out)
        self.assertIn("expected ['batonly-connector.exe', 'batonly-connectorw.exe', 'batonly-relay.exe', 'batonly-sharing.exe', 'batonly.exe']", out)

    def test_crlf_and_binary_marker_are_read(self):
        write_build(self.a)
        write_build(self.b)
        text = (self.b / "BUILDINFO.txt").read_text()
        text = text.replace("  batonly.exe", " *batonly.exe").replace("\n", "\r\n")
        (self.b / "BUILDINFO.txt").write_bytes(text.encode())
        rc, out = run_compare(self.a, self.b)
        self.assertEqual(rc, 0, out)

    def test_malformed_buildinfo_is_an_input_error(self):
        cases = {
            "no colon": "target x86_64-pc-windows-msvc\n",
            "duplicate key": f"target: t\ntarget: t\ncommit: {COMMIT}\n",
            "bad hash line": f"target: t\ncommit: {COMMIT}\nsource_date_epoch: 1\nrustc: r\nunsigned_sha256:\n  nothex  batonly\n",
            "no hashes header": f"target: t\ncommit: {COMMIT}\nsource_date_epoch: 1\nrustc: r\n",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                d = self.tmp / name.replace(" ", "-")
                d.mkdir()
                (d / "BUILDINFO.txt").write_text(text)
                with self.assertRaises(cb.InputError):
                    cb.parse_buildinfo(d / "BUILDINFO.txt")

    def test_same_directory_twice_is_refused(self):
        write_build(self.a)
        link = self.tmp / "link-to-a"
        link.symlink_to(self.a, target_is_directory=True)
        for second in (self.a, self.tmp / "." / "a", self.tmp / "b" / ".." / "a", link):
            with self.subTest(second=str(second)):
                rc, out = run_compare(self.a, second)
                self.assertEqual(rc, 2, out)
                self.assertIn("same directory", out)
        script = HERE / "compare-builds.py"
        r = subprocess.run([sys.executable, "-I", str(script), str(self.a), str(link)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("same directory", r.stderr)

    def test_cli_exit_codes(self):
        write_build(self.a)
        write_build(self.b)
        script = HERE / "compare-builds.py"
        ok = subprocess.run([sys.executable, "-I", str(script), str(self.a), str(self.b)], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        usage = subprocess.run([sys.executable, "-I", str(script), str(self.a)], capture_output=True, text=True)
        self.assertEqual(usage.returncode, 2)
        self.assertIn("Usage", usage.stderr)
        missing = subprocess.run([sys.executable, "-I", str(script), str(self.a), str(self.tmp / "nope")], capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2, missing.stdout + missing.stderr)


def git(cwd, *args, env=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=env).stdout.strip()


def make_executable(p: Path, text: str):
    p.write_text(text)
    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


# A stand-in for build.sh: refuses a target dir an earlier build left
# something in, logs what it was given, and writes binaries that depend on the
# commit and SOURCE_DATE_EPOCH, plus the checkout path when FAKE_LEAK_PATH=1.
FAKE_BUILD = """#!{python}
import hashlib, os, subprocess, sys
from pathlib import Path
target, out = sys.argv[1], Path(sys.argv[2])
t = Path(os.environ["BATONLY_RELEASE_TARGET_DIR"])
if (t / "stale").exists():
    sys.exit("fake build: the target dir holds an earlier build")
t.mkdir(parents=True, exist_ok=True)
(t / "stale").write_text("x")
commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
sde = os.environ["SOURCE_DATE_EPOCH"]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(f"{{os.getcwd()}}|{{sde}}|{{os.environ['BATONLY_UPDATE_CHANNEL']}}|{{Path('marker').read_text().strip()}}\\n")
out.mkdir(parents=True, exist_ok=True)
exe = ".exe" if "windows" in target else ""
lines = [f"target: {{target}}", f"commit: {{commit}}", f"source_date_epoch: {{sde}}", "update_channel: stable",
         f"cargo_target_dir: {{t}}", "rustc: rustc 1.99.1", "unsigned_sha256:"]
for b in ("batonly", "batonly-connector", "batonly-relay") + (("batonly-connectorw", "batonly-sharing") if exe else ()):
    data = f"{{b}} {{commit}} {{sde}}".encode()
    if os.environ.get("FAKE_LEAK_PATH") == "1":
        data += os.getcwd().encode()
    (out / (b + exe)).write_bytes(data)
    lines.append(f"  {{hashlib.sha256(data).hexdigest()}}  {{b + exe}}")
(out / "BUILDINFO.txt").write_text("\\n".join(lines) + "\\n")
"""


class ReproCheckScript(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        rel = self.repo / "scripts" / "release"
        rel.mkdir(parents=True)
        shutil.copy(HERE / "repro-check.sh", rel / "repro-check.sh")
        shutil.copy(HERE / "compare-builds.py", rel / "compare-builds.py")
        make_executable(rel / "build.sh", FAKE_BUILD.format(python=sys.executable))
        (self.repo / "marker").write_text("committed\n")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "SOURCE_DATE_EPOCH", "BATONLY_"))}
        self.env.update(
            GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@example.invalid", GIT_COMMITTER_DATE="1764547200 +0000",
            GIT_AUTHOR_DATE="1764547200 +0000", FAKE_LOG=str(self.tmp / "log"),
        )
        git(self.repo, "init", "-q", env=self.env)
        git(self.repo, "add", "-A", env=self.env)
        git(self.repo, "commit", "-q", "-m", "init", env=self.env)
        self.work = self.tmp / "work"

    def run_check(self, *args, **env):
        e = dict(self.env, **env)
        return subprocess.run(
            ["bash", str(self.repo / "scripts/release/repro-check.sh"), *args],
            cwd=self.repo, env=e, capture_output=True, text=True,
        )

    def log(self):
        return [ln.split("|") for ln in (self.tmp / "log").read_text().splitlines()]

    def test_two_clean_builds_at_two_paths_match(self):
        r = self.run_check("x86_64-pc-windows-msvc", str(self.work))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("both builds are byte-identical", r.stdout)
        entries = self.log()
        self.assertEqual(len(entries), 2)
        self.assertNotEqual(entries[0][0], entries[1][0], "the two builds must run from different paths")
        self.assertEqual({e[1] for e in entries}, {"1764547200"}, "SOURCE_DATE_EPOCH is the commit time, for both")
        self.assertEqual({e[2] for e in entries}, {"stable"})
        # Checkouts and the target dir are gone, the outputs stay.
        self.assertEqual(git(self.repo, "worktree", "list", "--porcelain").count("worktree "), 1)
        self.assertFalse((self.work / "target").exists())
        self.assertTrue((self.work / "out-first" / "batonly.exe").is_file())
        self.assertTrue((self.work / "out-second" / "BUILDINFO.txt").is_file())

    def test_path_leak_is_caught(self):
        r = self.run_check("x86_64-unknown-linux-gnu", str(self.work), FAKE_LEAK_PATH="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("DIFFERENT batonly", r.stdout)
        self.assertIn("not reproducible", r.stdout)
        self.assertEqual(git(self.repo, "worktree", "list", "--porcelain").count("worktree "), 1)

    def test_given_epoch_and_channel_are_used(self):
        r = self.run_check("x86_64-pc-windows-msvc", str(self.work), SOURCE_DATE_EPOCH="1700000000", BATONLY_UPDATE_CHANNEL="beta")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual({(e[1], e[2]) for e in self.log()}, {("1700000000", "beta")})

    def test_uncommitted_changes_warn_and_head_is_built(self):
        (self.repo / "marker").write_text("edited, not committed\n")
        r = self.run_check("x86_64-pc-windows-msvc", str(self.work))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("uncommitted changes", r.stderr)
        self.assertEqual({e[3] for e in self.log()}, {"committed"})

    def test_non_empty_work_dir_is_refused_and_untouched(self):
        self.work.mkdir()
        (self.work / "keep-me").write_text("x")
        r = self.run_check("x86_64-pc-windows-msvc", str(self.work))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("is not empty", r.stderr)
        self.assertEqual([p.name for p in self.work.iterdir()], ["keep-me"])
        self.assertFalse((self.tmp / "log").exists())

    def test_work_dir_inside_the_repo_is_refused(self):
        r = self.run_check("x86_64-pc-windows-msvc", str(self.repo / "w"))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("outside the repository", r.stderr)

    def test_keep_leaves_the_checkouts(self):
        r = self.run_check("--keep", "x86_64-pc-windows-msvc", str(self.work))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(git(self.repo, "worktree", "list", "--porcelain").count("worktree "), 3)
        self.assertTrue((self.work / "target").is_dir())

    def test_bad_usage(self):
        r = self.run_check("x86_64-pc-windows-msvc")
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage", r.stderr)


# Stand-ins for the Windows tools build.sh calls. cygpath maps /x/y to C:\x\y
# (-w) or C:/x/y (-m), and a C:\... path to the same forms.
SHIMS = {
    "uname": '#!/bin/bash\necho MINGW64_NT-10.0-26100\n',
    "cygpath": textwrap.dedent(r"""
        #!/bin/bash
        mode="$1"; p="$2"
        if [[ "${mode}" == -u ]]; then echo "${p}"; exit 0; fi
        case "${p}" in /*) p="C:${p}" ;; esac
        p="${p//\\//}"
        case "${mode}" in -w) echo "${p//\//\\}" ;; -m) echo "${p}" ;; *) exit 64 ;; esac
        """).lstrip(),
    "cargo": textwrap.dedent(r"""
        #!/bin/bash
        if [[ "$*" == *" -V"* || "$1" == -V ]]; then echo "cargo 1.99.1 (fake)"; exit 0; fi
        printf '%s\n' "${RUSTFLAGS}" >"${SHIM_LOG}/rustflags"
        printf '%s\n' "${CFLAGS_x86_64_pc_windows_msvc:-}" >"${SHIM_LOG}/cflags"
        printf '%s\n' "${CFLAGS_aarch64_pc_windows_msvc:-}" >"${SHIM_LOG}/cflags-arm"
        t=""; prev=""
        for a in "$@"; do [[ "${prev}" == --target ]] && t="${a}"; prev="${a}"; done
        exe=""; [[ "${t}" == *windows* ]] && exe=".exe"
        mkdir -p "${CARGO_TARGET_DIR}/${t}/release"
        for b in batonly batonly-connector batonly-relay batonly-connectorw batonly-sharing; do printf 'MZ %s' "${b}" >"${CARGO_TARGET_DIR}/${t}/release/${b}${exe}"; done
        """).lstrip(),
    "rustc": '#!/bin/bash\necho "rustc 1.99.1 (fake)"\n',
    "vswhere.exe": textwrap.dedent(r"""
        #!/bin/bash
        case "$*" in
          *installationPath*) printf '%s\r\n' "${FAKE_VS}" ;;
          *installationVersion*) printf '17.14.36429.23\r\n' ;;
        esac
        """).lstrip(),
}


class BuildShWindows(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        (self.repo / "scripts/release").mkdir(parents=True)
        shutil.copy(HERE / "build.sh", self.repo / "scripts/release/build.sh")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "CARGO", "RUSTUP", "RUSTFLAGS", "CFLAGS", "BATONLY_", "VCTools", "WindowsSDK"))}
        self.env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        git(self.repo, "init", "-q", env=self.env)
        git(self.repo, "add", "-A", env=self.env)
        git(self.repo, "commit", "-q", "-m", "init", env=self.env)
        self.shims = self.tmp / "shims"
        self.shims.mkdir()
        self.logdir = self.tmp / "log"
        self.logdir.mkdir()
        vs = self.tmp / "vs"
        tools = "14.44.35207"
        (vs / "VC/Auxiliary/Build").mkdir(parents=True)
        (vs / "VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt").write_bytes(f"{tools}\r\n".encode())
        link = vs / f"VC/Tools/MSVC/{tools}/bin/Hostx64/x64/link.exe"
        link.parent.mkdir(parents=True)
        make_executable(link, "#!/bin/bash\nprintf 'Microsoft (R) Incremental Linker Version 14.44.35217.0\\r\\nCopyright\\r\\n'\nexit 1100\n")
        self.env.update(
            BATONLY_UPDATE_CHANNEL="stable", BATONLY_RELEASE_TARGET_DIR=str(self.tmp / "target"),
            SHIM_LOG=str(self.logdir), FAKE_VS=str(vs), USERPROFILE="C:\\Users\\runner",
        )

    def run_build(self, windows=True, **env):
        names = SHIMS if windows else {k: v for k, v in SHIMS.items() if k in ("cargo", "rustc")}
        for name, text in names.items():
            make_executable(self.shims / name, text)
        e = dict(self.env, PATH=f"{self.shims}{os.pathsep}{self.env['PATH']}", **env)
        target = "x86_64-pc-windows-msvc" if windows else "x86_64-unknown-linux-gnu"
        return subprocess.run(
            ["bash", "scripts/release/build.sh", target, str(self.tmp / "out")],
            cwd=self.repo, env=e, capture_output=True, text=True,
        )

    def rustflags(self):
        return (self.logdir / "rustflags").read_text().split()

    def test_windows_remaps_brepro_and_msvc_lines(self):
        r = self.run_build()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        flags = self.rustflags()
        repo = str(self.repo.resolve())
        repo_w = "C:" + repo.replace("/", "\\")
        for want in (
            f"--remap-path-prefix={repo}=/build",
            f"--remap-path-prefix={repo_w}=/build",
            f"--remap-path-prefix=C:{repo}=/build",
            "--remap-path-prefix=C:\\Users\\runner\\.cargo=/cargo",
            "--remap-path-prefix=C:/Users/runner/.cargo=/cargo",
            "--remap-path-prefix=C:\\Users\\runner\\.rustup=/rustup",
            "--remap-path-prefix=C:/Users/runner/.rustup=/rustup",
            "link-arg=/Brepro",
            "link-arg=/PDBALTPATH:%_PDB%",
        ):
            self.assertIn(want, flags)
        self.assertEqual((self.logdir / "cflags").read_text().strip(), "/Brepro")
        self.assertEqual((self.logdir / "cflags-arm").read_text().strip(), "/Brepro")
        info = (self.tmp / "out/BUILDINFO.txt").read_text()
        for want in (
            "target: x86_64-pc-windows-msvc",
            "msvc_vs: 17.14.36429.23",
            "msvc_tools: 14.44.35207",
            "msvc_link: Microsoft (R) Incremental Linker Version 14.44.35217.0",
            "  batonly-relay.exe",
        ):
            self.assertIn(want, info)
        self.assertNotIn("\r", info)
        self.assertRegex(info, r"windows_sdk: \S+")
        # compare-builds.py reads what build.sh writes.
        fields, hashes = cb.parse_buildinfo(self.tmp / "out/BUILDINFO.txt")
        self.assertEqual(sorted(hashes), ["batonly-connector.exe", "batonly-connectorw.exe", "batonly-relay.exe", "batonly-sharing.exe", "batonly.exe"])
        self.assertEqual(fields["msvc_tools"], "14.44.35207")

    def test_developer_prompt_versions_win(self):
        r = self.run_build(VCToolsVersion="14.43.34808\\", WindowsSDKVersion="10.0.22621.0\\", CFLAGS_x86_64_pc_windows_msvc="/O2", CFLAGS_aarch64_pc_windows_msvc="/W3 /O1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        info = (self.tmp / "out/BUILDINFO.txt").read_text()
        self.assertIn("msvc_tools: 14.43.34808\n", info)
        self.assertIn("windows_sdk: 10.0.22621.0\n", info)
        self.assertEqual((self.logdir / "cflags").read_text().strip(), "/Brepro /O2")
        self.assertEqual((self.logdir / "cflags-arm").read_text().strip(), "/Brepro /W3 /O1")

    def test_no_visual_studio_found_is_unknown(self):
        r = self.run_build(FAKE_VS="")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        info = (self.tmp / "out/BUILDINFO.txt").read_text()
        self.assertIn("msvc_tools: unknown", info)
        self.assertIn("msvc_link: unknown", info)

    def test_path_with_space_is_refused(self):
        r = self.run_build(CARGO_HOME="C:\\Users\\Jane Doe\\.cargo")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("can't remap", r.stderr)
        self.assertFalse((self.logdir / "rustflags").exists(), "nothing may be built")

    def test_path_with_space_is_refused_on_unix_too(self):
        r = self.run_build(windows=False, HOME="/home/u", CARGO_HOME="/home/u/my cargo")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("can't remap", r.stderr)
        self.assertFalse((self.logdir / "rustflags").exists(), "nothing may be built")

    def test_unix_flags_are_unchanged(self):
        # macOS and Linux: the three remaps as before #264, no MSVC flags, so
        # their bytes don't change.
        r = self.run_build(windows=False, HOME="/home/u")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        repo = str(self.repo.resolve())
        self.assertEqual(self.rustflags(), [
            f"--remap-path-prefix={repo}=/build",
            "--remap-path-prefix=/home/u/.cargo=/cargo",
            "--remap-path-prefix=/home/u/.rustup=/rustup",
        ])
        self.assertEqual((self.logdir / "cflags").read_text().strip(), "")
        self.assertEqual((self.logdir / "cflags-arm").read_text().strip(), "")
        self.assertNotIn("msvc_", (self.tmp / "out/BUILDINFO.txt").read_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
