#!/usr/bin/env python3
"""Tests for scripts/publish-scan/publish_scan.py (R1, #1966).

Each kind of finding has a known-bad sample, and there is a clean sample that
passes. Every secret is built from pieces at run time, so this file holds none
(and the push check of the host does not trip on it). The tests use their own
small word list and held-back list in a temporary folder; the real words.txt
and held-back-paths.txt are only read, when present, by the last two classes (the
public repo has neither, they are held back; those classes skip there).

Run: python3 -I scripts/publish-scan/test_publish_scan.py
Standard library and git only. Tried on macOS (the CI job runs on a Mac); no
Windows run: the script uses git, `-z` listings and pathlib only, no shell.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCAN = HERE / "publish_scan.py"
BOT = ("batonly-bot", "369585171+batonly-bot@users.noreply.github.com")
SYNC = ("batonly-sync", "sync@example.invalid")

# Pieces: none of these is a real secret; joined at run time they have the shape of one.
GH_TOKEN = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
AWS_KEY = "AK" + "IA" + "Q7W3E9R2T5Y8U4I6"
PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE " + "KEY-----\n" + "MIIEowIBAAKCAQEA3x9Zq7Lw2Pk8Rn4Vt6Yb1Cd5Fg0HjKm" * 2 + "\n-----END " + "RSA PRIVATE KEY-----\n"
ASSIGNED = 'api_token = "' + "k9Xv2Qm7Zp4Lr8Tn3Wb6" + '"\n'
LONG_RANDOM = "Zx9Qm4Lp7Rv2Tn8Wk3Yb6Cd1Fg5Hj0Ks" + "Mn4Pq7Rt9Vw2Xz5Ab8"
WORDS = (
    "machine_name | review | i | \\bzorbo-pc\\b | test: a machine\n"
    "account_name | review | - | \\bacme-owner\\b | test: an account\n"
    "home_folder | review | - | /Users/zed\\b | test: a home folder\n"
    "relay_hosted | review | i | (?<![\\w.-])relay\\.batonly\\.ai(?::[0-9]{2,5})? | test: hosted relay\n"
    "relay_staging | block | i | stage-relay\\.batonly\\.ai(?::[0-9]{2,5})? | test: staging relay\n"
    "relay_bucket | block | i | acme-relay-[a-z0-9-]*files-[0-9a-f]{6,} | test: file store\n"
)


class Repo:
    """A throwaway git repository with exact identities on its commits."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True)
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
        self.git("init", "-q")

    def git(self, *a, env=None, input=None):
        p = subprocess.run(["git", "-C", str(self.root), *a], capture_output=True, text=True, input=input,
                           env=dict(self.env, **(env or {})))
        if p.returncode:
            raise RuntimeError(p.stderr)
        return p.stdout.strip()

    def commit(self, files, msg, parents=(), author=BOT, committer=BOT, keep=True):
        for rel, body in files.items():
            f = self.root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(body, encoding="utf-8")
        self.git("add", "-A")
        tree = self.git("write-tree")
        env = {"GIT_AUTHOR_NAME": author[0], "GIT_AUTHOR_EMAIL": author[1], "GIT_COMMITTER_NAME": committer[0],
               "GIT_COMMITTER_EMAIL": committer[1], "GIT_AUTHOR_DATE": "2026-12-24T10:00:00Z",
               "GIT_COMMITTER_DATE": "2026-12-24T10:00:00Z"}
        args = ["commit-tree", tree]
        for p in parents:
            args += ["-p", p]
        return self.git(*args, "-m", msg, env=env)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.repo = Repo(self.dir / "repo")
        (self.dir / "words.txt").write_text(WORDS, encoding="utf-8")
        (self.dir / "held.txt").write_text("# test list\nprivate/\nlive/*_live.rs\ndocs/hold.md\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, *args, words=True, held=True):
        out = self.dir / "out.json"
        cmd = [sys.executable, "-I", str(SCAN), "--repo", str(self.repo.root), "--out", str(out)]
        if words:
            cmd += ["--words", str(self.dir / "words.txt")]
        if held:
            cmd += ["--held-back", str(self.dir / "held.txt")]
        p = subprocess.run(cmd + list(args), capture_output=True, text=True)
        doc = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
        return p.returncode, doc, p

    def tree(self, files, *args):
        c = self.repo.commit(files, "Add files")
        return self.scan("--tree", c, *args)

    def kinds(self, doc, severity=None):
        return {x["kind"] for x in doc["findings"] if severity is None or x["severity"] == severity}


class CleanSample(Base):
    def test_clean_tree_passes_and_writes_the_file(self):
        code, doc, _ = self.tree({
            "README.md": "# Batonly\nWrite to security@batonly.ai. Sample: user@example.com, relay.example.\n",
            "src/lib.rs": 'fn main() { let token = std::env::var("BATONLY_TOKEN"); let id = "a-plain-identifier"; }\n',
            "ci.yml": "uses: actions/checkout@" + "0123456789abcdef" * 2 + "01234567\n",
            "package-lock.json": '{"integrity": "sha512-' + LONG_RANDOM * 2 + '"}\n',
            "keys/minisign.pub": "RWQ" + LONG_RANDOM + "\n",
        })
        self.assertEqual(code, 0, doc["findings"])
        self.assertEqual(doc["exit"], 0)
        self.assertEqual(doc["errors"], [])
        self.assertEqual(doc["input"]["tree_files_scanned"], 5)

    def test_two_runs_give_the_same_file(self):
        c = self.repo.commit({"a.md": "zorbo-pc\n", "b.md": "acme-owner\n"}, "x")
        self.scan("--tree", c)
        first = (self.dir / "out.json").read_text()
        self.scan("--tree", c)
        self.assertEqual(first, (self.dir / "out.json").read_text())


class Secrets(Base):
    def test_two_scanners_each_catch_their_own(self):
        code, doc, _ = self.tree({"a.txt": "key " + GH_TOKEN + "\n", "b.txt": "id " + AWS_KEY + "\n",
                                  "c.pem": PRIVATE_KEY, "d.toml": ASSIGNED, "e.txt": "blob " + LONG_RANDOM + "\n"})
        self.assertEqual(code, 1)
        by = {}
        for x in doc["findings"]:
            if x["kind"] == "secret":
                by.setdefault(x["path"], set()).update(x["scanner"].split("+"))
        self.assertEqual(set(by), {"a.txt", "b.txt", "c.pem", "d.toml", "e.txt"})
        for p in ("a.txt", "b.txt", "c.pem"):
            self.assertIn("rules", by[p])  # a known format: the first scanner
        self.assertEqual(by["d.toml"], {"entropy"})  # no known format: only the second scanner
        self.assertEqual(by["e.txt"], {"entropy"})

    def test_output_never_holds_a_secret(self):
        self.tree({"a.txt": GH_TOKEN + "\n", "b.txt": AWS_KEY + "\n", "c.pem": PRIVATE_KEY, "d.toml": ASSIGNED,
                   "e.txt": LONG_RANDOM + "\n"})
        text = (self.dir / "out.json").read_text()
        for s in (GH_TOKEN, AWS_KEY, "MIIEowIBAAKCAQEA", "k9Xv2Qm7Zp4Lr8Tn3Wb6", LONG_RANDOM):
            self.assertNotIn(s, text)

    def test_placeholders_and_a_bare_key_header_do_not_block(self):
        code, doc, _ = self.tree({
            "a.md": "token = ${BATONLY_TOKEN}\napi_key = 'your-api-key-here-1234'\nAKIAIOSFODNN7EXAMPLE\n",
            "b.rs": 'let s = "-----BEGIN PRIVATE KEY-----"; // a redaction test\n',
            "c.rs": 'let k = "sk-or-v1-short"; let secret = make_secret(1);\n',
        })
        self.assertEqual(code, 0, doc["findings"])
        self.assertIn("key_shaped", self.kinds(doc, "notice"))

    def test_credentials_in_a_url(self):
        code, doc, _ = self.tree({"a.sh": "curl https://deploy:" + "Qx7mP2vL9a" + "@build.internal.test2.io/x\n",
                                  "b.sh": "curl https://u:pw@relay.example/x\n"})
        self.assertEqual(code, 1)
        self.assertEqual({x["path"] for x in doc["findings"] if x["kind"] == "secret"}, {"a.sh"})


class NamesAndAddresses(Base):
    def test_each_kind_of_name_is_found(self):
        code, doc, _ = self.tree({
            "a.md": "ran on zorbo-pc\n", "b.md": "owner acme-owner\n", "c.md": "cd /Users/zed/dev\n",
            "d.md": "wss://relay." + "batonly.ai:8443/v1\n", "e.md": "https://stage-relay.batonly.ai:9443/\n"})
        self.assertEqual(code, 1)
        want = {"machine_name": "a.md", "account_name": "b.md", "home_folder": "c.md",
                "relay_hosted": "d.md", "relay_staging": "e.md"}
        for kind, path in want.items():
            self.assertIn((kind, path), {(x["kind"], x["path"]) for x in doc["findings"]}, kind)
        self.assertEqual([x for x in doc["findings"] if x["kind"] == "relay_staging"][0]["severity"], "block")
        self.assertIn(":8443", [x for x in doc["findings"] if x["kind"] == "relay_hosted"][0]["excerpt"])

    def test_personal_email_addresses(self):
        code, doc, _ = self.tree({
            "a.md": "mail " + "someone" + "@" + "gmail.com\n",
            "b.md": "mail " + "jane.d" + "@" + "batonly.ai\n",
            "ok.md": "security@batonly.ai, a@example.com, x@b.example, u@relay." + "batonly.ai, "
                     "369585171+batonly-bot@users.noreply.github.com, noreply@anthropic.com\n"})
        self.assertEqual(code, 1)
        self.assertEqual({x["path"] for x in doc["findings"] if x["kind"] == "personal_email"}, {"a.md", "b.md"})
        self.assertNotIn("someone", (self.dir / "out.json").read_text())

    def test_unfixed_security_flaw_words_and_the_embargo_list(self):
        (self.dir / "embargo.txt").write_text("# R14\nFlaw-in-the-pairing-step\n", encoding="utf-8")
        code, doc, _ = self.tree({"a.md": "this is still vulnerable and not yet fixed\n",
                                  "b.md": "details: flaw-in-the-pairing-step is open\n"}, "--embargo", str(self.dir / "embargo.txt"))
        self.assertEqual(code, 1)
        self.assertEqual({x["path"] for x in doc["findings"] if x["kind"] == "security_detail"}, {"a.md"})
        self.assertEqual({x["path"] for x in doc["findings"] if x["kind"] == "security_embargo"}, {"b.md"})

    def test_other_peoples_material(self):
        code, doc, _ = self.tree({
            "a.md": "All rights reserved. Proprietary and confidential.\n",
            "vendor/x/lib.js": "// code\n", "img/logo.png": "not really a png\n",
            "b.rs": "// Copyright (c) 2020 Some Other Person\n// Copyright (c) 2026 Batonly\n"})
        self.assertEqual(code, 1)
        t = {(x["rule"], x["path"]): x["severity"] for x in doc["findings"] if x["kind"] == "third_party"}
        self.assertEqual(t[("no-redistribution-words", "a.md")], "review")
        self.assertEqual(t[("vendored-folder", "vendor/x/lib.js")], "review")
        self.assertEqual(t[("binary-asset-needs-a-source", "img/logo.png")], "notice")
        self.assertEqual(t[("copyright-line-of-someone-else", "b.rs")], "notice")
        self.assertEqual(len([k for k in t if k[1] == "b.rs"]), 1)

    def test_public_addresses_are_notices_only(self):
        code, doc, _ = self.tree({"a.md": "dns 8.8.8.8:53 and 10.0.0.1 and 192.168.1.1 and version 1.2.3\n"})
        self.assertEqual(code, 0)
        self.assertEqual([x["excerpt"] for x in doc["findings"] if x["kind"] == "ip_address"], ["8.8.8.8:53"])


class HeldBack(Base):
    def test_held_back_paths_are_not_read(self):
        bad = "acme-owner " + GH_TOKEN + "\n"
        code, doc, _ = self.tree({"private/a.md": bad, "live/x_live.rs": bad, "docs/hold.md": bad, "src/ok.rs": "fn main() {}\n"})
        self.assertEqual(code, 0, doc["findings"])
        self.assertEqual(doc["input"]["tree_files_held_back"], 3)

    def test_the_same_file_is_found_when_it_is_not_held_back(self):
        code, doc, _ = self.tree({"docs/other.md": "acme-owner\n", "private/a.md": "acme-owner\n"})
        self.assertEqual(code, 1)
        self.assertEqual({x["path"] for x in doc["findings"]}, {"docs/other.md"})

    def test_a_held_back_file_changed_by_a_commit_is_not_read(self):
        c = self.repo.commit({"private/a.md": "zorbo-pc\n", "src/a.rs": "fn a() {}\n"}, "Change things")
        code, doc, _ = self.scan("--commits", c)
        self.assertEqual(code, 0, doc["findings"])


class Allowed(Base):
    def test_allow_file_needs_a_reason_and_lets_a_finding_pass(self):
        c = self.repo.commit({"docs/a.md": "see relay." + "batonly.ai\n"}, "Add")
        (self.dir / "allow.txt").write_text("relay_hosted  docs/a.md\n", encoding="utf-8")
        code, doc, p = self.scan("--tree", c, "--allow", str(self.dir / "allow.txt"))
        self.assertEqual(code, 2)
        self.assertIn("reason", doc["errors"][0])
        (self.dir / "allow.txt").write_text("relay_hosted  docs/*.md  # product default, owner, 24 Dec\n", encoding="utf-8")
        code, doc, _ = self.scan("--tree", c, "--allow", str(self.dir / "allow.txt"))
        self.assertEqual(code, 0)
        self.assertEqual(doc["findings"][0]["allowed"], "product default, owner, 24 Dec")


class Errors(Base):
    def test_errors_exit_two_and_still_write_the_file(self):
        for args in (("--tree", "no-such-rev"), (), ("--commits", "no-such-rev")):
            code, doc, _ = self.scan(*args)
            self.assertEqual(code, 2, args)
            self.assertEqual(doc["exit"], 2)
            self.assertTrue(doc["errors"])

    def test_a_usage_error_exits_two_and_replaces_the_old_result(self):
        (self.dir / "out.json").write_text('{"exit": 0}')
        code, doc, _ = self.scan("--tree", "--oops")
        self.assertEqual(code, 2)
        self.assertEqual(doc["exit"], 2)
        self.assertTrue(doc["errors"][0].startswith("usage:"))
        self.assertGreaterEqual(doc["failing"], 1)

    def test_every_failed_run_writes_errors_failing_and_exit(self):
        c = self.repo.commit({"a.md": "x\n"}, "x")
        cases = [("--tree", "no-such-rev"), ("--commits", "no-such-rev"), ("--bogus",), ()]
        for args in cases:
            (self.dir / "out.json").write_text('{"exit": 0, "errors": [], "failing": 0}')
            code, doc, _ = self.scan(*args)
            self.assertNotEqual(code, 0, args)
            self.assertTrue(doc["errors"], args)
            self.assertGreaterEqual(doc["failing"], 1, args)
            self.assertEqual(doc["exit"], code, args)
        # a git error: the repo is not a repository
        out = self.dir / "o2.json"
        p = subprocess.run([sys.executable, "-I", str(SCAN), "--repo", str(self.dir / "nowhere"), "--tree", c,
                            "--out", str(out), "--words", str(self.dir / "words.txt"),
                            "--held-back", str(self.dir / "held.txt")], capture_output=True, text=True)
        doc = json.loads(out.read_text())
        self.assertEqual(p.returncode, 2)
        self.assertTrue(doc["errors"])
        self.assertGreaterEqual(doc["failing"], 1)
        self.assertEqual(doc["exit"], 2)

    def test_a_passing_run_has_empty_errors_zero_failing_and_exit_zero(self):
        code, doc, _ = self.tree({"a.md": "x\n"})
        self.assertEqual((code, doc["errors"], doc["failing"], doc["exit"]), (0, [], 0, 0))

    def test_out_equals_form_is_found_on_a_usage_error(self):
        out = self.dir / "o3.json"
        p = subprocess.run([sys.executable, "-I", str(SCAN), "--bogus", "--out=" + str(out)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(out.read_text())["exit"], 2)

    def test_an_empty_range_is_an_error_not_a_pass(self):
        c = self.repo.commit({"a.md": "x\n"}, "x")
        code, doc, _ = self.scan("--commits", c + ".." + c)
        self.assertEqual(code, 2)
        self.assertIn("no commit", doc["errors"][0])

    def test_utf16_files_and_very_long_lines_are_read(self):
        c = self.repo.commit({"a.txt": "see /Users/zed/x\n"}, "x")
        (self.repo.root / "u16.txt").write_bytes("see zorbo-pc here\n".encode("utf-16"))
        long = "a " * 15000 + GH_TOKEN + "\n"
        c = self.repo.commit({"min.js": long}, "y", parents=[c])
        code, doc, _ = self.scan("--tree", c)
        got = {(x["kind"], x["path"]) for x in doc["findings"]}
        self.assertIn(("machine_name", "u16.txt"), got)
        self.assertIn(("secret", "min.js"), got)

    def test_missing_word_list_or_held_back_list_is_an_error_not_a_pass(self):
        c = self.repo.commit({"a.md": "x\n"}, "x")
        (self.dir / "words.txt").unlink()
        self.assertEqual(self.scan("--tree", c)[0], 2)
        (self.dir / "words.txt").write_text(WORDS)
        (self.dir / "held.txt").unlink()
        self.assertEqual(self.scan("--tree", c)[0], 2)

    def test_bad_word_line_is_an_error(self):
        c = self.repo.commit({"a.md": "x\n"}, "x")
        (self.dir / "words.txt").write_text("machine_name | whatever | i | x | y\n")
        self.assertEqual(self.scan("--tree", c)[0], 2)


class Hardening(Base):
    """Randy's three findings on the scanner itself (R33 follow-up): NUL bytes, a hostile long line, a large blob."""

    def _bytes_tree(self, name, data):
        (self.repo.root / name).parent.mkdir(parents=True, exist_ok=True)
        (self.repo.root / name).write_bytes(data)
        return self.repo.commit({"keep.md": "x\n"}, "x")

    def test_a_nul_byte_does_not_hide_a_private_name_or_an_address(self):
        data = b"\0" + b"ran on zorbo-pc at /Users/zed/x, mail someone@acme-corp.net, ip 8.8.4.4 " + b"\0\0 junk"
        c = self._bytes_tree("blob.dat", data)
        code, doc, _ = self.scan("--tree", c)
        got = {(x["kind"], x["path"]) for x in doc["findings"]}
        self.assertIn(("machine_name", "blob.dat"), got)
        self.assertIn(("home_folder", "blob.dat"), got)
        self.assertIn(("email_other", "blob.dat"), got)
        self.assertEqual(code, 1)

    def test_a_nul_byte_does_not_hide_a_flaw_word(self):
        # Only the flaw word depends on the NUL fix: the token rules already ran on binaries before it.
        data = b"\0" * 10 + ("token " + GH_TOKEN + " unfixed vulnerability\n").encode() + b"\0"
        c = self._bytes_tree("blob2.dat", data)
        code, doc, _ = self.scan("--tree", c)
        self.assertIn("secret", self.kinds(doc))
        self.assertIn("security_detail", self.kinds(doc))

    def test_a_clean_binary_passes(self):
        c = self._bytes_tree("clean.bin", bytes(range(1, 255)) + b"\0" + b"plain words\0")
        code, doc, _ = self.scan("--tree", c)
        self.assertEqual(code, 0, doc["findings"])

    def test_a_hostile_long_scheme_line_is_read_fast(self):
        import importlib.util
        import time
        spec = importlib.util.spec_from_file_location("ps2", SCAN)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rx = dict(mod.RULES)["url-credentials"]
        # "a.a.a." makes a word boundary at every other character: the old unbounded scheme part
        # re-scanned the rest of the line from each one (about 0.2 s per line of 20000 characters).
        line = "a." * 10000
        t0 = time.time()
        # Margin about 6x on a laptop (0.5 s for 100 searches against the 3 s limit); open for the
        # slowest runner: raise the limit rather than the loop if it ever flakes.
        for _ in range(100):
            self.assertIsNone(rx.search(line))
        self.assertLess(time.time() - t0, 3)  # the old pattern took about 18 s for this
        c = self.repo.commit({"hostile.txt": (line + "\n") * 5}, "x")  # and the whole scan still ends clean
        code, doc, _ = self.scan("--tree", c)
        self.assertEqual(doc["errors"], [])

    def _caught(self, name, data, kinds=("machine_name",)):
        c = self._bytes_tree(name, data)
        code, doc, _ = self.scan("--tree", c)
        got = {(x["kind"], x["path"]) for x in doc["findings"]}
        for k in kinds:
            self.assertIn((k, name), got, name)
        self.assertEqual(code, 1)

    def test_wide_text_without_a_bom_does_not_hide_a_name(self):
        self._caught("le.dat", "ran on zorbo-pc today\n".encode("utf-16-le"))
        self._caught("be.dat", "ran on zorbo-pc today\n".encode("utf-16-be"))

    def test_utf32_with_or_without_a_bom_does_not_hide_a_name(self):
        text = "ran on zorbo-pc and /Users/zed/x today\n"
        self._caught("w32.dat", b"\xff\xfe\x00\x00" + text.encode("utf-32-le"), ("machine_name", "home_folder"))
        self._caught("w32le.dat", text.encode("utf-32-le"))
        self._caught("w32be.dat", text.encode("utf-32-be"))

    def test_a_utf8_file_that_starts_with_ff_fe_and_holds_a_nul_does_not_hide_a_name(self):
        self._caught("odd.dat", b"\xff\xfe" + b"ran on zorbo-pc\0 and more\n")

    def test_misaligned_wide_text_is_found(self):
        self._caught("mis.dat", b"x" + "ran on zorbo-pc".encode("utf-16-le"))

    def test_a_name_split_by_nuls_between_letters_is_found(self):
        self._caught("split.dat", b"z\0o\0r\0b\0o\0-\0p\0c\0\n")

    def test_private_key_headers_are_counted_in_one_pass(self):
        import importlib.util
        import time
        spec = importlib.util.spec_from_file_location("ps3", SCAN)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        # The old per-match count was quadratic: about 6 s for these 40,000 headers on a laptop (322 s for
        # an 8 MiB file of 280,000); the single pass takes about 0.03 s. The 1 s bound is a 30x margin.
        text = "-----BEGIN PRIVATE KEY-----\n" * 40000
        t0 = time.time()
        out = mod.scanner_pem(text, "k.pem", "file", None)
        self.assertLess(time.time() - t0, 1)
        self.assertEqual(len(out), 40000)
        self.assertEqual((out[0]["line"], out[-1]["line"]), (1, 40000))

    def test_url_credentials_are_still_found(self):
        c = self.repo.commit({"u.txt": "see https://user:" + "pa55w0rd-x9" + "@db.acme-corp.net/x\n"}, "x")
        code, doc, _ = self.scan("--tree", c)
        self.assertTrue(any(x["rule"].find("url-credentials") >= 0 for x in doc["findings"]), doc["findings"])

    def test_an_oversize_blob_is_reported_without_being_read(self):
        c = self._bytes_tree("big.bin", b"x" * (8 * 1024 * 1024 + 1))
        import importlib.util
        spec = importlib.util.spec_from_file_location("ps", SCAN)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        reads = []
        orig = mod.Git.object
        mod.Git.object = lambda self, sha: reads.append(sha) or orig(self, sha)
        try:
            args = mod.argparse.Namespace(repo=str(self.repo.root), tree=c, commits=None, metadata_only=False,
                                          held_back=str(self.dir / "held.txt"), words=str(self.dir / "words.txt"),
                                          extra_words=None, allow=None, embargo=None, bot_name=mod.BOT_NAME,
                                          bot_email=mod.BOT_EMAIL, sync_identity=None, identity="report")
            findings, _info, _allow = mod.run(args)
        finally:
            mod.Git.object = orig
        big = self.repo.git("rev-parse", c + ":big.bin")
        self.assertNotIn(big, reads)
        self.assertTrue(any(x["path"] == "big.bin" and x["rule"] == "file-over-8-MiB-not-read" for x in findings))


class Commits(Base):
    def test_clean_commit_with_the_bot_identity_passes(self):
        c = self.repo.commit({"a.md": "hello\n"}, "Batonly 0.9: first public commit\n\nCo-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>\n")
        code, doc, _ = self.scan("--commits", c)
        self.assertEqual(code, 0, doc["findings"])
        self.assertEqual(doc["input"]["commits_scanned"], 1)
        self.assertEqual(self.kinds(doc), {"coauthor_ai"})

    def test_other_author_or_committer_blocks_the_run(self):
        mail = "jane" + "@" + "gmail.com"
        cases = {
            "personal": (("s.h.", mail), BOT, "author:personal-free-mail"),
            "domain": (("batonly-bot", "jane.doe+bot@" + "batonly.ai"), BOT, "author:project-domain"),
            "github": (BOT, ("GitHub", "noreply@github.com"), "committer:github-web-committer"),
            "name": (("Someone", BOT[1]), BOT, "author:bot-address-with-another-name"),
        }
        for label, (au, co, rule) in cases.items():
            c = self.repo.commit({"a.md": label + "\n"}, "Change " + label, author=au, committer=co)
            code, doc, _ = self.scan("--commits", c)
            self.assertEqual(code, 1, label)
            self.assertEqual([x["rule"] for x in doc["findings"] if x["kind"] == "identity"], [rule], label)
            self.assertNotIn("jane@", (self.dir / "out.json").read_text())

    def test_the_syncs_own_committer_is_allowed_only_when_named(self):
        c = self.repo.commit({"a.md": "x\n"}, "Change", committer=SYNC)
        self.assertEqual(self.scan("--commits", c)[0], 1)
        self.assertEqual(self.scan("--commits", c, "--sync-identity", "batonly-sync <sync@example.invalid>")[0], 0)
        # not as the author
        c2 = self.repo.commit({"a.md": "y\n"}, "Change", author=SYNC, committer=SYNC)
        self.assertEqual(self.scan("--commits", c2, "--sync-identity", "batonly-sync <sync@example.invalid>")[0], 1)

    def test_report_mode_shows_what_would_be_mapped_and_does_not_fail(self):
        c = self.repo.commit({"a.md": "x\n"}, "Change", author=("batonly-bot", "jane.doe+bot@" + "batonly.ai"))
        code, doc, _ = self.scan("--commits", c, "--identity", "report")
        self.assertEqual(code, 0)
        self.assertEqual([x["severity"] for x in doc["findings"] if x["kind"] == "identity"], ["notice"])

    def test_an_identity_that_cannot_be_mapped_blocks_even_in_report_mode(self):
        c = self.repo.commit({"a.md": "x\n"}, "Change", author=("nobody", ""))
        code, doc, _ = self.scan("--commits", c, "--identity", "report")
        self.assertEqual(code, 1)
        self.assertIn("identity_unmappable", self.kinds(doc, "block"))

    def test_title_convention(self):
        for title in ("Fix the race (#1165)", "Merge pull request #1962 from acme-owner/x", "Merge branch 'a' from foo/bar"):
            c = self.repo.commit({"a.md": title}, title)
            code, doc, _ = self.scan("--commits", c)
            self.assertIn("title_convention", self.kinds(doc, "block"), title)
        c = self.repo.commit({"a.md": "ok"}, "Fix the race (workshop 1165)")
        self.assertEqual(self.scan("--commits", c)[0], 0)

    def test_message_and_names_on_the_commit_are_scanned(self):
        c = self.repo.commit({"a.md": "x\n"}, "Change\n\nDeployed to stage-relay.batonly.ai:9443 with " + GH_TOKEN + "\n",
                             author=("zorbo-pc", BOT[1]))
        code, doc, _ = self.scan("--commits", c)
        self.assertEqual(code, 1)
        self.assertTrue({"secret", "relay_staging", "machine_name", "identity"} <= self.kinds(doc))
        self.assertNotIn(GH_TOKEN, (self.dir / "out.json").read_text())

    def test_changed_files_are_scanned_per_commit_and_metadata_only_skips_them(self):
        base = self.repo.commit({"a.md": "fine\n"}, "One")
        c = self.repo.commit({"b.md": "acme-owner\n"}, "Two", parents=[base])
        code, doc, _ = self.scan("--commits", c, "^" + base)
        self.assertEqual(code, 1)
        self.assertEqual([(x["path"], x["commit"]) for x in doc["findings"]], [("b.md", c)])
        code, doc, _ = self.scan("--commits", c, "^" + base, "--metadata-only")
        self.assertEqual(code, 0)

    def test_co_author_notices_are_reported_not_blocking(self):
        c = self.repo.commit({"a.md": "x\n"}, "Change\n\nCo-authored-by: Jane Doe <2223344+someone@users.noreply.github.com>\n")
        code, doc, _ = self.scan("--commits", c)
        self.assertEqual(code, 0)
        self.assertIn("coauthor_noreply", self.kinds(doc, "notice"))


class CoAuthorPersonalAddress(Base):
    def test_a_personal_address_in_a_trailer_blocks(self):
        c = self.repo.commit({"a.md": "x\n"}, "Change\n\nCo-authored-by: Someone <" + "someone" + "@" + "gmail.com>\n")
        code, doc, _ = self.scan("--commits", c)
        self.assertEqual(code, 1)
        self.assertEqual([x["kind"] for x in doc["findings"]], ["personal_email"])


class OutsideContributor(Base):
    """Note 6.4: the merge M carries Landed-From; the commits up to the named head are the contributor's."""

    def setup_landing(self, head_in_trailer=None, stranger_files=None):
        base = self.repo.commit({"a.md": "base\n"}, "Base")
        stranger = ("A. Contributor", "contrib" + "@" + "example.org")
        s1 = self.repo.commit(stranger_files or {"b.md": "their change\n"}, "Add b (#7)\n\nSigned-off-by: A. Contributor <contrib@example.org>",
                              parents=[base], author=stranger, committer=("GitHub", "noreply@github.com"))
        head = head_in_trailer or s1
        m = self.repo.commit({}, "Land the contribution\n\nLanded-From: example/public#7 @ " + head,
                             parents=[base, s1], committer=SYNC)
        return base, s1, m

    def test_the_contributors_own_identity_is_not_flagged_but_ours_still_is(self):
        base, s1, m = self.setup_landing()
        code, doc, _ = self.scan("--commits", m, "^" + base, "--sync-identity", "batonly-sync <sync@example.invalid>")
        self.assertEqual(code, 0, doc["findings"])
        self.assertEqual(doc["input"]["commits_outside_contributor"], 1)
        # without the exemption the same commit blocks: a workshop commit with that identity does
        plain = self.repo.commit({"b.md": "x\n"}, "Add b", parents=[base], author=("A. Contributor", "contrib@example.org"))
        self.assertEqual(self.scan("--commits", plain, "^" + base)[0], 1)
        # the merge commit itself follows the rule: a wrong committer on M blocks
        m2 = self.repo.commit({}, "Land\n\nLanded-From: example/public#7 @ " + s1, parents=[base, s1],
                              committer=("GitHub", "noreply@github.com"))
        code, doc, _ = self.scan("--commits", m2, "^" + base)
        self.assertEqual(code, 1)
        self.assertEqual([x["commit"] for x in doc["findings"] if x["kind"] == "identity"], [m2])

    def test_their_file_contents_are_still_scanned(self):
        base, s1, m = self.setup_landing(stranger_files={"b.md": "key " + GH_TOKEN + " and zorbo-pc\n"})
        code, doc, _ = self.scan("--commits", m, "^" + base, "--sync-identity", "batonly-sync <sync@example.invalid>")
        self.assertEqual(code, 1)
        self.assertEqual({x["kind"] for x in doc["findings"]}, {"secret", "machine_name"})

    def test_a_trailer_that_does_not_name_the_second_parent_blocks(self):
        base, s1, m = self.setup_landing(head_in_trailer="0123456789abcdef0123456789abcdef01234567")
        code, doc, _ = self.scan("--commits", m, "^" + base, "--sync-identity", "batonly-sync <sync@example.invalid>")
        self.assertEqual(code, 1)
        self.assertIn("identity_unmappable", self.kinds(doc, "block"))
        # and then nothing is exempt: the contributor's commit is checked like ours
        self.assertEqual(doc["input"]["commits_outside_contributor"], 0)


class RelayRecommendation(Base):
    def test_the_two_kinds_of_relay_hit_are_told_apart(self):
        code, doc, _ = self.tree({
            "crates/x/src/lib.rs": 'const D: &str = "wss://relay.' + 'batonly.ai/v1/ws";\n',
            "docs/dev/ops.md": "we run relay." + "batonly.ai on the box\n",
            "docs/protocol/a.md": "use relay." + "batonly.ai:8443 for tests\n",
            "crates/y/src/b.rs": 'let s = "https://stage-relay.batonly.ai:2096"; let b = "acme-relay-prod-files-123456";\n'})
        rec = {(x["path"], x["kind"]): x["recommend"] for x in doc["findings"] if x["kind"].startswith("relay_")}
        self.assertEqual(rec[("crates/x/src/lib.rs", "relay_hosted")], "leave")
        self.assertEqual(rec[("docs/dev/ops.md", "relay_hosted")], "rewrite")
        self.assertEqual(rec[("docs/protocol/a.md", "relay_hosted")], "rewrite")  # a port other than 443
        self.assertEqual(rec[("crates/y/src/b.rs", "relay_staging")], "rewrite")
        self.assertEqual(rec[("crates/y/src/b.rs", "relay_bucket")], "rewrite")
        self.assertEqual(doc["summary"]["relay_hosted"]["recommend"], {"leave": 1, "rewrite": 2})


@unittest.skipUnless((HERE / "words.txt").exists(), "words.txt is held back from the public repo")
class RealWordList(unittest.TestCase):
    """The workshop's real list is well formed and passes a clean file. It holds no real name here:
    the real words are read from words.txt only, never written in this file."""

    def test_real_list_loads_and_a_clean_file_passes(self):
        with tempfile.TemporaryDirectory() as d:
            r = Repo(Path(d) / "r")
            c = r.commit({"a.md": "A plain sentence about nothing in particular.\n"}, "x")
            out, held = Path(d) / "o.json", Path(d) / "held.txt"
            held.write_text("nothing/\n")
            p = subprocess.run([sys.executable, "-I", str(SCAN), "--repo", str(r.root), "--tree", c, "--out", str(out),
                                "--held-back", str(held)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertGreater(json.loads(out.read_text())["input"]["words"], 10)

    def test_every_word_line_names_its_source_and_a_regex_that_compiles(self):
        n = 0
        for ln in (HERE / "words.txt").read_text(encoding="utf-8").splitlines():
            if ln.strip() and not ln.lstrip().startswith("#"):
                parts = ln.split(" | ")
                self.assertEqual(len(parts), 5, ln[:30])
                self.assertTrue(parts[4].strip())
                n += 1
        self.assertGreater(n, 10)

    def test_held_back_list_names_only_paths_and_globs(self):
        for ln in (HERE / "held-back-paths.txt").read_text().splitlines():
            ln = ln.split("#", 1)[0].strip()
            self.assertNotIn(" ", ln)


@unittest.skipUnless(
    all((HERE / n).exists() for n in ("words.txt", "held-back-paths.txt", "allow.txt")),
    "words.txt and held-back-paths.txt are held back from the public repo",
)
class PublishedAllowFile(unittest.TestCase):
    """allow.txt is itself published, so its own lines must scan clean with the real lists:
    a reason that quotes a flagged phrase would stop the sync."""

    def test_real_allow_file_scans_clean(self):
        with tempfile.TemporaryDirectory() as d:
            r = Repo(Path(d) / "r")
            c = r.commit({"scripts/publish-scan/allow.txt": (HERE / "allow.txt").read_text(encoding="utf-8")}, "x")
            out = Path(d) / "o.json"
            cmd = [sys.executable, "-I", str(SCAN), "--repo", str(r.root), "--tree", c, "--out", str(out),
                   "--held-back", str(HERE / "held-back-paths.txt"), "--words", str(HERE / "words.txt"),
                   "--allow", str(HERE / "allow.txt")]
            if (HERE / "extra-words.txt").exists():
                cmd += ["--extra-words", str(HERE / "extra-words.txt")]
            p = subprocess.run(cmd, capture_output=True, text=True)
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(p.returncode, 0, [(x["kind"], x["severity"], x.get("line")) for x in doc["findings"]])
            self.assertEqual(doc["findings"], [])


if __name__ == "__main__":
    unittest.main()
