#!/usr/bin/env python3
"""The Linux clippy + test shards in .github/workflows/ci.yml leave nothing out.

Run: python3 -I scripts/ci/test_linux_shards.py (Python 3.11+, for tomllib;
standard library only).

The Linux leg of clippy + test runs as five shards (check-linux, 14 Dec 2026
as two, five since 17 Dec 2026): three connector tests shards, `clippy` and
`other tests`.
This reads the shards' `cargo test` arguments out of the workflow and the
workspace members out of the Cargo.toml files, and checks:
  - every workspace crate is tested by exactly one shard (none left out,
    none twice), and every crate a shard names is a workspace member;
  - clippy runs in exactly one shard, over the whole workspace, all targets;
    since 17 Dec 2026 that shard (`clippy`) runs no tests, and `other tests`
    runs the other crates' tests beside it;
  - the test step runs the shard's own arguments, on every shard but
    `clippy` (its `if`s evaluated by scripts/ci/gha_expr.py, no `eval`);
  - `clippy + test (ubuntu-latest)` (check-linux-all) needs the shards, runs
    always, and passes only on the shards' `success` (on a quick PR without code
    `check-linux` is skipped and `clippy (ubuntu-latest, quick)` must pass
    instead); `merge gate` needs the shards
    (check-linux), check-linux-quick and check-linux-all.
The checker itself is tested too: a crate in no shard, a crate in two, and an
unknown crate each fail it.
What it does not prove: that each crate is built with the same features as in
one `--workspace` run. Split runs resolve features per shard (cargo's feature
unification covers only the crates a command builds), so a feature turned on
only by another crate's dev-dependencies is off in a shard without that crate.
"""
import os
import re
import sys
import tomllib
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gha_expr  # noqa: E402
REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
WORKFLOW = os.path.join(REPO, ".github", "workflows", "ci.yml")


def workspace_crates(root=REPO):
    with open(os.path.join(root, "Cargo.toml"), "rb") as fh:
        members = tomllib.load(fh)["workspace"]["members"]
    names = set()
    for member in members:
        if any(c in member for c in "*?["):
            raise AssertionError(f"a glob in workspace.members ({member!r}): list the crates by path")
        with open(os.path.join(root, member, "Cargo.toml"), "rb") as fh:
            names.add(tomllib.load(fh)["package"]["name"])
    return names


def job_block(text, job):
    start = text.index(f"\n  {job}:\n")
    nxt = re.search(r"\n  [a-z0-9-]+:\n", text[start + 1:])
    return text[start:start + 1 + nxt.start()] if nxt else text[start:]


def shards(block):
    """The matrix entries of check-linux, as dicts of their three keys."""
    m = re.search(r"\n      matrix:\n        include:\n((?:          .*\n)+)", block)
    if not m:
        raise AssertionError("check-linux has no matrix include list")
    out = []
    for line in m.group(1).splitlines():
        item = re.fullmatch(r"          (?:(- )|  )(\w+): (.*)", line)
        if not item:
            raise AssertionError(f"unexpected line in the shard list: {line!r}")
        if item.group(1):
            out.append({})
        value = item.group(3)
        out[-1][item.group(2)] = "" if value == '""' else value
    return out


def workspace_dirs(root=REPO):
    """Each workspace crate's name and folder."""
    with open(os.path.join(root, "Cargo.toml"), "rb") as fh:
        members = tomllib.load(fh)["workspace"]["members"]
    out = {}
    for member in members:
        with open(os.path.join(root, member, "Cargo.toml"), "rb") as fh:
            out[tomllib.load(fh)["package"]["name"]] = os.path.join(root, member)
    return out


def targets_of_crate(crate_dir):
    """What `cargo test -p <crate>` runs, as target names: `lib`, `bins` and
    `test:<name>` for each tests/*.rs (cargo's auto-discovered test binaries)."""
    out = {"lib", "bins"}
    tests = os.path.join(crate_dir, "tests")
    if os.path.isdir(tests):
        out |= {"test:" + f[:-3] for f in os.listdir(tests) if f.endswith(".rs")}
    return out


def doc_tests(crate_dir):
    """Doc-comment code blocks in src/ that rustdoc would run as doc tests: a
    fence with no language or `rust` (a split crate runs none: no shard does)."""
    found = []
    for base, _, files in os.walk(os.path.join(crate_dir, "src")):
        for f in files:
            if not f.endswith(".rs"):
                continue
            path = os.path.join(base, f)
            inside = False
            with open(path, encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    m = re.match(r"\s*(?:///|//!)\s*```\s*([\w,-]*)", line)
                    if not m:
                        continue
                    if not inside:
                        langs = [x for x in m.group(1).split(",") if x]
                        if not langs or "rust" in langs or all(x in ("ignore", "no_run", "should_panic", "compile_fail",
                                                                     "edition2021", "edition2024") for x in langs):
                            if "ignore" not in langs:
                                found.append(f"{os.path.relpath(path, crate_dir)}:{n}")
                    inside = not inside
    return found


def targets_of(test_args, members):
    """What `cargo test <test_args>` tests in a workspace of `members`: a dict
    from crate to None (all of its tests) or to the set of its targets given
    by --lib, --bins and --test (only with exactly one -p)."""
    words = test_args.split()
    chosen, excluded, workspace, targets = set(), set(), False, set()
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--workspace":
            workspace = True
        elif w in ("-p", "--package", "--exclude") and i + 1 < len(words):
            name = words[i + 1]
            if name not in members:
                raise AssertionError(f"{w} {name}: not a workspace crate")
            (excluded if w == "--exclude" else chosen).add(name)
            i += 1
        elif w in ("--lib", "--bins"):
            targets.add(w[2:])
        elif w == "--test" and i + 1 < len(words):
            targets.add("test:" + words[i + 1])
            i += 1
        else:
            raise AssertionError(f"unexpected cargo test argument {w!r} in {test_args!r}")
        i += 1
    if workspace == bool(chosen):
        raise AssertionError(f"{test_args!r}: give either --workspace or -p, exactly one of them")
    if excluded and not workspace:
        raise AssertionError(f"{test_args!r}: --exclude only goes with --workspace")
    if targets and (workspace or len(chosen) != 1):
        raise AssertionError(f"{test_args!r}: --lib, --bins and --test only with exactly one -p")
    crates = (members - excluded) if workspace else chosen
    return {c: (set(targets) if targets else None) for c in crates}


def crates_of(test_args, members):
    """The crates `cargo test <test_args>` tests (all or some of their targets)."""
    return set(targets_of(test_args, members))


def check_cover(shard_args, members, crate_targets=None):
    """Raise unless every member is tested exactly once: by one shard whole,
    or split by target over shards so that each of its targets (from
    `crate_targets`, crate -> set) is in exactly one shard, none unknown."""
    whole, split = {}, {}
    for args in shard_args:
        for crate, targets in targets_of(args, members).items():
            if crate in whole or (targets is None and crate in split):
                raise AssertionError(f"{crate} is tested twice: {(whole.get(crate) or args)!r} and {args!r}")
            if targets is None:
                whole[crate] = args
                continue
            have = split.setdefault(crate, {})
            for t in targets:
                if t in have:
                    raise AssertionError(f"{crate} {t} is in two shards: {have[t]!r} and {args!r}")
                have[t] = args
    for crate, have in split.items():
        known = (crate_targets or {}).get(crate)
        if known is None:
            raise AssertionError(f"{crate} is split by target but its targets are not known")
        # A live test (`*_live`) is kept in the workshop and is not in the public
        # repo (R5): the shard may name it; the step leaves out a missing one.
        unknown = {t for t in set(have) - known if not t.endswith("_live")}
        if unknown:
            raise AssertionError(f"{crate}: no such target {', '.join(sorted(unknown))}")
        missing = known - set(have)
        if missing:
            raise AssertionError(f"{crate}: in no shard: {', '.join(sorted(missing))}")
    missing = members - set(whole) - set(split)
    if missing:
        raise AssertionError(f"in no shard: {', '.join(sorted(missing))}")


class TheChecker(unittest.TestCase):
    MEMBERS = {"a", "b", "c"}

    def test_whole_cover_passes(self):
        check_cover(["-p a", "--workspace --exclude a"], self.MEMBERS)
        check_cover(["-p a -p b", "-p c"], self.MEMBERS)

    def test_a_crate_in_no_shard_fails(self):
        with self.assertRaisesRegex(AssertionError, "in no shard: c"):
            check_cover(["-p a", "-p b"], self.MEMBERS)

    def test_a_crate_in_two_shards_fails(self):
        with self.assertRaisesRegex(AssertionError, "a is tested twice"):
            check_cover(["-p a", "--workspace"], self.MEMBERS)

    def test_an_unknown_crate_fails(self):
        with self.assertRaisesRegex(AssertionError, "not a workspace crate"):
            check_cover(["-p a", "--workspace --exclude a --exclude zz"], self.MEMBERS)

    def test_an_unknown_argument_fails(self):
        with self.assertRaisesRegex(AssertionError, "unexpected cargo test argument"):
            check_cover(["-p a", "--workspace --exclude a --doc"], self.MEMBERS)

    TARGETS = {"a": {"lib", "bins", "test:x", "test:y"}}

    def test_a_crate_split_by_target_passes_when_every_target_is_in_one_shard(self):
        check_cover(["-p a --lib --bins", "-p a --test x --test y", "--workspace --exclude a"], self.MEMBERS, self.TARGETS)

    def test_a_test_binary_in_no_shard_fails(self):
        with self.assertRaisesRegex(AssertionError, "a: in no shard: test:y"):
            check_cover(["-p a --lib --bins", "-p a --test x", "--workspace --exclude a"], self.MEMBERS, self.TARGETS)

    def test_a_test_binary_in_two_shards_fails(self):
        with self.assertRaisesRegex(AssertionError, "a test:x is in two shards"):
            check_cover(["-p a --lib --bins --test x", "-p a --test x --test y", "--workspace --exclude a"],
                        self.MEMBERS, self.TARGETS)

    def test_an_unknown_test_binary_fails(self):
        with self.assertRaisesRegex(AssertionError, "a: no such target test:z"):
            check_cover(["-p a --lib --bins --test z", "-p a --test x --test y", "--workspace --exclude a"],
                        self.MEMBERS, self.TARGETS)

    def test_a_split_crate_also_tested_whole_fails(self):
        with self.assertRaisesRegex(AssertionError, "a is tested twice"):
            check_cover(["-p a --lib --bins --test x --test y", "--workspace"], self.MEMBERS, self.TARGETS)

    def test_targets_go_with_exactly_one_crate(self):
        with self.assertRaisesRegex(AssertionError, "only with exactly one -p"):
            check_cover(["-p a -p b --lib", "-p c"], self.MEMBERS, self.TARGETS)


class TheShardsInCi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(WORKFLOW, encoding="utf-8") as fh:
            cls.text = fh.read()
        cls.block = job_block(cls.text, "check-linux")
        cls.shards = shards(cls.block)
        cls.members = workspace_crates()
        cls.dirs = workspace_dirs()

    def test_five_shards_with_names(self):
        # Three connector shards (16 Dec 2026), clippy and the other tests
        # (17 Dec 2026).
        self.assertEqual(len(self.shards), 5, self.shards)
        for s in self.shards:
            self.assertEqual(set(s), {"shard", "cache", "clippy", "test_args"}, s)
            # rust-cache keys may hold no comma.
            self.assertRegex(s["cache"], r"\A[a-z0-9-]+\Z")
        self.assertEqual(len({s["shard"] for s in self.shards}), 5)
        self.assertEqual(len({s["cache"] for s in self.shards}), 5)
        self.assertEqual([s["shard"] for s in self.shards][3:], ["clippy", "other tests"])
        self.assertIn("key: ${{ matrix.cache }}", self.block)

    def test_every_crate_in_exactly_one_shard(self):
        # A crate split by target (the connector): every one of its targets,
        # each tests/*.rs binary included, in exactly one shard.
        targets = {name: targets_of_crate(d) for name, d in self.dirs.items()}
        check_cover([s["test_args"] for s in self.shards if s["test_args"]], self.members, targets)
        # Only the clippy shard has no tests of its own.
        self.assertEqual([s["shard"] for s in self.shards if not s["test_args"]], ["clippy"])

    def test_the_connector_is_split_in_three_and_has_no_doc_tests(self):
        conn = [s for s in self.shards if s["shard"].startswith("connector tests")]
        self.assertEqual([s["shard"] for s in conn], ["connector tests 1", "connector tests 2", "connector tests 3"])
        for s in conn:
            self.assertTrue(s["test_args"].startswith("-p batonly-connector "), s)
            self.assertEqual(s["clippy"], "false", s)
        # No shard runs doc tests (`--doc` can't go with --lib/--test), so a
        # split crate must have none.
        self.assertEqual(doc_tests(self.dirs["batonly-connector"]), [])

    def test_the_doc_test_finder(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "src"))
            with open(os.path.join(d, "src", "lib.rs"), "w", encoding="utf-8") as fh:
                fh.write("/// ```text\n/// x\n/// ```\n//! ```toml\n//! a = 1\n//! ```\n/// ```ignore\n/// y\n/// ```\n")
            self.assertEqual(doc_tests(d), [])
            with open(os.path.join(d, "src", "lib.rs"), "a", encoding="utf-8") as fh:
                fh.write("/// ```\n/// let a = 1;\n/// ```\n/// ```rust,no_run\n/// f();\n/// ```\n")
            self.assertEqual(doc_tests(d), ["src/lib.rs:10", "src/lib.rs:13"])

    def test_clippy_once_over_the_whole_workspace(self):
        self.assertEqual(sorted(s["clippy"] for s in self.shards), ["false", "false", "false", "false", "true"])
        self.assertEqual([s["shard"] for s in self.shards if s["clippy"] == "true"], ["clippy"])
        self.assertIn("\n      - run: cargo clippy --locked --workspace --all-targets -- -D warnings\n"
                      "        if: env.SHARD_RUNS == 'true' && matrix.clippy\n", self.block)
        self.assertEqual(self.block.count("cargo clippy"), 1)

    def test_every_shard_runs_its_tests(self):
        # The step passes `matrix.test_args` through SHARD_TEST_ARGS and drops a
        # `--test NAME` this repo lacks (a live test, R5), then runs cargo test once.
        self.assertIn("\n      - name: cargo test (shard)\n"
                      "        if: env.SHARD_RUNS == 'true' && matrix.test_args != ''\n", self.block)
        self.assertIn("SHARD_TEST_ARGS: ${{ matrix.test_args }}", self.block)
        self.assertEqual(self.block.count("cargo test --locked"), 1)
        self.assertIn("\n      fail-fast: false\n", self.block)

    def test_the_named_check_needs_the_shards(self):
        block = job_block(self.text, "check-linux-all")
        self.assertIn("\n    name: clippy + test (ubuntu-latest)\n", block)
        self.assertIn("\n    needs: [changes, check-linux, check-linux-quick]\n", block)
        self.assertIn("\n    if: always()\n", block)
        self.assertIn("SHARDS: ${{ needs.check-linux.result }}", block)
        self.assertIn('elif [ "${SHARDS}" = "success" ] && [ "${QUICK}" != "true" ]; then', block)
        # A quick PR: the connector shards' success with the quick clippy, or
        # (no connector change) the shards skipped with the quick clippy passed.
        self.assertIn('if [ "${SHARDS}" = "success" ] && [ "${QUICK}" = "true" ] && [ "${QUICK_RESULT}" = "success" ]; then', block)
        self.assertIn('elif [ "${QUICK}" = "true" ] && [ "${CODE}" != "true" ] && [ "${SHARDS}" = "skipped" ] '
                      '&& [ "${QUICK_RESULT}" = "success" ]; then', block)

    def test_a_quick_pr_with_a_code_change_runs_only_the_connector_shards(self):
        # 16 Dec 2026 (train 168): the job runs on a quick PR with a code change,
        # and then only the connector tests shards work; every other step of the
        # job is gated by the same SHARD_RUNS.
        self.assertIn("\n    if: needs.changes.outputs.quick != 'true' || needs.changes.outputs.code == 'true'\n",
                      self.block)
        self.assertIn("\n      SHARD_RUNS: ${{ needs.changes.outputs.code == 'true' && (needs.changes.outputs.quick != 'true' "
                      "|| startsWith(matrix.shard, 'connector tests')) }}\n", self.block)
        # Only the connector shards' names start so: the other two shards do nothing there.
        self.assertEqual(sum(s["shard"].startswith("connector tests") for s in self.shards), 3)
        self.assertNotIn("needs.changes.outputs.code == 'true'\n", self.block.split("    steps:\n", 1)[1])

    def step_if(self, run):
        """The `if` of the step whose `run` line is `run`."""
        if run == "cargo test":
            m = re.search(r"\n      - name: cargo test \(shard\)\n        if: (.*)\n", self.block)
        else:
            m = re.search(rf"\n      - run: {re.escape(run)}\n        if: (.*)\n", self.block)
        self.assertIsNotNone(m, run)
        return m.group(1)

    def shard_runs(self, shard, quick, code):
        expr = re.search(r"\n      SHARD_RUNS: \$\{\{ (.*) \}\}\n", self.block).group(1)
        return gha_expr.truthy(gha_expr.evaluate(expr, {
            "needs": {"changes": {"outputs": {"quick": quick, "code": code}}},
            "matrix": shard}))

    def test_which_shard_runs_what(self):
        # By gha_expr (no eval): on every run with a code change, clippy only
        # in the clippy shard and tests in every other; on a quick PR only
        # the connector shards work (clippy (ubuntu-latest, quick) lints).
        clippy_if = self.step_if("cargo clippy --locked --workspace --all-targets -- -D warnings")
        test_if = self.step_if("cargo test")
        for quick in ("true", "false"):
            for code in ("true", "false"):
                for s in self.shards:
                    matrix = {k: (v == "true" if k == "clippy" else v) for k, v in s.items()}
                    runs = self.shard_runs(matrix, quick, code)
                    env = {"SHARD_RUNS": "true" if runs else "false"}
                    ctx = {"env": env, "matrix": matrix}
                    lint = gha_expr.truthy(gha_expr.evaluate(clippy_if, ctx))
                    test = gha_expr.truthy(gha_expr.evaluate(test_if, ctx))
                    want_runs = code == "true" and (quick != "true" or s["shard"].startswith("connector tests"))
                    self.assertEqual(runs, want_runs, (s["shard"], quick, code))
                    self.assertEqual(lint, want_runs and s["shard"] == "clippy", (s["shard"], quick, code))
                    self.assertEqual(test, want_runs and s["shard"] != "clippy", (s["shard"], quick, code))

    def test_the_test_step_condition_matters(self):
        # Mutation: without its test_args check the clippy shard would run
        # `cargo test --locked`, which in this virtual workspace tests every
        # crate a second time.
        bare = "env.SHARD_RUNS == 'true'"
        ctx = {"env": {"SHARD_RUNS": "true"}, "matrix": {"test_args": ""}}
        self.assertTrue(gha_expr.truthy(gha_expr.evaluate(bare, ctx)))
        self.assertFalse(gha_expr.truthy(gha_expr.evaluate(
            self.step_if("cargo test"), ctx)))

    def test_the_gate_needs_both(self):
        gate = job_block(self.text, "merge-gate")
        for job in ("check-linux", "check-linux-all"):
            self.assertIn(f"\n      - {job}\n", gate)

    def test_shards_run_on_the_hosted_linux_image(self):
        m = re.search(r"\n    runs-on: (.*)\n", self.block)
        self.assertEqual(m.group(1), "ubuntu-latest")


SHORT_JOBS = ("relay-deps", "release-profile", "blob-s3")


class TheShortLinuxJobs(unittest.TestCase):
    """The three short jobs run on the same hosted image as the shards."""

    @classmethod
    def setUpClass(cls):
        with open(WORKFLOW, encoding="utf-8") as fh:
            cls.text = fh.read()

    def test_same_hosted_image_as_the_shards(self):
        for job in SHORT_JOBS + ("check-linux",):
            m = re.search(r"\n    runs-on: (.*)\n", job_block(self.text, job))
            self.assertEqual(m.group(1), "ubuntu-latest", job)


if __name__ == "__main__":
    unittest.main(verbosity=1)
