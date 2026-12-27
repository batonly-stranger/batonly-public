"""Tests for changed-crates.py. Run: python3 -I -m unittest discover -s scripts/ci -p 'test_changed_crates.py'

The Cargo.toml tests need Python 3.11+ (tomllib) and skip on older ones;
the comparison with `cargo metadata` on the real workspace also needs cargo.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
_spec = importlib.util.spec_from_file_location("changed_crates", os.path.join(_HERE, "changed-crates.py"))
cc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cc)

try:
    import tomllib  # noqa: F401

    HAVE_TOMLLIB = True
except ImportError:
    HAVE_TOMLLIB = False

# A small copy of the real graph (Cargo.toml, 2 Dec 2026): (name, dir, [(dependency, kind)]).
SPEC = [
    ("batonly-core", "crates/batonly-core", [("batonly-core", "dev")]),
    ("batonly-winpipe", "crates/batonly-winpipe", []),
    ("batonly-winjob", "crates/batonly-winjob", []),
    ("batonly-update", "crates/batonly-update", []),
    ("batonly-relay-client", "crates/batonly-relay-client", [("batonly-core", None), ("batonly-winpipe", None)]),
    ("batonly-relay", "crates/batonly-relay", [("batonly-core", None), ("batonly-relay-client", None)]),
    ("batonly-proxy", "crates/batonly-proxy", [("batonly-core", None)]),
    ("batonly-client", "crates/batonly-client", [("batonly-core", None), ("batonly-proxy", None), ("batonly-relay", "dev")]),
    (
        "batonly-connector",
        "crates/batonly-connector",
        [("batonly-core", None), ("batonly-proxy", None), ("batonly-client", "dev"), ("batonly-winjob", "dev-windows")],
    ),
    ("batonly-cli", "crates/batonly-cli", [("batonly-client", None), ("batonly-connector", None), ("batonly-update", "build")]),
    ("batonly-desktop", "apps/desktop/src-tauri", [("batonly-client", None), ("batonly-update", None)]),
]
DIRS = {n: d for n, d, _ in SPEC}


def metadata(root="/w", sep="/"):
    """`cargo metadata --no-deps` for SPEC."""
    j = lambda *parts: sep.join(parts)  # noqa: E731
    pkgs = []
    for name, d, deps in SPEC:
        pkgs.append(
            {
                "id": f"path+file://{root}/{d}#0.1.0",
                "name": name,
                "manifest_path": j(root, *d.split("/"), "Cargo.toml"),
                "dependencies": [
                    {"name": n, "source": None, "kind": (k or "").split("-")[0] or None, "path": j(root, *DIRS[n].split("/"))}
                    for n, k in deps
                ]
                + [{"name": "serde", "source": "registry+https://github.com/rust-lang/crates.io-index", "kind": None}],
            }
        )
    return {"workspace_root": root, "workspace_members": [p["id"] for p in pkgs], "packages": pkgs}


def write_workspace(root):
    """SPEC as Cargo.toml files: workspace = true, plain paths, a renamed
    dependency and a [target.'cfg(windows)'] table, as the real manifests use."""
    ws_deps = "\n".join(f'{n} = {{ path = "{d}" }}' for n, d, _ in SPEC if n != "batonly-desktop")
    members = ", ".join(f'"{d}"' for _, d, _ in SPEC)
    with open(os.path.join(root, "Cargo.toml"), "w") as f:
        f.write(f'[workspace]\nresolver = "3"\nmembers = [\n  {members},\n]\n\n[workspace.dependencies]\n{ws_deps}\nserde = "1"\n')
    for i, (name, d, deps) in enumerate(SPEC):
        sections = {}
        for n, k in deps:
            section = {
                None: "dependencies",
                "dev": "dev-dependencies",
                "build": "build-dependencies",
                "dev-windows": "target.'cfg(windows)'.dev-dependencies",
            }[k]
            if i % 3 == 0:
                rel = os.path.relpath(DIRS[n], d).replace(os.sep, "/")
                line = f'{n} = {{ path = "{rel}" }}'
            elif i % 3 == 1:
                line = f"{n} = {{ workspace = true }}"
            else:
                # Renamed: the key is the local name, `package` the crate.
                rel = os.path.relpath(DIRS[n], d).replace(os.sep, "/")
                line = f'my-{n} = {{ package = "{n}", path = "{rel}" }}'
            sections.setdefault(section, []).append(line)
        body = f'[package]\nname = "{name}"\nversion.workspace = true\n\n[dependencies]\nserde = {{ workspace = true }}\n'
        body += "".join(f"\n[{s}]\n" + "\n".join(lines) + "\n" for s, lines in sections.items() if s != "dependencies")
        if "dependencies" in sections:
            body = body.replace("[dependencies]\n", "[dependencies]\n" + "\n".join(sections["dependencies"]) + "\n", 1)
        os.makedirs(os.path.join(root, *d.split("/")))
        with open(os.path.join(root, *d.split("/"), "Cargo.toml"), "w") as f:
            f.write(body)


class _SelectCases:
    """Shared cases; each subclass supplies the graph."""

    graph = None

    def sel(self, paths, graph=None):
        return cc.select(paths, graph or self.graph or cc.load_workspace_metadata(metadata()))[0]

    def test_path_aliases_on_windows_test_everything(self):
        for p in (
            "apps/desktop/SRC-TA~1/src/lib.rs",
            "crates/batonly-cli/src/ma\u0131n.rs",
            "crates/batonly-cli/src./main.rs",
            "crates/batonly-cli/src /main.rs",
        ):
            with self.subTest(p=p):
                self.assertIsNone(self.sel([p]), p)

    def test_leaf_crate_selects_only_itself(self):
        self.assertEqual(self.sel(["crates/batonly-cli/tests/x.rs"]), ["batonly-cli"])

    def test_core_change_pulls_in_its_dependents(self):
        self.assertEqual(
            self.sel(["crates/batonly-core/src/lib.rs"]),
            [
                "batonly-cli",
                "batonly-client",
                "batonly-connector",
                "batonly-core",
                "batonly-desktop",
                "batonly-proxy",
                "batonly-relay",
                "batonly-relay-client",
            ],
        )

    def test_dev_and_build_dependency_edges_count(self):
        # winjob is only a (Windows-only) dev-dependency of the connector; the cli depends on the connector.
        self.assertEqual(
            self.sel(["crates/batonly-winjob/src/lib.rs"]),
            ["batonly-cli", "batonly-connector", "batonly-winjob"],
        )
        # relay -> client (dev) -> connector (dev), cli, desktop.
        self.assertEqual(
            self.sel(["crates/batonly-relay/src/main.rs"]),
            ["batonly-cli", "batonly-client", "batonly-connector", "batonly-desktop", "batonly-relay"],
        )
        # update -> cli (build), desktop.
        self.assertEqual(self.sel(["crates/batonly-update/src/lib.rs"]), ["batonly-cli", "batonly-desktop", "batonly-update"])

    def test_root_lock_file_means_full(self):
        self.assertIsNone(self.sel(["crates/batonly-cli/src/main.rs", "Cargo.lock"]))

    def test_other_build_inputs_mean_full(self):
        for p in [
            "Cargo.toml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "clippy.toml",
            ".gitattributes",
            ".github/workflows/ci.yml",
            "scripts/ci/changed-crates.py",
            "apps/desktop/src-tauri/src/lib.rs",
            "apps/desktop/src/lib/lookalike.json",
            "docs/protocol/errors.md",
            "docs/security/threat-model.md",
            "docs/dev/ui-contract.md",
            "docs/dev/guard.md",
            "scripts/release/keyset.py",
            "scripts/contract/versions.env",
            "crates/batonly-gone/src/lib.rs",
            "crates/README.md",
        ]:
            with self.subTest(p=p):
                self.assertIsNone(self.sel(["crates/batonly-cli/src/main.rs", p]))

    def test_docs_only_selects_nothing_so_full(self):
        crates, reason = cc.select(
            ["docs/dev/ci-runners.md", "README.md", ".github/workflows/release.yml"],
            self.graph or cc.load_workspace_metadata(metadata()),
        )
        self.assertIsNone(crates)
        self.assertIn("never skip", reason)

    def test_empty_list_means_full(self):
        self.assertIsNone(self.sel([]))

    def test_rename_counts_old_and_new_path(self):
        # The changes job passes both f.filename and f.previous_filename.
        self.assertEqual(
            self.sel(["crates/batonly-winjob/src/moved.rs", "crates/batonly-update/src/moved.rs"]),
            ["batonly-cli", "batonly-connector", "batonly-desktop", "batonly-update", "batonly-winjob"],
        )
        # A file renamed out of a crate into docs still selects the crate it left.
        self.assertEqual(self.sel(["docs/notes.md", "crates/batonly-cli/tests/notes.md"]), ["batonly-cli"])

    def test_any_crate_manifest_means_full(self):
        # A feature turned on in one member unifies into members that don't
        # depend on it, and CI's graph is the base's: every manifest change
        # tests the whole workspace, so a narrowed run never needs an edge
        # the base graph lacks.
        for p in [
            "crates/batonly-relay/Cargo.toml",
            "crates/batonly-winjob/Cargo.toml",
            "crates/batonly-core/fixtures/Cargo.toml",
            "crates/batonly-new/Cargo.toml",
            "crates/batonly-cli/cargo.toml",
        ]:
            with self.subTest(p=p):
                self.assertIsNone(self.sel(["crates/batonly-cli/tests/x.rs", p]))

    def test_cli_sources_add_the_connector_scan(self):
        self.assertEqual(self.sel(["crates/batonly-cli/src/main.rs"]), ["batonly-cli", "batonly-connector"])

    def test_case_only_matches_mean_full(self):
        for p in [
            "Crates/batonly-cli/src/main.rs",
            "crates/Batonly-CLI/tests/x.rs",
            "CARGO.LOCK",
            "Docs/Protocol/errors.md",
            "scripts/CI/changed-crates.py",
            ".GitHub/workflows/ci.yml",
        ]:
            with self.subTest(p=p):
                self.assertIsNone(self.sel(["crates/batonly-cli/tests/x.rs", p]))
        # Other case differences outside crates/ and the full-run list select nothing.
        self.assertEqual(self.sel(["crates/batonly-cli/tests/x.rs", "Docs/Readme.MD"]), ["batonly-cli"])

    def test_every_member_selected_means_full(self):
        self.assertIsNone(
            self.sel(["crates/batonly-core/a.rs", "crates/batonly-winpipe/a.rs", "crates/batonly-winjob/a.rs", "crates/batonly-update/a.rs"])
        )

    def test_prefix_of_a_crate_name_is_not_that_crate(self):
        # crates/batonly-relay-client must not count as crates/batonly-relay.
        self.assertEqual(
            self.sel(["crates/batonly-relay-client/src/lib.rs"]),
            ["batonly-cli", "batonly-client", "batonly-connector", "batonly-desktop", "batonly-relay", "batonly-relay-client"],
        )

    def test_messages_quote_file_names(self):
        _, reason = cc.select(["crates/x\n::warning::y/a.rs"], self.graph or cc.load_workspace_metadata(metadata()))
        self.assertNotIn("\n", reason)

    def test_bad_input_raises(self):
        with self.assertRaises(cc.InputError):
            self.sel([None])


class SelectFromMetadata(_SelectCases, unittest.TestCase):
    def test_windows_paths_from_cargo(self):
        graph = cc.load_workspace_metadata(metadata(root="D:\\a\\batonly", sep="\\"))
        self.assertEqual(self.sel(["crates/batonly-winjob/src/lib.rs"], graph), ["batonly-cli", "batonly-connector", "batonly-winjob"])

    def test_crate_names_must_not_start_with_a_dash(self):
        for name in ["-p", "--workspace", "-x", "a b", "a\n", "", "ä"]:
            meta = metadata()
            meta["packages"][0]["name"] = name
            with self.subTest(name=name), self.assertRaises(cc.InputError):
                cc.load_workspace_metadata(meta)
        for name in ["_x", "x-", "Batonly_core-2"]:
            self.assertTrue(cc.CRATE_NAME.match(name), name)

    def test_bad_metadata_raises(self):
        with self.assertRaises(cc.InputError):
            cc.load_workspace_metadata({"packages": []})
        meta = metadata()
        meta["packages"][0]["name"] = "core; rm -rf /"
        with self.assertRaises(cc.InputError):
            cc.load_workspace_metadata(meta)


@unittest.skipUnless(HAVE_TOMLLIB, "needs Python 3.11+ (tomllib)")
class SelectFromToml(_SelectCases, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        write_workspace(self.tmp.name)
        self.graph = cc.load_workspace_toml(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_same_graph_as_cargo_metadata(self):
        self.assertEqual(self.graph, cc.load_workspace_metadata(metadata()))

    def edit(self, rel, old, new):
        p = os.path.join(self.tmp.name, *rel.split("/"))
        with open(p) as f:
            text = f.read()
        self.assertIn(old, text)
        with open(p, "w") as f:
            f.write(text.replace(old, new, 1))

    def test_unreadable_workspace_raises(self):
        for rel, old, new in [
            ("Cargo.toml", '"crates/batonly-core"', '"crates/*"'),
            ("Cargo.toml", "[workspace]", "[workspace\n"),
            ("crates/batonly-core/Cargo.toml", 'name = "batonly-core"', 'name = "core; rm -rf /"'),
            ("crates/batonly-core/Cargo.toml", "[package]", "[pkg]"),
        ]:
            with self.subTest(new=new):
                self.edit(rel, old, new)
                with self.assertRaises(cc.InputError):
                    cc.load_workspace_toml(self.tmp.name)
                self.edit(rel, new, old)
        os.remove(os.path.join(self.tmp.name, "crates", "batonly-core", "Cargo.toml"))
        with self.assertRaises(OSError):
            cc.load_workspace_toml(self.tmp.name)


_READS = [
    # (regex, relative to: "file" = the source file's folder, "crate" = CARGO_MANIFEST_DIR)
    (re.compile(r'include_(?:str|bytes)!\(\s*"([^"]+)"\s*\)'), "file"),
    (re.compile(r'CARGO_MANIFEST_DIR"\s*\)\s*\)\s*\.join\(\s*"([^"]+)"\s*\)'), "crate"),
    (re.compile(r'concat!\(\s*env!\(\s*"CARGO_MANIFEST_DIR"\s*\)\s*,\s*"([^"]+)"'), "crate"),
]


@unittest.skipUnless(HAVE_TOMLLIB, "needs Python 3.11+ (tomllib)")
class ReadsOutsideTheCrate(unittest.TestCase):
    """Drift guard: every file a crate compiles in or its tests open by a
    literal path outside the crate must make that crate's tests run when it
    changes (the full-run list, or a crate the crate depends on). Paths built
    in loops (starter_scan.rs walking crates/) aren't visible here: those go
    in SCANNED_BY by hand."""

    def test_every_literal_outside_read_is_covered(self):
        dirs, _ = graph = cc.load_workspace_toml(_REPO)
        missed, seen = [], 0
        for crate_dir, name in dirs.items():
            base = os.path.join(_REPO, *crate_dir.split("/"))
            for top, subdirs, files in os.walk(base):
                subdirs[:] = [d for d in subdirs if d not in ("target", "node_modules", "gen")]
                for fn in files:
                    if not fn.endswith(".rs"):
                        continue
                    src = os.path.join(top, fn)
                    with open(src, encoding="utf-8", errors="replace") as f:
                        text = f.read()
                    for rx, rel_to in _READS:
                        for m in rx.finditer(text):
                            start = os.path.dirname(src) if rel_to == "file" else base
                            target = os.path.relpath(os.path.normpath(os.path.join(start, m.group(1).lstrip("/") if rel_to == "crate" else m.group(1))), _REPO)
                            target = target.replace(os.sep, "/")
                            if target == crate_dir or target.startswith(crate_dir + "/"):
                                continue
                            seen += 1
                            probe = target if os.path.isfile(os.path.join(_REPO, target)) else target + "/x"
                            chosen, reason = cc.select([probe], graph)
                            # None from an empty selection is not coverage.
                            if (chosen is None and "never skip" in reason) or (chosen is not None and name not in chosen):
                                missed.append(f"{os.path.relpath(src, _REPO)} reads {target}")
        self.assertGreater(seen, 10, "the scan found almost nothing: did the patterns break?")
        self.assertEqual(missed, [], "add these to FULL_EXACT/FULL_PREFIXES or SCANNED_BY")


# Opt-in: it runs `cargo metadata`, which may install the pinned toolchain.
@unittest.skipUnless(
    HAVE_TOMLLIB and shutil.which("cargo") and os.environ.get("BATONLY_TEST_CARGO_METADATA") == "1",
    "needs tomllib, cargo and BATONLY_TEST_CARGO_METADATA=1",
)
class RealWorkspace(unittest.TestCase):
    def test_cargo_toml_reading_matches_cargo_metadata(self):
        out = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
            cwd=_REPO,
            check=True,
            stdout=subprocess.PIPE,
        ).stdout
        self.assertEqual(cc.load_workspace_toml(_REPO), cc.load_workspace_metadata(json.loads(out)))


class Main(unittest.TestCase):
    def run_main(self, files, extra=None):
        with tempfile.TemporaryDirectory() as d:
            meta = os.path.join(d, "meta.json")
            with open(meta, "w", encoding="utf-8") as f:
                json.dump(metadata(), f)
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, {}, clear=False), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                os.environ.pop("BATONLY_CHANGED_FILES", None)
                if files is not None:
                    os.environ["BATONLY_CHANGED_FILES"] = files
                code = cc.main(extra if extra is not None else ["--metadata", meta])
            return code, out.getvalue(), err.getvalue()

    def test_prints_p_args(self):
        code, out, _ = self.run_main(json.dumps(["crates/batonly-winjob/src/lib.rs"]))
        self.assertEqual((code, out), (0, "-p batonly-cli -p batonly-connector -p batonly-winjob\n"))

    def test_full_prints_an_empty_line(self):
        for files in [None, "", "[]", json.dumps(["Cargo.lock"])]:
            with self.subTest(files=files):
                code, out, _ = self.run_main(files)
                self.assertEqual((code, out), (0, "\n"))

    def test_malformed_input_exits_1_with_no_args(self):
        for files in ["not json", '{"a": 1}', "[1]"]:
            with self.subTest(files=files):
                code, out, err = self.run_main(files)
                self.assertEqual((code, out), (1, ""))
                self.assertIn("changed-crates:", err)

    def test_no_tomllib_exits_1_and_says_so(self):
        with mock.patch.dict("sys.modules", {"tomllib": None}):
            code, out, err = self.run_main(json.dumps(["crates/batonly-cli/a.rs"]), extra=["--root", _REPO])
        self.assertEqual((code, out), (1, ""))
        self.assertIn("no tomllib", err)

    def test_broad_errors_exit_1_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "files.json")
            with open(bad, "wb") as f:
                f.write(b'["crates/\xff\xfe.rs"]')
            code, out, err = self.run_main(None, extra=["--files-json", bad, "--root", d])
            self.assertEqual((code, out), (1, ""))
            self.assertIn("UnicodeDecodeError", err)
        code, out, err = self.run_main("[" * 200000 + "]" * 200000)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("RecursionError", err)
        self.assertNotIn("Traceback", err)

    @unittest.skipUnless(HAVE_TOMLLIB, "needs Python 3.11+ (tomllib)")
    def test_root_reads_that_folder_only(self):
        # CI: --root ci-base, the base checkout; the job's own workspace
        # (the current folder) may hold anything.
        with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as cwd_dir:
            write_workspace(base)
            with open(os.path.join(cwd_dir, "Cargo.toml"), "w") as f:
                f.write("this is not toml [[[")
            cwd = os.getcwd()
            os.chdir(cwd_dir)
            try:
                code, out, _ = self.run_main(json.dumps(["crates/batonly-winjob/src/lib.rs"]), extra=["--root", base])
                self.assertEqual((code, out), (0, "-p batonly-cli -p batonly-connector -p batonly-winjob\n"))
                code, out, err = self.run_main(json.dumps(["crates/batonly-winjob/src/lib.rs"]), extra=[])
                self.assertEqual((code, out), (1, ""))
            finally:
                os.chdir(cwd)

    @unittest.skipUnless(HAVE_TOMLLIB, "needs Python 3.11+ (tomllib)")
    def test_reads_cargo_toml_by_default(self):
        with tempfile.TemporaryDirectory() as root:
            write_workspace(root)
            cwd = os.getcwd()
            os.chdir(root)
            try:
                code, out, _ = self.run_main(json.dumps(["crates/batonly-winjob/src/lib.rs"]), extra=[])
            finally:
                os.chdir(cwd)
        self.assertEqual((code, out), (0, "-p batonly-cli -p batonly-connector -p batonly-winjob\n"))


if __name__ == "__main__":
    unittest.main()
