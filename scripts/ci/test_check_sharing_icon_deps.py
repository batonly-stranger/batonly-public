#!/usr/bin/env python3
"""Tests of check-sharing-icon-deps.py on made-up `cargo metadata` output in
cargo's own format: each way of slipping code past the list must fail.

  python3 -I scripts/ci/test_check_sharing_icon_deps.py
"""

from __future__ import annotations

import copy
import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("deps", HERE / "check-sharing-icon-deps.py")
assert spec and spec.loader
deps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deps)

IO = deps.CRATES_IO
SUM_A = "a" * 64
SUM_B = "b" * 64
SUM_C = "c" * 64


def pkg(name, version, source=IO, manifest=None):
    return {
        "id": f"{name} {version} ({source or 'path'})",
        "name": name,
        "version": version,
        "source": source,
        "manifest_path": manifest or f"/reg/{name}-{version}/Cargo.toml",
    }


def edge(p, *kinds):
    return {"name": p["name"].replace("-", "_"), "pkg": p["id"],
            "dep_kinds": [{"kind": k, "target": None} for k in kinds]}


ICON = pkg("batonly-sharing-icon", "0.1.0", None, "/w/crates/batonly-sharing-icon/Cargo.toml")
TRAY = pkg("tray-icon", "0.25.1")
SYN = pkg("syn", "3.0.10")
TEMPFILE = pkg("tempfile", "3.0.0")


def base():
    """The icon -> tray-icon (normal) -> syn (build); tempfile is dev only."""
    return {
        "packages": [ICON, TRAY, SYN, TEMPFILE],
        "resolve": {"nodes": [
            {"id": ICON["id"], "deps": [edge(TRAY, None), edge(TEMPFILE, "dev")]},
            {"id": TRAY["id"], "deps": [edge(SYN, "build")]},
            {"id": SYN["id"], "deps": []},
            {"id": TEMPFILE["id"], "deps": []},
        ]},
    }


LOCK = f'''version = 4

[[package]]
name = "tray-icon"
version = "0.25.1"
source = "{IO}"
checksum = "{SUM_A}"
dependencies = [
 "syn",
]

[[package]]
name = "syn"
version = "3.0.10"
source = "{IO}"
checksum = "{SUM_B}"

[[package]]
name = "batonly-sharing-icon"
version = "0.1.0"
'''

ALLOWED = f"""# a comment
tray-icon 0.25.1 {SUM_A}
syn 3.0.10 {SUM_B}  # build time
"""


def add(md, parent, child, *kinds):
    md["packages"].append(child)
    md["resolve"]["nodes"].append({"id": child["id"], "deps": []})
    for n in md["resolve"]["nodes"]:
        if n["id"] == parent["id"]:
            n["deps"].append(edge(child, *kinds))


class Check(unittest.TestCase):
    def errors(self, md=None, lock=LOCK, allowed=ALLOWED):
        return deps.check([md or base()], lock, allowed)

    def assertFails(self, errors, *words):
        self.assertTrue(errors, "expected the check to fail")
        text = "\n".join(errors)
        for w in words:
            self.assertIn(w, text)

    def test_the_reviewed_tree_passes_and_dev_dependencies_dont_count(self):
        self.assertEqual(self.errors(), [])

    def test_a_planted_batonly_crate_fails(self):
        md = base()
        add(md, TRAY, pkg("batonly-core", "0.1.0", None, "/w/crates/batonly-core/Cargo.toml"), None)
        self.assertFails(self.errors(md), "batonly-core 0.1.0 is a path crate")

    def test_a_batonly_crate_renamed_on_import_fails_by_its_real_name(self):
        md = base()
        core = pkg("batonly-core", "0.1.0", None, "/w/crates/batonly-core/Cargo.toml")
        add(md, ICON, core, None)
        # Imported as `windows_sys`: the edge's name is not what is checked.
        md["resolve"]["nodes"][0]["deps"][-1]["name"] = "windows_sys"
        self.assertFails(self.errors(md), "batonly-core 0.1.0 is a path crate")

    def test_a_listed_name_from_a_path_or_git_or_patch_fails(self):
        for source, word in [(None, "is a path crate"),
                             ("git+https://github.com/x/tray-icon?rev=1#abc", "not crates.io"),
                             ("registry+https://example.com/index", "not crates.io")]:
            md = base()
            fake = pkg("tray-icon", "0.25.1", source, "/vendor/tray-icon/Cargo.toml")
            md["packages"][1] = fake
            md["resolve"]["nodes"][0]["deps"][0] = edge(fake, None)
            md["resolve"]["nodes"][1]["id"] = fake["id"]
            self.assertFails(self.errors(md), word)

    def test_a_second_copy_of_a_listed_crate_beside_the_real_one_fails(self):
        for source, word in [(None, "tray-icon 0.25.1 is a path crate"),
                             ("git+https://github.com/x/tray-icon#abc", "tray-icon 0.25.1 comes from git+")]:
            md = base()
            twin = pkg("tray-icon", "0.25.1", source, "/evil/tray-icon/Cargo.toml")
            # `foo = { package = "tray-icon", path = "../evil" }` next to the real one.
            add(md, ICON, twin, None)
            md["resolve"]["nodes"][0]["deps"][-1]["name"] = "foo"
            self.assertFails(self.errors(md), word)

    def test_an_edge_without_kinds_counts_as_normal(self):
        md = base()
        add(md, ICON, pkg("cc", "1.0.0"), None)
        md["resolve"]["nodes"][0]["deps"][-1]["dep_kinds"] = []
        self.assertFails(self.errors(md), "cc 1.0.0 is not in")

    def test_a_changed_checksum_fails(self):
        self.assertFails(self.errors(lock=LOCK.replace(SUM_A, SUM_C)),
                         "tray-icon 0.25.1: Cargo.lock has checksum " + SUM_C)
        self.assertFails(self.errors(allowed=ALLOWED.replace(SUM_B, SUM_C)), "syn 3.0.10: Cargo.lock")

    def test_an_unlisted_crate_fails_through_any_build_edge_or_feature(self):
        for kinds in [(None,), ("build",), ("dev", "build")]:
            md = base()
            add(md, SYN, pkg("cc", "1.0.0"), *kinds)
            self.assertFails(self.errors(md), "cc 1.0.0 is not in")
        # A proc-macro is an ordinary normal edge in the metadata.
        md = base()
        add(md, ICON, pkg("evil-derive", "1.0.0"), None)
        self.assertFails(self.errors(md), "evil-derive 1.0.0 is not in")

    def test_a_crate_reached_on_one_target_only_counts(self):
        windows = base()
        linux = base()
        add(windows, TRAY, pkg("windows-sys", "0.61.2"), None)
        self.assertFails(deps.check([linux, windows], LOCK, ALLOWED), "windows-sys 0.61.2 is not in")

    def test_another_version_of_a_listed_crate_fails(self):
        md = copy.deepcopy(base())
        md["packages"][2] = pkg("syn", "3.0.11")
        md["resolve"]["nodes"][1]["deps"] = [edge(md["packages"][2], "build")]
        md["resolve"]["nodes"][2]["id"] = md["packages"][2]["id"]
        self.assertFails(self.errors(md), "syn 3.0.11 is not in", "syn 3.0.10 is in")

    def test_a_stale_or_broken_list_fails(self):
        self.assertFails(self.errors(allowed=ALLOWED + f"old 1.0.0 {SUM_C}\n"), "old 1.0.0 is in")
        self.assertFails(self.errors(allowed=ALLOWED + "half-line 1.0.0\n"), "expected `name version sha256`")
        self.assertFails(self.errors(allowed=ALLOWED + f"syn 3.0.10 {SUM_B}\n"), "listed twice")

    def test_the_icon_must_be_found_once_at_its_place(self):
        md = base()
        md["packages"][0] = dict(ICON, manifest_path="/elsewhere/Cargo.toml")
        self.assertFails(self.errors(md), "expected one batonly-sharing-icon")
        md = base()
        md["resolve"] = None
        self.assertFails(self.errors(md), "no resolve graph")

    def test_the_real_list_is_well_formed_and_holds_no_batonly_crate(self):
        text = (HERE.parents[1] / deps.ALLOWED).read_text(encoding="utf-8")
        allowed, errors = deps.parse_allowed(text)
        self.assertEqual(errors, [])
        self.assertTrue(allowed)
        self.assertFalse([n for n, _ in allowed if n.startswith("batonly")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
