#!/usr/bin/env python3
"""The sharing icon holds no Batonly code (#1316): its whole dependency tree
is a reviewed list of crates.io crates.

batonly-sharing-icon must never contain Batonly's key, identity or store
code. This check proves it from the resolved graph, the way
check-relay-deps.sh and check-test-only-deps.sh do for their boundaries:

  * `cargo metadata --locked --all-features`, once per target the program
    is built for (TARGETS), so a crate behind any feature or any target is
    seen. The resolve is the workspace's, so a dependency's features turned
    on by another workspace crate (Tauri turns on muda's serde) count too:
    that is what a workspace build compiles into the icon.
  * From batonly-sharing-icon, every normal and build edge is followed,
    proc-macros and build-dependencies (and what they depend on) included:
    they run at build time and can generate code. Dev-dependencies are
    left out: they never reach the program.
  * Every crate reached, other than the icon itself, must be listed in
    crates/batonly-sharing-icon/ALLOWED_CRATES with its exact name and
    version, come from crates.io, and have the Cargo.lock checksum the list
    records. So a Batonly crate (a path), a renamed one (the real package
    name is checked, not the name it is imported under), a git or [patch]
    source, a second copy of a listed crate from another source beside the
    real one, and a changed archive all fail. (A vendored directory that
    replaces crates.io is cargo's own checksum check's to catch: under
    source replacement the metadata still says crates.io.)
  * A listed crate no longer in the tree fails too, so the list stays the
    exact tree and a review of it is a review of the program's contents.

Standard library only (any Python 3.8+).

  scripts/ci/check-sharing-icon-deps.py          # the check
  scripts/ci/check-sharing-icon-deps.py --print  # the list's lines for the
                                                 # tree as it is now, to
                                                 # review and copy by hand
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ICON = "batonly-sharing-icon"
ICON_MANIFEST = "crates/batonly-sharing-icon/Cargo.toml"
ALLOWED = "crates/batonly-sharing-icon/ALLOWED_CRATES"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# Every target the program is built for: Windows (where it runs now), and
# macOS and Linux, where it builds and says it is not available (#1348).
TARGETS = (
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
)


def lock_checksums(lock_text: str) -> dict[tuple[str, str, str], str]:
    """(name, version, source) -> checksum, from Cargo.lock's [[package]]
    tables (version 3 and 4: one `key = "value"` per line)."""
    out: dict[tuple[str, str, str], str] = {}
    for block in re.split(r"^\[\[package\]\]\s*$", lock_text, flags=re.M)[1:]:
        fields = dict(re.findall(r'^(name|version|source|checksum) = "([^"]*)"\s*$', block, flags=re.M))
        if "name" in fields and "version" in fields and "checksum" in fields:
            out[(fields["name"], fields["version"], fields.get("source", ""))] = fields["checksum"]
    return out


def parse_allowed(text: str) -> tuple[dict[tuple[str, str], str], list[str]]:
    """The list: `name version sha256` per line; `#` starts a comment."""
    allowed: dict[tuple[str, str], str] = {}
    errors: list[str] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{64}", parts[2]):
            errors.append(f"{ALLOWED}:{n}: expected `name version sha256`, got {raw!r}")
            continue
        key = (parts[0], parts[1])
        if key in allowed:
            errors.append(f"{ALLOWED}:{n}: {parts[0]} {parts[1]} is listed twice")
        allowed[key] = parts[2]
    return allowed, errors


def reached(metadata: dict) -> tuple[list[dict], list[str]]:
    """The packages reached from the icon over normal and build edges."""
    packages = {p["id"]: p for p in metadata["packages"]}
    roots = [
        p["id"]
        for p in metadata["packages"]
        if p["name"] == ICON and p.get("source") is None
        and p["manifest_path"].replace("\\", "/").endswith(ICON_MANIFEST)
    ]
    if len(roots) != 1:
        return [], [f"expected one {ICON} at {ICON_MANIFEST} in the metadata, found {len(roots)}"]
    nodes = {n["id"]: n for n in (metadata.get("resolve") or {}).get("nodes", [])}
    if roots[0] not in nodes:
        return [], ["the metadata has no resolve graph for the icon"]
    seen: set[str] = set()
    todo = [roots[0]]
    while todo:
        pid = todo.pop()
        if pid in seen:
            continue
        seen.add(pid)
        for dep in nodes[pid].get("deps", []):
            # An edge with no kinds listed counts as normal (fail closed);
            # only an edge that is dev and nothing else is left out.
            kinds = {k.get("kind") for k in dep.get("dep_kinds") or [{"kind": None}]}
            if kinds != {"dev"}:
                todo.append(dep["pkg"])
    return [packages[i] for i in sorted(seen) if i != roots[0]], []


def check(metadatas: list[dict], lock_text: str, allowed_text: str) -> list[str]:
    """Every error; none means the tree is exactly the reviewed list."""
    allowed, errors = parse_allowed(allowed_text)
    sums = lock_checksums(lock_text)
    # By package id: two crates with one name and version but different
    # sources (a path or git copy beside the crates.io one) are two entries.
    found: dict[str, dict] = {}
    for md in metadatas:
        pkgs, errs = reached(md)
        errors += errs
        for p in pkgs:
            found[p["id"]] = p
    listed_found: set[tuple[str, str]] = set()
    for _, p in sorted(found.items(), key=lambda kv: (kv[1]["name"], kv[1]["version"], kv[0])):
        name, version = p["name"], p["version"]
        what = f"{name} {version}"
        source = p.get("source")
        if source is None:
            errors.append(f"{what} is a path crate ({p.get('manifest_path')}): the icon takes no Batonly or local crate")
            continue
        if source != CRATES_IO:
            errors.append(f"{what} comes from {source}, not crates.io")
            continue
        if (name, version) not in allowed:
            errors.append(f"{what} is not in {ALLOWED}")
            continue
        listed_found.add((name, version))
        got = sums.get((name, version, source))
        if got is None:
            errors.append(f"{what} has no checksum in Cargo.lock")
        elif got != allowed[(name, version)]:
            errors.append(f"{what}: Cargo.lock has checksum {got}, {ALLOWED} has {allowed[(name, version)]}")
    for name, version in sorted(set(allowed) - listed_found):
        errors.append(f"{name} {version} is in {ALLOWED} but no longer in the tree: take it out")
    return errors


def metadata(root: Path, target: str) -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1",
         "--filter-platform", target],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def main(argv: list[str]) -> int:
    root = Path(__file__).resolve().parents[2]
    mds = [metadata(root, t) for t in TARGETS]
    lock_text = (root / "Cargo.lock").read_text(encoding="utf-8")
    if argv == ["--print"]:
        sums = lock_checksums(lock_text)
        lines = set()
        for md in mds:
            for p in reached(md)[0]:
                lines.add(f"{p['name']} {p['version']} {sums.get((p['name'], p['version'], p.get('source') or ''), '?')}")
        print("\n".join(sorted(lines)))
        return 0
    if argv:
        print("usage: check-sharing-icon-deps.py [--print]", file=sys.stderr)
        return 2
    errors = check(mds, lock_text, (root / ALLOWED).read_text(encoding="utf-8"))
    if errors:
        print(f"error: {ICON}'s dependency tree is not the reviewed list:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1
    print(f"ok: {ICON}'s tree on {len(TARGETS)} targets is exactly {ALLOWED}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
