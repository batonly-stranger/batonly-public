#!/usr/bin/env python3
"""Which platform legs a Release workflow run builds (C91, #1786).

Usage: platforms.py MODE REQUESTED

MODE is plan's `release` or `dry-run`; REQUESTED is the manual run's
`platforms` input (`all`, `linux`, `macos` or `windows`; empty means
`all`). Prints `key=value` lines for $GITHUB_OUTPUT and exits 0, or says
why not on stderr (as a GitHub `::error::` line) and exits 1. Called by
release.yml's plan step; tested by test_release_platforms.py.

- A release always builds every platform: in release mode REQUESTED is
  ignored (a tag push has no inputs; a value given anyway gets a
  `::warning::`), so a release can never ship with a platform missing.
- A dry run builds the platform asked for: its `build` and `desktop`
  matrix legs, and the jobs of that platform alone (the Linux
  reproducibility check, the macOS signing and desktop jobs). `package`
  needs every platform, so it runs only when all are built.

The matrices live here, not in release.yml: a matrix written out in the
workflow can't drop a leg (`exclude` does not remove an `include` entry,
and an `include` entry that matches nothing becomes a leg of its own).
"""

import json
import sys

# build (${{ matrix.platform }}): the CLI and connector of each platform.
BUILD = [
    {"platform": "macos-universal", "os": "macos-15", "target": "universal-apple-darwin",
     "rust_targets": "aarch64-apple-darwin,x86_64-apple-darwin"},
    {"platform": "linux-x86_64", "os": "ubuntu-24.04", "target": "x86_64-unknown-linux-gnu",
     "rust_targets": "x86_64-unknown-linux-gnu"},
    {"platform": "windows-x86_64", "os": "windows-2025", "target": "x86_64-pc-windows-msvc",
     "rust_targets": "x86_64-pc-windows-msvc"},
]
# desktop (${{ matrix.platform }}); macOS has jobs of its own (signing).
DESKTOP = [
    {"platform": "linux-x86_64", "os": "ubuntu-24.04"},
    {"platform": "windows-x86_64", "os": "windows-2025"},
]
FAMILY = {"macos-universal": "macos", "linux-x86_64": "linux", "windows-x86_64": "windows"}
CHOICES = ("all", "linux", "macos", "windows")


def legs(mode, requested):
    """The outputs for MODE and REQUESTED, or raise ValueError."""
    if mode not in ("release", "dry-run"):
        raise ValueError(f"the mode must be release or dry-run, not '{mode}'")
    requested = requested or "all"
    if requested not in CHOICES:
        raise ValueError(f"platforms must be one of {', '.join(CHOICES)}, not '{requested}'")
    chosen = "all" if mode == "release" else requested
    keep = lambda leg: chosen == "all" or FAMILY[leg["platform"]] == chosen  # noqa: E731
    out = {"platforms": chosen}
    for name in ("linux", "macos", "windows"):
        out[name] = "true" if chosen in ("all", name) else "false"
    out["build"] = json.dumps([leg for leg in BUILD if keep(leg)], separators=(",", ":"))
    out["desktop"] = json.dumps([leg for leg in DESKTOP if keep(leg)], separators=(",", ":"))
    return out


def main(argv):
    if len(argv) != 3:
        print("::error::usage: platforms.py MODE REQUESTED", file=sys.stderr)
        return 1
    mode, requested = argv[1], argv[2]
    try:
        out = legs(mode, requested)
    except ValueError as e:
        print(f"::error::{e}", file=sys.stderr)
        return 1
    if mode == "release" and requested not in ("", "all"):
        print(f"::warning::a release builds every platform: the platforms input ({requested}) is for dry runs only",
              file=sys.stderr)
    for k, v in out.items():
        print(f"{k}={v}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
