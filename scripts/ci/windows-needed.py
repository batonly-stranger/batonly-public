#!/usr/bin/env python3
"""Does a pull request's diff need the Windows leg? Prints `SKIP` or `RUN <why>`.

    scripts/ci/windows-needed.py [DIFF]     # unified diff file, or stdin
    git diff --no-ext-diff BASE...HEAD | scripts/ci/windows-needed.py

NOT wired into any workflow: it is a proposal. Turning it on is the owner's
decision.

The rule is an allow list and defaults to RUN. It says SKIP only when ALL of:
  - the diff names at least one file, no file is renamed or copied, and every
    name is on the list of paths the Windows build and tests are not known to
    read:
      scripts/ci/linux-runner/**
      docs/**/*.md                 except REFERENCED_DOCS (a doc that Rust
                                   sources include, or that a workflow or a
                                   release, CI or contract script names) and
                                   anything under docs/protocol/
    (Markdown at the root of the repository is RUN.)
  - no added or removed line mentions Windows (`windows`, `win32`, `.ps1`,
    `cfg(windows`, `target_os`, `target_family`), in any case;
  - the diff could be read: no binary file, and every `diff --git` header has
    exactly one ` b/` and the same name on both sides (git does not quote
    plain spaces, so any other header is ambiguous).
Everything else (any Rust or manifest file, a workflow, apps/**, an unknown
path) is RUN. Exit status 0 when a verdict was printed, 2 on a usage error.

What the list does NOT guarantee: the guard test finds a doc read only when its
path is written out as a string in the places it scans. A path assembled at run
time (`join("docs").join(name)`), or read from a place not scanned, is not
seen. Check that before wiring the rule into any job.
"""
import re
import sys

# Docs that are read or named by something other than a human: included by Rust
# sources, or written out in a workflow or a release, CI or contract script.
REFERENCED_DOCS = {
    # named by scripts/ci/test_doc_advice.py (#1312: the hermes_bin advice;
    # #1342: where a program Batonly runs may be).
    "docs/dev/beta.md",
    "docs/dev/ci-runners.md",
    "docs/dev/connector.md",
    # named by the friend page's test deploy workflow (its setup section).
    "docs/dev/friend-page.md",
    # named by the friend page's release and uptime workflows (C42).
    "docs/dev/friend-page-release.md",
    "docs/dev/g18-mac-pack.md",
    # read by crates/batonly-core/tests/key_store_words.rs (std::fs): no shipped text tells the owner to delete the keys (C89).
    "docs/dev/key-storage.md",
    # read by the desktop crate's windows/tests.rs (std::fs).
    "docs/dev/guard.md",
    "docs/dev/mode3-orchestration-live.md",
    # named by scripts/ci/landing_gate.py and scripts/ci/landing-gate.json (R36: the
    # operations notes on the gate; held back from the public tree).
    "docs/dev/osr-r0-two-repos.md",
    "docs/dev/osr-r19-cla.md",
    "docs/dev/osr-r6-stranger-pr.md",
    "docs/dev/osr-r8-landing.md",
    "docs/dev/osr-review-load.md",
    "docs/dev/releases.md",
    "docs/dev/reproducible-builds.md",
    "docs/dev/sandbox-windows.md",
    "docs/dev/scope.md",
    "docs/dev/ui-contract.md",
    "docs/mvp-decisions.md",
    "docs/security/incident-response.md",
    "docs/security/key-rotation-runbook.md",
    "docs/security/threat-model.md",
    # named by scripts/docs/works_with.py, scripts/ci/test_works_with.py and
    # ci.yml's works-with step (#1977).
    "docs/works-with.md",
}
MENTION = re.compile(r"windows|win32|\.ps1|cfg\(windows|target_os|target_family", re.I)
HEADER = re.compile(r"^diff --git a/(.+) b/(.+)$")
MOVED = ("rename from ", "rename to ", "copy from ", "copy to ")


def linux_only(path):
    if ".." in path.split("/"):
        return False
    if path.startswith("scripts/ci/linux-runner/"):
        return True
    if path.endswith(".md") and path.startswith("docs/"):
        return not path.startswith("docs/protocol/") and path not in REFERENCED_DOCS
    return False


def verdict(diff):
    paths = []
    in_hunk = False
    mention = None
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            m = HEADER.match(line)
            if not m or line.count(" b/") != 1 or m.group(1) != m.group(2):
                return "RUN ambiguous or renaming diff header: " + line[:80]
            paths.append(m.group(2))
            in_hunk = False
        elif not in_hunk and line.startswith(MOVED):
            return "RUN renamed or copied file: " + line[:80]
        elif line.startswith("@@"):
            in_hunk = True
        elif line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            return "RUN binary change"
        elif in_hunk and line[:1] in "+-" and mention is None and MENTION.search(line[1:]):
            mention = line[1:].strip()[:80]
    if not paths:
        return "RUN no files in the diff"
    for path in paths:
        if not linux_only(path):
            return "RUN path: " + path
    if mention is not None:
        return "RUN a changed line mentions Windows: " + mention
    return "SKIP"


def main(argv):
    if len(argv) > 1 or (argv and argv[0].startswith("--")):
        print(__doc__, file=sys.stderr)
        return 2
    if argv and argv[0] != "-":
        with open(argv[0], encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        text = sys.stdin.buffer.read().decode("utf-8", "replace")
    print(verdict(text))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
