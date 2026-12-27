#!/usr/bin/env python3
"""The update channel of a release tag, from the branches its commit is on.

Usage: tag_channel.py COMMIT TAG     (run in a checkout that has every branch)

Prints `stable` or `beta` and exits 0, or says why not on stderr (as a
GitHub `::error::` line) and exits 1. Called by release.yml's plan step;
tested by test_release_tag_channel.py.

- only on origin/main: stable
- only on origin/release/beta: beta
- on both: an ERROR. A beta must be tagged on a commit that is only on
  release/beta; a commit on main is built, signed and offered as a stable
  release, so tagging one that is also on release/beta must not quietly
  become one.
- on neither, or origin/main missing, or a git error: an error.
- a shallow checkout: an error. With the history cut, "is not an ancestor"
  can't be told from "can't see", and a commit that is on both branches
  could print beta or stable. The release checkout must be complete
  (fetch-depth 0).
- release/beta absent is not an error: then only main can give a channel.
  `git show-ref --verify` exits 1 for a ref that does not exist, and also
  for a ref file whose content git can't parse at all; both count as absent
  (as before). A ref that names an object the checkout lacks, or any other
  git failure, exits differently and is an error.

Full ref names, so a short name like origin/main can't resolve to a tag or
another ref of that name.
"""

import subprocess
import sys

MAIN_REF = "refs/remotes/origin/main"
BETA_REF = "refs/remotes/origin/release/beta"


def _git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=False)


def _ref_exists(ref):
    """Whether the full ref `ref` exists. `git show-ref --verify` exits 1
    for a ref that does not exist; any other failure (a broken ref, a git
    error) is not "missing" and raises."""
    r = _git("show-ref", "--verify", "--quiet", ref)
    if r.returncode == 0:
        return True
    if r.returncode == 1:
        return False
    raise RuntimeError(f"git could not read {ref}: {r.stderr.strip() or 'exit ' + str(r.returncode)}")


def _is_shallow():
    r = _git("rev-parse", "--is-shallow-repository")
    # Anything but a plain "false" (a failure, an old git that echoes the
    # option back) is not an answer.
    return r.returncode != 0 or r.stdout.strip() != "false"


def _on(commit, ref):
    """Whether `commit` is on `ref` (an ancestor of it or equal to it).
    Exit status 1 is "no"; anything else (a git error) is not an answer."""
    r = _git("merge-base", "--is-ancestor", commit, ref)
    if r.returncode not in (0, 1):
        raise RuntimeError("git merge-base failed: " + r.stderr.strip())
    return r.returncode == 0


def channel_of(commit, tag):
    """`(channel, error)`: exactly one of them is None."""
    if _is_shallow():
        return None, "the checkout is shallow: the branch test needs the full history (fetch-depth: 0)"
    try:
        if not _ref_exists(MAIN_REF):
            return None, "origin/main is missing from the checkout"
        on_main = _on(commit, MAIN_REF)
        on_beta = _ref_exists(BETA_REF) and _on(commit, BETA_REF)
    except RuntimeError as e:
        return None, str(e)
    if on_main and on_beta:
        return None, (
            f"{tag}'s commit is on both main and release/beta: a beta must be tagged on a commit that is only on "
            "release/beta (on main it would be built and signed as a stable release)"
        )
    if on_main:
        return "stable", None
    if on_beta:
        return "beta", None
    return None, "release tags must point at a commit on main, or on release/beta for a beta (Git Flow, CONTRIBUTING.md)"


def main(argv):
    if len(argv) != 3:
        print("usage: tag_channel.py COMMIT TAG", file=sys.stderr)
        return 2
    channel, error = channel_of(argv[1], argv[2])
    if error:
        print("::error::" + error, file=sys.stderr)
        return 1
    print(channel)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
