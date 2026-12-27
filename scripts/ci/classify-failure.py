#!/usr/bin/env python3
"""Classify one failed CI job log into one class (read-only, no network).

    scripts/ci/classify-failure.py [--registry FILE] [--conclusion NAME] [LOG]

LOG is a job log file, or - / nothing for stdin (what `gh api
repos/OWNER/REPO/actions/jobs/ID/logs` prints). One line is printed:

    runner-lost                  the runner went away mid-job
    timeout                      the job hit timeout-minutes
    build-error                  the code did not compile (or clippy -D warnings failed)
    known-flake <test> [...]     a failed test that is in the known-flake registry
    new-test-failure <test> ...  a failed test that is not in the registry
    infra-download               a download or network step failed, no test failed
    unknown                      none of the above

Rules run in this order and the first match wins (a log that timed out may
also show half a test run; a log with a failed test may print network noise):
runner-lost, timeout, build-error, test failures, infra-download, unknown.
A mixed test run is known-flake only when EVERY failed test is in the
registry; otherwise it is new-test-failure and lists the ones not registered.

Registry: a text file, one test name per line, anything after the first space
or `|` is a note, `#` lines are ignored. Default: $KNOWN_FLAKES, else
docs/dev/known-flakes.txt next to this repository's root if it exists, else
/tmp/known-flakes.txt. A registry name may carry a module prefix
(`openclaw_copies_served::a_skill_changed...`); it matches the bare test name.

`--conclusion timed_out` (the job's API conclusion) also gives `timeout`.
Exit status is 0 whenever a class was printed, 2 for a usage error.
"""
import os
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
STAMP = re.compile(r"^﻿?\d{4}-\d\d-\d\dT[\d:.]+Z ")
FAILED_TEST = re.compile(r"^test (\S+) \.\.\. FAILED\s*$")

RUNNER_LOST = (
    "The runner has received a shutdown signal",
    "lost communication with the server",
    "The hosted runner lost communication",
    "The runner has been terminated",
)
TIMEOUT = (
    "has exceeded the maximum execution time",
    "The job was canceled because it exceeded the maximum",
)
BUILD = (
    "error: could not compile",
    "error: aborting due to",
)
BUILD_RE = re.compile(r"^error\[E\d+\]: ", re.M)
DOWNLOAD = (
    "Failed to download",
    "Failed to fetch",
    "error sending request for url",
    "Could not resolve host",
    "Connection timed out",
    "Temporary failure in name resolution",
    "HTTP error 5",
    "curl: (",
    "RPC failed",
    "unable to access 'https://",
    "TLS handshake timeout",
)


def clean(text):
    out = []
    for line in text.splitlines():
        line = ANSI.sub("", line)
        out.append(STAMP.sub("", line))
    return out


def default_registry():
    env = os.environ.get("KNOWN_FLAKES")
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.normpath(os.path.join(here, "..", ".."))
    path = os.path.join(repo, "docs", "dev", "known-flakes.txt")
    return path if os.path.exists(path) else "/tmp/known-flakes.txt"


def load_registry(path):
    names = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                names.add(re.split(r"[ |]", line, maxsplit=1)[0])
    except OSError:
        pass
    return names


def in_registry(test, registry):
    return any(r == test or r.endswith("::" + test) for r in registry)


def classify(text, registry=frozenset(), conclusion=""):
    lines = clean(text)
    joined = "\n".join(lines)
    if any(p in joined for p in RUNNER_LOST):
        return "runner-lost"
    if conclusion == "timed_out" or any(p in joined for p in TIMEOUT):
        return "timeout"
    if any(p in joined for p in BUILD) or (BUILD_RE.search(joined) and "test result:" not in joined):
        return "build-error"
    tests = []
    for line in lines:
        m = FAILED_TEST.match(line)
        if m and m.group(1) not in tests:
            tests.append(m.group(1))
    if tests:
        new = [t for t in tests if not in_registry(t, registry)]
        if new:
            return "new-test-failure " + " ".join(new)
        return "known-flake " + " ".join(tests)
    if any(p in joined for p in DOWNLOAD):
        return "infra-download"
    return "unknown"


def main(argv):
    registry_path = None
    conclusion = ""
    path = "-"
    args = list(argv)
    while args:
        a = args.pop(0)
        if a == "--registry" and args:
            registry_path = args.pop(0)
        elif a == "--conclusion" and args:
            conclusion = args.pop(0)
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0
        elif a.startswith("--"):
            print("classify-failure.py: unknown option " + a, file=sys.stderr)
            return 2
        else:
            path = a
    text = sys.stdin.read() if path == "-" else open(path, encoding="utf-8", errors="replace").read()
    registry = load_registry(registry_path or default_registry())
    print(classify(text, registry, conclusion))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
