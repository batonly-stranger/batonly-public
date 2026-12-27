#!/usr/bin/env python3
"""The job summary of .github/workflows/full-suite-linux.yml: the ref, the
commit, and per crate how many tests passed, failed and were ignored.

Run: python3 -I scripts/ci/full-suite-summary.py --ref R --sha S
       --artifacts A.jsonl --log test.log
Standard library only. Always exits 0: the summary never fails the job.

--artifacts is the output of `cargo test --no-run --message-format=json`:
each test binary's path and each library's crate name map to the package
that owns it. --log is the output of `cargo test --no-fail-fast`: every
`Running ... (<binary>)` and `Doc-tests <crate>` line starts a binary, and its
`test result:` line counts for that binary's package. A binary with no
result line (it crashed), or a target cargo lists as failed, makes its
package fail even when no test line says so.

The ref is the pushed branch name, which the pusher chooses: it is printed
only after every character outside [A-Za-z0-9._/-] is replaced by `?`, so
nothing in it reaches the summary's Markdown.
"""
import argparse
import json
import os
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
RUNNING = re.compile(r"^\s*Running \S.*\((.+)\)\s*$")
DOCTESTS = re.compile(r"^\s*Doc-tests (\S+)\s*$")
RESULT = re.compile(r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored")
FAILED_TARGET = re.compile(r"^\s*`-p ([A-Za-z0-9_-]+)\b")
SAFE_REF = re.compile(r"[^A-Za-z0-9._/-]")
SHA = re.compile(r"[0-9a-f]{40}")


def package_name(package_id):
    """The package name in a cargo package id, old or new format."""
    if "#" in package_id:
        url, frag = package_id.rsplit("#", 1)
        if "@" in frag:
            return frag.split("@", 1)[0]
        return url.rstrip("/").rsplit("/", 1)[-1]
    return package_id.split(" ", 1)[0]


def read_artifacts(lines):
    """(binary basename -> package, crate name -> package, all packages)."""
    binaries, crates, packages = {}, {}, set()
    for line in lines:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if not isinstance(msg, dict) or msg.get("reason") != "compiler-artifact":
            continue
        pkg = package_name(str(msg.get("package_id", "")))
        target = msg.get("target") or {}
        if msg.get("executable") and (msg.get("profile") or {}).get("test"):
            binaries[os.path.basename(msg["executable"])] = pkg
            packages.add(pkg)
        if any(k in ("lib", "rlib", "proc-macro") for k in target.get("kind", [])):
            crates[str(target.get("name", "")).replace("-", "_")] = pkg
    return binaries, crates, packages


def tally(log_lines, binaries, crates):
    """Per package: [passed, failed, ignored, binaries without a result, failed]."""
    counts = {}
    current, seen_result = None, True

    def row(pkg):
        return counts.setdefault(pkg, [0, 0, 0, 0, False])

    def close():
        if current is not None and not seen_result:
            r = row(current)
            r[3] += 1
            r[4] = True

    for raw in log_lines:
        line = ANSI.sub("", raw.rstrip("\n"))
        m = RUNNING.match(line)
        d = DOCTESTS.match(line)
        if m or d:
            close()
            if m:
                current = binaries.get(os.path.basename(m.group(1).strip()), "(unknown)")
            else:
                current = crates.get(d.group(1), d.group(1))
            seen_result = False
            continue
        r = RESULT.match(line)
        if r and current is not None:
            seen_result = True
            row_ = row(current)
            row_[0] += int(r.group(2))
            row_[1] += int(r.group(3))
            row_[2] += int(r.group(4))
            if r.group(1) != "ok" or int(r.group(3)):
                row_[4] = True
            continue
        f = FAILED_TARGET.match(line)
        if f:
            row(f.group(1))[4] = True
    close()
    return counts


def render(ref, sha, counts, packages, note):
    ref = SAFE_REF.sub("?", ref) or "?"
    sha = sha if SHA.fullmatch(sha) else "?"
    out = ["## Full suite (Linux)", "", f"- ref: `{ref}`", f"- commit: `{sha}`", ""]
    if note:
        out += [note, ""]
    if not counts and not packages:
        return "\n".join(out + ["No test results (the build failed or did not run: see the log).", ""])
    out += ["| crate | result | passed | failed | ignored |", "| --- | --- | --- | --- | --- |"]
    total = [0, 0, 0]
    for pkg in sorted(set(counts) | packages):
        p, f, i, missing, bad = counts.get(pkg, [0, 0, 0, 0, False])
        total = [total[0] + p, total[1] + f, total[2] + i]
        if pkg not in counts:
            result = "not run"
        elif bad:
            result = "FAIL" + (f" ({missing} binary without a result)" if missing else "")
        else:
            result = "pass"
        out.append(f"| {SAFE_REF.sub('?', pkg)} | {result} | {p} | {f} | {i} |")
    out.append(f"| all | | {total[0]} | {total[1]} | {total[2]} |")
    return "\n".join(out + [""])


def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.readlines()
    except OSError:
        return None


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", default="")
    ap.add_argument("--sha", default="")
    ap.add_argument("--artifacts", required=True)
    ap.add_argument("--log", required=True)
    args = ap.parse_args(argv)
    art = read_lines(args.artifacts)
    log = read_lines(args.log)
    binaries, crates, packages = read_artifacts(art or [])
    note = ""
    if log is None:
        note = "The tests did not run (no test log)."
        counts = {}
    else:
        counts = tally(log, binaries, crates)
        if "(unknown)" in counts:
            note = "Some test binaries could not be matched to a crate: `(unknown)`."
    sys.stdout.write(render(args.ref, args.sha, counts, packages if log is not None else set(), note))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:  # the summary never fails the job
        print(f"summary failed: {exc}")
        sys.exit(0)
