#!/usr/bin/env python3
"""The public "works with" table (#1977).

Reads the pinned runtime versions (scripts/contract/versions.env), the
runtime-contract workflow's pinned legs (.github/workflows/runtime-contract.yml),
the latest successful pinned-leg runs (docs/works-with-runs.json, refreshed
from GitHub's API) and confirmed tests by outside people
(docs/works-with-outside.json), and builds the table in docs/works-with.md.

    python3 -I scripts/docs/works_with.py            # print the table
    python3 -I scripts/docs/works_with.py --write    # update the table in the doc
    python3 -I scripts/docs/works_with.py --check    # fail if the doc differs from its sources
    python3 -I scripts/docs/works_with.py --refresh  # update docs/works-with-runs.json from GitHub

--check also fails when a leg of the workflow has no run in
docs/works-with-runs.json, or when such a run's version is not the pin in
versions.env: a pin bump or a new leg that forgets the table fails CI. The
step is in ci.yml's `release scripts (channels)` job. --refresh reads only
public GitHub workflow data (runs, jobs, and versions.env at the run's head);
it needs the `gh` command signed in and is not run in CI. Standard library
only (Python 3.9). Reads and writes files only; --refresh calls `gh api`.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSIONS = "scripts/contract/versions.env"
WORKFLOW = ".github/workflows/runtime-contract.yml"
DOC = "docs/works-with.md"
RUNS = "docs/works-with-runs.json"
OUTSIDE = "docs/works-with-outside.json"
START = "<!-- works-with:start -->"
END = "<!-- works-with:end -->"
DISPLAY = {"openclaw": "OpenClaw", "hermes": "Hermes Agent"}
PIN_KEY = {"openclaw": "OPENCLAW_PINNED", "hermes": "HERMES_PINNED"}
SYSTEMS = {"windows": "Windows x86_64", "linux": "Linux x86_64", "macos": "macOS"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
LINK_RE = re.compile(r"^https?://[^\s|()<>\[\]]+$")
CELL_FORBIDDEN = re.compile(r"[|\r\n]")


class Error(Exception):
    """Bad input, a missing source, or a check that failed (exit 1)."""


def read(root, rel):
    try:
        with open(os.path.join(str(root), *rel.split("/")), encoding="utf-8") as fh:
            return fh.read()
    except OSError as e:
        raise Error("cannot read %s: %s" % (rel, e))


def write_file(root, rel, text):
    path = Path(root, *rel.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


# --------------------------------------------------------------- versions.env

def parse_env(text):
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            raise Error("%s line %d: expected KEY=VALUE" % (VERSIONS, n))
        k, v = s.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def load_pins(root):
    env = parse_env(read(root, VERSIONS))
    need = ("OPENCLAW_PINNED", "HERMES_PINNED", "HERMES_PYTHON")
    missing = [k for k in need if not env.get(k)]
    if missing:
        raise Error("%s: missing %s" % (VERSIONS, ", ".join(missing)))
    for k in need + ("NODE_VERSION",):
        if k in env and not re.match(r"^[0-9A-Za-z.+_-]+$", env[k]):
            raise Error("%s: %s has an unexpected value" % (VERSIONS, k))
    return env


# ------------------------------------------------------------ runtime-contract

def strip_comment(s):
    out, quote = [], None
    for i, ch in enumerate(s):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).strip()


def workflow_jobs(text):
    lines = text.splitlines()
    start = None
    for i, l in enumerate(lines):
        if l.rstrip() == "jobs:":
            start = i
            break
    if start is None:
        raise Error("%s: no jobs: section" % WORKFLOW)
    jobs, cur, buf = {}, None, []
    for l in lines[start + 1:]:
        if l.strip() and not l.lstrip().startswith("#") and not l.startswith(" "):
            break
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$", l)
        if m:
            if cur is not None:
                jobs[cur] = "\n".join(buf)
            cur, buf = m.group(1), []
        elif cur is not None:
            buf.append(l)
    if cur is not None:
        jobs[cur] = "\n".join(buf)
    return jobs


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def job_value(body, key):
    lines = body.splitlines()
    for i, l in enumerate(lines):
        m = re.match(r"^(\s*)" + re.escape(key) + r":\s*(.*)$", l)
        if not m:
            continue
        base = len(m.group(1))
        val = strip_comment(m.group(2))
        if val not in (">", ">-", "|", "|-", ">+", "|+"):
            return val
        parts = []
        for l2 in lines[i + 1:]:
            if l2.strip() and not l2.lstrip().startswith("#") and indent_of(l2) <= base:
                break
            if l2.strip() and not l2.lstrip().startswith("#"):
                parts.append(strip_comment(l2))
        return " ".join(parts)
    return None


def matrix_lists(body):
    m = re.search(r"^(\s+)matrix:\s*(?:#.*)?$", body, re.M)
    if not m:
        return {}
    base = len(m.group(1))
    lines = body[m.end():].splitlines()
    out, i = {}, 0
    while i < len(lines):
        l = lines[i]
        i += 1
        if not l.strip() or l.lstrip().startswith("#"):
            continue
        if indent_of(l) <= base:
            break
        mm = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", l)
        if not mm:
            continue
        key, val = mm.group(1), strip_comment(mm.group(2))
        if val.startswith("[") and val.endswith("]"):
            out[key] = [x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()]
        elif val == "":
            items = []
            while i < len(lines):
                l2 = lines[i]
                if not l2.strip() or l2.lstrip().startswith("#"):
                    i += 1
                    continue
                if indent_of(l2) <= indent_of(l):
                    break
                m2 = re.match(r"^\s*-\s*(.+?)\s*$", l2)
                if m2:
                    items.append(strip_comment(m2.group(1)).strip("'\""))
                i += 1
            out[key] = items
    return out


def system_from_runs_on(runs_on):
    r = runs_on or ""
    if "windows-" in r:
        return SYSTEMS["windows"]
    if "macos-" in r:
        return SYSTEMS["macos"]
    if "ubuntu-" in r:
        return SYSTEMS["linux"]
    raise Error("%s: cannot read the system of a pinned leg from runs-on" % WORKFLOW)


def leg_jobs(text):
    """[(job name on GitHub, runtime, system)] for the pinned legs."""
    jobs = workflow_jobs(text)
    out = []
    for jid, body in jobs.items():
        name = job_value(body, "name") or jid
        if "${{" in name:
            mat = matrix_lists(body)
            if "pinned" in mat.get("channel", []):
                system = system_from_runs_on(job_value(body, "runs-on"))
                for rt in mat.get("runtime", []):
                    out.append(("%s (pinned)" % rt, rt, system))
            continue
        m = re.match(r"^([a-z][a-z0-9-]*) \(pinned(?:, ([a-z0-9]+))?\)$", name)
        if not m:
            continue
        runtime = m.group(1)
        if runtime not in DISPLAY:
            continue
        if m.group(2):
            system = SYSTEMS.get(m.group(2))
            if not system:
                raise Error("%s: job %s names an unknown system %r" % (WORKFLOW, jid, m.group(2)))
        else:
            system = system_from_runs_on(job_value(body, "runs-on"))
        out.append((name, runtime, system))
    seen, uniq = set(), []
    for item in out:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    if not uniq:
        raise Error("%s: no pinned legs found" % WORKFLOW)
    return sorted(uniq, key=lambda x: (x[1], x[2], x[0]))


def workflow_legs(text):
    return sorted({(rt, system) for _, rt, system in leg_jobs(text)})


# ----------------------------------------------------------------- data files

def check_cell(where, value):
    if not isinstance(value, str) or not value.strip():
        raise Error("%s must be a non-empty string" % where)
    if CELL_FORBIDDEN.search(value):
        raise Error("%s must not contain a bar or a newline" % where)
    return value.strip()


def check_date(where, value):
    if not isinstance(value, str) or not DATE_RE.match(value):
        raise Error("%s must be YYYY-MM-DD" % where)
    y, m, d = (int(x) for x in value.split("-"))
    try:
        import datetime
        datetime.date(y, m, d)
    except ValueError:
        raise Error("%s is not a calendar date" % where)
    return value


def load_runs(root):
    try:
        data = json.loads(read(root, RUNS))
    except ValueError as e:
        raise Error("%s: not valid JSON: %s" % (RUNS, e))
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise Error('%s: expected an object with a "runs" list' % RUNS)
    out = []
    for i, r in enumerate(data["runs"]):
        where = "%s runs[%d]" % (RUNS, i)
        if not isinstance(r, dict):
            raise Error("%s must be an object" % where)
        runtime = r.get("runtime")
        if runtime not in DISPLAY:
            raise Error("%s: runtime must be openclaw or hermes" % where)
        row = {
            "runtime": runtime,
            "version": check_cell(where + ".version", r.get("version")),
            "system": check_cell(where + ".system", r.get("system")),
            "date": check_date(where + ".date", r.get("date")),
            "confirmed_by": check_cell(where + ".confirmed_by", r.get("confirmed_by")),
        }
        if r.get("run_number") is not None:
            if not isinstance(r["run_number"], int) or r["run_number"] <= 0:
                raise Error("%s.run_number must be a positive number" % where)
            row["run_number"] = r["run_number"]
        if r.get("job") is not None:
            row["job"] = check_cell(where + ".job", r["job"])
        out.append(row)
    return out


def load_outside(root):
    try:
        data = json.loads(read(root, OUTSIDE))
    except ValueError as e:
        raise Error("%s: not valid JSON: %s" % (OUTSIDE, e))
    if not isinstance(data, dict) or not isinstance(data.get("tests"), list):
        raise Error('%s: expected an object with a "tests" list' % OUTSIDE)
    out = []
    for i, t in enumerate(data["tests"]):
        where = "%s tests[%d]" % (OUTSIDE, i)
        if not isinstance(t, dict):
            raise Error("%s must be an object" % where)
        runtime = t.get("runtime")
        if runtime not in DISPLAY:
            raise Error("%s: runtime must be openclaw or hermes" % where)
        link = t.get("link")
        if not isinstance(link, str) or not LINK_RE.match(link):
            raise Error("%s.link must be an http(s) link with no space or bar" % where)
        name = check_cell(where + ".name", t.get("name"))
        if "[" in name or "]" in name:
            raise Error("%s.name must not contain brackets" % where)
        out.append({
            "name": name,
            "runtime": runtime,
            "version": check_cell(where + ".version", t.get("version")),
            "system": check_cell(where + ".system", t.get("system")),
            "date": check_date(where + ".date", t.get("date")),
            "link": link,
        })
    return out


# ---------------------------------------------------------------- the table

def display_version(runtime, pins):
    if runtime == "openclaw":
        v = pins["OPENCLAW_PINNED"]
        node = pins.get("NODE_VERSION")
        if node:
            return "%s (Node %s)" % (v, node[1:] if node.startswith("v") else node)
        return v
    return "%s (Python %s)" % (pins["HERMES_PINNED"], pins["HERMES_PYTHON"])


def build_rows(root):
    pins = load_pins(root)
    legs = workflow_legs(read(root, WORKFLOW))
    runs = load_runs(root)
    outside = load_outside(root)
    rows = []
    for runtime, system in legs:
        found = [r for r in runs if r["runtime"] == runtime and r["system"] == system]
        if not found:
            raise Error("%s: no run for %s on %s; run --refresh after the pinned leg passes"
                         % (RUNS, runtime, system))
        if len(found) > 1:
            raise Error("%s: more than one run for %s on %s" % (RUNS, runtime, system))
        r = found[0]
        pin = pins[PIN_KEY[runtime]]
        if r["version"] != pin:
            raise Error("%s: %s on %s says %s, but %s pins %s; run --refresh"
                         % (RUNS, runtime, system, r["version"], VERSIONS, pin))
        if r.get("job") is not None and "pinned" not in r["job"]:
            raise Error("%s: %s on %s names a job that is not pinned: %s"
                         % (RUNS, runtime, system, r["job"]))
        who = r["confirmed_by"]
        if r.get("run_number") is not None:
            who = "%s (run %d)" % (who, r["run_number"])
        rows.append({
            "runtime": DISPLAY[runtime],
            "version": display_version(runtime, pins),
            "system": system,
            "date": r["date"],
            "confirmed_by": who,
            "sort": (DISPLAY[runtime].lower(), system.lower(),
                     display_version(runtime, pins).lower(), who.lower()),
        })
    for t in outside:
        who = "[%s](%s)" % (t["name"], t["link"])
        rows.append({
            "runtime": DISPLAY[t["runtime"]],
            "version": t["version"],
            "system": t["system"],
            "date": t["date"],
            "confirmed_by": who,
            "sort": (DISPLAY[t["runtime"]].lower(), t["system"].lower(),
                     t["version"].lower(), t["name"].lower()),
        })
    rows.sort(key=lambda r: r["sort"])
    return rows


def render_block(rows):
    lines = [
        START,
        "| Runtime | Version | System | Tested | Confirmed by |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        lines.append("| %s | %s | %s | %s | %s |" % (
            r["runtime"], r["version"], r["system"], r["date"], r["confirmed_by"]))
    lines.append(END)
    return lines


def split_doc(doc):
    lines = doc.splitlines()
    starts = [i for i, l in enumerate(lines) if l.strip() == START]
    ends = [i for i, l in enumerate(lines) if l.strip() == END]
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        raise Error("%s: need exactly one %s and one %s line, in that order" % (DOC, START, END))
    return lines, starts[0], ends[0]


def write_doc(root):
    rows = build_rows(root)
    doc = read(root, DOC)
    lines, a, b = split_doc(doc)
    new = lines[:a] + render_block(rows) + lines[b + 1:]
    text = "\n".join(new) + ("\n" if doc.endswith("\n") else "")
    write_file(root, DOC, text)
    print("works_with: wrote %d row(s) to %s" % (len(rows), DOC))


def check_doc(root):
    rows = build_rows(root)
    doc = read(root, DOC)
    lines, a, b = split_doc(doc)
    want = render_block(rows)
    got = lines[a:b + 1]
    if got != want:
        diff = []
        for i in range(max(len(got), len(want))):
            g = got[i] if i < len(got) else "(missing)"
            w = want[i] if i < len(want) else "(missing)"
            if g != w:
                diff.append("  line %d: doc has %r, expected %r" % (a + i + 1, g, w))
        raise Error("%s is out of date (run python3 -I scripts/docs/works_with.py --write):\n%s"
                    % (DOC, "\n".join(diff[:10])))
    print("works_with: %s is up to date (%d row(s))" % (DOC, len(rows)))


# ------------------------------------------------------------------- refresh

def gh(args):
    try:
        p = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=180)
    except OSError as e:
        raise Error("could not run gh: %s" % e)
    if p.returncode != 0:
        msg = (p.stderr or p.stdout or "").strip().splitlines()
        raise Error("gh %s failed: %s" % (" ".join(args[:2]), msg[-1] if msg else "exit %d" % p.returncode))
    return p.stdout


def resolve_repo(repo):
    if repo:
        if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
            raise Error("--repo must be OWNER/NAME")
        return repo
    env = os.environ.get("GITHUB_REPOSITORY")
    if env:
        return env
    out = gh(["repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"]).strip()
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", out):
        raise Error("could not read the repository name from gh repo view; pass --repo OWNER/NAME")
    return out


def refresh_data(root, repo_arg=None):
    pins = load_pins(root)
    legs = leg_jobs(read(root, WORKFLOW))
    repo = resolve_repo(repo_arg)
    listing = json.loads(gh(["api", "repos/%s/actions/workflows/runtime-contract.yml/runs?status=success&per_page=50" % repo]))
    runs = [r for r in listing.get("workflow_runs", [])
            if r.get("status") == "completed" and r.get("conclusion") == "success"]
    runs.sort(key=lambda r: (r.get("created_at") or "", r.get("id") or 0), reverse=True)
    found = {}
    for run in runs:
        sha = run.get("head_sha")
        if not sha:
            continue
        try:
            env = parse_env(gh(["api", "repos/%s/contents/%s?ref=%s" % (repo, VERSIONS, sha),
                                "-H", "Accept: application/vnd.github.raw"]))
        except Error:
            continue
        if any(env.get(k) != pins[k] for k in ("OPENCLAW_PINNED", "HERMES_PINNED", "HERMES_PYTHON")):
            continue
        jobs = json.loads(gh(["api", "repos/%s/actions/runs/%s/jobs?per_page=100" % (repo, run.get("id"))]))
        by_name = {j.get("name"): j for j in jobs.get("jobs", [])}
        for job_name, runtime, system in legs:
            key = (runtime, system)
            if key in found:
                continue
            job = by_name.get(job_name)
            if not job or job.get("conclusion") != "success":
                continue
            date = (job.get("completed_at") or run.get("updated_at") or run.get("created_at") or "")[:10]
            check_date("run %s date" % run.get("run_number"), date)
            actor = ((run.get("triggering_actor") or {}).get("login")
                     or (run.get("actor") or {}).get("login") or "GitHub Actions")
            found[key] = {
                "runtime": runtime,
                "version": pins[PIN_KEY[runtime]],
                "system": system,
                "date": date,
                "confirmed_by": actor,
                "run_number": run.get("run_number"),
                "run_id": run.get("id"),
                "job": job_name,
            }
        if len(found) == len({(rt, system) for _, rt, system in legs}):
            break
    missing = ["%s on %s" % (runtime, system) for runtime, system in
               sorted({(rt, system) for _, rt, system in legs}) if (runtime, system) not in found]
    if missing:
        raise Error("no successful runtime-contract run at the current pins for: %s" % ", ".join(missing))
    entries = sorted(found.values(), key=lambda r: (r["runtime"], r["system"]))
    data = {
        "_comment": "Latest successful runtime-contract run for each pinned leg, from GitHub's API. "
                    "Generated by `python3 -I scripts/docs/works_with.py --refresh`; --check fails when a "
                    "version here differs from scripts/contract/versions.env or a pinned leg is missing.",
        "runs": entries,
    }
    write_file(root, RUNS, json.dumps(data, indent=2) + "\n")
    print("works_with: wrote %d run(s) to %s" % (len(entries), RUNS))


# ---------------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description="Build or check the public works-with table.")
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this script's tree)")
    ap.add_argument("--check", action="store_true", help="fail if docs/works-with.md differs from its sources")
    ap.add_argument("--write", action="store_true", help="replace the table block in docs/works-with.md")
    ap.add_argument("--refresh", action="store_true", help="update docs/works-with-runs.json from GitHub")
    ap.add_argument("--repo", help="OWNER/NAME for --refresh (default: GITHUB_REPOSITORY or gh repo view)")
    args = ap.parse_args(argv)
    root = Path(args.root)
    try:
        if args.refresh:
            refresh_data(root, args.repo)
        if args.write:
            write_doc(root)
        if args.check:
            check_doc(root)
        if not (args.refresh or args.write or args.check):
            print("\n".join(render_block(build_rows(root))))
    except Error as e:
        print("works_with: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
