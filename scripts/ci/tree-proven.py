#!/usr/bin/env python3
"""Has this tree already passed CI on a merge-train/ batch? (ci.yml, job `tree-proven`)

A push to a phase branch (the tip) usually brings in a tree that a
merge-train/ batch already tested in full: the train is merged as it is. Then
the tip's Windows leg, `clippy + test (windows-latest)`, would test the
very same files again. This
script looks for that proof and prints `skip_windows=true` plus the train
run's link only when all of these hold (docs/dev/ci-runners.md, "Windows legs
skipped on a proven tree"):

- a push run of ci.yml on a merge-train/ branch, among the 30 newest such runs
  in the newest 100 successful push runs of the workflow, that completed with
  conclusion `success` (the whole run: a failed, cancelled or parked job makes
  the run's conclusion something else);
- whose head commit has the same tree sha as the pushed commit (a different
  commit sha, the same files);
- in which `clippy + test (windows-latest)` concluded `success` (not skipped);
- read in full: the job list's `total_count` matches what was read.

Anything else, any API error, a missing or odd field, a timeout, prints
`skip_windows=false`: the legs run (fail open). Standard library only, Python
3.9 (the light Mac's system python3 runs it). Read-only: GET requests with the
job's GITHUB_TOKEN (permissions actions: read, contents: read).

Usage in CI: python3 -I scripts/ci/tree-proven.py
  reads GITHUB_REPOSITORY, GITHUB_SHA, GH_TOKEN, GITHUB_API_URL, GITHUB_SERVER_URL,
  and writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY.
Dry run on a laptop (prints only): GH_TOKEN="$(gh auth token)" GITHUB_REPOSITORY=owner/repo \
  GITHUB_SHA=<sha> python3 -I scripts/ci/tree-proven.py --dry-run
"""
import json
import os
import re
import sys
import urllib.request

WORKFLOW_FILE = "ci.yml"
TRAIN_PREFIX = "merge-train/"
MAX_TRAINS = 30
RUNS_PAGE = 100
WINDOWS_FULL = "clippy + test (windows-latest)"
# \Z, not $: `$` also matches before a trailing newline.
SHA = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?\Z")
REPO = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
SERVER = re.compile(r"^https://[A-Za-z0-9.-]+\Z")


class NotProven(Exception):
    """The lookup could not prove the tree; the legs run."""


def _sha(value, what):
    if not isinstance(value, str) or not SHA.match(value):
        raise NotProven(f"{what} is not a commit or tree sha")
    return value


def _jobs_proven(api, repo, run_id):
    """The train run's Windows leg: the full leg passed."""
    data = api(f"repos/{repo}/actions/runs/{run_id}/jobs?filter=latest&per_page=100")
    if not isinstance(data, dict) or not isinstance(data.get("jobs"), list) or not isinstance(data.get("total_count"), int):
        raise NotProven(f"run {run_id}: the job list has no jobs or total_count")
    jobs = data["jobs"]
    if data["total_count"] != len(jobs):
        raise NotProven(f"run {run_id}: read {len(jobs)} of {data['total_count']} jobs")
    by_name = {}
    for job in jobs:
        if not isinstance(job, dict) or not isinstance(job.get("name"), str):
            raise NotProven(f"run {run_id}: a job without a name")
        by_name.setdefault(job["name"], []).append(job)
    full = by_name.get(WINDOWS_FULL, [])
    if len(full) != 1 or full[0].get("status") != "completed" or full[0].get("conclusion") != "success":
        return f"{WINDOWS_FULL} did not pass on that run"
    return None


def lookup(api, repo, sha):
    """Return (skip, run_id, tree, reason). `api(path)` returns parsed JSON or raises.

    Any exception, from `api` or from a missing field, means not proven."""
    tree = None
    try:
        if not isinstance(repo, str) or not REPO.match(repo):
            raise NotProven("GITHUB_REPOSITORY is not owner/name")
        _sha(sha, "GITHUB_SHA")
        commit = api(f"repos/{repo}/git/commits/{sha}")
        tree = _sha((commit.get("tree") or {}).get("sha") if isinstance(commit, dict) else None, "the pushed commit's tree")
        data = api(f"repos/{repo}/actions/workflows/{WORKFLOW_FILE}/runs?event=push&status=success&per_page={RUNS_PAGE}")
        runs = data.get("workflow_runs") if isinstance(data, dict) else None
        if not isinstance(runs, list):
            raise NotProven("the run list has no workflow_runs")
        trains = [r for r in runs if isinstance(r, dict) and isinstance(r.get("head_branch"), str)
                  and r["head_branch"].startswith(TRAIN_PREFIX)][:MAX_TRAINS]
        if not trains:
            return False, None, tree, f"no successful {TRAIN_PREFIX} push run among the newest {RUNS_PAGE}"
        why = f"no successful {TRAIN_PREFIX} run of the last {len(trains)} has tree {tree}"
        for run in trains:
            run_id = run.get("id")
            if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id <= 0:
                continue
            if (run.get("event") != "push" or run.get("status") != "completed"
                    or run.get("conclusion") != "success"):
                continue
            head_repo = run.get("head_repository")
            if not isinstance(head_repo, dict) or head_repo.get("full_name") != repo:
                continue
            head = run.get("head_commit")
            if not isinstance(head, dict) or head.get("tree_id") != tree:
                continue
            # The spec's "same tree, another commit": a run of the pushed
            # commit itself is this push's own kind of run, not a train's.
            if run.get("head_sha") == sha:
                continue
            failed = _jobs_proven(api, repo, run_id)
            if failed:
                why = f"run {run_id} has tree {tree}, but {failed}"
                continue
            return True, run_id, tree, f"tree {tree} already passed on run {run_id} ({run['head_branch']})"
        return False, None, tree, why
    except Exception as exc:  # fail open: anything unexpected runs the legs
        return False, None, tree, f"lookup failed, the Windows legs run: {type(exc).__name__}: {exc}"


def run_url(server, repo, run_id):
    """The train run's link, built from checked parts only (it goes into the summary)."""
    if (isinstance(run_id, int) and not isinstance(run_id, bool) and run_id > 0
            and SERVER.match(server or "") and REPO.match(repo or "")):
        return f"{server}/{repo}/actions/runs/{run_id}"
    return ""


def github_api(base, token, timeout=20):
    def api(path):
        req = urllib.request.Request(f"{base}/{path}", headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "batonly-ci-tree-proven",
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    return api


def main(argv):
    dry = "--dry-run" in argv[1:]
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    sha = os.environ.get("GITHUB_SHA", "")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    token = os.environ.get("GH_TOKEN", "")
    if not token or not SERVER.match(base):
        skip, run_id, tree, reason = False, None, None, "no token or API URL; the Windows legs run"
    else:
        skip, run_id, tree, reason = lookup(github_api(base, token), repo, sha)
    # One printable line: nothing from the API can start a workflow command.
    reason = re.sub(r"[^\x20-\x7e]", "?", reason)
    url = run_url(server, repo, run_id) if skip else ""
    if skip and not url:
        skip, reason = False, "the train run's link could not be built; the Windows legs run"
    print(("skip_windows=true: " if skip else "skip_windows=false: ") + reason)
    if url:
        print(url)
    if dry:
        return 0
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"skip_windows={'true' if skip else 'false'}\nrun_url={url}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            if skip:
                fh.write(f"Windows legs skipped: tree `{tree}` already passed on {url}\n")
            else:
                fh.write("Windows legs run: this tree is not proven on a train.\n\n"
                         "```\n" + reason.replace("`", "'") + "\n```\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as exc:  # never fail the job; the step's `|| echo` also covers a crash
        print(f"skip_windows=false: {type(exc).__name__}", file=sys.stderr)
        sys.exit(1)
