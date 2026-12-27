#!/usr/bin/env python3
"""R5 (#1969): the workflows and test files that reach the public repo must
run on GitHub's machines, and must not hand a pull request a secret.

    python3 -I scripts/ci/public_repo_check.py [--root DIR]

Runs in both repos (the workshop's ci.yml runs it; the public repo has it as
an ordinary public file). "Reaches the public repo" means: not on the
held-back list (scripts/publish-scan/held-back-paths.txt). That list is itself
held back, so in the public repo it is absent and nothing is held back there:
every file counts. Nothing in this script names a machine of ours; it reads
shapes only (a label, a variable read, a trigger), and its messages give the
file, the line and the rule, never the text found.

Fails (exit 1, one line per finding) when a public file:
  runs-on    a workflow job names `self-hosted`; names a label that is not a
             GitHub image (ubuntu-, macos- or windows-); reads a runner
             variable (vars.X) with no final `|| '<GitHub image>'` fallback
             and no `if:` on the job that tests the same variable (so the job
             skips when it is unset); or has a runs-on it cannot read.
  trigger    uses `pull_request_target` (runs with write access and secrets).
  secret     a workflow triggered by `pull_request` (or `workflow_run`, which
             runs after one) reads `secrets.X` other than GITHUB_TOKEN, or
             passes `secrets: inherit`.
  held-back  a script, test or workflow step reads a held-back path (a
             workflow, script or runner file the public repo does not have)
             without a `-f`/`hashFiles` guard on the path within the 3 lines
             before. Comments and docs are not read as code.
  --run-tests  also runs the Python tests of scripts/ci and scripts/release in a
             copy of the tree less the held-back paths; one that fails there
             reads something the public repo does not have.
Standard library only (Python 3.9). Reads files only (--run-tests also runs
the tests, in a scratch copy).
"""
import argparse
import fnmatch
import os
import re
import sys

HELD = "scripts/publish-scan/held-back-paths.txt"
GITHUB_LABEL = re.compile(r"^(ubuntu|macos|windows)-[A-Za-z0-9.\-]+$")
CODE_EXT = (".py", ".sh", ".js", ".mjs", ".ps1", ".yml", ".yaml", ".rs")
SKIP_DIRS = {".git", "target", "node_modules", "dist"}


def load_held_back(root):
    path = os.path.join(root, HELD)
    pats = []
    try:
        with open(path, encoding="utf-8-sig") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return pats  # the public repo: the list is not there, nothing is held back
    for ln in lines:
        ln = ln.split("#", 1)[0].strip().replace("\\", "/")
        if ln:
            pats.append(ln)
    return pats


def held_back(path, pats):
    for p in pats:
        if p.endswith("/"):
            if path.startswith(p):
                return True
        elif path == p or fnmatch.fnmatchcase(path, p) or path.startswith(p + "/"):
            return True
    return False


def walk(root):
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
        for f in sorted(fn):
            full = os.path.join(dp, f)
            yield os.path.relpath(full, root).replace(os.sep, "/")


def read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def is_comment(line, rel):
    s = line.lstrip()
    if rel.endswith(".rs"):
        return s.startswith("//")
    if rel.endswith(".js") or rel.endswith(".mjs"):
        return s.startswith("//")
    return s.startswith("#")


def code_lines(lines, rel):
    """(number, text) of each line that is not a whole-line comment."""
    return [(n, t) for n, t in enumerate(lines, 1) if not is_comment(t, rel)]


# ------------------------------------------------------------ workflow reading

def strip_yaml_comment(line):
    """A trailing ` # note` is cut; a '#' inside quotes is kept."""
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def indent(line):
    return len(line) - len(line.lstrip(" "))


def triggers(lines):
    """The event names under the top-level `on:` (block, inline list or scalar)."""
    names = set()
    for i, raw in enumerate(lines):
        line = strip_yaml_comment(raw)
        m = re.match(r"^(?:on|\"on\"|'on')\s*:\s*(.*)$", line)
        if not m:
            continue
        rest = m.group(1).strip()
        if rest:
            names.update(re.findall(r"[a-z_]+", rest.strip("[]{}")))
            return names
        for j in range(i + 1, len(lines)):
            body = strip_yaml_comment(lines[j])
            if not body.strip():
                continue
            if indent(body) == 0:
                break
            m2 = re.match(r"^\s{1,4}([a-z_]+)\s*:", body) or re.match(r"^\s{1,4}-\s*([a-z_]+)\s*$", body)
            if m2 and indent(body) <= 4:
                names.add(m2.group(1))
        return names
    return names


def jobs(lines):
    """job id -> (first line number, list of (number, text) lines of the job)."""
    out, start, cur, jind = {}, None, None, None
    for i, raw in enumerate(lines):
        if re.match(r"^jobs\s*:", raw):
            start = i
            break
    if start is None:
        return out
    for n in range(start + 1, len(lines)):
        raw = lines[n]
        if raw.strip() and indent(raw) == 0 and not raw.lstrip().startswith("#"):
            break
        m = re.match(r"^( +)(['\"]?)([A-Za-z0-9_\-]+)\2\s*:\s*$", raw)
        if m and (jind is None or len(m.group(1)) == jind):
            jind = len(m.group(1))
            cur = m.group(3)
            out[cur] = (n + 1, [])
            continue
        if cur:
            out[cur][1].append((n + 1, raw))
    return out


def job_key(job_lines, key):
    """(line number, folded text) of a job-level key, or None. Job keys sit at
    the indent of the job's first line, whatever the file's indent width is."""
    body = [raw for _, raw in job_lines if raw.strip() and not raw.lstrip().startswith("#")]
    kind = min((indent(r) for r in body), default=0)
    for idx, (n, raw) in enumerate(job_lines):
        m = re.match(rf"^ {{{kind}}}{key}\s*:\s*(.*)$", raw)
        if not m:
            continue
        first = strip_yaml_comment(m.group(1)).strip()
        if first in (">", ">-", "|", "|-", ">+", "|+", ""):
            parts = []
            for n2, raw2 in job_lines[idx + 1:]:
                if raw2.strip() and indent(raw2) <= kind and not raw2.lstrip().startswith("#"):
                    break
                if raw2.strip() and not raw2.lstrip().startswith("#"):
                    parts.append(strip_yaml_comment(raw2).strip())
            return n, " ".join(parts)
        return n, first
    return None


def last_operand(expr):
    """The text after the last top-level `||` of a `${{ ... }}` expression, or None."""
    m = re.match(r"^\s*\$\{\{(.*)\}\}\s*$", expr, re.S)
    if not m:
        return None
    body, depth, quote, cut = m.group(1), 0, None, None
    for i, ch in enumerate(body):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "|" and depth == 0 and body[i:i + 2] == "||":
            cut = i + 2
    return None if cut is None else body[cut:]


def has_github_fallback(expr):
    """The expression ends in `|| <image or a choice of images>`: nothing else is read."""
    tail = last_operand(expr)
    if tail is None or re.search(r"\bvars\.|fromJSON|\binputs\.|\bneeds\.", tail):
        return False
    lits = re.findall(r"'([^']*)'", tail)
    return any(GITHUB_LABEL.match(x) for x in lits)


def flow_jobs(rel, lines, out):
    """A job written as `id: {...}` (or any inline value) cannot be read here: fail closed."""
    start = next((i for i, r in enumerate(lines) if re.match(r"^jobs\s*:\s*(#.*)?$", r)), None)
    if start is None:
        return
    jind = None
    for n in range(start + 1, len(lines)):
        raw = lines[n]
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if indent(raw) == 0:
            break
        if jind is None:
            jind = indent(raw)
        if indent(raw) == jind and re.match(r"^ +(['\"]?)[A-Za-z0-9_\-]+\1\s*:\s*[^\s#]", raw):
            out.append((rel, n + 1, "runs-on: a job written in flow style cannot be read by this check"))


def check_runs_on(rel, lines, out):
    flow_jobs(rel, lines, out)
    for n, raw in enumerate(lines, 1):
        if re.match(r"^jobs\s*:\s*[^\s#]", raw):
            out.append((rel, n, "runs-on: jobs written in flow style cannot be read by this check"))
    for job, (jline, jl) in jobs(lines).items():
        got = job_key(jl, "runs-on")
        if got is None:
            # a job that calls a reusable workflow has `uses:`, not runs-on
            if job_key(jl, "uses") is None:
                out.append((rel, jline, "runs-on: the job has no runs-on this check can read"))
            continue
        n, expr = got
        flat = expr.strip()
        if flat.startswith("'") and flat.endswith("'") or flat.startswith('"') and flat.endswith('"'):
            flat = flat[1:-1]
        if re.search(r"self-hosted", expr):
            out.append((rel, n, "runs-on: names a self-hosted runner"))
            continue
        if "${{" not in expr:
            if not GITHUB_LABEL.match(flat):
                out.append((rel, n, "runs-on: a label that is not a GitHub image"))
            continue
        literals = re.findall(r"'([^']*)'", expr)
        bad = [x for x in literals if re.match(r"^(ubuntu|macos|windows|self|linux|mac|win|arm|x64)", x, re.I)
               and not GITHUB_LABEL.match(x)]
        if bad:
            out.append((rel, n, "runs-on: a label that is not a GitHub image"))
        read_vars = sorted(set(re.findall(r"\bvars\.([A-Za-z0-9_]+)", expr)))
        # `matrix.x == 'name' && '<image>' || '<image>'`: a choice of two images by a
        # matrix value, which names the image only through the two literals.
        pick = re.fullmatch(r"\$\{\{\s*matrix\.[A-Za-z0-9_\-]+\s*==\s*'[A-Za-z0-9_.\-]+'\s*&&\s*'([^']*)'\s*\|\|\s*'([^']*)'\s*\}\}", flat)
        if pick and all(GITHUB_LABEL.match(x) for x in pick.groups()):
            continue
        if re.search(r"\bmatrix\.|\binputs\.|\bneeds\.", expr) and not read_vars:
            out.append((rel, n, "runs-on: set from a matrix or input value this check cannot show to be a GitHub image"))
            continue
        if not read_vars:
            if not any(GITHUB_LABEL.match(x) for x in literals):
                out.append((rel, n, "runs-on: no GitHub image named in the expression"))
            continue
        if has_github_fallback(expr):
            continue
        # no `|| '<image>'` at the end: the job must skip itself when each variable is unset
        cond = job_key(jl, "if")
        cond_text = cond[1] if cond else ""
        missing = [v for v in read_vars if not re.search(rf"\bvars\.{v}\b", cond_text)]
        if missing:
            out.append((rel, n, "runs-on: reads a runner variable with no GitHub image fallback, "
                                "and the job's `if` does not skip it when the variable is unset"))


def check_triggers_and_secrets(rel, lines, out):
    code = [(n, strip_yaml_comment(t)) for n, t in enumerate(lines, 1) if not t.lstrip().startswith("#")]
    trig = triggers(lines)
    for n, t in code:
        if re.search(r"\bpull_request_target\b", t):
            out.append((rel, n, "trigger: pull_request_target runs with write access and secrets"))
    if "pull_request" in trig or "workflow_run" in trig:
        why = "pull_request" if "pull_request" in trig else "workflow_run"
        for n, t in code:
            for m in re.finditer(r"\bsecrets\.([A-Za-z0-9_]+)|\bsecrets\s*\[|\(\s*secrets\s*\)", t):
                if m.group(1) != "GITHUB_TOKEN":
                    out.append((rel, n, f"secret: a {why} workflow reads a secret"))
            if re.match(r"^\s*secrets\s*:\s*inherit\b", t):
                out.append((rel, n, f"secret: a {why} workflow passes every secret on"))


# ---------------------------------------------------------- held-back reads

def reads_of(pats, rel_self):
    """Held-back patterns that name one file or folder of code (no glob)."""
    out = []
    for p in pats:
        if "*" in p or "?" in p or p == rel_self:
            continue
        if p.endswith("/") or p.endswith(CODE_EXT):
            out.append(p)
    return out


def check_held_back_reads(root, rel, lines, pats, out):
    needles = reads_of(pats, rel)
    if not needles:
        return
    code = code_lines(lines, rel)
    for n, t in code:
        if re.match(r"^\s*echo\b", t):
            continue  # a message that names a file does not read it
        for p in needles:
            if p.rstrip("/") in t and not p.endswith("/") or (p.endswith("/") and re.search(re.escape(p), t)):
                guard = "\n".join(x for k, x in enumerate(lines[max(0, n - 4):n]))
                if re.search(r"(-f|-e|-d)\s+['\"]?[^\s;]*" + re.escape(p.rstrip("/")), guard) \
                        or "hashFiles(" in guard and p.rstrip("/") in guard:
                    continue
                out.append((rel, n, "held-back: reads a file the public repo does not have, with no guard"))
                break


# ------------------------------------------------- the tree as the public repo has it

TEST_GLOBS = ("scripts/ci/test_*.py", "scripts/release/test_release_*.py")


def public_tree_tests(root, timeout=300):
    """Copy the tree less the held-back paths into a scratch folder and run the
    Python tests of scripts/ci and scripts/release there, each as
    `python -I`. A test that reads a held-back file fails there, as it would in
    the public repo. Returns the list of failed test paths. In the public repo
    nothing is held back, so this runs the same tests in place."""
    import glob
    import shutil
    import subprocess
    import tempfile
    pats = load_held_back(root)
    failed = []
    with tempfile.TemporaryDirectory(prefix="public-tree-") as tmp:
        for rel in walk(root):
            if held_back(rel, pats):
                continue
            dst = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(os.path.join(root, rel), dst)
        for g in TEST_GLOBS:
            for path in sorted(glob.glob(os.path.join(tmp, g))):
                rel = os.path.relpath(path, tmp)
                try:
                    r = subprocess.run([sys.executable, "-I", rel], cwd=tmp, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=timeout)
                    if r.returncode != 0:
                        failed.append(rel)
                except subprocess.TimeoutExpired:
                    failed.append(rel)
    return failed


# ------------------------------------------------------------------- driver

def check(root):
    pats = load_held_back(root)
    out = []
    for rel in walk(root):
        if rel == HELD or held_back(rel, pats):
            continue
        if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            lines = read(root, rel)
            check_runs_on(rel, lines, out)
            check_triggers_and_secrets(rel, lines, out)
            check_held_back_reads(root, rel, lines, pats, out)
    return sorted(set(out))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    ap.add_argument("--run-tests", action="store_true",
                    help="also run the Python tests of scripts/ci and scripts/release in a copy of the tree "
                         "less the held-back paths")
    args = ap.parse_args(argv)
    root = os.path.abspath(args.root)
    found = check(root)
    if args.run_tests:
        for rel in public_tree_tests(root):
            found.append((rel, 0, "held-back: this test fails in the tree the public repo gets"))
    for rel, n, msg in found:
        print(f"{rel}:{n}: {msg}")
    if found:
        print(f"public_repo_check: {len(found)} finding(s)")
        return 1
    print("public_repo_check: ok (runs-on, triggers, secrets, held-back reads)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
