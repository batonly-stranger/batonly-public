#!/usr/bin/env python3
"""R33 (#2064): build the candidate public tree and check it, without moving anything.

    python3 -I scripts/publish-scan/build_candidate_tree.py --src REV --out DIR [--repo DIR]
        [--list FILE] [--no-checks] [--scan-json FILE]

Takes the files of REV (default HEAD) in the repo, drops every path the held-back
list matches, writes the rest to DIR (must not exist) and makes DIR a one-commit
git repo. Then, unless --no-checks, it runs on the candidate: the publish scan, the
front page check and the public repo check (--run-tests). Exit 0 only when all pass.

It fails closed:
  - the list must have at least one line (empty, comment-only or missing = error);
  - a line that takes out nothing is an error, unless the list marks it with
    "# accept-dead" (the lines whose files already live in the ops repo);
  - a symlink or a submodule in REV is refused (a link could keep a held-back
    folder reachable); so is any file `git archive` did not export (export-ignore);
  - one scanner copy, the one in REV, does the matching and the scan.
  - after the cut, every remaining file is searched for each removed path, wholly removed folder and distinctive
    base name (the check is a text search with the limits set out above cross_reference): an unguarded hit in a
    workflow, a shell script or another run file fails the run; so does a hit near a line that reads in other
    code; a hit in a doc, or in code that only names the path, is listed as a link to fix later.
    A text file that is not valid UTF-8 fails the run (the check says so rather than guess).
    scripts/publish-scan/xref-accept.txt lists exact lines that are data, one per line, with a reason. That file
    is read from the revision being cut and is an owner-approved file (CODEOWNERS, the gate's sensitive list).
Any failure deletes DIR. The unfiltered copy of REV lives in a temporary folder that
is always removed. The scan's findings are kept only where --scan-json says.

Trust: REV's own scanner, word lists, front page check and list are trusted (they
are the workshop's). The candidate's own tests run (public_repo_check --run-tests),
with a scrubbed environment (PATH, a temporary HOME, LANG). Author identity is not
enforced on the candidate (--identity report): its single commit is the builder's.

Standard library and git only (Python 3.9). No network. Nothing in REV is changed.
"""
import argparse
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True  # do not leave a __pycache__ beside the scanner
HERE = Path(__file__).resolve().parent
LIST_REL = "scripts/publish-scan/held-back-paths.txt"
SCANNER_REL = "scripts/publish-scan/publish_scan.py"
ACCEPT_REL = "scripts/publish-scan/xref-accept.txt"


class Refuse(SystemExit):
    pass


def load_module(path):
    spec = importlib.util.spec_from_file_location("publish_scan", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git_bytes(repo, *args):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if r.returncode:
        raise Refuse("git %s failed: %s" % (args[0], r.stderr.decode(errors="replace").strip()))
    return r.stdout


def rev_entries(repo, rev):
    """(mode, path) of every entry of REV, from the object database (not from git archive)."""
    out = git_bytes(repo, "ls-tree", "-r", "-z", rev)
    entries = []
    for rec in out.split(b"\0"):
        if rec:
            meta, path = rec.split(b"\t", 1)
            entries.append((meta.split()[0].decode(), path.decode("utf-8", "surrogateescape")))
    return entries


def export_tree(repo, rev, dest):
    data = git_bytes(repo, "archive", "--format=tar", rev)
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        try:
            tf.extractall(dest, filter="data")
        except TypeError:  # Python before 3.12 has no filters
            tf.extractall(dest)


def all_files(root):
    out = []
    for d, _dirs, files in os.walk(root):
        for f in files:
            out.append(os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/"))
    return sorted(out)


def read_list(path, scanner):
    """(patterns, accept-dead patterns). Refuses an empty list."""
    p = Path(path)
    if not p.is_file():
        raise Refuse("held-back list not found: %s" % path)
    pats, dead_ok = [], set()
    for ln in p.read_text(encoding="utf-8-sig").splitlines():
        pat, _, comment = ln.partition("#")
        pat = pat.strip().replace("\\", "/")
        if pat:
            pats.append(pat)
            if "accept-dead" in comment:
                dead_ok.add(pat)
    if not pats:
        raise Refuse("held-back list has no lines: %s (an empty list would publish everything)" % path)
    if scanner.load_held_back(str(p)) != pats:
        raise Refuse("the scanner and the builder read the list differently: %s" % path)
    return pats, dead_ok


def prune(root, pats, scanner):
    per = {p: 0 for p in pats}
    removed = []
    for rel in all_files(root):
        hit = [p for p in pats if scanner.held_back(rel, [p])]
        if hit:
            for p in hit:
                per[p] += 1
            os.remove(os.path.join(root, rel))
            removed.append(rel)
    for d, _dirs, _files in os.walk(root, topdown=False):  # drop emptied folders
        if d != str(root) and not os.listdir(d):
            os.rmdir(d)
    return per, removed


# --- the cross-reference check -------------------------------------------------------------------
# Judged by the READER, not by the moved file: a workflow or a shell script (and a build file, a
# Dockerfile, a .toml, package.json, an extensionless script with a shebang) fails on every unguarded
# hit; a moved note, table or config fails there when a reading command is within a few lines or a workflow
# input (`with: file: x`, a `paths:` list) names it; other code fails on a hit near a line that reads (opens,
# runs, imports a path); a doc, or code that only names the path, is listed as a link to fix later.
# A guard encloses the read when it is a positive `if`/`elif` test (or `&&` on the line, or hashFiles `!= ''`)
# of the same path, in the same step, with no `!`, `||`, `fi`, `else`, `elif` or `done` between. The test path
# must be the moved path itself (not a longer path ending in it). A heredoc or block scalar that merely contains
# guard text is not told apart from a guard (a limit).
# The files: a file with a NUL byte is also read as UTF-8 split at NULs, with NULs dropped, and as UTF-16 and
# UTF-32 in both byte orders (also one byte off); a text file that is not valid UTF-8 FAILS the run (give a
# binary file a binary extension); an unreadable file fails. Paths are compared lower-case with "/" for "\".
# LIMITS: this is a text search, not a proof. Not seen: a path built from pieces or split by a line
# continuation, a read through a variable set elsewhere, a dotted import (`import pkg.mod`), Rust `mod x;`,
# `include!` with a variable, a path inside base64 or gzip, a short base name (under MIN_BASENAME) used after
# a `cd`, a moved file read by a tool config (tsconfig.json and the like, which count as docs). The accept
# list can approve a hit; it is owned (CODEOWNERS and the gate's sensitive list: intended, unverified until the
# ruleset is applied) and is read from the revision being cut, so an accept line added in the same pull request
# as the read it approves relies on that review.
RUN_EXT = (".yml", ".yaml", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".cmd", ".bat", ".mk", ".toml", ".cmake", ".gradle", ".nix", ".pl")
RUN_NAMES = ("Makefile", "makefile", "GNUmakefile", "justfile", "Justfile", "package.json", "Jenkinsfile", "CMakeLists.txt")
CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".cts", ".mts", ".rs", ".go", ".rb", ".java",
            ".c", ".cpp", ".h", ".hpp", ".cs", ".php", ".swift", ".kt", ".lua")
C_LIKE = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".cts", ".mts", ".rs", ".go", ".java", ".c", ".cpp", ".h",
          ".hpp", ".cs", ".php", ".swift", ".kt")
MIN_BASENAME = 5
# A command that reads a moved note, table or config (in a workflow or a shell script).
CMD_READS = re.compile(r"\b(?:cat|cp|mv|pip|jq|grep|sed|awk|head|tail|less|type|get-content|gc|curl|wget|tar|unzip|diff|wc|"
                       r"source|bash|sh|zsh|node|python3?|npm|npx|cargo|make|include|import|load|read|open|copy)\b", re.I)
# A call that reads or runs a path in program text (other code).
READS = re.compile(r"\bopen\s*\(|\bread_?\w*\s*\(|\bPath\s*\(|\bjoin\s*\(|\bsubprocess\b|\bcheck_output\b|\bcheck_call\b|"
                   r"\bPopen\b|\bos\.(?:system|exec\w*|spawn\w*)|\bexec\w*\s*\(|\bspawn\w*\s*\(|\bCommand::new|\bfs::|"
                   r"\bstd::fs|\binclude_(?:str|bytes)!|\brequire\s*\(|\bimport\s*\(|\bimport\b[^\n]*\bfrom\b|"
                   r"\bfrom\s+['\"]|\breadFile\w*|\bfs\.|\bfetch\s*\(|\bsource\s+\S|\bload\w*\s*\(|\bexists\s*\(|"
                   r"\bisfile\s*\(|\bshutil\.|\bglob\w*\s*\(", re.I)
DATA_EXT = (".md", ".txt", ".json", ".csv", ".lock", ".toml", ".cfg", ".ini", ".xml", ".html")
WINDOW_BEFORE, WINDOW_AFTER = 1, 2
SEP = " ||| "
BINARY_EXT = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".icns", ".webp", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot",
              ".zip", ".gz", ".tgz", ".xz", ".bz2", ".7z", ".tar", ".pdf", ".wasm", ".so", ".dylib", ".dll", ".exe", ".a",
              ".o", ".rlib", ".bin", ".db", ".sqlite", ".sig", ".pub", ".key", ".mp3", ".mp4", ".mov", ".ogg", ".wav",
              ".class", ".jar", ".node", ".pyc", ".car", ".dmg", ".msi")
# A workflow input that names a file (`with: file: x`, `path: x`, a `paths:` list item) reads it without a command word.
YAML_SIMPLE = re.compile(r"^(?:-\s+)?(?:[\w.\-]+\s*:\s*)?['\"]?[^\s'\"\[\]{},]+['\"]?$")
YAML_FLOW = re.compile(r"^(?:-\s+)?(?:[\w.\-]+\s*:\s*)?[\[{][^\]}]*[\]}]$")


def yaml_input(text):
    """A workflow input that only names a file: `key: x`, `- x`, quoted or not, `key: [x, y]`, `key: { file: x }`,
    with or without a trailing comment."""
    t = re.sub(r"\s+#.*$", "", text.strip())
    return bool(YAML_SIMPLE.match(t) or YAML_FLOW.match(t))
# A message line is not a read, unless it also reads a file or runs a command.
READS_IN_MESSAGE = re.compile(r"\b(?:get-content|gc|cat|type|read\w*|open|invoke-\w+|iex|source|import-\w+|"
                              r"select-string|sls|out-file|set-content|require|import|fs|exec\w*|spawn\w*|include\w*)\b|\$\(|`", re.I)


def read_accept(path):
    """file ||| needle ||| exact line (stripped) ||| times ||| reason, one per line: a hit that is data.
    The key is the file, the moved name and the exact line, and the line must occur exactly `times` times."""
    out = {}
    p = Path(path)
    if not p.is_file():
        return out
    for n, ln in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        parts = [x.strip() for x in ln.split(SEP)]
        if len(parts) != 5 or not all(parts) or not parts[3].isdigit():
            raise Refuse("%s:%d: want `file ||| needle ||| exact line ||| times ||| reason`" % (path, n))
        out[(parts[0], parts[1].lower(), parts[2])] = int(parts[3])
    return out


def views_of(data, text_like):
    """The readings of a file's bytes. Returns (views, undecodable). A file with a NUL byte is read as UTF-8
    split at NULs, with NULs dropped, and as UTF-16 and UTF-32 in both byte orders (also one byte off). A text
    file that is not valid UTF-8 is also read as Latin-1 and reported as undecodable."""
    out, bad = [], False
    try:
        out.append(data.decode("utf-8"))
    except UnicodeDecodeError:
        out.append(data.decode("utf-8", "replace"))
        out.append(data.decode("latin-1"))
        bad = text_like and b"\0" not in data
    if b"\0" in data:
        out.append(data.decode("utf-8", "replace").replace("\0", "\n"))
        out.append(data.replace(b"\0", b"").decode("utf-8", "replace"))
        for chunk in (data, data[1:]):
            out += [chunk.decode(c, "replace") for c in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")]
    seen, res = set(), []
    for t in out:
        if t not in seen:
            seen.add(t)
            res.append(t)
    return res, bad


def reader_kind(rel, data):
    base = rel.rsplit("/", 1)[-1]
    if rel.endswith(RUN_EXT) or base in RUN_NAMES or base.startswith("Dockerfile"):
        return "run"
    if "." not in base and data[:2] == b"#!":
        return "run"
    if rel.endswith(CODE_EXT):
        return "code"
    return "doc"


def is_comment(rel, text):
    t = text.lstrip()
    if rel.endswith(C_LIKE):
        return t.startswith(("//", "/*", "* ", "*/"))
    if rel.endswith((".cmd", ".bat")):
        return t.lower().startswith(("rem ", "::"))
    return t.startswith("#")


MESSAGE_START = ("echo ", "echo\t", "printf ", "write-host ", "write-warning ", "write-error ", "write-output ", "fail ",
                 "throw ", "::error", "::warning", "::notice")


def only_an_echo(text):
    """A line that only prints a message: no `&&`, `||`, `;`, pipe, command substitution or redirect, and no word
    that reads a file or runs a command (`throw (Get-Content x)` is not a message)."""
    t = text.lstrip().lower()
    return (t.startswith(MESSAGE_START) and not re.search(r"&&|\|\||;|\||`|\$\(|>", t)
            and not READS_IN_MESSAGE.search(t))


def _tests(n):
    """Positive tests of the path: [ -f X ], [[ -f X ]], test -f X (the path itself, not a longer one)."""
    return re.compile(r"(?:\[\[?|\btest)\s+-[fed]\s+[\"']?(?:\./)?" + n + r"[\"']?\s*(?:\]\]?)?", re.I)


MORE_TESTS = re.compile(r"&&\s*(?:\[\[?[^\]]*\]\]?|test\s+[^;&|]+)")


def _negated(before):
    """The command that holds the test is negated: a `!` among the words since the last separator."""
    seg = re.split(r";|&&|\|\||\bthen\b|\bdo\b", before)[-1]
    return "!" in seg.split() or seg.rstrip().endswith("!")


def _hash_guard(line, n):
    """A `hashFiles` of the same path compared to a non-empty value, not negated and not in an `||`."""
    h = re.search(r"hashFiles\([^)]*" + n + r"[^)]*\)\s*(!=|==)\s*['\"]{2}", line, re.I)
    if not h:
        return None
    return h.group(1) == "!=" and "||" not in line and not re.search(r"!\s*\(?\s*hashFiles", line, re.I)


def guarded(lines, no, needle):
    """True when the hit is the guard itself, or a positive test of the same path encloses it: on the line (the test
    first, then `&&` or `; then`, then the read, with no `||`, `;` or `fi` between; more `&& [ ... ]` tests may sit
    between), or an `if`/`elif` test on an earlier line of the same step that ends the condition (`then`), with
    no `fi`, `else`, `elif` or `done` since. A `hashFiles` of the same path counts only when compared to a
    non-empty value (`!= ''`), not negated and without `||` on the line."""
    n = re.escape(needle.rstrip("/"))
    test = _tests(n)
    line = lines[no - 1].replace("\\", "/")
    hg = _hash_guard(line, n)
    if hg is not None:
        return hg
    m = test.search(line)
    if m:
        if _negated(line[:m.start()]) or re.search(n, line[:m.start()], re.I):  # negated, or the read comes first
            return False
        after = line[m.end():]
        reads = [r.start() for r in re.finditer(n, after, re.I)]
        if not reads:  # the line is the test only (an `if` line): it is a guard, not a read
            return not re.search(r"\|\||&&\s*!", after) and not _negated(line[:m.start()])
        between = MORE_TESTS.sub("", after[:reads[0]])
        return bool(re.match(r"^\s*(?:&&|;\s*then\b)\s+(?:[^;&|]*\s)?$", between)) and "||" not in between
    for k in range(no - 2, max(-1, no - 12), -1):
        t = lines[k].replace("\\", "/")
        m = test.search(t)
        opener = re.match(r"\s*(?:-\s+run:\s*)?(?:if|elif)\b", t)
        if not (m and opener) and re.search(r"\b(?:fi|else|elif|done)\b", t):
            return False
        if re.search(r";\s*fi\b", t):
            return False
        if m and opener and not _negated(t[:m.start()]):
            tail = MORE_TESTS.sub("", t[m.end():])
            return bool(re.match(r"^\s*(?:;\s*)?(?:then\s*)?(?:#.*)?$", tail))
        hg = _hash_guard(t, n)
        if hg is not None:
            return hg
        if re.match(r"\s*-\s", lines[k]):  # the first line of this step: do not look into the one before
            break
    return False


def cross_reference(root, removed, accept):
    """Search every remaining file for each removed path, each wholly removed folder and each distinctive
    base name. Returns (failures, docs, needles): see the notes above for what fails and what is listed.
    A failure is (file, line number, name, line text)."""
    needles = {}  # normalised needle -> (display, kind)
    kept = all_files(root)
    kept_dirs = {"/".join(k.split("/")[:i]) + "/" for k in kept for i in range(1, len(k.split("/")))}
    kept_names = {k.rsplit("/", 1)[-1].lower() for k in kept}
    for rel in removed:
        needles[rel.lower()] = (rel, "path")
        parts = rel.split("/")
        for i in range(1, len(parts)):
            f = "/".join(parts[:i]) + "/"
            if f not in kept_dirs:
                needles[f.lower()] = (f, "folder")
    for rel in removed:
        base = rel.rsplit("/", 1)[-1].lower()
        if len(base) >= MIN_BASENAME and base not in kept_names and base not in needles:
            needles[base] = (rel.rsplit("/", 1)[-1], "base")
    if not removed or not needles:
        raise Refuse("the cross-reference check has no names to look for (nothing was removed): a pass would mean nothing")

    def alt(kind):
        return "|".join(re.escape(n) for n, (_d, k) in sorted(needles.items(), key=lambda x: -len(x[0])) if k == kind)
    full, fold, base = alt("path"), alt("folder"), alt("base")
    parts_rx = []
    if full:
        parts_rx.append(r"(?<![\w.\-])(?:%s)" % full)
    if fold:
        parts_rx.append(r"(?<![\w.\-/])(?:%s)" % fold)
    if base:
        parts_rx.append(r"(?<![\w.\-])(?:%s)(?![\w\-])" % base)
    rx = re.compile("|".join(parts_rx))
    failures, docs, seen, used = [], [], set(), set()
    for rel in kept:
        try:
            data = (Path(root) / rel).read_bytes()
        except OSError:
            failures.append((rel, 0, "(unreadable file)", ""))
            continue
        kind = reader_kind(rel, data)
        text_like = not rel.lower().endswith(BINARY_EXT)
        views, undecodable = views_of(data, text_like)
        if undecodable:
            failures.append((rel, 0, "(not valid UTF-8: fix the file or give it a binary extension)", ""))
        for view in views:
            orig = view.splitlines()
            norm = view.replace("\\", "/").lower().splitlines()
            for no, text in enumerate(norm, 1):
                hits = {m.group(0) for m in rx.finditer(text)}
                if not hits:
                    continue
                shown = orig[no - 1].strip()
                for h in sorted(hits):
                    key = (rel, h, shown)
                    if key in seen:
                        continue
                    seen.add(key)
                    name = needles[h][0]
                    akey = (rel, name.lower(), shown)
                    if akey in accept:
                        count = sum(1 for o in orig if o.strip() == shown)
                        if count == accept[akey]:
                            used.add(akey)
                            continue
                        failures.append((rel, no, name, shown))
                        continue
                    if kind == "doc":
                        docs.append((rel, no, name))
                        continue
                    if is_comment(rel, orig[no - 1]) or only_an_echo(orig[no - 1]):
                        continue
                    data_file = name.lower().endswith(DATA_EXT) and needles[h][1] != "folder"
                    window = " ".join(norm[max(0, no - 1 - WINDOW_BEFORE):no + WINDOW_AFTER])
                    if kind == "run" and not data_file:
                        if guarded(orig, no, name):
                            continue
                        failures.append((rel, no, name, shown))
                    elif kind == "run":  # a moved note, table or config: a read if a reading command or an input names it
                        is_input = rel.endswith((".yml", ".yaml")) and yaml_input(orig[no - 1].replace("\\", "/"))
                        if (CMD_READS.search(window) or is_input) and not guarded(orig, no, name):
                            failures.append((rel, no, name, shown))
                        else:
                            docs.append((rel, no, name))
                    else:
                        if READS.search(window):
                            failures.append((rel, no, name, shown))
                        else:
                            docs.append((rel, no, name))
    for akey in sorted(set(accept) - used):  # an unused line could pre-approve a read someone adds later
        failures.append((akey[0], 0, "(accept line not used: remove it) " + akey[1], akey[2]))
    return failures, docs, needles


def run(label, cmd, env):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    tail = (r.stdout + r.stderr).strip().splitlines()[-6:]
    print("%s: %s" % (label, "PASS" if r.returncode == 0 else "FAIL (exit %d)" % r.returncode))
    for ln in tail:
        print("    " + ln)
    return r.returncode == 0


def build(a, work, out):
    side = work / "src"
    side.mkdir()
    entries = rev_entries(a.repo, a.src)
    bad = [p for m, p in entries if m in ("120000", "160000")]
    if bad:
        raise Refuse("REV has a symlink or a submodule (refused): " + ", ".join(sorted(bad)[:5]))
    export_tree(a.repo, a.src, side)
    missing = {p for _m, p in entries} - set(all_files(side))
    if missing:
        raise Refuse("git archive did not export (export-ignore?): " + ", ".join(sorted(missing)[:5]))
    if not (side / SCANNER_REL).is_file():
        raise Refuse("REV has no " + SCANNER_REL)
    scanner = load_module(side / SCANNER_REL)
    list_path = a.list or str(side / LIST_REL)
    pats, dead_ok = read_list(list_path, scanner)

    shutil.copytree(side, out, symlinks=True)
    per, removed = prune(out, pats, scanner)
    kept = len(all_files(out))
    print("candidate %s: %d files kept, %d held back by %d lines" % (out, kept, len(removed), len(pats)))
    dead = [p for p in pats if per[p] == 0]
    for p in dead:
        print("  takes out nothing%s: %s" % (" (accepted)" if p in dead_ok else "", p))
    unaccepted = [p for p in dead if p not in dead_ok]
    if unaccepted:
        raise Refuse("%d list line(s) take out nothing and are not marked accept-dead (a typo or the wrong case "
                     "keeps the file): %s" % (len(unaccepted), ", ".join(unaccepted[:5])))
    accept = read_accept(side / ACCEPT_REL)
    failures, docs, needles = cross_reference(out, removed, accept)
    for rel, no, needle, _line in failures:
        print("  reads a moved path: %s:%d names %s" % (rel, no, needle))
    for rel, no, needle in docs[:200]:
        print("  link to fix later: %s:%d names %s" % (rel, no, needle))
    if len(docs) > 200:
        print("  ... and %d more mentions not shown" % (len(docs) - 200))
    print("cross-reference: %s (%d names searched; %d unguarded reads in workflows, scripts and code that reads, "
          "%d mentions in docs or data to fix later; a text search with limits, see the notes in the builder)"
          % ("FAIL" if failures else "PASS", len(needles), len(failures), len(docs)))
    if failures:
        raise Refuse("a public workflow or script still reads a moved path (%d); fix it, guard it, or list the exact "
                     "line in %s (an owner-approved file)" % (len(failures), ACCEPT_REL))
    ident = ["-c", "user.name=candidate", "-c", "user.email=candidate@example.invalid"]
    for args in (["init", "-q"], ["add", "-A"], ident + ["commit", "-q", "-m", "candidate public tree of " + a.src]):
        git_bytes(out, *args)
    if a.no_checks:
        return True

    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(work / "home"), "LANG": os.environ.get("LANG", "C")}
    for k in ("SYSTEMROOT", "TEMP", "TMP"):  # Windows needs these to start a process
        if k in os.environ:
            env[k] = os.environ[k]
    (work / "home").mkdir()
    sp = side / "scripts/publish-scan"
    scan_json = work / "scan.json"
    py = [sys.executable, "-I"]
    ok = run("publish scan", py + [str(sp / "publish_scan.py"), "--repo", str(out), "--tree", "HEAD",
        "--out", str(scan_json), "--identity", "report", "--held-back", list_path,
        "--words", str(sp / "words.txt"), "--extra-words", str(sp / "extra-words.txt"),
        "--allow", str(sp / "allow.txt"), "--embargo", str(side / "scripts/sync/embargo.txt")], env)
    ok &= run("front page check", py + [str(side / "scripts/ops/front_page_check.py"), "--root", str(out)], env)
    ok &= run("public repo check", py + [str(out / "scripts/ci/public_repo_check.py"), "--root", str(out),
        "--run-tests"], env)
    if a.scan_json and scan_json.exists():
        shutil.copyfile(scan_json, a.scan_json)
    print("RESULT: " + ("PASS" if ok else "FAIL"))
    return ok


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", default=str(HERE.parents[1]))
    ap.add_argument("--src", default="HEAD", help="the revision to copy (default HEAD)")
    ap.add_argument("--out", required=True, help="the candidate folder; must not exist")
    ap.add_argument("--list", help="held-back list (default: the one in REV); it must have lines")
    ap.add_argument("--no-checks", action="store_true")
    ap.add_argument("--scan-json", default=None, help="keep the scan's findings here (default: not kept)")
    a = ap.parse_args(argv)
    if a.src.startswith("-") or "\0" in a.src or "\n" in a.src:
        raise Refuse("--src: not a revision: %r" % a.src)
    out = Path(a.out).resolve()
    if out.exists():
        raise Refuse("--out exists: " + str(out))
    ok = False
    try:
        with tempfile.TemporaryDirectory(prefix="r33-") as td:
            ok = build(a, Path(td), out)
    finally:
        if not ok and out.exists():
            shutil.rmtree(out, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
