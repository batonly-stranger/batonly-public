#!/usr/bin/env python3
"""R1 (#1966): scan what is about to be published.

Checks the one clean first commit (a tree, less the held-back paths) and each
new commit (its changed files, title, message, and the names and addresses on
it) before the sync (R4) pushes anything. The design is in the operations notes
(not in this repository).

Run (Python 3.9 or later, standard library and git only, no network):

    python3 -I scripts/publish-scan/publish_scan.py \\
        --repo DIR  --out findings.json  (--tree REV | --commits RANGE) [more]

Input (at least one of the two; both may be given):
  --tree REV        every file of REV's tree, less the held-back paths. The
                    clean first commit's candidate: the workshop's develop tip.
  --commits RANGE...  every commit of `git rev-list RANGE...` (A..B, or one REV for
                    that commit and all its ancestors; several words are allowed, e.g. `T ^B`): its changed files (the
                    diff against its first parent; a root commit's whole tree),
                    title, message, author and committer. R4 builds the public
                    commits in a throwaway repository first and points this at
                    them, so the check sees exactly what will be pushed.
  --metadata-only   with --commits: skip the commits' files (use it next to
                    --tree on the first commit, so its files are not counted twice).
  --repo DIR        the git repository to read (default: the current folder).
  --held-back FILE  one path per line (the R4 sync reads the same file). A line
                    ending in "/" is a folder; otherwise a path or a glob
                    (`*` also crosses "/"). "#" starts a comment.
                    Default: held-back-paths.txt beside this script. The held-back
                    paths are removed from the tree and from every commit's files
                    BEFORE any check, as R4 removes them before it builds a commit.
  --words FILE      the names to look for (machines, accounts, home folders,
                    the hosted and the staging relay), see words.txt for the format.
                    Default: words.txt beside this script. --extra-words FILE adds
                    a second file (words only Sam can supply).
  --allow FILE      decisions of Sam: `kind  path-glob  # reason` per line; a finding
                    that matches is reported as allowed and does not fail the run.
  --embargo FILE    strings (one per line) of a security flaw not yet fixed in a
                    release (R14 supplies it); any hit is a finding.
  --bot-email, --bot-name   the one identity published (default: the noreply
                    address of batonly-bot and the name batonly-bot, note 6.3).
  --sync-identity "Name <email>"   the sync's own committer identity, allowed
                    as a committer next to the bot.
  --identity check|report   check (default): an author or committer other than
                    the bot (or, for a committer, the sync) blocks the run.
                    report: the same findings are notices that name what R4
                    would map (used on raw workshop history for Sam's report).
                    An identity that cannot be mapped always blocks.

Outside contributors (note 6.4): a commit whose message carries
`Landed-From: <repo>#<n> @ <40-char head id>` must have that head id as its
second parent. The commits between its first parent and that head are the
contributor's own: their author and committer identity, the personal-address
check on their author lines and trailers, and the title convention are NOT
checked. Everything else is: keys, tokens, names, relay addresses, security
details, and all of their file contents. A trailer that does not match the
second parent blocks the run.

Output: --out FILE (JSON, written on every exit that names it, a usage error included, with "errors", "failing" and "exit"; an old file is always removed first; sorted, no times) and a
short plain summary on stdout. A finding never holds the matched secret: it
shows the rule, the place and a length. Exit codes: 0 pass; 1 at least one
finding (block or review) not allowed; 2 error (bad input, git failed, a file
could not be read); the output file then holds "errors". Notices never fail.
"""

import argparse
import fnmatch
import hashlib
import json
import math
import re
import subprocess
import sys
from pathlib import Path

BOT_NAME = "batonly-bot"
BOT_EMAIL = "369585171+batonly-bot@users.noreply.github.com"
MAX_FILE = 8 * 1024 * 1024
MAX_LINE = 20000
HERE = Path(__file__).resolve().parent

BLOCK, REVIEW, NOTICE = "block", "review", "notice"
ORDER = {NOTICE: 0, REVIEW: 1, BLOCK: 2}


class ScanError(Exception):
    pass


# ---------------------------------------------------------------- git

class Git:
    def __init__(self, repo):
        self.repo = repo
        self._batch = None
        self._check = None

    def run(self, *args, check=True):
        p = subprocess.run(["git", "-C", self.repo, *args], capture_output=True)
        if check and p.returncode != 0:
            raise ScanError(f"git {args[0]} failed: {p.stderr.decode('utf-8', 'replace').strip()[:300]}")
        return p.stdout

    def object(self, sha):
        """The bytes of an object, or None if it is not there."""
        if self._batch is None:
            self._batch = subprocess.Popen(["git", "-C", self.repo, "cat-file", "--batch"],
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        b = self._batch
        b.stdin.write(sha.encode() + b"\n")
        b.stdin.flush()
        head = b.stdout.readline().split()
        if len(head) < 3:
            return None
        n = int(head[2])
        data = b.stdout.read(n)
        b.stdout.read(1)
        return data

    def size(self, sha):
        """The size of an object in bytes, without reading it, or None if it is not there."""
        if self._check is None:
            self._check = subprocess.Popen(["git", "-C", self.repo, "cat-file", "--batch-check"],
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        c = self._check
        c.stdin.write(sha.encode() + b"\n")
        c.stdin.flush()
        head = c.stdout.readline().split()
        if len(head) < 3:
            return None
        return int(head[2])

    def close(self):
        if self._check is not None:
            self._check.stdin.close()
            self._check.stdout.close()
            self._check.wait()
            self._check = None
        if self._batch is not None:
            self._batch.stdin.close()
            self._batch.stdout.close()
            self._batch.wait()
            self._batch = None


def safe_rev(rev, what):
    if not rev or rev.startswith("-") or "\0" in rev or "\n" in rev:
        raise ScanError(f"{what}: not a revision: {rev!r}")
    return rev


# ---------------------------------------------------------------- held-back paths, words, allow

def read_lines(path, what):
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as e:
        raise ScanError(f"{what}: cannot read {path}: {e.strerror}")
    return text.splitlines()


def load_held_back(path):
    pats = []
    for ln in read_lines(path, "held-back list"):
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


class Word:
    def __init__(self, kind, severity, flags, regex, source):
        self.kind, self.severity, self.source = kind, severity, source
        self.rx = re.compile(regex, re.I if "i" in flags else 0)
        self.name = hashlib.sha256(regex.encode()).hexdigest()[:8]


def load_words(path):
    """Format: `kind | severity | flags | regex | source` (flags: i = ignore case, - = none)."""
    out = []
    for n, ln in enumerate(read_lines(path, "words file"), 1):
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        parts = [p.strip() for p in ln.split(" | ")]
        if len(parts) != 5 or parts[1] not in (BLOCK, REVIEW, NOTICE):
            raise ScanError(f"{path}:{n}: want `kind | block|review|notice | flags | regex | source`")
        try:
            out.append(Word(parts[0], parts[1], parts[2], parts[3], parts[4]))
        except re.error as e:
            raise ScanError(f"{path}:{n}: bad regex: {e}")
    return out


def load_allow(path):
    out = []
    for n, ln in enumerate(read_lines(path, "allow file"), 1):
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        body, _, reason = ln.partition("#")
        f = body.split()
        if len(f) != 2 or not reason.strip():
            raise ScanError(f"{path}:{n}: want `kind  path-glob  # reason` (a reason is required)")
        out.append((f[0], f[1], reason.strip()))
    return out


# ---------------------------------------------------------------- findings

def mask_email(e):
    local, _, dom = e.partition("@")
    return (local[:1] + "***@" + dom) if dom else "***"


class Finding(dict):
    pass


def finding(kind, severity, scanner, where, path, line, rule, excerpt, commit=None):
    return Finding(kind=kind, severity=severity, scanner=scanner, where=where, path=path,
                   line=line, rule=rule, excerpt=excerpt, commit=commit)


PLACEHOLDER = ("example", "xxxxxxxx", "00000000", "fake", "dummy", "placeholder", "redacted",
               "changeme", "your_", "your-", "<", "${", "{{", "todo")


def is_placeholder(s):
    low = s.lower()
    return any(p in low for p in PLACEHOLDER)


# ---------------------------------------------------------------- scanner 1: known token formats

RULES = [
    ("aws-access-key-id", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("github-fine-grained", r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("openrouter-key", r"\bsk-or-v1-[0-9a-f]{64}\b"),
    ("openai-key", r"\bsk-(?:proj-[A-Za-z0-9_-]{60,}|[A-Za-z0-9]{48}\b)"),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("slack-webhook", r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    ("stripe-live-key", r"\b[sr]k_live_[A-Za-z0-9]{16,}"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("sendgrid-key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
    ("twilio-key", r"\bSK[0-9a-f]{32}\b"),
    ("minisign-secret-key", r"untrusted comment:[^\n]{0,80}secret key"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("azure-account-key", r"AccountKey=[A-Za-z0-9+/=]{40,}"),
    ("http-auth-header", r"(?i)\bauthorization:\s*(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{20,}"),
    ("url-credentials", r"\b[a-z][a-z0-9+.-]{0,31}://[^\s/:@'\"<>]{1,64}:[^\s/@'\"<>]{3,256}@[A-Za-z0-9.-]+"),
]
RULES = [(n, re.compile(r)) for n, r in RULES]
# Shaped like a key but not the real length or alphabet: a made-up value in a test, or a
# damaged real one. Reported, never blocking; Sam reads the list once.
LOOSE = [("key-shaped-not-real-length", re.compile(r"\b(?:sk-or-v1-|sk-ant-|sk-proj-|sk-|gh[pousr]_)[A-Za-z0-9_-]{20,}"))]
PEM = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY(?: BLOCK)?-----((?:\\n|\\r|\s|[A-Za-z0-9+/=]){0,8}?[A-Za-z0-9+/]{40,})?")
RESERVED_HOST = re.compile(r"@(?:localhost|127\.0\.0\.1|[^/\s]*\.(?:example|invalid|test|local|localhost)|"
                           r"(?:[^/\s]*\.)?example\.(?:com|org|net))\b", re.I)


def scanner_rules(text_lines, path, where, commit):
    out = []
    for no, line in text_lines:
        seen = set()
        for name, rx in RULES:
            for m in rx.finditer(line):
                if m.span() in seen:
                    continue
                s = m.group(0)
                if is_placeholder(s) or (name == "url-credentials" and RESERVED_HOST.search(s)):
                    continue
                seen.add(m.span())
                out.append(finding("secret", BLOCK, "rules", where, path, no, name,
                                   f"{name}, {len(s)} characters (not shown)", commit))
        for name, rx in LOOSE:
            for m in rx.finditer(line):
                if m.span() not in seen and not any(a <= m.start() < b for a, b in seen) and not is_placeholder(m.group(0)):
                    out.append(finding("key_shaped", NOTICE, "rules", where, path, no, name,
                                       f"{len(m.group(0))} characters (not shown)", commit))
    return out


def scanner_pem(text, path, where, commit):
    """A private key header: with a base64 body after it a block, alone a notice (a test string or a doc)."""
    out = []
    no, last = 1, 0  # count the lines between matches only: one pass over the text, not one per match
    for m in PEM.finditer(text):
        no += text.count("\n", last, m.start())
        last = m.start()
        body = m.group(2) is not None and not is_placeholder(m.group(2))
        out.append(finding("secret" if body else "key_shaped", BLOCK if body else NOTICE, "rules", where, path, no,
                           "private-key-block" if body else "private-key-header-only",
                           "private key header" + (" with a body (not shown)" if body else " only"), commit))
    return out


# ---------------------------------------------------------------- scanner 2: entropy and assignment context

SECRET_NAME = (r"secret|token|passw(?:or)?d|passwd|pwd|api[_-]?key|apikey|private[_-]?key|credential|"
               r"access[_-]?key|account[_-]?id|client[_-]?secret|bearer|auth[_-]?key")
# Accepted, not fixed: on a line of 20000 characters (MAX_LINE) the pattern below costs about 10 million
# steps, so an 8 MiB file of such lines can take minutes. A run that times out fails closed (no pass).
ASSIGN = re.compile(r"(?i)([A-Za-z0-9_.-]{0,40}(?:" + SECRET_NAME + r")[A-Za-z0-9_.-]{0,40})[\"']?\s*[:=]\s*[\"']?"
                    r"([^\s\"'`,;<>(){}\[\]]{16,200})(?!\w)")
LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{40,200}")
SKIP_LINE = re.compile(r"(?i)integrity|sha(?:256|384|512)[-:]|checksum|base64,|data:image|\bhash\b|digest")
LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "uv.lock")
STOP_NAME_VALUE = re.compile(r"^(?:true|false|null|none|undefined)$", re.I)


def entropy(s):
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def classes(s):
    return sum(1 for rx in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]") if re.search(rx, s))


def scanner_entropy(text_lines, path, where, commit):
    if path.rsplit("/", 1)[-1] in LOCKFILES or path.endswith((".pub", ".pem.pub")):
        return []
    out = []
    for no, line in text_lines:
        if SKIP_LINE.search(line):
            continue
        spans = []
        for m in ASSIGN.finditer(line):
            v = m.group(2)
            if line[m.end(2):m.end(2) + 1] in ("(", "!") or v.endswith(("::", ".")) or (
                    re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", v) and not re.search(r"[0-9]", v)):
                continue
            if (is_placeholder(v) or v.startswith(("$", "%", "@")) or "env" in v.lower()
                    or STOP_NAME_VALUE.match(v) or "/" in v and "." in v or classes(v) < 2
                    or not re.search(r"[0-9]", v) or entropy(v) < 3.3):
                continue
            spans.append(m.span(2))
            out.append(finding("secret", BLOCK, "entropy", where, path, no, "assigned-secret",
                               f"value of a name with 'secret/token/password/key' in it, {len(v)} characters, "
                               f"entropy {entropy(v):.1f} (not shown)", commit))
        for m in LONG_TOKEN.finditer(line):
            v = m.group(0)
            if any(a <= m.start() < b for a, b in spans) or "/" in v and v.count("/") > 3:
                continue
            if classes(v) >= 3 and entropy(v) >= 4.6 and not is_placeholder(v):
                out.append(finding("secret", BLOCK, "entropy", where, path, no, "high-entropy-string",
                                   f"{len(v)} characters, entropy {entropy(v):.1f} (not shown)", commit))
    return out


# ---------------------------------------------------------------- other kinds

EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}")
FREEMAIL = re.compile(r"(?:^|\.)(?:gmail|googlemail|outlook|hotmail|live|msn|icloud|me|mac|yahoo|ymail|aol|"
                      r"proton|protonmail|pm|gmx|web|fastmail|hey|qq|163|126|yandex|mail)\.[a-z.]{2,}$", re.I)
RESERVED_DOMAIN = re.compile(r"(?:^|\.)(?:example|invalid|test|local|localhost)$|^example\.(?:com|org|net)$", re.I)
ROLE = {"security", "privacy", "hello", "abuse", "support", "legal", "conduct", "press", "info", "contact",
        "noreply", "no-reply", "licensing", "trademark"}
OWN_DOMAINS = ("batonly.ai",)


def email_class(e, bot_email):
    """Returns (kind, severity, rule) or None to ignore."""
    local, _, dom = e.lower().rpartition("@")
    if e.lower() == bot_email.lower() or RESERVED_DOMAIN.search(dom):
        return None
    if dom in ("users.noreply.github.com", "noreply.github.com"):
        return ("email_noreply_other", NOTICE, "github-noreply-address-of-someone-else")
    if dom == "anthropic.com" and local == "noreply":
        return None
    if FREEMAIL.search(dom):
        return ("personal_email", BLOCK, "free-mail-address")
    if any(dom.endswith("." + d) for d in OWN_DOMAINS):
        return None  # user@host.batonly.ai is a URL's user part, not a mailbox
    if dom in OWN_DOMAINS:
        if local.split("+")[0] in ROLE:
            return None
        return ("personal_email", BLOCK, "person-address-on-the-project-domain")
    return ("email_other", NOTICE, "address-on-another-domain")


SECURITY = re.compile(r"(?i)\b(?:embargo(?:ed)?|undisclosed|unpatched|zero[- ]day|0-day|not yet (?:fixed|patched|released)|"
                      r"unfixed|still (?:vulnerable|exploitable)|private (?:security )?advisory|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b")
THIRD_PARTY = re.compile(r"(?i)all rights reserved|proprietary and confidential|do not (?:distribute|redistribute)|"
                         r"not for redistribution|internal use only")
COPYRIGHT = re.compile(r"(?i)copyright\s*(?:\(c\)|©)\s*(?:[0-9]{4}(?:\s*[-,]\s*[0-9]{4})*)?\s*([^\n.]{3,60})")
OWN_COPYRIGHT = re.compile(r"(?i)batonly|rehatch")
ASSET_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".svg", ".ttf", ".otf", ".woff", ".woff2",
             ".mp3", ".wav", ".mp4", ".mov", ".pdf", ".psd", ".zip", ".tar", ".gz", ".wasm")
VENDOR_DIR = re.compile(r"(?:^|/)(?:vendor|third[_-]?party|node_modules)/")
PUBLIC_IP = re.compile(r"(?<![0-9.\w-])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?::(\d{1,5}))?(?![0-9.\w-])")


def private_ip(ip):
    a = [int(x) for x in ip.split(".")]
    return (a[0] in (0, 10, 127) or a[0] >= 224 or (a[0], a[1]) in ((169, 254), (192, 168))
            or (a[0] == 172 and 16 <= a[1] <= 31) or (a[0] == 100 and 64 <= a[1] <= 127)
            or tuple(a[:3]) in ((192, 0, 2), (198, 51, 100), (203, 0, 113)) or (a[0] == 255))


OPS_PATHS = ("docs/dev/", "docs/security/", "scripts/", ".github/", "docs/mvp-decisions", "docs/production-readiness")


def relay_recommendation(kind, path, text):
    """leave or rewrite, for the relay kinds: the hosted relay's public name that the product
    needs as a default is `leave`; staging, a bucket, an odd port, and operations text is `rewrite`."""
    if kind != "relay_hosted":
        return "rewrite"
    if path.startswith(OPS_PATHS) or re.search(r"\.batonly\.ai:(?!443\b)[0-9]+", text, re.I):
        return "rewrite"
    return "leave"


def scan_text(text_lines, path, where, commit, ctx, header_line_filter=None):
    """All line checks for one text (a file or a commit message)."""
    out = []
    out += scanner_rules(text_lines, path, where, commit)
    out += scanner_entropy(text_lines, path, where, commit)
    for no, line in text_lines:
        for w in ctx.words:
            for m in w.rx.finditer(line):
                fd = finding(w.kind, w.severity, "words", where, path, no, w.source[:80], m.group(0)[:80], commit)
                if w.kind.startswith("relay_"):
                    fd["recommend"] = relay_recommendation(w.kind, path, m.group(0))
                out.append(fd)
        if not (header_line_filter and header_line_filter(line)):
            for m in EMAIL.finditer(line):
                c = email_class(m.group(0), ctx.bot_email)
                if c:
                    out.append(finding(c[0], c[1], "email", where, path, no, c[2], mask_email(m.group(0)), commit))
        for m in PUBLIC_IP.finditer(line):
            if not private_ip(m.group(1)) and not re.search(r"(?i)version|v\d|\bcrate\b", line[:m.start()][-12:]):
                out.append(finding("ip_address", NOTICE, "ip", where, path, no, "public-ipv4" + ("-with-port" if m.group(2) else ""),
                                   m.group(1) + (":" + m.group(2) if m.group(2) else ""), commit))
        for m in SECURITY.finditer(line):
            out.append(finding("security_detail", REVIEW, "security", where, path, no, "words-that-mark-an-unfixed-flaw",
                               m.group(0), commit))
        for s in ctx.embargo:
            if s.lower() in line.lower():
                out.append(finding("security_embargo", BLOCK, "embargo", where, path, no, "embargo-list", "(listed string)", commit))
        if THIRD_PARTY.search(line):
            out.append(finding("third_party", REVIEW, "licence", where, path, no, "no-redistribution-words",
                               THIRD_PARTY.search(line).group(0), commit))
        for m in COPYRIGHT.finditer(line):
            if not OWN_COPYRIGHT.search(m.group(1)):
                out.append(finding("third_party", NOTICE, "licence", where, path, no, "copyright-line-of-someone-else",
                                   "(line not shown)", commit))
    return out


def scan_path(path, where, commit):
    out = []
    low = path.lower()
    if low.endswith(ASSET_EXT) and not low.endswith(".svg"):
        out.append(finding("third_party", NOTICE, "licence", where, path, 0, "binary-asset-needs-a-source", low.rsplit(".", 1)[-1], commit))
    if VENDOR_DIR.search(path):
        out.append(finding("third_party", REVIEW, "licence", where, path, 0, "vendored-folder", "", commit))
    return out


def is_binary(data):
    return b"\0" in data[:8192]


def numbered_lines(text):
    """(number, text) per line; a line over MAX_LINE is cut in overlapping pieces, none is dropped."""
    out = []
    for n, l in enumerate(text.splitlines(), 1):
        if len(l) <= MAX_LINE:
            out.append((n, l))
        else:
            for i in range(0, len(l), MAX_LINE - 256):
                out.append((n, l[i:i + MAX_LINE]))
    return out


def too_big(path, n, commit):
    return [finding("skipped", REVIEW, "scan", "file", path, 0, "file-over-8-MiB-not-read", f"{n} bytes", commit)]


def scan_blob(path, data, ctx, commit=None):
    where = "file"
    out = scan_path(path, where, commit)
    if len(data) > MAX_FILE:
        return out + too_big(path, len(data), commit)
    if is_binary(data):
        # A NUL byte is a separator, not a way past the text rules: every rule (words, e-mail,
        # IP, security, embargo, secrets, entropy) runs on every file, binary or not. A wide text
        # (UTF-16 or UTF-32, with or without a BOM, either byte order) keeps a NUL between its
        # characters, so each reading is scanned: the bytes as UTF-8 split at NULs, the bytes with
        # the NULs dropped, and the UTF-16 and UTF-32 readings. The same finding from two readings
        # is listed once.
        views = [data.decode("utf-8", "replace").replace("\0", "\n"),
                 data.replace(b"\0", b"").decode("utf-8", "replace")]
        for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            views.append(data.decode(codec, "replace"))
        seen, texts = set(), []
        for text in views:
            if text not in seen:
                seen.add(text)
                texts.append(text)
        have, found = set(), []
        for text in texts:
            for x in scan_text(numbered_lines(text), path, where, commit, ctx) + scanner_pem(text, path, where, commit):
                key = (x["kind"], x["severity"], x["rule"], x["scanner"], x["excerpt"])
                if key not in have:
                    have.add(key)
                    found.append(x)
        return out + found
    text = data.decode("utf-8", "replace")
    lines = numbered_lines(text)
    return out + scan_text(lines, path, where, commit, ctx) + scanner_pem(text, path, where, commit)


# ---------------------------------------------------------------- commits

class Commit:
    def __init__(self, sha, data):
        head, _, msg = data.decode("utf-8", "replace").partition("\n\n")
        self.sha, self.message, self.parents = sha, msg, []
        self.author = self.committer = None
        for ln in head.split("\n"):
            k, _, v = ln.partition(" ")
            if k == "parent":
                self.parents.append(v)
            elif k in ("author", "committer"):
                m = re.match(r"^(.*?) <([^<>]*)> \d+ [+-]\d{4}$", v)
                if not m:
                    raise ScanError(f"commit {sha}: cannot read the {k} line")
                setattr(self, k, (m.group(1), m.group(2)))
        if not self.author or not self.committer:
            raise ScanError(f"commit {sha}: no author or committer")

    @property
    def subject(self):
        return self.message.split("\n", 1)[0]


TRAILER = re.compile(r"(?i)^(co-authored-by|signed-off-by|reviewed-by|acked-by|tested-by):\s*(.*)$")
LANDED = re.compile(r"(?m)^Landed-From:\s*\S+#\d+\s*@\s*([0-9a-f]{40})\s*$")


def parse_identity(s):
    m = re.match(r"^(.*?)\s*<([^<>]*)>$", s.strip())
    if not m:
        raise ScanError(f"--sync-identity: want `Name <email>`, got {s!r}")
    return (m.group(1), m.group(2))


def check_commit(c, ctx, exempt, git):
    out = []
    where = f"commit:{c.sha}"

    def f(kind, sev, rule, excerpt, field="message", line=0):
        return finding(kind, sev, "commit", where, f"commit:{c.sha}:{field}", line, rule, excerpt, c.sha)

    # identity
    if not exempt:
        sev = BLOCK if ctx.identity == "check" else NOTICE
        for field, ident in (("author", c.author), ("committer", c.committer)):
            name, email = ident
            if not name.strip() or not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+", email):
                out.append(f("identity_unmappable", BLOCK, f"{field}-has-no-usable-name-or-address", mask_email(email) or "(empty)", field))
                continue
            ok = ident == (ctx.bot_name, ctx.bot_email) or (field == "committer" and ctx.sync and ident == ctx.sync)
            if ok:
                continue
            dom = email.lower().rpartition("@")[2]
            cls = ("personal-free-mail" if FREEMAIL.search(dom) else
                   "project-domain" if dom in OWN_DOMAINS else
                   "github-web-committer" if email.lower() == "noreply@github.com" else
                   "github-noreply-other" if dom.endswith("noreply.github.com") else "other-domain")
            if email.lower() == ctx.bot_email.lower():
                cls = "bot-address-with-another-name"
            out.append(f("identity", sev, f"{field}:{cls}", f"{name[:1]}*** <{mask_email(email)}>", field))
    # landed outside pull request
    m = LANDED.search(c.message)
    if m and (len(c.parents) < 2 or c.parents[1] != m.group(1)):
        out.append(f("identity_unmappable", BLOCK, "Landed-From-head-is-not-the-second-parent", m.group(1)[:12], "message"))
    # title convention (note 7)
    if not exempt:
        s = c.subject
        if re.search(r"#[0-9]+", s) or s.startswith("Merge pull request") or (
                s.startswith("Merge") and re.search(r" from [\w.-]+/\S+", s)):
            out.append(f("title_convention", BLOCK, "title-points-at-a-workshop-pull-request-or-branch", f"title of {len(s)} characters (not shown)", "subject", 1))
    # trailers (their addresses are judged here, not again by the message scan below)
    for no, ln in enumerate(c.message.split("\n"), 1):
        t = TRAILER.match(ln)
        if t and t.group(1).lower() == "co-authored-by" and not exempt:
            em = EMAIL.search(t.group(2))
            if not em:
                continue
            addr = em.group(0)
            if addr.lower() == "noreply@anthropic.com":
                out.append(f("coauthor_ai", NOTICE, "Co-Authored-By-names-an-AI", "noreply@anthropic.com", "message", no))
                continue
            cls = email_class(addr, ctx.bot_email)
            if cls and cls[0] == "email_noreply_other":
                out.append(f("coauthor_noreply", NOTICE, "Co-authored-by-a-github-noreply-address (note 6.5)", mask_email(addr), "message", no))
            elif cls:
                out.append(f(cls[0], cls[1], "Co-authored-by: " + cls[2], mask_email(addr), "message", no))
    # message text (secrets, names, relay, security ...); trailers of the contributor's own commits are theirs
    lines = numbered_lines(c.message)
    flt = (lambda l: bool(TRAILER.match(l))) if exempt else (lambda l: l.lower().startswith("co-authored-by:"))
    for x in scan_text(lines, f"commit:{c.sha}:message", where, c.sha, ctx, flt) + scanner_pem(
            c.message, f"commit:{c.sha}:message", where, c.sha):
        out.append(x)
    # the names on the commit
    for field, ident in (("author", c.author), ("committer", c.committer)):
        for w in ctx.words:
            for m in w.rx.finditer(ident[0]):
                out.append(f(w.kind, w.severity, w.source[:80], m.group(0)[:80], f"{field}-name"))
    return out


def commit_files(git, c):
    if c.parents:
        raw = git.run("diff-tree", "-r", "-z", "--no-commit-id", "--raw", "--no-renames", c.parents[0], c.sha)
    else:
        raw = git.run("diff-tree", "-r", "-z", "--root", "--no-commit-id", "--raw", "--no-renames", c.sha)
    parts = raw.split(b"\0")
    i, files = 0, []
    while i + 1 < len(parts):
        meta = parts[i].decode().split()
        path = parts[i + 1].decode("utf-8", "replace")
        i += 2
        if len(meta) >= 5 and meta[4][0] != "D" and meta[1] != "160000":
            files.append((path, meta[3]))
    return files


# ---------------------------------------------------------------- driver

class Ctx:
    pass


def run(args):
    git = Git(args.repo)
    ctx = Ctx()
    ctx.words = load_words(args.words) + (load_words(args.extra_words) if args.extra_words else [])
    ctx.embargo = [e for e in (l.split("#", 1)[0].strip() for l in read_lines(args.embargo, "embargo file")) if e] if args.embargo else []
    ctx.bot_name, ctx.bot_email = args.bot_name, args.bot_email
    ctx.sync = parse_identity(args.sync_identity) if args.sync_identity else None
    ctx.identity = args.identity
    pats = load_held_back(args.held_back)
    allow = load_allow(args.allow) if args.allow else []
    findings, info = [], {"held_back_patterns": len(pats), "words": len(ctx.words)}
    cache = {}

    def blob_findings(path, sha, commit):
        key = (path, sha)
        if key not in cache:
            n = git.size(sha)
            if n is None:
                raise ScanError(f"cannot read {path} ({sha[:12]})")
            if n > MAX_FILE:  # decided from the size alone: the blob is never read
                cache[key] = scan_path(path, "file", None) + too_big(path, n, None)
                return [Finding(x, commit=commit) for x in cache[key]]
            data = git.object(sha)
            if data is None:
                raise ScanError(f"cannot read {path} ({sha[:12]})")
            cache[key] = scan_blob(path, data, ctx, None)
        return [Finding(x, commit=commit) for x in cache[key]]

    try:
        if args.tree:
            rev = safe_rev(args.tree, "--tree")
            tree = git.run("rev-parse", "--verify", "--end-of-options", rev + "^{tree}").decode().strip()
            listing = git.run("ls-tree", "-r", "-z", "--full-tree", tree).split(b"\0")
            n_files = n_held = 0
            for ent in listing:
                if not ent:
                    continue
                meta, _, path = ent.partition(b"\t")
                mode, typ, sha = meta.decode().split()
                path = path.decode("utf-8", "replace")
                if typ != "blob":
                    continue
                if held_back(path, pats):
                    n_held += 1
                    continue
                n_files += 1
                findings += blob_findings(path, sha, None)
            info.update(tree=tree, tree_files_scanned=n_files, tree_files_held_back=n_held)
        if args.commits:
            rng = [safe_rev(r.lstrip("^") or r, "--commits") and r for r in args.commits]
            ids = git.run("rev-list", "--topo-order", "--reverse", *rng, "--").decode().split()
            commits = {}
            for sha in ids:
                data = git.object(sha)
                if data is None:
                    raise ScanError(f"cannot read commit {sha}")
                commits[sha] = Commit(sha, data)
            exempt = set()
            for c in commits.values():
                m = LANDED.search(c.message)
                if m and len(c.parents) == 2 and c.parents[1] == m.group(1):
                    own = git.run("rev-list", m.group(1), "--not", c.parents[0], "--").decode().split()
                    exempt.update(own)
            if not ids:
                raise ScanError("--commits: the range holds no commit (a wrong range must not read as a pass)")
            info.update(commits_scanned=len(ids), commits_outside_contributor=len([s for s in ids if s in exempt]))
            for sha in ids:
                c = commits[sha]
                findings += check_commit(c, ctx, sha in exempt, git)
                if not args.metadata_only:
                    for path, bsha in commit_files(git, c):
                        if not held_back(path, pats):
                            findings += blob_findings(path, bsha, sha)
    finally:
        git.close()
    return merge_secret_findings(findings), info, allow


def merge_secret_findings(findings):
    """One finding per place for secrets, naming the scanners that saw it."""
    out, seen = [], {}
    for x in findings:
        if x["kind"] != "secret":
            out.append(x)
            continue
        k = (x["path"], x["line"], x["commit"])
        if k in seen:
            seen[k]["scanners"] = sorted(set(seen[k]["scanners"]) | {x["scanner"]})
            seen[k]["rules"] = sorted(set(seen[k]["rules"]) | {x["rule"]})
        else:
            x = Finding(x, scanners=[x["scanner"]], rules=[x["rule"]])
            seen[k] = x
            out.append(x)
    for x in out:
        if x["kind"] == "secret":
            x["scanner"] = "+".join(x["scanners"])
            x["rule"] = ",".join(x["rules"])
            del x["scanners"], x["rules"]
    return out


def apply_allow(findings, allow):
    for x in findings:
        x["allowed"] = None
        for kind, glob, reason in allow:
            if kind in (x["kind"], "*") and fnmatch.fnmatchcase(x["path"], glob):
                x["allowed"] = reason
                break


def summarize(findings):
    kinds = {}
    for x in findings:
        k = kinds.setdefault(x["kind"], {"severity": x["severity"], "findings": 0, "allowed": 0, "files": set(), "recommend": {}})
        if x.get("recommend"):
            k["recommend"][x["recommend"]] = k["recommend"].get(x["recommend"], 0) + 1
        k["findings"] += 1
        k["allowed"] += 1 if x["allowed"] else 0
        k["files"].add(x["path"])
        if ORDER[x["severity"]] > ORDER[k["severity"]]:
            k["severity"] = x["severity"]
    for k in kinds.values():
        k["files"] = len(k["files"])
    return kinds


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--tree")
    ap.add_argument("--commits", nargs="+", metavar="RANGE")
    ap.add_argument("--metadata-only", action="store_true")
    ap.add_argument("--out", required=True)
    ap.add_argument("--held-back", default=str(HERE / "held-back-paths.txt"))
    ap.add_argument("--words", default=str(HERE / "words.txt"))
    ap.add_argument("--extra-words")
    ap.add_argument("--allow")
    ap.add_argument("--embargo")
    ap.add_argument("--bot-name", default=BOT_NAME)
    ap.add_argument("--bot-email", default=BOT_EMAIL)
    ap.add_argument("--sync-identity")
    ap.add_argument("--identity", choices=("check", "report"), default="check")
    raw = list(sys.argv[1:] if argv is None else argv)
    for i, a in enumerate(raw):  # an old result must never outlive a failed run, even a usage error
        if a == "--out" and i + 1 < len(raw):
            try:
                Path(raw[i + 1]).unlink()
            except OSError:
                pass
    out_path = None  # the --out the caller named, so even a usage error leaves a result file
    for i, a in enumerate(raw):
        if a == "--out" and i + 1 < len(raw):
            out_path = raw[i + 1]
        elif a.startswith("--out="):
            out_path = a[len("--out="):]

    def usage(msg):
        raise ScanError("usage: " + msg)
    ap.error = usage
    doc = {"tool": "publish_scan", "version": 1, "errors": [], "findings": [], "summary": {}, "input": {},
           "failing": 1}  # 1 until a run ends: a run that did not finish did not pass
    code = 2
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:  # -h
        return 2 if e.code else 0
    except ScanError as e:
        doc["errors"].append(str(e))
        args = None
    if args is not None:
        try:
            if not (args.tree or args.commits):
                raise ScanError("give --tree REV, --commits RANGE or both")
            findings, info, allow = run(args)
            apply_allow(findings, allow)
            findings.sort(key=lambda x: (x["kind"], x["path"], x["line"], x["rule"], x["commit"] or ""))
            failing = [x for x in findings if x["severity"] in (BLOCK, REVIEW) and not x["allowed"]]
            doc.update(findings=findings, summary=summarize(findings), input=dict(info, tree_arg=args.tree, commits_arg=args.commits,
                       identity_mode=args.identity), failing=len(failing))
            code = 1 if failing else 0
        except ScanError as e:
            doc["errors"].append(str(e))
        except (Exception, KeyboardInterrupt) as e:  # a bug or an interrupt must never read as a pass
            doc["errors"].append(f"internal error: {type(e).__name__}: {e}")
    doc["exit"] = code
    out_path = args.out if args is not None else out_path
    if out_path is None:
        print("ERROR: " + "; ".join(doc["errors"]).replace("\n", " "), file=sys.stderr)
        return 2
    try:
        tmp = Path(out_path + ".part")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        tmp.replace(out_path)
    except OSError as e:
        print(f"cannot write {out_path}: {e.strerror}", file=sys.stderr)
        return 2
    if doc["errors"]:
        print("ERROR: " + "; ".join(doc["errors"]).replace("\n", " "), file=sys.stderr)
    else:
        for kind, k in sorted(doc["summary"].items()):
            rec = "  " + ", ".join(f"{n} {r}" for r, n in sorted(k["recommend"].items())) if k["recommend"] else ""
            print(f"{kind:22} {k['severity']:7} {k['findings']:6} findings in {k['files']:5} places ({k['allowed']} allowed){rec}")
        print(f"result: {'PASS' if code == 0 else 'FINDINGS'} ({doc.get('failing', 0)} blocking or to review)")
    return code


if __name__ == "__main__":
    sys.exit(main())
