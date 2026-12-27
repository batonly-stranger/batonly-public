#!/usr/bin/env python3
"""Write the beta's download page (#404): one static page that links
the desktop installers of a published beta release, with their SHA-256 and how
to check them.

Usage: download-page.py <tag> <SHA256SUMS> <out-dir>

<tag> is a beta tag, v0.9.N. <SHA256SUMS> is the release's signed list (check
its signature first, docs/dev/releases.md "Verifying a release yourself"); the
four installers must be in it. <out-dir> must not exist yet, or be an empty
folder, so that a page from an earlier beta is never mixed with this one or
published as it. It gets:

  index.html   the page: no script, no outside resources, no clock (the same
               input gives the same bytes)
  _headers     the response headers Cloudflare Pages sends for it (a content
               security policy that allows only the page's own style)

The links point at the public releases repository, where the installers are
(the updater reads them there). The page is public (docs/dev/releases.md "The
download page"): it has no access rule.
"""

from __future__ import annotations

import base64
import hashlib
import html
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

RELEASES = "https://github.com/rehatch-ai/batonly-releases/releases"
TAG = re.compile(r"^v0\.9\.(0|[1-9][0-9]*)$")
SUMS_LINE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)$")

# (heading, installer name, how to install it); {v} in the name or in the how
# text is the version. The macOS line about the signature and notarization is
# left out until a notarized .dmg has been opened on a clean Mac (the first
# signed release has not run yet).
INSTALLERS = [
    (
        "macOS",
        "Batonly_{v}_universal.dmg",
        "Apple Silicon and Intel, macOS 13 or later. Open the disk image and drag Batonly to Applications.",
    ),
    (
        "Windows",
        "Batonly_{v}_x64_en-US.msi",
        "64-bit. Windows will warn that the publisher is unknown, because this installer is not yet signed for Windows. "
        "That does not mean it is damaged. If you want to be sure it is ours first, compare its fingerprint with the one "
        "shown below; then choose More info, then Run anyway.",
    ),
    (
        "Linux (AppImage)",
        "Batonly_{v}_amd64.AppImage",
        "64-bit. Make the file executable, then run it. Linux installers are not code-signed; "
        "check the fingerprint shown below instead.",
    ),
    (
        "Linux (.deb)",
        "Batonly_{v}_amd64.deb",
        "64-bit Debian and Ubuntu. Install it with your package manager, for example sudo apt install ./Batonly_{v}_amd64.deb. "
        "Check the fingerprint shown below first.",
    ),
]

STYLE = (
    "body{font:16px/1.5 system-ui,sans-serif;max-width:42rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a}"
    "h1{font-size:1.5rem}h2{font-size:1.1rem;margin-bottom:.2rem}"
    "code{font:.85rem ui-monospace,monospace;word-break:break-all}"
    ".note{color:#555}li{margin:.8rem 0}"
)


def die(msg: str) -> NoReturn:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def read_sums(path: Path) -> dict[str, str]:
    try:
        text = path.read_bytes().decode()
    except (OSError, UnicodeDecodeError) as e:
        die(f"can't read {path} as the release's SHA256SUMS: {e}")
    if not text.endswith("\n"):
        die(f"{path.name} doesn't end with a newline")
    sums: dict[str, str] = {}
    for n, line in enumerate(text[:-1].split("\n"), 1):
        m = SUMS_LINE.match(line)
        if not m:
            die(f"{path.name} line {n} isn't '<sha256>  <name>': {line!r}")
        if m.group(2) in sums:
            die(f"{path.name} lists {m.group(2)} twice")
        sums[m.group(2)] = m.group(1)
    return sums


def page(tag: str, sums: dict[str, str]) -> str:
    version = tag[1:]
    base = f"{RELEASES}/download/{tag}"
    items = []
    for heading, pattern, how in INSTALLERS:
        name = pattern.format(v=version)
        if name not in sums:
            die(f"SHA256SUMS doesn't list {name}")
        items.append(
            f"<li><h2>{html.escape(heading)}</h2>\n"
            f'<a href="{html.escape(base)}/{html.escape(name)}">{html.escape(name)}</a>\n'
            f"<p>{html.escape(how.format(v=version))}</p>\n"
            f"<p class=\"note\">Fingerprint (SHA-256): <code>{html.escape(sums[name])}</code></p></li>"
        )
    v = html.escape(version)
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>Download Batonly {v}</title>\n"
        f"<style>{STYLE}</style></head><body>\n"
        f"<h1>Download Batonly {v}</h1>\n"
        "<p>Batonly is in beta. Install it once; after that it updates itself. "
        "Use Send feedback in the app to tell us what you find.</p>\n"
        f"<ul>\n{chr(10).join(items)}\n</ul>\n"
        "<p>Updates inside the app are checked against Batonly's release key before they are installed.</p>\n"
        "<h2>Check your download</h2>\n"
        "<p>Each installer's fingerprint (SHA-256) is listed above. The release's "
        f'<a href="{html.escape(RELEASES)}/tag/{html.escape(tag)}">signed list of fingerprints</a> '
        "(<code>SHA256SUMS</code>, <code>SHA256SUMS.minisig</code> and <code>minisign.pub</code>) "
        "lets you check them against Batonly's release key.</p>\n"
        "</body></html>\n"
    )


def headers(body: str) -> str:
    style_hash = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
    if f"<style>{STYLE}</style>" not in body:
        die("the page doesn't carry the style its headers name")
    csp = (
        f"default-src 'none'; style-src 'sha256-{style_hash}'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
    return (
        "/*\n"
        f"  Content-Security-Policy: {csp}\n"
        "  X-Content-Type-Options: nosniff\n"
        "  Referrer-Policy: no-referrer\n"
        "  Cache-Control: no-store\n"
    )


def place(tmp: Path, out: Path, windows: bool) -> None:
    """Move the finished folder `tmp` to `out`, which is absent or empty.
    POSIX renames a folder over an empty one in one step, so a failed rename
    leaves `out` as it was; Windows can't, and removes the empty `out` first
    (if the rename then fails, `out` is gone, with nothing in it)."""
    removed = False
    if windows and out.exists():
        out.rmdir()
        removed = True
    try:
        os.replace(tmp, out)
    except OSError as e:
        if removed:
            # Keeps the error's type, errno and file names; only says what was done.
            e.strerror = f"{e.strerror or 'the rename failed'} (the empty folder '{out}' was removed first, as Windows needs)"
        raise


def main() -> None:
    if len(sys.argv) != 4:
        die("usage: download-page.py <tag> <SHA256SUMS> <out-dir>")
    tag, sums_path, out = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    if not TAG.fullmatch(tag):
        die(f"{tag!r} isn't a beta tag (v0.9.N)")
    body = page(tag, read_sums(sums_path))
    files = {
        "index.html": body,
        "_headers": headers(body),
    }
    # Written whole or not at all: into a folder beside <out-dir>, then renamed.
    tmp = None
    try:
        if out.exists() and not (out.is_dir() and not any(out.iterdir())):
            die(f"{out} already exists and isn't an empty folder; remove it first")
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix=".download-page-", dir=out.parent))
        for name, text in files.items():
            with open(tmp / name, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            (tmp / name).chmod(0o644)
        tmp.chmod(0o755)
        place(tmp, out, windows=os.name == "nt")
    except OSError as e:
        left = ""
        if tmp is not None:
            try:
                shutil.rmtree(tmp)
            except OSError:
                left = f" (and couldn't remove {tmp})"
        die(f"can't write {out}: {e}{left}")


if __name__ == "__main__":
    main()
