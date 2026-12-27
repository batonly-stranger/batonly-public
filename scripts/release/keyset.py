#!/usr/bin/env python3
"""The release key files and which one signs (#263, docs/dev/releases.md,
"Key rotation").

usage: keyset.py check <dir> [--require-standby] [<signing flag>...]
       keyset.py signing-key <dir> [<signing flag>...]
       keyset.py same-keys <main-dir> <tag-dir>
       keyset.py release-key <dir> <release-minisign.pub> [<signing flag>...]
       keyset.py tag-tree <tree.json>
       keyset.py tag-blob <blob.json> <sha> <out-file>
       keyset.py key-id <public-key-file>
       keyset.py preflight <previous-dir> <new-dir> [<signing flag>...]

The signing flags are --allow-retired-signing and --allow-standby-signing.

<dir> is scripts/release. The files in it:

  minisign.pub          the current key; embedded in every build (build.rs)
  minisign-next.pub     the standby key; embedded in every build
  minisign-retired.pub  keys no longer embedded (rotated out, or believed
                        compromised); one or more, never embedded
  signing.pub           the public key of the secret the release run signs
                        with, when that isn't minisign.pub; never embedded

`check` requires: minisign.pub with exactly one key; minisign-next.pub, if
there (required with --require-standby), with exactly one key other than the
current one; minisign-retired.pub, if there, with keys that are neither
embedded nor repeated; signing.pub, if there, with exactly one key that is
one of the above, not a retired key and not the standby key. No two
different keys may share a key ID (minisign picks the key by its ID). Keys
are compared by their bytes, not their comments. Two deliberate flags lift
the last two rules; nothing passes either by default:

  --allow-retired-signing  a planned rotation whose first release is signed
                           by the key it retires (signing.pub = a key in
                           minisign-retired.pub). Publish update passes it
                           only with its `retired_signing` input; release.yml
                           gets it in that rotation's own commit.
  --allow-standby-signing  signing.pub = minisign-next.pub while
                           minisign.pub is still the current key. Refused by
                           default because such a release strands clients:
                           every client that verifies it refuses the current
                           key from then on (the key floor), so the next
                           release signed by minisign.pub reaches none of
                           them, and installed desktop apps that trust only
                           minisign.pub refuse it. A rotation instead commits
                           the standby as minisign.pub. No workflow passes
                           it; it is for a deliberate case with throwaway
                           keys (the dry-run drill).

`signing-key` runs the same check and prints the path of the file the
release run signs and verifies with: signing.pub, else minisign.pub.

`same-keys` requires <tag-dir> (the key files at a release's tag) to hold
the same files as <main-dir>, byte for byte, for every name in TAG_FILES
(minisign.pub, minisign-next.pub, signing.pub, minisign-retired.pub); a file
missing on both sides is the same.

`release-key` requires <release-minisign.pub> (the release's copy) to be,
byte for byte, the signing key file of <dir> (checked with the same flags).

`tag-tree` reads the GitHub git-tree JSON of scripts/release at a release's
tag and prints "<blob sha> <name>" for each TAG_FILES name there. It refuses
a truncated tree, any other name containing ".pub" in any case once
trailing dots and spaces are stripped (build.rs opens
the key files by exact name, so `Minisign-next.pub` would be read as absent
here and by a build on a case-sensitive disk, but as the key on a
case-insensitive one), and a key file that isn't a regular file (a symlink,
a directory, a submodule). `tag-blob` decodes the git-blob JSON of one of
them, checks its content against <sha>, and writes it to <out-file>, which
must not exist yet. publish-update.yml (scripts/release/publish-keys.sh)
reads the tag's key files this way: one listing, so nothing is read as
absent because an API call failed.

`key-id` prints a key's ID as minisign shows it (16 hex digits, upper case).

Nothing here reads or writes a secret key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import NoReturn

CURRENT = "minisign.pub"
STANDBY = "minisign-next.pub"
RETIRED = "minisign-retired.pub"
SIGNING = "signing.pub"
UNTRUSTED = "untrusted comment: "


class KeyFileError(ValueError):
    """A key file that isn't what it must be."""


def die(msg: str) -> NoReturn:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def parse(text: str, name: str) -> list[bytes]:
    """The keys of a minisign public key file (one or more, concatenated):
    each an `untrusted comment:` line and a base64 line decoding to "Ed",
    an 8-byte key ID and a 32-byte Ed25519 key. Split on "\\n" only; a "\\r"
    anywhere is refused, as keys.rs does."""
    if "\r" in text:
        raise KeyFileError(f"{name}: a carriage return")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise KeyFileError(f"{name}: no key")
    if len(lines) % 2:
        raise KeyFileError(f"{name}: each key needs a comment line and a key line")
    keys = []
    for comment, line in zip(lines[0::2], lines[1::2]):
        if not comment.startswith(UNTRUSTED):
            raise KeyFileError(f"{name}: expected an `untrusted comment:` line, got {comment!r}")
        try:
            raw = base64.b64decode(line, validate=True)
        except ValueError:
            raise KeyFileError(f"{name}: a key line that isn't base64") from None
        if len(raw) != 42 or raw[:2] != b"Ed" or base64.b64encode(raw).decode() != line:
            raise KeyFileError(f"{name}: not a minisign Ed25519 public key")
        keys.append(raw)
    return keys


def key_id(key: bytes) -> str:
    """The key ID as minisign prints it: the 8 ID bytes, little-endian."""
    return key[2:10][::-1].hex().upper()


def read(path: Path) -> list[bytes] | None:
    """The keys in `path`, or None when there is no such file. A symlink or
    anything but a regular file is refused."""
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise KeyFileError(f"{path.name}: not a regular file")
    if not path.exists():
        return None
    # Bytes, not read_text(): universal newlines would turn "\r\n" into "\n".
    try:
        text = read_bytes(path).decode("utf-8")
    except UnicodeDecodeError:
        raise KeyFileError(f"{path.name}: not UTF-8") from None
    return parse(text, path.name)


def read_bytes(path: Path) -> bytes:
    """The bytes of `path`; a file that can't be read is a KeyFileError, not
    a traceback."""
    try:
        return path.read_bytes()
    except OSError as e:
        raise KeyFileError(f"{path}: can't be read ({e.strerror or e})") from None


def check(
    folder: Path,
    require_standby: bool = False,
    allow_retired_signing: bool = False,
    allow_standby_signing: bool = False,
) -> Path:
    """Check the key files in `folder`; return the signing key's file."""
    current = read(folder / CURRENT)
    if current is None:
        raise KeyFileError(f"{CURRENT} is missing: generate the release key first (docs/dev/releases.md, Owner setup)")
    if len(current) != 1:
        raise KeyFileError(f"{CURRENT}: exactly one key, found {len(current)}")
    known = {current[0]: CURRENT}
    standby = read(folder / STANDBY)
    if standby is None:
        if require_standby:
            raise KeyFileError(
                f"{STANDBY} is missing: a release embeds a standby key (docs/dev/releases.md, Key rotation; Owner setup step 3.5)"
            )
    else:
        if len(standby) != 1:
            raise KeyFileError(f"{STANDBY}: exactly one key, found {len(standby)}")
        if standby[0] in known:
            raise KeyFileError(f"{STANDBY} is the same key as {CURRENT}")
        known[standby[0]] = STANDBY
    for key in read(folder / RETIRED) or []:
        if key in known:
            raise KeyFileError(f"{RETIRED} holds key {key_id(key)}, which is also in {known[key]}: a retired key is never embedded")
        known[key] = RETIRED
    ids: dict[str, bytes] = {}
    for key in known:
        if key_id(key) in ids:
            raise KeyFileError(f"two different keys share the key ID {key_id(key)}")
        ids[key_id(key)] = key
    signing = read(folder / SIGNING)
    if signing is None:
        return folder / CURRENT
    if len(signing) != 1:
        raise KeyFileError(f"{SIGNING}: exactly one key, found {len(signing)}")
    if signing[0] not in known:
        raise KeyFileError(f"{SIGNING} (key {key_id(signing[0])}) is none of {CURRENT}, {STANDBY} or {RETIRED}")
    if known[signing[0]] == RETIRED and not allow_retired_signing:
        raise KeyFileError(
            f"{SIGNING} names retired key {key_id(signing[0])}: a release is signed by a retired key only with "
            "--allow-retired-signing (docs/dev/releases.md, Key rotation)"
        )
    if known[signing[0]] == STANDBY and not allow_standby_signing:
        raise KeyFileError(
            f"{SIGNING} names the standby key {key_id(signing[0])} while {CURRENT} is still the current key: every "
            f"client that verifies such a release refuses {CURRENT} from then on. A rotation commits the standby as "
            f"{CURRENT} instead; only a deliberate test passes --allow-standby-signing (docs/dev/releases.md, Key rotation)"
        )
    return folder / SIGNING


def preflight(previous: Path, new: Path, allow_retired_signing: bool = False, allow_standby_signing: bool = False) -> str:
    """KeyFileError unless the release `new` would sign was signed by a key the
    previous release's builds already embed (the rotation order, #263).

    `previous` is scripts/release as it was at the last published release,
    `new` the folder the next release is cut from. A rotation release is
    signed by the standby (or the retired current key), and every supported
    client can verify it only if its build carried that key. The overlap
    rule (2 releases and 180 days) needs the release history and stays a
    manual check (docs/security/key-rotation-runbook.md)."""
    if previous.resolve() == new.resolve():
        raise KeyFileError(
            "the previous and the new folder are the same folder: pass the last published release's "
            "scripts/release (a checkout of its tag), never the tree being released"
        )
    names = (CURRENT, STANDBY, RETIRED, SIGNING)
    if all(
        (previous / n).exists() == (new / n).exists() and (not (new / n).exists() or read_bytes(previous / n) == read_bytes(new / n))
        for n in names
    ):
        raise KeyFileError(
            "the previous folder holds the same key files as the new one, so this isn't a rotation (or the wrong "
            "folder was passed): pass the last published release's scripts/release, never main or the tree being released"
        )
    signing = read(check(new, allow_retired_signing=allow_retired_signing, allow_standby_signing=allow_standby_signing))
    if (previous / CURRENT).exists() and not (previous / STANDBY).exists():
        raise KeyFileError(
            f"the previous release has no {STANDBY}: its builds carry no standby key, so no client can verify a "
            "rotation release. Ship a release that embeds the standby first, wait out the overlap, then rotate"
        )
    carried: dict[bytes, str] = {}
    for name in (CURRENT, STANDBY):
        for key in read(previous / name) or []:
            carried[key] = name
    if signing[0] not in carried:
        raise KeyFileError(
            f"the release would be signed by key {key_id(signing[0])}, which the previous release's builds don't "
            f"embed (they carry {', '.join(sorted(key_id(k) for k in carried)) or 'no key'}): clients would refuse it "
            "(update_key_unknown). Ship a release that embeds this key first, wait out the overlap, then rotate"
        )
    return f"the previous release's builds embed {carried[signing[0]]}'s key {key_id(signing[0])}: it can verify the release"


# The key files a release's tag must share with main.
TAG_FILES = (CURRENT, STANDBY, SIGNING, RETIRED)


def same_keys(main: Path, tag: Path) -> None:
    """KeyFileError unless `tag` holds the same TAG_FILES as `main`."""
    for name in TAG_FILES:
        a, b = main / name, tag / name
        for p in (a, b):
            if p.is_symlink() or (p.exists() and not p.is_file()):
                raise KeyFileError(f"{p}: not a regular file")
        if a.exists() != b.exists():
            where = "main" if a.exists() else "the tag"
            raise KeyFileError(f"{name} is only at {where}")
        if a.exists() and read_bytes(a) != read_bytes(b):
            raise KeyFileError(f"{name} at the tag differs from main's")


def release_key(
    folder: Path, copy: Path, allow_retired_signing: bool = False, allow_standby_signing: bool = False
) -> None:
    """KeyFileError unless `copy` is, byte for byte, the signing key file."""
    signing = check(folder, allow_retired_signing=allow_retired_signing, allow_standby_signing=allow_standby_signing)
    if copy.is_symlink() or not copy.is_file():
        raise KeyFileError(f"the release has no minisign.pub ({copy})")
    if read_bytes(copy) != read_bytes(signing):
        raise KeyFileError(f"the release's minisign.pub isn't the signing key {signing.name}")


# The tag's tree entries a key file may be: a regular file, executable or not.
REGULAR_MODES = ("100644", "100755")
BLOB_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def load_json(path: Path) -> object:
    try:
        return json.loads(read_bytes(path))
    except ValueError:
        raise KeyFileError(f"{path}: not JSON") from None


def tag_tree(tree: object) -> list[tuple[str, str]]:
    """(blob sha, name) of each TAG_FILES name in a git-tree listing of
    scripts/release at a tag; see the module docstring."""
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
        raise KeyFileError("the tag's scripts/release listing isn't a git tree")
    if tree.get("truncated") is not False:
        raise KeyFileError("the tag's scripts/release listing is truncated")
    found = []
    for entry in tree["tree"]:
        name = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(name, str):
            raise KeyFileError("the tag's scripts/release listing has an entry without a name")
        # Trailing dots and spaces too: some file systems drop them, so
        # `minisign-next.pub.` could open as minisign-next.pub there.
        if ".pub" not in name.rstrip(". ").lower():
            continue
        if name not in TAG_FILES:
            raise KeyFileError(
                f"scripts/release/{name!r} at the tag: the only key file names are {', '.join(TAG_FILES)}, "
                "exactly (the build opens them by name; another spelling would be read as absent)"
            )
        if entry.get("type") != "blob" or entry.get("mode") not in REGULAR_MODES:
            raise KeyFileError(f"scripts/release/{name} at the tag isn't a regular file (mode {entry.get('mode')})")
        sha = entry.get("sha")
        if not isinstance(sha, str) or not BLOB_SHA.fullmatch(sha):
            raise KeyFileError(f"scripts/release/{name} at the tag has no blob id")
        found.append((sha, name))
    return found


def tag_blob(blob: object, sha: str, out: Path) -> None:
    """Write the content of a git-blob JSON to `out` after checking it is
    the blob `sha`."""
    if not BLOB_SHA.fullmatch(sha):
        raise KeyFileError(f"{sha!r} isn't a blob id")
    if not isinstance(blob, dict) or blob.get("encoding") != "base64" or not isinstance(blob.get("content"), str):
        raise KeyFileError(f"blob {sha}: not a base64 git blob")
    try:
        data = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
    except ValueError:
        raise KeyFileError(f"blob {sha}: content that isn't base64") from None
    header = b"blob %d\0" % len(data)
    digest = (hashlib.sha1 if len(sha) == 40 else hashlib.sha256)(header + data).hexdigest()
    if digest != sha:
        raise KeyFileError(f"blob {sha}: its content is another blob ({digest})")
    try:
        with open(out, "xb") as f:
            f.write(data)
    except OSError as e:
        raise KeyFileError(f"{out}: can't be written ({e.strerror or e})") from None


SIGNING_FLAGS = ("--allow-retired-signing", "--allow-standby-signing")


def signing_flags(rest: list[str], also: tuple[str, ...] = ()) -> dict[str, bool] | None:
    """The flags in `rest` as keyword arguments, or None for anything else
    (an unknown or repeated flag)."""
    allowed = SIGNING_FLAGS + also
    if len(set(rest)) != len(rest) or not set(rest) <= set(allowed):
        return None
    return {f.lstrip("-").replace("-", "_"): f in rest for f in allowed}


def main(argv: list[str]) -> None:
    try:
        cmd = argv[:1]
        if cmd == ["check"] and len(argv) >= 2 and (kw := signing_flags(argv[2:], ("--require-standby",))) is not None:
            check(Path(argv[1]), **kw)
            print("release key files: ok")
        elif cmd == ["signing-key"] and len(argv) >= 2 and (kw := signing_flags(argv[2:])) is not None:
            print(check(Path(argv[1]), **kw))
        elif len(argv) == 3 and argv[0] == "same-keys":
            same_keys(Path(argv[1]), Path(argv[2]))
            print("the tag's key files are main's")
        elif cmd == ["release-key"] and len(argv) >= 3 and (kw := signing_flags(argv[3:])) is not None:
            release_key(Path(argv[1]), Path(argv[2]), **kw)
            print("the release's minisign.pub is the signing key")
        elif len(argv) == 2 and argv[0] == "tag-tree":
            for sha, name in tag_tree(load_json(Path(argv[1]))):
                print(sha, name)
        elif len(argv) == 4 and argv[0] == "tag-blob":
            tag_blob(load_json(Path(argv[1])), argv[2], Path(argv[3]))
        elif cmd == ["preflight"] and len(argv) >= 3 and (kw := signing_flags(argv[3:])) is not None:
            print(preflight(Path(argv[1]), Path(argv[2]), **kw))
        elif len(argv) == 2 and argv[0] == "key-id":
            keys = read(Path(argv[1]))
            if keys is None or len(keys) != 1:
                raise KeyFileError(f"{argv[1]}: expected one key")
            print(key_id(keys[0]))
        else:
            die(__doc__.split("\n\n")[1])
    except KeyFileError as e:
        die(str(e))


if __name__ == "__main__":
    main(sys.argv[1:])
