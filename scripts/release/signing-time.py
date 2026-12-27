#!/usr/bin/env python3
"""The signing time (SC-07) of a release's SHA256SUMS, and the publish guard
built on it.

usage: signing-time.py <public-key> <dir> <tag>
       signing-time.py guard [--rotation] <keys-dir> <new-dir> <new-tag> <feed-dir> <feed-tag>

Each <dir> holds SHA256SUMS and SHA256SUMS.minisig. The time is read from the
verified trusted comment, `batonly vX.Y.Z <commit>[ beta] timestamp:<unix
seconds>` (either channel's form), which must name the tag (`vX.Y.Z`).

The first form verifies against <public-key> and prints the unix seconds, or
`none` for a comment from before the signing time existed. Anything else (a
bad signature, a comment in no known form) stops with an error.

`guard` is what publish-update.yml runs to refuse a release signed before
the one the feed serves now (S1). <keys-dir> is scripts/release from main's
checkout (#263, docs/dev/releases.md "Key rotation"):

- the new release must verify against the signing key only (signing.pub,
  else minisign.pub; keyset.py checks the key files first);
- the release the feed serves now is verified against the read-only key list
  (minisign.pub, minisign-next.pub, minisign-retired.pub): the key whose ID
  its signature names, and then that key's signature check;
- its signing time must not be later than the new release's. With
  --rotation, and only when the feed release is signed by a key in
  minisign-retired.pub, the signing key isn't one, and the feed release's
  time is more than a day past this machine's clock (clients refuse such a
  time, so a client with a correct clock never recorded it), that one
  comparison is skipped, with a notice. A time within a day is still
  compared: clients may have recorded it, so wait until it has passed. No
  signature check is ever skipped.

It exits 0 to go on (printing what it compared, and warnings), 1 to stop.
"""

from __future__ import annotations

import base64
import importlib.util
import re
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
_here = Path(__file__).resolve().parent


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, _here / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


updater = _load("updater", "updater.py")
keyset = _load("keyset", "keyset.py")

TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
# Clients refuse a signing time more than this past their clock (SC-07,
# crates/batonly-update), so they never record one.
FUTURE_LIMIT = 86400
# The read-only key list, in the order a key ID is looked up.
KEY_LIST = (keyset.CURRENT, keyset.STANDBY, keyset.RETIRED)


def comment_time(comment: str, tag: str) -> int | None:
    """The signing time of a SHA256SUMS trusted comment for release `tag`;
    None for the form that has none. ValueError for any other comment,
    including one that names another release. The commit is 40 or 64
    lowercase hex digits, as keys.rs takes it."""
    if not TAG.fullmatch(tag):
        raise ValueError(f"{tag!r} isn't a release tag (vX.Y.Z)")
    prefix = f"batonly {re.escape(tag)} (?:[0-9a-f]{{40}}|[0-9a-f]{{64}})(?: beta)?"
    if m := re.fullmatch(prefix + r" timestamp:([1-9][0-9]*)", comment):
        return int(m.group(1))
    if re.fullmatch(prefix, comment):
        return None
    raise ValueError(f"trusted comment {comment!r} isn't a release comment for {tag}")


def release_files(rel: Path) -> None:
    for name in ("SHA256SUMS", "SHA256SUMS.minisig"):
        if not (rel / name).is_file() or (rel / name).is_symlink():
            updater.die(f"{name} is missing from {rel}")


def release_time(public: Path, rel: Path, tag: str) -> int | None:
    """The signing time of the release in `rel`, verified against `public`."""
    release_files(rel)
    comment = updater.verified_comment(public, rel / "SHA256SUMS", rel / "SHA256SUMS.minisig")
    try:
        return comment_time(comment, tag)
    except ValueError as e:
        updater.die(str(e))


def signature_key_id(minisig: Path) -> str:
    """The key ID a minisign signature names (its second line: the
    algorithm, the 8-byte key ID, the signature). Only a lookup: the
    signature is verified against the key found.

    Both minisign algorithms are accepted here, read-only: `ED` (prehashed,
    what the release workflow signs and the clients take) and legacy `Ed`.
    The guard only reads the feed release's time; verify-release.py and the
    clients decide what is installable."""
    lines = minisig.read_bytes().split(b"\n")
    try:
        raw = base64.b64decode(lines[1], validate=True)
    except (IndexError, ValueError):
        updater.die(f"{minisig.name}: not a minisign signature")
    if len(raw) != 74 or raw[:2] not in (b"Ed", b"ED"):
        updater.die(f"{minisig.name}: not a minisign signature")
    return raw[2:10][::-1].hex().upper()


def key_list(keys_dir: Path) -> dict[str, tuple[str, bytes]]:
    """Key ID -> (file, key) for every key in the read-only list."""
    found: dict[str, tuple[str, bytes]] = {}
    for name in KEY_LIST:
        for key in keyset.read(keys_dir / name) or []:
            found[keyset.key_id(key)] = (name, key)
    return found


def guard(
    keys_dir: Path, new: Path, new_tag: str, feed: Path, feed_tag: str, rotation: bool, now: int | None = None
) -> None:
    now = int(time.time()) if now is None else now
    try:
        # Which key may sign is decided by the workflow's own keyset.py call
        # (with its deliberate flags) before this runs; here a retired
        # signing key only matters for --rotation, refused below with its
        # own message.
        signing = keyset.check(keys_dir, allow_retired_signing=True, allow_standby_signing=True)
        signing_key = keyset.read(signing)[0]
        listed = key_list(keys_dir)
    except keyset.KeyFileError as e:
        updater.die(str(e))
    retired = {k for name, k in listed.values() if name == keyset.RETIRED}

    # The new release: the signing key only.
    new_t = release_time(signing, new, new_tag)

    # The release the feed serves now: the listed key its signature names.
    release_files(feed)
    kid = signature_key_id(feed / "SHA256SUMS.minisig")
    if kid not in listed:
        updater.die(
            f"{feed_tag}, the release the feed serves now, isn't signed by any key in "
            f"{', '.join(KEY_LIST)} (its signature names key {kid})"
        )
    role, key = listed[kid]
    with tempfile.TemporaryDirectory() as tmp:
        one = Path(tmp) / "feed.pub"
        one.write_text(f"untrusted comment: {role} key {kid}\n{base64.b64encode(key).decode()}\n")
        old_t = release_time(one, feed, feed_tag)
    print(f"{feed_tag}, the release the feed serves now, is signed by {role} (key {kid})")
    if new_t is None:
        updater.die(f"{new_tag} has no signing time")

    if rotation:
        if role != keyset.RETIRED:
            updater.die(
                f"rotation is only for a feed release signed by a retired key ({keyset.RETIRED}); "
                f"{feed_tag} is signed by {role}: publish without rotation"
            )
        if signing_key in retired:
            updater.die(f"the signing key ({signing.name}, key {keyset.key_id(signing_key)}) is a retired key: a rotation publish is signed by a trusted one")
        if old_t is None:
            # Nothing to skip: below, a release from before signing times is
            # a warning either way.
            print(f"notice: rotation: {feed_tag} has no signing time, so there is no comparison to skip")
        elif old_t <= now + FUTURE_LIMIT:
            # Clients may have recorded this time: they would refuse an
            # older-signed release. The comparison below stays.
            print(
                f"notice: rotation: {feed_tag}'s signing time ({old_t}) is not more than a day past this clock ({now}), "
                "so clients may have recorded it and it is still compared"
            )
        else:
            print(
                f"notice: rotation: {feed_tag} is signed by retired key {kid}; its signing time "
                f"({old_t}) is more than a day past this clock ({now}), so no client "
                f"with a correct clock recorded it, and it is not compared with {new_tag}'s ({new_t}). "
                "Every signature was checked."
            )
            return
    if old_t is None:
        print(f"warning: {feed_tag} was signed before signing times existed: nothing to compare {new_tag}'s with")
        return
    if new_t < old_t:
        updater.die(
            f"{new_tag} was signed at {new_t}, before {feed_tag}, the release the feed serves now "
            f"(signed at {old_t}). Clients that have seen {feed_tag} would refuse {new_tag}. "
            "Cut a new release instead of publishing an older-signed one"
            + (", after that time has passed." if rotation else ".")
        )
    print(f"signing time: {new_tag} {new_t}, feed's {feed_tag} {old_t}: not older")


def main(argv: list[str]) -> None:
    if argv[:1] == ["guard"]:
        rest = argv[1:]
        rotation = rest[:1] == ["--rotation"]
        if rotation:
            rest = rest[1:]
        if len(rest) != 5:
            updater.die("usage: signing-time.py guard [--rotation] <keys-dir> <new-dir> <new-tag> <feed-dir> <feed-tag>")
        keys_dir, new, new_tag, feed, feed_tag = rest
        guard(Path(keys_dir), Path(new), new_tag, Path(feed), feed_tag, rotation)
        return
    if len(argv) != 3:
        updater.die("usage: signing-time.py <public-key> <dir> <tag>")
    t = release_time(Path(argv[0]).resolve(), Path(argv[1]), argv[2])
    print("none" if t is None else t)


if __name__ == "__main__":
    main(sys.argv[1:])
