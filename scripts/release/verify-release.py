#!/usr/bin/env python3
"""Verify a release's files before they're published as an update (#19, #146).

Usage: verify-release.py <version> <dir> <public-key> <list-out>

<dir> must hold exactly the files a release run signs, and nothing else:

  SHA256SUMS, SHA256SUMS.minisig   the checksums and the release key's signature
  every file SHA256SUMS lists      archives and installers, and with a Windows
                                   desktop package (.msi) the channel file
                                   desktop-channel-windows.txt (check 6)
  latest.json                      the desktop updater's manifest
  <target>.sig                     for each update package latest.json names

(minisign.pub isn't one of them: the caller compares the release's copy with
the pinned key, removes it, and publishes the pinned key itself.)

Checks, and stops at the first failure:

1. SHA256SUMS.minisig verifies against <public-key>, and its trusted comment
   is exactly what the release workflow signs for this channel (#404), from
   BATONLY_UPDATE_CHANNEL like the manifest name (see release_signing_time):
     stable    batonly v<version> <40-hex commit> timestamp:<t>
     beta      batonly v<version> <40-hex commit> beta timestamp:<t>
   and in a dry run (<version> is X.Y.Z-dryrun.<hex>, ephemeral key):
     stable    batonly <version> <40-hex commit> timestamp:<t> (DRY RUN KEY)
     beta      batonly <version> <40-hex commit> beta timestamp:<t> (DRY RUN KEY)
   So a beta can't be published as stable, nor the reverse: stable CLIs
   refuse `beta` after the commit. <t> is the signing time (SC-07), UTC unix
   seconds, decimal with no sign or leading zero; it must not be before
   EARLIEST_SIGNING_TIME (2026-01-01) nor more than MAX_CLOCK_SKEW past this
   computer's clock (see signing_time_problem). A comment without it fails.
2. latest.json has no repeated key at any level, has exactly the fields
   updater.py writes (pub_date in its exact YYYY-MM-DDTHH:MM:SSZ form) and
   announces <version>. It lists exactly the platforms in updater.py's PLATFORMS table
   (the one source of truth), each with the package that table names for it
   (by file name suffix); platforms that share a package share one entry.
   Each package URL is under the public releases repository's download path
   for v<version>, and each package is in SHA256SUMS.
3. The files in <dir> are exactly the set above: an extra file, or a missing
   one, fails. So nothing unverified can be published.
4. Every file SHA256SUMS lists has that SHA-256.
5. Each package's signature verifies against <public-key>, with <version> in
   the trusted comment (read from minisign's verified output: see
   updater.verified_comment), and <target>.sig holds that same signature.
   The comment also names the channel: `channel:beta` on beta, no channel
   field on stable. A stable app refuses a package signed `channel:beta`, so
   this is what keeps a beta package out of a stable release, and a package
   without the field (which every stable app would install) out of a beta.
6. The binaries were compiled for this channel (it is fixed at build time,
   and decides which feed an install follows from then on):
   - every command-line archive (batonly-<version>-<platform>.tar.gz/.zip;
     there must be at least one) has a BUILDINFO.txt with exactly one
     `update_channel:` line, naming this channel (build.sh writes it);
   - the desktop app inside the macOS update package (.app.tar.gz) and the
     .deb carries the marker for this channel and not the other one's
     (`batonly-update-channel:<channel>`, apps/desktop/src-tauri/src/
     updates.rs BUILD_MARKER). The AppImage can't be opened with the
     standard library (nor the .dmg, which holds the app of the
     .app.tar.gz); build-desktop.sh checks the same marker in the compiled
     app before it bundles them, and the .deb is made from that same app;
   - the .msi can't be opened either, so the Windows desktop job says which
     channel its app was compiled for: `build-desktop.sh bundle
     windows-x86_64` checks the marker in the compiled app and writes
     desktop-channel-windows.txt, exactly the one line
     `update_channel: <channel>` and its newline. A release whose SHA256SUMS
     lists a Windows desktop package must list that file too (so the release
     key's signature covers it, and check 4 its hash), and it must name this
     channel. Without a Windows desktop package the file is refused. This
     pairing is checked right after check 1, before the manifest is read.

BATONLY_UPDATE_CHANNEL must be set, to `stable` or `beta` (updater.channel):
a release step that isn't told its channel stops.

Then it writes the verified file names, one per line, to <list-out> (outside
<dir>): the files to publish, plus the pinned public key.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import importlib.util
import io
import json
import re
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import NoReturn

# updater.py holds the platform table and reads trusted comments; loaded by
# path because python3 -I leaves the script's folder off sys.path.
sys.dont_write_bytecode = True  # no __pycache__ next to the scripts
_spec = importlib.util.spec_from_file_location("updater", Path(__file__).resolve().parent / "updater.py")
updater = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(updater)

BASE_URL = "https://github.com/rehatch-ai/batonly-releases/releases/download/v{version}/"
SUMS = "SHA256SUMS"
SUMS_SIG = "SHA256SUMS.minisig"
# latest.json, or latest-beta.json when BATONLY_UPDATE_CHANNEL=beta (#404).
# The other name is not allowed in the release.
MANIFEST = updater.manifest_name()
MANIFEST_FIELDS = {"version", "notes", "pub_date", "platforms"}
# A plain file name: no paths, no hidden files.
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
# Both manifest names: neither may be listed in SHA256SUMS, whatever the
# channel.
MANIFESTS = ("latest.json", "latest-beta.json")
COMMIT = r"[0-9a-f]{40}"
RELEASE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
DRY_RUN_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-dryrun\.[0-9a-f]+")
SUMS_LINE = re.compile(r"^([0-9a-f]{64})  ([^\n]+)$")
# The signing time field, the last of the release fields (SC-07): the same
# rule as the command-line updater (crates/batonly-update/src/keys.rs).
SIGNED_AT = r"timestamp:([1-9][0-9]*)"
# No release was signed before 2026-01-01T00:00:00Z (keys.rs,
# EARLIEST_SIGNING_TIME).
EARLIEST_SIGNING_TIME = 1_767_225_600
# How far past this computer's clock a signing time may be (lib.rs,
# MAX_CLOCK_SKEW): one day.
MAX_CLOCK_SKEW = 86_400
PUB_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


# What the desktop app carries for the release scripts to find
# (apps/desktop/src-tauri/src/updates.rs, BUILD_MARKER; build-desktop.sh looks
# for the same bytes): this prefix plus the channel it was compiled for.
CHANNEL_MARKER = "batonly-update-channel:"
# The largest BUILDINFO.txt read (build.sh writes about 600 bytes).
MAX_BUILDINFO = 64 * 1024
# The Windows desktop package's file name suffix, from updater.py's table.
WINDOWS_PACKAGE = next(suffix for keys, suffix in updater.PLATFORMS if "windows-x86_64" in keys)
# The channel the Windows desktop job compiled its app for: one line,
# `update_channel: <channel>`, written by `build-desktop.sh bundle
# windows-x86_64` after it found that channel's marker in the app. It stands
# in for the marker this script can't read out of the .msi.
WINDOWS_CHANNEL_FILE = "desktop-channel-windows.txt"


def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """json object hook: a repeated key fails, at every level. Python keeps the
    last value, and so does the app: the updater plugin parses the response
    into a serde_json::Value first, where the last of two equal keys wins
    (tauri-plugin-updater 2.14.1, src/updater.rs, check). Nothing rejects the
    file, so a repeated key would be a second value hidden behind the one a
    reader sees first: refused here, where it is cheap."""
    keys = [k for k, _ in pairs]
    if dupes := sorted({k for k in keys if keys.count(k) > 1}):
        die(f"{MANIFEST} repeats the keys {dupes}")
    return dict(pairs)


def die(msg: str) -> NoReturn:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def read_sums(path: Path) -> dict[str, str]:
    text = path.read_bytes().decode()
    if not text.endswith("\n"):
        die(f"{SUMS} doesn't end with a newline")
    sums: dict[str, str] = {}
    # "\n" only: str.splitlines() would also split on \r, \x85 and the like.
    for n, line in enumerate(text[:-1].split("\n"), 1):
        m = SUMS_LINE.match(line)
        if not m:
            die(f"{SUMS} line {n} isn't '<sha256>  <name>': {line!r}")
        digest, name = m.groups()
        if not NAME.match(name) or name.endswith((".sig", ".minisig")) or name in (SUMS, *MANIFESTS):
            die(f"{SUMS} line {n}: {name!r} isn't an archive or installer name")
        if name in sums:
            die(f"{SUMS} lists {name} twice")
        sums[name] = digest
    if not sums:
        die(f"{SUMS} is empty")
    return sums


def release_signing_time(comment: str, version: str, channel: str) -> int | None:
    """The signing time of `comment` if it is exactly the SHA256SUMS trusted
    comment the release workflow signs for `version` on `channel` (docstring,
    check 1), else None. The command-line updater reads the same comment: on
    stable it takes only the stable form (no `beta` field), so a beta's
    `beta` keeps betas off stable installs (crates/batonly-update/src/keys.rs,
    parse_release_comment). Whether the time itself is acceptable is
    signing_time_problem's check."""
    beta = " beta" if channel == "beta" else ""
    v = re.escape(version)
    if RELEASE_VERSION.fullmatch(version):
        pattern = f"batonly v{v} {COMMIT}{beta} {SIGNED_AT}"
    elif DRY_RUN_VERSION.fullmatch(version):
        pattern = f"batonly {v} {COMMIT}{beta} {SIGNED_AT} \\(DRY RUN KEY\\)"
    else:
        return None
    m = re.fullmatch(pattern, comment)
    return int(m.group(1)) if m else None


def signing_time_problem(signed_at: int, now: int) -> str | None:
    """Why a signing time (unix seconds) is refused at `now`, or None: before
    EARLIEST_SIGNING_TIME, or more than MAX_CLOCK_SKEW past `now` (SC-07).
    A client would refuse such a release, or, having taken it, every later
    one."""
    if signed_at < EARLIEST_SIGNING_TIME:
        return f"signing time {signed_at} is before 2026-01-01"
    if signed_at > now + MAX_CLOCK_SKEW:
        return f"signing time {signed_at} is more than {MAX_CLOCK_SKEW} s past this computer's clock ({now})"
    return None


def utc(unix: int) -> str:
    """A unix time as YYYY-MM-DDTHH:MM:SSZ."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(unix))


def buildinfo_channel(text: str) -> str | None:
    """The channel build.sh recorded in a BUILDINFO.txt: the value of its one
    `update_channel: <channel>` line. None when there is no such line, more
    than one, or it isn't in that exact form."""
    lines = [line for line in text.split("\n") if line.startswith("update_channel:")]
    prefix = "update_channel: "
    if len(lines) != 1 or not lines[0].startswith(prefix):
        return None
    return lines[0][len(prefix):]


def archive_buildinfo(path: Path) -> str:
    """BUILDINFO.txt from a command-line archive, as package.py packs it:
    <archive name without .tar.gz/.zip>/BUILDINFO.txt, once, a regular file.
    Read into memory; nothing is extracted to disk."""
    name = path.name
    root = name[: -len(".zip")] if name.endswith(".zip") else name[: -len(".tar.gz")]
    member = f"{root}/BUILDINFO.txt"
    try:
        if name.endswith(".zip"):
            with zipfile.ZipFile(path) as z:
                infos = [i for i in z.infolist() if i.filename == member]
                if len(infos) != 1 or infos[0].is_dir() or infos[0].file_size > MAX_BUILDINFO:
                    die(f"{name}: expected one {member}")
                data = z.read(infos[0])
        else:
            with tarfile.open(path, "r:gz") as tar:
                infos = [m for m in tar if m.name == member]
                if len(infos) != 1 or not infos[0].isreg() or infos[0].size > MAX_BUILDINFO:
                    die(f"{name}: expected one {member}")
                data = tar.extractfile(infos[0]).read()
        return data.decode()
    except (tarfile.TarError, zipfile.BadZipFile, UnicodeDecodeError, EOFError, OSError) as e:
        die(f"{name}: can't read {member}: {e}")


def marked_channels(data: bytes) -> set[str]:
    """The channels whose marker occurs in a file's bytes."""
    return {c for c in updater.CHANNELS if (CHANNEL_MARKER + c).encode() in data}


def deb_data_tar(path: Path) -> bytes:
    """The data.tar.* member of a .deb (an `ar` archive: an 8-byte magic, then
    for each member a 60-byte header and its data, padded to an even length)."""
    data = path.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        die(f"{path.name}: not a .deb (no ar header)")
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos : pos + 60]
        try:
            member = header[:16].decode("ascii").rstrip(" ").rstrip("/")
            size = int(header[48:58].decode("ascii"))
        except ValueError:
            die(f"{path.name}: a broken ar member header")
        if header[58:60] != b"`\n" or size < 0 or pos + 60 + size > len(data):
            die(f"{path.name}: a broken ar member header")
        if member.startswith("data.tar"):
            return data[pos + 60 : pos + 60 + size]
        pos += 60 + size + (size & 1)
    die(f"{path.name}: no data.tar member")


def app_channels(path: Path) -> set[str]:
    """The channels the desktop app inside an update package was compiled for
    (see CHANNEL_MARKER): every regular file in the macOS .app.tar.gz or in
    the .deb's data.tar is searched, in memory. Exactly one channel is a good
    answer; the caller compares it with the release's."""
    try:
        if path.name.endswith(".deb"):
            tar = tarfile.open(fileobj=io.BytesIO(deb_data_tar(path)), mode="r:*")
        else:
            tar = tarfile.open(path, "r:gz")
        found: set[str] = set()
        with tar:
            for m in tar:
                if m.isreg():
                    found |= marked_channels(tar.extractfile(m).read())
        return found
    except (tarfile.TarError, EOFError, OSError) as e:
        die(f"{path.name}: can't read the app inside: {e}")


# The update packages the app inside can be read from (by file name suffix).
APP_READABLE = (".app.tar.gz", ".deb")


def windows_packages(sums: dict[str, str]) -> list[str]:
    """The Windows desktop packages SHA256SUMS lists. They and
    WINDOWS_CHANNEL_FILE come together: a package without the file, or the
    file without a package, stops. (A file that is in the folder but not in
    SHA256SUMS counts as missing: nothing signed says what it holds.)"""
    packages = sorted(n for n in sums if n.lower().endswith(WINDOWS_PACKAGE))
    listed = WINDOWS_CHANNEL_FILE in sums
    if packages and not listed:
        die(
            f"{SUMS} lists the Windows desktop package {', '.join(packages)} but not {WINDOWS_CHANNEL_FILE} "
            "(the channel its build job compiled the app for: build-desktop.sh writes it, package.py lists it)"
        )
    if listed and not packages:
        die(f"{SUMS} lists {WINDOWS_CHANNEL_FILE}, but no Windows desktop package (*{WINDOWS_PACKAGE})")
    return packages


def windows_channel(data: bytes) -> str | None:
    """The channel WINDOWS_CHANNEL_FILE names: its bytes must be exactly
    `update_channel: stable` or `update_channel: beta` and one newline.
    Anything else (no newline, a carriage return, a second line, other
    spacing, another value) is None."""
    for channel in updater.CHANNELS:
        if data == f"update_channel: {channel}\n".encode():
            return channel
    return None


def read_manifest(path: Path, version: str, base: str, sums: dict[str, str]) -> dict[str, str]:
    """The update packages latest.json names, as {file name: signature}."""
    manifest = json.loads(path.read_bytes().decode(), object_pairs_hook=no_duplicate_keys)
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        die(f"{MANIFEST} must have exactly the fields {sorted(MANIFEST_FIELDS)}")
    if manifest["version"] != version:
        die(f"{MANIFEST} says version {manifest['version']!r}, expected {version}")
    if manifest["notes"] != f"Batonly {version}":
        die(f"{MANIFEST}: notes aren't what updater.py writes")
    # The form updater.py writes (RFC 3339, UTC), exactly.
    if not isinstance(manifest["pub_date"], str) or not PUB_DATE.fullmatch(manifest["pub_date"]):
        die(f"{MANIFEST}: pub_date {manifest['pub_date']!r} isn't YYYY-MM-DDTHH:MM:SSZ")
    # And a real date and time: the app's parser rejects month 13, Feb 30 or
    # second 60 (datetime does too; time.strptime would allow second 60).
    try:
        datetime.datetime.strptime(manifest["pub_date"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as e:
        die(f"{MANIFEST}: pub_date {manifest['pub_date']!r} isn't a valid date and time: {e}")
    platforms = manifest["platforms"]
    wanted = {key for keys, _ in updater.PLATFORMS for key in keys}
    if not isinstance(platforms, dict) or set(platforms) != wanted:
        got = sorted(platforms) if isinstance(platforms, dict) else platforms
        die(f"{MANIFEST} must list exactly the platforms {sorted(wanted)}, got {got}")
    targets: dict[str, str] = {}
    for keys, suffix in updater.PLATFORMS:
        entries = [platforms[k] for k in keys]
        for key, p in zip(keys, entries):
            if not isinstance(p, dict) or set(p) != {"signature", "url"}:
                die(f"{MANIFEST} {key}: must have exactly 'signature' and 'url'")
            if not all(isinstance(v, str) for v in p.values()):
                die(f"{MANIFEST} {key}: 'signature' and 'url' must be strings")
        if any(e != entries[0] for e in entries):
            die(f"{MANIFEST}: {', '.join(keys)} must share one package")
        url, sig = entries[0]["url"], entries[0]["signature"]
        name = url[len(base):]
        if not url.startswith(base) or not NAME.match(name):
            die(f"{MANIFEST} {keys[0]}: {url!r} isn't a file under {base}")
        if not name.startswith("Batonly_") or not name.endswith(suffix):
            die(f"{MANIFEST} {keys[0]}: {name} isn't a Batonly_*{suffix} package")
        if name not in sums:
            die(f"{MANIFEST} {keys[0]}: {name} isn't in {SUMS}")
        if name in targets:
            die(f"{MANIFEST}: {name} serves two platform groups")
        targets[name] = sig
    return targets


def main() -> None:
    if len(sys.argv) != 5:
        die("usage: verify-release.py <version> <dir> <public-key> <list-out>")
    version, rel, public, list_out = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]).resolve(), Path(sys.argv[4])
    base = BASE_URL.format(version=version)

    # 1. The checksums are the release key's.
    for name in (SUMS, SUMS_SIG, MANIFEST):
        if not (rel / name).is_file() or (rel / name).is_symlink():
            die(f"{name} is missing from {rel}")
    comment = updater.verified_comment(public, rel / SUMS, rel / SUMS_SIG)
    channel = updater.channel()
    signed_at = release_signing_time(comment, version, channel)
    if signed_at is None:
        die(
            f"{SUMS_SIG}: trusted comment {comment!r} isn't the {channel} form for {version} "
            f"(`batonly v<version> <commit> timestamp:<unix seconds>`, with ` beta` before the "
            f"timestamp on the beta channel)"
        )
    if problem := signing_time_problem(signed_at, int(time.time())):
        die(f"{SUMS_SIG}: {problem}")
    print(f"{SUMS_SIG}: OK ({channel}, signed {utc(signed_at)}: {comment})")
    sums = read_sums(rel / SUMS)
    # A Windows desktop package and its job's channel file come together
    # (its channel is compared in check 6, after its hash in check 4).
    windows = windows_packages(sums)

    # 2. The manifest: exactly updater.py's platforms and packages.
    targets = read_manifest(rel / MANIFEST, version, base, sums)

    # 3. Exactly the expected files: nothing extra, nothing missing.
    expected = {SUMS, SUMS_SIG, MANIFEST, *sums, *(t + ".sig" for t in targets)}
    present = set()
    for p in rel.iterdir():
        if p.is_symlink() or not p.is_file():
            die(f"{p.name} in {rel} isn't a regular file")
        present.add(p.name)
    if extra := sorted(present - expected):
        die(f"files in no signed list (not in {SUMS}, not an update signature): {extra}")
    if missing := sorted(expected - present):
        die(f"files missing: {missing}")

    # 4. Every listed file has its signed hash.
    for name, digest in sorted(sums.items()):
        h = hashlib.sha256()
        with (rel / name).open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != digest:
            die(f"{name}: SHA-256 doesn't match {SUMS}")
        print(f"{name}: OK")

    # 5. Each update package is signed for this version, and its .sig matches.
    with tempfile.TemporaryDirectory() as tmp:
        for name, sig in sorted(targets.items()):
            try:
                text = base64.b64decode(sig, validate=True).decode()
            except ValueError:
                die(f"{MANIFEST}: {name}'s signature isn't base64 of a minisign signature")
            minisig = Path(tmp) / (name + ".minisig")
            minisig.write_bytes(text.encode())
            comment = updater.verified_comment(public, rel / name, minisig)
            signed = updater.comment_version(comment)
            if signed != version:
                die(f"{name}: signed for version {signed!r}, not {version}")
            if not updater.comment_channel_ok(comment, channel):
                die(
                    f"{name}: the signature's trusted comment {comment!r} isn't a {channel} package's "
                    "(`channel:beta` on beta, no channel field on stable)"
                )
            # SC-07: the desktop app records a package's signing time in the
            # same record as `batonly update` records SHA256SUMS's, so they
            # must be one time: exactly one `timestamp:` field, the release's.
            stamps = updater.comment_fields(comment, "timestamp")
            if stamps != [str(signed_at)]:
                die(
                    f"{name}: the signature's timestamp {stamps!r} isn't the release's signing time "
                    f"{signed_at} (the time {SUMS_SIG} is signed with)"
                )
            if (rel / (name + ".sig")).read_bytes().decode() != sig:
                die(f"{name}.sig differs from the signature in {MANIFEST}")
            print(f"{name}: update signature OK (version {version}, {channel})")

    # 6. The binaries were compiled for this channel.
    archives = sorted(n for n in sums if n.startswith(f"batonly-{version}-") and n.endswith((".tar.gz", ".zip")))
    if not archives:
        die(f"{SUMS} lists no command-line archive (batonly-{version}-<platform>.tar.gz or .zip)")
    for name in archives:
        built = buildinfo_channel(archive_buildinfo(rel / name))
        if built != channel:
            die(f"{name}: BUILDINFO.txt says update_channel {built!r}, but this is a {channel} release")
        print(f"{name}: built for {channel}")
    for name in sorted(targets):
        if not name.endswith(APP_READABLE):
            continue
        built = app_channels(rel / name)
        if built != {channel}:
            die(
                f"{name}: the app inside was compiled for {sorted(built) or 'no known channel'}, "
                f"but this is a {channel} release"
            )
        print(f"{name}: app compiled for {channel}")
    if windows:
        # No valid file is longer than 23 bytes; a longer one can't match.
        with (rel / WINDOWS_CHANNEL_FILE).open("rb") as f:
            data = f.read(64)
        built = windows_channel(data)
        if built is None:
            die(
                f"{WINDOWS_CHANNEL_FILE}: must be exactly one line, `update_channel: stable` or "
                f"`update_channel: beta`, and its newline; it starts {data!r}"
            )
        if built != channel:
            die(
                f"{WINDOWS_CHANNEL_FILE}: the Windows desktop app ({', '.join(windows)}) was compiled for {built}, "
                f"but this is a {channel} release"
            )
        print(f"{WINDOWS_CHANNEL_FILE}: Windows desktop app ({', '.join(windows)}) compiled for {channel}")

    list_out.write_text("".join(f"{n}\n" for n in sorted(expected)))
    print(f"{len(expected)} files verified; list in {list_out}")


if __name__ == "__main__":
    main()
