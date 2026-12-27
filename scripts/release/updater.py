#!/usr/bin/env python3
"""Sign the desktop app's update files and write latest.json (#19), or
latest-beta.json when BATONLY_UPDATE_CHANNEL=beta (#404).

Usage: updater.py <version> <out-dir> <secret-key> <public-key> <base-url> [file-version]

[file-version] is the version in the installers' file names when it differs
from <version> (the release dry run: version 0.1.0-dryrun.<sha>, files
Batonly_0.1.0_*).

The desktop app's updater (tauri-plugin-updater) installs an update only if
its minisign signature verifies against the release public key built into
the running app, and (requireSignedVersion) only if the signature's trusted
comment names the version latest.json announces. So each update file gets:

  <file>.sig   base64 of the minisign signature file, trusted comment
               "timestamp:<unix>\\tfile:<name>\\tversion:<version>", plus
               "\\tchannel:beta" on the beta channel

The channel field is what keeps a stable app off a beta: the app refuses a
package whose signature says `channel:beta` (apps/desktop/src-tauri/src/
updates.rs), whatever manifest it was served in. The updater plugin reads only
`version:` and ignores the extra field.

BATONLY_UPDATE_CHANNEL must be set, to `stable` or `beta`: see channel().

and latest.json lists, per platform, the download URL (<base-url>/<name>) and
that signature. Each signature is checked against <public-key> before this
exits. Update files, by platform:

  darwin-aarch64, darwin-x86_64   Batonly_<v>_universal.app.tar.gz
  linux-x86_64                    Batonly_<v>_amd64.AppImage
  linux-x86_64-deb                Batonly_<v>_amd64.deb (installed from the .deb)
  windows-x86_64                  Batonly_<v>_x64_en-US.msi
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import NoReturn

CHANNELS = ("stable", "beta")


def channel() -> str:
    """The release's update channel, from BATONLY_UPDATE_CHANNEL (the same
    variable the builds read, #404). It must be set, to `stable` or `beta`.

    A developer's build takes an unset variable as stable (build.rs); the
    release scripts don't. A release step that lost the variable would
    otherwise sign and verify a beta as a stable release, so every release
    job names its channel, and one that doesn't stops here."""
    value = os.environ.get("BATONLY_UPDATE_CHANNEL", "")
    if value in CHANNELS:
        return value
    die(
        f"BATONLY_UPDATE_CHANNEL must be set to `stable` or `beta` for a release step, not {value!r} "
        "(unset means stable only in a developer's build)"
    )


def signing_time() -> int:
    """The `timestamp:` of every package signature (and latest.json's
    pub_date): the release run's signing time, SIGNING_TIME, which must be
    set (release.yml sets it from the plan job: the time SHA256SUMS is
    signed with). Unix seconds, decimal digits only, no leading zero.
    Missing or malformed, this stops: there is no fallback.

    The desktop app refuses a package signed before the newest signing time
    it has seen on its channel, and keeps that time in the same record
    (`update-seen.json`) as `batonly update`, which records SHA256SUMS's
    time (SC-07). So a release's packages must carry SHA256SUMS's time,
    not the commit's or this run's clock: an app would otherwise refuse the
    release the command line had just recorded. verify-release.py checks
    each package's time against SHA256SUMS's."""
    value = os.environ.get("SIGNING_TIME", "")
    if not value:
        die("SIGNING_TIME must be set to the release's signing time (the time SHA256SUMS is signed with)")
    if not value.isascii() or not value.isdigit() or value.startswith("0"):
        die(f"SIGNING_TIME must be unix seconds, not {value!r}")
    return int(value)


def manifest_name() -> str:
    """latest.json for stable, latest-beta.json for beta."""
    return "latest-beta.json" if channel() == "beta" else "latest.json"


PLATFORMS = [
    # (latest.json platform keys, file name suffix)
    (("darwin-aarch64", "darwin-x86_64"), "_universal.app.tar.gz"),
    (("linux-x86_64",), "_amd64.AppImage"),
    # The plugin looks for <os>-<arch>-<bundle type> first: a .deb install
    # must get the .deb, not the AppImage.
    (("linux-x86_64-deb",), "_amd64.deb"),
    (("windows-x86_64",), ".msi"),
]


def die(msg: str) -> NoReturn:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def find(out: Path, version: str, suffix: str) -> Path:
    found = sorted(
        p
        for p in out.iterdir()
        if p.is_file()
        and not p.is_symlink()
        and p.name.startswith(f"Batonly_{version}_")
        and p.name.endswith(suffix)
    )
    if len(found) != 1:
        die(f"expected one Batonly_{version}_*{suffix} in {out}, found {[p.name for p in found]}")
    return found[0]


def verified_comment(public: str | Path, path: Path, minisig: Path) -> str:
    """The trusted comment of a signature that verifies against <public>.

    Taken from minisign's own verified output (-Q prints only the trusted
    comment), and required to be the signature file's third line, split on
    "\\n" only: str.splitlines() also splits on \\r, \\x85, U+2028 and the
    like, which would let the unsigned untrusted comment pose as a trusted
    one."""
    result = subprocess.run(
        ["minisign", "-V", "-Q", "-p", str(public), "-m", str(path), "-x", str(minisig)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        die(f"{path.name}: signature doesn't verify against {public}: {(result.stdout + result.stderr).strip()}")
    comment = result.stdout.removesuffix("\n")
    lines = minisig.read_bytes().decode().split("\n")
    if lines[-1] == "":
        lines.pop()
    prefix = "trusted comment: "
    if len(lines) != 4 or not lines[2].startswith(prefix) or lines[2][len(prefix):] != comment:
        die(f"{minisig.name}: not a minisign signature with its trusted comment on line 3")
    return comment


def comment_fields(comment: str, key: str) -> list[str]:
    """Every value of `key` in a trusted comment (tab-separated key:value fields)."""
    return [v for k, sep, v in (f.partition(":") for f in comment.split("\t")) if k == key and sep]


def comment_version(comment: str) -> str | None:
    """The version field of a trusted comment, if there is exactly one."""
    versions = comment_fields(comment, "version")
    return versions[0] if len(versions) == 1 else None


def comment_channel_ok(comment: str, channel: str) -> bool:
    """Whether a package's trusted comment is right for `channel`: exactly one
    channel field, `channel:beta`, on beta; no channel field at all on stable
    (a stable app refuses any)."""
    return comment_fields(comment, "channel") == (["beta"] if channel == "beta" else [])


def package_comment(name: str, version: str, stamp: int, channel: str) -> str:
    """The trusted comment a package is signed with. `version:` is the field
    the updater plugin requires (requireSignedVersion); `channel:beta`, on
    beta only, is the one the app checks itself. The plugin splits on tabs
    and takes the first `version:` field, so the extra field doesn't disturb
    it (tauri-plugin-updater 2.14.1, src/updater.rs, signed_version)."""
    comment = f"timestamp:{stamp}\tfile:{name}\tversion:{version}"
    return comment + "\tchannel:beta" if channel == "beta" else comment


def sign(path: Path, version: str, secret: str, public: str, stamp: int, channel: str) -> str:
    minisig = path.with_name(path.name + ".minisig")
    comment = package_comment(path.name, version, stamp, channel)
    subprocess.run(
        ["minisign", "-S", "-s", secret, "-m", str(path), "-x", str(minisig), "-t", comment],
        stdin=subprocess.DEVNULL,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    # Must verify against the key the app pins, with the version and the
    # channel in it.
    signed = verified_comment(public, path, minisig)
    text = minisig.read_bytes().decode()
    minisig.unlink()
    if comment_version(signed) != version:
        die(f"{path.name}: the trusted comment doesn't carry version {version}")
    if not comment_channel_ok(signed, channel):
        die(f"{path.name}: the trusted comment isn't a {channel} package's")
    sig = base64.b64encode(text.encode()).decode()
    path.with_name(path.name + ".sig").write_text(sig)
    return sig


def main() -> None:
    if len(sys.argv) not in (6, 7):
        die(__doc__.strip().splitlines()[2])
    version, out, secret, public, base = sys.argv[1:6]
    file_version = sys.argv[6] if len(sys.argv) == 7 else version
    out = Path(out)
    chan = channel()
    stamp = signing_time()
    if not base.startswith("https://") or base.endswith("/"):
        die("base-url must be https:// and have no trailing slash")
    platforms = {}
    for keys, suffix in PLATFORMS:
        path = find(out, file_version, suffix)
        entry = {"signature": sign(path, version, secret, public, stamp, chan), "url": f"{base}/{path.name}"}
        for key in keys:
            platforms[key] = entry
        print(f"signed {path.name} for {', '.join(keys)} ({chan})")
    manifest = {
        "version": version,
        "notes": f"Batonly {version}",
        "pub_date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp)),
        "platforms": platforms,
    }
    name = manifest_name()
    (out / name).write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {out / name}")


if __name__ == "__main__":
    main()
