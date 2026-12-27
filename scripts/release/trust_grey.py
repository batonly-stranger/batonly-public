#!/usr/bin/env python3
"""Fail a release that should already refuse a Hermes others may change (#1342).

Run: python3 -I scripts/release/trust_grey.py VERSION

For one announced release, a setup that already runs is only warned when a
group with other members could change its Hermes, or when that can't be told
(the "grey" findings of crates/batonly-connector/src/runtime/program_trust.rs).
`GREY_REFUSED_FROM` there names the first release that must refuse them, and
`GREY_REFUSED` is the switch. This fails every release at or after that
version while the switch is still off, so the change can't be forgotten. It
fails, too, when either constant or VERSION can't be read: it never passes on
something it did not understand. Standard library only.

VERSION is the plan job's version: `X.Y.Z` for a tag, `X.Y.Z-dryrun.<sha>`
for a dry run (its `X.Y.Z` is compared). Exit 0 when the release may go on,
1 when it may not, 2 on a usage error.
"""

import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SOURCE = Path(__file__).resolve().parents[2] / "crates" / "batonly-connector" / "src" / "runtime" / "program_trust.rs"
# fullmatch below: `$` alone would also match before a trailing line break.
XYZ = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def constants(text):
    """(refused, from) as written in program_trust.rs, or a reason why not."""
    on = re.findall(r"^pub const GREY_REFUSED: bool = (true|false);$", text, re.M)
    since = re.findall(r'^pub const GREY_REFUSED_FROM: &str = "([^"]*)";$', text, re.M)
    if len(on) != 1:
        return None, "GREY_REFUSED is not one plain `pub const GREY_REFUSED: bool = true|false;`"
    if len(since) != 1 or not XYZ.fullmatch(since[0]):
        return None, 'GREY_REFUSED_FROM is not one plain `pub const GREY_REFUSED_FROM: &str = "X.Y.Z";`'
    return (on[0] == "true", tuple(int(p) for p in since[0].split("."))), None


def release(version):
    """The X.Y.Z of VERSION as numbers, or None."""
    m = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+)(-dryrun\.[0-9a-f]+)?", version)
    if not m or not XYZ.fullmatch(m.group(1)):
        return None
    return tuple(int(p) for p in m.group(1).split("."))


def verdict(version, text):
    """(ok, message)."""
    v = release(version)
    if v is None:
        return False, f"cannot read the release version {version!r}"
    got, why = constants(text)
    if got is None:
        return False, f"cannot read {SOURCE.name}: {why}"
    refused, since = got
    shown = ".".join(map(str, since))
    if refused:
        return True, "a Hermes that a group or an unknown account may change is refused"
    if v >= since:
        return False, (
            f"release {'.'.join(map(str, v))} is at or after {shown}, but GREY_REFUSED is still false: "
            "set it to true in program_trust.rs (and update the beta notes) before releasing"
        )
    return True, f"the Hermes trust warnings still only warn until {shown}"


def main(argv):
    if len(argv) != 2:
        print("usage: trust_grey.py VERSION", file=sys.stderr)
        return 2
    try:
        text = SOURCE.read_text(encoding="utf-8")
    except OSError as e:
        print(f"::error::cannot read {SOURCE}: {e}")
        return 1
    ok, message = verdict(argv[1], text)
    print(message if ok else f"::error::{message}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
