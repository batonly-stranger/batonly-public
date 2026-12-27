#!/usr/bin/env python3
"""Package release binaries into deterministic archives and write SHA256SUMS (#19).

Usage: package.py <version> <source_date_epoch> <in-dir> <out-dir> [installers-dir]

<in-dir> has one folder per platform (for example macos-universal, linux-x86_64,
windows-x86_64), each holding the binaries and BUILDINFO.txt from build.sh.
Each folder becomes batonly-<version>-<platform>.tar.gz (.zip for Windows), with
sorted entries, fixed timestamps (SOURCE_DATE_EPOCH), numeric owner 0 and fixed
modes, so packaging the same inputs twice gives byte-identical archives.
Files in [installers-dir] (the desktop app's .dmg, .msi, .AppImage, .deb) are
copied to <out-dir> as they are; they're already packaged, and are not
byte-reproducible.
[installers-dir] also holds desktop-channel-windows.txt, the one line
`update_channel: <channel>` that `build-desktop.sh bundle windows-x86_64`
writes next to the .msi (#404): the channel the Windows app was compiled for,
which nothing can read out of the .msi later. It is copied and listed like an
installer, so the release key's signature covers it. This script takes it
when it is there and doesn't judge it: verify-release.py requires it with a
.msi, refuses it without one, and compares it with the release's channel.
SHA256SUMS lists every archive, every installer and that file; the release
key signs SHA256SUMS (minisign).
"""

from __future__ import annotations

import gzip
import hashlib
import io
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path


def mode_for(path: Path) -> int:
    return 0o755 if path.name != "BUILDINFO.txt" else 0o644


def make_tar_gz(src: Path, root: str, dest: Path, mtime: int) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        dir_info = tarfile.TarInfo(root)
        dir_info.type, dir_info.mode, dir_info.mtime = tarfile.DIRTYPE, 0o755, mtime
        tar.addfile(dir_info)
        for f in sorted(p for p in src.iterdir() if p.is_file()):
            info = tarfile.TarInfo(f"{root}/{f.name}")
            info.size, info.mode, info.mtime = f.stat().st_size, mode_for(f), mtime
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with f.open("rb") as fh:
                tar.addfile(info, fh)
    with dest.open("wb") as out, gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=mtime, compresslevel=9) as gz:
        gz.write(buf.getvalue())


def make_zip(src: Path, root: str, dest: Path, mtime: int) -> None:
    # Zip timestamps are local DOS times with a 1980 floor; use the UTC calendar time.
    import time

    t = time.gmtime(max(mtime, 315532800))[:6]
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for f in sorted(p for p in src.iterdir() if p.is_file()):
            info = zipfile.ZipInfo(f"{root}/{f.name}", date_time=t)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100000 | mode_for(f)) << 16
            info.create_system = 3  # Unix, so the mode bits are honoured by unzip
            z.writestr(info, f.read_bytes())


def main() -> int:
    if len(sys.argv) not in (5, 6):
        print(__doc__, file=sys.stderr)
        return 2
    version, epoch, src, out = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
    out.mkdir(parents=True, exist_ok=True)
    platforms = sorted(p for p in src.iterdir() if p.is_dir())
    if not platforms:
        print(f"no platform folders in {src}", file=sys.stderr)
        return 1

    archives = []
    for plat in platforms:
        root = f"batonly-{version}-{plat.name}"
        if plat.name.startswith("windows"):
            dest = out / f"{root}.zip"
            make_zip(plat, root, dest, epoch)
        else:
            dest = out / f"{root}.tar.gz"
            make_tar_gz(plat, root, dest, epoch)
        archives.append(dest)
        print(f"packaged {dest.name}")

    if len(sys.argv) == 6:
        installers = sorted(p for p in Path(sys.argv[5]).iterdir() if p.is_file() and not p.is_symlink())
        if not installers:
            print(f"no installers in {sys.argv[5]}", file=sys.stderr)
            return 1
        for inst in installers:
            dest = out / inst.name
            if dest.exists():
                print(f"{inst.name} clashes with another release file", file=sys.stderr)
                return 1
            shutil.copyfile(inst, dest)
            archives.append(dest)
            print(f"added {dest.name}")

    lines = [f"{hashlib.sha256(a.read_bytes()).hexdigest()}  {a.name}\n" for a in sorted(archives)]
    (out / "SHA256SUMS").write_text("".join(lines))
    print((out / "SHA256SUMS").read_text(), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
