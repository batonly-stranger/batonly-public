#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Test the uv seed of install-hermes.sh without any network: a copy of the
# scripts with a local bare repo as "upstream" and its commit as
# HERMES_PINNED, a fake seed folder with the seed tar versions.env names
# (HERMES_SEED_TAR; BATONLY_CONTRACT_TEST=1 +
# BATONLY_CONTRACT_UV_SEED), and a `uv` stub that logs what it saw.
#   scripts/contract/test-hermes-seed.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"
trap 'chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/home" "$T/work" "$T/scripts"
export HOME="$T/home"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

up="$T/up.git"; src="$T/src"
git init -q --bare -b main "$up"; git init -q -b main "$src"
echo one >"$src/f"; git -C "$src" add f; git -C "$src" commit -q -m one
git -C "$src" push -q "$up" main
sha="$(git -C "$src" rev-parse HEAD)"

cp "$here"/*.sh "$here/versions.env" "$T/scripts/"
# versions.env of the copy: HERMES_PINNED is the local commit; the seed's
# hashes are set per case (setpin).
pyfile="cpython-test-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
pycontent="fake python archive"
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
printf '%s\n' "$pycontent" >"$T/py.txt"; pysha="$(sha256 "$T/py.txt")"
# The seed's file name, as the real versions.env names it.
seedtar="$(sed -n 's/^HERMES_SEED_TAR=//p' "$here/versions.env")"
[ -n "$seedtar" ] || { echo "versions.env names no HERMES_SEED_TAR" >&2; exit 1; }
setpin() { # setpin <tar hash> [python hash]
  { grep -v '^HERMES_PINNED=\|^HERMES_SEED_' "$here/versions.env"
    echo "HERMES_PINNED=$sha"; echo "HERMES_SEED_TAR=$seedtar"; echo "HERMES_SEED_TAR_SHA256=$1"
    echo "HERMES_SEED_PYTHON_FILE=$pyfile"; echo "HERMES_SEED_PYTHON_SHA256=${2:-$pysha}"; } >"$T/scripts/versions.env"
}
# mktar <out.tar> [bad]: uv-cache/ and python-cache/, plus a bad entry of a kind.
mktar() {
  rm -rf "$T/tarsrc"; mkdir -p "$T/tarsrc/uv-cache/wheels" "$T/tarsrc/python-cache"
  echo wheel >"$T/tarsrc/uv-cache/wheels/a.whl"; cp "$T/py.txt" "$T/tarsrc/python-cache/$pyfile"
  python3 -I - "$T/tarsrc" "$1" "${2:-}" <<'PY'
import sys, tarfile, io
src, out, bad = sys.argv[1:4]
with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as t:
    t.add(src + "/uv-cache", arcname="uv-cache")
    t.add(src + "/python-cache", arcname="python-cache")
    def add(name, typ=tarfile.REGTYPE, link=""):
        i = tarfile.TarInfo(name); i.type = typ; i.linkname = link
        d = b"x\n" if typ == tarfile.REGTYPE else b""
        i.size = len(d); t.addfile(i, io.BytesIO(d))
    if bad == "dotdot": add("uv-cache/../escaped")
    elif bad == "absolute": add("/tmp/batonly-seed-escaped")
    elif bad == "outside": add("elsewhere/file")
    elif bad == "symlink": add("uv-cache/link", tarfile.SYMTYPE, "/etc")
    elif bad == "hardlink": add("uv-cache/hl", tarfile.LNKTYPE, "uv-cache/wheels/a.whl")
PY
}
mkseed() { # mkseed <dir> [bad]: read-only like the real seed
  rm -rf "$1"; mkdir -p "$1"; mktar "$1/$seedtar" "${2:-}"; chmod a-w "$1/$seedtar" "$1"
}

# uv: logs each call with the cache variables; `sync` fails when
# UV_OFFLINE=1 and $OFFLINE_FAILS is set, and makes the launcher otherwise.
cat >"$T/bin/uv" <<'UV'
#!/bin/sh
echo "uv $* | CACHE=$UV_CACHE_DIR PYCACHE=${UV_PYTHON_CACHE_DIR:-} OFFLINE=${UV_OFFLINE:-}" >>"$UVLOG"
[ "$1" = sync ] || exit 0
if [ "${UV_OFFLINE:-}" = 1 ] && [ -n "${OFFLINE_FAILS:-}" ]; then echo "offline: no wheel" >&2; exit 1; fi
mkdir -p "$UV_PROJECT_ENVIRONMENT/bin" && : >"$UV_PROJECT_ENVIRONMENT/bin/hermes"
UV
chmod +x "$T/bin/uv"
export PATH="$T/bin:$PATH"
export BATONLY_CONTRACT_TEST=1 BATONLY_CONTRACT_HERMES_REPO="file://$up" BATONLY_CONTRACT_NO_MIRROR=1 BATONLY_CONTRACT_BACKOFF=0

fail=0; n=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fail=1; }
# run <seed> [ref]: new prefix, $log, $UVLOG.
run() {
  n=$((n + 1)); prefix="$T/work/p$n"; log="$T/run$n.log"; export UVLOG="$T/uv$n.log"; : >"$UVLOG"
  BATONLY_CONTRACT_UV_SEED="$1" "$T/scripts/install-hermes.sh" "${2:-pinned}" "$prefix" >"$log" 2>&1
}
has() { grep -q -- "$1" "$log"; }
uvhas() { grep -q -- "$1" "$UVLOG"; }
installed() { [ "$(cat "$prefix/VERSION" 2>/dev/null)" = "$sha" ] && [ -L "$prefix/bin/hermes" ]; }
# The success line is exactly "uv seed: extracted" (checked in 1); a skip never prints it.
# Nothing of the seed is left or used: as today.
unseeded() { ! has "uv seed: extracted" && [ ! -e "$prefix/python-cache" ] && [ ! -e "$prefix/uv-cache" ] \
  && [ ! -e "$prefix/.seed.tar" ] && ! uvhas "python install" && ! uvhas "PYCACHE=/" \
  && [ "$(grep -c '^uv sync' "$UVLOG")" = 1 ] && ! uvhas "OFFLINE=1"; }

# 1. A matching seed: extracted into the prefix, caches pointed at it, python install, offline sync.
mkseed "$T/seed1"; setpin "$(sha256 "$T/seed1/$seedtar")"
sum_before="$(cksum <"$T/seed1/$seedtar")"
if run "$T/seed1" && installed && grep -qx "uv seed: extracted" "$log" \
   && [ -f "$prefix/uv-cache/wheels/a.whl" ] && [ -f "$prefix/python-cache/$pyfile" ] \
   && [ -w "$prefix/uv-cache/wheels/a.whl" ] && [ ! -e "$prefix/.seed.tar" ] \
   && uvhas "python install 3.14" && rp="$(cd "$prefix" && pwd -P)" \
   && uvhas "CACHE=$rp/uv-cache PYCACHE=$rp/python-cache" \
   && grep "^uv sync" "$UVLOG" | head -1 | grep -q "OFFLINE=1" \
   && [ "$(grep -c '^uv sync' "$UVLOG")" = 1 ]; then ok "matching seed extracted and used offline"; else bad "matching seed"; cat "$log" "$UVLOG"; fi
if [ "$(cksum <"$T/seed1/$seedtar")" = "$sum_before" ] && [ ! -w "$T/seed1" ] && [ "$(ls "$T/seed1")" = "$seedtar" ]; then ok "seed folder untouched"; else bad "seed folder changed"; fi

# 2. Offline sync fails: the same sync again without UV_OFFLINE.
if OFFLINE_FAILS=1 run "$T/seed1" && installed && has "offline sync failed" \
   && [ "$(grep -c '^uv sync' "$UVLOG")" = 2 ] && grep '^uv sync' "$UVLOG" | tail -1 | grep -q "OFFLINE=$"; then ok "offline failure falls back to PyPI"; else bad "offline fallback"; cat "$log" "$UVLOG"; fi

# 2b. The tar has the pinned hash but its Python archive is not the pinned one: skipped.
setpin "$(sha256 "$T/seed1/$seedtar")" 0000000000000000000000000000000000000000000000000000000000000000
if run "$T/seed1" && installed && has "extraction failed" && unseeded; then ok "wrong Python archive skips the seed"; else bad "wrong python archive"; cat "$log" "$UVLOG"; fi
setpin "$(sha256 "$T/seed1/$seedtar")"

# 3. Hash mismatch (the tar differs from the pin): skipped, nothing extracted.
mkseed "$T/seed2"; chmod u+w "$T/seed2" "$T/seed2/$seedtar"; echo tampered >>"$T/seed2/$seedtar"
if run "$T/seed2" && installed && has "SHA-256 is not the pinned one" && unseeded; then ok "hash mismatch skips the seed"; else bad "mismatch"; cat "$log" "$UVLOG"; fi

# 4. Missing tar (no folder; a folder without the named tar; a folder with
#    only the earlier seed.tar, even one whose hash is pinned).
if run "$T/none" && installed && unseeded && ! has "uv seed"; then ok "missing seed folder: as today"; else bad "missing seed"; cat "$log"; fi
mkdir -p "$T/seed3"
if run "$T/seed3" && installed && unseeded && ! has "uv seed"; then ok "missing $seedtar: as today"; else bad "missing tar"; cat "$log"; fi
mkdir -p "$T/seed4"; mktar "$T/seed4/seed.tar"; setpin "$(sha256 "$T/seed4/seed.tar")"
if [ "$seedtar" != seed.tar ] && run "$T/seed4" && installed && unseeded && ! has "uv seed"; then ok "only the earlier seed.tar: not used"; else bad "earlier seed.tar"; cat "$log"; fi
setpin "$(sha256 "$T/seed1/$seedtar")"

# 5. A tar with a bad entry whose hash matches the pin: still skipped, nothing escapes.
want_msg() { # the message each bad tar must produce: the entry's path and type
  case "$1" in
    dotdot) echo "bad entry name 'uv-cache/../escaped' (file)" ;;
    absolute) echo "bad entry name '/tmp/batonly-seed-escaped' (file)" ;;
    outside) echo "entry 'elsewhere/file' (file) is outside" ;;
    symlink) echo "entry 'uv-cache/link' is a symlink, not a plain file or folder" ;;
    hardlink) echo "entry 'uv-cache/hl' is a hardlink, not a plain file or folder" ;;
  esac
}
for kind in dotdot absolute outside symlink hardlink; do
  mkseed "$T/seed-$kind" "$kind"; setpin "$(sha256 "$T/seed-$kind/$seedtar")"
  rm -f /tmp/batonly-seed-escaped
  if run "$T/seed-$kind" && installed && has "uv seed: skipped ($(want_msg "$kind")" && ! has "extracted" && unseeded \
     && [ ! -e "$prefix/escaped" ] && [ ! -e "$T/work/escaped" ] && [ ! -e /tmp/batonly-seed-escaped ]; then ok "bad entry ($kind) skips the seed"; else bad "bad entry $kind"; cat "$log"; fi
done

# 6. The pin not set (a placeholder): skipped.
setpin PLACEHOLDER_NOT_A_HASH
if run "$T/seed1" && installed && has "is not set" && unseeded; then ok "unset pin skips the seed"; else bad "unset pin"; cat "$log"; fi

# 7. Not the pinned ref: the seed is not used.
setpin "$(sha256 "$T/seed1/$seedtar")"
if run "$T/seed1" main && installed && unseeded; then ok "non-pinned ref ignores the seed"; else bad "non-pinned"; cat "$log"; fi

# 8. The seed folder is not overridable without the test flag.
if (unset BATONLY_CONTRACT_TEST; export BATONLY_CONTRACT_UV_SEED="$T/seed1"; n=$((n + 1)); prefix="$T/work/p$n"; export UVLOG="$T/uv$n.log"; : >"$UVLOG"
    "$T/scripts/install-hermes.sh" "$sha" "$prefix" >"$T/run$n.log" 2>&1; ! grep -q "uv seed" "$T/run$n.log" && ! grep -q "PYCACHE=/" "$UVLOG"); then ok "override ignored without the test flag"; else bad "override honoured"; fi

[ "$fail" = 0 ] && echo "hermes seed: all ok"
exit "$fail"
