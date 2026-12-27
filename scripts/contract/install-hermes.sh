#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Install Hermes Agent into a prefix for the runtime contract tests (#45).
#
#   scripts/contract/install-hermes.sh <pinned|latest|REF> <PREFIX>
#
# `pinned` is HERMES_PINNED in versions.env; `latest` is the tip of Hermes's
# default branch (the A2A gateway the adapter uses is newer than Hermes's
# last tagged release); anything else is a git ref. Clones into PREFIX/src,
# builds the locked environment with uv in PREFIX/venv, with the `mcp` extra
# the lookup tool needs (C62) (uv's cache and any
# Python it downloads stay under PREFIX), links PREFIX/bin/hermes, and writes
# the resolved commit to PREFIX/VERSION. The clone comes from a persistent
# local mirror outside PREFIX and retries a stalled fetch: see hermes-source.sh.
# For `pinned` on Linux x86_64, the tar $HERMES_SEED_TAR in the seed folder under /opt (wheels and
# Python) is copied into PREFIX and extracted there only when its SHA-256, checked
# on the copy, is the pinned one (versions.env), else skipped (not tested on
# Windows: the seed is never used there); see
# docs/dev/ci-runners.md. Nothing is installed globally and
# ~/.hermes is never written.
#
# Windows (Git Bash, MSYS2 or Cygwin): the same, with uv given Windows paths
# (cygpath -m), a uv-managed Python only, a clone without line-ending
# conversion and with long paths, and PREFIX/bin/hermes.exe a copy of the
# venv's launcher (Windows has no symlink without privileges). A PREFIX
# under %LOCALAPPDATA%\hermes (Hermes's own home there) or the Windows
# directory, or with a space or `;` in it, is refused. The copy is started
# once to see that it runs, in a throwaway home inside PREFIX with none of
# the caller's environment (Hermes writes to its home on every start, and
# without HERMES_HOME that is the account's own %LOCALAPPDATA%\hermes); the
# script fails if the account's own Hermes folders changed. That check
# fails closed: an entry in those folders that cannot be read, or that
# vanishes while they are listed (GNU find then exits non-zero), fails the
# install, as does any change between the two listings. So it will not
# install on a machine where a personal Hermes runs live in the same
# account (its logs and state change under the listing); run it from
# another account, or with that Hermes stopped.
#
# For a Hermes that Batonly will share, choose a PREFIX that only you can
# change, inside your own user folder (for example ~/hermes-pinned, or
# C:/Users/<you>/hermes-pinned). Never a shared folder such as /opt, and never
# a new folder made directly in C:\: by default every signed-in account can
# change what is in it (Authenticated Users Modify on new folders and files),
# and a coming Batonly refuses a Hermes that other accounts can change
# (#1342). That includes a CI runner's own folder when it sits directly in
# C:\: the Windows contract job (runtime-contract.yml, "Private install
# folder") installs into a closed folder it makes in ProgramData instead.
# Then run
#   BATONLY_CONTRACT_HERMES=PREFIX cargo test -p batonly-connector --test contract_hermes
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=versions.env
source "$HERE/versions.env"
# shellcheck source=hermes-source.sh
source "$HERE/hermes-source.sh"
want="${1:?usage: $0 <pinned|latest|REF> <PREFIX>}"
prefix="${2:?usage: $0 <pinned|latest|REF> <PREFIX>}"
windows=0
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) windows=1 ;;
esac
mkdir -p "$prefix"
prefix="$(cd "$prefix" && pwd -P)"
case "$prefix" in
  "$HOME"|"$HOME/.hermes"|"$HOME/.hermes/"*|/usr|/usr/*|/opt/homebrew|/opt/homebrew/*)
    echo "refusing to install into $prefix" >&2; exit 2 ;;
esac
command -v uv >/dev/null || { echo "uv is required (https://docs.astral.sh/uv/)" >&2; exit 2; }

# A path as uv (a Windows program) reads it: C:/... on Windows.
native() {
  if [ "$windows" = 1 ]; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}

if [ "$windows" = 1 ]; then
  command -v cygpath >/dev/null || { echo "cygpath is required on Windows (Git Bash, MSYS2 or Cygwin)" >&2; exit 2; }
  win_prefix="$(native "$prefix")"
  case "$win_prefix" in
    *" "*|*";"*) echo "refusing $win_prefix: no space or ';' in the prefix on Windows" >&2; exit 2 ;;
  esac
  lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
  lp="$(lower "$win_prefix")"
  refuse_under() {
    local d
    d="$(lower "$1")"
    [ -n "$1" ] || return 0
    case "$lp" in
      "$d"|"$d"/*) echo "refusing to install into $win_prefix (under $1)" >&2; exit 2 ;;
    esac
  }
  if [ -n "${LOCALAPPDATA:-}" ]; then refuse_under "$(native "$LOCALAPPDATA")/hermes"; fi
  if [ -n "${USERPROFILE:-}" ]; then refuse_under "$(native "$USERPROFILE")/.hermes"; fi
  refuse_under "$(native "${SYSTEMROOT:-C:\\Windows}")"
  refuse_under "c:/windows"
  # A Python uv downloads into the prefix, never one of the machine's.
  export UV_PYTHON_PREFERENCE=only-managed
fi

UV_CACHE_DIR="$(native "$prefix/.uv-cache")"
UV_PYTHON_INSTALL_DIR="$(native "$prefix/.uv-python")"
UV_PROJECT_ENVIRONMENT="$(native "$prefix/venv")"
export UV_CACHE_DIR UV_PYTHON_INSTALL_DIR UV_PROJECT_ENVIRONMENT
export UV_NO_CONFIG=1

case "$want" in
  pinned) ref="$HERMES_PINNED" ;;
  latest) hermes_ls_remote_head || { echo "could not resolve Hermes's default branch" >&2; exit 1; }
          ref="$HS_HEAD" ;;
  *) ref="$want" ;;
esac
[[ "$ref" =~ ^[0-9A-Za-z._/+-]+$ ]] || { echo "bad ref: $ref" >&2; exit 2; }

if [ ! -d "$prefix/src/.git" ]; then
  git init -q "$prefix/src"
  git -C "$prefix/src" remote add origin "$HERMES_REPO"
fi
if [ "$windows" = 1 ]; then
  # The source as committed (Python reads LF files), and paths past 260
  # characters.
  git -C "$prefix/src" config core.autocrlf false
  git -C "$prefix/src" config core.longpaths true
fi
# From a persistent local mirror when there is one, else a shallow fetch;
# either way with retries (hermes-source.sh). Sets `commit`.
commit=""
hermes_get_source "$ref" "$prefix/src" || { echo "could not fetch Hermes $ref" >&2; exit 1; }

# The CI bot's uv seed (versions.env, docs/dev/ci-runners.md): for the pinned
# ref on Linux x86_64 only. The tar $HERMES_SEED_TAR in the seed folder under /opt is one tar of
# uv-cache/ and python-cache/. Jobs on those VMs can get root, so the seed
# folder is not trusted: the tar is copied into the prefix, its SHA-256 is
# checked on the copy (versions.env), and only on a match is it extracted,
# after every entry name and type was checked, into the prefix (uv-cache/ and
# python-cache/ there; the Python archive in it has its own pinned SHA-256). Any doubt
# skips the seed and the install goes on as without it.
seed_dir="/opt/batonly-uv-seed"
seed_platform=0
if [ "${BATONLY_CONTRACT_TEST:-}" = 1 ]; then
  # The tests run on any machine, against a folder of their own.
  seed_dir="${BATONLY_CONTRACT_UV_SEED:-$seed_dir}"
  seed_platform=1
elif [ "$windows" = 0 ] && [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ]; then
  seed_platform=1
fi
seed_sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
# Make what a partial extraction left removable, and never let the clean-up
# end the install.
seed_clean() {
  chmod -R u+w "$prefix/uv-cache" "$prefix/python-cache" 2>/dev/null || true
  rm -rf "$prefix/uv-cache" "$prefix/python-cache" "$prefix/.seed.tar" || true
}
seed_skip() { echo "uv seed: skipped ($1)" >&2; seed_clean; }
# Every entry of the tar $1: a name inside uv-cache/ or python-cache/ (no
# absolute path, no .. component) and a plain file or folder (no link,
# device or other). Returns non-zero if not, with the reason on stdout naming
# the entry: its path in the tar (printable characters only, anything else
# shown as ?) and its type.
seed_tar_ok() {
  local -a names types
  local i name show kind
  # (No mapfile: macOS's bash 3.2 has none.)
  local listing
  listing="$(tar -tf "$1")" || { echo "the tar cannot be listed"; return 1; }
  while IFS= read -r name; do names+=("$name"); done <<<"$listing"
  listing="$(tar -tvf "$1" | cut -c1)" || { echo "the tar cannot be listed"; return 1; }
  while IFS= read -r name; do types+=("$name"); done <<<"$listing"
  [ "${#names[@]}" = "${#types[@]}" ] || { echo "the tar's listings differ"; return 1; }
  [ "${#names[@]}" -gt 0 ] || { echo "the tar is empty"; return 1; }
  for i in "${!names[@]}"; do
    name="${names[$i]}"
    show="$(printf '%s' "$name" | LC_ALL=C tr -c '[:print:]' '?')"
    case "${types[$i]}" in
      -) kind="file" ;;
      d) kind="folder" ;;
      l) kind="symlink" ;;
      h) kind="hardlink" ;;
      c|b) kind="device" ;;
      p) kind="fifo" ;;
      *) kind="type '${types[$i]}'" ;;
    esac
    case "$name" in
      /*|..|../*|*/..|*/../*) echo "bad entry name '$show' ($kind)"; return 1 ;;
      uv-cache|uv-cache/*|python-cache|python-cache/*) ;;
      *) echo "entry '$show' ($kind) is outside uv-cache/ and python-cache/"; return 1 ;;
    esac
    case "$kind" in
      file|folder) ;;
      *) echo "entry '$show' is a $kind, not a plain file or folder"; return 1 ;;
    esac
  done
}
seeded=0
# The seed file's name (versions.env): a plain name in the seed folder.
seed_tar="${HERMES_SEED_TAR:-}"
[[ "$seed_tar" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || seed_tar=""
if [ "$want" = pinned ] && [ "$seed_platform" = 1 ] && [ -n "$seed_tar" ] && [ -e "$seed_dir/$seed_tar" ]; then
  if ! [[ "$HERMES_SEED_TAR_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "uv seed: skipped (HERMES_SEED_TAR_SHA256 in versions.env is not set)" >&2
  elif [ -L "$seed_dir/$seed_tar" ] || [ ! -f "$seed_dir/$seed_tar" ]; then
    echo "uv seed: skipped ($seed_tar is not a plain file)" >&2
  else
    seed_clean
    if ! cp "$seed_dir/$seed_tar" "$prefix/.seed.tar"; then
      seed_skip "could not copy $seed_tar"
    elif [ "$(seed_sha256 "$prefix/.seed.tar")" != "$HERMES_SEED_TAR_SHA256" ]; then
      seed_skip "$seed_tar's SHA-256 is not the pinned one"
    elif ! why="$(seed_tar_ok "$prefix/.seed.tar")"; then
      seed_skip "$why"
    else
      if tar -xf "$prefix/.seed.tar" -C "$prefix" \
         && [ -d "$prefix/uv-cache" ] && [ -f "$prefix/python-cache/$HERMES_SEED_PYTHON_FILE" ] \
         && [ ! -L "$prefix/python-cache/$HERMES_SEED_PYTHON_FILE" ] \
         && [ "$(seed_sha256 "$prefix/python-cache/$HERMES_SEED_PYTHON_FILE")" = "$HERMES_SEED_PYTHON_SHA256" ] \
         && chmod -R u+w "$prefix/uv-cache" "$prefix/python-cache"; then
        rm -f "$prefix/.seed.tar" || true
        UV_CACHE_DIR="$(native "$prefix/uv-cache")"
        UV_PYTHON_CACHE_DIR="$(native "$prefix/python-cache")"
        export UV_CACHE_DIR UV_PYTHON_CACHE_DIR
        seeded=1
        echo "uv seed: extracted"
      else
        seed_skip "extraction failed"
      fi
    fi
  fi
fi

# Plain `uv pip install` fails on a Pillow pin conflict; `uv sync` honours
# the lockfile's overrides (spike #2). With Hermes's optional `mcp` package
# (its `mcp` extra, locked in uv.lock): Hermes starts Batonly's lookup tool
# through it when an agent's lookups are on (C62), and a Hermes without it
# switches its MCP support off, so the agent would have no lookup tool.
# Installed here, so nothing is fetched when a friend asks. The seed holds
# this closure, the `mcp` extra included (versions.env, HERMES_SEED_TAR).
if [ "$seeded" = 1 ]; then
  # The seeded Python comes from the extracted archive; the wheels from the
  # extracted cache with no network first.
  uv python install "$HERMES_PYTHON" --quiet \
    || echo "uv seed: python install failed; uv sync will get a Python itself" >&2
  (cd "$prefix/src" && UV_OFFLINE=1 uv sync --frozen --python "$HERMES_PYTHON" --extra mcp --quiet) \
    || { echo "uv seed: offline sync failed; again with PyPI" >&2
         (cd "$prefix/src" && uv sync --frozen --python "$HERMES_PYTHON" --extra mcp --quiet); }
else
  (cd "$prefix/src" && uv sync --frozen --python "$HERMES_PYTHON" --extra mcp --quiet)
fi

mkdir -p "$prefix/bin"
if [ "$windows" = 1 ]; then
  # The venv's launcher finds the venv's Python by an absolute path, so a
  # copy works where a symlink needs privileges.
  cp -f "$prefix/venv/Scripts/hermes.exe" "$prefix/bin/hermes.exe"
  # Does the copy run? Any start of Hermes writes to its home (logs, a
  # SOUL.md, an install record), so it gets what the connector gives the
  # gateway: nothing of the caller's environment, and every home, profile,
  # application-data and temporary variable in a throwaway home inside the
  # prefix. The account's own Hermes folders are listed before and after.
  # GNU find (Git Bash's own), not Windows's find.exe: `-printf` is needed.
  FIND=/usr/bin/find
  "$FIND" --version 2>/dev/null | grep -q GNU \
    || { echo "GNU find is required at $FIND (Git Bash, MSYS2 or Cygwin)" >&2; exit 2; }
  account_hermes() {
    local d listing lad
    local -a dirs=()
    local -A seen=()
    if [ -n "${LOCALAPPDATA:-}" ]; then
      lad="$(cygpath -u "$LOCALAPPDATA")"
      dirs+=("$lad/hermes" "$lad/Nous Research")
      # Suffixed homes (HERMES_DATA_DIR_SUFFIX) and the packaged app's.
      shopt -s nullglob nocaseglob
      dirs+=("$lad"/hermes* "$lad"/Packages/NousResearch*)
      shopt -u nullglob nocaseglob
    fi
    if [ -n "${APPDATA:-}" ]; then dirs+=("$(cygpath -u "$APPDATA")/hermes"); fi
    if [ -n "${USERPROFILE:-}" ]; then
      dirs+=("$(cygpath -u "$USERPROFILE")/.hermes" "$(cygpath -u "$USERPROFILE")/.local/state/hermes")
    fi
    for d in "${dirs[@]}"; do
      [ -z "${seen[$d]:-}" ] || continue
      seen[$d]=1
      if [ -e "$d" ] || [ -L "$d" ]; then
        # Every entry, directories included with their own modification
        # time (a file that came and went shows there). A listing that
        # fails, or lacks the folder's own line, fails the check.
        listing="$("$FIND" "$d" -printf '%p|%y|%s|%T@\n')" \
          || { echo "could not list $d" >&2; return 1; }
        case "$listing" in
          "$d|"*) ;;
          *) echo "could not list $d (no line for the folder itself)" >&2; return 1 ;;
        esac
        printf '%s\n' "$listing" | sort
      else
        echo "$d|absent"
      fi
    done
  }
  # A new folder for each run: a leftover of an earlier one (a file still
  # in use when it ended) is removed if it can be, and never reused.
  for old in "$prefix"/.selfcheck*; do
    if [ -e "$old" ]; then rm -rf "$old" || echo "note: could not remove an earlier $old" >&2; fi
  done
  selfcheck="$prefix/.selfcheck.$$"
  mkdir "$selfcheck"
  mkdir -p "$selfcheck/home/AppData/Roaming" "$selfcheck/home/AppData/Local" "$selfcheck/tmp"
  # As the connector's gateway: no managed scope (a path under a file) and
  # no pip configuration (HM-03).
  : > "$selfcheck/.env"
  wsc="$(cygpath -w "$selfcheck")"
  wroot="$(cygpath -w "${SYSTEMROOT:-C:\\Windows}")"
  uroot="$(cygpath -u "$wroot")"
  account_before="$(account_hermes)" \
    || { echo "could not list the account's own Hermes folders" >&2; exit 1; }
  ran=0
  env -i \
    SYSTEMROOT="$wroot" WINDIR="$wroot" SYSTEMDRIVE="${wroot:0:2}" \
    COMSPEC="$wroot\\System32\\cmd.exe" PATHEXT=".COM;.EXE;.BAT;.CMD" \
    PATH="$uroot/System32:$uroot" \
    HERMES_HOME="$wsc" USERPROFILE="$wsc\\home" HOME="$wsc\\home" \
    HOMEDRIVE="${wsc:0:2}" HOMEPATH="${wsc:2}\\home" \
    APPDATA="$wsc\\home\\AppData\\Roaming" LOCALAPPDATA="$wsc\\home\\AppData\\Local" \
    TEMP="$wsc\\tmp" TMP="$wsc\\tmp" TMPDIR="$wsc\\tmp" \
    PYTHONIOENCODING=utf-8 NO_PROXY='*' \
    HERMES_MANAGED_DIR="$wsc\\.env\\no-managed-scope" PIP_CONFIG_FILE=nul \
    "$prefix/bin/hermes.exe" --help >/dev/null && ran=1
  account_after="$(account_hermes)" \
    || { echo "could not list the account's own Hermes folders" >&2; exit 1; }
  rm -rf "$selfcheck" || echo "note: could not remove $selfcheck" >&2
  if [ "$account_before" != "$account_after" ]; then
    echo "starting bin/hermes.exe changed the account's own Hermes folders:" >&2
    diff <(printf '%s\n' "$account_before") <(printf '%s\n' "$account_after") >&2 || true
    exit 1
  fi
  [ "$ran" = 1 ] || { echo "bin/hermes.exe does not run" >&2; exit 1; }
  echo "$commit" > "$prefix/VERSION"
  echo "Hermes $commit installed in $win_prefix (bin/hermes.exe)"
else
  ln -sf "$prefix/venv/bin/hermes" "$prefix/bin/hermes"
  echo "$commit" > "$prefix/VERSION"
  echo "Hermes $commit installed in $prefix (bin/hermes)"
fi
