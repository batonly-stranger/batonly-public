#!/usr/bin/env bash
# Reproducible release build of the Batonly binaries (#19). See docs/dev/releases.md.
#
# Usage: scripts/release/build.sh <target> <out-dir>
#   <target>  a Rust target triple, or "universal-apple-darwin" for a macOS
#             universal binary (aarch64 + x86_64, joined with lipo)
#   <out-dir> where the unsigned binaries and BUILDINFO.txt are written
#
# Reproducibility rests on four things, all set here:
#   1. The toolchain from rust-toolchain.toml or $RUST_TOOLCHAIN, with --locked dependencies.
#   2. SOURCE_DATE_EPOCH set to the commit time.
#   3. Source and toolchain paths remapped to fixed placeholders (--remap-path-prefix).
#   4. A fixed absolute target directory. On macOS the linker derives LC_UUID partly
#      from object file paths under the target dir, so a different target dir gives
#      a different binary even with every path remapped.
# Two builds of the same commit at different checkout paths are byte-identical
# when these hold (checked on macOS arm64, 2026-11-12).
#
# Windows (#264), under Git Bash only: rustc and MSVC see Windows paths
# (D:\a\...), not Git Bash's /d/a/..., so each prefix is also remapped in its
# Windows forms (cygpath -w and -m). link.exe gets /Brepro (a content hash
# instead of a time in the PE header and the PDB signature) and
# /PDBALTPATH:%_PDB% (the PDB's file name, not its full path, in the debug
# directory; today's release profile strips symbols, so rustc asks for no PDB
# and this is a guard for a later profile change); cl.exe, for the C code of ring and SQLite, gets /Brepro too.
# BUILDINFO.txt records the Visual Studio, MSVC tools and Windows SDK versions,
# as it records Xcode on macOS. Not yet proven on Windows: run
# scripts/release/repro-check.sh there (docs/dev/reproducible-builds.md).
#
# BATONLY_UPDATE_CHANNEL must be set, to `stable` or `beta` (#404): it is
# compiled into `batonly` (crates/batonly-update/build.rs) and recorded in
# BUILDINFO.txt, which verify-release.py compares with the release's channel.
# A developer's `cargo build` takes unset as stable; a release build that
# isn't told its channel stops, so a job that lost the variable can't ship
# stable binaries in a beta, or the reverse.
set -euo pipefail

# On Windows also batonly-connectorw (added below): the connector with no
# console window, which the sign-in task runs; and batonly-sharing, the
# sharing icon it starts (#1316, crate batonly-sharing-icon).
BINS=(batonly batonly-connector batonly-relay)
PACKAGES=(batonly-cli batonly-connector batonly-relay)

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 2 ]] || die "usage: $0 <target> <out-dir>"
target="$1"
out="$2"

case "${BATONLY_UPDATE_CHANNEL:-}" in
  stable | beta) export BATONLY_UPDATE_CHANNEL ;;
  *) die "BATONLY_UPDATE_CHANNEL must be set to 'stable' or 'beta' for a release build, not '${BATONLY_UPDATE_CHANNEL:-}'" ;;
esac

repo="$(cd "$(dirname "$0")/../.." && pwd -P)"
cd "${repo}"

windows=0
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) windows=1; exe=".exe"; default_target_dir="C:/batonly-release-target"; shared_tmp=0 ;;
  *) exe=""; default_target_dir="/tmp/batonly-release-target"; shared_tmp=1 ;;
esac
if [[ "${windows}" -eq 1 ]]; then BINS+=(batonly-connectorw batonly-sharing); fi
readonly BINS PACKAGES

# The default target dir is a fixed path (reason 4 above) under /tmp, where
# any local account can create things. So it must be this user's own private
# directory: created here with mode 700 when absent, and refused when it
# already exists and isn't a real directory owned by this user, with mode 700
# and no ACL (SC-11). A directory named with BATONLY_RELEASE_TARGET_DIR is the
# caller's choice and isn't checked. Not on Windows, where the default is
# C:/batonly-release-target and these modes mean nothing.
#
# Type, owner and mode come from ONE stat call that doesn't follow a symlink,
# so they all describe the same file: separate checks could each see a
# different one if the path were swapped between them. Once that call shows a
# directory owned by this user, nobody else can swap it (sticky /tmp) or
# change its ACL (only the owner can), so the ACL check after it is safe.
use_private_target_dir() {
  local dir="$1" why="" info perms uid
  # Without -p: it creates the directory with mode 700 or fails, and never
  # adopts something that is already there.
  if mkdir -m 700 "${dir}" 2>/dev/null; then
    return 0
  fi
  # Neither form follows a symlink: BSD stat -f without -L, GNU stat -c without
  # -L. %Sp / %A is the ls-style type and mode, e.g. drwx------. On macOS the
  # system stat by full path: a GNU stat earlier in PATH (Homebrew coreutils)
  # doesn't know -f '%Sp'.
  if [[ "$(uname -s)" == Darwin ]]; then
    info="$(/usr/bin/stat -f '%Sp %u' -- "${dir}" 2>/dev/null)" || info=""
  else
    info="$(stat -c '%A %u' -- "${dir}" 2>/dev/null)" || info=""
  fi
  [[ -n "${info}" ]] || die "could not create the release target dir ${dir}"
  read -r perms uid _ <<<"${info}"
  if [[ "${perms}" == l* ]]; then
    why="it is a symlink"
  elif [[ "${perms}" != d* ]]; then
    why="it isn't a directory"
  elif [[ "${uid}" != "$(id -u)" ]]; then
    why="it belongs to another user (uid ${uid})"
  elif [[ "${perms}" != "drwx------" ]]; then
    why="its mode isn't 700 (${perms})"
  elif [[ "$(uname -s)" == Darwin ]]; then
    # `ls -e` prints one more line per ACL entry.
    # shellcheck disable=SC2012 # one fixed path; ls is how macOS shows ACLs
    [[ "$(ls -lde "${dir}" | wc -l)" -eq 1 ]] || why="it has an ACL"
  else
    # shellcheck disable=SC2012 # one fixed path; the 11th character marks an ACL
    [[ "$(ls -ld "${dir}" | cut -c11)" != "+" ]] || why="it has an ACL"
  fi
  [[ -z "${why}" ]] && return 0
  ls -ld "${dir}" >&2 || true
  die "the release target dir ${dir} already exists and ${why}. Someone else on this machine may have made or changed it, so nothing is built there. If it is yours, remove it and run again (it is recreated with mode 700); or set BATONLY_RELEASE_TARGET_DIR to a directory only you can write (on macOS the binaries then differ from a build in the default directory)."
}

if [[ -n "${BATONLY_RELEASE_TARGET_DIR:-}" ]]; then
  export CARGO_TARGET_DIR="${BATONLY_RELEASE_TARGET_DIR}"
else
  if [[ "${shared_tmp}" -eq 1 ]]; then
    use_private_target_dir "${default_target_dir}"
  fi
  export CARGO_TARGET_DIR="${default_target_dir}"
fi
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
# On Windows cargo and rustup default to %USERPROFILE%, which isn't always Git
# Bash's $HOME (a runner's service account, for one).
home_dir="${HOME}"
if [[ "${windows}" -eq 1 && -n "${USERPROFILE:-}" ]]; then
  home_dir="${USERPROFILE}"
fi
cargo_home="${CARGO_HOME:-${home_dir}/.cargo}"
rustup_home="${RUSTUP_HOME:-${home_dir}/.rustup}"

# Each prefix as given; on Windows also as rustc and MSVC see it. RUSTFLAGS is
# split on spaces, so a path with a space would be cut in two and quietly not
# remapped: refused instead.
remap_flags=()
add_remap() {
  local from="$1" to="$2" form
  local forms=("${from}")
  if [[ "${windows}" -eq 1 ]]; then
    forms+=("$(cygpath -w "${from}")" "$(cygpath -m "${from}")")
  fi
  for form in "${forms[@]}"; do
    [[ "${form}" != *[[:space:]]* ]] || die "can't remap '${form}': RUSTFLAGS can't carry a path with a space. Use a checkout, CARGO_HOME and RUSTUP_HOME without spaces."
    remap_flags+=("--remap-path-prefix=${form}=${to}")
  done
}
add_remap "${repo}" /build
add_remap "${cargo_home}" /cargo
add_remap "${rustup_home}" /rustup
if [[ "${windows}" -eq 1 ]]; then
  remap_flags+=(-C link-arg=/Brepro -C "link-arg=/PDBALTPATH:%_PDB%")
  # Link the C runtime in (#1378): a clean Windows 11 has no VCRUNTIME140.dll.
  # RUSTFLAGS replaces .cargo/config.toml's rustflags, so it is repeated here.
  remap_flags+=(-C target-feature=+crt-static)
  # The caller's flags are kept, after /Brepro. aarch64 too, for a later
  # Windows on Arm build.
  export CFLAGS_x86_64_pc_windows_msvc="/Brepro${CFLAGS_x86_64_pc_windows_msvc:+ ${CFLAGS_x86_64_pc_windows_msvc}}"
  export CFLAGS_aarch64_pc_windows_msvc="/Brepro${CFLAGS_aarch64_pc_windows_msvc:+ ${CFLAGS_aarch64_pc_windows_msvc}}"
fi
export RUSTFLAGS="${remap_flags[*]}${RUSTFLAGS:+ ${RUSTFLAGS}}"

toolchain_args=()
if [[ -n "${RUST_TOOLCHAIN:-}" ]]; then
  toolchain_args=("+${RUST_TOOLCHAIN}")
fi

pkg_args=()
for p in "${PACKAGES[@]}"; do pkg_args+=(-p "${p}"); done

build_target() {
  local t="$1"
  printf '==> cargo build --release --locked --target %s\n' "${t}"
  cargo ${toolchain_args[@]+"${toolchain_args[@]}"} build --release --locked --target "${t}" "${pkg_args[@]}"
  if [[ "${windows}" -eq 1 ]]; then
    # The sharing icon (#1316) in a build of its own: built with the others,
    # their features of shared crates (windows-sys) would reach it, and the
    # icon would not be exactly the tree scripts/ci/check-sharing-icon-deps.py
    # proves.
    printf '==> cargo build --release --locked --target %s -p batonly-sharing-icon\n' "${t}"
    cargo ${toolchain_args[@]+"${toolchain_args[@]}"} build --release --locked --target "${t}" -p batonly-sharing-icon
  fi
}

mkdir -p "${out}"
if [[ "${target}" == "universal-apple-darwin" ]]; then
  build_target aarch64-apple-darwin
  build_target x86_64-apple-darwin
  for b in "${BINS[@]}"; do
    lipo -create -output "${out}/${b}" \
      "${CARGO_TARGET_DIR}/aarch64-apple-darwin/release/${b}" \
      "${CARGO_TARGET_DIR}/x86_64-apple-darwin/release/${b}"
  done
else
  build_target "${target}"
  for b in "${BINS[@]}"; do
    cp "${CARGO_TARGET_DIR}/${target}/release/${b}${exe}" "${out}/${b}${exe}"
  done
fi

# The MSVC side of a Windows build: which Visual Studio, MSVC tools and Windows
# SDK. Best effort, found the way the cc crate and rustc find them: a developer
# prompt's VCToolsVersion and WindowsSDKVersion when set, otherwise the newest
# Visual Studio with the C++ tools (vswhere) and the newest installed SDK. A
# value that can't be read is "unknown"; two builds are compared on these
# lines too (compare-builds.py), so "unknown" on both sides hides a mismatch
# only when neither machine could tell.
msvc_buildinfo() {
  local vswhere="" vs_path="" vs_version="" tools="" sdk="" link="" kits
  local vs_args=(-latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64)
  vswhere="$(command -v vswhere.exe || command -v vswhere || true)"
  if [[ -z "${vswhere}" && -x "C:/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe" ]]; then
    vswhere="C:/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
  fi
  if [[ -n "${vswhere}" ]]; then
    vs_path="$("${vswhere}" "${vs_args[@]}" -property installationPath 2>/dev/null | tr -d '\r' | head -1 || true)"
    vs_version="$("${vswhere}" "${vs_args[@]}" -property installationVersion 2>/dev/null | tr -d '\r' | head -1 || true)"
    if [[ -n "${vs_path}" ]]; then
      vs_path="$(cygpath -u "${vs_path}")"
    fi
  fi
  if [[ -n "${VCToolsVersion:-}" ]]; then
    tools="${VCToolsVersion%\\}"
  elif [[ -n "${vs_path}" && -f "${vs_path}/VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt" ]]; then
    tools="$(tr -d '\r\n ' <"${vs_path}/VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt")"
  fi
  if [[ -n "${WindowsSDKVersion:-}" ]]; then
    sdk="${WindowsSDKVersion%\\}"
  else
    kits="C:/Program Files (x86)/Windows Kits/10/Lib"
    if [[ -d "${kits}" ]]; then
      # shellcheck disable=SC2012 # version-named directories; sort -V picks the newest
      sdk="$(ls "${kits}" | sort -V | tail -1)"
    fi
  fi
  if [[ -n "${vs_path}" && -n "${tools}" ]]; then
    link="${vs_path}/VC/Tools/MSVC/${tools}/bin/Hostx64/x64/link.exe"
  fi
  echo "msvc_vs: ${vs_version:-unknown}"
  echo "msvc_tools: ${tools:-unknown}"
  if [[ -n "${link}" && -f "${link}" ]]; then
    # link.exe with no arguments prints its banner and usage, and exits non-zero.
    echo "msvc_link: $({ "${link}" 2>&1 || true; } | tr -d '\r' | head -1)"
  else
    echo "msvc_link: unknown"
  fi
  echo "windows_sdk: ${sdk:-unknown}"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

# BUILDINFO records what a verifier needs to reproduce these exact bytes. The
# hashes are of the unsigned binaries: signing changes the bytes, so a rebuild is
# compared against these, and the signed archive hashes go in SHA256SUMS.
{
  echo "target: ${target}"
  echo "commit: $(git rev-parse HEAD)"
  echo "source_date_epoch: ${SOURCE_DATE_EPOCH}"
  echo "update_channel: ${BATONLY_UPDATE_CHANNEL}"
  echo "cargo_target_dir: ${CARGO_TARGET_DIR}"
  echo "rustc: $(rustc ${toolchain_args[@]+"${toolchain_args[@]}"} -V)"
  echo "cargo: $(cargo ${toolchain_args[@]+"${toolchain_args[@]}"} -V)"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    echo "macos_sdk: $(xcrun --show-sdk-version)"
    echo "xcode: $(xcodebuild -version 2>/dev/null | head -1 || echo unknown)"
  fi
  if [[ "${windows}" -eq 1 ]]; then
    msvc_buildinfo
  fi
  echo "unsigned_sha256:"
  # One format on every platform: Git Bash's sha256sum marks binary mode with "*".
  (cd "${out}" && for b in "${BINS[@]}"; do sha256 "${b}${exe}"; done) | sed -e 's/ \*/  /' -e 's/^/  /'
} >"${out}/BUILDINFO.txt"

cat "${out}/BUILDINFO.txt"
