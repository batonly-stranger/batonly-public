#!/usr/bin/env bash
# Build the desktop app installers (#15, #19). See docs/dev/releases.md.
#
# Usage:
#   scripts/release/build-desktop.sh compile <platform>
#   scripts/release/build-desktop.sh bundle  <platform> <out-dir>
#   <platform>  macos-universal | linux-x86_64 | windows-x86_64
#
# Two steps, so signing secrets are never in the environment while the
# workspace's build scripts, proc macros and the front-end build run:
# `compile` builds the front end and the app (`tauri build --no-bundle`, with
# --locked) and needs no secrets; `bundle` makes the installers and, on macOS,
# signs them. `bundle` compiles nothing: it needs the compiled app (`app_bin`
# below) and the front end's node_modules (for the Tauri CLI). On macOS the
# release runs the two steps in separate jobs, on separate VMs (#146): the
# signing job only downloads the compiled app, so no code from the build runs
# where the Apple secrets are.
#
# macOS signing is Tauri's: with APPLE_SIGNING_IDENTITY plus APPLE_CERTIFICATE,
# APPLE_CERTIFICATE_PASSWORD, APPLE_API_KEY, APPLE_API_ISSUER and
# APPLE_API_KEY_PATH set, it imports the certificate, signs the .app with the
# hardened runtime, notarizes and staples it, and signs the .dmg. With a real
# identity, `bundle` then checks the staple and Gatekeeper's verdict itself,
# because Tauri doesn't check the stapler's exit status, and notarizes and
# staples the .dmg itself (#264) with the same API key.
# APPLE_SIGNING_IDENTITY=- signs ad hoc (dry run). Installers are not
# byte-reproducible.
#
# Linux: Tauri's bundler downloads the AppImage tools when they aren't in its
# cache, one of them from a moving `continuous` release, without a checksum;
# and appimagetool (inside the AppImage plugin) downloads the AppImage runtime,
# the code that runs first when a user starts the AppImage, from another
# `continuous` release. `bundle` puts pinned copies, checked against the
# SHA-256s below, in a fresh cache first and hands the runtime to the plugin
# (LDAI_RUNTIME_FILE, passed on as appimagetool's --runtime-file), so nothing
# is downloaded unchecked. The pins belong to one Tauri CLI version; `bundle`
# stops if the CLI is a different one. A release asset re-uploaded upstream
# also stops it (checksum mismatch): check the new asset, then update the pin.
# As a backstop, the Linux bundle then runs with every proxy variable set to a
# closed local port, so a download by any tool that honours them fails the
# build; and verbosely, so linuxdeploy's output is in the log.
#
# The `batonly` program inside the app (G5, #1175): the background connector
# runs it, so a person with only the app has it. macOS and Windows only (Linux
# stays command-line). It is not in the checked-in tauri.conf.json: Tauri's
# build refuses a missing `externalBin` file, which would break every ordinary
# `clippy + test` build. Instead the release steps pass the overlay
# apps/desktop/src-tauri/tauri.bundle-program.conf.json (`--config`), and both
# steps need BATONLY_PROGRAM_DIR (relative: to the repository root): a folder holding the `batonly` (`batonly.exe`)
# and BUILDINFO.txt that scripts/release/build.sh made for this platform (the
# release's `build` job, handed across as an artifact; nothing is compiled
# here for it). The script checks the program against BUILDINFO.txt's
# SHA-256, then copies it to target/bundle-program/batonly-<target triple>
# (on macOS also under the two per-architecture names Tauri's per-architecture
# compile step wants; the app gets the universal one), where Tauri looks. Tauri puts it in Batonly.app/Contents/MacOS/ and signs it
# with the app (hardened runtime, notarized with it), and on Windows next to the
# app's executable in the installer's folder. `bundle` checks it is in the .app.
# On Windows the folder also holds batonly-connectorw.exe and batonly-sharing.exe
# (the sharing icon, #1316), checked the same way and bundled with it. The
# sharing icon is also scanned before it goes in (scripts/ci/scan-sharing-icon.py,
# on these exact bytes): it must hold no key string and no trace of another
# Batonly crate, and must carry its version resource ("Batonly sharing"); the Windows overlay
# (tauri.bundle-program-windows.conf.json) adds the installer fragment that
# stops, restarts and removes the sign-in task (G16w, #1188).
#
# Update channel (#404): BATONLY_UPDATE_CHANNEL must be set, to `stable` or
# `beta`, for both steps (a developer's `cargo build` takes unset as stable; a
# release build that isn't told its channel stops). `compile` builds it into
# the app (apps/desktop/src-tauri/build.rs), which carries the marker
# `batonly-update-channel:<channel>` (updates.rs, BUILD_MARKER). Both steps
# then look for that marker in the compiled app and stop unless it names this
# step's channel and only that one: `compile` right after building, `bundle`
# before it packs anything, which is the check that matters on macOS, where
# `bundle` runs in another job and gets the app as an artifact. So an
# installer is never made from an app compiled for another channel than the
# job making it was told. verify-release.py reads the same marker from the
# macOS update package and the .deb before a release is published.
#
# It can't read it from the .msi, so `bundle windows-x86_64` also writes
#   <out-dir>/desktop-channel-windows.txt
# next to the .msi: exactly the one line `update_channel: <channel>` and a
# newline (LF), the channel whose marker it has just found in the compiled
# app, checked again after bundling. The release keeps that file with the
# .msi: package.py lists it in SHA256SUMS, so the release key signs for it,
# and verify-release.py refuses a release whose .msi comes without it or
# whose file names another channel than the release's. No other platform
# writes one (verify-release.py refuses it without an .msi).
set -euo pipefail

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# Stop unless the compiled app carries this channel's marker and not the
# other one's.
check_app_channel() {
  local bin="$1" other=stable
  [[ "${BATONLY_UPDATE_CHANNEL}" == stable ]] && other=beta
  LC_ALL=C grep -a -q -F "batonly-update-channel:${BATONLY_UPDATE_CHANNEL}" "${bin}" \
    || die "${bin} wasn't compiled for the ${BATONLY_UPDATE_CHANNEL} channel (no batonly-update-channel:${BATONLY_UPDATE_CHANNEL} marker in it)"
  if LC_ALL=C grep -a -q -F "batonly-update-channel:${other}" "${bin}"; then
    die "${bin} carries the ${other} channel's marker, but this is a ${BATONLY_UPDATE_CHANNEL} build"
  fi
  printf 'app compiled for the %s channel\n' "${BATONLY_UPDATE_CHANNEL}"
}

# What `bundle windows-x86_64` writes into <out-dir> (see "Update channel"
# above); verify-release.py and package.py know it by this name.
WINDOWS_CHANNEL_FILE="desktop-channel-windows.txt"

# The Tauri CLI the AppImage pins were taken from (tauri-bundler 2.10.4,
# src/bundle/linux/appimage/linuxdeploy.rs: prepare_tools).
APPIMAGE_PINS_CLI="tauri-cli 2.12.4"
# <file name in the bundler's cache> <url> <sha256>
APPIMAGE_TOOLS=(
  "AppRun-x86_64 https://github.com/tauri-apps/binary-releases/releases/download/apprun-old/AppRun-x86_64 f30140a43a0a59e46db21bdefdf749b9e9f2c6946e92afabbacf98b8ae73fb4f"
  "linuxdeploy-07333c6-x86_64.AppImage https://github.com/tauri-apps/binary-releases/releases/download/linuxdeploy-07333c6/linuxdeploy-x86_64.AppImage 36a2d7e274d12e1050d0e9ecfe11d339ed54720b2bec464c286d53f8b07f5c62"
  # The bundler takes this one from `continuous`; pinned to a tagged build.
  "linuxdeploy-plugin-appimage.AppImage https://github.com/linuxdeploy/linuxdeploy-plugin-appimage/releases/download/1-alpha-20250213-1/linuxdeploy-plugin-appimage-x86_64.AppImage 992d502a248e14ab185448ddf6f6e7d25558cb84d4623c354c3af350c25fccb3"
)
# The AppImage runtime, given to appimagetool instead of its `continuous` download.
APPIMAGE_RUNTIME="https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64 2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d"

# The `batonly` program for this platform's bundle (see above): checked
# against BUILDINFO.txt, copied where the overlay's externalBin expects it, and
# the `--config` overlay put in `config`. Linux: nothing.
config=()
place_program() {
  [[ "${platform}" != linux-x86_64 ]] || return 0
  local triple exe=""
  case "${platform}" in
    macos-universal) triple=universal-apple-darwin ;;
    windows-x86_64) triple=x86_64-pc-windows-msvc; exe=.exe ;;
  esac
  local dir="${BATONLY_PROGRAM_DIR:-}"
  [[ -n "${dir}" ]] || die "BATONLY_PROGRAM_DIR must name the folder with the built batonly program (and its BUILDINFO.txt) for ${platform}"
  # A relative folder is the repository root's (the release jobs download it there).
  [[ "${dir}" == /* || "${dir}" =~ ^[A-Za-z]: ]] || dir="${repo}/${dir}"
  local info="${dir}/BUILDINFO.txt" dest="${repo}/target/bundle-program"
  local names=(batonly)
  # Windows: also the windowless program the sign-in task runs (G16w) and
  # the sharing icon it starts (#1316).
  [[ "${platform}" != windows-x86_64 ]] || names+=(batonly-connectorw batonly-sharing)
  rm -rf "${dest}"
  local name prog want have
  # Every program is checked before any is put in place.
  for name in "${names[@]}"; do
    prog="${dir}/${name}${exe}"
    [[ -f "${prog}" && ! -L "${prog}" ]] || die "no ${name}${exe} (a plain file) in ${dir}"
    [[ -f "${info}" ]] || die "no BUILDINFO.txt in ${dir}: the program is checked against it"
    want="$(awk -v n="${name}${exe}" '$2 == n && $1 ~ /^[0-9a-f]{64}$/ { print $1 }' "${info}")"
    [[ "${want}" =~ ^[0-9a-f]{64}$ ]] || die "BUILDINFO.txt in ${dir} has no single SHA-256 line for ${name}${exe}"
    if command -v sha256sum >/dev/null 2>&1; then
      have="$(sha256sum "${prog}" | awk '{ print $1 }')"
    else
      have="$(shasum -a 256 "${prog}" | awk '{ print $1 }')"
    fi
    [[ "${have}" == "${want}" ]] || die "${name}${exe} in ${dir} (sha256 ${have}) isn't the one BUILDINFO.txt records (${want})"
    printf '%s program checked (sha256 %s)\n' "${name}" "${have}"
    if [[ "${name}" == batonly-sharing ]]; then
      # The exact bytes that ship, before anything is bundled (#1316).
      # A Python that runs (on Windows `python3` may be the Store's stub).
      local py="" cand
      for cand in python3 python py; do
        if command -v "${cand}" >/dev/null 2>&1 && "${cand}" -c 1 >/dev/null 2>&1; then py="${cand}"; break; fi
      done
      [[ -n "${py}" ]] || die "no Python to scan ${name}${exe} with"
      "${py}" -I "${repo}/scripts/ci/scan-sharing-icon.py" --expect-version-resource "${prog}" >&2 \
        || die "${name}${exe} holds what the sharing icon must not (see above)"
    fi
  done
  mkdir -p "${dest}"
  for name in "${names[@]}"; do
    cp "${dir}/${name}${exe}" "${dest}/${name}-${triple}${exe}"
    chmod 0755 "${dest}/${name}-${triple}${exe}"
  done
  if [[ "${platform}" == macos-universal ]]; then
    # A universal build compiles once per architecture, and Tauri's build step
    # for each wants a file under that architecture's name (it stops with
    # "resource path ... doesn't exist" otherwise). They are copies of the one
    # checked program; only the universal-named file goes into the app.
    local arch
    for arch in aarch64 x86_64; do
      cp "${dir}/batonly" "${dest}/batonly-${arch}-apple-darwin"
      chmod 0755 "${dest}/batonly-${arch}-apple-darwin"
    done
  fi
  config=(--config src-tauri/tauri.bundle-program.conf.json)
  if [[ "${platform}" == windows-x86_64 ]]; then
    config=(--config src-tauri/tauri.bundle-program-windows.conf.json)
    # The installer fragment (windows/connector-task.wxs) puts this program
    # in the package; WiX wants a Windows path. The name starts with TAURI
    # because the bundler runs WiX with every other variable removed.
    TAURI_BATONLY_CONNECTORW="${dest}/batonly-connectorw-${triple}${exe}"
    if command -v cygpath >/dev/null 2>&1; then TAURI_BATONLY_CONNECTORW="$(cygpath -w "${TAURI_BATONLY_CONNECTORW}")"; fi
    export TAURI_BATONLY_CONNECTORW
  fi
}

# Download <url> to <dest> and check its SHA-256; executable.
fetch_pinned() {
  local url="$1" sha="$2" dest="$3" tmp="$3.part"
  curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' -o "${tmp}" "${url}" \
    || die "couldn't download ${url}"
  printf '%s  %s\n' "${sha}" "${tmp}" | sha256sum -c --quiet - \
    || die "$(basename "${dest}"): SHA-256 doesn't match the pin (${url})"
  chmod 0755 "${tmp}"
  mv "${tmp}" "${dest}"
  printf 'pinned %s (sha256 %s)\n' "$(basename "${dest}")" "${sha}"
}

# Fill a fresh bundler cache with the pinned AppImage tools (Linux only).
# Tauri finds them through XDG_CACHE_HOME (dirs::cache_dir()/tauri).
pin_appimage_tools() {
  local cli
  cli="$(pnpm -s tauri --version)"
  [[ "${cli}" == "${APPIMAGE_PINS_CLI}" ]] \
    || die "Tauri CLI is '${cli}', but the AppImage tool pins are for '${APPIMAGE_PINS_CLI}': update APPIMAGE_TOOLS in $0 from the new tauri-bundler's prepare_tools"
  export XDG_CACHE_HOME="${repo}/target/bundle-tools-cache"
  local tools="${XDG_CACHE_HOME}/tauri"
  rm -rf "${tools}"
  mkdir -p "${tools}"
  local entry name url sha
  for entry in "${APPIMAGE_TOOLS[@]}"; do
    read -r name url sha <<<"${entry}"
    fetch_pinned "${url}" "${sha}" "${tools}/${name}"
  done
  # Outside the bundler's cache; the plugin reads LDAI_RUNTIME_FILE from the
  # environment Tauri and linuxdeploy pass on.
  local runtime_dir="${XDG_CACHE_HOME}/appimage-runtime"
  mkdir -p "${runtime_dir}"
  read -r url sha <<<"${APPIMAGE_RUNTIME}"
  fetch_pinned "${url}" "${sha}" "${runtime_dir}/runtime-x86_64"
  export LDAI_RUNTIME_FILE="${runtime_dir}/runtime-x86_64"
}

[[ $# -ge 2 ]] || die "usage: $0 compile <platform> | bundle <platform> <out-dir>"
step="$1"
platform="$2"
case "${BATONLY_UPDATE_CHANNEL:-}" in
  stable | beta) export BATONLY_UPDATE_CHANNEL ;;
  *) die "BATONLY_UPDATE_CHANNEL must be set to 'stable' or 'beta' for a release build, not '${BATONLY_UPDATE_CHANNEL:-}'" ;;
esac
repo="$(cd "$(dirname "$0")/../.." && pwd -P)"

# Resolve <out-dir> now, against the caller's directory, before `cd` below.
out=""
if [[ "${step}" == bundle ]]; then
  [[ $# -eq 3 ]] || die "usage: $0 bundle <platform> <out-dir>"
  mkdir -p "$3"
  out="$(cd "$3" && pwd -P)"
fi

# The release's pinned toolchain, overriding rust-toolchain.toml (as build.sh does).
if [[ -n "${RUST_TOOLCHAIN:-}" ]]; then export RUSTUP_TOOLCHAIN="${RUST_TOOLCHAIN}"; fi

# Where cargo (and so Tauri) puts its output: ${repo}/target, or the folder
# CARGO_TARGET_DIR names (the self-hosted Windows desktop leg keeps one between
# runs: docs/dev/ci-runners.md). Cargo reads the variable itself, and Tauri
# puts the bundle there too. It is taken only as an absolute path: a relative
# one would mean another folder to cargo (it runs in apps/desktop) than to
# this script's checks. The program overlay's externalBin files stay under
# ${repo}/target/bundle-program (place_program): they are copies made on each run.
target_root="${repo}/target"
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  [[ "${CARGO_TARGET_DIR}" == /* || "${CARGO_TARGET_DIR}" =~ ^[A-Za-z]:[/\\] ]] \
    || die "CARGO_TARGET_DIR must be an absolute path, not '${CARGO_TARGET_DIR}'"
  target_root="${CARGO_TARGET_DIR}"
  while [[ "${target_root}" == *[/\\] ]]; do target_root="${target_root%[/\\]}"; done
  [[ -n "${target_root}" && ! "${target_root}" =~ ^[A-Za-z]:$ ]] || die "CARGO_TARGET_DIR must not be the root folder"
  export CARGO_TARGET_DIR="${target_root}"
fi

# Tauri takes --bundles as one comma-separated value.
# shellcheck disable=SC2054
case "${platform}" in
  macos-universal)
    target=(--target universal-apple-darwin)
    bundles=(--bundles app,dmg)
    bundle_dir="${target_root}/universal-apple-darwin/release/bundle"
    app_bin="${target_root}/universal-apple-darwin/release/batonly-desktop"
    ;;
  linux-x86_64)
    target=()
    bundles=(--bundles appimage,deb)
    bundle_dir="${target_root}/release/bundle"
    app_bin="${target_root}/release/batonly-desktop"
    ;;
  windows-x86_64)
    target=()
    bundles=(--bundles msi)
    bundle_dir="${target_root}/release/bundle"
    app_bin="${target_root}/release/batonly-desktop.exe"
    ;;
  *) die "unknown platform ${platform}" ;;
esac

cd "${repo}/apps/desktop"

case "${step}" in
  compile)
    place_program
    pnpm install --frozen-lockfile
    pnpm tauri build ${target[@]+"${target[@]}"} ${config[@]+"${config[@]}"} --no-bundle -- --locked
    check_app_channel "${app_bin}"
    ;;

  bundle)
    # Only this run's channel file may be in <out-dir>: none from an earlier
    # run if this one stops, and none at all off Windows.
    rm -f "${out}/${WINDOWS_CHANNEL_FILE}"
    [[ -f "${app_bin}" ]] || die "no compiled app at ${app_bin}: run '$0 compile ${platform}' first, or put its output there"
    [[ -d node_modules ]] || die "no node_modules in apps/desktop: run 'pnpm install --frozen-lockfile' (compile does) first"
    check_app_channel "${app_bin}"
    place_program
    # Linux: with every tool pinned in place, bundling needs no network.
    # Point every proxy variable at a closed local port, so a download that
    # slips past the pins (say a new bundler or appimagetool ignoring the
    # pinned runtime) fails the build instead of fetching unchecked code.
    offline=()
    if [[ "${platform}" == linux-x86_64 ]]; then
      pin_appimage_tools
      dead="http://127.0.0.1:9"
      offline=(env -u no_proxy -u NO_PROXY
        "http_proxy=${dead}" "https_proxy=${dead}" "all_proxy=${dead}"
        "HTTP_PROXY=${dead}" "HTTPS_PROXY=${dead}" "ALL_PROXY=${dead}"
        npm_config_update_notifier=false)
      # Tauri hides linuxdeploy's output unless verbose.
      bundles+=(--verbose)
    fi
    # No installer from an earlier run: a kept target folder (CARGO_TARGET_DIR)
    # may still hold last run's, and the find below takes every one it sees.
    rm -rf "${bundle_dir}"
    # macOS: `hdiutil create` sometimes fails with "Resource busy" on CI runners
    # (Spotlight or XProtect holding the new image), so retry there.
    attempts=1
    [[ "${platform}" == macos-universal ]] && attempts=3
    for attempt in $(seq 1 "${attempts}"); do
      if ${offline[@]+"${offline[@]}"} pnpm tauri bundle ${target[@]+"${target[@]}"} ${config[@]+"${config[@]}"} "${bundles[@]}"; then
        break
      fi
      [[ ${attempt} -lt ${attempts} ]] || die "tauri bundle failed ${attempts} times"
      printf 'tauri bundle failed (attempt %s of %s); retrying in 10 s\n' "${attempt}" "${attempts}" >&2
      # A failed hdiutil run can leave its image mounted, which breaks the next try.
      for vol in /Volumes/Batonly*; do
        [[ -d "${vol}" ]] && hdiutil detach -force "${vol}" >/dev/null 2>&1 || true
      done
      sleep 10
    done

    found=0
    while IFS= read -r -d '' f; do
      cp "${f}" "${out}/"
      found=$((found + 1))
    done < <(find "${bundle_dir}" -maxdepth 2 -type f \( -name '*.dmg' -o -name '*.AppImage' -o -name '*.deb' -o -name '*.msi' \) -print0)
    [[ ${found} -gt 0 ]] || die "no installers found under ${bundle_dir}"

    if [[ "${platform}" == windows-x86_64 ]]; then
      # The channel of the app that went into the .msi, for the release
      # scripts (they can't open an .msi). Checked once more: the bundler
      # has had its hands on the app since the check above.
      check_app_channel "${app_bin}"
      printf 'update_channel: %s\n' "${BATONLY_UPDATE_CHANNEL}" >"${out}/${WINDOWS_CHANNEL_FILE}"
      printf 'wrote %s (update_channel: %s)\n' "${WINDOWS_CHANNEL_FILE}" "${BATONLY_UPDATE_CHANNEL}"
    fi

    if [[ "${platform}" == macos-universal ]]; then
      app="$(find "${bundle_dir}/macos" -maxdepth 1 -name '*.app' | head -1)"
      codesign --verify --deep --strict --verbose=2 "${app}"
      # The program is inside, a real file with both architectures, and
      # signed with the app (--deep above checks nested code).
      prog_in_app="${app}/Contents/MacOS/batonly"
      [[ -f "${prog_in_app}" && ! -L "${prog_in_app}" && -x "${prog_in_app}" ]] || die "no batonly program in ${app}/Contents/MacOS"
      archs="$(lipo -archs "${prog_in_app}")"
      [[ " ${archs} " == *" arm64 "* && " ${archs} " == *" x86_64 "* ]] || die "the batonly program in the app is '${archs}', not arm64 and x86_64"
      codesign --verify --strict "${prog_in_app}"
      codesign -dvv "${app}" 2>&1 | grep -E '^(Authority|TeamIdentifier|Signature|Runtime)' || true
      if [[ "${APPLE_SIGNING_IDENTITY:--}" != "-" ]]; then
        # Release: the program inside must carry the hardened runtime and the
        # app's own team (a valid signature alone is also true of an ad-hoc
        # one, and notarization is not the only thing to rely on).
        prog_info="$(codesign -dvv "${prog_in_app}" 2>&1)"
        app_info="$(codesign -dvv "${app}" 2>&1)"
        [[ "${prog_info}" =~ flags=0x[0-9a-f]+\([^\)]*runtime ]] || die "the batonly program in the app is not signed with the hardened runtime"
        prog_team="$(printf '%s\n' "${prog_info}" | sed -n 's/^TeamIdentifier=//p' | head -1)"
        app_team="$(printf '%s\n' "${app_info}" | sed -n 's/^TeamIdentifier=//p' | head -1)"
        [[ -n "${app_team}" && "${prog_team}" == "${app_team}" ]] || die "the batonly program in the app is signed by team '${prog_team}', not the app's '${app_team}'"
        # Release: the app must be notarized and stapled, and Gatekeeper must accept it.
        xcrun stapler validate "${app}"
        # Require "Notarized", not just "accepted": with Gatekeeper disabled on a
        # runner, spctl accepts anything ("override=security disabled").
        verdict="$(spctl --assess --verbose=2 --type execute "${app}" 2>&1)" || die "Gatekeeper rejected the app: ${verdict}"
        printf '%s\n' "${verdict}"
        [[ "${verdict}" == *"source=Notarized Developer ID"* ]] || die "Gatekeeper doesn't report the app as notarized"
      fi
      # The updater's package for macOS: the signed (and, for a release,
      # notarized and stapled) app as a .tar.gz, named after the .dmg.
      dmg="$(find "${out}" -maxdepth 1 -name 'Batonly_*_universal.dmg' | head -1)"
      [[ -n "${dmg}" ]] || die "no Batonly_*_universal.dmg in ${out}"
      if [[ "${APPLE_SIGNING_IDENTITY:--}" != "-" ]]; then
        # The .dmg itself is notarized and stapled too (#264): Tauri signs it
        # but doesn't notarize it, and Gatekeeper's offline check of a .dmg
        # needs the ticket in the file. Nothing changes the .dmg after this
        # (the checksums are made later, in the package job).
        : "${APPLE_API_KEY:?missing}" "${APPLE_API_ISSUER:?missing}" "${APPLE_API_KEY_PATH:?missing}"
        notary=(--key "${APPLE_API_KEY_PATH}" --key-id "${APPLE_API_KEY}" --issuer "${APPLE_API_ISSUER}")
        notary_dir="$(mktemp -d)"
        trap 'rm -rf "${notary_dir}"' EXIT
        result="${notary_dir}/notary.json"
        if ! xcrun notarytool submit "${dmg}" "${notary[@]}" --wait --timeout 20m --output-format json >"${result}"; then
          # A timeout or a failed call: the log of the submission, if it got an id.
          id="$(/usr/bin/plutil -extract id raw -o - "${result}" 2>/dev/null || true)"
          [[ -z "${id}" ]] || xcrun notarytool log "${id}" "${notary[@]}" || true
          die "submitting the .dmg for notarization failed"
        fi
        status="$(/usr/bin/plutil -extract status raw -o - "${result}")"
        id="$(/usr/bin/plutil -extract id raw -o - "${result}")"
        printf 'dmg notarization %s: %s\n' "${id}" "${status}"
        if [[ "${status}" != "Accepted" ]]; then
          xcrun notarytool log "${id}" "${notary[@]}" || true
          die "the .dmg's notarization was not accepted"
        fi
        xcrun stapler staple "${dmg}"
        xcrun stapler validate "${dmg}"
        # As for the app: "Notarized", not just "accepted".
        verdict="$(spctl --assess --verbose=2 --type open --context context:primary-signature "${dmg}" 2>&1)" || die "Gatekeeper rejected the .dmg: ${verdict}"
        printf '%s\n' "${verdict}"
        [[ "${verdict}" == *"source=Notarized Developer ID"* ]] || die "Gatekeeper doesn't report the .dmg as notarized"
      fi
      tgz="${dmg%.dmg}.app.tar.gz"
      COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -czf "${tgz}" -C "$(dirname "${app}")" "$(basename "${app}")"
      tar -tzf "${tgz}" >/dev/null
      printf 'updater package %s\n' "$(basename "${tgz}")"
    fi
    ls -l "${out}"
    ;;

  *) die "unknown step ${step}: use compile or bundle" ;;
esac
