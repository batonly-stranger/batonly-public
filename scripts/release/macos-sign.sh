#!/usr/bin/env bash
# Sign and notarize the macOS release binaries (#19). See docs/dev/releases.md.
#
# Usage: scripts/release/macos-sign.sh <dir>
#   Signs every Mach-O binary in <dir> in place with the hardened runtime and a
#   secure timestamp, verifies the signatures, then notarizes them as one zip.
#
# Credentials come only from the environment (GitHub "release" environment secrets):
#   APPLE_CERTIFICATE_P12_BASE64  Developer ID Application certificate + key, base64 .p12
#   APPLE_CERTIFICATE_PASSWORD    password of that .p12
#   APPLE_SIGNING_IDENTITY        e.g. "Developer ID Application: Name (TEAMID)"
#   APPLE_API_KEY_P8_BASE64       App Store Connect API key (.p8), base64, for notarytool
#   APPLE_API_KEY_ID              its key ID
#   APPLE_API_ISSUER_ID           its issuer ID
#
# Dry run: APPLE_SIGNING_IDENTITY=- signs ad hoc and skips the keychain and
# notarization. That checks the script and the binaries, not Apple's side.
#
# Bare command-line binaries can't be stapled; Gatekeeper looks the notarization
# ticket up online on first run. The desktop app (#15) ships as a .app in a .dmg,
# which is stapled.
set -euo pipefail

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

[[ $# -eq 1 && -d "$1" ]] || die "usage: $0 <dir>"
dir="$(cd "$1" && pwd -P)"
[[ "$(uname -s)" == "Darwin" ]] || die "macOS only"
: "${APPLE_SIGNING_IDENTITY:?set APPLE_SIGNING_IDENTITY (or - for an ad hoc dry run)}"

bins=()
for f in "${dir}"/*; do
  [[ -f "${f}" && ! -L "${f}" ]] || continue
  file -b "${f}" | grep -q 'Mach-O' && bins+=("${f}")
done
[[ ${#bins[@]} -gt 0 ]] || die "no Mach-O binaries in ${dir}"

work="$(mktemp -d)"
keychain=""
cleanup() {
  if [[ -n "${keychain}" ]]; then
    security delete-keychain "${keychain}" >/dev/null 2>&1 || true
  fi
  rm -rf "${work}"
}
trap cleanup EXIT

adhoc=false
[[ "${APPLE_SIGNING_IDENTITY}" == "-" ]] && adhoc=true

if ! ${adhoc}; then
  : "${APPLE_CERTIFICATE_P12_BASE64:?missing}" "${APPLE_CERTIFICATE_PASSWORD:?missing}"
  : "${APPLE_API_KEY_P8_BASE64:?missing}" "${APPLE_API_KEY_ID:?missing}" "${APPLE_API_ISSUER_ID:?missing}"

  log "importing the signing certificate into a temporary keychain"
  keychain="${work}/release.keychain-db"
  kc_pass="$(openssl rand -base64 24)"
  security create-keychain -p "${kc_pass}" "${keychain}"
  security set-keychain-settings -lut 900 "${keychain}"
  security unlock-keychain -p "${kc_pass}" "${keychain}"
  printf '%s' "${APPLE_CERTIFICATE_P12_BASE64}" | base64 --decode >"${work}/cert.p12"
  security import "${work}/cert.p12" -k "${keychain}" -P "${APPLE_CERTIFICATE_PASSWORD}" \
    -T /usr/bin/codesign >/dev/null
  rm -f "${work}/cert.p12"
  security set-key-partition-list -S apple-tool:,apple: -s -k "${kc_pass}" "${keychain}" >/dev/null
  # Search this keychain first, and keep the user's keychains after it.
  existing=()
  while IFS= read -r k; do existing+=("$(echo "${k}" | tr -d ' "')"); done < <(security list-keychains -d user)
  security list-keychains -d user -s "${keychain}" ${existing[@]+"${existing[@]}"}
  unset kc_pass
fi

sign_args=(--force --sign "${APPLE_SIGNING_IDENTITY}" --options runtime)
if ${adhoc}; then
  sign_args+=(--timestamp=none)
else
  sign_args+=(--timestamp --keychain "${keychain}")
fi

for b in "${bins[@]}"; do
  log "codesign $(basename "${b}")"
  codesign "${sign_args[@]}" "${b}"
  codesign --verify --strict --verbose=2 "${b}"
  if ! ${adhoc}; then
    codesign -dvv "${b}" 2>&1 | grep -E '^(Authority|TeamIdentifier|Timestamp|Runtime)' || true
  fi
done

if ${adhoc}; then
  log "ad hoc dry run: skipping notarization"
  exit 0
fi

log "submitting to Apple's notary service"
key="${work}/AuthKey.p8"
printf '%s' "${APPLE_API_KEY_P8_BASE64}" | base64 --decode >"${key}"
notary=(--key "${key}" --key-id "${APPLE_API_KEY_ID}" --issuer "${APPLE_API_ISSUER_ID}")

# notarytool takes one archive: copy the signed binaries into a folder and zip it.
mkdir "${work}/batonly"
cp -p "${bins[@]}" "${work}/batonly/"
zip="${work}/notarize.zip"
/usr/bin/ditto -c -k --keepParent "${work}/batonly" "${zip}"

result="${work}/notary.json"
xcrun notarytool submit "${zip}" "${notary[@]}" --wait --timeout 30m --output-format json >"${result}"
status="$(/usr/bin/plutil -extract status raw -o - "${result}")"
id="$(/usr/bin/plutil -extract id raw -o - "${result}")"
log "notarization ${id}: ${status}"
if [[ "${status}" != "Accepted" ]]; then
  xcrun notarytool log "${id}" "${notary[@]}" || true
  die "notarization was not accepted"
fi
