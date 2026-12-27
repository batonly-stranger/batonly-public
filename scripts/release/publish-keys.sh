# shellcheck shell=bash
# The release key checks of publish-update.yml (#263, docs/dev/releases.md
# "Key rotation"), sourced by its steps so test_release_publish.py can run
# them against a fake `gh`. Run from the repository root (main's checkout).
# Bash 3.2 or later: every failure is checked explicitly, so a caller's
# `|| ...` (which switches off `set -e` inside a function) changes nothing.
#
# Environment: TAG (vX.Y.Z), GITHUB_REPOSITORY, RETIRED_SIGNING (true or
# false: the workflow's retired_signing input), RUNNER_TEMP (where the
# working files go; a new temporary directory without it).
# Optional, for a run in another repository than the code's (the ops repo's
# publish-update, R35): CODE_REPO (owner/name of the repository whose tag,
# branches and key files are read; default GITHUB_REPOSITORY) and TAG_COMMIT
# (the 40-hex commit the release was signed for: used instead of reading the
# tag, which does not exist yet; the commit must exist in CODE_REPO).

# keys_work: sets `work`, an empty directory for this run's working files.
keys_work() {
  if [[ -n "${RUNNER_TEMP:-}" ]]; then
    work="${RUNNER_TEMP}/publish-keys"
    if ! rm -rf "${work}" || ! mkdir -p "${work}"; then return 1; fi
  else
    work="$(mktemp -d)" || return 1
  fi
}

# find_signing_key: sets `pub`, the file the release is verified with
# (keyset.py signing-key: signing.pub, else minisign.pub). A signing.pub that
# names a retired key passes only with RETIRED_SIGNING=true (a planned
# rotation's first release, signed by the key it retires), and that input
# set for any other signing key stops the run, so it is never left on. A
# signing.pub that names the standby key never passes here (no workflow lets
# the standby sign; see keyset.py). signing-time.py guard accepts either
# key, so the verify step runs this before anything else.
find_signing_key() {
  local kid work
  pub=""
  case "${RETIRED_SIGNING:-}" in
    true | false) ;;
    *)
      echo "::error::RETIRED_SIGNING must be true or false (got '${RETIRED_SIGNING:-}')"
      return 1
      ;;
  esac
  keys_work || return 1
  if pub="$(python3 -I scripts/release/keyset.py signing-key scripts/release 2>"${work}/keyset-err.txt")"; then
    if [[ "${RETIRED_SIGNING}" == true ]]; then
      echo "::error::retired_signing is set, but the signing key ${pub} isn't a retired key: run without it"
      return 1
    fi
  elif [[ "${RETIRED_SIGNING}" == true ]] \
    && pub="$(python3 -I scripts/release/keyset.py signing-key scripts/release --allow-retired-signing)"; then
    echo "::notice::retired_signing: ${pub} names a key in minisign-retired.pub; a planned rotation's release signed by the key it retires (docs/dev/releases.md, Planned rotation)"
  else
    cat "${work}/keyset-err.txt" >&2
    echo "::error::the release key files in scripts/release aren't a valid set (docs/dev/releases.md, Key rotation)"
    return 1
  fi
  if ! kid="$(python3 -I scripts/release/keyset.py key-id "${pub}")"; then
    echo "::error::couldn't read the key ID of ${pub}"
    return 1
  fi
  echo "signing key: ${pub} (key ID ${kid})"
}

# resolve_tag: sets `tag_sha`, the commit ${TAG} names now. Every later read
# of the tag (the branch comparison, the key files) uses this commit, so a
# tag moved in between is not followed.
resolve_tag() {
  tag_sha=""
  local ref="refs/tags/${TAG}"
  if [[ -n "${TAG_COMMIT:-}" ]]; then
    if [[ ! "${TAG_COMMIT}" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
      echo "::error::TAG_COMMIT must be a full lowercase commit id"
      return 1
    fi
    ref="${TAG_COMMIT}"
  fi
  if ! tag_sha="$(gh api "repos/${CODE_REPO:-${GITHUB_REPOSITORY}}/commits/${ref}" --jq .sha </dev/null)"; then
    echo "::error::couldn't resolve ${TAG} to a commit"
    return 1
  fi
  if [[ -n "${TAG_COMMIT:-}" && "${tag_sha}" != "${TAG_COMMIT}" ]]; then
    echo "::error::${TAG_COMMIT} resolved to ${tag_sha}"
    return 1
  fi
  if [[ ! "${tag_sha}" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
    echo "::error::${TAG} resolved to '${tag_sha}', not a commit id"
    return 1
  fi
  echo "${TAG} is commit ${tag_sha}"
}

# verify_tag_keys <rel-dir>: the key files at ${tag_sha} (resolve_tag) must
# be main's (keyset.py same-keys over TAG_FILES), and <rel-dir>/minisign.pub,
# the release's copy, must be the signing key `pub` (keyset.py release-key);
# it is then deleted (the checkout's copy is published instead). The tag's
# scripts/release is read as one git tree (keyset.py tag-tree): a name
# missing from it is a file the tag doesn't have, any other key file name
# (`Minisign-next.pub`) or a key file that isn't a regular file (a symlink)
# stops the run, and so does any API error: nothing is read as absent
# because a call failed.
verify_tag_keys() {
  local rel="$1" sha name work
  local flags=()
  if [[ "${RETIRED_SIGNING}" == true ]]; then flags=(--allow-retired-signing); fi
  if [[ ! "${tag_sha:-}" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
    echo "::error::verify_tag_keys runs after resolve_tag"
    return 1
  fi
  keys_work || return 1
  if ! mkdir "${work}/tag-keys"; then return 1; fi
  if ! gh api "repos/${CODE_REPO:-${GITHUB_REPOSITORY}}/git/trees/${tag_sha}:scripts/release" </dev/null >"${work}/tag-tree.json"; then
    echo "::error::couldn't list scripts/release at ${TAG} (${tag_sha})"
    return 1
  fi
  if ! python3 -I scripts/release/keyset.py tag-tree "${work}/tag-tree.json" >"${work}/tag-blobs.txt"; then
    echo "::error::the key files at ${TAG} can't be read as main's (the message is above)"
    return 1
  fi
  while read -r sha name; do
    # </dev/null: nothing in the loop may read the list.
    if ! gh api "repos/${CODE_REPO:-${GITHUB_REPOSITORY}}/git/blobs/${sha}" </dev/null >"${work}/tag-blob.json" \
      || ! python3 -I scripts/release/keyset.py tag-blob "${work}/tag-blob.json" "${sha}" "${work}/tag-keys/${name}" </dev/null; then
      echo "::error::couldn't read scripts/release/${name} at ${TAG}"
      return 1
    fi
  done <"${work}/tag-blobs.txt"
  if ! python3 -I scripts/release/keyset.py same-keys scripts/release "${work}/tag-keys"; then
    echo "::error::the key files at ${TAG} aren't main's"
    return 1
  fi
  if ! python3 -I scripts/release/keyset.py release-key scripts/release "${rel}/minisign.pub" ${flags[@]+"${flags[@]}"}; then
    echo "::error::the release's minisign.pub isn't the signing key ${pub}"
    return 1
  fi
  rm "${rel}/minisign.pub" || return 1
}
