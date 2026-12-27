#!/usr/bin/env bash
# Install OpenClaw into a prefix for the runtime contract tests (#45).
#
#   scripts/contract/install-openclaw.sh <pinned|latest|VERSION> <PREFIX>
#
# Puts a portable Node in PREFIX/node, the npm package in PREFIX/pkg and a
# wrapper at PREFIX/bin/openclaw that runs it on that Node; writes the
# resolved version to PREFIX/VERSION. Everything (npm cache included) stays
# under PREFIX: nothing is installed globally and nothing is written to
# ~/.openclaw or ~/.npm. Then run the suite with
#   BATONLY_CONTRACT_OPENCLAW=PREFIX cargo test -p batonly-connector --test contract_openclaw
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=versions.env
source "$HERE/versions.env"
want="${1:?usage: $0 <pinned|latest|VERSION> <PREFIX>}"
prefix="${2:?usage: $0 <pinned|latest|VERSION> <PREFIX>}"
mkdir -p "$prefix"
prefix="$(cd "$prefix" && pwd -P)"
case "$prefix" in
  "$HOME"|"$HOME/.openclaw"|"$HOME/.openclaw/"*|/usr|/usr/*|/opt/homebrew|/opt/homebrew/*)
    echo "refusing to install into $prefix" >&2; exit 2 ;;
esac

export npm_config_cache="$prefix/.npm-cache"
export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false

case "$(uname -s)" in Darwin) os=darwin ;; Linux) os=linux ;; *) echo "unsupported OS" >&2; exit 2 ;; esac
case "$(uname -m)" in x86_64|amd64) arch=x64 ;; arm64|aarch64) arch=arm64 ;; *) echo "unsupported arch" >&2; exit 2 ;; esac

if [ ! -x "$prefix/node/bin/node" ]; then
  tgz="node-$NODE_VERSION-$os-$arch.tar.gz"
  # The tarball's SHA-256 is committed in versions.env, one per platform; a
  # checksum file downloaded next to the tarball would prove nothing about it.
  sum_var="NODE_SHA256_${os}_${arch}"
  sum="${!sum_var:-}"
  [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || {
    echo "versions.env has no SHA-256 ($sum_var) for $tgz" >&2; exit 2; }
  tmp="$(mktemp -d "$prefix/.dl.XXXXXX")"
  curl -fsSL -o "$tmp/$tgz" "https://nodejs.org/dist/$NODE_VERSION/$tgz"
  if command -v sha256sum >/dev/null; then
    echo "$sum  $tmp/$tgz" | sha256sum -c -
  else
    echo "$sum  $tmp/$tgz" | shasum -a 256 -c -
  fi
  mkdir -p "$prefix/node"
  tar xzf "$tmp/$tgz" -C "$prefix/node" --strip-components 1
  rm -rf "$tmp"
fi
export PATH="$prefix/node/bin:$PATH"

case "$want" in
  pinned) version="$OPENCLAW_PINNED" ;;
  latest) version="$(npm view openclaw@latest version)" ;;
  *) version="$want" ;;
esac
[[ "$version" =~ ^[0-9A-Za-z.+-]+$ ]] || { echo "bad version: $version" >&2; exit 2; }

mkdir -p "$prefix/pkg"
installed="$(cat "$prefix/VERSION" 2>/dev/null || true)"
if [ "$installed" != "$version" ] || [ ! -e "$prefix/pkg/node_modules/openclaw/package.json" ]; then
  # Through npm-bounded.sh (#1860): stopped after 5 min without progress or
  # 40 min in all, and tried once more.
  # No package scripts: they would run unreviewed code at install time, and
  # on a fresh install they change neither plugins nor tools (reviewed for
  # 2026.11.3, docs/mvp-decisions.md, #155).
  if [ "$version" = "$OPENCLAW_PINNED" ]; then
    # The pin is reproducible: every transitive dependency from the
    # committed lockfile (openclaw-lock/), with its integrity hash.
    lock="$HERE/openclaw-lock"
    locked="$(node -p 'require(process.argv[1]).packages["node_modules/openclaw"].version' "$lock/package-lock.json")"
    [ "$locked" = "$OPENCLAW_PINNED" ] || {
      echo "openclaw-lock/ pins openclaw $locked, versions.env $OPENCLAW_PINNED: regenerate the lockfile" >&2; exit 2; }
    rm -rf "$prefix/pkg"
    mkdir -p "$prefix/pkg"
    cp "$lock/package.json" "$lock/package-lock.json" "$prefix/pkg/"
    "$HERE/npm-bounded.sh" "openclaw@$version" "$prefix/.npm-logs" "$npm_config_cache" "$prefix/pkg" -- \
      npm ci --prefix "$prefix/pkg" --ignore-scripts
  else
    "$HERE/npm-bounded.sh" "openclaw@$version" "$prefix/.npm-logs" "$npm_config_cache" "$prefix/pkg" -- \
      npm install --prefix "$prefix/pkg" --no-save --ignore-scripts "openclaw@$version"
  fi
fi

entry="$(cd "$prefix/pkg/node_modules/openclaw" && node -p \
  'const b = require("./package.json").bin; typeof b === "string" ? b : b.openclaw')"
mkdir -p "$prefix/bin"
cat > "$prefix/bin/openclaw" <<WRAP
#!/bin/sh
# Written by scripts/contract/install-openclaw.sh: OpenClaw $version on its own Node.
PATH="$prefix/node/bin:\$PATH"; export PATH
exec "$prefix/node/bin/node" "$prefix/pkg/node_modules/openclaw/$entry" "\$@"
WRAP
chmod 755 "$prefix/bin/openclaw"
echo "$version" > "$prefix/VERSION"
echo "OpenClaw $version installed in $prefix (bin/openclaw)"
