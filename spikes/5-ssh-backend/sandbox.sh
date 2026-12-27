#!/usr/bin/env bash
# Start/stop the fake "A's sandbox" sshd container on 127.0.0.1:18820.
# `AcceptEnv *` is deliberate: it lets the spike see which env vars a runtime
# tries to forward (SendEnv) into the SSH session.
set -euo pipefail
cd "$(dirname "$0")"
ST=.state; IMG=batonly-spike5-sshd; CT=batonly-spike5-sshd
case "${1:-up}" in
  up)
    mkdir -p "$ST"
    [ -f "$ST/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C spike5 -f "$ST/id_ed25519"
    ctx=$(mktemp -d); cp Dockerfile "$ctx/"; cp "$ST/id_ed25519.pub" "$ctx/authorized_keys"
    docker build -q -t "$IMG" "$ctx" >/dev/null; rm -rf "$ctx"
    docker rm -f "$CT" >/dev/null 2>&1 || true
    docker run -d --name "$CT" --hostname a-sandbox -p 127.0.0.1:18820:22 "$IMG" >/dev/null
    sleep 1
    ssh-keyscan -p 18820 127.0.0.1 2>/dev/null > "$ST/known_hosts"
    ssh -F /dev/null -i "$ST/id_ed25519" -o UserKnownHostsFile="$ST/known_hosts" -o IdentitiesOnly=yes \
        -o BatchMode=yes -p 18820 sandbox@127.0.0.1 'echo ok from $(hostname)'
    ;;
  up2) # a second "A sandbox" (another task) on 127.0.0.1:18829, same key
    docker rm -f "$CT-2" >/dev/null 2>&1 || true
    docker run -d --name "$CT-2" --hostname a-sandbox-2 -p 127.0.0.1:18829:22 "$IMG" >/dev/null
    sleep 1
    ssh-keyscan -p 18829 127.0.0.1 2>/dev/null >> "$ST/known_hosts"
    ssh -F /dev/null -i "$ST/id_ed25519" -o UserKnownHostsFile="$ST/known_hosts" -o IdentitiesOnly=yes \
        -o BatchMode=yes -p 18829 sandbox@127.0.0.1 'echo ok from $(hostname)'
    ;;
  down) docker rm -f "$CT" "$CT-2" >/dev/null 2>&1 || true; docker rmi "$IMG" >/dev/null 2>&1 || true ;;
  logs) docker logs "$CT" ;;
  *) echo "usage: $0 up|down|logs" >&2; exit 2 ;;
esac
