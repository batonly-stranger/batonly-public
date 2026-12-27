#!/usr/bin/env bash
# Download one https URL to a file within a time limit for everything (#1370).
# Usage: download.sh URL OUTPUT SECONDS
#
# A try that stays under 100 KB/s for 30 s, loses its connection or times out
# is dropped, and the next try asks only for the missing bytes (-C -). HTTP
# 5xx, 408 and 429 are tried again; any other HTTP error stops at once. When
# the server does not take the resume (curl 33, HTTP 416), the file is
# started once more from empty. Each try gets what is left of SECONDS, so the
# whole download never takes longer. https only, redirects included. This
# script only downloads: the caller checks the checksum before using the file.
# After a failure, the part that was fetched stays in the job's temp folder
# and is never used.
set -uo pipefail
[ "$#" -eq 3 ] || { echo "usage: download.sh URL OUTPUT SECONDS" >&2; exit 2; }
url=$1 out=$2 limit=$3
end=$((SECONDS + limit))
restarted=0
rm -f -- "$out"
while :; do
  left=$((end - SECONDS))
  if [ "$left" -le 0 ]; then
    echo "download.sh: not done after ${limit} s: $url" >&2
    exit 28
  fi
  rc=0
  code=$(curl -q -fL --no-progress-meter --proto '=https' --proto-redir '=https' \
    --connect-timeout 30 --speed-limit 100000 --speed-time 30 --max-time "$left" \
    -C - -w '%{http_code}' -o "$out" -- "$url") || rc=$?
  [ "$rc" -eq 0 ] && exit 0
  if [ "$rc" -eq 33 ] || { [ "$rc" -eq 22 ] && [ "$code" = 416 ]; }; then
    # The server would not resume: once, start again from an empty file.
    [ "$restarted" -eq 0 ] || { echo "download.sh: resume refused again: $url" >&2; exit "$rc"; }
    restarted=1
    rm -f -- "$out"
    echo "download.sh: the server did not resume; starting again from empty" >&2
    continue
  fi
  case "$rc:$code" in
    22:5??|22:408|22:429) ;;               # the server asks us to come back
    6:*|7:*|16:*|18:*|28:*|35:*|52:*|55:*|56:*|92:*) ;; # stall, lost connection, timeout
    *) echo "download.sh: curl exit $rc (HTTP $code), not tried again: $url" >&2; exit "$rc" ;;
  esac
  echo "download.sh: curl exit $rc (HTTP $code), trying again for the missing bytes" >&2
  if [ $((end - SECONDS)) -gt 5 ]; then sleep 5; fi
done
