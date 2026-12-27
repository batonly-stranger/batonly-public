#!/usr/bin/env bash
# Stop a background process from a workflow step, through the shared signal
# guard (scripts/lib/signal-guard.sh, #734).
#
#   scripts/ci/signal-stop.sh --pidfile FILE NAME [GRACE]
#       The process a pid file names, only while its command line contains NAME
#       (a stale file whose pid was reused is ignored). Removes the file.
#   scripts/ci/signal-stop.sh --name NAME [GRACE]
#       Every process of this user whose name is exactly NAME.
#
# Exit status: 0 stopped (or nothing to stop for --pidfile), 3 nothing named
# NAME was running (--name, like pkill's 1), 1 something refused or survived.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/signal-guard.sh
. "$here/../lib/signal-guard.sh"

usage() { echo "usage: $0 --pidfile FILE NAME [GRACE] | --name NAME [GRACE]" >&2; exit 2; }
[ $# -ge 2 ] || usage
case "$1" in
  --pidfile) [ $# -ge 3 ] || usage; sg_stop_pidfile "$2" "$3" "${4:-10}" ;;
  --name) sg_stop_named "$2" "${3:-10}" ;;
  *) usage ;;
esac
