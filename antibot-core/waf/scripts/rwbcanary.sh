#!/bin/bash
# Short rolling canary report; never writes deployment markers. Bash only,
# including on hosts whose /tmp is noexec (the temporary file is DATA).
set -euo pipefail
MINUTES=${1:-30}
LOGDIR=${2:-/var/log/antibot}
export RWB_SITE=${3:-dichthuatsaigon.net}
export RWB_RESOURCE=${4:-ac656eb65c49acc3}
case "$MINUTES" in ''|*[!0-9]*) echo 'RWBCANARY_ERROR minutes must be 1..1440' >&2; exit 2;; esac
if [ "${#MINUTES}" -gt 4 ] || [ "$MINUTES" -lt 1 ] || [ "$MINUTES" -gt 1440 ]; then
    echo 'RWBCANARY_ERROR minutes must be 1..1440' >&2; exit 2
fi
MARK=$(mktemp "${TMPDIR:-/tmp}/rwbcanary.XXXXXX")
trap 'rm -f -- "$MARK"' EXIT
printf '%s\n' "$(( $(date +%s) - 10#$MINUTES * 60 ))" > "$MARK"
printf 'node=%s rolling_minutes=%s\n' "$(hostname)" "$MINUTES"
bash "$(dirname "$0")/rwbstat.sh" "$LOGDIR" "$MARK"
