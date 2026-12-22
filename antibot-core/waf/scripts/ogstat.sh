#!/bin/bash
# Origin-guard shadow report. Read-only; handles current and rotated logs.
# Usage: ogstat.sh [logdir] [marker-file]
set -euo pipefail

LOGDIR=${1:-/var/log/antibot}
MARK=${2:-/etc/antibot/og.deploy_ts}
[ -d "$LOGDIR" ] || { echo "OGSTAT_ERROR log directory not found" >&2; exit 2; }
[ -r "$MARK" ] || { echo "OGSTAT_ERROR marker not readable" >&2; exit 2; }
SINCE=$(tr -d '[:space:]' < "$MARK")
case "$SINCE" in ''|*[!0-9]*) echo "OGSTAT_ERROR invalid marker" >&2; exit 2;; esac
UNTIL=$(date +%s)

emit_logs() {
    local f
    while IFS= read -r -d '' f; do
        case "$f" in
            *.gz) gzip -cd -- "$f" ;;
            *)    cat -- "$f" ;;
        esac
    done < <(find "$LOGDIR" -maxdepth 1 -type f -name 'antibot.log*' \
        -newermt "@$SINCE" -print0 | sort -z)
}

LC_ALL=C emit_logs | awk -v since="$SINCE" -v until="$UNTIL" '
function v(k) { return (k in f) ? f[k] : "-" }
{
    delete f
    for (i=1; i<=NF; i++) {
        p=index($i,"=")
        if (p>1) { k=substr($i,1,p-1); if (!(k in f)) f[k]=substr($i,p+1) }
    }
    ts=v("ts")+0
    if (ts < since || ts > until) next
    if (v("ogwould") == "true") {
        candidates++
        ck=v("ckn")
        if (ck=="true") cktr++
        else if (ck=="false") ckfl++
        else ckun++
        disp=v("sgdisp")
        if (disp=="origin_shadow") {
            shadow++
            if (ck=="false") numerator++
        } else missing_or_other++
    }
}
END {
    if (candidates>0) ratio=numerator/candidates; else ratio=0
    printf "=== ORIGIN GUARD SHADOW ===\n"
    printf "since=%s until=%s\n", since, until
    printf "ogwould=%d\n", candidates+0
    printf "sgdisp_origin_shadow=%d\n", shadow+0
    printf "ckn_true=%d ckn_false=%d ckn_unknown=%d\n", cktr+0, ckfl+0, ckun+0
    printf "numerator_shadow_ckn_false=%d\n", numerator+0
    printf "missing_or_other_disposition=%d\n", missing_or_other+0
    printf "ratio=%.4f (%d/%d)\n", ratio, numerator+0, candidates+0
    if (candidates >= 30 && ratio >= 0.80)
        print "DECISION=eligible_for_enforce_review"
    else if (candidates >= 30)
        print "DECISION=reject_shadow_ratio_below_0.80"
    else
        print "DECISION=insufficient_samples_lt_30"
    print "OGSTAT_OK"
}'
