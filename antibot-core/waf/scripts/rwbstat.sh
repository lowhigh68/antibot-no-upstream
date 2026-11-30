#!/bin/bash
# Resource-work shadow report.  Reads rotated antibot logs and deduplicates
# cumulative snapshots by domain/resource-shape/60-second bucket.
set -euo pipefail

LOGDIR=${1:-/var/log/antibot}
MARK=${2:-/etc/antibot/rwb.deploy_ts}
[ -d "$LOGDIR" ] || { echo "RWBSTAT_ERROR log directory not found" >&2; exit 2; }
[ -r "$MARK" ] || { echo "RWBSTAT_ERROR marker not readable" >&2; exit 2; }
SINCE=$(tr -d '[:space:]' < "$MARK")
case "$SINCE" in ''|*[!0-9]*) echo "RWBSTAT_ERROR invalid marker" >&2; exit 2;; esac
UNTIL=$(date +%s)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rwbstat.XXXXXX")
RAW="$TMP/raw.tsv"
trap 'rm -rf -- "$TMP"' EXIT HUP INT TERM

emit_logs() {
  local f
  while IFS= read -r -d '' f; do
    case "$f" in *.gz) gzip -cd -- "$f";; *) cat -- "$f";; esac
  done < <(find "$LOGDIR" -maxdepth 1 -type f -name 'antibot.log*' \
    -newermt "@$SINCE" -print0 | sort -z)
}

emit_logs | LC_ALL=C awk -v since="$SINCE" -v until="$UNTIL" '
function v(k) { return (k in f) ? f[k] : "-" }
{
  delete f
  for (i=1;i<=NF;i++) { p=index($i,"="); if (p>1) {
    k=substr($i,1,p-1); if (!(k in f)) f[k]=substr($i,p+1)
  }}
  ts=v("ts")+0; w=v("rwb"); n=v("rwbn"); b=v("rwbb")
  if (ts<since || ts>until) next
  if (w !~ /^[0-9]+([.][0-9]+)?$/ || n !~ /^[0-9]+$/ || b !~ /^[0-9]+$/) next
  rid=v("rwbid"); if (rid=="-" || rid=="") next
  dom=v("domain"); bucket=int(ts/60)
  key=dom SUBSEP rid SUBSEP bucket
  # A line is a cumulative snapshot.  Keep the largest one per resource and
  # bucket so rotated files and repeated log writes cannot multiply the work.
  if (!(key in maxw) || w+0 > maxw[key]+0) {
    maxw[key]=w+0; maxn[key]=n+0; maxb[key]=b+0
    maxu[key]=v("rwbu")+0; share[key]=v("rwbus")
    outdom[key]=dom; outrid[key]=rid; outbucket[key]=bucket
  }
}
END {
  for (key in maxw)
    print maxw[key],maxn[key],maxb[key],maxu[key],share[key],outdom[key],outrid[key],outbucket[key]
}' > "$RAW"

echo "=== RWB DISTRIBUTION ==="
echo "since=$SINCE until=$UNTIL"
echo "dedupe_key=domain+rwbid+bucket60"
echo "rows=$(wc -l < "$RAW" | tr -d ' ')"
awk '
  {a[NR]=$1; u[NR]=$4; s[NR]=$5}
  END {if(!NR) {print "samples=0"; exit}
    n=NR; p50=int((n*50+99)/100); p95=int((n*95+99)/100); p99=int((n*99+99)/100)
    printf "samples=%d p50=%s p95=%s p99=%s max=%s\n",n,a[p50],a[p95],a[p99],a[n]
  }' < <(sort -n "$RAW")
echo "--- TOP RESOURCES BY WORK ---"
sort -nr -k1,1 "$RAW" | head -20
echo "RWBSTAT_OK"
