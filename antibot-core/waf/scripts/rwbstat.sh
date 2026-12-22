#!/bin/bash
# Resource-work shadow report.  Reads rotated antibot logs and deduplicates
# cumulative snapshots by domain/resource-shape/60-second bucket.
set -euo pipefail

LOGDIR=${1:-/var/log/antibot}
MARK=${2:-/etc/antibot/rwb.deploy_ts}
SITE=${RWB_SITE:-}
RESOURCE=${RWB_RESOURCE:-}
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

emit_logs | LC_ALL=C awk -v since="$SINCE" -v until="$UNTIL" \
  -v site="$SITE" -v resource="$RESOURCE" -v audit="$TMP/audit" '
function v(k) { return (k in f) ? f[k] : "-" }
function canonical(s) { s=tolower(s); sub(/[.]$/, "", s); sub(/^www[.]/, "", s); return s }
{
  # Reject old/unrelated lines BEFORE tokenizing hundreds of telemetry fields.
  # Reading a large current log is cheap; splitting every historical line is not.
  if (!match($0, /(^|[[:space:]])ts=[0-9]+([[:space:]]|$)/)) next
  rawts=substr($0,RSTART,RLENGTH); sub(/^[^=]*=/,"",rawts)
  if (rawts+0<since || rawts+0>until) next
  if (resource!="" && !index($0,"rwbid=" resource)) next
  if (site!="") {
    if (!match($0, /(^|[[:space:]])domain=[^[:space:]]+/)) next
    rawdom=substr($0,RSTART,RLENGTH); sub(/^[^=]*=/,"",rawdom)
    if (canonical(rawdom)!=canonical(site)) next
  }
  delete f
  for (i=1;i<=NF;i++) { p=index($i,"="); if (p>1) {
    k=substr($i,1,p-1); if (!(k in f)) f[k]=substr($i,p+1)
  }}
  ts=v("ts")+0; w=v("rwb"); n=v("rwbn"); b=v("rwbb")
  if (ts<since || ts>until) next
  if (site!="" && canonical(v("domain"))!=canonical(site)) next
  if (resource!="" && v("rwbid")!=resource) next
  if (v("rwbid")=="-" || v("rwbid")=="") next
  rows++; modes[v("rwbmode")]++; selections[v("rwbsel")]++
  if (v("rwbwould")=="true") would++
  if (v("rwbreject")=="true" && v("reason")=="dynamic_guard:resource_work_budget") {
    rejected++
    if (v("dgactual")=="429") rejected429++
    if (v("dgup")=="-" && ("dgup" in f)) no_upstream++
    # rwbev contains repeated ck/ap/v keys. Read its own bounded span rather
    # than the first global ck/ap/v field or an inherited richness value.
    if (match($0, /rwbev=[^ ]+ ckn=[^ ]+ ap=[^ ]+ v=[^ ]+/)) {
      evidence=substr($0,RSTART,RLENGTH)
      if (evidence ~ /(^|[ =])(ck|ap|v)=true([ ]|$)/) protected_rejected++
    } else missing_evidence++
  }
  if (v("rwbreject")=="true" && v("reason")!="dynamic_guard:resource_work_budget") inconsistent++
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
  print "=== RWB OUTCOMES (REQUEST ROWS) ===" > audit
  printf "request_rows=%d would=%d actual_reject=%d reject_429=%d no_upstream=%d\n", \
    rows,would,rejected,rejected429,no_upstream > audit
  printf "protected_rejected=%d missing_reject_evidence=%d inconsistent_reject=%d\n", \
    protected_rejected,missing_evidence,inconsistent > audit
  for (m in modes) printf "mode[%s]=%d\n",m,modes[m] > audit
  for (s in selections) printf "selection[%s]=%d\n",s,selections[s] > audit
  for (key in maxw)
    print maxw[key],maxn[key],maxb[key],maxu[key],share[key],outdom[key],outrid[key],outbucket[key]
}' > "$RAW"

echo "=== RWB DISTRIBUTION ==="
echo "since=$SINCE until=$UNTIL"
[ -z "$SITE$RESOURCE" ] || echo "filter_site=$SITE filter_resource=$RESOURCE"
echo "dedupe_key=domain+rwbid+bucket60"
echo "rows=$(wc -l < "$RAW" | tr -d ' ')"
awk '
  {a[NR]=$1; u[NR]=$4; s[NR]=$5}
  END {if(!NR) {print "samples=0"; exit}
    n=NR; p50=int((n*50+99)/100); p95=int((n*95+99)/100); p99=int((n*99+99)/100)
    printf "samples=%d p50=%s p95=%s p99=%s max=%s\n",n,a[p50],a[p95],a[p99],a[n]
  }' < <(sort -n "$RAW")
echo "--- TOP RESOURCES BY WORK ---"
sort -nr -k1,1 "$RAW" | sed -n '1,20p'
cat "$TMP/audit"
echo "RWBSTAT_OK"
