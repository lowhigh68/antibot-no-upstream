#!/bin/bash
# Read-only P1 report since deployment. Stream logs once; never spool raw log
# rows to disk. Buffer only the aggregate report until ALL input has succeeded.
# rc: 0 = complete report, 1 = observed invariant violation,
#     2 = incomplete/unreadable input or processing failure, 3 = old live schema.
# Usage: bash p1stat.sh [path/to/antibot.log]
set -u -o pipefail

LOG=${1:-/var/log/antibot/antibot.log}
LOGDIR=$(dirname "$LOG")
LOGBASE=$(basename "$LOG")
LIVE=${LIVE:-/usr/local/openresty/nginx/conf/antibot}
STAMP=${STAMP:-/var/log/antibot/.deploy_ts}

die() { printf 'P1STAT_ERROR: %s\n' "$*" >&2; exit 2; }
[ -r "$STAMP" ] || die "khong doc duoc moc deploy: $STAMP"
D=$(tail -n1 "$STAMP") || die "doc moc deploy that bai"
case "$D" in ''|*[!0-9]*) die "moc deploy khong phai epoch: $D";; esac
NOW=$(date +%s) || die "khong doc duoc dong ho"
TREF=$(date -d "@$D" '+%Y-%m-%d %H:%M:%S') || die "moc deploy khong hop le"
[ "$D" -le "$NOW" ] || die "moc deploy nam trong tuong lai"

echo '=== 0. Cua so do ==='
echo "  moc deploy : $D ($TREF) -> $(( (NOW - D) / 60 )) phut truoc"
LG="$LIVE/async/logger.lua"
[ -r "$LG" ] || die "khong doc duoc $LG"
miss=""
for s in iptev ipku held_cookie ideg cbcand cblastn cblasth; do
    grep -q "$s" "$LG" || miss="$miss $s"
done
if [ -n "$miss" ]; then
    echo "  CONG KIEM SAI: $LG thieu:$miss"
    echo '  KHONG in so: can logger co du schema truoc khi do.'
    exit 3
fi
echo '  cong kiem  : OK (iptev ipku held_cookie ideg cbcand cblastn cblasth deu co trong logger.lua)'

# Discovery errors must propagate, not silently become an empty file list.
# Newline-separated paths preserve spaces. Always include the current log.
FILES=$(find "$LOGDIR" -maxdepth 1 -type f -name "$LOGBASE*" -newermt "$TREF" \
    -printf '%T@ %p\n' | sort -n | cut -d' ' -f2-) || die "liet ke log that bai"
have_current=0
while IFS= read -r f; do
    [ "$f" != "$LOG" ] || have_current=1
done <<< "$FILES"
if [ "$have_current" -eq 0 ] && [ -f "$LOG" ]; then
    FILES="${FILES:+$FILES
}$LOG"
fi
[ -n "$FILES" ] || die "khong tim thay log de doc"
printf '  file doc   :'
while IFS= read -r f; do printf ' %s' "${f##*/}"; done <<< "$FILES"
printf '\n'

emit_logs() {
    local f
    while IFS= read -r f; do
        # gzip may emit valid rows before its CRC check fails. Never continue
        # to the next file after such a failure and mask its exit status.
        case "$f" in
            *.gz) gzip -cd -- "$f" || return 2 ;;
            *) cat -- "$f" || return 2 ;;
        esac
    done <<< "$FILES"
}

NODE_LABEL=$(hostname 2>/dev/null || echo unknown)
REPORT=$(emit_logs | LC_ALL=C awk -v since="$D" -v until="$NOW" -v node="$NODE_LABEL" '
function top(a,    n,k,best,mx) {
    for (n=0; n<10; n++) {
        best=""; mx=0
        for (k in a) if (a[k]>mx) { best=k; mx=a[k] }
        if (mx==0) break
        printf "    %-45s %d\n",best,mx
        delete a[best]
    }
}
{
    for (k in v) delete v[k]
    for (i=1; i<=NF; i++) {
        if ($i !~ /^(ts|domain|ip|iptev|ipsv|iptwarm|ideg|gbv|gbhuman|action|reason|cb|cbcand|cblastn|cblasth|cbtrans|cbwould|cbdeg|cbnosample)=/) continue
        p=index($i,"=")
        v[substr($i,1,p-1)]=substr($i,p+1)
    }
    if (v["ts"] !~ /^[0-9]+$/) next
    t=v["ts"]+0
    if (t<since || t>until) next
    rows++
    if (!first || t<first) first=t
    if (t>last) last=t

    e=v["iptev"]; ip=v["ip"]
    if (e!="") {
        tier_rows++; ev[e]++
        if (v["ipsv"]=="true") immune++
        if (v["ipsv"]=="false") not_immune++
        if (v["iptwarm"]=="true") {
            warm++; if (t>last_warm) last_warm=t
        }
        if (ip!="" && ip!="-") {
            if (e=="known") known_ip[ip]=1
            if (e=="rejected" && v["ipsv"]=="false") rejected_ip[ip]=1
        }
        if (e=="rejected") {
            domain=v["domain"]
            if (domain=="" || domain=="-") missing_domain++
            else rejected_domain[domain]++
        }
    }
    if ("ideg" in v) { ideg_rows++; ideg[v["ideg"]]++ }
    if ("gbv" in v) { gb_rows++; gb[v["gbv"]]++ }
    if (v["gbhuman"]=="held_cookie") held++
    if (v["gbhuman"]=="reject") rejected_claim++
    if (v["reason"]=="good_bot_dns_degraded_cap") {
        capped++
        if (v["action"]=="block" || v["action"]=="challenge") cap_bad++
    }

    if (v["cb"]=="") next
    cb_rows++
    cand=v["cbcand"]; lastn=v["cblastn"]; lasth=v["cblasth"]
    if (cand!="" && lastn!="" && lasth!="") schema++
    else missing++
    if (v["cbnosample"]=="false") evaluated++
    else if (v["cbnosample"]=="true") no_sample++
    if (cand!="" && cand!="-") candidates[cand]++
    if (v["cbtrans"]=="closed>open") trips++
    if (v["cbwould"]=="true") would_open++
    if (v["cbdeg"]=="true") degraded++
    fresh=(lasth ~ /^[0-9]+$/ && lasth+0>0)
    if (cand=="set" && !fresh) bad_set++
    if (cand=="confirm" && !fresh) bad_confirm++
}
END {
    printf "  dong sau moc: %d\n",rows
    printf "  thoi gian co du lieu: first_ts=%.0f last_ts=%.0f\n",first,last
    if (!rows) {
        print "  KHONG co dong nao trong cua so; khong ket luan."
        print "P1STAT_OK"
        exit
    }
    print "\n=== 1. P1.1 Tier-2 (chi IP da vuot shared_ua_min) ==="
    printf "  dan so           : %d dong\n",tier_rows
    printf "  bang chung cookie: known=%d legacy=%d rejected=%d none=%d\n",ev["known"],ev["legacy"],ev["rejected"],ev["none"]
    printf "  mien tru Tier-2  : ipsv=true=%d  ipsv=false=%d\n",immune,not_immune
    for (k in known_ip) nk++
    for (k in rejected_ip) nr++
    printf "  IP co bang chung cookie known: %d\n",nk
    printf "  IP khong du bang chung cookie de mien tru (distinct): %d\n",nr
    printf "  con trong grace   : %d dong (lan cuoi ts=%.0f)\n",warm,last_warm
    print "  rejected la bang chung mien tru bi tu choi, KHONG phai request bi chan."
    print "  Cung IP tung co known khong chung minh cung client/phien/domain; can doi chieu action/reason."
    if (ev["rejected"]>0) {
        print "  --- rejected theo domain (khong tu suy ra bot hay chan nham) ---"
        top(rejected_domain)
        if (missing_domain) printf "    (%d dong khong co cot domain=)\n",missing_domain
    }
    print "\n=== 2. P1.0 intelligence degraded (ky vong 0) ==="
    printf "  dong co ideg= : %d / %d\n",ideg_rows,rows
    for (k in ideg) printf "    %-24s %d\n",k,ideg[k]
    print "\n=== 3. P0.2 goodbot verify ==="
    printf "  dong vao lane verify: %d\n",gb_rows
    for (k in gb) printf "    gbv=%-24s %d\n",k,gb[k]
    printf "  gbhuman=held_cookie : %d\n",held
    printf "  gbhuman=reject      : %d\n",rejected_claim
    print "  held_cookie: crawler giu ve verified, nhung lane verified-human da tu choi."
    print "  Can xem action/reason cuoi; so dem nay KHONG chung minh bypass hay cookie bi danh cap."
    print "\n=== 4. P0.2 cap shared-ASN khi DNS degraded ==="
    printf "  capped=%d  violated=%d\n",capped,cap_bad
    if (!capped) print "  CHUA GAP ca cap; khong ket luan cap da duoc kiem chung."
    if (cap_bad) print "  >> FAIL: request da cap van bi block/challenge."
    print "\n=== 5. P1.3/P1.4 circuit candidate freshness ==="
    printf "  host=%s rows=%d schema=%d missing=%d evaluated=%d nosample=%d",node,cb_rows,schema,missing,evaluated,no_sample
    printf " set=%d confirm=%d clear_recent=%d clear_threshold=%d restart=%d hold=%d",candidates["set"],candidates["confirm"],candidates["clear_recent"],candidates["clear_threshold"],candidates["restart"],candidates["hold"]
    printf " trips=%d would=%d bad_set=%d bad_confirm=%d degraded=%d\n",trips,would_open,bad_set,bad_confirm,degraded
    if (!cb_rows) print "  dan so=0: chua co circuit telemetry; khong ket luan."
    else if (missing || bad_set || bad_confirm)
        print "  >> FAIL: schema thieu hoac bat bien candidate freshness bi vi pham."
    else if (!candidates["set"] && !candidates["confirm"] && !trips)
        print "  CHUA KIEM CHUNG mo ngat: khong co set/confirm/trips trong cua so."
    else
        print "  >> OK: set/confirm quan sat duoc deu co hard error moi; khong chung minh khong co FP."
    print (cap_bad || missing || bad_set || bad_confirm) ? "P1STAT_FAIL" : "P1STAT_OK"
}'
    # awk END can succeed after a failed producer. Check BOTH stages before
    # releasing even one aggregate line to the caller.
    result=("${PIPESTATUS[@]}")
    [ "${result[0]}" -eq 0 ] && [ "${result[1]}" -eq 0 ] || exit 2
) || die 'doc/giai nen/xu ly log that bai; KHONG xuat bao cao mot phan'

printf '%s\n' "$REPORT" || exit 2
case "$REPORT" in
    *$'\nP1STAT_FAIL') exit 1 ;;
    *$'\nP1STAT_OK') exit 0 ;;
    *) die 'bao cao khong hoan tat' ;;
esac
