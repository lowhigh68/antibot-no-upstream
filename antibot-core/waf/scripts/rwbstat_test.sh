#!/bin/bash
set -euo pipefail
T=$(mktemp -d "${TMPDIR:-/tmp}/rwbstat-test.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
HERE=$(cd -- "$(dirname "$0")" && pwd)
mkdir "$T/log"
printf '100\n' > "$T/mark"
cat > "$T/log/antibot.log" <<'EOF'
ts=101 domain=a.test rwb=8 rwbn=10 rwbb=3 rwbu=9 rwbus=0.900 rwbid=1111111111111111 rwbmode=enforce rwbsel=canary rwbwould=true rwbreject=true reason=dynamic_guard:resource_work_budget ck=false rwbev=ck=false ckn=- ap=false v=false dgactual=429 dgup=-
ts=102 domain=a.test rwb=9 rwbn=11 rwbb=3 rwbu=9 rwbus=0.818 rwbid=1111111111111111 rwbmode=enforce rwbsel=canary rwbwould=true rwbreject=false reason=dynamic_guard:tenant_concurrency dgactual=429
ts=103 domain=a.test rwb=10 rwbn=12 rwbb=3 rwbu=9 rwbus=0.750 rwbid=1111111111111111 rwbmode=shadow rwbsel=node_mismatch rwbwould=true rwbreject=false reason=score_allow dgactual=200 dgup=1.2
ts=104 domain=a.test rwb=10 rwbn=12 rwbb=3 rwbu=9 rwbus=0.750 rwbid=1111111111111111 rwbmode=enforce rwbsel=canary rwbwould=false rwbreject=false reason=score_allow rwbev=ck=true ckn=true ap=false v=false dgactual=200 dgup=1.2
ts=105 domain=b.test rwb=999 rwbn=12 rwbb=3 rwbu=9 rwbus=0.750 rwbid=1111111111111111
ts=106 domain=a.test rwb=999 rwbn=12 rwbb=3 rwbu=9 rwbus=0.750 rwbid=2222222222222222
ts=99 domain=a.test rwb=999 rwbn=12 rwbb=3 rwbu=9 rwbus=0.750 rwbid=1111111111111111
ts=9999999999 domain=a.test rwb=999 rwbn=12 rwbb=3 rwbu=9 rwbus=0.750 rwbid=1111111111111111
EOF
gzip -c "$T/log/antibot.log" > "$T/log/antibot.log.1.gz"
out=$(RWB_SITE=a.test RWB_RESOURCE=1111111111111111 bash "$HERE/rwbstat.sh" "$T/log" "$T/mark")
pass=0
check() { printf '%s\n' "$out" | grep -qE -- "$1"; pass=$((pass+1)); }
check '^rows=1$'
check '^samples=1 p50=10 p95=10 p99=10 max=10$'
check '^request_rows=8 would=6 actual_reject=2 reject_429=2 no_upstream=2$'
check '^protected_rejected=0 missing_reject_evidence=0 inconsistent_reject=0$'
check '^mode\[enforce\]=6$'
check '^selection\[node_mismatch\]=2$'
check '^RWBSTAT_OK$'

# Distinguish repeated evidence keys from the leading global fields; report
# violations even though production should never shed a protected request.
cat >> "$T/log/antibot.log" <<'EOF'
ts=107 domain=a.test rwb=11 rwbn=13 rwbb=3 rwbu=9 rwbus=0.692 rwbid=1111111111111111 rwbmode=enforce rwbwould=true rwbreject=true reason=dynamic_guard:resource_work_budget ck=false ap=false v=false rwbev=ck=true ckn=true ap=false v=false dgactual=429 dgup=-
ts=108 domain=a.test rwb=11 rwbn=13 rwbb=3 rwbu=9 rwbus=0.692 rwbid=1111111111111111 rwbmode=enforce rwbreject=true reason=dynamic_guard:resource_work_budget rwbev=ck=false ckn=- ap=true v=false dgactual=429 dgup=-
ts=109 domain=a.test rwb=11 rwbn=13 rwbb=3 rwbu=9 rwbus=0.692 rwbid=1111111111111111 rwbmode=enforce rwbreject=true reason=dynamic_guard:resource_work_budget rwbev=ck=false ckn=- ap=false v=true dgactual=429 dgup=-
EOF
out=$(RWB_SITE=a.test RWB_RESOURCE=1111111111111111 bash "$HERE/rwbstat.sh" "$T/log" "$T/mark")
check '^protected_rejected=3 missing_reject_evidence=0 inconsistent_reject=0$'

# Large cardinality exercises the full sort output under pipefail. head -20
# can kill sort with SIGPIPE and suppress the final summary on busy machines.
for ((i=1;i<=1200;i++)); do
    printf 'ts=120 domain=bulk rwb=%d rwbn=10 rwbb=3 rwbid=%016x\n' "$i" "$i"
done >> "$T/log/antibot.log"
out=$(bash "$HERE/rwbstat.sh" "$T/log" "$T/mark")
check '^RWBSTAT_OK$'
check '^rows=1203$'

out=$(bash "$HERE/rwbcanary.sh" 1 "$T/log")
check '^request_rows=0 would=0 actual_reject=0 reject_429=0 no_upstream=0$'
if bash "$HERE/rwbcanary.sh" 0 "$T/log" > "$T/invalid" 2>&1; then exit 1; fi
pass=$((pass+1))
# Fresh row in the selected window; no deployed marker file is needed.
printf 'ts=%s domain=dichthuatsaigon.net rwb=8 rwbn=10 rwbb=3 rwbid=ac656eb65c49acc3 rwbmode=enforce rwbsel=canary\n' "$(date +%s)" >> "$T/log/antibot.log"
out=$(bash "$HERE/rwbcanary.sh" 30 "$T/log")
check '^request_rows=1 would=0 actual_reject=0 reject_429=0 no_upstream=0$'
check '^selection\[canary\]=1$'
check '^RWBSTAT_OK$'
printf 'rwbstat_test: %d pass, 0 fail\n' "$pass"
