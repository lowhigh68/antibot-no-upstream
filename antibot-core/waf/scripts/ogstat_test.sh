#!/bin/bash
set -eu
T=$(mktemp -d "${TMPDIR:-/tmp}/ogstat-test.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
mkdir -p "$T/log"
printf '100\n' > "$T/mark"
cat > "$T/log/antibot.log" <<'EOF'
ts=101 domain=a ogwould=true sgdisp=origin_shadow ckn=false
ts=102 domain=a ogwould=true sgdisp=origin_shadow ckn=true
ts=103 domain=a ogwould=true sgdisp=keep_first_party ckn=false
ts=104 domain=a ogwould=true sgdisp=- ckn=-
ts=105 domain=a ogwould=false sgdisp=origin_shadow ckn=false
EOF
out=$(bash "$(dirname "$0")/ogstat.sh" "$T/log" "$T/mark")
printf '%s\n' "$out" | grep -q '^ogwould=4$'
printf '%s\n' "$out" | grep -q '^sgdisp_origin_shadow=2$'
printf '%s\n' "$out" | grep -q '^numerator_shadow_ckn_false=1$'
printf '%s\n' "$out" | grep -q '^ratio=0.2500 (1/4)$'
printf '%s\n' "$out" | grep -q '^DECISION=insufficient_samples_lt_30$'
printf '%s\n' "$out" | grep -q '^OGSTAT_OK$'
echo 'ogstat_test: 6 pass, 0 fail'
