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
printf '%s\n' "$out" | grep -q 'ckn_false=2 ckn_unknown=1'
printf '%s\n' "$out" | grep -q '^DECISION=insufficient_samples_lt_30$'
printf '%s\n' "$out" | grep -q '^OGSTAT_OK$'

# Touch both sides of the 0.80 decision boundary with enough samples to reach
# the promote/reject branches.  26/32 = 0.8125; 25/32 = 0.78125, which awk
# printf "%.4f" renders as 0.7812 (round-half-to-even), not 0.7813.
mkdir -p "$T/log2" "$T/log3"
: > "$T/log2/antibot.log"
for i in $(seq 1 26); do
    echo "ts=$((200+i)) domain=a ogwould=true sgdisp=origin_shadow ckn=false" >> "$T/log2/antibot.log"
done
for i in $(seq 27 32); do
    echo "ts=$((200+i)) domain=a ogwould=true sgdisp=origin_shadow ckn=true" >> "$T/log2/antibot.log"
done
out2=$(bash "$(dirname "$0")/ogstat.sh" "$T/log2" "$T/mark")
printf '%s\n' "$out2" | grep -q '^ratio=0.8125 (26/32)$'
printf '%s\n' "$out2" | grep -q '^DECISION=eligible_for_enforce_review$'

: > "$T/log3/antibot.log"
for i in $(seq 1 25); do
    echo "ts=$((300+i)) domain=a ogwould=true sgdisp=origin_shadow ckn=false" >> "$T/log3/antibot.log"
done
for i in $(seq 26 32); do
    echo "ts=$((300+i)) domain=a ogwould=true sgdisp=origin_shadow ckn=true" >> "$T/log3/antibot.log"
done
out3=$(bash "$(dirname "$0")/ogstat.sh" "$T/log3" "$T/mark")
printf '%s\n' "$out3" | grep -q '^ratio=0.7812 (25/32)$'
printf '%s\n' "$out3" | grep -q '^DECISION=reject_shadow_ratio_below_0.80$'

# The timestamp window is part of the contract, not an implementation detail.
cat >> "$T/log/antibot.log" <<'EOF'
ts=99 domain=a ogwould=true sgdisp=origin_shadow ckn=false
ts=9999999999 domain=a ogwould=true sgdisp=origin_shadow ckn=false
EOF
out_window=$(bash "$(dirname "$0")/ogstat.sh" "$T/log" "$T/mark")
printf '%s\n' "$out_window" | grep -q '^ogwould=4$'

echo 'ogstat_test: 13 pass, 0 fail'
