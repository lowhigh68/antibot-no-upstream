#!/bin/bash
set -eu
src=$(dirname "$0")/da_to_openresty.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Extract functions only. Rewrite persistence directory to an isolated fixture.
mkdir "$work/csf"
eval "$(sed -n '/^HAIRPIN_PORT=80$/,/^# MAIN/p' "$src" | sed "s|/etc/csf|$work/csf|g")"
info(){ :; }; warn(){ :; }; fail(){ :; }; ok(){ :; }
line='iptables -t nat -A OUTPUT -p tcp -d 203.0.113.10 --dport 80 -j DNAT --to-destination 10.0.0.2'
printf '#!/bin/bash\n%s' "$line" > "$work/csf/csfpre.sh"
hairpin_persist "$line"
hairpin_persist "$line"
[ "$(grep -c antibot-hairpin "$work/csf/csfpre.sh")" = 1 ]
! grep -qxF "$line" "$work/csf/csfpre.sh"
chmod -x "$work/csf/csfpre.sh"
hairpin_persist "$line"
[ -x "$work/csf/csfpre.sh" ]
FILTER_DOMAIN='' DO_FIX_HAIRPIN=true DRY_RUN=false HAIRPIN_CONFIRM_IP=203.0.113.10
ip(){ if [ "$2" = route ]; then echo '203.0.113.10 via 10.0.0.1 dev eth0 src 10.0.0.2'; fi; }
dig(){ :; }; hostname(){ echo host.example; }
hairpin_resolve(){ echo 203.0.113.10; }
iptables(){ return 0; }; hairpin_tcp_ok(){ return 0; }
persist_calls=0
hairpin_persist(){ persist_calls=$((persist_calls+1)); return 0; }
check_hairpin
[ "$persist_calls" = 1 ]
HAIRPIN_CONFIRM_IP=1.2.3.4
if check_hairpin; then echo 'FAIL wrong confirmation'; exit 1; fi
HAIRPIN_CONFIRM_IP=203.0.113.10
hairpin_persist(){ return 1; }
if check_hairpin; then echo 'FAIL persistence error swallowed'; exit 1; fi
# Existing rules are never removed when acceptance fails; newly added ones are.
hairpin_tcp_ok(){ [ "$1" = 10.0.0.2 ]; }
removed=0
iptables(){ case " $* " in *' -C '*) return 1;; *' -D '*) removed=$((removed+1));; esac; }
if check_hairpin; then echo 'FAIL unsuccessful fix'; exit 1; fi
[ "$removed" = 1 ]
echo 'hairpin_test: all checks passed'
