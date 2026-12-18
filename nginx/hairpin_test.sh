#!/bin/bash
set -eu
src=$(dirname "$0")/da_to_openresty.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Extract functions only. Rewrite persistence directory to an isolated fixture.
mkdir "$work/csf"
eval "$(sed -n '/^HAIRPIN_PORT=80$/,/^# MAIN/p' "$src" | sed "s|/etc/csf|$work/csf|g")"
info(){ :; }; warn(){ :; }; fail(){ :; }; ok(){ :; }
line='iptables -t nat -A OUTPUT -p tcp -d 8.8.4.4 --dport 80 -j DNAT --to-destination 10.0.0.2'
legacy=${line/ -p tcp/}; legacy=${legacy/ --dport 80/}
printf '#!/bin/bash\n%s' "$legacy" > "$work/csf/csfpre.sh"
hairpin_persist "$line"
hairpin_persist "$line"
[ "$(grep -c antibot-hairpin "$work/csf/csfpre.sh")" = 1 ]
if grep -qxF "$line" "$work/csf/csfpre.sh"; then echo "FAIL legacy remains"; exit 1; fi
if grep -qxF "$legacy" "$work/csf/csfpre.sh"; then echo "FAIL broad legacy remains"; exit 1; fi
chmod -x "$work/csf/csfpre.sh"
hairpin_persist "$line"
[ -x "$work/csf/csfpre.sh" ]
FILTER_DOMAIN='' DO_FIX_HAIRPIN=true DRY_RUN=false HAIRPIN_CONFIRM_IP=8.8.4.4
ip(){ if [ "$2" = route ]; then echo '8.8.4.4 via 10.0.0.1 dev eth0 src 10.0.0.2'; fi; }
dig(){ :; }; hostname(){ echo host.example; }
hairpin_resolve(){ echo 8.8.4.4; }
iptables(){ return 0; }; hairpin_tcp_ok(){ return 0; }
persist_calls=0
hairpin_persist(){ persist_calls=$((persist_calls+1)); return 0; }
check_hairpin
[ "$persist_calls" = 1 ]
HAIRPIN_CONFIRM_IP=1.2.3.4
if check_hairpin; then echo 'FAIL wrong confirmation'; exit 1; fi
HAIRPIN_CONFIRM_IP=8.8.4.4
hairpin_persist(){ return 1; }
if check_hairpin; then echo 'FAIL persistence error swallowed'; exit 1; fi
# Existing rules are never removed when acceptance fails; newly added ones are.
hairpin_tcp_ok(){ [ "$1" = 10.0.0.2 ]; }
removed=0
iptables(){ case " $* " in *' -C '*) return 1;; *' -D '*) removed=$((removed+1));; esac; }
if check_hairpin; then echo 'FAIL unsuccessful fix'; exit 1; fi
[ "$removed" = 1 ]
FILTER_DOMAIN=example.test
check_hairpin
FILTER_DOMAIN=''
hairpin_tcp_ok(){ return 0; }
iptables(){ return 1; }
HAIRPIN_CONFIRM_IP=''
check_hairpin
ip(){ echo 'inet 8.8.4.4/32 scope global eth0'; }
check_hairpin
for address in 224.0.0.1 255.255.255.255 192.0.2.1 198.51.100.1 203.0.113.1; do
    if hairpin_is_public "$address"; then echo "FAIL reserved $address"; exit 1; fi
done
echo 'hairpin_test: all checks passed'
