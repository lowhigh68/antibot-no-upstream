#!/bin/bash
set -eu
src=$(dirname "$0")/da_to_openresty.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Extract functions only. Rewrite persistence directory to an isolated fixture.
mkdir "$work/csf"
eval "$(sed -n '/^HAIRPIN_PORT=80$/,/^# MAIN/p' "$src" | sed "s|/etc/csf|$work/csf|g")"
log="$work/log"
info(){ echo "INFO $*" >> "$log"; }; warn(){ echo "WARN $*" >> "$log"; }
fail(){ echo "FAIL $*" >> "$log"; }; ok(){ echo "OK $*" >> "$log"; }
seen(){ grep -q -- "$1" "$log"; }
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
# Check the mode bit, not access(X_OK): on a noexec /tmp, -x is false even for root.
[ -n "$(find "$work/csf/csfpre.sh" -perm -u=x)" ]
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
# --domain: an explicit fix is refused loudly; a hook run (no fix) is silent and succeeds.
FILTER_DOMAIN=example.test; : > "$log"
if check_hairpin; then echo 'FAIL fix with --domain accepted'; exit 1; fi
seen 'FAIL.*without --domain' || { echo 'FAIL --domain refusal not reported'; exit 1; }
DO_FIX_HAIRPIN=false; : > "$log"
check_hairpin
[ ! -s "$log" ] || { echo 'FAIL hook run not silent'; exit 1; }
FILTER_DOMAIN=''
# Missing tool: check-only warns without a FAIL line; an explicit fix fails loudly.
command(){ if [ "$2" = dig ]; then return 1; fi; builtin command "$@"; }
: > "$log"; check_hairpin
seen "^WARN.*'dig'" || { echo 'FAIL check-only missing tool not warned'; exit 1; }
if seen '^FAIL'; then echo 'FAIL check-only run printed FAIL'; exit 1; fi
DO_FIX_HAIRPIN=true; : > "$log"
if check_hairpin; then echo 'FAIL missing tool swallowed'; exit 1; fi
seen "^FAIL.*'dig'" || { echo 'FAIL missing tool not reported'; exit 1; }
unset -f command
# Reachable without any managed rule: nothing to repair, no confirmation needed.
hairpin_tcp_ok(){ return 0; }
iptables(){ return 1; }
HAIRPIN_CONFIRM_IP=''; : > "$log"
check_hairpin
seen 'nothing to repair' || { echo 'FAIL no-op repair branch'; exit 1; }
# A live legacy all-protocol rule is reported on a check-only run too.
legacy_live(){ case " $* " in *' -C OUTPUT -d 8.8.4.4 -j DNAT '*) return 0;; esac; return 1; }
DO_FIX_HAIRPIN=false; : > "$log"
iptables(){ legacy_live "$@"; }
check_hairpin
seen '^WARN.*legacy all-protocol' || { echo 'FAIL legacy rule not reported on check-only'; exit 1; }
# With it live, acceptance of the new rule is masked and must say so.
DO_FIX_HAIRPIN=true; HAIRPIN_CONFIRM_IP=8.8.4.4
iptables(){ legacy_live "$@" && return 0; case " $* " in *' -C '*) return 1;; esac; return 0; }
hairpin_persist(){ return 0; }
: > "$log"; check_hairpin
seen '^WARN.*masked' || { echo 'FAIL masked acceptance not reported'; exit 1; }
# Public IP on a local interface: no NAT, success, and it says so.
ip(){ echo '    inet 8.8.4.4/32 scope global eth0'; }
: > "$log"; check_hairpin
seen 'public IP is local' || { echo 'FAIL on-card branch'; exit 1; }
# Persistence keeps operator-owned lines and other pairs' legacy lines.
unset -f hairpin_persist
eval "$(sed -n '/^hairpin_persist() {$/,/^}$/p' "$src" | sed "s|/etc/csf|$work/csf|g")"
other='iptables -t nat -A OUTPUT -d 8.8.8.8 -j DNAT --to-destination 10.0.0.2'
printf '#!/bin/bash\necho operator\n%s\n%s\n' "$legacy" "$other" > "$work/csf/csfpre.sh"
hairpin_persist "$line"
grep -qxF 'echo operator' "$work/csf/csfpre.sh" || { echo 'FAIL operator line lost'; exit 1; }
grep -qxF -- "$other" "$work/csf/csfpre.sh" || { echo 'FAIL other pair removed'; exit 1; }
if grep -qxF -- "$legacy" "$work/csf/csfpre.sh"; then echo 'FAIL legacy pair kept'; exit 1; fi
for address in 224.0.0.1 255.255.255.255 192.0.2.1 198.51.100.1 203.0.113.1; do
    if hairpin_is_public "$address"; then echo "FAIL reserved $address"; exit 1; fi
done
echo 'hairpin_test: all checks passed'
