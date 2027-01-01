#!/bin/bash
# Fixture tu kiem cho p1stat.sh. Khong doc log that, khong ghi Redis.

set -u

HERE=$(cd "$(dirname "$0")" && pwd)
P1STAT="$HERE/p1stat.sh"
# THU MUC TAM PHAI CHAY DUOC SCRIPT. Bo nay dung `cat`/`find`/`awk` GIA trong
# `$T/bin`. Tren may that `/tmp` mount `noexec` thi bash bo qua ban gia (khong
# thuc thi duoc) va chay ban that trong /usr/bin => rc=0, 6 ca LOI chi tren
# server (do 01-01-2027 tren cloud168-114; tai hien trong WSL bang
# `unshare -rm` + tmpfs noexec). Cung ham voi fleet_health_collect_test.sh.
mktemp_exec() {
    local prefix="$1" d root probe
    for root in "${TMPDIR:-}" "$HOME/.cache" "$HOME" /var/tmp /tmp; do
        [ -n "$root" ] || continue
        [ -d "$root" ] && [ -w "$root" ] || continue
        d=$(mktemp -d "$root/$prefix.XXXXXX" 2>/dev/null) || continue
        probe="$d/.probe.sh"
        printf '#!/bin/sh\nexit 7\n' > "$probe" 2>/dev/null || { rm -rf "$d"; continue; }
        chmod +x "$probe" 2>/dev/null || { rm -rf "$d"; continue; }
        "$probe" >/dev/null 2>&1
        if [ "$?" -eq 7 ]; then
            rm -f "$probe"
            printf '%s' "$d"
            return 0
        fi
        rm -rf "$d"
    done
    echo "khong tim duoc thu muc tam CHAY DUOC script (da thu TMPDIR, \$HOME/.cache, \$HOME, /var/tmp, /tmp)." >&2
    echo "Dat TMPDIR tro toi mot thu muc khong co noexec roi chay lai." >&2
    return 1
}
T=$(mktemp_exec p1stat-test) || exit 2

# Trap phai GIU LAI ma thoat. Voi `trap 'rm -rf "$T"' EXIT` thi `rm` chay SAU
# lenh cuoi va ma thoat cua no (thanh cong) de len ma thoat that cua suite —
# `bash -x` cho thay `[ 2 -eq 0 ]` tra 1 roi `rm -rf` dua ve 0. Hau qua: suite
# nay BAO LOI ra man hinh nhung KHONG BAO GIO lam `run.sh` do, tu luc duoc them
# vao. Do duoc 18-10 bang cach tat cong phien ban cua `p1stat.sh`: in "11 OK,
# 2 LOI" ma van rc=0. Cung ho loi voi `sh_suite` da ghim o `run.sh:44`.
cleanup() {
    local rc=$?
    rm -rf "$T"
    exit $rc
}
trap cleanup EXIT

ok=0
bad=0

pass() { echo "  OK  $1"; ok=$((ok + 1)); }
fail() { echo "  LOI $1"; bad=$((bad + 1)); }

assert_has() {
    name=$1
    needle=$2
    file=$3
    if grep -Fq "$needle" "$file"; then pass "$name"; else
        fail "$name (thieu: $needle)"
        sed -n '/P1.3\/P1.4/,$p' "$file"
    fi
}

make_tree() {
    dir=$1
    gate=${2:-full}
    mkdir -p "$dir/live/async" "$dir/log"
    if [ "$gate" = "full" ]; then
        printf '%s\n' 'iptev ipku held_cookie ideg cbcand cblastn cblasth' > "$dir/live/async/logger.lua"
    else
        printf '%s\n' 'iptev ipku held_cookie ideg cbcand cblastn' > "$dir/live/async/logger.lua"
    fi
    printf '%s\n' "$D" > "$dir/stamp"
}

row() {
    # row <ts> <candidate> <lastn> <lasth> <transition>
    printf '[2026-10-17 00:00:00] [antibot] ts=%s domain=fixture.test action=allow cb=closed cbmode=shadow cbcause=- cbwould=false cbcand=%s cblastn=%s cblasth=%s cbtrans=%s cbdeg=false cbnosample=false\n' \
        "$1" "$2" "$3" "$4" "$5"
}

run_stat() {
    dir=$1
    set +e
    LIVE="$dir/live" STAMP="$dir/stamp" bash "$P1STAT" "$dir/log/antibot.log" > "$dir/out" 2>&1
    RC=$?
    set -e
}

set -e
D=$(( $(date +%s) - 120 ))

# Ca xanh: clear_recent nam trong file .gz, set/confirm nam trong file hien tai.
# Co tinh dat mtime file hien tai CU hon moc. Neu phep membership nham
# `antibot.log.1.gz` la `antibot.log`, hai dong nay se bien mat va rows chi con 1.
G="$T/good"
make_tree "$G"
row $((D + 10)) clear_recent 9 0 - | gzip -c > "$G/log/antibot.log.1.gz"
{
    row $((D + 20)) set 8 1 -
    row $((D + 21)) confirm 7 2 'closed>open'
} > "$G/log/antibot.log"
touch -d "@$((D - 10))" "$G/log/antibot.log"
run_stat "$G"
[ "$RC" -eq 0 ] && pass "fixture current + rotated tra rc=0" || fail "fixture xanh tra rc=$RC"
assert_has "doc ca file hien tai co mtime cu" "rows=3 schema=3 missing=0" "$G/out"
assert_has "dem du ba candidate" "set=1 confirm=1 clear_recent=1" "$G/out"
assert_has "freshness xanh" "bad_set=0 bad_confirm=0 degraded=0" "$G/out"

# set tren completed-second khong co hard la vi pham arm gate.
S="$T/bad-set"
make_tree "$S"
row $((D + 30)) set 9 0 - > "$S/log/antibot.log"
run_stat "$S"
[ "$RC" -eq 1 ] && pass "set stale lam p1stat fail" || fail "set stale can rc=1, nhan rc=$RC"
assert_has "set stale duoc dem" "bad_set=1 bad_confirm=0" "$S/out"

# confirm cung phai co bang chung tuoi rieng, khong duoc dung candidate cu.
C="$T/bad-confirm"
make_tree "$C"
row $((D + 40)) confirm 1 0 'closed>open' > "$C/log/antibot.log"
run_stat "$C"
[ "$RC" -eq 1 ] && pass "confirm stale lam p1stat fail" || fail "confirm stale can rc=1, nhan rc=$RC"
assert_has "confirm stale duoc dem" "bad_set=0 bad_confirm=1" "$C/out"

# Schema thieu khong duoc hien thanh so 0 hop le.
M="$T/missing-schema"
make_tree "$M"
printf '[antibot] ts=%s domain=fixture.test cb=closed cbcand=clear_recent cblastn=9 cbdeg=false cbnosample=false\n' \
    $((D + 50)) > "$M/log/antibot.log"
run_stat "$M"
[ "$RC" -eq 1 ] && pass "dong thieu schema lam p1stat fail" || fail "schema thieu can rc=1, nhan rc=$RC"
assert_has "schema thieu duoc dem" "rows=1 schema=0 missing=1" "$M/out"

# Cay runtime cu phai dung o cong kiem, truoc khi in cac so vo nghia.
V="$T/old-version"
make_tree "$V" old
row $((D + 60)) - - - - > "$V/log/antibot.log"
run_stat "$V"
[ "$RC" -eq 3 ] && pass "logger cu bi chan boi cong phien ban" || fail "logger cu can rc=3, nhan rc=$RC"
assert_has "cong chi ro cot thieu" "CONG KIEM SAI" "$V/out"
assert_has "cong phien ban co cblasth" "cblasth" "$V/out"

# A truncated gzip can emit valid rows before reporting failure. Never report
# those rows as a complete measurement, even if a later file reads cleanly.
Z="$T/broken-gzip"
make_tree "$Z"
row $((D + 10)) set 8 1 - | gzip -c > "$Z/log/antibot.log.1.gz"
truncate -s -8 "$Z/log/antibot.log.1.gz"
row $((D + 20)) confirm 7 2 'closed>open' > "$Z/log/antibot.log"
run_stat "$Z"
[ "$RC" -eq 2 ] && pass "gzip hong tra rc=2" || fail "gzip hong can rc=2, nhan rc=$RC"
if grep -q '=== 1\.\|>> OK:' "$Z/out"; then
    fail "khong duoc in thong ke thanh cong tu gzip hong"
else pass "gzip hong khong xuat bao cao mot phan"; fi

# No raw-log spool is necessary: reporting must work when mktemp is unavailable.
mkdir -p "$T/bin"
cat > "$T/bin/mktemp" <<'EOF'
#!/bin/bash
echo 'fixture: temporary storage unavailable' >&2
exit 1
EOF
chmod +x "$T/bin/mktemp"
PATH="$T/bin:$PATH" run_stat "$G"
[ "$RC" -eq 0 ] && pass "khong can file tam de luu log" || fail "van phu thuoc file tam, rc=$RC"
assert_has "van dem du log khi khong tao duoc tep tam" "rows=3 schema=3 missing=0" "$G/out"

# Match the production schema (domain=, not host=); avoid claiming FP/security
# breaches merely because cookie evidence was rejected or a crawler held PoW.
E="$T/evidence with spaces"
make_tree "$E"
printf '[antibot] ts=%s domain=cookie.test ip=192.0.2.10 iptev=rejected ipsv=false iptwarm=false gbv=good_bot_claimed gbhuman=held_cookie action=monitor reason=score=55.0\n' \
    $((D + 30)) > "$E/log/antibot.log"
run_stat "$E"
[ "$RC" -eq 0 ] && pass "duong dan co khoang trang" || fail "duong dan co khoang trang rc=$RC"
assert_has "nhom cookie rejected theo domain" "cookie.test" "$E/out"
assert_has "van dem crawler giu cookie" "gbhuman=held_cookie : 1" "$E/out"
if grep -q 'rollback 63e52d2\|SU KIEN AN NINH\|KHONG FP' "$E/out"; then
    fail "khong suy dien FP/lo hong hay rollback tu so dem"
else pass "canh bao cookie khong ket luan qua bang chung"; fi

# The zero-event case must not masquerade as an exercised circuit test.
Q="$T/no-trips"
make_tree "$Q"
row $((D + 20)) - 9 0 - > "$Q/log/antibot.log"
run_stat "$Q"
assert_has "khong co su kien thi noi ro chua kiem chung mo ngat" "CHUA KIEM CHUNG" "$Q/out"

# A reader can emit a row then fail. Its failure must survive a successful
# downstream awk END and a later readable input file.
cat > "$T/bin/cat" <<'EOF'
#!/bin/bash
printf '[antibot] ts=%s domain=partial.test action=allow\n' "$P1_TEST_TS"
exit 1
EOF
chmod +x "$T/bin/cat"
PATH="$T/bin:$PATH" P1_TEST_TS="$((D + 20))" run_stat "$Q"
[ "$RC" -eq 2 ] && pass "doc log loi tra rc=2" || fail "doc log loi can rc=2, nhan rc=$RC"
if grep -q '=== 1\.\|>> OK:' "$Q/out"; then
    fail "reader loi khong duoc xuat bao cao mot phan"
else pass "reader loi khong xuat bao cao mot phan"; fi
rm "$T/bin/cat"

# Exercise every summary population, exact ts token, time bounds and cap
# violations. Cookie evidence is not an action; both must retain their counts.
A="$T/aggregates"
make_tree "$A"
{
    printf '[antibot] other_ts=1 ts=%s domain=cookie.test host=wrong.test ip=192.0.2.10 iptev=rejected ipsv=false iptwarm=true ideg=redis gbv=good_bot_claimed gbhuman=held_cookie action=monitor reason=score=55.0\n' "$((D + 40))"
    printf '[antibot] ts=%s domain=cookie.test ip=192.0.2.11 iptev=known ipsv=true gbv=good_bot_claimed gbhuman=reject action=monitor reason=good_bot_dns_degraded_cap\n' "$((D + 30))"
    printf '[antibot] ts=%s domain=second.test ip=192.0.2.10 iptev=legacy ipsv=false action=challenge reason=good_bot_dns_degraded_cap\n' "$((D + 20))"
    row "$((D - 1))" set 9 0 -
    row "$((D + 86400))" set 9 0 -
} > "$A/log/antibot.log"
run_stat "$A"
[ "$RC" -eq 1 ] && pass "cap bi vi pham tra rc=1" || fail "cap bi vi pham rc=$RC"
assert_has "chi lay dung cua so ts" "dong sau moc: 3" "$A/out"
assert_has "cookie evidence dem dung" "known=1 legacy=1 rejected=1 none=0" "$A/out"
assert_has "mien tru dem dung" "ipsv=true=1  ipsv=false=2" "$A/out"
assert_has "intelligence degradation dem dung" "dong co ideg= : 1 / 3" "$A/out"
assert_has "goodbot verify dem dung" "dong vao lane verify: 2" "$A/out"
assert_has "cap dem dung" "capped=2  violated=1" "$A/out"
assert_has "first timestamp khong phu thuoc thu tu file" "first_ts=$((D + 20)) last_ts=$((D + 40))" "$A/out"
if grep -q 'wrong.test' "$A/out"; then fail "khong duoc nhom theo host cu"; else pass "domain uu tien schema that"; fi

# File-discovery errors cannot become a successful current-log-only report.
cat > "$T/bin/find" <<'EOF'
#!/bin/bash
echo 'fixture: file discovery failed' >&2
exit 1
EOF
chmod +x "$T/bin/find"
PATH="$T/bin:$PATH" run_stat "$Q"
[ "$RC" -eq 2 ] && pass "liet ke file loi tra rc=2" || fail "liet ke file loi rc=$RC"
if grep -q '=== 1\.\|P1STAT_OK' "$Q/out"; then fail "discovery loi khong duoc thong ke"; else pass "discovery loi dung truoc bao cao"; fi
rm "$T/bin/find"

# A failed consumer may also emit a plausible summary. Discard it, regardless
# of producer success. Bash syntax validation is exercised by every run above.
cat > "$T/bin/awk" <<'EOF'
#!/bin/bash
cat >/dev/null
printf '=== 1. fake summary\nP1STAT_OK\n'
exit 2
EOF
chmod +x "$T/bin/awk"
PATH="$T/bin:$PATH" run_stat "$Q"
[ "$RC" -eq 2 ] && pass "parser loi tra rc=2" || fail "parser loi rc=$RC"
if grep -q '=== 1\.\|P1STAT_OK' "$Q/out"; then fail "parser loi khong duoc lo thong ke"; else pass "parser loi huy bao cao"; fi
rm "$T/bin/awk"

# Empty valid input is not an I/O failure and must never assert absence of FP.
O="$T/empty"
make_tree "$O"
touch "$O/log/antibot.log"
run_stat "$O"
[ "$RC" -eq 0 ] && pass "log rong hop le rc=0" || fail "log rong rc=$RC"
assert_has "log rong noi ro khong ket luan" "KHONG co dong nao trong cua so; khong ket luan" "$O/out"

echo
echo "p1stat_test: $ok OK, $bad LOI"
[ "$bad" -eq 0 ]
