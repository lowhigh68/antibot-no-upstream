#!/bin/bash
# Chay T. Can OpenResty vi bon luat WAF quyet dinh bang PCRE lookahead cua
# ngx.re — thu ma luajit tran khong co.
#
# Ma thoat:  0 = qua het   1 = co test hong   2 = khong chay duoc
set -u

# `export` chu khong chi gan: `fim_test.sh` nhom 29 goi `init.lua` qua `resty` de kiem
# phep merge cha-con, va khong co bien nay thi no BAO QUA MAT thay vi chay — mot ca
# khong chay phai noi ro, nhung o day no CHAY DUOC nen phai truyen xuong.
export RESTY=${RESTY:-/usr/local/openresty/bin/resty}
HERE=$(cd "$(dirname "$0")" && pwd)
# waf/scripts/ -> len hai cap la goc cay nguon (antibot-core/, hoac thu muc conf
# da deploy). Duong dan TUONG DOI nen chay dung o ca hai noi: deploy.sh goi no
# tu repo TRUOC khi rsync, con chay tay tren server thi tu cay da deploy.
export ANTIBOT_SRC="$(cd "$HERE/../.." && pwd)/"

if [ ! -x "$RESTY" ]; then
    echo "khong tim thay resty tai $RESTY"
    echo "T phai chay bang resty. Dat RESTY=/duong/dan neu OpenResty o cho khac."
    exit 2
fi

# Chay TUNG bo test. `exec` chi chay duoc mot cai, nen phai gom ma thoat tay:
# neu bo dau hong ma van `exec` bo sau thi ma thoat cua bo dau BIEN MAT va cong
# [3b] cua deploy.sh se cho qua mot ban hong.
rc=0
# Bo test shell: chay qua `sh_suite` chu khong goi thang.
#
# VI SAO: ba bo nay chi dung `set -u` va ket luan bang bien `fail`, nen mot LOI SHELL
# ngoai `want()` khong lam suite do. Do duoc 01-10: mot dong bi lap trong `fim_test.sh`
# khien shell thu chay mot lenh ten `5`, va hai `cross` trong `htaccess_fixture_test.sh`
# duoc goi TRUOC khi ham duoc dinh nghia — `command not found`, hai ca KHONG CHAY, suite
# van bao xanh va `run.sh` van tra 0. "Assertion da chay deu qua" KHAC "toan bo test
# thuc thi sach".
#
# `sh_suite` doc stderr va coi cac dang loi shell la THAT BAI, ke ca khi suite tra 0.
# Khong dung `set -e` trong cac suite: chung CO Y de mot so lenh that bai (vi du
# `fim.sh check` tra 1 khi co phat hien), nen `set -e` se lam chung chet giua duong.
sh_suite() {
    local name="$1"; shift
    local err erc
    err=$(mktemp) || return 2
    # KHONG dung `2> >(tee ...)`: voi process substitution thi `$?` lay tu tien trinh
    # cua `tee`, nen ma thoat THAT cua suite bien mat va cong nay luon thay 0 (do duoc
    # 01-10 — dot bien chen mot ham khong ton tai KHONG bi bat). Ghi stderr vao tep roi
    # IN LAI; thu tu dong doi mot chut nhung ma thoat dung.
    bash "$@" 2>"$err"
    erc=$?
    cat "$err" >&2
    # Cac dang loi shell. `command not found` va `unbound variable` la hai cai da THAT
    # SU xay ra 01-10; ba cai con lai cung ho (lenh khong chay duoc / cu phap).
    if grep -qE 'command not found|unbound variable|syntax error|cannot execute' "$err"; then
        echo "  !! $name: CO LOI SHELL -- suite KHONG thuc thi sach:" >&2
        grep -nE 'command not found|unbound variable|syntax error|cannot execute' "$err" \
          | head -5 | sed 's/^/     /' >&2
        rm -f "$err"
        return 1
    fi
    rm -f "$err"
    return $erc
}

# Bo test LUA: `resty` NUOT ma thoat.
#
# Do duoc 18-10-2026, kiem truc tiep:
#     printf 'os.exit(1)\n' > e.lua ; resty e.lua ; echo $?   -> 0
#     printf 'error("boom")\n' > e2.lua ; resty e2.lua ; echo $?  -> 0
# Ca `os.exit(1)` lan `error()` deu cho rc=0. Vi vay `"$RESTY" x.lua || rc=1`
# KHONG BAO GIO dat rc=1, va `run.sh` da tra ve 0 trong khi
# `automation_contract` bao "92 qua, 5 hong". Chung minh bang cach chay that:
# chen mot dot bien vao `automation_guard.lua` -> 5 test hong, RUN_SH_RC=0.
#
# Moi suite Lua trong cay nay in mot dong tong ket co dinh dang. Cong nay doc
# dong do thay vi doc ma thoat:
#     "<ten>: <N> qua, <M> hong"   (phan lon)
#     "<ten>: <N> pass, <M> fail"  (quarantine_contract)
#     "L7_REGRESSION_OK <N>"       (l7_regression — khong co cot hong)
# va coi la HONG khi: M > 0, hoac co dong FAIL:/LOI, hoac KHONG co dong tong
# ket nao (suite chet giua chung vi loi cu phap/runtime thi khong in gi).
lua_suite() {
    local out rc0
    out=$(mktemp) || return 2
    "$@" >"$out" 2>&1
    rc0=$?
    cat "$out"
    local bad=0
    # Dong tong ket KHONG bat buoc co tien to ten: do duoc 18-10, 7 suite in
    # thang `171 qua, 0 hong`. Doi dau `:` o day la cach bien mot cong dung
    # thanh 7 canh bao gia.
    local SUM='(^|[[:space:]])[0-9]+[[:space:]]+(qua|pass),[[:space:]]*[0-9]+[[:space:]]+(hong|fail)'
    local BAD='(^|[[:space:]])[0-9]+[[:space:]]+(qua|pass),[[:space:]]*[1-9][0-9]*[[:space:]]+(hong|fail)'
    # 1. Cot "hong"/"fail" khac 0.
    if grep -qE "$BAD" "$out"; then
        bad=1
    fi
    # 2. Dong FAIL/LOI o dau dong. Neo `^` co y: nhieu phep thu co TEN chua
    #    chu "fail" (vi du "set stale lam p1stat fail") va chung di kem "OK".
    if grep -qE '^[[:space:]]*(FAIL|LOI)[:[:space:]]' "$out"; then
        bad=1
    fi
    # 3. Khong co dong tong ket nao -> suite khong chay den cuoi (loi cu phap
    #    hoac runtime). `resty` tra rc=0 ca khi `error()`, nen day la dau hieu
    #    DUY NHAT con lai.
    if ! grep -qE "$SUM|L7_REGRESSION_OK" "$out"; then
        echo "  !! ${2:-$1}: KHONG co dong tong ket -- suite chet giua chung" >&2
        bad=1
    fi
    rm -f "$out"
    [ "$bad" -eq 0 ] || return 1
    return $rc0
}

# `policy_test` chay DAU TIEN: registry/policy/telemetry la nen cua moi phan con
# lai, va mot registry lech detector thi bon bo test sau se bao loi kho doc thay
# vi chi ra dung nguyen nhan.
echo "── policy / registry / telemetry ────────────────────────────"
lua_suite "$RESTY" --shdict "antibot_cache 1m" "$HERE/policy_test.lua" || rc=1

echo
echo "── wordpress/paths ──────────────────────────────────────────"
lua_suite "$RESTY" --shdict "antibot_cache 1m" "$HERE/wordpress_paths_test.lua" || rc=1

echo
echo "── hop dong giua cac module ──────────────────────────"
lua_suite "$RESTY" "$HERE/contract_test.lua" || rc=1

echo
echo "── args ──────────────────────────────────────────────"
lua_suite "$RESTY" "$HERE/args_test.lua" || rc=1

echo
echo "── body ──────────────────────────────────────────────"
lua_suite "$RESTY" "$HERE/body_test.lua" || rc=1

echo
echo "── upload (P1) ───────────────────────────────────────"
lua_suite "$RESTY" "$HERE/upload_test.lua" || rc=1

echo
echo "── upload_content + cung part (buoc 3-4) ─────────────"
lua_suite "$RESTY" "$HERE/upload_content_test.lua" || rc=1

echo
echo "── upload_magic (muc 7: duoi vs byte dau) ────────────"
lua_suite "$RESTY" "$HERE/upload_magic_test.lua" || rc=1

echo
echo "── routes (muc 5: hop dong endpoint) ─────────────────"
lua_suite "$RESTY" "$HERE/routes_test.lua" || rc=1

# L7 la lop DUY NHAT tra 429/503 TRUOC khi request toi backend, va truoc ban nay
# bo kiem cua no KHONG nam trong `run.sh`. Hau qua: moi commit cham L7 di qua mot
# cong khong kiem L7. Bat duoc 05-10 bang `grep -c l7_regression run.sh` = 0 ngay
# sau khi `run.sh` vua bao rc=0 cho mot thay doi admission.
#
# `$ANTIBOT_SRC` chu khong duong dan tuong doi: bo nay chay duoc o CA HAI noi —
# repo (`antibot-core/`) lan cay da deploy (`conf/antibot/`), vi chinh loader cua
# no doc bien do. Ban dong cung `./antibot-core/` truoc day la ly do no khong vao
# duoc `run.sh`.
echo
echo "── l7 (admission + circuit breaker) ──────────────────"
lua_suite "$RESTY" "${ANTIBOT_SRC}l7/tests/slots_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}l7/tests/slots_consumers_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}l7/tests/l7_regression.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/origin_guard_contract.lua" || rc=1

# Root pipeline contract: unit test tung layer khong the bat duoc mot terminal
# exit dat sai cho lam dynamic request ne `surge.admit()`. Bo nay spy dependency
# va ghim order admission -> WAF -> access/detection -> late admit, ke ca
# verified/whitelist fast-path va log-phase release.
echo
echo "-- root pipeline contract --------------------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/pipeline_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/review_contract.lua" || rc=1
sh_suite handoff_integration "$HERE/handoff_integration_test.sh" || rc=1

echo "-- trusted proxy / Cloudflare provenance contract --------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/proxy_origin_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/origin_registry_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/cloudflare_api_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/domain_inventory_contract.lua" || rc=1

echo "-- protected secret contract -----------------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/secrets_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/actor_token_contract.lua" || rc=1

echo "-- admin mutation security contract ----------------------"
lua_suite "$RESTY" --shdict "antibot_cache 1m" \
  "${ANTIBOT_SRC}admin/tests/admin_security_test.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}admin/tests/proxy_admin_test.lua" || rc=1

echo "-- canonical decision ledger contract --------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/decision_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/unknown_browser_contradiction_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/fleet_fingerprint_contract.lua" || rc=1
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/config_local_contract.lua" || rc=1

echo "-- compiled policy schema/precedence contract ------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/policy_contract.lua" || rc=1

echo "-- persistent policy active/LKG contract -----------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/policy_store_contract.lua" || rc=1

echo "-- atomic policy publisher/rollback contract -------------"
sh_suite policy_store_test "$HERE/policy_store_test.sh" || rc=1

echo "-- signed fleet release/replay contract -------------------"
sh_suite fleet_policyctl_test "$HERE/fleet_policyctl_test.sh" || rc=1

echo "-- read-only fleet health collection contract -------------"
sh_suite fleet_health_collect_test "$HERE/fleet_health_collect_test.sh" || rc=1

echo "-- unified node-health view contract ----------------------"
sh_suite healthstat_test "$HERE/healthstat_test.sh" || rc=1

echo "-- labelled incident/shadow replay contract ---------------"
sh_suite feedbackctl_test "$HERE/feedbackctl_test.sh" || rc=1

echo "-- non-interactive preview challenge audit -----------------"
sh_suite previewstat_test "$HERE/previewstat_test.sh" || rc=1

echo "-- goodbot DNS/cache contract ---------------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/goodbot_contract.lua" || rc=1

echo "-- generic automation contract -------------------------"
lua_suite "$RESTY" --shdict "antibot_cache 1m" \
  "${ANTIBOT_SRC}tests/automation_contract.lua" || rc=1

echo "-- operator network contract ---------------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/operator_network_contract.lua" || rc=1

echo "-- trust boundary contract -----------------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/trust_contract.lua" || rc=1

echo "-- network-UA quarantine contract ----------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/quarantine_contract.lua" || rc=1

echo "-- async/hot-path contract ------------------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/hot_path_contract.lua" || rc=1

echo "-- intelligence/degraded contract -----------------------"
lua_suite "$RESTY" "${ANTIBOT_SRC}tests/intelligence_contract.lua" || rc=1

echo "── admin: duong ra bo dem L7 ──────────────────────────"
lua_suite "$RESTY" "${ANTIBOT_SRC}admin/tests/admin_l7_test.lua" || rc=1

echo "── admin: duong ra FIM (the dashboard) ────────────────"
lua_suite "$RESTY" "${ANTIBOT_SRC}admin/tests/admin_fim_test.lua" || rc=1

echo "── admin: tab WAF (bang theo domain) ──────────────────"
lua_suite "$RESTY" "${ANTIBOT_SRC}admin/tests/admin_fimwaf_test.lua" || rc=1

echo "── secaudit (bo nghiem thu ranh gioi) ────────────────"
bash "${ANTIBOT_SRC}waf/scripts/secaudit_test.sh" || rc=1

# `uploads_harden.sh` GHI vao thu muc cua khach, nen no la ban duy nhat trong cay
# nay co the pha du lieu nguoi dung. Bo kiem chay CHINH no tren mot cay `mktemp -d`
# qua `UPLOADS_HARDEN_ROOT` — khong cham /home — va ghim hai bat bien dat nhat:
# `>>` chu khong `>` (mot `>` xoa cau hinh rewrite cua khach), va mac dinh la
# CHE DO IN RA (mot lan chay quen `--apply` khong duoc ghi gi).
echo
echo "── uploads_harden.sh (cung hoa uploads/) ─────────────"
sh_suite uploads_harden_test "$HERE/uploads_harden_test.sh" || rc=1

# `fim.sh` quyet dinh cai gi DEN DUOC WAF, va truoc muc 8 no khong co phep kiem nao.
# Bo nay chay `baseline` + `check` that tren mot cay thu muc `mktemp -d` voi
# `redis-cli` GIA — khong cham /home, khong cham Redis, khong cham /var/lib.
#
# ── CONG THOI GIAN, va vi sao CHI bo nay co ──────────────────────────
#
# Do duoc 10-10 tren may dev, tung bo:
#   fim_test        27.308 ms   <- 84% TOAN BO run.sh
#   postdeploy_test  2.992 ms
#   htaccess_fixture 2.206 ms
#   contract_test    1.183 ms
#   ... 15 bo con lai deu < 320 ms
#   TOAN BO run.sh  32.425 ms
#
# Nen "test chay lau" KHONG phai nhieu bo cham — la MOT bo. Nguyen nhan khong
# phai `sleep` (da toi uu truoc day: `sleep 1` -> `sleep 0.02`, xem chu thich
# dong ~220 cua `fim_test.sh`, tiet kiem 32s) ma la ~110 lan `bash fim.sh check`,
# moi lan mot tien trinh bash+awk day du. Do la BAN CHAT cua mot bo kiem hanh vi
# dau-cuoi cho script 3.400 dong; cat no la cat do phu.
#
# VI SAO KHONG LOAI HAN du co yeu cau loai "test da on dinh": `fim.sh` la tep
# duoc sua NHIEU NHAT trong repo — lan cuoi `e412daf` (10-10, cot `mt=`), va
# chinh bo nay chan loi khi do. Module bien dong nhat khong phai module "da on
# dinh". Lich su git la bang chung, khong phai cam giac.
#
# Nen: chay KHI VA CHI KHI commit nay cham `fim.sh` hoac bo test cua no.
# Do duoc: deploy thuong 33,1s -> 6,6s; commit co sua fim.sh van 33s.
#
# FAIL-CLOSED la bat buoc: khong xac dinh duoc "doi gi" (khong co git, khong co
# HEAD~1, shallow clone) thi CHAY. Mot cong bo qua test DUNG LUC can nhat la
# dung ho loi "canh bao khong den ai" — im lang va tin sai.
# `FIM_TEST_FORCE=1` de ep chay; `RUN_BASE=<ref>` de so voi ref khac.
# `contract_test` ghim hai bat bien duoi — ca hai da that su hong mot lan.
#   touched <nhan> <duong-dan-tuong-doi-goc-repo>...
#
# TIEN TO `:/` DUOC THEM TU DONG o day. `git -C "$HERE"` dat cwd o
# `waf/scripts/`, va pathspec cua git tinh TUONG DOI VOI CWD — nen
# `antibot-core/waf/scripts/fim.sh` tro thanh
# `waf/scripts/antibot-core/waf/scripts/fim.sh`, khong khop gi, va `changed`
# RONG. Phep thu 10-10 bat duoc dung loi nay: HEAD la `e412daf` (commit SUA
# fim.sh) ma cong tra "BO QUA" — tuc cong bo qua test DUNG LUC can nhat, trong
# im lang. Them `:/` trong HAM chu khong o tung cho goi: mot cho goi quen la lo
# hong y nhu cu, va `contract_test` chi kiem duoc mot khuon.
touched() {
    local label="$1"; shift
    command -v git >/dev/null 2>&1 || { echo "khong co git"; return 0; }
    git -C "$HERE" rev-parse --git-dir >/dev/null 2>&1 || { echo "khong phai git repo"; return 0; }
    local base="${RUN_BASE:-HEAD~1}"
    git -C "$HERE" rev-parse --verify "$base" >/dev/null 2>&1 || { echo "khong co $base"; return 0; }
    local specs=() p
    for p in "$@"; do specs+=(":/$p"); done
    local changed
    changed=$(git -C "$HERE" diff --name-only "$base" HEAD -- "${specs[@]}" 2>/dev/null) || {
        echo "git diff that bai"; return 0; }
    # Cay lam viec co thay doi CHUA commit o cac tep do thi cung phai chay:
    # nguoi sua tay roi deploy ngay la duong di that.
    local dirty
    dirty=$(git -C "$HERE" status --porcelain -- "${specs[@]}" 2>/dev/null)
    [ -n "$changed" ] && { echo "$base..HEAD co sua $label"; return 0; }
    [ -n "$dirty" ]   && { echo "cay lam viec co sua $label chua commit"; return 0; }
    return 1
}
# Giu ten cu cho `contract_test` va cho de doc tai cho goi.
# `wpinv_gap.sh` KHONG o day — no co bo rieng va bo do chi 259 ms.
fim_touched() {
    touched "fim.sh" \
        'antibot-core/waf/scripts/fim.sh' \
        'antibot-core/waf/scripts/fim_test.sh' \
        'antibot-core/waf/scripts/htaccess_parse.awk' \
        'antibot-core/waf/scripts/inifile_parse.awk'
}
# `postdeploy_test` do duoc 142 GIAY tren may nguoi dung 10-10 — cham hon
# `fim_test` (27s) va la bo cham nhat ca `run.sh`. Sau khi tro `redis-cli` sang
# stub no con 2,1s, nhung van gac: no chay `postdeploy.sh` NAM lan, va tren may
# co du lieu that moi lan deu doc lai cua so log.
postdeploy_touched() {
    touched "postdeploy.sh" \
        'antibot-core/waf/scripts/postdeploy.sh' \
        'antibot-core/waf/scripts/postdeploy_test.sh' \
        'antibot-core/waf/scripts/wafstat.sh' \
        'antibot-core/waf/scripts/inifile_parse.awk'
}

# `postdeploy.sh` la mot lenh DO, va mot lenh do hong khong bao loi — no tra ve
# so trong-co-ly. Bo nay sinh log GIA co dap an biet truoc roi doi chieu. Dat
# khoi CHAY sau dinh nghia `postdeploy_touched`; bash khong hoist ham va ban cu
# goi ham truoc khi dinh nghia, bao `command not found` roi bo qua suite.
echo
echo "── postdeploy.sh (bao cao tu kiem) ───────────────────"
if [ "${POSTDEPLOY_TEST_FORCE:-0}" = "1" ]; then
    echo "  POSTDEPLOY_TEST_FORCE=1 — chay bat buoc."
    sh_suite postdeploy_test "$HERE/postdeploy_test.sh" || rc=1
elif reason=$(postdeploy_touched); then
    echo "  chay vi: $reason"
    sh_suite postdeploy_test "$HERE/postdeploy_test.sh" || rc=1
else
    echo "  BO QUA: commit nay khong cham postdeploy.sh / postdeploy_test.sh / wafstat.sh."
    echo "  Ep chay: POSTDEPLOY_TEST_FORCE=1 $0"
fi

echo
echo "── fim.sh (muc 8: tep cau hinh bi sua) ───────────────"
if [ "${FIM_TEST_FORCE:-0}" = "1" ]; then
    echo "  FIM_TEST_FORCE=1 — chay bat buoc."
    sh_suite fim_test "$HERE/fim_test.sh" || rc=1
elif reason=$(fim_touched); then
    echo "  chay vi: $reason"
    sh_suite fim_test "$HERE/fim_test.sh" || rc=1
else
    echo "  BO QUA (27s): commit nay khong cham fim.sh / fim_test.sh / *_parse.awk."
    echo "  Ep chay: FIM_TEST_FORCE=1 $0"
fi

# `wpinv` ghi CHINH cac khoa ma `is_wp_root` doc, va ba luat HARD-BLOCK duoc gate
# bang chung. Lech mot ky tu la inventory ghi mot noi, WAF doc mot noi.
echo
echo "── fim.sh wpinv (inventory WordPress root) ───────────"
sh_suite wpinv_test "$HERE/wpinv_test.sh" || rc=1

# HAI parser `.htaccess` (Lua doc part upload, awk doc tep tren dia) tra loi CUNG
# mot cau hoi bang hai hien thuc. Bo nay chay ca hai tren CUNG tap fixture va doi
# chung dong y — lech theo huong awk bo sot la FALSE NEGATIVE im lang.
echo
echo "── hai parser .htaccess tren cung tap fixture ────────"
sh_suite htaccess_fixture_test "$HERE/htaccess_fixture_test.sh" || rc=1

# `p1stat.sh` la cong quyet dinh production, nen cung phai co oracle rieng:
# doc dung current + rotated gzip, fail khi schema thieu, va fail neu set/confirm
# duoc ghi ma completed-second moi nhat khong co hard error.
echo
echo "── p1stat.sh (log rotation + circuit freshness) ─────────"
sh_suite p1stat_test "$HERE/p1stat_test.sh" || rc=1

# `epstat.sh` tra loi "co promote endpoint inflight sang enforce duoc chua", nen
# cung la cong quyet dinh production. Oracle phu them hai bay rieng cua no:
# cong phien ban phai chan ban CON CHIA scope theo prefix (so epif cua ban do bi
# nhan len theo so tien to ngon ngu), va `mktime` phai bu offset cua dong log.
echo
echo "── epstat.sh (endpoint budget + mui gio log) ────────────"
sh_suite epstat_test "$HERE/epstat_test.sh" || rc=1

# `ephours.sh` tra loi "cot nao vot len truoc", tuc no quyet dinh huong chan
# doan. Oracle cua no ghim dung hai bay da lam hong output that 18-10: cot
# KET THUC bang `ts=` (`sclients=`, `xf_hits=`, `exists=`, `parts=`) va sap
# xep theo chuoi tren `dd/Mon/yyyy`.
echo
echo "── ephours.sh (luu luong theo gio: oembed vs AI bot) ────"
sh_suite ephours_test "$HERE/ephours_test.sh" || rc=1

# `fleetstat.sh` nhin TOAN MAY thay vi mot domain. No ton tai vi han muc cua
# `automation_guard` khoa theo (host, principal): mot bot quet N domain co N
# ngan sach doc lap, nen moi bang chi nhin mot domain deu bo sot dung cho do.
echo
echo "── fleetstat.sh (toan may: domain, principal, phanh) ───"
sh_suite fleetstat_test "$HERE/fleetstat_test.sh" || rc=1

# `costrank.sh` xep hang theo CHI PHI TICH LUY chu khong theo so luot: mot bot
# gui 1.498 request tra trong 50ms ton it hon 195 request treo 60 giay.
echo
echo "── costrank.sh (chi phi tich luy + phat hien treo) ─────"
sh_suite costrank_test "$HERE/costrank_test.sh" || rc=1

# `autthr.sh` tra loi "GPTBot bi throttle NHU THE NAO". Can script rieng vi
# cot `autaxis` KHONG tra loi duoc: no la truc co ti le cao nhat, duoc dat cho
# MOI dong aut=1 ke ca khi khong co gi vuot nguong, nen `grep autaxis=fleet` dem
# ca nhung bot chua he bi chan (ahrefsbot/bingbot trong output 18-10).
echo
echo "-- autthr.sh (ai bi chan that, truc nao vuot) ---------"
sh_suite autthr_test "$HERE/autthr_test.sh" || rc=1

# `actor24.sh` la duong do DUY NHAT cho chu the moi cua an dai han (actor/q2,
# 02a0914). Khong co no thi `bsup=no_presented_actor` va `fp_candidate` chi
# doc duoc bang mat tren log 300 MB. Bo kiem chay CHINH no tren mot cay
# `mktemp -d` co dap an biet truoc -- khong cham /var/log, khong cham Redis.
echo
echo "-- actor24.sh (actor/q2 telemetry, rotated logs) ------"
sh_suite actor24_test "$HERE/actor24_test.sh" || rc=1

# Fast post-deploy monitor.  It shares the production secret validator with
# deploy.sh, separates cookie rejection from local signing failure, and exits
# non-zero on secret/scope degradation so an external monitor can alert.
echo
echo "-- actor_health.sh (secret + recent actor/q2 health) --"
sh_suite actor_health_test "$HERE/actor_health_test.sh" || rc=1

echo
echo "-- qchstat.sh (query-churn distribution, rotated logs) --"
sh_suite qchstat_test "$HERE/qchstat_test.sh" || rc=1

echo
echo "-- cwbstat.sh (completed-work distribution, deduplicated) --"
sh_suite cwbstat_test "$HERE/cwbstat_test.sh" || rc=1

echo
echo "-- rwbstat.sh / rwbcanary.sh (resource canary outcomes) --"
sh_suite rwbstat_test "$HERE/rwbstat_test.sh" || rc=1

echo
echo "-- ogstat.sh (origin-guard shadow deadline contract) --"
sh_suite ogstat_test "$HERE/ogstat_test.sh" || rc=1

echo
echo "-- origin snapshot (Apache + PHP-FPM pool capacity) --"
sh_suite origin_snapshot_test "$HERE/origin_snapshot_test.sh" || rc=1

echo
echo "-- qchreplay.sh (offline historical incident replay) ----"
sh_suite qchreplay_test "$HERE/qchreplay_test.sh" || rc=1

echo
echo "-- measure.sh (proxy proof + timestamp window) -----------"
sh_suite measure_test "$HERE/measure_test.sh" || rc=1

# Available only in the source checkout, not in the deployed Lua-only tree.
if [ -f "${ANTIBOT_SRC}../nginx/deploy_transaction_test.sh" ]; then
    sh_suite deploy_transaction "${ANTIBOT_SRC}../nginx/deploy_transaction_test.sh" || rc=1
    sh_suite hairpin "${ANTIBOT_SRC}../nginx/hairpin_test.sh" || rc=1
fi
exit $rc
