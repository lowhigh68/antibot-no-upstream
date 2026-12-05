#!/bin/bash
set -eu
if [ -n "${ORIGIN_SNAPSHOT_TEST_TMPDIR:-}" ]; then
    TEST_TMP_BASE=$ORIGIN_SNAPSHOT_TEST_TMPDIR
else
    TEST_TMP_BASE=${TMPDIR:-/tmp}
    # Use the normal temporary directory when executable.  On hosts where it
    # is mounted noexec, keep fixtures beside this script (the deployed tree
    # is executable) instead of making deploy fail before syncing code.
    TEST_TMP_PROBE="$TEST_TMP_BASE/.origin-snapshot-exec-probe.$$"
    if ! printf '#!/bin/sh\nexit 0\n' > "$TEST_TMP_PROBE" \
        || ! chmod 0700 "$TEST_TMP_PROBE" \
        || ! "$TEST_TMP_PROBE" >/dev/null 2>&1; then
        TEST_TMP_BASE=$(dirname "$0")
    fi
    rm -f -- "$TEST_TMP_PROBE"
fi
mkdir -p -- "$TEST_TMP_BASE"
TEST_TMP_BASE=$(cd -- "$TEST_TMP_BASE" && pwd)
T=$(mktemp -d "$TEST_TMP_BASE/.origin-snapshot-test.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
mkdir -p "$T/php81/etc/php-fpm.d" "$T/php83/etc/php-fpm.d" "$T/bin" "$T/log" \
    "$T/da/users/napthung" \
    "$T/da/users/dauser/php" \
    "$T/home/napthung/domains/site.test/public_html" \
    "$T/home/napthung/domains/site.test/public_html/shop" \
    "$T/home/napthung/domains/secure.test/private_html"

cat > "$T/da/users/napthung/httpd.conf" <<EOF
$(printf '\t')DocumentRoot "$T/home/napthung/domains/site.test/public_html"
    SetHandler "proxy:unix:/usr/local/php81/sockets/webapps.sock|fcgi://localhost"
$(printf '\t')DocumentRoot "$T/home/napthung/domains/site.test/public_html/shop"
    SetHandler "proxy:unix:/usr/local/php81/sockets/webapps.sock|fcgi://localhost"
$(printf '\t')DocumentRoot "$T/home/napthung/domains/secure.test/private_html"
    SetHandler "proxy:unix:/usr/local/php81/sockets/webapps.sock|fcgi://localhost"
EOF

cat > "$T/php81/etc/php-fpm.d/pools.conf" <<'EOF'
[napthung]
pm = dynamic
pm.max_children = 4

[other]
pm = dynamic
pm.max_children = 20

[foo|bar]
pm = dynamic
pm.max_children = 7
EOF
cat > "$T/php83/etc/php-fpm.d/pools.conf" <<'EOF'
[napthung]
pm = dynamic
pm.max_children = 30
EOF
cat > "$T/da/users/dauser/php/php-fpm74.conf" <<'EOF'
[dauser]
pm = dynamic
pm.max_children = 12
EOF
cat > "$T/bin/httpd" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-M" ]; then echo 'mpm_event_module (shared)'; fi
EOF
cat > "$T/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' 'BusyWorkers: 5' 'IdleWorkers: 95'
EOF
chmod 0755 "$T/bin/httpd" "$T/bin/curl"

run_snapshot() {
    rm -f "$T/out"
    ANTIBOT_ORIGIN_SNAPSHOT="$T/out" ANTIBOT_ORIGIN_LOG="$T/log/guard.log" \
    ANTIBOT_HTTPD_STATUS_URL=http://fake ANTIBOT_HTTPD_BIN="$T/bin/httpd" \
    ANTIBOT_FPM_CONFIG_ROOT="$T" ANTIBOT_PS_BIN="$T/bin/ps" \
    ANTIBOT_DA_HOME_ROOT="$T/home" \
    ANTIBOT_DA_DATA_ROOT="$T/da/users" \
    ANTIBOT_HTTPD_MAX_WORKERS=100 ANTIBOT_CAPACITY_PERCENT=70 \
    PATH="$T/bin:$PATH" bash "$(dirname "$0")/antibot-origin-snapshot.sh"
}

# Same pool name under two PHP roots is two capacities, not one aggregate.
cat > "$T/bin/ps" <<EOF
#!/bin/sh
cat <<'PS'
100 1 php-fpm: master process ($T/php81/etc/php-fpm.conf)
200 1 php-fpm: master process ($T/php83/etc/php-fpm.conf)
300 1 php-fpm: master process (/usr/local/php74/etc/php-fpm.conf)
101 100 php-fpm: pool napthung
102 100 php-fpm: pool napthung
201 200 php-fpm: pool napthung
301 300 php-fpm: pool dauser
PS
EOF
chmod 0755 "$T/bin/ps"
run_snapshot
grep -q 'fpm_active=2' "$T/out"
grep -q 'fpm_max=4' "$T/out"
grep -q 'fpm_pool=.*php81.*:napthung' "$T/out"
grep -q 'fpm_pools=5' "$T/out"
grep -q 'fpm_state=pool' "$T/out"
grep -q 'safe_capacity=-1' "$T/out"
grep -q 'pool_name=napthung.*pool_active=2.*pool_max=4.*pool_safe=2' "$T/out"
grep -q 'pool_root=_usr_local_php74.*pool_name=dauser.*pool_max=12' "$T/out"
grep -q 'map_docroot=.*home/napthung/domains/site.test/public_html map_user=napthung' "$T/out"
grep -q 'map_docroot=.*home/napthung/domains/site.test/public_html map_user=napthung map_php_root=.*usr_local_php81' "$T/out"
grep -q 'map_docroot=.*public_html/shop map_user=napthung map_php_root=.*usr_local_php81' "$T/out"
grep -q 'map_docroot=.*secure.test/private_html map_user=napthung map_php_root=.*usr_local_php81' "$T/out"

# A live pool absent from configuration is unknown, never active=0.
cat > "$T/bin/ps" <<EOF
#!/bin/sh
cat <<'PS'
300 1 php-fpm: master process ($T/php81/etc/php-fpm.conf)
301 300 php-fpm: pool ghost
PS
EOF
chmod 0755 "$T/bin/ps"
run_snapshot
grep -q 'fpm_active=-1' "$T/out"
grep -q 'fpm_max=-1' "$T/out"
grep -q 'fpm_state=partial' "$T/out"
grep -q 'fpm_unknown_active=1' "$T/out"
run_snapshot
run_snapshot
grep -q 'WARN snapshot incomplete' "$T/log/guard.log"

# A failed process listing is a measurement error, not zero activity.
cat > "$T/bin/ps" <<EOF
#!/bin/sh
exit 1
EOF
chmod 0755 "$T/bin/ps"
run_snapshot
grep -q 'fpm_active=-1' "$T/out"
grep -q 'fpm_state=ps_error' "$T/out"

# A delimiter in a pool name cannot corrupt the one-line snapshot.
cat > "$T/bin/ps" <<EOF
#!/bin/sh
cat <<'PS'
400 1 php-fpm: master process ($T/php81/etc/php-fpm.conf)
401 400 php-fpm: pool foo|bar
PS
EOF
chmod 0755 "$T/bin/ps"
run_snapshot
! grep -q 'fpm_pool=.*|' "$T/out"
grep -q 'fpm_state=pool' "$T/out"

echo 'origin_snapshot_test: 20 pass, 0 fail'
