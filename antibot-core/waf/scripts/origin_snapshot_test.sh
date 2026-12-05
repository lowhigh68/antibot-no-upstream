#!/bin/bash
set -eu
T=$(mktemp -d "${TMPDIR:-/tmp}/origin-snapshot-test.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
mkdir -p "$T/php81/etc/php-fpm.d" "$T/bin" "$T/log"
cat > "$T/php81/etc/php-fpm.d/pools.conf" <<'EOF'
[napthung]
pm = dynamic
pm.max_children = 4

[other]
pm = dynamic
pm.max_children = 20
EOF
cat > "$T/bin/httpd" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-M" ]; then
    echo 'mpm_event_module (shared)'
fi
EOF
cat > "$T/bin/ps" <<'EOF'
#!/bin/sh
printf '%s\n' 'php-fpm: pool napthung' 'php-fpm: pool napthung' 'php-fpm: pool other'
EOF
cat > "$T/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' 'BusyWorkers: 5' 'IdleWorkers: 95'
EOF
chmod 0755 "$T/bin/httpd" "$T/bin/ps" "$T/bin/curl"
ANTIBOT_ORIGIN_SNAPSHOT="$T/out" ANTIBOT_ORIGIN_LOG="$T/log/guard.log" \
ANTIBOT_HTTPD_STATUS_URL=http://fake \
ANTIBOT_HTTPD_BIN="$T/bin/httpd" ANTIBOT_FPM_CONFIG_ROOT="$T" \
ANTIBOT_PS_BIN="$T/bin/ps" ANTIBOT_HTTPD_MAX_WORKERS=100 PATH="$T/bin:$PATH" \
bash "$(dirname "$0")/antibot-origin-snapshot.sh"
grep -q 'fpm_active=2' "$T/out"
grep -q 'fpm_max=4' "$T/out"
grep -q 'fpm_pool=napthung' "$T/out"
grep -q 'fpm_pools=2' "$T/out"
grep -q 'safe_capacity=2' "$T/out"
echo 'origin_snapshot_test: 5 pass, 0 fail'
