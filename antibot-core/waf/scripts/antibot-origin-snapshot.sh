#!/usr/bin/env bash
# Produce the atomic snapshot consumed by antibot-core/l7/origin_guard.lua.
# Run this OUTSIDE nginx (systemd timer or cron, normally every 5-10 seconds).
# A missing/unreadable status endpoint writes no valid snapshot; Lua then fails
# open and keeps telemetry off rather than shedding traffic on guessed values.
set -u

OUT=${ANTIBOT_ORIGIN_SNAPSHOT:-/run/antibot/httpd-guard.status}
LOG=${ANTIBOT_ORIGIN_LOG:-/var/log/antibot/httpd-guard.log}
STATUS_URL=${ANTIBOT_HTTPD_STATUS_URL:-http://127.0.0.1/server-status?auto}
TMP="${OUT}.tmp.$$"
HTTPD_BIN=${ANTIBOT_HTTPD_BIN:-}

# systemd has a deliberately small PATH on some DirectAdmin/AlmaLinux hosts;
# do not depend on `command -v httpd` there.
if [ -z "$HTTPD_BIN" ]; then
    HTTPD_BIN=$(command -v httpd 2>/dev/null || true)
fi
if [ -z "$HTTPD_BIN" ] && [ -x /usr/sbin/httpd ]; then
    HTTPD_BIN=/usr/sbin/httpd
fi

mkdir -p "${OUT%/*}" "${LOG%/*}" 2>/dev/null || exit 1

raw=$(curl -fsS --max-time 1 --connect-timeout 1 "$STATUS_URL" 2>/dev/null) || exit 0
busy=$(printf '%s\n' "$raw" | awk -F: '$1=="BusyWorkers"{gsub(/[[:space:]]/,"",$2);print $2;exit}')
max=$(printf '%s\n' "$raw" | awk -F: '$1=="MaxRequestWorkers"{gsub(/[[:space:]]/,"",$2);print $2;exit}')

# Apache mod_status does not expose MaxRequestWorkers on every 2.4 build.
# Supply the active MPM value once in the service environment in that case;
# if absent, derive it from the active mpm_* block.  Never infer it from
# IdleWorkers (which is only a current spare count).
if [ -z "$max" ]; then max=${ANTIBOT_HTTPD_MAX_WORKERS:-}; fi
if [ -z "$max" ] && [ -x "$HTTPD_BIN" ]; then
    mpm=$("$HTTPD_BIN" -M 2>/dev/null |
        awk '/mpm_(event|worker|prefork)_module/ {print $1; exit}')
    case "$mpm" in
        mpm_event_module)   block=mpm_event_module ;;
        mpm_worker_module)  block=mpm_worker_module ;;
        mpm_prefork_module) block=mpm_prefork_module ;;
        *)                  block= ;;
    esac
    if [ -n "$block" ]; then
        for conf in /etc/httpd/conf/extra/httpd-mpm.conf \
                    /etc/httpd/conf.d/*.conf; do
            [ -f "$conf" ] || continue
            max=$(awk -v block="$block" '
                $0 ~ "<IfModule[[:space:]]+" block "[[:space:]]*>" {inside=1; next}
                inside && $0 ~ /^[[:space:]]*MaxRequestWorkers[[:space:]]+/ {
                    print $2; exit
                }
                inside && $0 ~ /^[[:space:]]*<\\/IfModule>/ {inside=0}
            ' "$conf")
            [ -n "$max" ] && break
        done
    fi
fi

case "$busy" in (''|*[!0-9]*) exit 0;; esac
case "$max" in (''|*[!0-9]*|0) exit 0;; esac
[ "$busy" -le "$max" ] || exit 0

# Optional FPM status endpoint.  It is intentionally opt-in: different
# DirectAdmin/PHP-FPM layouts expose different URLs.  Apache-only snapshots
# remain valid and are still useful for adaptive pressure.
fpm_active=-1
fpm_max=-1
if [ -n "${ANTIBOT_FPM_STATUS_URL:-}" ]; then
    fpm_raw=$(curl -fsS --max-time 1 --connect-timeout 1 \
        "$ANTIBOT_FPM_STATUS_URL" 2>/dev/null || true)
    fpm_active=$(printf '%s\n' "$fpm_raw" |
        awk -F: '$1=="active processes"{gsub(/[[:space:]]/,"",$2);print $2;exit}')
    case "$fpm_active" in (''|*[!0-9]*) fpm_active=-1;; esac
    # FPM status does not expose max_children consistently.  Use an explicit
    # env value; never confuse "max children reached" (a cumulative counter)
    # with the actual pool capacity.
    fpm_max=${ANTIBOT_FPM_MAX_CHILDREN:--1}
    case "$fpm_max" in (''|*[!0-9]*) fpm_max=-1;; esac
fi

# Apache MaxRequestWorkers is not the PHP/application capacity.  Do not turn
# it into a false safe budget when FPM capacity is unknown; Lua will use the
# conservative fallback_host_limit until ANTIBOT_FPM_MAX_CHILDREN is supplied.
safe=-1
if [ "$max" -gt 0 ] && [ "$fpm_max" -gt 0 ]; then
    httpd_safe=$((max * 70 / 100))
    fpm_safe=$((fpm_max * 70 / 100))
    safe=$httpd_safe
    [ "$fpm_safe" -lt "$safe" ] && safe=$fpm_safe
fi

ts=$(date +%s)
origin=${ANTIBOT_ORIGIN_NAME:-apache-main}
{
    printf 'ts=%s busy=%s max=%s fpm_active=%s fpm_max=%s safe_capacity=%s origin=%s\n' \
        "$ts" "$busy" "$max" "$fpm_active" "$fpm_max" "$safe" "$origin"
} >"$TMP" || exit 1
mv -f -- "$TMP" "$OUT" || { rm -f -- "$TMP"; exit 1; }

printf 'ts=%s busy=%s max=%s fpm_active=%s fpm_max=%s safe_capacity=%s origin=%s\n' \
    "$ts" "$busy" "$max" "$fpm_active" "$fpm_max" "$safe" "$origin" >>"$LOG" 2>/dev/null || true
