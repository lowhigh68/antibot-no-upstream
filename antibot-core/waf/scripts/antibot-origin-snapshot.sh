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
FPM_CONFIG_ROOT=${ANTIBOT_FPM_CONFIG_ROOT:-/usr/local}
PS_BIN=${ANTIBOT_PS_BIN:-$(command -v ps 2>/dev/null || true)}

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
                inside && index($0, "</IfModule>") {inside=0}
            ' "$conf")
            [ -n "$max" ] && break
        done
    fi
fi

case "$busy" in (''|*[!0-9]*) exit 0;; esac
case "$max" in (''|*[!0-9]*|0) exit 0;; esac
[ "$busy" -le "$max" ] || exit 0

# Optional FPM status endpoint.  It is a supplementary source when configured;
# automatic per-pool discovery below remains the default for DirectAdmin hosts.
fpm_active=-1
fpm_max=-1
fpm_pool=-
fpm_pools=0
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

# DirectAdmin commonly runs many PHP-FPM masters/pools without exposing a
# status endpoint.  Discover every configured pm.max_children and count live
# `php-fpm: pool NAME` workers.  The worst active/max ratio is used as the FPM
# pressure signal; this avoids an idle pool hiding a saturated pool.
pool_max_data=$(
    find "$FPM_CONFIG_ROOT"/php* -type f \( -name 'php-fpm.conf' -o -path '*/php-fpm.d/*.conf' \) \
        -print 2>/dev/null |
    while IFS= read -r conf; do
        awk '
            /^[[:space:]]*\[/ {
                pool=$0
                sub(/^[[:space:]]*\[/,"",pool)
                sub(/\][[:space:]]*$/,"",pool)
                if (pool=="global") pool=""
            }
            pool != "" && /^[[:space:]]*pm[.]max_children[[:space:]]*=/ {
                v=$0
                sub(/^[^=]*=[[:space:]]*/,"",v)
                sub(/[[:space:]].*$/,"",v)
                if (v ~ /^[0-9]+$/ && v > 0) print pool "\t" v
            }
        ' "$conf"
    done
)
pool_active_data=$("$PS_BIN" -eo args= 2>/dev/null | awk '
    /php-fpm:[[:space:]]+pool[[:space:]]+/ {
        p=$0
        sub(/^.*php-fpm:[[:space:]]+pool[[:space:]]+/,"",p)
        sub(/[[:space:]]+$/,"",p)
        if (p != "") active[p]++
    }
    END { for (p in active) print p "\t" active[p] }
')

if [ -n "$pool_max_data" ]; then
    pool_best=$(awk -F '\t' '
        FNR==NR { max[$1]+=$2; next }
        NF>=2 { active[$1]+=$2 }
        END {
            n=0; best=-1; bp="-"; ba=-1; bm=-1
            for (p in max) {
                n++
                a=active[p]+0; m=max[p]+0
                if (m>0 && a/m > best) { best=a/m; bp=p; ba=a; bm=m }
            }
            if (n>0 && bm>0) printf "%s|%d|%d|%d\n",bp,ba,bm,n
        }
    ' <(printf '%s\n' "$pool_max_data") <(printf '%s\n' "$pool_active_data"))
    if [ -n "$pool_best" ]; then
        IFS='|' read -r pool_name pool_a pool_m pool_n <<EOF
$pool_best
EOF
        # Prefer the discovered per-pool ratio over an aggregate endpoint when
        # it is higher; otherwise retain the explicit endpoint measurement.
        if [ "$fpm_max" -le 0 ] || awk -v a="$pool_a" -v m="$pool_m" \
            -v ea="$fpm_active" -v em="$fpm_max" 'BEGIN { exit !(em<=0 || a/m > ea/em) }'; then
            fpm_active=$pool_a
            fpm_max=$pool_m
            fpm_pool=$pool_name
        fi
        fpm_pools=$pool_n
    fi
fi

# Apache MaxRequestWorkers is not the PHP/application capacity.  The selected
# FPM pool capacity is used when discovered; otherwise safe_capacity stays -1
# and Lua uses its conservative fallback_host_limit.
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
    printf 'ts=%s busy=%s max=%s fpm_active=%s fpm_max=%s fpm_pool=%s fpm_pools=%s safe_capacity=%s origin=%s\n' \
        "$ts" "$busy" "$max" "$fpm_active" "$fpm_max" "$fpm_pool" "$fpm_pools" "$safe" "$origin"
} >"$TMP" || exit 1
mv -f -- "$TMP" "$OUT" || { rm -f -- "$TMP"; exit 1; }

printf 'ts=%s busy=%s max=%s fpm_active=%s fpm_max=%s fpm_pool=%s fpm_pools=%s safe_capacity=%s origin=%s\n' \
    "$ts" "$busy" "$max" "$fpm_active" "$fpm_max" "$fpm_pool" "$fpm_pools" "$safe" "$origin" >>"$LOG" 2>/dev/null || true
