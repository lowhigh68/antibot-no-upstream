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
DA_HOME_ROOT=${ANTIBOT_DA_HOME_ROOT:-/home}
DA_DATA_ROOT=${ANTIBOT_DA_DATA_ROOT:-/usr/local/directadmin/data/users}
MAX_SNAPSHOT_LINES=${ANTIBOT_MAX_SNAPSHOT_LINES:-10000}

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

# Optional FPM status endpoint.  A valid endpoint is authoritative.  If it is
# configured but incomplete, fall back to per-pool discovery; never turn an
# incomplete measurement into zero capacity.
fpm_active=-1
fpm_max=-1
fpm_pool=-
fpm_pools=0
fpm_unknown_active=0
fpm_unknown_pools=0
fpm_state=unavailable
pool_records=

endpoint_valid=0
if [ -n "${ANTIBOT_FPM_STATUS_URL:-}" ]; then
    fpm_raw=$(curl -fsS --max-time 1 --connect-timeout 1 \
        "$ANTIBOT_FPM_STATUS_URL" 2>/dev/null || true)
    endpoint_active=$(printf '%s\n' "$fpm_raw" |
        awk -F: '$1=="active processes"{gsub(/[[:space:]]/,"",$2);print $2;exit}')
    endpoint_max=${ANTIBOT_FPM_MAX_CHILDREN:--1}
    case "$endpoint_active" in (''|*[!0-9]*) endpoint_active=-1;; esac
    case "$endpoint_max" in (''|*[!0-9]*) endpoint_max=-1;; esac
    if [ "$endpoint_active" -ge 0 ] && [ "$endpoint_max" -gt 0 ] \
       && [ "$endpoint_active" -le "$endpoint_max" ]; then
        fpm_active=$endpoint_active; fpm_max=$endpoint_max
        fpm_pool=endpoint; fpm_state=endpoint
        endpoint_valid=1
    fi
fi

if [ "$endpoint_valid" -eq 0 ]; then
    # DirectAdmin commonly runs many PHP-FPM masters/pools without exposing a
    # status endpoint.  Keep the PHP root/version in the key: the same pool
    # name under php81 and php83 is two different pools and must not share
    # capacity.  Output is tab-delimited; pool names are sanitized before the
    # snapshot is written, so a literal '|' cannot corrupt Lua's packing.
    pool_max_data=$(
        {
            find "$FPM_CONFIG_ROOT"/php* -type f \( -name 'php-fpm.conf' -o -path '*/php-fpm.d/*.conf' \) \
                -print 2>/dev/null
            # DirectAdmin stores per-user pool definitions outside the PHP
            # tree: data/users/<user>/php/php-fpm<version>.conf.
            if [ -d "$DA_DATA_ROOT" ]; then
                find "$DA_DATA_ROOT" -type f \
                    -path '*/php/php-fpm[0-9]*.conf' -print 2>/dev/null
            fi
        } | sort -u |
        while IFS= read -r conf; do
            case "$conf" in
                */users/*/php/php-fpm[0-9]*.conf)
                    version=${conf##*/php-fpm}
                    version=${version%.conf}
                    owner="/usr/local/php${version}"
                    ;;
                *)
                    owner=${conf%%/etc/php-fpm*}
                    ;;
            esac
            awk -v owner="$owner" '
                /^[[:space:]]*\[/ {
                    pool=$0; sub(/^[[:space:]]*\[/,"",pool); sub(/\][[:space:]]*$/,"",pool)
                    if (pool=="global") pool=""
                }
                pool != "" && /^[[:space:]]*pm[.]max_children[[:space:]]*=/ {
                    v=$0; sub(/^[^=]*=[[:space:]]*/,"",v); sub(/[[:space:]].*$/,"",v)
                    if (v ~ /^[0-9]+$/ && v > 0) print owner "\t" pool "\t" v
                }
            ' "$conf"
        done
    )

    ps_ok=1
    if [ -z "$PS_BIN" ] || ! ps_raw=$("$PS_BIN" -eo pid=,ppid=,args= 2>/dev/null); then
        ps_ok=0
        ps_raw=
    fi
    pool_active_data=$(printf '%s\n' "$ps_raw" | awk '
    function owner_of(a, p) {
        if (match(a,/\/[^ )]+\/etc\/php-fpm[^ )]*/)) {
            p=substr(a,RSTART,RLENGTH); sub(/\/etc\/php-fpm.*/,"",p); return p
        }
        return ""
    }
    {
        pid=$1; ppid=$2; a=$0; sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]*/,"",a)
        if (a ~ /php-fpm:[[:space:]]+master process/) master[pid]=owner_of(a)
        else if (a ~ /php-fpm:[[:space:]]+pool[[:space:]]+/) {
            p=a; sub(/^.*php-fpm:[[:space:]]+pool[[:space:]]+/,"",p); sub(/[[:space:]]+$/,"",p)
            pool[pid]=p; parent[pid]=ppid
        }
    }
    END {
        for (pid in pool) {
            cur=parent[pid]; o=""
            for (i=1; i<=4 && cur!=""; i++) {
                if (master[cur] != "") { o=master[cur]; break }
                cur=parent[cur]
            }
            # A command line containing `php-fpm: pool` is not sufficient:
            # require an actual master ancestor, otherwise grep/awk probes
            # can inflate fpm_unknown_active and force a false partial state.
            if (o != "") print o "\t" pool[pid] "\t1"
        }
    }' )

    pool_best=$(awk -F '\t' '
        $1=="M" { max[$2 SUBSEP $3]+=$4; next }
        $1=="A" { if ($2=="-") unknown[$3]+=$4; else active[$2 SUBSEP $3]+=$4; next }
        END {
            n=0; best=-1; bo="-"; bp="-"; ba=-1; bm=-1; ua=0; un=0
            for (k in max) {
                n++; split(k,x,SUBSEP); a=active[k]+0; m=max[k]+0
                if (m>0 && a/m > best) { best=a/m; bo=x[1]; bp=x[2]; ba=a; bm=m }
            }
            for (p in unknown) { ua+=unknown[p]; un++ }
            for (k in active) {
                if (!(k in max)) { ua+=active[k]; un++ }
            }
            printf "%s\t%s\t%d\t%d\t%d\t%d\t%d\n",bo,bp,ba,bm,n,ua,un
        }
    ' <(printf '%s\n' "$pool_max_data" | awk -F '\t' 'NF>=3 {print "M\t"$0}') \
      <(printf '%s\n' "$pool_active_data" | awk -F '\t' 'NF>=3 {print "A\t"$0}'))

    IFS=$'\t' read -r pool_owner pool_name pool_a pool_m pool_n unknown_a unknown_n <<EOF
$pool_best
EOF
    fpm_pools=${pool_n:-0}; fpm_unknown_active=${unknown_a:-0}; fpm_unknown_pools=${unknown_n:-0}
    pool_records=$(awk -F '\t' '
        $1=="M" { max[$2 SUBSEP $3]+=$4; next }
        $1=="A" { if ($2=="-") next; active[$2 SUBSEP $3]+=$4; next }
        END {
            for (k in max) {
                split(k,x,SUBSEP); print x[1] "\t" x[2] "\t" (active[k]+0) "\t" max[k]
            }
        }
    ' <(printf '%s\n' "$pool_max_data" | awk -F '\t' 'NF>=3 {print "M\t"$0}') \
      <(printf '%s\n' "$pool_active_data" | awk -F '\t' 'NF>=3 {print "A\t"$0}'))
    if [ "$ps_ok" -eq 0 ]; then
        fpm_active=-1; fpm_max=-1; fpm_pool=unknown; fpm_state=ps_error
    elif [ "$fpm_unknown_active" -gt 0 ]; then
        # Do not turn an unconfigured live pool into active=0 or make a
        # partial measurement eligible for pressure/enforcement.
        fpm_active=-1; fpm_max=-1; fpm_pool=unknown; fpm_state=partial
    elif [ "${pool_m:-0}" -gt 0 ]; then
        fpm_active=$pool_a; fpm_max=$pool_m
        fpm_pool="${pool_owner}:${pool_name}"; fpm_state=pool
    fi
fi

case "$fpm_pool" in
    unknown|-) : ;;
    *) fpm_pool=$(printf '%s' "$fpm_pool" | sed 's/[^A-Za-z0-9_.:-]/_/g') ;;
esac

# Build a fallback DA docroot inventory outside the request path.  The vhost
# inventory below is preferred because it also contains subdomain/private_html
# roots; this fallback covers hosts whose generated httpd.conf is unavailable.
fallback_map=$(
    find "$DA_HOME_ROOT" -mindepth 4 -maxdepth 4 -type d \( \
        -path '*/domains/*/public_html' -o \
        -path '*/domains/*/private_html' \) -print 2>/dev/null |
    awk ' {
        p = $0
        # DA roots are /home/<user>/domains/<domain>/public_html.  Do not
        # use a fixed slash-field ($3): tests, containers and alternate
        # DA_HOME_ROOT prefixes add fields before /home/.
        sub(/^.*\/home\//, "", p)
        n = split(p, a, "/")
        if (n >= 4 && a[2] == "domains" \
            && (a[4] == "public_html" || a[4] == "private_html"))
            print $0 "\t" a[1]
    }'
)
map_data=$fallback_map

# When a user has pools with the same name under multiple PHP roots, join the
# docroot to the PHP root recorded by DirectAdmin's generated Apache vhost.
# This is an offline inventory read by the timer only.  If DA has no readable
# vhost mapping, the Lua join remains deliberately ambiguous/fail-open.
if [ -d "$DA_DATA_ROOT" ]; then
    vhost_map=$(
        find "$DA_DATA_ROOT" -type f -name 'httpd.conf' -print 2>/dev/null |
        while IFS= read -r vf; do
            awk '
                function emit(    p,n,a,user) {
                    if (root != "") {
                        p = root
                        sub(/^.*\/home\//, "", p)
                        n = split(p, a, "/")
                        if (n >= 4 && a[2] == "domains" \
                            && (a[4] == "public_html" || a[4] == "private_html")) {
                            user = a[1]
                            print root "\t" user "\t" (phproot == "" ? "-" : phproot)
                        }
                    }
                }
                /^[[:space:]]*DocumentRoot[[:space:]]+/ {
                    emit()
                    root = $2
                    gsub(/^"|"$/, "", root)
                    phproot = ""; next
                }
                /proxy:unix:.*\/php[0-9]+\// {
                    if (match($0, /\/usr\/local\/php[0-9]+/))
                        phproot = substr($0, RSTART, RLENGTH)
                }
                END { emit() }
            ' "$vf"
        done
    )
    # Prefer vhost rows.  Conflicting PHP roots for the same docroot are
    # retained as an explicit `ambiguous` value so Lua will not guess.
    map_data=$( {
        printf '%s\n' "$vhost_map"
        printf '%s\n' "$fallback_map"
    } | awk -F '\t' '
        NF >= 2 && $1 != "" {
            root=$1; user=$2; php=(NF >= 3 && $3 != "" ? $3 : "-")
            if (!(root in seen)) { seen[root]=1; u[root]=user; p[root]=php }
            else if (u[root] != user || (p[root] != php && p[root] != "-" && php != "-")) conflict[root]=1
        }
        END {
            for (root in seen)
                print root "\t" u[root] "\t" (conflict[root] ? "ambiguous" : p[root])
        }'
    )
fi

# A partial snapshot is safe (Lua will not use it for enforcement), but it
# must not remain silent: otherwise an empty join can look like a healthy quiet
# fleet.  Warn only after three consecutive bad cycles and rate-limit the log.
map_count=$(printf '%s\n' "$map_data" | awk 'NF >= 2 {n++} END {print n+0}')
pool_count=$(printf '%s\n' "$pool_records" | awk -F '\t' 'NF >= 4 {n++} END {print n+0}')
health_bad=0
[ "$fpm_state" = partial ] && health_bad=1
[ "$map_count" -gt 0 ] && [ "$pool_count" -eq 0 ] && health_bad=1
health_state="${OUT}.health"
health_warn="${OUT}.health.warn"
health_count=0
if [ -r "$health_state" ]; then
    health_count=$(cat "$health_state" 2>/dev/null || printf '0')
fi
case "$health_count" in (''|*[!0-9]*) health_count=0;; esac
if [ "$health_bad" -eq 1 ]; then
    health_count=$((health_count + 1))
else
    health_count=0
    rm -f -- "$health_warn"
fi
printf '%s\n' "$health_count" >"$health_state" 2>/dev/null || true
if [ "$health_bad" -eq 1 ] && [ "$health_count" -ge 3 ]; then
    now=$(date +%s)
    last_warn=0
    [ -r "$health_warn" ] && last_warn=$(cat "$health_warn" 2>/dev/null || printf '0')
    case "$last_warn" in (''|*[!0-9]*) last_warn=0;; esac
    if [ $((now - last_warn)) -ge 60 ]; then
        printf 'WARN snapshot incomplete fpm_state=%s unknown_active=%s unknown_pools=%s maps=%s pools=%s\n' \
            "$fpm_state" "$fpm_unknown_active" "$fpm_unknown_pools" "$map_count" "$pool_count" >>"$LOG" 2>/dev/null || true
        printf '%s\n' "$now" >"$health_warn" 2>/dev/null || true
    fi
fi

# There is deliberately no machine-wide safe_capacity anymore.  Apache's
# MaxRequestWorkers and the worst FPM pool are diagnostics only; a global value
# would reintroduce cross-tenant pressure on DirectAdmin.
safe=-1
capacity_percent=${ANTIBOT_CAPACITY_PERCENT:-70}
case "$capacity_percent" in (''|*[!0-9]*) capacity_percent=70;; esac
[ "$capacity_percent" -ge 1 ] && [ "$capacity_percent" -le 99 ] || capacity_percent=70

ts=$(date +%s)
origin=${ANTIBOT_ORIGIN_NAME:-apache-main}
{
    printf 'ts=%s busy=%s max=%s fpm_active=%s fpm_max=%s fpm_pool=%s fpm_pools=%s fpm_unknown_active=%s fpm_unknown_pools=%s fpm_state=%s capacity_percent=%s safe_capacity=%s origin=%s\n' \
        "$ts" "$busy" "$max" "$fpm_active" "$fpm_max" "$fpm_pool" "$fpm_pools" "$fpm_unknown_active" "$fpm_unknown_pools" "$fpm_state" "$capacity_percent" "$safe" "$origin"
    while IFS=$'\t' read -r po pn pa pm; do
        [ -n "${po:-}" ] || continue
        sp=$(printf '%s:%s' "$po" "$pn" | sed 's/[^A-Za-z0-9_.:-]/_/g')
        sr=$(printf '%s' "$po" | sed 's/[^A-Za-z0-9_.:-]/_/g')
        psafe=$((pm * capacity_percent / 100))
        printf 'pool_owner=%s pool_root=%s pool_name=%s pool_id=%s pool_active=%s pool_max=%s pool_safe=%s pool_state=pool\n' \
            "$(printf '%s' "$po" | sed 's/[^A-Za-z0-9_.:-]/_/g')" \
            "$sr" "$(printf '%s' "$pn" | sed 's/[^A-Za-z0-9_.:-]/_/g')" "$sp" "$pa" "$pm" "$psafe"
    done <<EOF
$pool_records
EOF
    while IFS=$'\t' read -r md mu mr; do
        [ -n "${md:-}" ] || continue
        [ -n "${mr:-}" ] || mr=-
        printf 'map_docroot=%s map_user=%s map_php_root=%s\n' "$md" "$mu" \
            "$(printf '%s' "$mr" | sed 's/[^A-Za-z0-9_.:-]/_/g')"
    done <<EOF
$map_data
EOF
} >"$TMP" || exit 1
mv -f -- "$TMP" "$OUT" || { rm -f -- "$TMP"; exit 1; }

printf 'ts=%s busy=%s max=%s fpm_active=%s fpm_max=%s fpm_pool=%s fpm_pools=%s fpm_unknown_active=%s fpm_unknown_pools=%s fpm_state=%s capacity_percent=%s safe_capacity=%s origin=%s\n' \
    "$ts" "$busy" "$max" "$fpm_active" "$fpm_max" "$fpm_pool" "$fpm_pools" "$fpm_unknown_active" "$fpm_unknown_pools" "$fpm_state" "$capacity_percent" "$safe" "$origin" >>"$LOG" 2>/dev/null || true
