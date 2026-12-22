#!/bin/bash
# Optional offline proof: disposable module data, no mutations of the worktree.
# Uses the REAL dynamic_guard and L7 regression. No /tmp executable required.
set -euo pipefail
HERE=$(cd -- "$(dirname "$0")" && pwd)
SRC=$(cd -- "$HERE/../.." && pwd)
RESTY=${RESTY:-/usr/local/openresty/bin/resty}
[ -x "$RESTY" ] || { echo 'RWB_MUTATION_ERROR resty missing' >&2; exit 2; }
T=$(mktemp -d "${TMPDIR:-/tmp}/rwb-mutation.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
mkdir "$T/l7"
for entry in "$SRC"/*; do
    [ "${entry##*/}" = l7 ] || ln -s -- "$entry" "$T/${entry##*/}"
done
for entry in "$SRC/l7"/*; do
    [ "${entry##*/}" = dynamic_guard.lua ] || ln -s -- "$entry" "$T/l7/${entry##*/}"
done
pass=0
mutate() {
    local name=$1 expression=$2 label=$3 rc=0
    sed "$expression" "$SRC/l7/dynamic_guard.lua" > "$T/l7/dynamic_guard.lua"
    if cmp -s "$SRC/l7/dynamic_guard.lua" "$T/l7/dynamic_guard.lua"; then
        echo "FAIL unchanged mutation $name"; exit 1
    fi
    ANTIBOT_SRC="$T/" "$RESTY" "$SRC/l7/tests/l7_regression.lua" > "$T/out" 2>&1 || rc=$?
    # A syntax/runtime error does not count as a caught assertion. Require
    # the expected semantic assertion from the real production decision.
    if [ "$rc" -eq 0 ] || ! grep -Fq "L7_REGRESSION_FAIL: FAIL: $label" "$T/out"; then
        echo "FAIL mutation $name"; cat "$T/out"; exit 1
    fi
    echo "CAUGHT $name"
    pass=$((pass+1))
}
mutate node 's/elseif node ~= rule.node then/elseif false then/' 'may khac du cung site va work'
mutate site 's/elseif site ~= rule.site then/elseif false then/' 'raw Host gia khong thay selected site'
mutate root 's/elseif root:sub(-#rule.docroot_suffix) ~= rule.docroot_suffix then/elseif false then/' 'docroot khac'
mutate resource 's/elseif resource_work_id(ctx, spec) ~= rule.resource then/elseif false then/' 'resource khac'
mutate budget 's/and work >= budget and requests >= min_requests/and requests >= min_requests/' 'canary ghim gate budget'
mutate requests 's/and work >= budget and requests >= min_requests/and work >= budget/' 'canary ghim gate min_requests'
mutate buckets 's/and buckets >= min_buckets and share >= min_share/and share >= min_share/' 'canary ghim gate min_buckets'
mutate share 's/and buckets >= min_buckets and share >= min_share/and buckets >= min_buckets/' 'canary ghim gate min_untrusted_share'
printf 'rwbcanary_mutation_test: %d caught, 0 escaped\n' "$pass"
