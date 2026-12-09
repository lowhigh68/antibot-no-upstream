#!/bin/bash
# Offline mutation check. Mutates disposable Lua data, never production files.
# Three mutations affect all five consumers; five affect only the four live-
# slot consumers. principal_churn has no decrement, deletion, sum or upstream
# parser dependency. This is 35 applicable pairs, not 40 required pairs.
# Consumer guards are real; their policy/ngx dependencies remain test fixtures.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
export ANTIBOT_SRC="$(cd "$HERE/../.." && pwd)/"
RESTY=${RESTY:-/usr/local/openresty/bin/resty}
[ -x "$RESTY" ] || { echo "SLOTS_MUTATION_ERROR resty missing" >&2; exit 2; }
T=$(mktemp -d "${TMPDIR:-/tmp}/slots-mutation.XXXXXX")
trap 'rm -f "$T"/*.lua "$T"/*.out; rmdir "$T"' EXIT
failed=0
all='endpoint_guard dynamic_guard operator_concurrency surge_guard principal_churn'
live='endpoint_guard dynamic_guard operator_concurrency surge_guard'
mutate() {
    local name=$1 expression=$2 consumers=$3
    local mutant="$T/$name.lua" out="$T/$name.out" unit="$T/$name-unit.out"
    sed "$expression" "${ANTIBOT_SRC}l7/slots.lua" > "$mutant"
    if cmp -s "$mutant" "${ANTIBOT_SRC}l7/slots.lua"; then
        echo "FAIL mutation $name: target not changed"; failed=$((failed+1)); return
    fi
    SLOTS_UNDER_TEST="$mutant" "$RESTY" \
        "${ANTIBOT_SRC}l7/tests/slots_contract.lua" > "$unit" 2>&1 || :
    # Require completed assertions: a syntax error is not a killed mutation.
    if ! grep -qE '^slots_contract: [0-9]+ pass, [1-9][0-9]* fail$' "$unit"; then
        echo "FAIL mutation $name: unit assertions did not kill it"
        cat "$unit"; failed=$((failed+1))
    fi
    SLOTS_UNDER_TEST="$mutant" "$RESTY" \
        "${ANTIBOT_SRC}l7/tests/slots_consumers_contract.lua" > "$out" 2>&1 || :
    for consumer in $consumers; do
        if grep -qE "^slots_consumer_${consumer}: [1-9][0-9]* failures$" "$out"; then
            echo "CAUGHT $name -> $consumer"
        else
            echo "FAIL mutation $name escaped $consumer"
            cat "$out"; failed=$((failed+1))
        fi
    done
}
mutate now 's/return ngx.now and ngx.now() or ngx.time()/return 0/' "$all"
mutate dictionary 's/^    return dict$/    return nil/' "$all"
mutate increment 's/dict:incr(key, delta)/dict:incr(key, delta + 1)/g' "$all"
mutate delete_key 's/if dict.delete then return dict:delete(key) end/if dict.delete then return true end/' "$live"
mutate decrement 's/dict:incr(key, -1)/dict:incr(key, 0)/' "$live"
mutate total_inflight 's/^    return total$/    return 0/' "$live"
mutate max_upstream_time 's/value > maximum/value < maximum/' "$live"
mutate expire_error 's/return value, expire_err or "expire failed"/return value/' "$live"
echo "slots_mutation_test: failures=$failed"
[ "$failed" -eq 0 ]
