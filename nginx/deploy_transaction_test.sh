#!/bin/bash
set -eu
source "$(dirname "$0")/deploy_transaction.sh"
work=$(mktemp -d /tmp/antibot-deploy-test.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/live"
printf old > "$work/live/module.lua"
printf old-conf > "$work/nginx.conf"
deploy_snapshot "$work/backup" "$work/live" "$work/nginx.conf"
printf new > "$work/live/module.lua"
printf added > "$work/live/new.lua"
printf invalid > "$work/nginx.conf"
deploy_restore "$work/backup" "$work/live" "$work/nginx.conf"
[ "$(cat "$work/live/module.lua")" = old ]
[ "$(cat "$work/nginx.conf")" = old-conf ]
[ ! -f "$work/live/new.lua" ]
if deploy_restore "$work/backup" / "$work/nginx.conf"; then exit 1; fi
echo 'deploy_transaction: 4 qua, 0 hong'

# Exercise the actual EXIT wiring, including the test-stage trap replacement.
script=$(dirname "$0")/deploy.sh
for stage in tests sync; do
    mkdir -p "$work/$stage"
    {
        echo 'set -e'
        printf 'TMPD=%q\n' "$work/$stage"
        echo 'DEPLOY_PENDING=1'
        echo 'deploy_restore() { touch "$TMPD.restored"; }'
        sed -n '/^deploy_finish() {/,/^trap deploy_finish EXIT/p' "$script"
        echo 'rtest_stop() { :; }'
        sed -n '/^    trap .*rtest_stop.* EXIT$/p' "$script"
        if [ "$stage" = sync ]; then
            sed -n '/^    trap deploy_finish EXIT$/p' "$script"
        fi
        echo 'exit 23'
    } > "$work/$stage.sh"
    result=0
    bash "$work/$stage.sh" || result=$?
    [ "$result" = 23 ]
    [ -f "$work/$stage.restored" ]
    [ ! -d "$work/$stage" ]
done
echo 'deploy_exit_wiring: 6 qua, 0 hong'