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
