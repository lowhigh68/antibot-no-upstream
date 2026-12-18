#!/bin/bash
# Source-only helpers. Snapshot the managed Lua tree and nginx config before
# mutating either; do not claim rollback of Redis, Apache or external policy.
deploy_snapshot() {
    local state=$1 tree=$2 conf=$3
    [ -d "$tree" ] && [ -f "$conf" ] || return 1
    mkdir -p "$state"
    cp -a "$tree" "$state/core" || return 1
    cp -p "$conf" "$state/nginx.conf" || return 1
}
deploy_restore() {
    local state=$1 tree=$2 conf=$3
    [ -d "$state/core" ] && [ -f "$state/nginx.conf" ] || return 1
    # Never allow an empty/root destination to reach rsync --delete.
    case "$tree" in ""|/|.) return 1 ;; esac
    rsync -a --checksum --delete "$state/core/" "$tree/" || return 1
    cp -p "$state/nginx.conf" "$conf"
}
