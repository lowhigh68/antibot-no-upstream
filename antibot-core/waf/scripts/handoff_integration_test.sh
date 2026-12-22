#!/bin/bash
set -eu
NGINX=${NGINX:-/usr/local/openresty/nginx/sbin/nginx}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d /tmp/antibot-handoff.XXXXXX)
cleanup() {
    if [ -f "$work/nginx.pid" ]; then "$NGINX" -p "$work/" -c nginx.conf -s quit || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/logs" "$work/empty"
mkdir -p "$work/antibot/core"
cp "$SRC/core/request_handoff.lua" "$work/antibot/core/"
chmod -R a+rX "$work"
cat > "$work/nginx.conf" <<EOF
worker_processes 1;
pid nginx.pid;
error_log logs/error.log notice;
events { worker_connections 128; }
http {
  lua_package_path '$work/?.lua;;';
  lua_shared_dict test_state 1m;
  server {
    listen unix:$work/http.sock;
    root $work/empty;
    location /missing {
      access_by_lua_block {
        local ctx = {marker = ngx.var.uri}
        ngx.ctx.antibot = ctx
        ngx.shared.test_state:incr('live', 1, 0)
        assert(require('antibot.core.request_handoff').save(ctx))
      }
      try_files \$uri @backend;
    }
    location @backend {
      access_by_lua_block { return; }
      content_by_lua_block { ngx.say('backend') }
      log_by_lua_block {
        assert(ngx.ctx.antibot == nil, 'redirect must actually reset context')
        local h = require('antibot.core.request_handoff')
        local ctx = assert(h.take(), 'missing handoff')
        assert(ctx.marker == ngx.var.uri, 'cross-request context leak')
        assert(h.take() == nil, 'handoff must be consumed once')
        ngx.shared.test_state:incr('live', -1)
        ngx.shared.test_state:incr('logged', 1, 0)
      }
    }
    location = /check {
      content_by_lua_block {
        ngx.say(ngx.shared.test_state:get('live'), ':', ngx.shared.test_state:get('logged'))
      }
    }
  }
}
EOF
"$NGINX" -p "$work/" -c nginx.conf
for i in $(seq 1 20); do
    curl --fail --silent --unix-socket "$work/http.sock" "http://localhost/missing-$i.css" | grep -qx backend
done
result=$(curl --fail --silent --unix-socket "$work/http.sock" http://localhost/check)
[ "$result" = '0:20' ] || { cat "$work/logs/error.log"; echo "FAIL: lifecycle $result"; exit 1; }
echo 'handoff_integration: 20 qua, 0 hong'
