-- Contract test for the adaptive origin snapshot.  It verifies the hot path
-- reads one shared-dict value, stale input fails open, and the candidate is
-- telemetry-only until config explicitly changes mode to enforce.
local pass, fail = 0, 0
local function ok(v, name)
    if v then pass = pass + 1
    else fail = fail + 1; io.stderr:write("FAIL origin_guard: ", name, "\n") end
end
local function eq(a, b, name) ok(a == b, name .. " got=" .. tostring(a) .. " want=" .. tostring(b)) end

local now = 110
local values = {}
local dict = {
    get = function(_, k) return values[k] end,
    set = function(_, k, v) values[k] = v; return true end,
}
ngx = {
    shared = { antibot_cache = dict },
    now = function() return now end,
    time = function() return now end,
    log = function() end,
    WARN = 2, INFO = 1,
    timer = { every = function() return true end, at = function() return true end },
}
package.loaded["antibot.core.config"] = {
    l7_origin_guard = {
        enabled = true, mode = "shadow", stale_seconds = 30,
        pressure_ratio = 0.85, host_share = 0.20,
        fallback_host_limit = 20, min_host_inflight = 10,
        shadow_min_host_inflight = 4,
    },
}
package.loaded["antibot.l7.origin_guard"] = nil
local guard = assert(loadfile((os.getenv("ANTIBOT_SRC") or "./antibot-core/")
    .. "l7/origin_guard.lua"))()

local parsed = assert(guard.parse(
    "ts=100 busy=90 max=100 fpm_active=8 fpm_max=10 fpm_pool=/usr_local_php81:napthung fpm_pools=2 fpm_unknown_active=0 fpm_unknown_pools=0 fpm_state=pool safe_capacity=50 origin=apache-main\n"))
eq(parsed.busy, 90, "valid snapshot parsed")
eq(parsed.origin, "apache-main", "origin preserved")
eq(parsed.fpm_pool, "/usr_local_php81:napthung", "fpm pool preserved")
eq(parsed.fpm_pools, 2, "fpm pool count preserved")
ok(not guard.parse("ts=100 busy=101 max=100"), "busy above max rejected")

ngx.var = { document_root = "/home/u/domains/a/public_html" }
ngx.md5 = function() return "scopehash" end
values["og:scope:scopehash"] =
    "v2|100|90|100|9|10|7|/usr_local_php81:napthung|pool|2|0|0|apache-main"
local ctx = {}
local would = guard.evaluate(ctx, 10)
ok(would, "saturated host candidate reported")
eq(ctx.origin_guard_limit, 1, "host limit derived from mapped pool capacity")
eq(ctx.origin_guard_threshold, 4, "shadow uses sampling floor")
eq(ctx.origin_guard_busy, 90, "busy telemetry copied")
eq(ctx.origin_guard_fpm_pool, "/usr_local_php81:napthung", "fpm pool copied")
eq(ctx.origin_guard_fpm_pools, 2, "fpm pool count copied")
eq(ctx.origin_guard_fpm_state, "pool", "fpm state copied")
eq(guard.should_enforce(), false, "shadow does not enforce")

-- A request with a docroot reads only its mapped pool snapshot. It must not
-- fall back to the machine-wide worst pool.
values["og:scope:scopehash"] =
    "v2|100|90|100|9|10|7|php81:u|pool|1|0|0"
local scoped_ctx = {}
ok(guard.evaluate(scoped_ctx, 4), "mapped pool candidate reported")
eq(scoped_ctx.origin_guard_fpm_pool, "php81:u", "mapped pool selected")

package.loaded["antibot.core.config"].l7_origin_guard.mode = "enforce"
local enforce_ctx = {}
ok(guard.evaluate(enforce_ctx, 10), "enforce candidate reported")
eq(enforce_ctx.origin_guard_threshold, 10,
   "enforce keeps capacity floor")
eq(guard.should_enforce(), false,
   "origin capacity is permanently telemetry-only")
package.loaded["antibot.core.config"].l7_origin_guard.mode = "shadow"

now = 200
local stale_ctx = {}
ok(not guard.evaluate(stale_ctx, 100), "stale snapshot fails open")
ok(stale_ctx.origin_guard_seen ~= true, "stale snapshot not reported as valid")

print(string.format("origin_guard_contract: %d qua, %d hong", pass, fail))
if fail > 0 then os.exit(1) end
