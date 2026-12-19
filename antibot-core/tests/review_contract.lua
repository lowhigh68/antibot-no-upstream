local src = os.getenv("ANTIBOT_SRC") or "antibot-core/"
table.insert(package.loaders, 1, function(name)
    local rel = name:match("^antibot%.(.+)$")
    if rel then return loadfile(src .. rel:gsub("%.", "/") .. ".lua") end
end)
local pass, fail = 0, 0
local function check(value, label)
    if value then pass = pass + 1 else fail = fail + 1; io.stderr:write("FAIL: " .. label .. "\n") end
end
-- Pin the rollout policy independently of the behavior producer contract.
do
    local f = assert(io.open(src .. "intelligence/scoring/compute.lua"))
    local scoring = f:read("*a"); f:close()
    check(scoring:match("behavior_score%s*=%s*0%s*,") ~= nil,
          "behavior stays shadow until measured promotion")
    f = assert(io.open(src .. "async/logger.lua"))
    local logging = f:read("*a"); f:close()
    check(logging:find('" bhv=" .. tostring(ctx.behavior_score', 1, true) ~= nil,
          "behavior telemetry is logged independently of its zero weight")
end
local pattern = dofile(src .. "detection/behavior/rate_pattern.lua")
local behavior = dofile(src .. "detection/behavior/behavior_score.lua")
local ctx = {timing = {delta = 0.01}, session_flag = 1}
pattern.run(ctx); behavior.run(ctx)
check(math.abs(ctx.behavior_score - 0.48) < 0.00001, "timing reaches behavior without double-counting session")
ctx.timing.delta = 2; pattern.run(ctx); behavior.run(ctx)
check(ctx.behavior_score == 0, "normal timing contributes zero")
local routes = dofile(src .. "waf/routes.lua")
local body = dofile(src .. "waf/body_core.lua")
for _, ct in ipairs({"text/plain", "application/json", "application/ld+json; charset=utf-8", "application/soap+xml", "text/xml"}) do
    check(routes.ct_family(ct) == body.ct_family(ct), "media family agrees: " .. ct)
end
local actors = dofile(src .. "admin/actor_bans.lua")
local id = string.rep("a", 32)
local other = "q2:b.test:" .. id
local data = {["q2:a.test:" .. id] = "1", [other] = "1"}
local deleted
local red = {
    del = function(_, ...)
        deleted = {...}; for _, key in ipairs(deleted) do data[key] = nil end
        return #deleted
    end,
    init_pipeline = function() end, ttl = function() end, get = function() end,
    commit_pipeline = function() return {300, '{"reason":"score_block"}'} end,
}
local rows = actors.list(red, {"q2:a.test:" .. id})
check(#rows == 1 and rows[1].host == "a.test" and rows[1].ttl_sec == 300, "actor ban visible without IP ban")
check(rows[1].reason == "score_block", "actor reason retained")
actors.clear(red, "a.test", id)
check(data[other] == "1" and data["q2:a.test:" .. id] == nil, "unban isolated to selected host")
check(actors.valid("_", id), "default-server scope accepted")
check(not actors.valid("a.test:*", id), "reject wildcard host")
check(not actors.valid("a.test", "bad"), "reject malformed actor")
-- Exercise the real writer and reader together, using only a Redis double.
do
    local real_ngx = ngx
    local gc = {mode="enforce", ban_enabled=true, ban_ttl=86400, ban_ip_combos=20}
    local stored, ledger = {}, nil
    local read_bans = false
    local redis = {
        init_pipeline=function() end, pfadd=function() end, pfcount=function() end,
        expire=function() end, incr=function() end, get=function() end, ttl=function() end,
        setex=function(_, key, ttl, value) stored[key]={ttl=ttl,value=value} end,
        commit_pipeline=function()
            if read_bans then
                local ban = stored["ban:198.51.100.9"]
                return {false, ban and ban.value or false, ban and ban.ttl or -2}
            end
            return {1, 80, 1, 80, 1, 1, 30, 1}
        end,
    }
    package.loaded["antibot.core.redis_pool"] = {
        get=function() return redis end, put=function() end,
        safe_get=function() end, safe_set=function() end,
    }
    package.loaded["antibot.core.config"] = {expensive_filter=gc}
    package.loaded["antibot.core.policy"] = {section=function(_,_,fallback) return fallback end}
    package.loaded["antibot.detection.bot.ua_claim"] = {claims_good_bot=function() return false end}
    package.loaded["antibot.core.decision"] = {set=function(_, d) ledger=d end}
    ngx = {var={uri="/catalog", args="filter=a,b,c,d,e", host="a.test"},
        time=function() return 1000 end, md5=real_ngx.md5,
        log=function() end, say=function() end, exit=function() end,
        header={}, ERR=3, INFO=1}
    local guard = dofile(src .. "l7/expensive_filter_guard.lua")
    local reader = dofile(src .. "l7/ban/ip_ban_check.lua")
    local _, stopped = guard.run({ip="198.51.100.9", ua="test"})
    check(stopped == true and stored["ban:198.51.100.9"].ttl == 3600,
          "oversized configured IP ban is bounded and blocks current request")
    check(ledger.ttl == 3600, "ledger agrees with persisted TTL")
    read_bans = true
    local next_ctx = {ip="198.51.100.9"}
    local _, next_stopped = reader.run(next_ctx)
    check(next_stopped == true and next_ctx.banned == true,
          "reader enforces the writer's fresh ban")
    read_bans = false; stored = {}; gc.ban_enabled = false
    guard.run({ip="198.51.100.9", ua="test"})
    check(stored["ban:198.51.100.9"] == nil, "disabled ban remains disabled")
    ngx = real_ngx
end
do
    local original_ngx = ngx
    local request, clock = 1, 0
    package.loaded["resty.core.base"] = {get_request=function() return request end}
    ngx = {req={start_time=function() return request end}, now=function() return clock end,
           log=function() end, ERR=3}
    local handoff = dofile(src .. "core/request_handoff.lua")
    for i=1,8192 do request=i; assert(handoff.save({id=i})) end
    request=8193
    check(handoff.save({}) == false, "handoff capacity refuses new entry")
    clock=1000; request=1
    check(handoff.take().id == 1, "long request retains context beyond 300s")
    check(handoff.take() == nil, "handoff consumes context once")
    request=8193
    check(handoff.save({id=8193}), "released handoff slot is reusable")
    request=8194
    check(handoff.save({}) == false, "full table with live entries still refuses")
    clock=8193+3601; request=8194
    check(handoff.save({id=8194}), "full table reclaims entries older than STALE")
    request=2
    check(handoff.take() == nil, "reclaimed stale entry is gone")
    request=8194
    check(handoff.take().id == 8194, "new entry survives reclaim")
    ngx=original_ngx
end
io.write(string.format("review_contract: %d qua, %d hong\n", pass, fail))
if fail > 0 then os.exit(1) end
