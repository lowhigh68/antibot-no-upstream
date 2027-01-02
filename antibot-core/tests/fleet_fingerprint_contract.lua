-- Hop dong detection/fleet_fingerprint.lua: noi GHI (observe -> timer) phai
-- nuoi duoc noi DOC (analyze -> shm -> lookup/decide). threat/ja3_db.lua da
-- chet vi doc mot khoa khong ai ghi; test nay chay ca chuoi tren Redis gia.
local src = os.getenv("ANTIBOT_SRC") or "./antibot-core/"
if src:sub(-1) ~= "/" then src = src .. "/" end

local pass, fail = 0, 0
local function check(name, got, want)
    if got == want then pass = pass + 1
    else fail = fail + 1
        io.stderr:write("FAIL: ", name, " got=", tostring(got), " want=", tostring(want), "\n")
    end
end

-- ── Redis gia: chi cac lenh module dung ─────────────────────────────────
local DB = {}
local function reset() DB = {} end
local R = {}
function R:expire() return 1 end
function R:incr(k) DB[k] = (tonumber(DB[k]) or 0) + 1; return DB[k] end
function R:incrby(k, n) DB[k] = (tonumber(DB[k]) or 0) + n; return DB[k] end
function R:get(k) local v = DB[k]; if v == nil then return ngx.null end; return tostring(v) end
function R:pfadd(k, v) DB[k] = DB[k] or {set = {}}; DB[k].set[v] = true; return 1 end
function R:sadd(k, v) return R.pfadd(self, k, v) end
function R:pfcount(...)
    local u, n = {}, 0
    for _, k in ipairs({...}) do
        if DB[k] then for v in pairs(DB[k].set) do if not u[v] then u[v] = true; n = n + 1 end end end
    end
    return n
end
function R:sunion(...)
    local u, out = {}, {}
    for _, k in ipairs({...}) do
        if DB[k] then for v in pairs(DB[k].set) do if not u[v] then u[v] = true; out[#out + 1] = v end end end
    end
    return out
end
function R:zincrby(k, n, m) DB[k] = DB[k] or {z = {}}; DB[k].z[m] = (DB[k].z[m] or 0) + n; return tostring(DB[k].z[m]) end
function R:zscore(k, m)
    local s = DB[k] and DB[k].z and DB[k].z[m]
    if s == nil then return ngx.null end
    return tostring(s)
end
function R:zrevrange(k, a, b)
    local z = DB[k] and DB[k].z or {}
    local arr = {}
    for m, s in pairs(z) do arr[#arr + 1] = {m, s} end
    table.sort(arr, function(x, y) return x[2] > y[2] end)
    local out = {}
    if b < 0 then b = #arr + b end  -- nhu Redis: chi so am tinh tu cuoi
    for i = a + 1, math.min(b + 1, #arr) do out[#out + 1] = arr[i][1]; out[#out + 1] = tostring(arr[i][2]) end
    return out
end
function R:zremrangebyrank(k, start_rank, end_rank)
    local z = DB[k] and DB[k].z or {}
    local arr = {}
    for member, score in pairs(z) do arr[#arr + 1] = {member, score} end
    table.sort(arr, function(a, b) return a[2] < b[2] end)
    local last = end_rank < 0 and (#arr + end_rank) or end_rank
    local removed = 0
    for i = start_rank + 1, math.min(last + 1, #arr) do
        if arr[i] and z[arr[i][1]] ~= nil then z[arr[i][1]] = nil; removed = removed + 1 end
    end
    return removed
end
function R:eval(script, nkeys, ...)
    local args = {...}
    local keys = {}
    for i = 1, nkeys do keys[i] = args[i] end
    local n = tonumber(args[nkeys + 1]) or 0
    if script:find("SETBIT", 1, true) then
        local key = keys[1]
        DB[key] = DB[key] or {bits = {}}
        for i = 1, n do DB[key].bits[tonumber(args[nkeys + 1 + i])] = true end
        return 1
    end
    for _, key in ipairs(keys) do
        local bits = DB[key] and DB[key].bits or {}
        local maybe = true
        for i = 1, n do
            if not bits[tonumber(args[nkeys + 1 + i])] then maybe = false; break end
        end
        if maybe then return 1 end
    end
    return 0
end

local pool = {}
function pool.pipeline(fn)
    local results = {}
    local red = setmetatable({}, {__index = function(_, name)
        return function(_, ...)
            results[#results + 1] = R[name](R, ...)
        end
    end})
    fn(red)
    return results
end

-- ── shm gia + dong ho + timer dong bo + ngx.var ─────────────────────────
local SHM = {}
local shm = {
    get = function(_, k) return SHM[k] end,
    set = function(_, k, v) SHM[k] = v; return true end,
    delete = function(_, k) SHM[k] = nil; return true end,
}
ngx.shared = {antibot_cache = shm}
local NOW = 1800000000
ngx.time = function() return NOW end
ngx.timer.at = function(_, fn, ...) fn(false, ...); return true end
local VAR = {server_name = "thb.vn"}
ngx.var = VAR

-- JA3 gia cho capture(): ja3.run ghi vao bang tam no duoc dua.
local JA3RUN = {n = 0, out = nil}
package.loaded["antibot.transport.tls.ja3"] = {
    run = function(s)
        JA3RUN.n = JA3RUN.n + 1
        for k, v in pairs(JA3RUN.out or {}) do s[k] = v end
    end,
}

local cfg = {fleet_fingerprint = {mode = "shadow", period = 60, min_ips = 100,
    candidate_min_hits = 20, max_candidates = 300, min_domain_humans = 20,
    human_ttl = 604800}}
package.loaded["antibot.core.config"] = cfg
package.loaded["antibot.core.redis_pool"] = pool
local ffp = assert(loadfile(src .. "detection/fleet_fingerprint.lua"))()

local function req(t)
    local c = {ja3_partial = false, req = {method = "GET", host = "thb.vn"},
        session_richness_own = 0, req_class = "navigation"}
    for k, v in pairs(t) do c[k] = v end
    return c
end
local function obs(c, vhost)
    VAR.server_name = vhost or "thb.vn"
    ffp.observe(c)
    VAR.server_name = "thb.vn"
end
local function feed(ja3, n, host, ip_prefix, extra)
    for i = 1, n do
        local t = {ja3 = ja3, ip = (ip_prefix or "10.1.") .. math.floor(i / 250) .. "." .. (i % 250)}
        for k, v in pairs(extra or {}) do t[k] = v end
        obs(req(t), host)
    end
end
local function humans(host, n)
    for i = 1, n do
        obs(req({ja3 = "H" .. host .. i, ip = "20.0.0." .. i, session_cookie_known = true}), host)
    end
end
local function state(ja3) return (SHM["ffp:s:" .. ja3] or "-"):sub(1, 1) end
local function count_keys(prefix)
    local n = 0
    for k in pairs(DB) do if k:sub(1, #prefix) == prefix then n = n + 1 end end
    return n
end

-- 1. Dan bot: 150 IP, 1 JA3, 0 nguoi that, site CO nguoi that -> danh dau.
reset(); SHM = {}
humans("thb.vn", 30)
feed("BOT", 150, "thb.vn", "45.")
ffp.analyze()
check("fleet flagged", state("BOT"), "f")
check("flag stores checked domain", SHM["ffp:d:BOT"], "thb.vn")
local c = req({ja3 = "BOT", ip = "45.9.9.9"})
check("decide would", ffp.decide(c, "allow"), true)
VAR.server_name = "unchecked.vn"
local unchecked = req({ja3 = "BOT", ip = "45.9.9.10"})
check("unchecked domain does not decide", ffp.decide(unchecked, "allow"), false)
check("unchecked domain logs c", unchecked.ffp_state, "c")
VAR.server_name = "thb.vn"
-- 19 dong dau (truoc nguong ung vien) khong ghi IP: 150 - 19.
check("lookup ips counts only after candidate threshold", c.ffp_ips, 131)
check("lookup h", c.ffp_h, 0)
check("shadow mode", c.ffp_mode, "shadow")

-- 2. since giu nguyen qua cac chu ky -> ffpage tang dung.
NOW = NOW + 30; ffp.analyze()
local c2 = req({ja3 = "BOT", ip = "45.9.9.8"}); ffp.lookup(c2)
check("age preserved", c2.ffp_age, 30)

-- 3. Cong cua decide: moi cong loai mot nhom co quyen duoc tha.
for name, change in pairs({
    known = {session_cookie_known = true}, resource = {req_class = "resource"},
    api = {req_class = "api_callback"}, verified = {verified = true},
    whitelisted = {whitelisted = true}, goodbot = {good_bot_claimed = true},
    s25 = {bot_identity_tier = "S2.5"}, proxy = {behind_proxy = true},
    aggregate = {ip_is_aggregate = true},
    head = {req = {method = "HEAD"}}, post = {req = {method = "POST"}},
    nomethod = {req = {}}, noreq = {req = false},
}) do
    local t = {ja3 = "BOT", ip = "45.9.9.7"}
    for k, v in pairs(change) do t[k] = v end
    local cc = req(t)
    if cc.req == false then cc.req = nil end
    check("gate " .. name, ffp.decide(cc, "allow"), false)
end
check("gate challenge", ffp.decide(req({ja3 = "BOT", ip = "45.1.1.1"}), "challenge"), false)
check("gate monitor ok", ffp.decide(req({ja3 = "BOT", ip = "45.1.1.1"}), "monitor"), true)
check("gate partial", ffp.decide(req({ja3 = "BOT", ip = "45.1.1.1", ja3_partial = true}), "allow"), false)
-- Cookie rac (rown>0, ckn khong phai true) KHONG mien tung request.
check("junk cookie does not exempt", ffp.decide(req({ja3 = "BOT", ip = "45.1.1.2",
    session_richness_own = 0.5, session_cookie_known = false}), "allow"), true)

-- 4. JA3 dung chung co nguoi that (Firefox/Safari, middlebox) -> KHONG danh dau.
feed("FF", 150, "thb.vn", "46.")
obs(req({ja3 = "FF", ip = "46.200.0.1", session_cookie_known = true}))
ffp.analyze()
check("shared ja3 with human", state("FF"), "c")
local ff_bucket = math.floor(NOW / (6 * 3600))
check("human Bloom bucket written", DB["ffp:hb:" .. ff_bucket] and next(DB["ffp:hb:" .. ff_bucket].bits) ~= nil, true)
local ff_count = req({ja3 = "FF", ip = "46.200.0.2"}); ffp.lookup(ff_count)
check("ffph is row count, not timestamp", ff_count.ffp_h, 1)
-- Old hourly evidence remains a veto during the short migration TTL.
DB["ffp:hz:" .. math.floor(NOW / 3600)] = {z = {LEGACY = NOW}}
feed("LEGACY", 150, "thb.vn", "46.5.")
ffp.analyze()
check("legacy hourly human veto", state("LEGACY"), "c")

-- 4b. Cookie rac tren MOI dong cua dan KHONG phu quyet ca JA3.
feed("JUNK", 150, "thb.vn", "53.", {session_richness_own = 0.5})
ffp.analyze()
check("junk cookie does not veto ja3", state("JUNK"), "f")
check("junk cookie adds no domain humans", DB["ffp:dh:thb.vn:" .. math.floor(NOW / 86400)], 30 + 1)

-- 5. Duoi min_ips -> ung vien, khong danh dau.
feed("SMALL", 50, "thb.vn", "47.")
ffp.analyze()
check("below min_ips", state("SMALL"), "c")

-- 6. Site khong co nguoi that -> chot nguoi that khong do duoc -> khong danh dau.
feed("BOT2", 150, "nocookie.vn", "48.")
ffp.analyze()
check("domain without humans", state("BOT2"), "c")

-- 7. Phu quyet 7 ngay: sang gio moi (khoa theo gio cu khong con duoc doc),
--    FF khong co nguoi that trong 2h gan nhat nhung Bloom membership van con -> khong danh dau.
NOW = NOW + 3 * 3600
feed("FF", 150, "thb.vn", "49.")
ffp.analyze()
check("7d veto survives hour roll", state("FF"), "c")

-- 8. Bac bo: JA3 da danh dau xuat hien nguoi that -> chu ky sau go co.
feed("BOT3", 150, "thb.vn", "50.")
ffp.analyze()
check("bot3 flagged", state("BOT3"), "f")
obs(req({ja3 = "BOT3", ip = "50.9.9.9", session_cookie_known = true}))
ffp.analyze()
check("human unflags", state("BOT3"), "c")

-- 8b. Nguoi that tren lane verified: khong co ctx.ja3, chi co ctx.ffp_ja3.
feed("BOT4", 150, "thb.vn", "54.")
ffp.analyze()
check("bot4 flagged", state("BOT4"), "f")
local v = req({ja3 = nil, ja3_partial = nil, ffp_ja3 = "BOT4", ip = "54.9.9.9", verified = true})
obs(v)
check("verified line sees flag state", v.ffp_state, "f")
ffp.analyze()
check("verified human via ffp_ja3 unflags", state("BOT4"), "c")

-- 9. Dong khong duoc quan sat: khong ghi gi vao Redis.
reset(); SHM = {}
for name, change in pairs({
    whitelisted = {whitelisted = true}, goodbot_verified = {good_bot_verified = true},
    goodbot_claimed = {good_bot_claimed = true}, proxy = {behind_proxy = true},
    unproven = {ip_claim_unproven = true}, partial = {ja3_partial = true},
    nil_partial = {ja3_partial = "x"}, junk_no_ja3 = {ja3 = false,
        session_richness_own = 0.9},
}) do
    local t = {ja3 = "Z", ip = "51.0.0.1"}
    for k, vv in pairs(change) do t[k] = vv end
    local cc = req(t)
    -- req() dat mac dinh ja3_partial=false; ca "nil" phai xoa SAU khi dung ctx.
    if cc.ja3_partial == "x" then cc.ja3_partial = nil end
    obs(cc)
end
check("unobservable writes nothing", next(DB), nil)

-- 10. Dong nguoi that khong co JA3 van nuoi bo dem nguoi that cua vhost.
obs(req({ja3 = nil, ja3_partial = nil, ip = "52.0.0.1", verified = true}))
check("domain human without ja3", DB["ffp:dh:thb.vn:" .. math.floor(NOW / 86400)], 1)

-- 10b. Vhost lay tu server_name, KHONG tu Host client gui; catch-all bo qua.
reset()
obs(req({ja3 = nil, ja3_partial = nil, ip = "52.0.0.2", verified = true,
    req = {method = "GET", host = "rand-xyz.evil"}}))
check("forged Host ignored", count_keys("ffp:dh:rand-xyz"), 0)
check("server_name used", count_keys("ffp:dh:thb.vn:"), 1)
reset()
obs(req({ja3 = "Q", ip = "52.0.0.3", verified = true}), "_")
check("catch-all writes nothing", next(DB), nil)

-- 10c. Hourly counts are hard-capped; seven-day membership stays in fixed-size Bloom.
reset()
for i = 1, 5001 do
    obs(req({ja3 = "CH" .. i, ip = "55.0." .. math.floor(i / 250) .. "." .. (i % 250),
        session_cookie_known = true}))
end
check("no per-ja3 ip keys below threshold", count_keys("ffp:ip:"), 0)
check("no per-ja3 dom keys below threshold", count_keys("ffp:dom:"), 0)
check("no legacy per-ja3 human keys", count_keys("ffp:hv:"), 0)
check("one fixed Bloom bucket", count_keys("ffp:hb:"), 1)
check("hourly human zset has hard cap", (function() local n = 0; for _ in pairs(DB["ffp:hz:" .. math.floor(NOW / 3600)].z) do n = n + 1 end; return n end)(), 5000)
check("one bounded hourly human key", count_keys("ffp:hz:"), 1)
check("no growing seven-day ZSET", count_keys("ffp:human7d"), 0)
check("one hourly activity key", count_keys("ffp:act:"), 1)

-- JA3 outside the analyzer top-300 still lands in Bloom; when it later becomes
-- a candidate, its human evidence vetoes enforcement without a per-JA3 Redis key.
reset(); SHM = {}
humans("thb.vn", 30)
for i = 1, 300 do feed("HOT" .. i, 30, "thb.vn", "56." .. i .. ".") end
obs(req({ja3 = "LOW", ip = "57.1.1.1", session_cookie_known = true}))
feed("LOW", 19, "thb.vn", "57.2.")
ffp.analyze()
check("human JA3 outside top-300 not analyzed yet", state("LOW"), "-")
feed("LOW", 150, "thb.vn", "57.3.")
ffp.analyze()
check("outside-top-300 human evidence vetoes later", state("LOW"), "c")
NOW = NOW + 8 * 86400
humans("thb.vn", 30)
feed("LOW", 150, "thb.vn", "57.4.")
ffp.analyze()
check("expired Bloom shard no longer vetoes", state("LOW"), "f")
-- 11. capture(): JA3 cho lane verified vao ctx.ffp_ja3, KHONG dung ctx.ja3.
JA3RUN.n = 0; JA3RUN.out = {ja3 = "VJ", ja3_partial = false, ja3_raw = "raw", tls13_offered = true}
local cv = {ip = "60.0.0.1", verified = true}
ffp.capture(cv)
check("capture sets ffp_ja3", cv.ffp_ja3, "VJ")
check("capture leaves ctx.ja3", cv.ja3, nil)
check("capture leaves ctx.ja3_raw", cv.ja3_raw, nil)
check("capture leaves tls13", cv.tls13_offered, nil)
JA3RUN.out = {ja3 = "VP", ja3_partial = true}
local cp = {ip = "60.0.0.2"}
ffp.capture(cp)
check("capture ignores partial", cp.ffp_ja3, nil)
JA3RUN.n = 0
ffp.capture(req({ja3 = "FULL", ip = "60.0.0.3"}))
check("capture skips when ja3 already full", JA3RUN.n, 0)
package.loaded["antibot.transport.tls.ja3"].run = function() error("boom") end
local ce = {ip = "60.0.0.4"}
check("capture survives ja3 error", pcall(ffp.capture, ce), true)
check("capture error leaves nil", ce.ffp_ja3, nil)

-- 12. mode off: khong quan sat, khong danh gia, khong cot.
cfg.fleet_fingerprint.mode = "off"
reset()
local off = req({ja3 = "BOT", ip = "45.1.1.1"})
obs(off)
check("off decide", ffp.decide(off, "allow"), false)
check("off no state", off.ffp_state, nil)
check("off writes nothing", next(DB), nil)
local co = {ip = "60.0.0.5"}
ffp.capture(co)
check("off capture nothing", co.ffp_ja3, nil)

print(string.format("fleet_fingerprint_contract: %d pass, %d fail", pass, fail))
if fail > 0 then os.exit(1) end
