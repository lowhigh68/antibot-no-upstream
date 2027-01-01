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
function R:zincrby(k, n, m) DB[k] = DB[k] or {z = {}}; DB[k].z[m] = (DB[k].z[m] or 0) + n; return DB[k].z[m] end
function R:zrevrange(k, a, b)
    local z = DB[k] and DB[k].z or {}
    local arr = {}
    for m, s in pairs(z) do arr[#arr + 1] = {m, s} end
    table.sort(arr, function(x, y) return x[2] > y[2] end)
    local out = {}
    for i = a + 1, math.min(b + 1, #arr) do out[#out + 1] = arr[i][1]; out[#out + 1] = tostring(arr[i][2]) end
    return out
end
function R:zremrangebyrank() return 0 end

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

-- ── shm gia + dong ho + timer dong bo ───────────────────────────────────
local SHM = {}
local shm = {
    get = function(_, k) return SHM[k] end,
    set = function(_, k, v) SHM[k] = v; return true end,
}
ngx.shared = {antibot_cache = shm}
local NOW = 1800000000
ngx.time = function() return NOW end
ngx.timer.at = function(_, fn, ...) fn(false, ...); return true end

local cfg = {fleet_fingerprint = {mode = "shadow", period = 60, min_ips = 100,
    candidate_min_hits = 20, max_candidates = 300, min_domain_humans = 20,
    human_ttl = 604800}}
package.loaded["antibot.core.config"] = cfg
package.loaded["antibot.core.redis_pool"] = pool
local ffp = assert(loadfile(src .. "detection/fleet_fingerprint.lua"))()

local function req(t)
    local c = {ja3_partial = false, req = {host = t.host or "thb.vn"},
        session_richness_own = 0, req_class = "navigation"}
    for k, v in pairs(t) do c[k] = v end
    c.host = nil
    return c
end
local function feed(ja3, n, host, ip_prefix, human)
    for i = 1, n do
        ffp.observe(req({ja3 = ja3, host = host, ip = (ip_prefix or "10.1.") .. math.floor(i / 250) .. "." .. (i % 250),
            session_richness_own = human and 0.5 or 0}))
    end
end
local function humans(host, n)
    for i = 1, n do
        ffp.observe(req({ja3 = "H" .. host .. i, host = host, ip = "20.0.0." .. i, session_richness_own = 0.8}))
    end
end
local function state(ja3) return (SHM["ffp:s:" .. ja3] or "-"):sub(1, 1) end

-- 1. Dan bot: 150 IP, 1 JA3, 0 nguoi that, site CO nguoi that -> danh dau.
reset(); SHM = {}
humans("thb.vn", 30)
feed("BOT", 150, "thb.vn", "45.")
ffp.analyze()
check("fleet flagged", state("BOT"), "f")
local c = req({ja3 = "BOT", ip = "45.9.9.9"})
check("decide would", ffp.decide(c, "allow"), true)
check("lookup ips", c.ffp_ips, 150)
check("lookup h", c.ffp_h, 0)
check("shadow mode", c.ffp_mode, "shadow")

-- 2. since giu nguyen qua cac chu ky -> ffpage tang dung.
NOW = NOW + 30; ffp.analyze()
local c2 = req({ja3 = "BOT", ip = "45.9.9.8"}); ffp.lookup(c2)
check("age preserved", c2.ffp_age, 30)

-- 3. Cong cua decide: moi cong loai mot nhom co quyen duoc tha.
for name, change in pairs({
    rich = {session_richness_own = 0.5}, rown_nil = {session_richness_own = false},
    known = {session_cookie_known = true}, resource = {req_class = "resource"},
    api = {req_class = "api_callback"}, verified = {verified = true},
    whitelisted = {whitelisted = true}, goodbot = {good_bot_claimed = true},
    s25 = {bot_identity_tier = "S2.5"}, proxy = {behind_proxy = true},
    aggregate = {ip_is_aggregate = true},
}) do
    local t = {ja3 = "BOT", ip = "45.9.9.7"}
    for k, v in pairs(change) do t[k] = v end
    check("gate " .. name, ffp.decide(req(t), "allow"), false)
end
check("gate challenge", ffp.decide(req({ja3 = "BOT", ip = "45.1.1.1"}), "challenge"), false)
check("gate monitor ok", ffp.decide(req({ja3 = "BOT", ip = "45.1.1.1"}), "monitor"), true)
check("gate partial", ffp.decide(req({ja3 = "BOT", ip = "45.1.1.1", ja3_partial = true}), "allow"), false)

-- 4. JA3 dung chung co nguoi that (Firefox/Safari, middlebox) -> KHONG danh dau.
feed("FF", 150, "thb.vn", "46.")
ffp.observe(req({ja3 = "FF", ip = "46.200.0.1", session_richness_own = 0.5}))
ffp.analyze()
check("shared ja3 with human", state("FF"), "c")
check("human promoted 7d", tonumber(DB["ffp:h:FF"]) ~= nil and tonumber(DB["ffp:h:FF"]) >= 1, true)

-- 5. Duoi min_ips -> ung vien, khong danh dau.
feed("SMALL", 50, "thb.vn", "47.")
ffp.analyze()
check("below min_ips", state("SMALL"), "c")

-- 6. Site khong co nguoi that -> chot nguoi that khong do duoc -> khong danh dau.
feed("BOT2", 150, "nocookie.vn", "48.")
ffp.analyze()
check("domain without humans", state("BOT2"), "c")

-- 7. Phu quyet 7 ngay: sang gio moi (khoa theo gio cu khong con duoc doc),
--    FF khong co nguoi that trong 2h gan nhat nhung ffp:h:FF van con -> khong danh dau.
NOW = NOW + 3 * 3600
humans("thb.vn", 0)
feed("FF", 150, "thb.vn", "49.")
ffp.analyze()
check("7d veto survives hour roll", state("FF"), "c")

-- 8. Bac bo: JA3 da danh dau xuat hien nguoi that -> chu ky sau go co.
feed("BOT3", 150, "thb.vn", "50.")
ffp.analyze()
check("bot3 flagged", state("BOT3"), "f")
ffp.observe(req({ja3 = "BOT3", ip = "50.9.9.9", session_richness_own = 0.5}))
ffp.analyze()
check("human unflags", state("BOT3"), "c")

-- 9. Dong khong duoc quan sat: khong ghi gi vao Redis.
reset(); SHM = {}
for name, change in pairs({
    whitelisted = {whitelisted = true}, goodbot_verified = {good_bot_verified = true},
    goodbot_claimed = {good_bot_claimed = true}, proxy = {behind_proxy = true},
    unproven = {ip_claim_unproven = true}, partial = {ja3_partial = true},
    nil_partial = {ja3_partial = "x"},
}) do
    local t = {ja3 = "Z", ip = "51.0.0.1"}
    for k, v in pairs(change) do t[k] = v end
    local c = req(t)
    -- req() dat mac dinh ja3_partial=false; ca "nil" phai xoa SAU khi dung ctx.
    if c.ja3_partial == "x" then c.ja3_partial = nil end
    ffp.observe(c)
end
local any = false
for _ in pairs(DB) do any = true end
check("unobservable writes nothing", any, false)

-- 10. Dong nguoi that khong co JA3 van nuoi bo dem nguoi that cua domain.
ffp.observe(req({ja3 = nil, ja3_partial = nil, ip = "52.0.0.1", session_richness_own = 0.5}))
check("domain human without ja3", DB["ffp:dh:thb.vn:" .. math.floor(NOW / 86400)], 1)

-- 11. mode off: khong quan sat, khong danh gia, khong cot.
cfg.fleet_fingerprint.mode = "off"
reset()
local off = req({ja3 = "BOT", ip = "45.1.1.1"})
ffp.observe(off)
check("off decide", ffp.decide(off, "allow"), false)
check("off no state", off.ffp_state, nil)
local any2 = false
for _ in pairs(DB) do any2 = true end
check("off writes nothing", any2, false)

print(string.format("fleet_fingerprint_contract: %d pass, %d fail", pass, fail))
if fail > 0 then os.exit(1) end
