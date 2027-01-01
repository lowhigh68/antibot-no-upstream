local _M = {}

local cfg  = require "antibot.core.config"
local pool = require "antibot.core.redis_pool"

-- HOC DAN BOT THEO DAU TLS (JA3 day du) — bo khuyet cho detection/fleet.
--
-- detection/fleet khoa theo DAI IP (/24, /16): dan don trong mot dai thi bat
-- duoc, dan rai 1 request/IP tren hang nghin dai thi mu. Do 01-01-2027 tren
-- cloud168-114, 2 gio: ja3 e69402f870ec… = 9.719 dong / 7.263 IP tren MOT site,
-- 0 dong co cookie that, /16 lon nhat chi 1.409 dong (~12/goi 5 phut, duoi
-- min_hits). Ca dan dung chung MOT JA3 trong khi UA tu nhan Chrome/Firefox/Safari.
--
-- VI SAO "nhieu IP chung mot JA3" KHONG du: Firefox va Safari khong xao thu tu
-- extension, nguoi that cung phien ban CHUNG mot JA3. Thu phan biet la bang
-- chung nguoi that: JA3 co BAT KY dong nguoi that nao thi khong bi danh dau.
-- Do 2: 33 JA3 bi nhieu dong trinh duyet tu nhan van CO nguoi that (middlebox
-- TLS) — chot nay la BAT BUOC.
--
-- BANG CHUNG NGUOI THAT = cookie PoW da xac minh (`verified`) HOAC cookie mang
-- ten do CHINH host nay cap (`session_cookie_known == true`). KHONG dung
-- `rown>0`: no chi dem byte cookie, `Cookie: a=1` la du, ma MOT dong nguoi that
-- phu quyet CA JA3 trong 7 ngay — bot chi can gui cookie rac la thoat ca dan.
-- `ckn=true` van gia duoc bang cach GET truoc de nhan PHPSESSID (xem
-- core/cookie_registry.lua); `verified` thi khong (phai giai PoW).
--
-- Dong `verified` thoat o fast-path TRUOC tang transport nen khong co ctx.ja3.
-- `capture()` doc JA3 rieng cho module nay vao `ctx.ffp_ja3` (khong gan
-- ctx.ja3: principal_churn/dynamic_guard/logger doc truong do).
--
-- Chot thu hai: moi domain JA3 cham toi phai CO nguoi that tu JA3 khac — neu
-- site khong co so cookie thi "0 nguoi that" khong chung minh gi.
--
-- GHI (log phase -> timer, cosocket bi CAM o log phase):
--   ffp:act:<gio>          ZINCRBY 1 <ja3>   tap quet cho analyzer (MOT khoa/gio)
--   ffp:hz:<gio>           ZINCRBY 1 <ja3>   dong nguoi that theo JA3 (MOT khoa/gio)
--   ffp:ip:<ja3>:<gio>     PFADD <ip>        CHI khi diem act >= candidate_min_hits
--   ffp:dom:<ja3>:<gio>    SADD <vhost>      CHI khi diem act >= candidate_min_hits
--   ffp:dh:<vhost>:<ngay>  INCR              nguoi that tren vhost (moi JA3)
--   ffp:hv:<ja3>           INCRBY (7 ngay)   analyzer don tu ffp:hz cho ung vien
-- SO KHOA tang theo so UNG VIEN, khong theo so ket noi: Chrome xao extension
-- => JA3 gan nhu moi ket noi mot, nen khoa rieng cho moi JA3 la khong bi chan.
-- Vhost = `ngx.var.server_name` (bi chan boi cau hinh), KHONG phai header Host
-- (client tu gui => khoa `ffp:dh:<host bia>` khong gioi han). Catch-all `_` bo.
-- IP cua 19 dong dau truoc nguong bi bo qua => dem IP THIEU, huong an toan.
--
-- DOC (access phase): CHI shared dict `antibot_cache`, khoa `ffp:s:<ja3>`, do
-- analyzer (worker 0) ghi. Khong cham Redis tren duong request.
--
-- SHADOW: chi ghi cot log ffp=/ffpn=/ffph=/ffpage=/ffpwould=/ffpmode=.
-- HET HAN = moc deploy ban sua bang chung (b85fd52) + 48 GIO, doc lan 1 o +24h.
-- 48h du cho phep bac bo: tri nho phu quyet (human_ttl 7 ngay) moi tich 48h nen
-- module gan co NHIEU hon luc chay lau => phep thu FP gat hon, khong long hon.
-- Gioi han that la CO MAU (nguoi ghe thua hon 48h khong vao mau) => doc tren
-- moi may da deploy, kem so dong nguoi that tren JA3 ung vien (ffp=c).
-- Bac bo neu co BAT KY dong `ffp=f` mang `reason=verified_human` hoac
-- `ckn=true`, quet MOI log tu moc deploy (loc theo ts=) chu khong phai mau tail.
-- Dat khi BAC BO=0 tren moi may, co mau nguoi that tren JA3 ung vien (nguong
-- chot tu so o lan doc +24h), va ffpwould=1 phu >=90% dong navigation/unknown
-- GET cua dan e69402. Het han khong dat => go tinh toan, giu cot.

local HOUR = 3600
local DAY  = 86400
local KTTL = 7200 + 600
local SHM_PREFIX = "ffp:s:"

local function conf()
    return cfg.fleet_fingerprint or {}
end

local function mode()
    local m = conf().mode or "shadow"
    if m ~= "off" and m ~= "enforce" then m = "shadow" end
    return m
end

local function shm()
    return ngx.shared and ngx.shared.antibot_cache
end

local function full_ja3(ctx)
    local j = ctx.ja3
    if ctx.ja3_partial == false and type(j) == "string" and j ~= "" then return j end
    j = ctx.ffp_ja3
    if type(j) == "string" and j ~= "" then return j end
    return nil
end

-- Dong nay co duoc tinh vao thong ke khong. Bot tu khai (good bot, S2.5) va
-- nguoi van hanh (whitelist) khong phai dan an danh; IP sau proxy thi JA3 la
-- cua proxy.
local function observable(ctx)
    if ctx.whitelisted or ctx.good_bot_verified or ctx.good_bot_claimed then return false end
    if ctx.bot_identity_tier == "S2.5" then return false end
    if ctx.behind_proxy or ctx.ip_is_aggregate or ctx.ip_claim_unproven then return false end
    local ip = ctx.ip
    return type(ip) == "string" and ip ~= "" and ip ~= "127.0.0.1"
end

local function is_human(ctx)
    return ctx.verified == true or ctx.session_cookie_known == true
end

local function vhost()
    local h = ngx.var and ngx.var.server_name
    if type(h) ~= "string" or h == "" or h == "_" then return nil end
    return h:lower()
end

-- ── access, lane verified: JA3 rieng cho module nay ──────────────────────
-- Chi doc shm `antibot_tls` (ja3.run), khong cham Redis. Bang tam => khong
-- ghi de bat ky truong ctx nao khac.
function _M.capture(ctx)
    if mode() == "off" or full_ja3(ctx) then return end
    local ok, ja3 = pcall(require, "antibot.transport.tls.ja3")
    if not ok then return end
    local s = { ip = ctx.ip }
    if not pcall(ja3.run, s) then return end
    if s.ja3_partial == false and type(s.ja3) == "string" and s.ja3 ~= "" then
        ctx.ffp_ja3 = s.ja3
    end
end

-- ── access + log: doc trang thai tu shm (idempotent) ─────────────────────
function _M.lookup(ctx)
    if ctx.ffp_state ~= nil then return end
    if mode() == "off" then return end
    local j = full_ja3(ctx)
    if not j then return end
    local d = shm()
    local v = d and d:get(SHM_PREFIX .. j)
    if not v then ctx.ffp_state = "0"; return end
    local st, ips, h, since = v:match("^(%a)|(%d+)|(%d+)|(%d+)$")
    if not st then ctx.ffp_state = "0"; return end
    ctx.ffp_state = st
    ctx.ffp_ips   = tonumber(ips)
    ctx.ffp_h     = tonumber(h)
    if st == "f" then ctx.ffp_age = math.max(0, ngx.time() - tonumber(since)) end
end

-- ── engine: co NANG action len challenge khong (chi nang, khong ha) ───────
function _M.decide(ctx, action)
    local m = mode()
    ctx.ffp_mode  = m
    ctx.ffp_would = false
    if m == "off" then return false end
    _M.lookup(ctx)
    if ctx.ffp_state ~= "f" then return false end
    if ctx.req_class ~= "navigation" and ctx.req_class ~= "unknown" then return false end
    -- Chi GET: HEAD khong hien duoc trang PoW, POST mat body khi bi challenge.
    if not ctx.req or ctx.req.method ~= "GET" then return false end
    -- rown KHONG mien: cookie rac khong phai bang chung (xem dau file).
    if ctx.session_cookie_known == true then return false end
    if ctx.verified or not observable(ctx) then return false end
    if action ~= "allow" and action ~= "monitor" then return false end
    ctx.ffp_would = true
    return true
end

-- ── log phase: dien trang thai cho dong log + hen timer ghi Redis ─────────
function _M._write(premature, a)
    if premature then return end
    local r, err = pool.pipeline(function(red)
        if a.ja3 then
            local act = "ffp:act:" .. a.hour
            red:zincrby(act, 1, a.ja3); red:expire(act, KTTL)
            if a.human then
                local khz = "ffp:hz:" .. a.hour
                red:zincrby(khz, 1, a.ja3); red:expire(khz, KTTL)
            end
        end
        if a.human then
            local kdh = "ffp:dh:" .. a.host .. ":" .. a.day
            red:incr(kdh); red:expire(kdh, 2 * DAY + 600)
        end
    end)
    if err or type(r) ~= "table" then
        ngx.log(ngx.WARN, "[ffp] write err: ", tostring(err)); return
    end
    -- Khoa rieng theo JA3 chi cho JA3 da du tan suat de thanh ung vien.
    if not a.ja3 or (tonumber(r[1]) or 0) < a.cmin then return end
    local kip = "ffp:ip:" .. a.ja3 .. ":" .. a.hour
    local kdm = "ffp:dom:" .. a.ja3 .. ":" .. a.hour
    local _, err2 = pool.pipeline(function(red)
        red:pfadd(kip, a.ip);  red:expire(kip, KTTL)
        red:sadd(kdm, a.host); red:expire(kdm, KTTL)
    end)
    if err2 then ngx.log(ngx.WARN, "[ffp] write err2: ", tostring(err2)) end
end

function _M.observe(ctx)
    if mode() == "off" then return end
    _M.lookup(ctx)
    if not observable(ctx) then return end
    local host = vhost()
    if not host then return end
    local j = full_ja3(ctx)
    local human = is_human(ctx)
    if not j and not human then return end
    local now = ngx.time()
    local a = { ja3 = j, ip = ctx.ip, host = host, human = human,
                cmin = conf().candidate_min_hits or 20,
                hour = math.floor(now / HOUR), day = math.floor(now / DAY) }
    local ok, err = ngx.timer.at(0, _M._write, a)
    if not ok then ngx.log(ngx.WARN, "[ffp] timer err: ", tostring(err)) end
end

-- ── analyzer (worker 0, timer) ───────────────────────────────────────────
local function num(v) return tonumber(v ~= ngx.null and v or nil) or 0 end

function _M.analyze()
    local c = conf()
    if mode() == "off" then return end
    local K        = c.max_candidates or 300
    local cmin     = c.candidate_min_hits or 20
    local min_ips  = c.min_ips or 100
    local dmin     = c.min_domain_humans or 20
    local httl     = c.human_ttl or 7 * DAY
    local period   = c.period or 60
    local now  = ngx.time()
    local hr   = math.floor(now / HOUR)
    local day  = math.floor(now / DAY)

    local r, err = pool.pipeline(function(red)
        red:zrevrange("ffp:act:" .. hr, 0, K - 1, "WITHSCORES")
        red:zrevrange("ffp:act:" .. (hr - 1), 0, K - 1, "WITHSCORES")
        red:zremrangebyrank("ffp:act:" .. hr, 0, -5001)
    end)
    if not r then ngx.log(ngx.WARN, "[ffp] analyze err: ", tostring(err)); return end

    local hits = {}
    for i = 1, 2 do
        local z = r[i]
        if type(z) == "table" then
            for k = 1, #z - 1, 2 do hits[z[k]] = (hits[z[k]] or 0) + num(z[k + 1]) end
        end
    end
    local cands = {}
    for j, n in pairs(hits) do cands[#cands + 1] = { ja3 = j, hits = n } end
    table.sort(cands, function(a, b) return a.hits > b.hits end)
    for i = #cands, K + 1, -1 do cands[i] = nil end
    if #cands == 0 then return end

    local r2, err2 = pool.pipeline(function(red)
        for _, cd in ipairs(cands) do
            local j = cd.ja3
            red:pfcount("ffp:ip:" .. j .. ":" .. hr, "ffp:ip:" .. j .. ":" .. (hr - 1))
            red:zscore("ffp:hz:" .. hr, j)
            red:zscore("ffp:hz:" .. (hr - 1), j)
            red:get("ffp:hv:" .. j)
            red:sunion("ffp:dom:" .. j .. ":" .. hr, "ffp:dom:" .. j .. ":" .. (hr - 1))
        end
    end)
    if not r2 then ngx.log(ngx.WARN, "[ffp] analyze err2: ", tostring(err2)); return end

    local need_dom, dom_list = {}, {}
    for i, cd in ipairs(cands) do
        local b = (i - 1) * 5
        cd.ips  = num(r2[b + 1])
        cd.hnew = num(r2[b + 2]) + num(r2[b + 3])
        cd.h    = num(r2[b + 4]) + cd.hnew
        cd.doms = type(r2[b + 5]) == "table" and r2[b + 5] or {}
        if cd.h == 0 and cd.ips >= min_ips then
            for _, d in ipairs(cd.doms) do
                if not need_dom[d] then need_dom[d] = true; dom_list[#dom_list + 1] = d end
            end
        end
    end

    local dh = {}
    local r3 = pool.pipeline(function(red)
        -- Don bang chung nguoi that cua ung vien vao khoa 7 ngay. Don ca phan
        -- cua gio truoc lan nua la co y: chi lam tang quyen phu quyet (an toan).
        for _, cd in ipairs(cands) do
            if cd.hnew > 0 then
                red:incrby("ffp:hv:" .. cd.ja3, cd.hnew)
                red:expire("ffp:hv:" .. cd.ja3, httl)
            end
        end
        for _, d in ipairs(dom_list) do
            red:get("ffp:dh:" .. d .. ":" .. day)
            red:get("ffp:dh:" .. d .. ":" .. (day - 1))
        end
    end)
    if type(r3) == "table" then
        local off = 0
        for _, cd in ipairs(cands) do if cd.hnew > 0 then off = off + 2 end end
        for i, d in ipairs(dom_list) do
            dh[d] = num(r3[off + 2 * i - 1]) + num(r3[off + 2 * i])
        end
    end

    local d = shm()
    if not d then return end
    local ttl = 3 * period
    for _, cd in ipairs(cands) do
        if cd.hits >= cmin then
            local flag = cd.h == 0 and cd.ips >= min_ips and #cd.doms > 0
            if flag then
                for _, dm in ipairs(cd.doms) do
                    if (dh[dm] or 0) < dmin then flag = false; break end
                end
            end
            local key = SHM_PREFIX .. cd.ja3
            local since = now
            if flag then
                local old = d:get(key)
                local os_ = old and old:match("^f|%d+|%d+|(%d+)$")
                if os_ then since = tonumber(os_) end
            end
            d:set(key, string.format("%s|%d|%d|%d", flag and "f" or "c",
                cd.ips, cd.h, since), ttl)
        end
    end
end

local TIMER_STARTED = false
function _M.start_timer()
    if TIMER_STARTED then return end
    TIMER_STARTED = true
    if mode() == "off" then return end
    local ok, err = ngx.timer.every(conf().period or 60, function(premature)
        if premature then return end
        local ok2, e = pcall(_M.analyze)
        if not ok2 then ngx.log(ngx.ERR, "[ffp] analyze error: ", tostring(e)) end
    end)
    if not ok then ngx.log(ngx.ERR, "[ffp] timer start failed: ", tostring(err)) end
end

return _M
