local _M   = {}
local pool = require "antibot.core.redis_pool"
local cfg  = require "antibot.core.config"
local decision = require "antibot.core.decision"

-- adaptive_limit — per-IP rate decisions in two tiers (hybrid model).
--
-- Tier 1 (SIGNAL): ip_rate > cfg.rate.ip_surge_threshold (~25 req/s).
--   Sets ctx.ip_surge=true → contributes weight in intelligence/scoring/compute.
--   Engine decides via aggregate score, not a unilateral ban. Real users with
--   extension/multi-tab/AI-agent activity can briefly exceed this threshold;
--   their clean browser fingerprint keeps total score below action threshold.
--
-- Tier 2 (HARD BAN): ip_rate > cfg.rate.ip_surge_extreme (~83 req/s)
--   AND IP khong co Tier-2 shared proof (`ctx.ip_shared_verified`). Raw UA
--   diversity khong duoc dung: attacker tu xoay UA tao identity gia rat de.
--
-- TTL for hard ban is short (cfg.rate.ip_surge_ban_ttl, default 300s) so a
-- mis-tune auto-recovers; repeat surge re-bans naturally.
--
-- Previous version (pre-hybrid) hard-banned on ip_surge_threshold alone with
-- 1800s TTL. False-positive on:
--   - User installing/testing browser extensions (Claude Code, ad-blockers,
--     screenshot tools) — initial 60s of activity often spikes 1000-1500 req
--   - NAT with multiple active users (office, Vietnam mobile carrier CGNAT)
--   - Power users with 5+ tabs of e-commerce product pages (each ~50 resources)
-- See update log in antibot-core/CLAUDE.md for the incident that motivated
-- this rewrite (IP 118.70.131.98 banned via Claude Code extension first-run).

function _M.run(ctx)
    local base   = cfg.rate.base_threshold
    -- Per-identity threshold: only first-party session state may relax it.
    -- The old IP-type axis was disabled at its producer and always zero, so it
    -- is removed instead of being confused with the live IP reputation axes.
    -- KHÔNG apply richness vào ip_rate
    -- threshold (ip_surge/extreme) vì 1 IP có nhiều session — richness của
    -- request hiện tại không đại diện toàn IP.
    local r = 0
    if ctx.session_cookie_known == true then
        r = ctx.session_richness_own or 0
    end
    local session_lift = 1.0 + r * 2.0
    local thresh       = math.floor(base * session_lift)

    local id_rate = ctx.rate    or 0
    local ip_rate = ctx.ip_rate or 0

    ctx.rate_flag = id_rate > thresh

    local ip_surge_thresh = cfg.rate.ip_surge_threshold or (base * 5)
    ctx.ip_surge = ip_rate > ip_surge_thresh

    if ctx.rate_flag then
        ngx.log(ngx.INFO,
            "[rate] id violation id_rate=", id_rate,
            " thresh=", thresh,
            " ip=", ctx.ip)
        local id = ctx.identity or ctx.fp_light
        if id then
            ngx.timer.at(0, function()
                local r = pool.get()
                if r then
                    r:incr("viol:" .. id)
                    r:expire("viol:" .. id, cfg.ttl.violation)
                    pool.put(r)
                end
            end)
        end
    end

    if ctx.ip_surge and not ctx.rate_flag then
        ngx.log(ngx.INFO,
            "[rate] ip surge ip_rate=", ip_rate,
            " thresh=", ip_surge_thresh,
            " ip=", ctx.ip,
            " (shared IP, identity rate ok)")
    end

    -- Tier 2 hard-ban: UA/identity cardinality KHONG phai bang chung CGNAT;
    -- attacker chi can xoay 3 UA la vo hieu hoa ban. Chi Tier-2 shared-IP da
    -- chung minh co real cookie users moi duoc mien ban tap the.
    if ctx.ip_surge
       and ctx.ip and ctx.ip ~= ""
       and ip_rate > (cfg.rate.ip_surge_extreme or 5000)
    then
        -- `not ctx.ip_is_aggregate`: mot edge reverse proxy tap hop luu luong cua
        -- rat nhieu khach, nen `ip_rate` cao o day la binh thuong va `ban:<ip>`
        -- la ban tap the. Xem `enforcement/ban/ban_store_write.lua`.
        if not ctx.ip_shared_verified and not ctx.ip_is_aggregate
           and not ctx.ip_claim_unproven then
            local ttl = cfg.rate.ip_surge_ban_ttl or 300
            pool.safe_set("ban:" .. ctx.ip, "1", ttl)
            pool.safe_set("ban:hit:" .. ctx.ip, tostring(ngx.time()), 300)
            ngx.log(ngx.WARN,
                "[rate] HARD BAN ip_surge_extreme",
                " ip=", ctx.ip,
                " ip_rate=", ip_rate,
                " extreme_thresh=", cfg.rate.ip_surge_extreme,
                " shared_verified=0",
                " ttl=", ttl, "s")
            ctx.banned        = true
            ctx.action        = "block"
            ctx.action_reason = "ip_surge_extreme"
            decision.set(ctx, {
                kind = "security", source = "adaptive_limit",
                rule = "ip_surge_extreme", mode = "enforce",
                scope = "ip", subject = ctx.ip, ttl = ttl,
                upstream = false,
            })
            ngx.status = 403
            ngx.header["Content-Type"] = "text/plain"
            ngx.say("Access denied.")
            ngx.exit(403)
            return true, true
        else
            ngx.log(ngx.WARN,
                "[rate] ip_surge_extreme suppressed (NAT diversity)",
                " ip=", ctx.ip,
                " ip_rate=", ip_rate,
                " shared_verified=", tostring(ctx.ip_shared_verified),
                " ip_is_aggregate=", tostring(ctx.ip_is_aggregate))
        end
    end

    return true, false
end

return _M
