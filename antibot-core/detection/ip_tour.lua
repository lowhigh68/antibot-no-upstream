local _M   = {}
local pool = require "antibot.core.redis_pool"
local cfg  = require "antibot.core.config"
local policy = require "antibot.core.policy"
local ip_scope = require "antibot.core.ip_scope"
local ua_claim = require "antibot.detection.bot.ua_claim"

-- Per-worker rollout epoch for the new strict HLL. One legacy window is kept
-- after a reload so an empty new key cannot abruptly revoke an IP's existing
-- immunity before first-party observations have had time to repopulate it.
local tier2_strict_started_at

-- IP-Tour detector — antibot's structural advantage on shared hosting.
--
-- Every tenant domain funnels through the same OpenResty + same Redis, so a
-- single IP hammering domainA, domainB, domainC... is visible HERE in a way NO
-- per-site WAF (each customer's mod_security/Wordfence) can ever see — site A
-- literally cannot know the same IP is also hitting sites B, C, D on the box.
--
-- Attack shape (operator-confirmed): a few bot IPs "tour" across many domains
-- on the shared host, each domain at only MODERATE req/s, occasionally hitting
-- expensive endpoints (wp-admin, login). Per-IP rate stays under ip_surge, per
-- (IP,domain) rate stays under burst → every per-IP / per-domain defense is
-- blind, yet aggregate load on the shared PHP-FPM + MySQL spikes. This module
-- catches the one invariant the attacker can't hide: one source touching many
-- distinct tenant domains in a short window.
--
-- SIGNAL, not a hard block: sets ctx.ip_tour. The enforcement decision is made
-- in enforcement/decision/engine.lua AFTER the good_bot_verified short-circuit,
-- so verified crawlers (Googlebot/Bingbot legitimately crawl every domain) are
-- exempt automatically — no per-bot config needed. Engine floors ip_tour to
-- `challenge` (challenge-first).
--
-- Discriminators (ALL must hold to flag):
--   distinct_domains >= cfg.ip_tour.distinct_domains  — touring
--   distinct_ua      <  cfg.ip_tour.distinct_ua_max   — single-source. NAT gate:
--       an office/CGNAT hitting many domains ALSO carries many UAs → not flagged;
--       one bot touring carries 1-2 UAs. (identity isn't available this early in
--       STEPS_COMMON, so distinct-UA is the NAT proxy.)
--   session_richness <  cfg.ip_tour.richness_max      — a logged-in multi-site
--       admin managing their own domains has rich cookies → exempt.
--
-- distinct-domain is a CARDINALITY, not a request count: a real user browsing
-- ONE site for hours stays at domain_count=1 forever → zero FP on long sessions,
-- unlike a request-rate counter which drifts upward with session length.
--
-- Ban-if-repeat: each flagged request increments iptour:strike:<ip>. A real
-- user who is challenged solves the PoW → gets verified cookie → cookie
-- fast-path in init.lua → never re-enters this module → strikes stop within a
-- handful. A bot can't solve PoW → keeps touring → strikes cross strike_ban →
-- direct ban:<ip> (sealed at the door by l7/ban/ip_ban_check on EVERY domain).
-- Direct-ban is gated on NOT ua_claim.claims_good_bot so an IP claiming Googlebot is
-- never hard-banned here — real ones verify via DNS + bypass scoring, spoofers
-- get the ip_tour signal plus DNS-fail scoring.
--
-- Storage (Redis HLL — same primitive detection/distributed_swarm.lua uses):
--   iptour:dom:<ip>    PFADD host      → PFCOUNT = distinct domains
--   iptour:ua:<ip>     PFADD md5(ua)   → PFCOUNT = distinct UAs (NAT gate)
--   iptour:ver:<ip>    PFADD md5(cookie) → legacy population for farm ratio
--   iptour:known:<ip>  PFADD md5(cookie) → known first-party population
--   iptour:strike:<ip> INCR            → ban-if-repeat counter
--   iptour:age:<ip>    first-ban stamp → TTL escalation on repeat
-- Counting is one pipeline/request: 8 base ops, up to 12 when both cookie
-- populations are updated, still one RTT. Fail-open on Redis error.

function _M.run(ctx)
    local c = policy.section(ctx, "ip_tour", cfg.ip_tour)
    if not c or c.enabled == false then return true, false end

    -- Whitelisted (LAN/admin/loopback) already resolved by access_layer, which
    -- runs before this step in STEPS_COMMON. Never count or ban them.
    if ctx.whitelisted then return true, false end

    local ip = ctx.ip
    if not ip or ip == "" or ip == "127.0.0.1" or ip == "::1" then
        return true, false
    end

    local host = (ctx.req and ctx.req.host) or ngx.var.host
    if not host or host == "" then return true, false end

    local current_time = ngx.time()
    if not tier2_strict_started_at then tier2_strict_started_at = current_time end

    local ua     = ctx.ua or ""
    local window = c.window or 90

    local red, err = pool.get()
    if not red then
        ngx.log(ngx.WARN, "[ip_tour] redis unavailable: ", tostring(err))
        return true, false
    end

    local dom_key = "iptour:dom:" .. ip
    local ua_key  = "iptour:ua:" .. ip
    local ver_key = "iptour:ver:" .. ip
    local known_key = "iptour:known:" .. ip

    -- Real-user evidence: distinct cookie-bearing identities on this IP. Feeds
    -- the Tier-2 ban-immunity gate — a bot ROTATING UAs on a dedicated IP looks
    -- "shared" by UA count but carries no real cookies, so it must NOT buy
    -- IP-ban immunity. session_richness>0 means the client presents a cookie.
    -- P1.1 keeps the legacy cookie population for the existing farm ratio, but
    -- requires first-party evidence for the stronger Tier-2 IP-ban immunity.
    -- nil means the host registry is immature, so preserve legacy behavior;
    -- false is authoritative and an arbitrary Cookie header buys no privilege.
    local raw_cookie = ngx.var.http_cookie or ""
    local has_cookie = raw_cookie ~= "" and (ctx.session_richness or 0) > 0
    local known_state = ctx.session_cookie_known
    local has_known_cookie
    if known_state == true then
        has_known_cookie = raw_cookie ~= ""
        ctx.ip_tier2_cookie_evidence = "known"
    elseif known_state == false then
        has_known_cookie = false
        ctx.ip_tier2_cookie_evidence = has_cookie and "rejected" or "none"
    else
        has_known_cookie = has_cookie
        ctx.ip_tier2_cookie_evidence = has_cookie and "legacy" or "none"
    end

    red:init_pipeline()
    red:pfadd(dom_key, host)
    red:expire(dom_key, window)
    red:pfadd(ua_key, ngx.md5(ua))
    red:expire(ua_key, window)
    if has_cookie then
        red:pfadd(ver_key, ngx.md5(raw_cookie))
        red:expire(ver_key, window)
    end
    if has_known_cookie then
        red:pfadd(known_key, ngx.md5(raw_cookie))
        red:expire(known_key, window)
    end
    -- Four PFCOUNTs remain last so conditional writes cannot move indices.
    red:pfcount(dom_key)
    red:pfcount(ua_key)
    red:pfcount(ver_key)
    red:pfcount(known_key)
    local res, perr = red:commit_pipeline()
    pool.put(red)

    if not res then
        ngx.log(ngx.WARN, "[ip_tour] pipeline error: ", tostring(perr))
        return true, false
    end

    local n          = #res
    local domains     = tonumber(res[n - 3]) or 0
    local uas         = tonumber(res[n - 2]) or 0
    local real_users  = tonumber(res[n - 1]) or 0
    local known_users = tonumber(res[n])     or 0

    ctx.ip_tour_domains = domains
    ctx.ip_tour_uas     = uas
    ctx.ip_real_users   = real_users
    ctx.ip_known_users  = known_users

    -- Two-tier shared-IP judgment (mobile CGNAT / mobile farm / office WAN — many
    -- real devices behind one IP; one bad device must not punish the rest).
    --   Tier 1 (lenient, protective): many distinct UAs → dampen per-IP
    --     reputation in compute + skip engine ip_risk threshold-drop. FP here is
    --     harmless, so it is deliberately easy to trip.
    --   Tier 2 (strict, ban-immunity): Tier 1 AND enough distinct cookie-bearing
    --     real users. Grants IP-ban immunity (ban_store_write + risk_update),
    --     which is a PRIVILEGE — so it demands proof of real users. A UA-rotation
    --     bot (cookie=0) trips Tier 1 but NOT Tier 2 → stays IP-bannable.
    -- Bad devices on a shared IP are still caught PER-DEVICE (bot_score/headless/
    -- behaviour/anomaly + per-identity ban:<id>), never by IP guilt.
    ctx.ip_shared = uas >= (c.shared_ua_min or 6)
    local tier2_min = c.ban_immune_real_min or 3
    local migration_grace = math.max(tonumber(c.tier2_migration_grace) or window, 0)
    local tier2_warming = current_time - tier2_strict_started_at < migration_grace
    ctx.ip_tier2_warming = tier2_warming
    ctx.ip_shared_verified = ctx.ip_shared
        and (known_users >= tier2_min
             or (tier2_warming and real_users >= tier2_min))

    -- Phase 2 — mobile-farm signature: many distinct UAs but a very low cookie
    -- ratio (benign carrier/office carries many returning cookied users; a farm
    -- is mostly ephemeral fresh devices → ratio ≈ 0). Fresh un-cookied identities
    -- on such an IP get floored to challenge in engine.lua (never IP-banned) —
    -- the farm's devices are filtered ONE BY ONE, real cookied users are exempt.
    -- DIA CHI CUA CHINH MAY NAY KHONG BAO GIO DUOC GAN NHAN FARM.
    --
    -- Tien de cua tin hieu farm la: "nhieu UA + gan nhu khong cookie = mot dan
    -- thiet bi dung mot lan". Tren dia chi cua chinh may, tien de do BI LAT
    -- NGUOC, va lat mot cach khong the tranh:
    --   - nhieu UA vi nhieu SITE — moi wp-cron gui `WordPress/<ver>;_https://
    --     <domain>`, chuoi khac nhau tung site. May 13+ site la vuot nguong 15
    --     ngay lap tuc;
    --   - khong cookie vi day la goi MAY-TOI-MAY, khong co trinh duyet.
    -- Cung mot hinh dang, nguyen nhan trai nguoc, va tin hieu khong phan biet
    -- duoc. Do 14-09 tren cloud186-126: sau khi go `banned_id`, ty le
    -- `ip_farm_suspect` tren `123.30.186.126` nhay tu 16/200 len 61/200 —
    -- cua thu ba cua cung mot van de, sau `banned_ip` (ec2b9c9) va `banned_id`
    -- (28713d2).
    --
    -- Hau qua nang hon ve mat van hanh so voi ban: `engine.lua:590` ep
    -- CHALLENGE, ma wp-cron la mot HTTP client PHP — no khong giai duoc PoW.
    -- Challenge voi no dong nghia voi chan vinh vien.
    --
    -- PHAM VI HEP CO CHU Y. Chi go DUNG tin hieu nay. `ip_shared`,
    -- `ip_shared_verified`, phat hien tour, cham diem, gioi han toc do, va toan
    -- bo tang WAF (`waf/exposed.lua` dotfile/dump, `waf/wordpress/paths.lua`) deu KHONG
    -- doi — chung chay o buoc 0, truoc ca cookie fast-path. Mot site bi chiem
    -- roi dung de tan cong hang xom cung may van bi soi day du. Day KHONG phai
    -- whitelist: khong short-circuit, khong mien tru gi khac.
    local is_self = ip_scope.is_self(ctx)

    local cookie_ratio = (uas > 0) and (real_users / uas) or 1.0
    ctx.ip_farm_suspect = not is_self
        and uas >= (c.farm_ua_min or 15)
        and cookie_ratio < (c.farm_cookie_ratio_max or 0.15)
    if ctx.ip_farm_suspect then
        ngx.log(ngx.WARN,
            "[ip_tour] FARM_SUSPECT ip=", ip,
            " uas=", uas,
            " real_users=", real_users,
            " cookie_ratio=", string.format("%.2f", cookie_ratio))
    end

    local d_min    = c.distinct_domains or 5
    local u_max    = c.distinct_ua_max  or 3
    local r_max    = c.richness_max     or 0.5
    local richness = ctx.session_richness or 0

    -- Gate 1: not touring yet.
    if domains < d_min then return true, false end

    -- Gate 2 (NAT): many domains but many UAs = shared IP of real users.
    if uas >= u_max then
        ngx.log(ngx.INFO,
            "[ip_tour] NAT-gated ip=", ip,
            " domains=", domains, " uas=", uas,
            " (multi-UA shared IP, not single bot)")
        return true, false
    end

    -- Gate 3 (trust): logged-in multi-site admin managing own domains.
    if richness >= r_max then
        ngx.log(ngx.INFO,
            "[ip_tour] richness-exempt ip=", ip,
            " domains=", domains,
            " richness=", string.format("%.2f", richness))
        return true, false
    end

    ctx.ip_tour = true
    ngx.log(ngx.WARN,
        "[ip_tour] TOUR ip=", ip,
        " domains=", domains,
        " uas=", uas,
        " richness=", string.format("%.2f", richness),
        " host=", host,
        " ua=", ua:sub(1, 60))

    -- Ban-if-repeat: only for non-good-bot-claiming UAs. A claimer (real
    -- Googlebot OR spoofer) is never hard-banned here — real ones verify via
    -- DNS and bypass scoring; spoofers still get the ip_tour signal above plus
    -- DNS-fail scoring downstream.
    if not ua_claim.claims_good_bot(ua) then
        local strikes = pool.safe_incr("iptour:strike:" .. ip, window) or 0
        ctx.ip_tour_strikes = strikes
        -- `ctx.ip_is_aggregate`: dia chi edge cua reverse proxy KHONG dinh danh ai,
        -- nen `ban:<ip>` o day la ban tap the. Xem khoi chu thich o
        -- `enforcement/ban/ban_store_write.lua` (72 khoa edge CF do 19-09).
        -- `ip_tour` la buoc 10, `proxy_origin` buoc 6 ⇒ co da duoc ghi.
        if strikes >= (c.strike_ban or 12) and not ctx.ip_is_aggregate
           and not ctx.ip_claim_unproven then
            local age_key = "iptour:age:" .. ip
            local first   = pool.safe_get(age_key)
            local ttl
            if first then
                ttl = c.ban_ttl_repeat or 3600
            else
                pool.safe_set(age_key, tostring(ngx.time()), 86400)
                ttl = c.ban_ttl or 300
            end
            pool.safe_set("ban:" .. ip, "1", ttl)
            pool.safe_set("ban:hit:" .. ip, tostring(ngx.time()), 300)
            ngx.log(ngx.WARN,
                "[ip_tour] BAN ip=", ip,
                " strikes=", strikes,
                " domains=", domains,
                " ttl=", ttl, "s")
        end
    end

    return true, false
end

return _M
