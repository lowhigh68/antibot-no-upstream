local _M = {}
local cfg  = require "antibot.core.config"
local pool = require "antibot.core.redis_pool"
local goodbot_registry = require "antibot.core.goodbot_registry"
local automation_guard = require "antibot.l7.automation_guard"
local operator_network = require "antibot.core.operator_network"
local decision = require "antibot.core.decision"
local state_scope = require "antibot.core.state_scope"
local unknown_browser_contradiction = require "antibot.core.unknown_browser_contradiction"
local fleet_fingerprint = require "antibot.detection.fleet_fingerprint"

-- ============================================================
-- Good-bot expensive-request throttle (Hybrid scoring)
-- ============================================================
-- Verified bots (Bingbot/Meta/Googlebot/...) hammer expensive query
-- patterns: WooCommerce filter facets, search forms, faceted nav,
-- deep pagination. Combinatorial → uncacheable → backend overload.
--
-- Strategy 3 layers:
--   1. HARD threshold (qs_len ≥ 200 OR params ≥ 8) → undeniable
--      abuse. Counts toward RPM immediately.
--   2. SOFT scoring (weighted sum of 4 sub-signals) ≥ 0.7 → compound
--      subtle expensive cases. Also counts toward RPM.
--   3. RPM gate (8 expensive request / minute / bot_name): chỉ thực
--      sự throttle khi đã vượt budget. Request expensive đầu phút
--      vẫn pass — bot có headroom crawl normally.
--
-- Action: "throttled" (action mới, không trùng block/challenge/monitor).
-- Status 429 + Retry-After 120s. Bot SDK respect → backoff → quay lại.
-- Không escalate viol, không penalty SEO ranking.
--
-- Sub-signal contributions sum max ≈ 1.45, dư đệm cho borderline cases.
-- All thresholds in-code constants — git history tracks tuning.
--
-- Vietnamese URL handled natively: UTF-8 encoding inflates qs_len bytes,
-- không cần locale-aware logic. Single Vietnamese search vẫn pass; chỉ
-- combo (search + filter + page) mới đủ score.

-- HARD thresholds — single signal đủ kết luận expensive
local HARD_QS_LEN          = 200
local HARD_PARAM_COUNT     = 8

-- SOFT scoring threshold
local SOFT_SCORE_THRESHOLD = 0.7

-- RPM gate
local GOOD_BOT_RPM         = 8
local GOOD_BOT_RETRY_AFTER = 120

-- Generic verified good-bot rate ceiling with adaptive class promotion.
-- Replaces the ad-hoc per-ASN Meta limit (was `throttle_meta_asn`).
-- Industry pattern (Cloudflare Bot Categories, Akamai Crawler Profiles).
--
-- Config lives in cfg.rate.good_bot_rate (core/config.lua):
--   classes:  per-class req/min ceiling (polite/moderate/aggressive/default)
--   map:      bot_name -> class (small finite list of known verified bots)
--   thresholds: adaptive promotion ladder
--
-- Adaptive promotion: every 429 increments `gb_aggression:<bot>` (TTL 600s
-- = 10-min sliding window via TTL refresh, same pattern as ip_risk). When
-- aggression crosses threshold, effective_class steps up:
--   < 10            -> base class
--   >= 10           -> +1 tier
--   >= 30           -> +2 tier (skip straight to aggressive)
-- Bot quiet 10 min -> aggression key expires -> class restored to base.
local CLASS_LADDER  = { polite = 1, moderate = 2, aggressive = 3 }
local CLASS_LABELS  = { "polite", "moderate", "aggressive" }

-- Sub-signal contributions (graduated, none alone is sufficient)
local CONTRIB_QS_LEN_120 = 0.50
local CONTRIB_QS_LEN_80  = 0.35
local CONTRIB_QS_LEN_40  = 0.15
local CONTRIB_PARAM_5    = 0.40
local CONTRIB_PARAM_3    = 0.20
local CONTRIB_COMMA_4    = 0.40
local CONTRIB_COMMA_2    = 0.25
local CONTRIB_COMMA_1    = 0.10
local CONTRIB_SEARCH     = 0.15

local function expensive_score(qs)
    local s = 0.0

    -- 1. Query string length (graduated)
    local len = #qs
    if     len >= 120 then s = s + CONTRIB_QS_LEN_120
    elseif len >= 80  then s = s + CONTRIB_QS_LEN_80
    elseif len >= 40  then s = s + CONTRIB_QS_LEN_40
    end

    -- 2. Parameter count (graduated)
    local pc = 1
    for _ in qs:gmatch("&") do pc = pc + 1 end
    if     pc >= 5 then s = s + CONTRIB_PARAM_5
    elseif pc >= 3 then s = s + CONTRIB_PARAM_3
    end

    -- 3. Comma density (multi-value combinatorial — both raw `,` and `%2C`)
    local commas = 0
    for _ in qs:gmatch(",")        do commas = commas + 1 end
    for _ in qs:gmatch("%%2[Cc]")  do commas = commas + 1 end
    if     commas >= 4 then s = s + CONTRIB_COMMA_4
    elseif commas >= 2 then s = s + CONTRIB_COMMA_2
    elseif commas >= 1 then s = s + CONTRIB_COMMA_1
    end

    -- 4. Search-term hint (lenient — single short Vietnamese search vẫn pass)
    if qs:find("+", 1, true) or qs:find("%20", 1, true) then
        s = s + CONTRIB_SEARCH
    end

    return s
end

-- effective_class: resolve base class -> effective class via adaptive promotion.
-- Reads `gb_aggression:<bot>` (Redis counter, TTL self-decay).
-- Returns (effective_class_label, aggression_score).
-- Tra lớp theo HỌ: khớp khoá chính xác trước, trượt thì lấy khoá dài nhất là
-- TIỀN TỐ của tên bot.
--
-- Vì sao cần: ua_check bóc tên bằng `([%w%-]+[Bb]ot[%w%-]*)` — đuôi `[%w%-]*`
-- tham lam nên tên thật ra là `coccocbot-web`, `duckduckbot-https`,
-- `meta-externalagent`, `yandexrenderresourcesbot`. Tra khoá chính xác vào bảng
-- `map` (khoá `coccocbot`, `duckduckbot`, `meta`, `yandex`) TRƯỢT HẾT, tất cả
-- rơi về `default`. Kiểm 2026-08-09: trong 13 mục của map chỉ 5 mục từng chạy
-- được (googlebot/bingbot/applebot/amazonbot/baiduspider) — `meta` và
-- `coccocbot` lệch khoá (may là `default`=60 tình cờ bằng `moderate`=60 nên
-- chưa lộ), số còn lại chết vì lý do khác (xem chú thích trong config.lua).
--
-- Liệt kê từng biến thể là kiểu chống-mẫu mà repo đã bỏ một lần rồi
-- (auth_endpoint v1→v2). Một khoá `yandex` phủ cả họ.
--
-- Chỉ ảnh hưởng TRẦN TỐC ĐỘ, không ảnh hưởng việc kết nạp: muốn vào nhánh này
-- vẫn phải qua DNS. Khớp rộng quá thì hậu quả tối đa là siết nhầm lớp, không
-- phải cho qua nhầm.
local function effective_class(bot)
    local conf       = cfg.rate.good_bot_rate
    local base_class = goodbot_registry.class_for_bot(bot, conf.map) or "default"
    local agg        = tonumber(pool.safe_get("gb_aggression:" .. bot)) or 0

    if agg < conf.promotion_threshold_1 then
        return base_class, agg, base_class
    end

    -- "default" class falls under moderate semantics for promotion ladder
    local base_for_ladder = (base_class == "default") and "moderate" or base_class
    local base_idx        = CLASS_LADDER[base_for_ladder] or 2
    local promotion       = (agg >= conf.promotion_threshold_2) and 2 or 1
    local new_idx         = math.min(3, base_idx + promotion)
    return CLASS_LABELS[new_idx], agg, base_class
end

local function throttle_good_bot_rate(ctx)
    local bot                       = ctx.good_bot_name or "unknown"
    local conf                      = cfg.rate.good_bot_rate
    local eff_class, agg, base_class = effective_class(bot)
    local limit                     = conf.classes[eff_class] or conf.classes.default

    -- Expose to logger/explain for debugging (always, not just on throttle)
    ctx.good_bot_class_base = base_class
    ctx.good_bot_class      = eff_class
    ctx.good_bot_aggression = agg
    ctx.good_bot_rate_limit = limit

    local minute = math.floor(ngx.time() / 60)
    local key    = "gb_rate:" .. bot .. ":" .. minute
    local count  = pool.safe_incr(key, 65) or 0
    ctx.good_bot_rate_count = count

    if count <= limit then return false end

    -- Violation -> tăng aggression score (TTL self-decay = sliding window)
    pool.safe_incr("gb_aggression:" .. bot, conf.aggression_decay_ttl)

    ctx.action        = "throttled"
    ctx.action_reason = "good_bot_rate_" .. eff_class
    decision.set(ctx, {
        kind = "capacity", source = "goodbot_rate", rule = eff_class,
        mode = "enforce", scope = "server_principal", subject = bot,
        upstream = false,
    })

    ngx.log(ngx.WARN,
        "[engine] good_bot rate exceeded",
        " bot=", bot,
        " base_class=", base_class,
        " effective_class=", eff_class,
        " aggression=", agg,
        " count=", count, "/min",
        " limit=", limit,
        " ip=", ctx.ip or "?")

    ngx.status = 429
    ngx.header["Retry-After"]   = tostring(conf.retry_after)
    ngx.header["Cache-Control"] = "no-cache"
    ngx.header["Content-Type"]  = "text/plain"
    ngx.say("Rate limited — retry after ", conf.retry_after, "s")
    ngx.exit(429)
    return true
end

-- Observe weak good-bot claims without treating the claim as a whitelist.
--
-- `good_bot_claimed` is intentionally not enough for the verified-bot ceiling:
-- a Facebook/Meta link-preview request may be genuine while its DNS proof is
-- absent or delayed.  Conversely, letting an unverified claim run at unlimited
-- speed can keep a PHP worker busy (the production example was a handful of
-- 3--6s HTML requests).  Keep this governor independent from the global
-- `good_bot_rate`: host+bot+minute scope prevents one tenant from affecting
-- another, and shadow mode records the would-be ceiling without changing any
-- verdict.  There is no ban path here; enforce, when explicitly selected by an
-- operator, is a short 429 only.
local function throttle_weak_good_bot_claim(ctx)
    local conf = cfg.rate and cfg.rate.good_bot_claimed_rate
    if not conf or conf.enabled ~= true then return false end
    if ctx.good_bot_claimed ~= true or ctx.good_bot_verified == true then
        return false
    end
    -- Never pace a browser that merely contains a crawler token in a wrapped
    -- UA, nor a request carrying established first-party proof.  This keeps
    -- the future enforce switch from turning a genuine Facebook share/open
    -- into a user-visible 429.
    if ctx.browser_wrapped_claim == true then return false end
    if ctx.actor_presented == true and ctx.actor_valid == true then
        return false
    end
    if ctx.session_cookie_known == true
       and (tonumber(ctx.session_richness_own) or 0) >= 0.5 then
        return false
    end
    -- A corroborative ASN is useful evidence even if the full verifier has not
    -- completed yet; leave it on the normal scoring path rather than pacing it
    -- with the weakest claims.
    if ctx.good_bot_asn_corroborative == true then return false end

    local req = ctx.req or {}
    local host = tostring(req.host or ngx.var.host or ctx.endpoint_scope or "unknown")
        :lower():gsub("[^%w%._%-]", "_")
    local bot = tostring(ctx.good_bot_name or "unknown")
        :lower():gsub("[^%w%._%-]", "_")
    local window = tonumber(conf.window) or 60
    if window < 1 then window = 60 end
    local limit = tonumber(conf.limit) or 30
    if limit < 1 then limit = 1 end
    local bucket = math.floor(ngx.time() / window)
    local key = "gb_claim:" .. host .. ":" .. bot .. ":" .. bucket
    local count, err = pool.safe_incr(key, window + 5)

    ctx.good_bot_claim_rate_observed = true
    ctx.good_bot_claim_rate_mode = tostring(conf.mode or "shadow")
    ctx.good_bot_claim_rate_count = tonumber(count)
    ctx.good_bot_claim_rate_limit = limit
    ctx.good_bot_claim_rate_host = host
    ctx.good_bot_claim_rate_degraded = count == nil
    ctx.good_bot_claim_rate_would = count ~= nil and count > limit or false

    if count == nil or count <= limit then return false end
    if conf.mode ~= "enforce" then return false end

    ctx.action        = "throttled"
    ctx.action_reason = "good_bot_claim_rate"
    decision.set(ctx, {
        kind = "capacity", source = "goodbot_claim_rate",
        rule = "weak_claim", mode = "enforce", scope = "host_principal",
        subject = bot, upstream = false,
    })
    ngx.status = 429
    ngx.header["Retry-After"]   = tostring(tonumber(conf.retry_after) or 60)
    ngx.header["Cache-Control"] = "no-cache"
    ngx.header["Content-Type"]  = "text/plain"
    ngx.say("Rate limited - retry after ", tostring(tonumber(conf.retry_after) or 60), "s")
    ngx.exit(429)
    return true
end

local function classify_request(qs)
    -- HARD short-circuit: undeniable abuse
    if #qs >= HARD_QS_LEN then
        return true, "hard_qs_len", 1.0
    end
    local pc = 1
    for _ in qs:gmatch("&") do pc = pc + 1 end
    if pc >= HARD_PARAM_COUNT then
        return true, "hard_param_count", 1.0
    end

    -- SOFT scoring
    local s = expensive_score(qs)
    if s >= SOFT_SCORE_THRESHOLD then
        return true, "soft_score", s
    end
    return false, nil, s
end

local function throttle_good_bot(ctx)
    local req = ctx.req or {}

    -- Chỉ GET mới throttle (POST thường có CSRF/nonce protection)
    if (req.method or "GET") ~= "GET" then return false end

    local uri = req.uri or ""
    local qmark = uri:find("?", 1, true)
    if not qmark then return false end
    local qs = uri:sub(qmark + 1)
    if qs == "" then return false end

    local expensive, trigger, score = classify_request(qs)
    if not expensive then return false end

    -- RPM gate per bot_name + minute window
    local bot = ctx.good_bot_name or "unknown"
    local minute = math.floor(ngx.time() / 60)
    local key = "gb_throttle:" .. bot .. ":" .. minute
    local count = pool.safe_incr(key, 65) or 0   -- 65s TTL > 60s window

    -- Trong budget — allow nhưng đã tính cho RPM. Bot vẫn được fetch
    -- vài expensive URL đầu phút normal speed.
    if count <= GOOD_BOT_RPM then
        ctx.expensive_score   = score
        ctx.expensive_trigger = trigger
        return false
    end

    -- Vượt budget → 429
    ctx.action        = "throttled"
    ctx.action_reason = "good_bot_throttled"
    ctx.expensive_score   = score
    ctx.expensive_trigger = trigger
    decision.set(ctx, {
        kind = "capacity", source = "goodbot_expensive",
        rule = trigger, mode = "enforce", scope = "server_principal",
        subject = bot, upstream = false,
    })

    ngx.log(ngx.WARN,
        "[engine] good_bot throttled bot=", bot,
        " trigger=", trigger,
        " score=", string.format("%.2f", score),
        " count=", count, "/min",
        " uri=", uri:sub(1, 80),
        " ip=", ctx.ip or "?")

    ngx.status = 429
    ngx.header["Retry-After"]   = tostring(GOOD_BOT_RETRY_AFTER)
    ngx.header["Cache-Control"] = "no-cache"
    ngx.header["Content-Type"]  = "text/plain"
    ngx.say("Rate limited — please retry after ",
            GOOD_BOT_RETRY_AFTER, "s")
    ngx.exit(429)
    return true
end

-- ── MỘT NGUỒN SỰ THẬT DUY NHẤT CHO NGƯỠNG ───────────────────────────────
--
-- Cho tới trước thay đổi này, ngưỡng nằm ở HAI nơi và **không nơi nào đọc nơi
-- kia**: `cfg.thresholds` trong `core/config.lua` ghi `challenge=80, block=100`
-- kèm chú thích giải thích vì sao đã nâng lên — còn engine thì cứng
-- `55`/`80`. Không một dòng nào trong cây nguồn đọc `cfg.thresholds`. Nghĩa là
-- lần hiệu chỉnh đó **chưa bao giờ có hiệu lực**, và người sửa config không có
-- cách nào biết.
--
-- Nay engine đọc config. Nhưng CON SỐ trong config được đặt lại đúng bằng con
-- số đang chạy (25/55/80), nên thay đổi này **không đổi hành vi một chút nào**
-- — đó là chủ ý: sửa chỗ trùng lặp và đổi chính sách là HAI việc, gộp lại thì
-- không ai biết cái nào gây ra cái gì.
--
-- VÌ SAO KHÔNG ĐƠN GIẢN LÀ TRỎ ENGINE VÀO 80/100. Bốn hằng số dưới đây được
-- hiệu chỉnh SO VỚI 55/80. Nâng ngưỡng mà giữ nguyên chúng thì ba kill-switch
-- chết lặng:
--
--   KILL_CHALLENGE_EFF = 60  → với CHALLENGE=80 thì 60 < 80 ⇒ resource kill
--                              không còn tạo ra challenge, chỉ còn monitor.
--   KILL_BLOCK_EFF     = 85  → với BLOCK=100 thì 85 < 100 ⇒ resource kill
--                              không còn chặn.
--   KILL_DAMP_SOFT     = raw 110 × 0.65 = 71,5 → với CHALLENGE=80 ⇒ chết.
--                              Ca 20.9.70.139 đã ghi trong CLAUDE.md (raw 140
--                              ⇒ eff 91 ⇒ block) sẽ chỉ còn là challenge.
--
-- Nên hai cái EFF nay được DẪN XUẤT từ ngưỡng (+MARGIN) chứ không viết cứng:
-- nâng ngưỡng thì chúng đi theo. Hai cái DAMP là phần trăm nên không dẫn xuất
-- được — `waf/scripts/contract_test.lua` mục 7 kiểm bất biến của chúng, và
-- cổng [3b] sẽ báo đỏ trước khi deploy thay vì hỏng âm thầm trên máy thật.
local CFG_T = cfg.thresholds or {}
local T = {
    MONITOR   = CFG_T.monitor   or 25,
    CHALLENGE = CFG_T.challenge or 55,
    BLOCK     = CFG_T.block     or 80,
}

-- Authenticated-session trust tier. session_richness >= this = client proves an
-- established server session (logged-in admin/editor). Same value as
-- cfg.ip_tour.richness_max — the codebase's canonical "authenticated" line.
-- Cookie-only richness ceilings at 0.80 (0.5 size + 0.3 count weights), so a
-- logged-in session clears 0.5 with margin; anonymous/returning visitors stay
-- <= ~0.4; credential-stuffing bots sit at 0 (no session) → never reach it.
local AUTH_SESSION_RICHNESS = 0.5

local RESOURCE_MAX_SCORE = 40
local RESOURCE_BOOST_MAX = 15

local KILL_CHALLENGE_RAW = 80
local KILL_BLOCK_RAW     = 95

-- Sàn mà kill-switch nâng effective_score lên tới. Phải nằm TRÊN ngưỡng tương
-- ứng, nếu không thì kill-switch không kill gì cả. Biên +5 giữ nguyên khoảng
-- cách của bản cứng cũ (60 so với 55; 85 so với 80).
local KILL_EFF_MARGIN    = 5
local KILL_CHALLENGE_EFF = T.CHALLENGE + KILL_EFF_MARGIN
local KILL_BLOCK_EFF     = T.BLOCK     + KILL_EFF_MARGIN

-- Generic kill-switch cho mọi dampened class KHÁC resource (resource đã có
-- kill riêng ở trên với threshold thấp hơn do mult=0.2). Áp dụng cho
-- interaction (0.6), api_callback (0.5), feed_or_meta (0.4), inapp_browser
-- (0.4), unknown (0.5) — tất cả classes có score_multiplier < 1.0.
--
-- Lý do tồn tại: dampening class mult được thiết kế để giảm FP cho normal
-- traffic. Nhưng khi raw_score cực cao (≥110), đây không còn là normal —
-- pure threat signal storm. Dampening "che chở" sai cho bot rõ ràng → bot
-- ở mãi challenge eff=70 không lên được block 80 (incident 20.9.70.139:
-- Azure UA-empty, raw 140 nhưng eff cap 70 → challenge mãi không block).
--
-- Threshold cao hơn resource kill (resource: raw 80/95) vì các class này
-- mult ít aggressive hơn (0.4-0.6 vs 0.2) → cần raw cao hơn mới cần kill.
--
-- raw ≥ 150 → floor 85% raw (signal storm — bot rõ ràng, near-full enforcement)
-- raw ≥ 110 → floor 65% raw (high signal — vẫn cần block path)
local KILL_DAMP_HARD_RAW = 150
local KILL_DAMP_SOFT_RAW = 110
local KILL_DAMP_HARD_PCT = 0.85
local KILL_DAMP_SOFT_PCT = 0.65

local FP_DEGRADED_PENALTY  = 5
local FP_QUALITY_PENALTY   = 3
local FP_QUALITY_THRESHOLD = 0.5
-- JA3_PARTIAL_PENALTY = 0 vì kiến trúc no-stream không bao giờ capture được
-- cipher list → ja3_partial = true là CONSTANT của kiến trúc, không phải
-- signal detect bot. Penalty cũ = 2 áp lên MỌI request HTTPS legit → không
-- mang thông tin hữu ích. 3 signal khác (chrome+no_h2, chrome+tls12,
-- h2_tls_mismatch) đủ đánh bot dùng JA3/TLS mismatch.
local JA3_PARTIAL_PENALTY  = 0

-- Attack 1 — UA switching:
-- Nếu IP đã có ip_risk cao (từ identity trước đó bị challenge/block),
-- hạ threshold challenge để bắt identity mới từ cùng IP.
local IP_RISK_THRESHOLD_LOWER = 0.4  -- ip_risk > 0.4 → hạ threshold
local IP_RISK_CHALLENGE_CAP   = 40   -- threshold mới khi ip_risk cao

local function calc_resource_boost(raw_score)
    if raw_score < T.MONITOR then return 0 end
    return (raw_score / 100) * RESOURCE_BOOST_MAX
end

local function calc_fp_penalty(ctx)
    local class = ctx.req_class or "navigation"

    if class == "resource" then
        return ctx.ja3_partial and JA3_PARTIAL_PENALTY or 0
    end

    local scale   = (class == "interaction" or class == "api_callback") and 0.5 or 1.0
    local penalty = 0

    if ctx.fp_degraded then
        penalty = penalty + FP_DEGRADED_PENALTY * scale
    elseif (ctx.fp_quality or 1.0) < FP_QUALITY_THRESHOLD then
        penalty = penalty + FP_QUALITY_PENALTY * scale
    end

    if ctx.ja3_partial then
        penalty = penalty + JA3_PARTIAL_PENALTY * scale
    end

    return penalty
end

-- The session counter is only a network+browser continuity signal. It is not
-- first-party evidence, so it must never grant a score discount by itself.
--
-- The session this reads is keyed `sess:<fp_light>` and `fp_light` is
-- md5(ip + raw ua + asn + ja3) -- see config.lua -- so NO cookie, actor or
-- first-party proof takes part in it.  `sess_len` therefore counts only "how
-- many requests this network+browser tuple has already sent", which a crawler
-- accumulates by crawling: past five requests it is called `trusted_session`
-- and every later request is scored at half.  Measured on 168-117 at
-- 20:39 24-11 on buuchinhdongduong.com: three Google Cloud sources walking
-- tags/pages sequentially scored raw 58.1 and came out `eff=29.1`
-- (58.1 x 0.5 = 29.05), i.e. below CHALLENGE=55 purely because of this
-- discount, with `richness=0.00 rown=0.00 ckn=- apresent=false` on every row.
-- `sess_flag` cannot catch them either: it needs a repeated URI, and a
-- sequential crawl never repeats one, so the better-behaved the crawl the
-- longer the discount holds.
--
-- Compare `auth_session_cap` below, which demands `session_richness_own`,
-- `not good_bot_claimed`, a UA and `session_cookie_known ~= false` before it
-- will cap anything.  This function asks for none of that, and the asymmetry
-- is the suspicion under test, not yet a verdict.
--
-- `trustev=` records the evidence used for an allowed discount. The gate is
-- deliberately fail-closed for this *bonus*: unknown cookie state does not
-- count as proof. This avoids rewarding crawlers that simply reach sess_len.
--
-- The production window showed the opposite shape: most discounts had
-- `ro=0.00`, `ckn=-`, and no actor.  The gate below therefore promotes only
-- evidence-backed sessions; anonymous sessions retain their full score.
local function trust_evidence(ctx)
    local known = ctx.session_cookie_known
    return string.format("ro=%.2f ck=%s ap=%s sl=%d",
        tonumber(ctx.session_richness_own) or 0,
        known == nil and "-" or tostring(known),
        tostring(ctx.actor_presented == true),
        tonumber(ctx.sess_len) or 0)
end

local function calc_trust_multiplier(ctx)
    local trust     = cfg.trust
    local sess_len  = ctx.sess_len  or 0
    local sess_flag = ctx.session_flag or 0.0
    local class     = ctx.req_class or "navigation"

    if class == "api_callback" or class == "unknown" then
        return 1.0, nil
    end

    if sess_len <= 0 then return 1.0, nil end
    if sess_flag >= trust.session_flag_max then return 1.0, nil end

    if trust.require_first_party ~= false then
        local richness = tonumber(ctx.session_richness_own) or 0
        local cookie_known = ctx.session_cookie_known == true
        local actor = ctx.actor_presented == true and ctx.actor_valid == true
        local verified = ctx.verified == true
        local proof = (cookie_known and richness >=
                       (tonumber(trust.first_party_richness) or 0.5))
            or actor or verified
        if not proof or ctx.good_bot_claimed then
            ctx.trust_evidence = trust_evidence(ctx)
            ctx.trust_suppressed = true
            return 1.0, nil
        end
    end

    if sess_len >= trust.session_min then
        ctx.trust_evidence = trust_evidence(ctx)
        return trust.score_multiplier, "trusted_session"
    end

    if sess_len >= trust.session_active_min then
        ctx.trust_evidence = trust_evidence(ctx)
        return trust.score_mult_active, "active_session"
    end

    return 1.0, nil
end

-- Attack 1: đọc ip_risk để điều chỉnh threshold
local function get_ip_risk(ctx)
    local ip = ctx.ip
    if not ip or ip == "" or ip == "127.0.0.1" or ip == "::1" then
        return 0.0
    end
    -- ip_risk đã được đọc trong ip_reputation.lua → dùng ctx.ip_risk
    return ctx.ip_risk or 0.0
end

function _M.run(ctx)
    -- The admission-stage counter is claim-only. Detection may have upgraded
    -- its evidence tier; recompute the shadow threshold without incrementing.
    automation_guard.evaluate(ctx)

    if ctx.whitelisted == true then
        ctx.action        = "allow"
        ctx.action_reason = ctx.action_reason or "whitelisted"
        decision.set(ctx, {
            kind = "policy", source = "scoring_engine",
            rule = ctx.action_reason, mode = "enforce", scope = "request",
        })
        return "allow"
    end

    -- DNS-verified good bot (Googlebot, AdsBot, facebookexternalhit, …):
    -- reverse PTR + forward A/AAAA đã match — không thể forge.
    -- JA3/H2/entropy signals chắc chắn fire cho mọi bot thật → bypass scoring.
    if ctx.good_bot_verified == true then
        -- Throttle expensive URLs (filter facets, price ranges) BEFORE allow.
        -- Bot SDK respect 429+Retry-After, không bị flag blocked, backend
        -- không bị flood combinatorial WP_Query.
        if throttle_good_bot(ctx) then
            return "throttled"
        end
        -- Generic verified-bot rate ceiling with adaptive class promotion.
        -- Replaces old Meta-specific per-ASN limit. Catches Meta + any
        -- verified bot exceeding its class ceiling. Aggression EMA promotes
        -- misbehaving bots toward `aggressive` class automatically.
        if throttle_good_bot_rate(ctx) then
            return "throttled"
        end
        ctx.action        = "allow"
        -- Giữ reason riêng nếu đã set (vd "good_bot_asn_lite" từ
        -- lite_verify) để antibot.log distinguish path verification.
        ctx.action_reason = ctx.action_reason or "good_bot_verified"
        decision.set(ctx, {
            kind = "policy", source = "goodbot", rule = ctx.action_reason,
            mode = "enforce", scope = "principal",
            subject = ctx.good_bot_name,
        })
        return "allow"
    end

    -- Trần tốc độ cho bot đã attest S2.5 (contact_ptr_match / contact_org_match
    -- / analyzer_attested). Generic cloud contact claims are deliberately no
    -- longer S2.5; the late automation governor handles that weaker tier.
    --
    -- Trước đây trần CHỈ nằm trong nhánh good_bot_verified phía trên, nên nhóm
    -- S2.5 hoàn toàn KHÔNG có trần nào. Đo 2026-08-09 trên cloud28-246:
    -- 15.053 lượt/ngày thuộc nhóm này, tổng số lượt bị siết là 1.690 và khớp
    -- gần đúng `good_bot_rate_aggressive`=1.697 — tức không một lượt S2.5 nào
    -- từng bị siết.
    --
    -- Đặt SAU nhánh verified và TRƯỚC chấm điểm. An toàn vì S2.5 vốn đã được
    -- `s25_cap_monitor` chặn không cho lên block/challenge — thêm trần ở đây
    -- chỉ SIẾT chặt hơn, không hạ cấp bất kỳ lệnh chặn nào.
    --
    -- Bắt buộc có `good_bot_name`: analyzer_attested đi từ UA dạng trình duyệt
    -- nên có thể không có tên, mà thiếu tên thì khoá đếm rơi về
    -- `gb_rate:unknown:<phút>` — một xô dùng chung cho mọi bot vô danh, vừa sai
    -- ngữ nghĩa vừa siết oan lẫn nhau.
    -- Contact-only clients were added by the generic automation rollout. Keep
    -- their new governor in shadow; do not silently inherit this older,
    -- machine-global enforcing ceiling before per-host production data exists.
    if ctx.bot_identity_tier == "S2.5" and ctx.good_bot_name
       and ctx.automation_contact_only ~= true then
        if throttle_good_bot_rate(ctx) then
            return "throttled"
        end
    end

    -- Weak claims (not verified, not ASN-corroborated) get an independent,
    -- host-scoped shadow governor.  It never blocks Facebook or any other
    -- claimant in the default configuration; it only exposes whether a short
    -- 429 would have protected this host from repeated preview work.
    if throttle_weak_good_bot_claim(ctx) then
        return "throttled"
    end

    local raw_score  = ctx.score or 0
    local multiplier = ctx.score_multiplier or 1.0
    local class      = ctx.req_class or "navigation"

    local trust_mult, trust_reason = calc_trust_multiplier(ctx)
    if trust_mult < 1.0 then
        multiplier = multiplier * trust_mult
        ctx.trust_reason = trust_reason
    end

    local effective_score = raw_score * multiplier

    local fp_penalty = calc_fp_penalty(ctx)
    effective_score = effective_score + fp_penalty

    local kill_reason = nil
    if class == "resource" then
        local boost = calc_resource_boost(raw_score)
        effective_score = effective_score + boost

        if effective_score > RESOURCE_MAX_SCORE then
            effective_score = RESOURCE_MAX_SCORE
        end

        if raw_score >= KILL_BLOCK_RAW then
            if effective_score < KILL_BLOCK_EFF then
                effective_score = KILL_BLOCK_EFF
                kill_reason     = "kill_block"
            end
        elseif raw_score >= KILL_CHALLENGE_RAW then
            if effective_score < KILL_CHALLENGE_EFF then
                effective_score = KILL_CHALLENGE_EFF
                kill_reason     = "kill_challenge"
            end
        end
    elseif multiplier < 1.0 then
        -- Generic kill-switch cho dampened class non-resource. Khi raw_score
        -- cực cao, dampening "che chở" sai cho bot rõ ràng → áp floor theo
        -- % raw để escalation block path hoạt động.
        if raw_score >= KILL_DAMP_HARD_RAW then
            local floor = raw_score * KILL_DAMP_HARD_PCT
            if effective_score < floor then
                effective_score = floor
                kill_reason     = "kill_damp_hard"
            end
        elseif raw_score >= KILL_DAMP_SOFT_RAW then
            local floor = raw_score * KILL_DAMP_SOFT_PCT
            if effective_score < floor then
                effective_score = floor
                kill_reason     = "kill_damp_soft"
            end
        end
    end

    ctx.effective_score = math.max(0, effective_score)
    ctx.kill_reason     = kill_reason

    -- Attack 1 — dynamic threshold dựa trên ip_risk
    local challenge_threshold = T.CHALLENGE
    local ip_risk = get_ip_risk(ctx)
    -- Skip the ip_risk-based threshold drop on HIGH-USER shared IPs (mobile CGNAT
    -- / mobile farm / office WAN — ctx.ip_shared). ip_risk there is collective
    -- guilt: a bot on the shared IP would otherwise lower the challenge bar for
    -- every real user behind it. Those clients are judged per-device instead.
    if ip_risk >= IP_RISK_THRESHOLD_LOWER and class ~= "api_callback"
       and not ctx.ip_shared then
        challenge_threshold = IP_RISK_CHALLENGE_CAP
        ctx.ip_risk_lowered = true
        ngx.log(ngx.DEBUG,
            "[engine] ip_risk lowered threshold ip=", ctx.ip or "?",
            " ip_risk=", string.format("%.2f", ip_risk),
            " threshold=", challenge_threshold)
    end

    local s = ctx.effective_score
    local action

    if s >= T.BLOCK then
        action = "block"
    elseif s >= challenge_threshold then
        action = "challenge"
    elseif s >= T.MONITOR then
        action = "monitor"
        ctx.monitor_flag = true
    else
        action = "allow"
    end

    -- `true` means the verdict comes from evidence intrinsic to this request,
    -- not merely from accumulated identity/IP state.  Self traffic is allowed
    -- to retain these verdicts below; it is not globally whitelisted.
    local direct_request_verdict = kill_reason ~= nil

    -- UA tu khai mot crawler da dang ky nhung ca DNS/ASN deu phan doi la bang
    -- chung truc tiep ve CHINH request. Truoc day bot_score=0.85 chi tao 38.25
    -- raw point; o resource class con bi nhan 0.2 nen fake Googlebot duoc allow.
    -- Khong de class multiplier hay session trust ha verdict nay.
    if ctx.good_bot_claimed == true
       and ctx.good_bot_verified == false
       and ctx.browser_wrapped_claim ~= true
       and ctx.bot_ua == "fake_good_bot" then
        action            = "block"
        ctx.action_reason = "fake_good_bot"
        direct_request_verdict = true
    end

    -- IP-tour: single source touring many distinct tenant domains on shared
    -- hosting (detection/ip_tour.lua). good_bot_verified already returned above,
    -- so verified crawlers that legitimately crawl every domain are exempt.
    -- Floor to challenge (challenge-first) regardless of class dampening — a
    -- single-UA multi-domain tour must not slip through interaction/unknown
    -- multipliers. Trust cap below can still downgrade for a genuinely trusted
    -- session; ip_tour.lua's strike counter escalates repeat offenders to a
    -- direct ban that seals at the door on the next request.
    if ctx.ip_tour then
        direct_request_verdict = true
        if action ~= "block" and action ~= "challenge" then
            action            = "challenge"
            ctx.action_reason = "ip_tour"
        end
    end

    -- Phase 2 — mobile-farm signature (detection/ip_tour.lua): a shared IP with
    -- many UAs but near-zero cookie-ratio. Force FRESH un-cookied identities to
    -- prove via challenge — the human/farm discriminator. Real cookied/verified
    -- users on the same IP are exempt (richness>0), so this never touches
    -- returning users and never IP-bans. Farm devices are filtered one by one.
    if ctx.ip_farm_suspect
       and (ctx.session_richness or 0) == 0
       and not ctx.verified then
        direct_request_verdict = true
        if action ~= "block" and action ~= "challenge" then
            action            = "challenge"
            ctx.action_reason = "ip_farm_suspect"
        end
    end

    -- Raise only the uncapped score verdict. Later trust/operator/self-traffic
    -- caps remain authoritative; this is not a direct-request verdict.
    local ubc_mode = (cfg.unknown_browser_contradiction or {}).mode or "shadow"
    if ubc_mode ~= "off" and ubc_mode ~= "enforce" then ubc_mode = "shadow" end
    ctx.unknown_browser_contradiction_mode = ubc_mode
    ctx.unknown_browser_contradiction_would = false
    ctx.unknown_browser_contradiction_version = nil
    if ubc_mode ~= "off" then
        local req = ctx.req or {}
        local has_sec_fetch = (req.sec_fetch_mode or "") ~= ""
            or (req.sec_fetch_site or "") ~= ""
            or (req.sec_fetch_dest or "") ~= ""
        local ubc_would, ubc_version = unknown_browser_contradiction.matches(ctx, {
            scheme = ngx.var.scheme,
            method = ngx.var.request_method,
            sec_fetch = has_sec_fetch,
            action = action,
        })
        ctx.unknown_browser_contradiction_version = ubc_version
        if ubc_would then
            ctx.unknown_browser_contradiction_would = true
            if ubc_mode == "enforce" then
                action = "challenge"
                ctx.action_reason = "unknown_browser_contradiction"
            end
        end
    end

    -- Dan bot hoc theo JA3 (shadow mac dinh). Chi nang allow/monitor; trust cap
    -- ngay duoi van co quyen ha xuong.
    if fleet_fingerprint.decide(ctx, action) and ctx.ffp_mode == "enforce" then
        action = "challenge"
        ctx.action_reason = "fleet_fingerprint"
    end

    -- Trust cap
    if trust_reason and action == "challenge" then
        local cap = cfg.trust.action_cap or "monitor"
        ngx.log(ngx.INFO,
            "[engine] trust cap reason=", trust_reason,
            " action=", action, "->", cap,
            " eff=", math.floor(ctx.effective_score),
            " ip=", ctx.ip or "?")
        action = cap
        ctx.monitor_flag = true
    end

    -- S2.5 attest cap (Q17=b): contact-attested or analyzer-attested bots
    -- never become user-visible challenge/block. Bot SDKs don't execute JS
    -- → challenge=fail=effective_block, so capping at monitor is the only
    -- way "cap" actually prevents blocking. Cap at monitor also stops the
    -- risk:<id> EMA loop (async/risk_update decays on monitor/allow).
    -- bot_score=0 from S2.5 already prevents ip_risk:<ip> from rising via
    -- the existing bot_score>0.3 guard in risk_update.
    if ctx.bot_identity_tier == "S2.5"
       and (action == "block" or action == "challenge") then
        ngx.log(ngx.INFO,
            "[engine] S2.5 cap action=", action, "->monitor",
            " attest=", ctx.action_reason or "?",
            " eff=", math.floor(ctx.effective_score),
            " ip=", ctx.ip or "?")
        action = "monitor"
        ctx.action_reason = "s25_cap_monitor"
        ctx.monitor_flag  = true
    end

    -- Resolver-infrastructure failure on a matching shared-cloud crawler ASN.
    -- AS15169/AS8075 is not sufficient to verify Google/Bing because both ASNs
    -- host general cloud workloads.  It is, however, enough corroboration to
    -- avoid a user-visible block caused solely while our DNS evidence is
    -- unavailable.  Semantic negatives (NXDOMAIN, bad suffix, forward
    -- mismatch) never set this flag and therefore receive no cap.
    if ctx.good_bot_shared_asn_degraded == true
       and (action == "block" or action == "challenge") then
        ngx.log(ngx.INFO,
            "[engine] shared-ASN DNS-degraded cap action=", action,
            "->monitor asn=AS",
            tostring(ctx.asn and ctx.asn.asn_number or "?"),
            " eff=", math.floor(ctx.effective_score or 0),
            " ip=", ctx.ip or "?")
        action = "monitor"
        ctx.action_reason = "good_bot_dns_degraded_cap"
        ctx.monitor_flag  = true
    end

    -- ── Trần cho IP do nhà vận hành CÔNG BỐ (tầng danh tính thứ ba) ──
    -- Hai tầng sẵn có đều dựa vào UA TỰ KHAI: S4 (registry + DNS hai chiều)
    -- và S2.5 (contact/analyzer attest). Thiếu tầng cho nhà vận hành khai
    -- danh tính bằng cách **công bố danh sách IP** thay vì nhét vào UA —
    -- `detection/CLAUDE.md` 2026-08-07 gọi đây là "lỗ hổng lớn nhất còn lại".
    --
    -- Ca đầu tiên: công cụ uptime đa điểm. Chúng bắn ~35 điểm kiểm tra ĐỒNG
    -- THỜI từ 35 subnet với cùng UA trình duyệt trần ⇒ về cấu trúc không phân
    -- biệt được với thăm dò có phối hợp ⇒ `distributed_swarm` (trọng số 120)
    -- chặn thẳng. Đo 2026-08-22 trên cloud28-246: domain nhận 13,5 req/phút mà
    -- mốc cứng là 35 /24 trong 60 GIÂY — lưu lượng tự nhiên không thể chạm,
    -- chỉ một chùm bắn đồng thời mới tạo ra được. Bộ dò KHÔNG sai.
    --
    -- TRẦN chứ không phải MIỄN TRỪ, và khác biệt đó là toàn bộ lý do tồn tại
    -- của khối này: `wl:<ip>` cho `ctx.whitelisted` → `init.lua:162` return
    -- ngay, bỏ qua l7 rate limit + toàn bộ detection + enforcement + thống kê,
    -- vĩnh viễn và vô hình. Ở đây mọi tầng vẫn chạy đủ, vẫn ghi log, `ban:<ip>`
    -- vẫn chặn được ở bước 6 nếu IP đó thực sự làm bậy — chỉ riêng bước cuối
    -- không được phép vượt `monitor`.
    --
    -- ĐẶT TRONG NHÁNH CHẶN LÀ CỐ Ý: Lua đánh giá `and` từ trái sang nên
    -- `safe_get` CHỈ chạy khi đã sắp block/challenge — đo được ~5% lưu lượng
    -- (11.307/240.396 ngày 2026-08-22). Đặt ở đầu hàm là bắt 100% request trả
    -- một lượt Redis cho thứ 95% trong số đó không bao giờ dùng tới.
    --
    -- Khoá `mon:<ip>` do `scripts/monitor_ip_sync.sh` ghi, TTL 48h, cron 12h.
    -- Hết TTL là hết miễn trừ ⇒ cron chết thì hệ tự về mặc định nghiêm ngặt.
    local monitor_owner = ctx.operator_network_name
    local monitor_mode  = ctx.operator_network_mode
    if (action == "block" or action == "challenge")
       and ctx.ip
       and not monitor_owner then
        monitor_mode, monitor_owner = operator_network.lookup(ctx.ip)
        if monitor_owner then
            ctx.operator_network_name = monitor_owner
            ctx.operator_network_mode = monitor_mode
        end
    end
    if (action == "block" or action == "challenge")
       and monitor_owner ~= nil
       and (ctx.operator_network_verified == true
            or monitor_mode == "ipcap"
            or monitor_mode == "legacy") then
        ngx.log(ngx.INFO,
            "[engine] monitor-IP cap action=", action, "->monitor",
            " eff=", math.floor(ctx.effective_score or 0),
            " ip=", ctx.ip,
            " operator=", ctx.operator_network_name,
            " mode=", tostring(monitor_mode))
        action = "monitor"
        ctx.action_reason = "monitor_ip_cap"
        ctx.monitor_flag  = true
    end

    -- Requests whose TCP peer is this server still pass WAF, L7 admission,
    -- concurrency/pressure controls and the direct-evidence verdicts above.
    -- Only a block/challenge produced by accumulated score is capped.  This
    -- prevents one tenant's cron/REST history from denying another tenant on
    -- the same shared-hosting node without opening a horizontal bypass.
    --
    -- Keep `is_self()` last in the condition: on the normal allow/monitor path
    -- this avoids even the cheap local-address lookup.
    if (action == "block" or action == "challenge")
       and not direct_request_verdict
       and state_scope.is_self(ctx) then
        ngx.log(ngx.INFO,
            "[engine] self-traffic score cap action=", action, "->monitor",
            " eff=", math.floor(ctx.effective_score or 0),
            " ip=", ctx.ip or "?",
            " host=", (ctx.req and ctx.req.host) or "?")
        action = "monitor"
        ctx.action_reason = "self_traffic_score_cap"
        ctx.monitor_flag = true
        ctx.self_traffic_score_cap = true
    end

    -- Authenticated-session cap (session_verified tier). A request whose
    -- session_richness proves an established server session (logged-in
    -- admin/editor) must not be hard-blocked/banned by identity-CORRELATION
    -- signals (graph_flag/cluster_score/mismatch/session_flag). Those signals
    -- presume an anonymous coordinated actor — authentication disproves that
    -- premise. A busy admin (admin-ajax heartbeat + many admin pages on ONE
    -- identity) structurally resembles a bot cluster and, amplified by
    -- auth_endpoint ×1.5, crosses BLOCK → writes ban:<id> → cascade banned_id.
    -- Worse, each block raises risk:<id> → next score higher → self-reinforcing
    -- loop (the risk= signal in top is that loop already turning). Cap at
    -- MONITOR — not challenge, because admin-ajax is XHR and can't render a PoW
    -- page (challenge would break the heartbeat). Monitor also breaks the loop:
    -- async/risk_update decays risk:<id> on monitor instead of raising it.
    -- ĐÍNH CHÍNH 2026-09-09 — dòng cũ ở đây viết "Credential-stuffing bots have
    -- richness=0 → never reach this tier". ĐO ĐƯỢC LÀ SAI, và sai theo hướng mở
    -- cửa. Trong 24h trên 5 máy, tầng này hạ verdict **1.265 lần**, trong đó
    -- **1.247 (98,6%) là UA bot** — riêng `ClaudeBot/1.0` 1.246 lần trên
    -- cloud28-246. Số lần nó bảo vệ một trình duyệt thật: **5**.
    --
    -- Nguyên nhân nằm ở `core/session_richness.lua`: nó KHÔNG kiểm tra cookie
    -- có hợp lệ không, chỉ đếm byte (bão hoà 500) + số cookie (bão hoà 4) +
    -- header `Authorization`/CSRF. **Bốn cookie rác tổng 500 byte = 0,8.** Và
    -- `richness:max:<identity>` lưu Redis 1 giờ rồi TỰ GIA HẠN mỗi lần dùng,
    -- nên đạt một lần là giữ mãi chừng nào còn gửi request. 34,5% lưu lượng
    -- đứng trên ngưỡng này tự khai không phải trình duyệt (và đó là SÀN — regex
    -- đo chỉ bắt UA tự khai, bot đội lốt trình duyệt không bị đếm).
    --
    -- CỔNG `not good_bot_claimed`: một client tới được đây mà vẫn còn cờ đó
    -- nghĩa là nó tự xưng bot và **đã trượt xác minh** — good bot xác minh được
    -- đã thoát ở nhánh `good_bot_verified` phía trên, chưa từng chấm điểm. Nên
    -- cờ này còn bật ở đây chỉ có hai nghĩa: claim chưa xác minh, hoặc giả mạo
    -- UA. Không nghĩa nào xứng đáng nhận miễn trừ "phiên đã đăng nhập".
    -- `ua_check.run()` chạy ở cả hai đường (`lite_verify` cho resource,
    -- `bot/init` cho phần còn lại) nên cờ luôn có giá trị tại điểm này; nếu vì
    -- lý do nào đó nó chưa được đặt thì `false` giữ nguyên hành vi cũ.
    --
    -- VÌ SAO KHÔNG ĐƠN GIẢN ĐĂNG KÝ ClaudeBot VÀO `goodbot.json` (đã hỏi và đã
    -- đo, 09-09): 145 IP nguồn, **không IP nào có PTR**. Cả bảy đường xác minh
    -- đều cần PTR hoặc một ASN riêng của nhà vận hành. ASN quan sát được là
    -- **16509 = Amazon AWS** (4.348 lượt) và 396982 = Google Cloud. Đưa 16509
    -- vào registry không phải là đăng ký một bot — đó là cho bất kỳ ai thuê một
    -- EC2 và ghi `ClaudeBot` vào UA được xác minh. Không có datum nào phân biệt
    -- được ClaudeBot thật với kẻ đội tên nó, nên nó phải được chấm điểm bình
    -- thường. Muốn cho qua thì đó là quyết định vận hành, có sẵn cần gạt:
    -- `goodbot:asn:<tên>` / `goodbot:ptr_only:<tên>` trong Redis.
    --
    -- CHƯA SỬA, nợ sâu hơn: `session_richness` là proxy tốt cho "client đã có
    -- state", đúng như tiêu đề module nó. Sai lầm là dùng một proxy về STATE
    -- làm tầng tin cậy về XÁC THỰC. Sửa tận gốc là đòi bằng chứng xác thực
    -- thật (header `Authorization`, hoặc cookie phiên đã đối chiếu), chứ không
    -- phải đắp thêm cổng. Cổng dưới đây bịt lỗ đo được, không chữa gốc.
    -- CỔNG THỨ HAI: phải CÓ User-Agent. Đo 2026-09-11, 5 máy, 743 lượt tầng
    -- này bắn — trong đó **317 lượt trên cloud171-96 có `ua=-`**, tức client
    -- KHÔNG gửi User-Agent. Không trình duyệt nào làm vậy, nên chúng không thể
    -- là "phiên đăng nhập của người thật" — thứ duy nhất tầng này tồn tại để
    -- bảo vệ. Chúng không tự xưng bot nên cổng `good_bot_claimed` không chạm
    -- tới: đúng phạm vi của cổng đó, và đây là phần còn lại.
    --
    -- VÌ SAO CHỈ KIỂM "CÓ UA" chứ không kiểm "UA trông như trình duyệt":
    -- `detection/bot/ua_check.lua:is_browser_pattern` đòi `Mozilla/` AND
    -- `AppleWebKit/` AND (`Chrome/` OR `Firefox/`). Firefox **không có**
    -- `AppleWebKit/` nên nhánh `Firefox/` không bao giờ chạy được, và Safari
    -- cũng trượt vì không có `Chrome/`. Dùng cờ đó làm cổng là tước miễn trừ
    -- của mọi admin Firefox/Safari — đúng cái FP tầng này sinh ra để chặn.
    -- (Khiếm khuyết đó ghi lại ở `detection/CLAUDE.md`, chưa sửa vì nó còn
    -- được `analyzer_attest` dùng và sửa là đổi hành vi đường khác.)
    --
    -- CÒN HỞ, đã đo, chưa bịt: 295 lượt trên cloud186-126 dùng MỘT UA duy nhất
    -- `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML,
    -- like Gecko)` — cụt ngay sau `like Gecko`, không có `Chrome/` lẫn
    -- `Safari/`. Chrome thật không bao giờ gửi chuỗi đó. Một tác nhân, một
    -- chuỗi: đó là việc của vận hành (chặn theo UA), không phải của một vị từ
    -- tổng quát — dựng vị từ "UA phải có tên sản phẩm trình duyệt" là quay lại
    -- đúng cái bảng-cứng đã cắn `pseudo_header.lua` ba lần.
    local has_ua = (ctx.ua ~= nil and ctx.ua ~= "")

    -- Doc `session_richness_own`, KHONG doc `session_richness`.
    --
    -- `session_richness` la MAX qua cua so TTL: `core/session_richness.lua`
    -- nang no len tu `richness:max:<id>` trong Redis. Nen mot client tung
    -- gui cookie beo MOT lan se duoc cap nay che cho moi request ve sau,
    -- KE CA request khong mang trang thai nao. Cua tin cay ma gac tren gia
    -- tri thua ke thi khong con la cua tin cay.
    --
    -- Khong tang FP: admin dang nhap that gui cookie o MOI request.
    --
    -- GIOI HAN CON LAI, ghi ro de khong ai tuong da xong: phep kiem nay
    -- van chi dem KHOI LUONG cookie, khong kiem cookie co that do site nay
    -- cap hay khong. Do 2026-09-12: mot trinh do `/cgi-bin/php5` van dat
    -- `richness >= 0.5`. `has_auth` trong cong thuc CHI co nghia "co header
    -- Authorization" — WordPress xac thuc bang COOKIE nen admin WordPress
    -- KHONG BAO GIO nhan 0,3 diem thuong do. Dong cua that su can hoc tap
    -- ten cookie ma tung host da `Set-Cookie`, la viec khac.
    -- `~= false` chu KHONG phai `== true`. Day la toan bo tinh an toan FP cua
    -- phep kiem nay: `nil` nghia la host chua hoc duoc ten cookie nao, va khi
    -- khong biet thi KHONG SIET. Cua chi bi dong khi co hieu biet DUONG TINH
    -- rang cookie cua request khong phai do host nay cap.
    --
    -- Nho vay ngay bat len khong mot host nao doi hanh vi, va tung host tu
    -- siet lai khi no hoc xong. Doi thanh `== true` la chuyen sang an toan
    -- theo huong DONG — moi host chua hoc kip se mat cap ngay lap tuc.
    if (ctx.session_richness_own or 0) >= AUTH_SESSION_RICHNESS
       and not ctx.good_bot_claimed
       and has_ua
       and ctx.session_cookie_known ~= false
       and (action == "block" or action == "challenge") then
        ngx.log(ngx.INFO,
            "[engine] auth_session cap action=", action, "->monitor",
            " richness=", string.format("%.2f", ctx.session_richness or 0),
            " eff=", math.floor(ctx.effective_score),
            " ip=", ctx.ip or "?")
        action            = "monitor"
        ctx.action_reason = "auth_session_cap"
        ctx.monitor_flag  = true
    end

    ctx.action = action
    decision.set(ctx, {
        kind = action == "block" and "security"
            or (action == "challenge" and "challenge" or "policy"),
        source = "scoring_engine",
        rule = ctx.action_reason or (action == "block" and "score_block"
            or (action == "challenge" and "score_challenge"
            or (action == "monitor" and "score_monitor" or "score_allow"))),
        mode = "enforce", scope = "identity",
        subject = ctx.identity or ctx.fp_light,
    })
    if action == "block" or action == "challenge" then
        ctx.decision_upstream_reached = false
    end

    if kill_reason then
        ngx.log(ngx.WARN,
            "[engine] kill-switch=", kill_reason,
            " raw=", math.floor(raw_score),
            " eff=", math.floor(ctx.effective_score),
            " action=", action,
            " ip=", ctx.ip or "?",
            " uri=", ngx.var.uri or "?")
    end

    if ngx.var.antibot_debug == "1" then
        ngx.header["X-Bot-Score"]    = tostring(math.floor(s))
        ngx.header["X-Bot-Raw"]      = tostring(math.floor(raw_score))
        ngx.header["X-Bot-Mult"]     = tostring(multiplier)
        ngx.header["X-Bot-Penalty"]  = tostring(fp_penalty)
        ngx.header["X-Bot-Action"]   = action
        ngx.header["X-Bot-Reason"]   = ctx.action_reason or ""
        ngx.header["X-Bot-Kill"]     = kill_reason or "none"
        ngx.header["X-Bot-FP"]       = ctx.fp_light or "nil"
        ngx.header["X-Bot-Class"]    = class
        ngx.header["X-Bot-FPDeg"]    = ctx.fp_degraded and "1" or "0"
        ngx.header["X-Bot-FPQual"]   = ctx.fp_quality and
                                        string.format("%.2f", ctx.fp_quality) or "nil"
        ngx.header["X-Bot-Trust"]    = trust_reason or "none"
        ngx.header["X-Bot-SessLen"]  = tostring(ctx.sess_len or 0)
        ngx.header["X-Bot-IpRisk"]     = string.format("%.2f", ip_risk)
        ngx.header["X-Bot-HeaderFlag"] = string.format("%.3f", ctx.header_flag or 0)
        ngx.header["X-Bot-UAFlag"]     = string.format("%.3f", ctx.ua_flag or 0)
        ngx.header["X-Bot-DevType"]    = tostring(ctx.device_type or "-")
        ngx.header["X-Bot-TLS13"]      = ctx.tls13_offered == true  and "1"
                                      or ctx.tls13_offered == false and "0" or "-"
        ngx.header["X-Bot-JA3Partial"] = ctx.ja3_partial == true  and "1"
                                      or ctx.ja3_partial == false and "0" or "-"
        if ctx.top_signals and ctx.top_signals[1] then
            ngx.header["X-Bot-TopSignal"] = string.format("%s=%d%%",
                ctx.top_signals[1].signal,
                ctx.top_signals[1].contribution_pct)
        end
    end

    return action
end

function _M.thresholds()
    return { monitor=T.MONITOR, challenge=T.CHALLENGE, block=T.BLOCK }
end

return _M
