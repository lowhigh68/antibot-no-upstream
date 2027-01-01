local _M = {}

local LOG_FILE = "/var/log/antibot/antibot.log"

-- Per-worker bounded batch. A synchronous append in log phase does not delay
-- the response already sent, but it still occupies an event-loop worker.
local LOG_FLUSH_DELAY = 0.05
local LOG_BATCH_LINES = 64
local LOG_BATCH_BYTES = 256 * 1024
local log_queue = {}
local log_queue_bytes = 0
local log_flush_scheduled = false

local function log_token(value, maximum)
    local s = tostring(value == nil and "-" or value):sub(1, maximum or 160)
    return (s:gsub("[%s=\"]", "_"))
end

local DEVICE_GROUP = {
    mobile_chrome_android = "mobile",
    mobile_safari_ios     = "mobile",
    mobile_safari_ios_old = "mobile",
    custom_tab            = "mobile",
    inapp                 = "mobile",
    tablet_ipad           = "tablet",
    tablet_android        = "tablet",
    desktop_chrome        = "desktop",
    desktop_safari        = "desktop",
    desktop_firefox       = "desktop",
    desktop_other         = "desktop",
    crawler               = "crawler",
    http_client           = "tool",
    -- Ba nhóm dưới KHÔNG do device_classifier sinh ra. Xem `_M.run` để biết vì
    -- sao phải tách: gộp chúng vào "unknown" là trộn bốn dân số khác hẳn nhau
    -- vào một dòng rồi bắt người đọc tự hiểu.
    verified_fastpath     = "verified",
    gate_exit             = "gate",
    -- `no_ua` — request KHÔNG gửi header User-Agent. Đo 2026-08-20 trên
    -- cloud28-246: **14.095/14.768 = 95,4%** ô `unknown` là nhóm này, và 92%
    -- trong đó bị chặn. Nó không phải "chưa nhận dạng được" — nó là một tín
    -- hiệu bot đứng riêng (`ua_anomaly.run` đặt thẳng `ua_flag = 0.5` cho UA
    -- rỗng). Trộn chung khiến 673 UA thật-mà-không-khớp-rule bị chôn dưới nó.
    no_ua                 = "no_ua",
}


-- ── Cột transport: `ja3` / `ja3p` / `ja3c` / `j3m` / `tls13` / `h2` ──────
-- CÙNG MỘT HỌ LỖI với khối ngay trên, nhưng ở chiều ngược lại và đã đọc sai
-- nhiều lần, nên ghi tách ra.
--
-- `transport_layer` là bước **CUỐI** của `STEPS_COMMON`. Nên với mọi request
-- thoát sớm — `banned_ip` (bước 6), `banned_id`, `fleet_dyn_block_*` (bước 4),
-- `ip_whitelist`, fast-path cookie — các cột này ghi `-` hoặc `nil` **vì tầng
-- chưa chạy**, KHÔNG phải vì "đã đo và kết quả rỗng".
--
-- `-` Ở ĐÂY NGHĨA LÀ "CHƯA ĐO", KHÔNG PHẢI "ĐO RỒI, ÂM". Đọc lẫn hai thứ này
-- làm mọi phép đo sau đó vô nghĩa, và đã xảy ra bốn lần trong phiên 19-09-2026:
--   `ja3=-` trên 848/848 dòng `banned_id` ⇒ tôi đề xuất dùng `ja3` để tách
--     client sau proxy — trên đúng tập dữ liệu mà `ja3` KHÔNG THỂ tồn tại.
--   `h2=nil tls13=nil` trên 100% dòng throttled ⇒ tôi đọc thành "client không
--     dùng HTTP/2", trong khi đó chỉ là hệ quả vị trí guard.
--   `xf_over=false` trên 100% dòng bị chặn (gán ở nhánh fall-through — đã vá
--     ở `e40e1d5`).
--   `rown=-` / `id=-` / `ua=-` ⇒ request thoát trước khi trường được dựng,
--     KHÔNG phải một identity mang nhiều UA.
--
-- QUY TẮC ĐO: muốn kết luận gì về transport thì phải lọc trên tập request SỐNG
-- tới bước 13. Với tập `banned_*` thì các cột này vô giá trị — dùng cột khác.
-- Xem `transport/CLAUDE.md` 2026-08 và `memory/feedback_flag_read_before_write.md`.
-- ── Nhãn ý định theo `action_reason` ─────────────────────────────────────
-- VÌ SAO PHẢI CÓ BẢNG NÀY, chứ không chỉ dựa vào bốn trường bằng chứng:
-- `bot_score` / `ua_flag` / `ip_rep` / `ip_risk` đều CHỈ được điền ở tầng
-- detection + intelligence — chạy SAU khi dispatch theo class. Mà mọi lệnh
-- chặn "khoá ở cửa" đều thoát TRƯỚC đó:
--     banned_ip          l7/ban/ip_ban_check          STEPS_COMMON bước 6
--     banned_id          l7/ban/ban_store             trước detection
--     fleet_dyn_block_*  detection/fleet/check_block  STEPS_COMMON bước 4
--     xmlrpc_ua_reject / wp_login_notc_repeat / expensive_filter_ban  thoát sớm
-- Với chúng cả bốn trường VĨNH VIỄN = 0 (mặc định từ core/ctx/init.lua), nên
-- điều kiện "block + có bằng chứng" bên dưới KHÔNG BAO GIỜ đúng ⇒ chúng rơi
-- hết xuống nhánh cuối `watch`.
--
-- Đo 2026-08-10 trên cloud28-246: trong 59.708 lượt block, **58.765 = 98,4%**
-- đi đường khoá-ở-cửa; chỉ 921 lượt (1,5%) qua đường chấm điểm — đường DUY
-- NHẤT sinh ra bằng chứng. Hệ quả là hai ô bị đảo vai:
--   `watch` chứa phần lớn kẻ ĐÃ bị kết án  ⇒ block% > 65%
--   `bot`   chứa phần lớn kẻ MỚI bị nghi (crawler trượt verify, bot_score cao
--           nhưng tổng điểm chưa tới ngưỡng ⇒ vẫn allow) ⇒ block% chỉ 14%
--
-- `action_reason` BẮT BUỘC được đặt trước mọi `ngx.exit` (quy tắc của repo),
-- nên ở tầng log nó là bằng chứng đáng tin nhất còn dùng được.
--
-- Nguyên tắc chọn: CHỈ nhận những lý do là KẾT ÁN dựa trên bằng chứng đã thu,
-- không nhận biện pháp phòng ngừa.
local REASON_BOT = {
    banned_ip            = true,  -- lệnh cấm tồn tại VÌ bằng chứng ở lượt trước
    banned_id            = true,
    global_identity_ban  = true,
    xmlrpc_ua_reject     = true,  -- chữ ký UA, không phải suy đoán
    wp_login_notc_repeat = true,  -- POST login lặp không cookie = dò mật khẩu
    expensive_filter_ban = true,  -- ≥20 tổ hợp filter/IP: crawler bất khả chối
}
-- CỐ Ý KHÔNG có mặt ở bảng trên:
--   `banned_id_shared_challenge` — chính nhánh đó tồn tại vì `ctx.identity` gộp
--       cả văn phòng về một hash, tức người bị khớp có thể VÔ TỘI. Gán `bot`
--       sẽ sai đúng ca mà nhánh này sinh ra để bảo vệ.
--   `ip_farm_suspect` / `expensive_filter` — phòng ngừa (challenge / 429 theo
--       tài nguyên), có thể trúng người thật. Để `watch` là đúng nghĩa.

-- Crawler tự khai VÀ chứng minh được danh tính. "goodbot" ở đây nghĩa là
-- **đã định danh được**, không phải "có ích" — Ahrefs/SemRush/DataForSEO vẫn
-- vào ô này. Trước đây chúng rơi vào `human`: S2.5 cố ý đặt `bot_score = 0`
-- nên hàm này không còn tín hiệu nào, mà chúng thì `action=allow`.
local REASON_GOODBOT = {
    good_bot_verified      = true,
    good_bot_asn_verified  = true,
    good_bot_asn_lite      = true,
    contact_ptr_match      = true,
    contact_org_match      = true,
    analyzer_attested      = true,
    s25_cap_monitor        = true,
    -- Nhà vận hành khai danh tính bằng danh sách IP công bố thay vì bằng UA
    -- (`engine.lua`, khoá `mon:<ip>`). Cùng nghĩa "đã định danh được" như các
    -- mục trên, chỉ khác đường chứng minh.
    monitor_ip_cap         = true,
}

local function classify_intent(ctx)
    local reason = ctx.action_reason or ""

    -- Good bot: đã DNS verify
    if ctx.good_bot_verified == true then
        return "goodbot"
    end
    if REASON_GOODBOT[reason] then return "goodbot" end
    -- Nguồn thứ hai cho cùng kết luận: reason có thể bị action khác ghi đè
    -- (vd bot S2.5 sau đó chạm trần tốc độ), cờ tier thì không.
    if ctx.bot_identity_tier == "S2.5" then return "goodbot" end
    -- `good_bot_rate_<lớp>` (engine.lua:180) — bot ĐÃ xác minh bị chặn tốc độ.
    -- Khớp tiền tố vì tên lớp polite/moderate/aggressive/default nằm ở đuôi.
    if reason:sub(1, 14) == "good_bot_rate_" then return "goodbot" end

    if REASON_BOT[reason] then return "bot" end
    -- `fleet_dyn_block_24:<cidr>` / `_16:<cidr>` — CIDR ở đuôi nên khớp tiền tố.
    if reason:sub(1, 16) == "fleet_dyn_block_" then return "bot" end

    local action    = ctx.action    or "allow"
    local bot_score = ctx.bot_score or 0.0
    local ua_flag   = ctx.ua_flag   or 0.0
    local ip_rep    = ctx.ip_rep    or 0.0
    local ip_risk   = ctx.ip_risk   or 0.0

    -- Bot: action đã kết luận là xấu + có bot evidence
    -- action là output của toàn bộ scoring pipeline — đây là signal đáng tin nhất
    if (action == "block" or action == "challenge") then
        if bot_score >= 0.3
        or ua_flag >= 0.5
        or ip_rep > 0
        or ip_risk >= 0.4 then
            return "bot"
        end
    end

    -- Bot: score rõ ràng ngay cả khi action=monitor
    if bot_score >= 0.6 or ua_flag >= 0.7 or ip_risk >= 0.7 then
        return "bot"
    end

    -- UA TỰ KHAI là máy thì không thể là "human". `device_classifier` đặt
    -- `crawler` khi UA có token bot/spider/crawler hoặc URL liên hệ `(+http`,
    -- và `http_client` khi UA thiếu cả `Mozilla/` lẫn engine token (curl,
    -- python-requests, Go-http, okhttp…). Cả hai là khai báo cấu trúc, không
    -- phải suy đoán.
    --
    -- Trước bản vá này chúng rơi xuống nhánh `allow` bên dưới — nhánh đó chỉ
    -- kiểm "không tìm thấy bằng chứng xấu", mà KHÔNG-CÓ-BẰNG-CHỨNG thì không
    -- phải BẰNG-CHỨNG-LÀ-NGƯỜI. Kết quả: dòng Crawler và Tool ở tab Devices
    -- hiện phần lớn là "Human" — đúng phép tính, sai kết luận.
    --
    -- Trả `watch` chứ không phải `bot`: một crawler tự khai mà không nằm
    -- trong registry và không attest được (không PTR, không contact URL) thì
    -- mới chỉ là CHƯA ĐỊNH DANH ĐƯỢC, chưa có gì nói nó có hại. Mọi crawler
    -- đã định danh đều đã thoát ở nhóm goodbot phía trên; mọi crawler có bằng
    -- chứng xấu đã thoát ở nhánh điểm số phía trên.
    local dt = ctx.device_type
    if dt == "crawler" or dt == "http_client" then
        return "watch"
    end

    -- Human: verified PoW
    if ctx.verified == true then
        return "human"
    end

    -- Human: action=allow → hệ thống không tìm thấy gì đáng ngờ
    -- Benefit of the doubt: nếu không có bot evidence thì là người thật
    if action == "allow" then
        if bot_score < 0.2 and ua_flag < 0.3 and ip_risk < 0.3 then
            return "human"
        end
    end

    -- Watch: CHƯA KẾT LUẬN ĐƯỢC — monitor, hoặc allow kèm tín hiệu nhẹ, hoặc
    -- các biện pháp phòng ngừa (ip_farm_suspect, expensive_filter,
    -- banned_id_shared_challenge) vốn có thể trúng người thật.
    --
    -- Sau bản vá này `watch` KHÔNG còn là sọt đựng mọi thứ: 98,4% lệnh chặn
    -- từng rơi vào đây giờ đã về đúng ô `bot`.
    --
    -- Còn một chỗ chưa chỉnh, ghi lại để khỏi quên: request trên IP đã
    -- whitelist (`ip_whitelist`, 11.771 lượt/9h trên 246) có mọi trường bằng
    -- chứng = 0 nên vào ô `human`, kể cả khi đó là máy (vd cron WordPress tự
    -- gọi mình). Whitelist là quyết định KHÔNG phán xét của người vận hành,
    -- nên để nguyên; chỉ cần biết ô `human` có lẫn phần này.
    return "watch"
end

local function write_stats(premature, host, class, action, date, device_type, intent, ua, beacon_got)
    if premature then return end
    local ok, pool = pcall(require, "antibot.core.redis_pool")
    if not ok then return end
    local red, err = pool.get()
    if not red then return end

    local ttl_7d = 86400 * 7
    local dg = DEVICE_GROUP[device_type or ""] or "unknown"

    red:init_pipeline()

    red:incr("stat:" .. host .. ":req:" .. date)
    red:expire("stat:" .. host .. ":req:" .. date, ttl_7d)

    -- Chỉ mục domain của ngày. Có nó thì dashboard đọc bảng Domain bằng MGET
    -- ĐÚNG các khoá cần, thay vì SCAN `stat:*:<ngày>` rồi bị cắt ở `limit`.
    -- SCAN cắt theo thứ tự bucket nên phần mất là tuỳ ý: một domain còn `req`
    -- mà mất `allow` ⇒ dashboard hiện Total=21.297 / Clean=0. Mỗi domain sinh
    -- ~50-60 khoá stat mỗi ngày (req + action + class_action + dev_* +
    -- intent_* + ibd_*), nên vài chục domain là đã vượt trần.
    -- SADD idempotent, tập chỉ vài chục phần tử — rẻ hơn hẳn cái nó thay thế.
    red:sadd("stat:hosts:" .. date, host)
    red:expire("stat:hosts:" .. date, ttl_7d)

    red:incr("stat:" .. host .. ":" .. action .. ":" .. date)
    red:expire("stat:" .. host .. ":" .. action .. ":" .. date, ttl_7d)

    red:incr("stat:" .. host .. ":" .. class .. "_" .. action .. ":" .. date)
    red:expire("stat:" .. host .. ":" .. class .. "_" .. action .. ":" .. date, ttl_7d)

    -- Device group stats
    red:incr("stat:" .. host .. ":dev_" .. dg .. ":" .. date)
    red:expire("stat:" .. host .. ":dev_" .. dg .. ":" .. date, ttl_7d)

    -- Đếm MỌI action khác `allow`, không chỉ block/challenge. Trước đây chỉ có
    -- hai cái đó nên dashboard buộc phải suy ra phần còn lại bằng phép trừ
    -- `total - block - challenge` rồi gọi nó là "Cho qua" — mà hiệu đó gộp cả
    -- `monitor` lẫn `throttled` (429). Nói cách khác cột ấy KHÔNG phải traffic
    -- sạch, và không thể đổi tên thành "Clean" chừng nào chưa tách hai action
    -- này ra. Điều kiện `~= "allow"` để action mới trong tương lai tự có ô.
    if action ~= "allow" then
        red:incr("stat:" .. host .. ":dev_" .. dg .. "_" .. action .. ":" .. date)
        red:expire("stat:" .. host .. ":dev_" .. dg .. "_" .. action .. ":" .. date, ttl_7d)
    end

    -- Intent stats: human vs goodbot vs bot vs watch
    local ig = intent or "watch"
    red:incr("stat:" .. host .. ":intent_" .. ig .. ":" .. date)
    red:expire("stat:" .. host .. ":intent_" .. ig .. ":" .. date, ttl_7d)

    if action ~= "allow" then   -- cùng lý do như dev_ ở trên
        red:incr("stat:" .. host .. ":intent_" .. ig .. "_" .. action .. ":" .. date)
        red:expire("stat:" .. host .. ":intent_" .. ig .. "_" .. action .. ":" .. date, ttl_7d)
    end

    -- Intent per device group: biết desktop có bao nhiêu bot vs người thật
    local ibd_key = "stat:" .. host .. ":ibd_" .. dg .. "_" .. ig .. ":" .. date
    red:incr(ibd_key)
    red:expire(ibd_key, ttl_7d)

    -- Beacon coverage telemetry (Step 0 — baseline cho canvas/webgl signal upgrade).
    -- Nil = không phải HTML-eligible request → không count.
    -- false = HTML-eligible nhưng beacon chưa về (first visit / inject blocked / JS off).
    -- true  = HTML-eligible và có beacon data sẵn trong Redis (canvas/webgl analyzable).
    -- Coverage = beacon_got / beacon_elig; thấp → cần fix inject trước khi tăng weight.
    if beacon_got ~= nil then
        local elig_key = "stat:" .. host .. ":beacon_elig:" .. date
        red:incr(elig_key)
        red:expire(elig_key, ttl_7d)
        if beacon_got then
            local got_key = "stat:" .. host .. ":beacon_got:" .. date
            red:incr(got_key)
            red:expire(got_key, ttl_7d)
        end
    end

    -- Sample UA cho unknown device: lưu tối đa 20 UA gần nhất để admin debug.
    -- `ua` TRƯỚC ĐÂY KHÔNG PHẢI THAM SỐ của hàm này — nó là biến toàn cục chưa
    -- khai báo ⇒ luôn nil ⇒ điều kiện luôn sai ⇒ bảng "Unknown Client — UA
    -- Samples" chưa từng có một dòng nào. Nay truyền `ctx.ua` xuống đây.
    if device_type == "unknown" and ua and ua ~= "" then
        local sample_key = "stat:ua_unknown_sample"
        red:lpush(sample_key, ua:sub(1, 180))
        red:ltrim(sample_key, 0, 19)
        red:expire(sample_key, 86400)
    end

    red:commit_pipeline()
    pool.put(red)
end

-- Write a complete batch with one open/write/close sequence.
local function write_log_batch(batch)
    if not batch or #batch == 0 then return true end
    local fh, err = io.open(LOG_FILE, "a")
    if not fh then
        -- ngx.ERR, KHÔNG phải WARN. Chú thích cũ ở đây hứa "fallback sang nginx
        -- error log" nhưng lời hứa đó chưa bao giờ thành hiện thực:
        -- `da_to_openresty.sh:313` sinh `error_log <path>;` KHÔNG kèm mức, nên
        -- nginx lấy mặc định `error` và mọi WARN trong server block per-domain
        -- bị lọc sạch. Nghĩa là hỏng đúng thứ đáng báo nhất — mất toàn bộ
        -- antibot.log vì sai quyền hay thiếu thư mục — lại là thứ im lặng nhất.
        ngx.log(ngx.ERR, "[antibot] cannot open log file: ", tostring(err),
                " — MAT TOAN BO antibot.log. Kiem /var/log/antibot va quyen user `nginx`.")
        return false
    end
    fh:write(table.concat(batch, "\n"), "\n")
    fh:close()
    return true
end

local function take_log_batch()
    if #log_queue == 0 then return nil end
    local batch = log_queue
    log_queue = {}
    log_queue_bytes = 0
    return batch
end

local function flush_log_queue(_premature)
    -- Clear election before I/O. A line arriving after the table swap can
    -- schedule the next flush and cannot get stranded behind the old flag.
    log_flush_scheduled = false
    local batch = take_log_batch()
    if batch then write_log_batch(batch) end
end

local function schedule_log_flush()
    if log_flush_scheduled then return true end
    log_flush_scheduled = true
    local ok, err = ngx.timer.at(LOG_FLUSH_DELAY, flush_log_queue)
    if ok then return true end

    -- Timer exhaustion degrades to the previous synchronous append. Losing
    -- the primary forensic log silently is worse than a rare blocking write.
    log_flush_scheduled = false
    ngx.log(ngx.ERR, "[antibot] log flush timer failed: ", tostring(err))
    local batch = take_log_batch()
    if batch then write_log_batch(batch) end
    return false
end

local function write_log_line(line)
    log_queue[#log_queue + 1] = line
    log_queue_bytes = log_queue_bytes + #line + 1

    if #log_queue >= LOG_BATCH_LINES or log_queue_bytes >= LOG_BATCH_BYTES then
        -- Bound memory if timers are starved. This path is synchronous, but
        -- writes one whole batch rather than one open/close per request.
        local batch = take_log_batch()
        if batch then write_log_batch(batch) end
        return
    end

    schedule_log_flush()
end

function _M.run(ctx)
    if not ctx then return end

    local top_str = ""
    if ctx.top_signals then
        local parts = {}
        for _, s in ipairs(ctx.top_signals) do
            parts[#parts+1] = string.format("%s=%d%%",
                s.signal or "?", s.contribution_pct or 0)
        end
        top_str = table.concat(parts, ",")
    end

    local host  = (ctx.req and ctx.req.host) or ngx.var.host or "unknown"
    local class = ctx.req_class or "unknown"

    -- UA truncate để grep debug (googlebot, bingbot, facebook, ...).
    -- Nếu UA chứa space/= sẽ vỡ format parser → thay bằng _.
    -- `or "-"` CHỈ bắt `nil`, mà `ctx.ua` khi thiếu header là chuỗi RỖNG (xem
    -- core/ctx/init.lua). Hệ quả: trường ghi ra là ` ua= ` trống — và mọi lệnh
    -- `grep -oP ' ua=\K\S+'` lặng lẽ bỏ qua nó vì `\S+` không khớp được dấu
    -- cách. Đúng cái bẫy đó đã làm phép kiểm "UA rỗng" ngày 2026-08-20 trượt
    -- 100%: nó tìm `-` trong khi thực tế là `""`. Chuẩn hoá cả hai về `-`.
    local ua_raw = ctx.ua
    if ua_raw == nil or ua_raw == "" then ua_raw = "-" end
    -- 180, KHÔNG phải 120. Token định danh họ client nằm ở CUỐI chuỗi UA, nên
    -- cắt ở 120 là cắt đúng thứ cần đọc:
    --   Safari iOS  : `Safari/604.1` bắt đầu ở byte 123 (UA dài 135)
    --   bot RFC     : `(+http://…/bot.html)` luôn ở cuối
    --   Applebot    : `(Applebot/0.1; +http://…)` ở byte ~120 trở đi
    -- Ba lần đọc sai trong phiên 09→10-09 đều do đúng chỗ này:
    --   1. nhãn `khong-ro` khi quy trách nhiệm churn `fp_light` — hai UA khác
    --      nhau sau ký tự 120 cho ra cùng một cột `ua=`, khác `fp_light`;
    --   2. Applebot (28.002 request, 5 máy) bị đọc thành "UA giả Safari" và
    --      gọi nhầm là botnet suốt hai ngày — đoạn `(Applebot/…)` bị cắt;
    --   3. đo `h2_order == nil` ra 19% vì `Safari/` của iPhone bị cắt, trong
    --      khi production đọc `ctx.ua` ĐẦY ĐỦ nên vẫn nhận đúng.
    -- 180 phủ hết UA trình duyệt thật (WebView Android kèm mã máy ~160).
    -- Giá: ~20–30 byte/dòng, ~3 MB/ngày/máy — bằng 1/3 khối telemetry churn đã
    -- gỡ ở 49951d5, và đổi lấy việc cột này thôi nói dối.
    local ua_log = ua_raw:sub(1, 180):gsub("[%s\"]", "_")

    -- ── Nhóm thiết bị + hai header khảo sát ──────────────────────────────
    -- `device_classifier` là bước 10 của STEPS_COMMON (init.lua:64), nên KHÔNG
    -- phải request nào cũng đi qua nó: cookie fast-path (init.lua:153) return
    -- TRƯỚC cả STEPS_COMMON, còn fleet_check_block (bước 5) và ip_ban_check
    -- (bước 8) ngx.exit sớm hơn. Cả hai để `ctx.device_type = nil`. Gộp chúng
    -- vào "unknown" là trộn ba dân số khác hẳn nhau — người thật đã giải PoW,
    -- lệnh chặn ở cửa, và UA lạ thật sự — nên tách bằng hai nhãn riêng.
    -- Suy ra MỘT LẦN ở đây rồi dùng lại cho cả dòng log lẫn phần thống kê.
    local dev_log = ctx.device_type
    if dev_log == nil or dev_log == "" then
        dev_log = ctx.verified and "verified_fastpath" or "gate_exit"
    elseif dev_log == "unknown" and (ctx.ua == nil or ctx.ua == "") then
        -- `device_classifier.classify` trả "unknown" ngay ở nhánh ĐẦU TIÊN khi
        -- không có UA — cùng một nhãn với "UA có dáng browser mà không khớp
        -- rule nào", dù hai thứ chẳng liên quan gì nhau. Tách ở đây chứ không
        -- trong classify: `device_type` là đầu vào của `header_anomaly`, đổi
        -- giá trị ở đó là đổi hành vi chấm điểm. Ở đây thì thuần nhãn.
        dev_log = "no_ua"
    end

    -- `sf` / `chm` — BƯỚC 1 của khảo sát WebView (2026-08-17), CHỈ ĐO, không
    -- đụng chấm điểm.
    --
    -- Đo được trên 34.141 UA phân biệt: nhóm `custom_tab` chiếm 8,3% lưu lượng,
    -- và 27.661/27.669 = **99,97%** trong đó là WebView Chromium hiện đại
    -- (`wv` + `Chrome/`). Nhưng `device_classifier` cấp cho CẢ nhóm
    -- `sec_fetch_expected = false` + `ch_ua_mobile_expected = false` — sự miễn
    -- trừ vốn viết cho trình duyệt AOSP đời cũ, mà nhánh đó đo được đúng
    -- **8 request** (Android 2.2 / 2.3.7 / 4.4.2).
    --
    -- "WebView Chromium thì phải gửi Sec-Fetch" là suy luận TỪ KIẾN TRÚC, chưa
    -- phải đo đạc. Rủi ro không đối xứng: bật kỳ vọng nhầm thì 8,3% lưu lượng
    -- người thật ăn thêm 0,30 điểm mỗi request (header_anomaly:49). Nên đo
    -- trước. `chm` rủi ro hơn `sf`: Sec-Fetch-* nằm ở network stack của
    -- Chromium, còn UA client hints thì WebView từng không gửi nhiều phiên bản.
    --
    -- Đọc thẳng `ngx.var`: log phase luôn có, không phụ thuộc `ctx.req` (request
    -- thoát ở cookie fast-path không có `ctx.req` đầy đủ). Cùng ba header mà
    -- `header_anomaly:120-124` dùng, để hai bên không lệch định nghĩa.
    local sf_log = (((ngx.var.http_sec_fetch_mode or "") ~= "")
                 or ((ngx.var.http_sec_fetch_site or "") ~= "")
                 or ((ngx.var.http_sec_fetch_dest or "") ~= "")) and 1 or 0
    local chm_log = ((ngx.var.http_sec_ch_ua_mobile or "") ~= "") and 1 or 0

    -- ── BƯỚC 1 khảo sát WAF (2026-08-31) — CHỈ ĐO, KHÔNG chạm chấm điểm ──
    -- Ba trường này định cỡ trục kiểm tra nội dung request (SQLi/XSS/webshell)
    -- trước khi viết một dòng luật nào. Không có chúng thì mọi ước lượng chi
    -- phí đều là phỏng đoán:
    --   m=  method — bao nhiêu % lưu lượng CÓ body để phải đọc. Quyết định chi
    --       phí độ trễ thật của tầng đọc body.
    --   ct= họ Content-Type — `multi` là con số quan trọng nhất: nó quyết định
    --       việc kiểm tra upload có phải xử lý ngay từ đầu hay không.
    --   cl= Content-Length thô (chưa chia nhóm — chia lúc phân tích linh hoạt
    --       hơn). Cần vì khi body vượt `client_body_buffer_size`, nginx đẩy nó
    --       ra ĐĨA và `ngx.req.get_body_data()` trả nil. Với upload thì file
    --       lớn đúng là ca cần nhìn nhất, nên phân bố này quyết định có phải
    --       làm `get_body_file()` ngay vòng đầu không.
    --
    -- `cl=0` KHÔNG đồng nghĩa "không có body": chunked transfer-encoding không
    -- gửi Content-Length. Đọc `cl=0` cùng với `m=` chứ đừng đọc một mình.
    --
    -- Cùng khuôn với đợt khảo sát WebView (commit dd4540b): thêm trường, deploy,
    -- chờ đủ dữ liệu, đo, RỒI mới quyết. Gỡ được sau khi đã chốt thiết kế.
    local m_log = ngx.var.request_method or "-"
    local ct_raw = (ngx.var.http_content_type or ""):lower()
    local ct_log
    if ct_raw == "" then
        ct_log = "-"
    elseif ct_raw:find("multipart/form-data", 1, true) then
        ct_log = "multi"
    elseif ct_raw:find("x-www-form-urlencoded", 1, true) then
        ct_log = "form"
    elseif ct_raw:find("json", 1, true) then
        ct_log = "json"
    elseif ct_raw:find("xml", 1, true) then
        ct_log = "xml"
    else
        ct_log = "other"
    end
    local cl_log = tonumber(ngx.var.http_content_length) or 0

    -- ── BƯỚC 2 khảo sát WAF (2026-09-01) — sửa ĐƠN VỊ ĐO ──────────────
    -- Bước 1 (`m=`) đo sai đơn vị. CRS chạy luật theo MỤC TIÊU chứ không theo
    -- method: một GET mang 2 KB query tốn đúng lượng regex như một POST mang
    -- 2 KB body, còn POST rỗng (82,6% số POST đo được) thì gần như không tốn
    -- gì. `m=` chỉ định cỡ được riêng F1 (ra 6,6%), không định cỡ được WAF.
    --
    -- Bề mặt kiểm tra có HAI chiều, và chiều thứ hai mới là chiều nhân:
    --   rl = tổng byte phải quét (dòng request + header + body).
    --        `rl - cl` = phần header/request-line, tức phần mà 93,4% lưu lượng
    --        KHÔNG có body vẫn phải quét.
    --   na = số tham số query. CRS chạy `SecRule ARGS "@rx …"` trên TỪNG arg
    --        một, không phải trên chuỗi gộp — nên 40 mục tiêu × 200 luật là
    --        8.000 lượt khớp/request. Số tham số nhân chi phí mạnh hơn số byte.
    --
    -- Vì sao ĐẾM `&` thay vì gọi `ngx.req.get_uri_args()`:
    --   1. `get_uri_args()` mặc định CẮT Ở 100 phần tử và không báo gì — đúng
    --      hình dạng lỗi của `scan_keys` vừa sửa hôm qua. Ở đây ta cần con số
    --      thật, kể cả khi kẻ tấn công gửi 500 tham số.
    --   2. Nó cấp phát một bảng Lua mỗi request; đếm `&` chỉ quét chuỗi.
    --   3. Log phase phải rẻ.
    -- Đếm `&` hơi dư với `a&&b`, chấp nhận được: đoạn rỗng vẫn là một mục tiêu.
    --
    -- KHÔNG đếm tham số body: `ngx.req.get_post_args()` đòi body đã được đọc,
    -- mà `req_classifier` chỉ đọc body ở nhánh chậm có điều kiện — nên ở log
    -- phase phần lớn request chưa có. Kích cỡ body đã có `cl=` và `ct=`.
    local rl_log = tonumber(ngx.var.request_length) or 0
    local qs_log = ngx.var.args or ""
    local na_log = 0
    if qs_log ~= "" then
        local _, amp = qs_log:gsub("&", "")
        na_log = amp + 1
    end

    -- Throttle decision details — chỉ append cho action=throttled để tránh
    -- bloat log line cho các request bình thường. trigger ∈ {hard_qs_len,
    -- hard_param_count, soft_score}; exp_score là weighted sum 0..1.45.
    local throttle_str = ""
    if ctx.action == "throttled" then
        throttle_str = string.format(
            " trigger=%s exp_score=%.2f",
            tostring(ctx.expensive_trigger or "-"),
            ctx.expensive_score or 0)
    end

    -- Good-bot rate fields — ALWAYS append for good_bot_verified requests
    -- (not just on throttle) so operator có thể audit "đến lúc nào bot bị
    -- siết". `bot=` = good_bot_name từ verification, `base_class` = static
    -- assignment trong cfg.rate.good_bot_rate.map, `eff_class` = effective
    -- class sau adaptive promotion, `agg` = aggression score (sliding 10
    -- min), `rpm` = count/limit cho phút hiện tại.
    --
    -- Khi base_class != eff_class -> grep nhanh case bot bị auto-promote:
    --   grep -E 'base_class=moderate eff_class=aggressive' antibot.log
    --
    -- Khi action=throttled với reason=good_bot_rate_<class> -> rate ceiling hit.
    local gbrate_str = ""
    if ctx.good_bot_class then
        gbrate_str = string.format(
            " bot=%s base_class=%s eff_class=%s agg=%d rpm=%d/%d",
            tostring(ctx.good_bot_name or "-"),
            tostring(ctx.good_bot_class_base or "-"),
            tostring(ctx.good_bot_class or "-"),
            ctx.good_bot_aggression or 0,
            ctx.good_bot_rate_count or 0,
            ctx.good_bot_rate_limit or 0)
    end

    -- Weak good-bot claim governor.  This is host-scoped and shadow by
    -- default; logging it separately keeps the existing global good-bot rate
    -- telemetry unchanged.  `gbcwould=true` means only "a short 429 would have
    -- fired" -- it is never a ban and is not a verdict by itself.
    local gbclaim_str = ""
    if ctx.good_bot_claim_rate_observed then
        gbclaim_str = string.format(
            " gbc=1 gbcmode=%s gbchost=%s gbcbot=%s gbcn=%s gbclim=%s" ..
            " gbcwould=%s gbcdeg=%s",
            tostring(ctx.good_bot_claim_rate_mode or "-"),
            tostring(ctx.good_bot_claim_rate_host or "-"),
            tostring(ctx.good_bot_name or "-"),
            tostring(ctx.good_bot_claim_rate_count or "-"),
            tostring(ctx.good_bot_claim_rate_limit or "-"),
            tostring(ctx.good_bot_claim_rate_would or false),
            tostring(ctx.good_bot_claim_rate_degraded or false))
    end

    -- Good-bot verification provenance.  Emit only after a request entered
    -- the verification lane, so ordinary traffic does not grow.  In
    -- particular, `gbv=dns_timeout|dns_degraded` lets production distinguish
    -- a neutral resolver failure from an authoritative mismatch; both used to
    -- collapse into the same cached FAIL state on the following request.
    -- `verified_human_bot_held_cookie` PHAI nam trong cong in nay. Mot UA
    -- crawler khong khop registry thi `good_bot_claimed` khong bat va moi co
    -- DNS deu nil, nen neu khong co dieu kien nay thi dung ca dang lo nhat —
    -- crawler giu ve `verified:` that — lai la ca KHONG duoc ghi ra dong nao.
    local gbverify_str = ""
    if ctx.good_bot_claimed or ctx.good_bot_verified
       or ctx.dns_rev_timeout or ctx.dns_rev_degraded
       or ctx.dns_fwd_timeout
       or ctx.dns_fwd_degraded
       or ctx.verified_human_bot_held_cookie
       or ctx.browser_wrapped_claim then
        local function tri(v)
            if v == nil then return "-" end
            return tostring(v)
        end
        gbverify_str = string.format(
            " gbv=%s gbname=%s gbrev=%s gbfwd=%s gbdeg=%s gbasn=%s gbcor=%s gbhuman=%s gbwrap=%s",
            tostring(ctx.bot_ua or "-"),
            tostring(ctx.good_bot_name or "-"),
            tri(ctx.dns_rev_valid),
            tri(ctx.dns_fwd_valid),
            tostring((ctx.dns_rev_timeout or ctx.dns_rev_degraded
                or ctx.dns_fwd_timeout
                or ctx.dns_fwd_degraded) and true or false),
            tostring(ctx.asn and ctx.asn.asn_number or "-"),
            tostring(ctx.good_bot_asn_corroborative or false),
            -- `held_cookie` = crawler mang ve `verified:` con hieu luc (su kien
            -- an ninh, dem rieng); `reject` = UA crawler goi vao lane nguoi
            -- nhung khong co ve (binh thuong, Googlebot nao cung vay).
            (ctx.verified_human_bot_held_cookie and "held_cookie")
                or (ctx.verified_human_rejected_bot_claim and "reject")
                or "-",
            tostring(ctx.browser_wrapped_claim == true))
    end

    -- Generic automation telemetry. Unlike gbv=, this is emitted for every
    -- structural automation claim, including requests that exited at admission,
    -- IP-ban or WAF before DNS verification could run.
    local automation_str = ""
    if ctx.automation_observed then
        local function amount(v)
            return v == nil and "-" or string.format("%.1f", tonumber(v) or 0)
        end
        automation_str = string.format(
            " aut=1 autp=%s auttier=%s autproof=%s autmode=%s autcost=%s" ..
            " autps=%s autpl=%s autis=%s autil=%s auths=%s authl=%s" ..
            " autss=%s autsl=%s autfs=%s autfl=%s" ..
            " autwould=%s autuse=%s autaxis=%s autdeg=%s" ..
            " autthr=%s autbreach=%s autactual=%s autup=%s autuptime=%s",
            tostring(ctx.automation_principal or "-"),
            tostring(ctx.automation_tier or "unknown"),
            tostring(ctx.automation_proof or "claim_only"),
            tostring(ctx.automation_mode or "-"),
            amount(ctx.automation_cost),
            amount(ctx.automation_principal_short),
            amount(ctx.automation_principal_long),
            amount(ctx.automation_ip_short),
            amount(ctx.automation_ip_long),
            amount(ctx.automation_host_short),
            amount(ctx.automation_host_long),
            amount(ctx.automation_server_short),
            amount(ctx.automation_server_long),
            -- `autfs`/`autfl`: truc principal TOAN MAY. Khong co hai cot nay
            -- thi khong phan biet duoc "OpenAI dang keo" voi "toan may day",
            -- va truc moi thanh vung mu.
            amount(ctx.automation_fleet_short),
            amount(ctx.automation_fleet_long),
            tostring(ctx.automation_would_throttle or false),
            tostring(ctx.automation_top_use or "-"),
            tostring(ctx.automation_top_axis or "-"),
            tostring(ctx.automation_degraded or false),
            -- `autwould` keeps its old "over budget" meaning. `autthr=true`
            -- means the automation guard actually rejected the request:
            -- `autactual=429` is rate pacing, while `autactual=403` with
            -- `autbreach=suspend` is a temporary principal suspension.
            -- `autwould=true autthr=false` remains valid for an observed tier
            -- or a deliberately fail-open degraded meter.
            tostring(ctx.automation_throttled or false),
            tostring(ctx.automation_breached
                and table.concat(ctx.automation_breached, ",") or "-"),
            tostring(ngx.status or "-"),
            tostring(ngx.var.upstream_status or "-"),
            tostring(ngx.var.upstream_response_time or "-"))
    end

    -- Whole-server concurrency for one evidence-backed automation principal.
    -- intentionally separate from `autfs/autfl`: those are fixed-window
    -- arrival costs, while `autcn` is work still alive after the last local
    -- verdict.  `autcdur-autcup` exposes slow-client/buffering overcount in the
    -- Lua-only late-access -> log-phase slot before enforcement is promoted.
    local automation_concurrency_str = ""
    if ctx.automation_concurrency_principal then
        automation_concurrency_str = string.format(
            " autcmode=%s autctier=%s autcaxis=%s" ..
            " autcn=%s autclim=%s autcsn=%s autcslim=%s" ..
            " autcwould=%s autcthr=%s autcleft=%s autcsleft=%s" ..
            " autcdur=%s autcup=%s autcactual=%s autcdeg=%s autcexp=%s",
            tostring(ctx.automation_concurrency_mode or "-"),
            tostring(ctx.automation_concurrency_tier or "-"),
            tostring(ctx.automation_concurrency_axis or "-"),
            tostring(ctx.automation_concurrency_inflight or "-"),
            tostring(ctx.automation_concurrency_limit or "-"),
            tostring(ctx.automation_concurrency_source_inflight or "-"),
            tostring(ctx.automation_concurrency_source_limit or "-"),
            tostring(ctx.automation_concurrency_would_reject or false),
            tostring(ctx.automation_concurrency_rejected or false),
            tostring(ctx.automation_concurrency_remaining or "-"),
            tostring(ctx.automation_concurrency_source_remaining or "-"),
            ctx.automation_concurrency_duration
                and string.format("%.3f", ctx.automation_concurrency_duration)
                or "-",
            ctx.automation_concurrency_upstream_time
                and string.format("%.3f",
                    ctx.automation_concurrency_upstream_time) or "-",
            tostring(ctx.automation_concurrency_actual_status or "-"),
            tostring(ctx.automation_concurrency_degraded or false),
            tostring(ctx.automation_concurrency_slot_expired or false))
    end

    -- Generic contradictory-principal telemetry.  This is intentionally not
    -- part of good-bot verification: it asks whether one source alternates
    -- unrelated canonical automation identities, not whether any named vendor
    -- is trusted.  Reverse-proxy skips remain visible for FP auditing.
    local principal_churn_str = ""
    if ctx.principal_churn_ip_count or ctx.principal_churn_proxy_skip
       or ctx.principal_churn_degraded then
        principal_churn_str = string.format(
            " pcmode=%s pcaxis=%s pcipn=%s/%s pcj3n=%s/%s" ..
            " pcopen=%s pcwould=%s pcthr=%s pcproxy=%s pcdeg=%s",
            tostring(ctx.principal_churn_mode or "-"),
            tostring(ctx.principal_churn_axis or "-"),
            tostring(ctx.principal_churn_ip_count or "-"),
            tostring(ctx.principal_churn_ip_limit or "-"),
            tostring(ctx.principal_churn_ja3_count or "-"),
            tostring(ctx.principal_churn_ja3_limit or "-"),
            tostring(ctx.principal_churn_open or false),
            tostring(ctx.principal_churn_would_reject or false),
            tostring(ctx.principal_churn_rejected or false),
            tostring(ctx.principal_churn_proxy_skip or false),
            tostring(ctx.principal_churn_degraded or false))
    end

    -- Generic dynamic-backend telemetry.  No raw docroot, path or source IP is
    -- emitted.  `dgpwork` is completed upstream-seconds inside the pressure
    -- window; `dgdur-dgup` exposes slow-client/buffering inflation of live
    -- slots.  All axes have independent would/reject fields and remain capacity
    -- controls, never reputation evidence.
    local dynamic_guard_str = ""
    if ctx.dynamic_guard_scope then
        dynamic_guard_str = string.format(
            " dgmode=%s dgscope=%s dgtn=%s/%s dgsn=%s/%s" ..
            " dgttn=%s/%s dgttmode=%s dgttpm=%s" ..
            " dgatn=%s/%s dgatmode=%s dgatsurf=%s" ..
            " dgwould=%s dgthr=%s dgcause=%s" ..
            " dgph=%s/%s dgpd=%s/%s dgpc=%s/%s dgpath=%s dguri=%s" ..
            " qch=%s qcd=%s qcw=%s qcb=%s qcx=%s qcr=%s" ..
            " qchsel=%s qchwould=%s qchreject=%s" ..
            " cwb=%s cwbn=%s cwbb=%s cwbwould=%s cwbev=%s" ..
            " rwb=%s rwbn=%s rwbb=%s rwbu=%s rwbus=%s rwbwould=%s rwbev=%s rwbid=%s" ..
            " rwbmode=%s rwbreject=%s rwbcanary=%s rwbsel=%s" ..
            " dgpopen=%s dgpmode=%s dgpwould=%s dgphalf=%s dgpprobe=%s" ..
            " dgpwork=%s dgpn=%s dgpslow=%s dgpcand=%s dgptrans=%s" ..
            " dgppol=%s dgpsel=%s dgpswould=%s dgpsthr=%s dgpr=%s/%s" ..
            " dgpckind=%s dgpcid=%s dgpcwork=%s dgpcn=%s dgpccand=%s" ..
            " dgpcshare=%s dgpcmatch=%s dgpattr=%s" ..
            " dgab=%s dgabup=%s dgabn=%s dgabw=%s dgabslow=%s" ..
            " dgabsn=%s dgabsw=%s dgabsslow=%s dgabdeg=%s" ..
            " dgsvmode=%s dgsvopen=%s dgsvwould=%s dgsvthr=%s" ..
            " dgsvwork=%s dgsvn=%s dgsvslow=%s dgsvcand=%s dgsvtrans=%s" ..
            " dgsvsel=%s dgsvkind=%s dgsvid=%s dgsvcwork=%s dgsvcn=%s" ..
            " dgsvcshare=%s dgsvmatch=%s dgsvattr=%s dgsvdeg=%s" ..
            " dgdur=%s dgup=%s dgactual=%s dgleft=%s/%s dgdeg=%s dgexp=%s" ..
            " dgmiss=%s",
            tostring(ctx.dynamic_guard_mode or "-"),
            tostring(ctx.dynamic_guard_scope or "-"),
            tostring(ctx.dynamic_tenant_inflight or "-"),
            tostring(ctx.dynamic_tenant_limit or "-"),
            tostring(ctx.dynamic_server_inflight or "-"),
            tostring(ctx.dynamic_server_limit or "-"),
            -- Total live dynamic work on this docroot, source-independent.
            -- `-` means the axis did not acquire (off, static miss, or the
            -- request never reached `admit`) -- never read it as zero.
            tostring(ctx.dynamic_total_inflight or "-"),
            tostring(ctx.dynamic_total_limit or "-"),
            tostring(ctx.dynamic_total_mode or "-"),
            -- `pm.max_children` of the pool mapped to this docroot, as the
            -- external snapshot published it.  `-` means capacity is UNKNOWN
            -- (no snapshot, stale, `fpm_state ~= "pool"`, ambiguous DA join)
            -- and `dgttn`'s limit therefore came from the configured
            -- fallback -- not that the pool has no workers.
            tostring(ctx.dynamic_total_pool_max or "-"),
            -- Auth-surface occupancy on this docroot.  `dgatn=-` with
            -- `dgatsurf=true` means the request was ON the surface but took no
            -- slot (axis `off`, or a static MISS bypass) -- NOT that the axis
            -- is broken.  `dgatsurf=false` is the ordinary case: this request
            -- never touched an auth path, so no auth slot exists to report.
            -- Keep the two columns separate: collapsing them would make "not
            -- on the surface" and "on it, measured zero" the same string, the
            -- `nil`-as-0 mistake this file has already paid for twice.
            tostring(ctx.dynamic_auth_inflight or "-"),
            tostring(ctx.dynamic_auth_limit or "-"),
            tostring(ctx.dynamic_auth_mode or "-"),
            tostring(ctx.dynamic_auth_surface or false),
            tostring(ctx.dynamic_guard_would_reject or false),
            tostring(ctx.dynamic_guard_rejected or false),
            tostring(ctx.dynamic_guard_cause or "-"),
            tostring(ctx.dynamic_path_hits or "-"),
            tostring(ctx.dynamic_path_hit_limit or "-"),
            tostring(ctx.dynamic_path_distinct or "-"),
            tostring(ctx.dynamic_path_distinct_limit or "-"),
            tostring(ctx.dynamic_path_costly or "-"),
            tostring(ctx.dynamic_path_costly_limit or "-"),
            tostring(ctx.dynamic_path_candidate or false),
            tostring(ctx.dynamic_uri_shape or "-"),
            tostring(ctx.query_churn_hits or "-"),
            tostring(ctx.query_churn_distinct or "-"),
            tostring(ctx.dynamic_query_would_reject or false),
            tostring(ctx.query_churn_bucket_count or "-"),
            tostring(ctx.query_churn_exclusive or false),
            ctx.query_churn_exclusive_ratio
                and string.format("%.3f", ctx.query_churn_exclusive_ratio)
                or "-",
            tostring(ctx.dynamic_query_selective_candidate or false),
            tostring(ctx.dynamic_query_selective_would or false),
            tostring(ctx.dynamic_query_rejected or false),
            ctx.completed_work
                and string.format("%.3f", ctx.completed_work) or "-",
            tostring(ctx.completed_work_requests or "-"),
            tostring(ctx.completed_work_buckets or "-"),
            tostring(ctx.completed_work_would_reject or false),
            tostring(ctx.completed_work_evidence or "-"),
            ctx.resource_work
                and string.format("%.3f", ctx.resource_work) or "-",
            tostring(ctx.resource_work_requests or "-"),
            tostring(ctx.resource_work_buckets or "-"),
            tostring(ctx.resource_work_untrusted or "-"),
            ctx.resource_work_untrusted_share
                and string.format("%.3f", ctx.resource_work_untrusted_share)
                or "-",
            tostring(ctx.resource_work_would_reject or false),
            tostring(ctx.resource_work_evidence or "-"),
            tostring(ctx.resource_work_id or "-"),
            tostring(ctx.resource_work_mode or "-"),
            tostring(ctx.resource_work_rejected or false),
            tostring(ctx.resource_work_canary or "-"),
            tostring(ctx.resource_work_selection or "-"),
            tostring(ctx.dynamic_pressure_open or false),
            tostring(ctx.dynamic_pressure_mode or "-"),
            tostring(ctx.dynamic_pressure_would_reject or false),
            tostring(ctx.dynamic_pressure_half_open or false),
            tostring(ctx.dynamic_pressure_probe or false),
            ctx.dynamic_pressure_work
                and string.format("%.3f", ctx.dynamic_pressure_work) or "-",
            tostring(ctx.dynamic_pressure_samples or "-"),
            tostring(ctx.dynamic_pressure_slow or "-"),
            tostring(ctx.dynamic_pressure_candidate or false),
            tostring(ctx.dynamic_pressure_transition or "-"),
            tostring(ctx.dynamic_pressure_policy or "-"),
            tostring(ctx.dynamic_pressure_disposition or "-"),
            tostring(ctx.dynamic_pressure_selective_candidate or false),
            tostring(ctx.dynamic_pressure_selective_rejected or false),
            tostring(ctx.dynamic_pressure_reserve_inflight or "-"),
            tostring(ctx.dynamic_pressure_reserve_limit or "-"),
            tostring(ctx.dynamic_pressure_cohort_kind or "-"),
            tostring(ctx.dynamic_pressure_cohort_id or "-"),
            (ctx.dynamic_pressure_cohort_work
                or ctx.dynamic_pressure_cohort_hot_work)
                and string.format("%.3f", tonumber(
                    ctx.dynamic_pressure_cohort_work
                    or ctx.dynamic_pressure_cohort_hot_work) or 0) or "-",
            tostring(ctx.dynamic_pressure_cohort_samples or "-"),
            tostring(ctx.dynamic_pressure_cohort_candidate or false),
            ctx.dynamic_pressure_cohort_share ~= nil
                and string.format("%.3f",
                    tonumber(ctx.dynamic_pressure_cohort_share) or 0) or "-",
            tostring(ctx.dynamic_pressure_cohort_match or false),
            tostring(ctx.dynamic_pressure_attributed or false),
            tostring(ctx.dynamic_aborted_sample or false),
            ctx.dynamic_aborted_upstream_time
                and string.format("%.3f",
                    ctx.dynamic_aborted_upstream_time) or "-",
            tostring(ctx.dynamic_aborted_doc_samples or "-"),
            ctx.dynamic_aborted_doc_work
                and string.format("%.3f", ctx.dynamic_aborted_doc_work) or "-",
            tostring(ctx.dynamic_aborted_doc_slow or "-"),
            tostring(ctx.dynamic_aborted_server_samples or "-"),
            ctx.dynamic_aborted_server_work
                and string.format("%.3f", ctx.dynamic_aborted_server_work) or "-",
            tostring(ctx.dynamic_aborted_server_slow or "-"),
            tostring(ctx.dynamic_aborted_degraded or false),
            tostring(ctx.dynamic_server_pressure_mode or "-"),
            tostring(ctx.dynamic_server_pressure_open or false),
            tostring(ctx.dynamic_server_pressure_would_reject or false),
            tostring(ctx.dynamic_server_pressure_rejected or false),
            ctx.dynamic_server_pressure_work
                and string.format("%.3f", ctx.dynamic_server_pressure_work) or "-",
            tostring(ctx.dynamic_server_pressure_samples or "-"),
            tostring(ctx.dynamic_server_pressure_slow or "-"),
            tostring(ctx.dynamic_server_pressure_candidate or false),
            tostring(ctx.dynamic_server_pressure_transition or "-"),
            tostring(ctx.dynamic_server_pressure_disposition or "-"),
            tostring(ctx.dynamic_server_pressure_cohort_kind or "-"),
            tostring(ctx.dynamic_server_pressure_cohort_id or "-"),
            (ctx.dynamic_server_pressure_cohort_work
                or ctx.dynamic_server_pressure_cohort_hot_work)
                and string.format("%.3f", tonumber(
                    ctx.dynamic_server_pressure_cohort_work
                    or ctx.dynamic_server_pressure_cohort_hot_work) or 0) or "-",
            tostring(ctx.dynamic_server_pressure_cohort_samples or "-"),
            ctx.dynamic_server_pressure_cohort_share ~= nil
                and string.format("%.3f", tonumber(
                    ctx.dynamic_server_pressure_cohort_share) or 0) or "-",
            tostring(ctx.dynamic_server_pressure_cohort_match or false),
            tostring(ctx.dynamic_server_pressure_attributed or false),
            tostring(ctx.dynamic_server_pressure_degraded or false),
            ctx.dynamic_guard_duration
                and string.format("%.3f", ctx.dynamic_guard_duration) or "-",
            ctx.dynamic_guard_upstream_time
                and string.format("%.3f", ctx.dynamic_guard_upstream_time) or "-",
            tostring(ctx.dynamic_guard_actual_status or "-"),
            tostring(ctx.dynamic_tenant_remaining or "-"),
            tostring(ctx.dynamic_server_remaining or "-"),
            tostring(ctx.dynamic_guard_degraded or false),
            tostring(ctx.dynamic_guard_slot_expired or false),
            -- `dgmiss=true` = static MISS khong acquire hai live concurrency
            -- pool. Admission dynamic budget van ap dung doc lap.
            tostring(ctx.dynamic_guard_static_miss_bypass or false))
    end

    -- Published-network provenance is independent from good-bot verification.
    -- `opmatch=true` means both network and self-identification matched early;
    -- `opbind=contact|stem` distinguishes strong domain binding from the weaker
    -- opaque-product inference. IP-only/final lookups emit `opbind=-`.
    local operator_str = ""
    if ctx.operator_network_name then
        operator_str = string.format(" opnet=%s opmode=%s opmatch=%s opbind=%s",
            tostring(ctx.operator_network_name),
            tostring(ctx.operator_network_mode or "-"),
            tostring(ctx.operator_network_verified == true),
            tostring(ctx.operator_network_bind or "-"))
    end

    -- Actor quarantine telemetry. `network_id` remains a coarse correlation
    -- key and is never the durable subject. `apresent=true` means this request
    -- supplied a valid host-bound SID; `aissued=true` only describes the
    -- response and can never authorize a q2 write in the same request.
    local actor_str = string.format(
        " aid=%s akind=%s apresent=%s avalid=%s aissued=%s ainvalid=%s aissueerr=%s aqclear=%s bsup=%s ipold=%s ipoldttl=%s ipmanual=%s",
        log_token(ctx.actor_id, 40),
        log_token(ctx.actor_kind, 32),
        tostring(ctx.actor_presented == true),
        tostring(ctx.actor_valid == true),
        tostring(ctx.actor_issued == true),
        -- A rejected cookie and a local signing failure have opposite owners:
        -- the former is untrusted client input, the latter is a deployment
        -- fault.  Do not collapse both into `ainvalid`; the first 9-node
        -- actor rollout then made 107,021 `secret_unavailable` rows look like
        -- invalid client tokens until the raw distribution was inspected.
        log_token(ctx.actor_invalid, 64),
        log_token(ctx.actor_issue_error, 64),
        tostring(ctx.actor_quarantine_cleared == true),
        log_token(ctx.ban_suppressed, 32),
        tostring(ctx.ip_ban_legacy_ignored == true),
        tostring(ctx.ip_ban_legacy_ttl or "-"),
        tostring(ctx.ip_ban_manual == true))

    local ban_str = ""
    if ctx.ban_scope or ctx.ban_id_kind then
        ban_str = string.format(
            " bkind=%s bscope=%s bhost=%s blegacy=%s bviol=%s bttl=%s" ..
            " bnew=%s bpersist=%s",
            tostring(ctx.ban_id_kind or "-"),
            tostring(ctx.ban_scope or "-"),
            tostring(ctx.ban_host or "-"),
            tostring(ctx.ban_legacy == true),
            tostring(ctx.ban_violation or "-"),
            tostring(ctx.ban_ttl or "-"),
            ctx.ban_created == nil and "-" or tostring(ctx.ban_created),
            ctx.ban_persisted == nil and "-" or tostring(ctx.ban_persisted))
    end

    -- `safe_run` intentionally remains fail-open. Make that loss of evidence
    -- visible in the primary request log instead of relying only on error.log,
    -- whose per-domain level may filter diagnostics on this fleet.
    local intel_str = ""
    if ctx.intelligence_degraded then
        local layers = ctx.intelligence_degraded_layers
        local names = (type(layers) == "table" and #layers > 0)
            and table.concat(layers, ",") or "unknown"
        intel_str = " ideg=" .. names
    end

    -- S2.5 tier details — chỉ append khi attest path fired.
    -- Lets `grep tier=S2.5 antibot.log` audit attest decisions.
    -- marker= present only for analyzer_attested (Path 2).
    local tier_str = ""
    if ctx.bot_identity_tier then
        tier_str = " tier=" .. ctx.bot_identity_tier
        if ctx.analyzer_marker then
            tier_str = tier_str .. " marker=" .. ctx.analyzer_marker
        end
    end

    -- Auth-endpoint provenance (bước 1 measurement — đánh giá bỏ AUTH_LEGACY_PATHS).
    -- Chỉ append cho class=auth_endpoint. prov ∈ generic|generic+legacy|legacy_only|body.
    -- legacy_only = tập CHỈ path-list bắt được → nếu bỏ list sẽ mất case này.
    --   grep 'auth_prov=' antibot.log | grep -oP 'auth_prov=\S+' | sort | uniq -c
    --   grep 'auth_prov=legacy_only' antibot.log | grep -oP 'auth_legacy=\S+' | sort | uniq -c
    local auth_str = ""
    if ctx.auth_prov then
        auth_str = " auth_prov=" .. ctx.auth_prov
        if ctx.auth_legacy then
            auth_str = auth_str .. " auth_legacy=" .. ctx.auth_legacy
        end
    end

    -- Shared-session-key telemetry. sclients = distinct cookie-set cùng dùng
    -- sess:<fp_light>; sshared=true → session_flag+graph_flag đã bị bỏ qua.
    -- Hiệu chỉnh cfg.session_shared.clients_min:
    --   grep -oP 'sclients=\d+' antibot.log | sort | uniq -c
    local sc_str = ""
    if ctx.sess_clients then
        sc_str = string.format(" sclients=%d sshared=%s",
            ctx.sess_clients, tostring(ctx.sess_shared or false))
    end

    -- Trust-discount telemetry, SHADOW to 08-12-2026 (engine.lua).  Emitted
    -- only on a request that actually received the discount, so its absence
    -- means "not discounted", never "measured as zero".
    --   trust=  which branch granted it (trusted_session | active_session)
    --   trustev= the evidence that existed AT THAT MOMENT:
    --     ro= session_richness_own, ck= session_cookie_known (- = host has
    --     learned no cookie name yet), ap= a valid actor cookie came in,
    --     sl= sess_len, the request count that opened the discount.
    -- The question being measured: `sess:<fp_light>` holds no cookie, so does
    -- the half-score discount rest on any first-party proof at all?
    --   grep -oP 'trust=\S+ trustev=ro=\S+ ck=\S+ ap=\S+' antibot.log \
    --     | sort | uniq -c | sort -rn
    local trust_str = ""
    if ctx.trust_reason then
        trust_str = string.format(" trust=%s trustev=%s",
            tostring(ctx.trust_reason),
            tostring(ctx.trust_evidence or "-"))
    end

    -- Telemetry swarm (detection/distributed_swarm.lua) — CHAN DOAN, khong phai
    -- dau vao quyet dinh.
    --
    -- `swn`  = so /24 dung DUNG UA nay (chinh la so `swarm_attack` doc)
    -- `swall` = so /24 truy cap host nay trong cung cua so 60s, bat ke UA
    -- `swr`  = swn/swall
    --
    -- `swr` tung duoc them (07-10) de thu chua FP cua `swarm_attack`. ĐO 10-10
    -- BAC BO: 8.346 luot `swarm_attack` ban deu co `swr ~ 0,0025` (swn 24,9 /
    -- swall 9.929,5), con cac luot `swr = 1,00` thi luat KHONG ban — vi chung la
    -- host VANG (`swn`=1, `swall`=1). `swr` do DO DONG CUA HOST, khong do tinh
    -- tap trung cua mot UA. Mot cong `swr >= 0,15` giu lai 0/8.346 luot.
    --
    -- Giu ba cot vi chung mien phi (cung pipeline, 0 RTT them) va rat huu ich
    -- khi chan doan mot ca FP: `swn` cao + `swall` cao = khach tren site dong,
    -- KHONG phai dan bot. Dung dua chung vao nhanh quyet dinh.
    -- Chi in khi module da CHAY (co mau so), de khong phinh log.
    --   grep -oE "swr=[0-9.]+" antibot.log | cut -d= -f2 | sort -n | uniq -c
    local sw_str = ""
    if ctx.swarm_host_subnets then
        sw_str = string.format(" swn=%d swall=%d swr=%.3f",
            ctx.swarm_subnet_count or 0,
            ctx.swarm_host_subnets,
            ctx.swarm_ratio or 0)
    end

    -- Expensive faceted-filter guard telemetry (l7/expensive_filter_guard.lua).
    -- Chỉ append cho request bị coi là faceted-filter tốn kém. combos = distinct
    -- tổ hợp/base/window (metric người-vs-crawler); over = đã vượt combos_threshold.
    -- Shadow calibration: grep antibot.log — correlate với richness/class/ip sẵn có:
    --   grep 'xf_base=' antibot.log | grep -oP 'xf_base=\S+ xf_combos=\d+' | sort | uniq -c
    local xf_str = ""
    if ctx.xf_expensive then
        xf_str = string.format(" xf_base=%s xf_combos=%d xf_ipcombos=%d xf_hits=%d xf_over=%s",
            tostring(ctx.xf_base or "-"),
            ctx.xf_combos or 0,
            ctx.xf_ipcombos or 0,
            ctx.xf_hits or 0,
            tostring(ctx.xf_over or false))
    end

    -- Local admission telemetry, HAI MUC DO.
    --
    -- Muc CHI TIET (khoi `if` dau): resource candidate, endpoint noi bo, hoac
    -- thuc su bi throttle. Day la tap nho nen in du 9 cot khong lam phong log.
    --
    -- Muc NGAN (khoi `elseif`): MOI request con lai — tuc dynamic thong thuong.
    -- Them dung hai cot. VI SAO CAN: do 04-10 tren hai may that, chi 0,33%
    -- (28-246) va 0,47% (171-96) so dong log co cot admission, nen 99,6%
    -- request dynamic KHONG co so lieu nao va `host_group.dynamic.short = 500/s`
    -- chua tung duoc doi chieu voi luu luong thuc.
    --
    --   adm_use=<%>   ti le su dung CAO NHAT trong cac truc da kiem
    --   adm_top=<ten> truc dat ti le do, dang `<truc>:<cua so>`
    --
    -- Mot con so moi dong thi tinh duoc p50/p95/p99 bang `sort -n`:
    --   grep -o 'adm_use=[0-9]*' antibot.log | cut -d= -f2 | sort -n \
    --     | awk '{a[NR]=$1} END{printf "p50=%d p95=%d p99=%d max=%d\n",
    --            a[int(NR*0.5)], a[int(NR*0.95)], a[int(NR*0.99)], a[NR]}'
    --
    -- `adm=` la capacity verdict, KHONG phai bot verdict; dashboard/phan tich
    -- khong duoc dua no vao reputation.
    local admission_str = ""
    if ctx.admission_limited or ctx.resource_candidate or ctx.backend_class then
        admission_str = string.format(
            " adm=%s adm_n=%s adm_lim=%s adm_win=%s adm_grp=%s adm_route=%s backend=%s rcand=%s ractual=%s adm_use=%s adm_top=%s",
            tostring(ctx.admission_reason or "-"),
            tostring(ctx.admission_count or "-"),
            tostring(ctx.admission_limit or "-"),
            tostring(ctx.admission_window or "-"),
            tostring(ctx.admission_group or "-"),
            tostring(ctx.admission_route_shard or "-"),
            tostring(ctx.backend_class or "-"),
            tostring(ctx.resource_candidate or false),
            (ctx.resource_actual == nil) and "-" or tostring(ctx.resource_actual),
            tostring(ctx.admission_use or "-"),
            tostring(ctx.admission_use_axis or "-"))
    elseif ctx.admission_use then
        -- `ctx.admission_use` chi ton tai khi admission DA chay va dem duoc it
        -- nhat mot truc. Request thoat truoc admission (vi du dict thieu) thi
        -- khong co cot nay — dung, vi khi do khong co phep do nao de bao cao.
        admission_str = string.format(" adm_use=%s adm_top=%s",
            tostring(ctx.admission_use),
            tostring(ctx.admission_use_axis or "-"))
    end

    -- Endpoint-cost telemetry.  Endpoint ids are bounded policy constants;
    -- query values (especially the attacker-controlled oEmbed `url`) are never
    -- logged.  Every classified endpoint row is emitted because these routes
    -- are low-volume in normal operation and the production question is their
    -- full distribution, not a sampled approximation.
    local endpoint_str = ""
    if ctx.endpoint_id or ctx.endpoint_candidate then
        endpoint_str = string.format(
            " ep=%s epcand=%s epmode=%s eps=%s/%s epl=%s/%s epif=%s/%s" ..
            " epwould=%s epcause=%s epshape=%s epurl=%s epsrc=%s epproof=%s" ..
            " epq=%s epck=%s epswarm=%s epswh=%s/%s epswn=%s/%s" ..
            " epswmode=%s epswscope=%s epswuntil=%s epswdeg=%s" ..
            " epsif=%s/%s epsifmode=%s epsifgate=%s epsifover=%s epsifdeg=%s" ..
            " epdeg=%s epexp=%s epdur=%s epactual=%s epup=%s epuptime=%s",
            tostring(ctx.endpoint_id or "-"),
            tostring(ctx.endpoint_candidate or "-"),
            tostring(ctx.endpoint_mode or "-"),
            tostring(ctx.endpoint_short_count or "-"),
            tostring(ctx.endpoint_short_limit or "-"),
            tostring(ctx.endpoint_long_count or "-"),
            tostring(ctx.endpoint_long_limit or "-"),
            tostring(ctx.endpoint_inflight or "-"),
            tostring(ctx.endpoint_inflight_limit or "-"),
            tostring(ctx.endpoint_would_reject or false),
            tostring(ctx.endpoint_cause or "-"),
            tostring(ctx.endpoint_shape or "-"),
            tostring(ctx.endpoint_url_relation or "-"),
            tostring(ctx.endpoint_route_source or "-"),
            tostring(ctx.endpoint_policy_state or "-"),
            tostring(ctx.endpoint_query_state or "-"),
            tostring(ctx.endpoint_cookie_state or "-"),
            tostring(ctx.endpoint_swarm_open or false),
            tostring(ctx.endpoint_swarm_hits or "-"),
            tostring(ctx.endpoint_swarm_request_limit or "-"),
            tostring(ctx.endpoint_swarm_networks or "-"),
            tostring(ctx.endpoint_swarm_network_limit or "-"),
            tostring(ctx.endpoint_swarm_mode or "-"),
            tostring(ctx.endpoint_swarm_scope or "-"),
            ctx.endpoint_swarm_until
                and string.format("%.3f", ctx.endpoint_swarm_until) or "-",
            tostring(ctx.endpoint_swarm_degraded or false),
            tostring(ctx.endpoint_server_inflight or "-"),
            tostring(ctx.endpoint_server_inflight_limit or "-"),
            tostring(ctx.endpoint_server_inflight_mode or "-"),
            ctx.endpoint_server_inflight_requires_swarm == nil and "-"
                or (ctx.endpoint_server_inflight_requires_swarm and "swarm" or "none"),
            tostring(ctx.endpoint_server_inflight_over or false),
            tostring(ctx.endpoint_server_inflight_degraded or false),
            tostring(ctx.endpoint_degraded
                or ctx.endpoint_policy_degraded or false),
            tostring(ctx.endpoint_slot_expired or false),
            ctx.endpoint_duration
                and string.format("%.3f", ctx.endpoint_duration) or "-",
            tostring(ctx.endpoint_actual_status or "-"),
            (tostring(ctx.endpoint_actual_upstream_status or "-")
                :gsub("%s+", "")),
            ctx.endpoint_upstream_time
                and string.format("%.3f", ctx.endpoint_upstream_time) or "-")
    end

    -- Per-host dynamic in-flight telemetry.  Ordinary rows are sampled once
    -- per host/second; transitions, simulated/enforced rejects and degraded
    -- paths are always visible.  `sgdur` is the slot lifetime from late access
    -- phase to log phase, while `sgup` is Nginx's upstream response time.  A
    -- large sgdur-sgup gap warns that slow-client/buffering time is inflating
    -- the Lua-only concurrency proxy before anyone enables enforcement.
    local surge_str = ""
    if ctx.surge_sampled or ctx.surge_transition or ctx.surge_would_reject
       or ctx.surge_degraded or ctx.surge_slot_expired then
        surge_str = string.format(
            " sg=%s sgmode=%s sgdisp=%s sgn=%s sglim=%s sguse=%s sgleft=%s sgwould=%s sgdur=%s sgup=%s sgtrans=%s sgdeg=%s sgexp=%s",
            tostring(ctx.surge_state or "-"),
            tostring(ctx.surge_mode or "-"),
            tostring(ctx.surge_disposition or "-"),
            tostring(ctx.surge_sample_count or ctx.surge_observed
                or ctx.surge_inflight or "-"),
            tostring(ctx.surge_limit or "-"),
            tostring(ctx.surge_use or "-"),
            tostring(ctx.surge_remaining or "-"),
            tostring(ctx.surge_would_reject or false),
            ctx.surge_duration and string.format("%.3f", ctx.surge_duration)
                or "-",
            ctx.surge_upstream_time
                and string.format("%.3f", ctx.surge_upstream_time) or "-",
            tostring(ctx.surge_transition or "-"),
            tostring(ctx.surge_degraded or false),
            tostring(ctx.surge_slot_expired or false))
    end

    -- Adaptive origin-capacity telemetry.  The values come from one shared
    -- dict snapshot imported by a background timer; no collector I/O occurs in
    -- this request/log path.  Emit only when a valid snapshot was observed or
    -- it produced a candidate, keeping ordinary rows compact.
    local origin_str = ""
    -- Do not append ~100 bytes to every dynamic request.  The collector log
    -- carries the full origin sample; request-level fields are limited to the
    -- existing once-per-host surge sample, a candidate, or a degraded path.
    if ctx.origin_guard_would
       or (ctx.origin_guard_seen and (ctx.surge_sampled
           or ctx.surge_transition or ctx.surge_degraded)) then
        origin_str = string.format(
            " ogp=%s ogbusy=%s ogmax=%s ogfa=%s ogfm=%s ogfp=%s ogfpc=%s ogfpu=%s ogfpx=%s ogfs=%s oglim=%s ogthr=%s ogwould=%s ogmode=%s ogorigin=%s",
            ctx.origin_guard_pressure
                and string.format("%.3f", ctx.origin_guard_pressure) or "-",
            tostring(ctx.origin_guard_busy or "-"),
            tostring(ctx.origin_guard_max or "-"),
            tostring(ctx.origin_guard_fpm_active or "-"),
            tostring(ctx.origin_guard_fpm_max or "-"),
            tostring(ctx.origin_guard_fpm_pool or "-"),
            tostring(ctx.origin_guard_fpm_pools or "-"),
            tostring(ctx.origin_guard_fpm_unknown_active or "-"),
            tostring(ctx.origin_guard_fpm_unknown_pools or "-"),
            tostring(ctx.origin_guard_fpm_state or "-"),
            tostring(ctx.origin_guard_limit or "-"),
            tostring(ctx.origin_guard_threshold or "-"),
            tostring(ctx.origin_guard_would or false),
            tostring((require "antibot.core.config".l7_origin_guard or {}).mode
                or "-"),
            tostring(ctx.origin_guard_origin or "-"))
    end

    -- Per-host circuit breaker telemetry.  Emit only for the once-per-second
    -- evaluator, state transition, probe, or a request that would be/was shed;
    -- CLOSED traffic therefore does not add fields to every log line.
    local circuit_str = ""
    if ctx.circuit_evaluated or ctx.circuit_transition or ctx.circuit_probe
       or ctx.circuit_would_reject or ctx.circuit_degraded
       -- `circuit_no_sample`: request dynamic KHONG co `upstream_status`. Phai
       -- ban mot dong, neu khong thi "0 dong cb=" khong phan biet duoc
       -- "chua du luu luong" voi "bien khong doc duoc o log phase".
       or ctx.circuit_no_sample then
        circuit_str = string.format(
            " cb=%s cbmode=%s cbcause=%s cbwould=%s cbprobe=%s cbpslow=%s cbstale=%s cbn=%s cbrps=%s cbslow=%s cbslowcand=%s cberr=%s cbcand=%s cblastn=%s cblasth=%s cbuntil=%s cbfor=%s cbtrans=%s cbdeg=%s cbnosample=%s cbactual=%s cbup=%s cbuptime=%s",
            tostring(ctx.circuit_state or "-"),
            tostring(ctx.circuit_mode or "-"),
            tostring(ctx.circuit_cause or "-"),
            tostring(ctx.circuit_would_reject or false),
            tostring(ctx.circuit_probe or false),
            tostring(ctx.circuit_probe_slow or false),
            tostring(ctx.circuit_probe_stale or false),
            tostring(ctx.circuit_total or "-"),
            ctx.circuit_rps and string.format("%.2f", ctx.circuit_rps) or "-",
            ctx.circuit_slow_ratio
                and string.format("%.3f", ctx.circuit_slow_ratio) or "-",
            tostring(ctx.circuit_slow_candidate or false),
            ctx.circuit_hard_ratio
                and string.format("%.3f", ctx.circuit_hard_ratio) or "-",
            tostring(ctx.circuit_candidate or "-"),
            tostring(ctx.circuit_recent_total or "-"),
            tostring(ctx.circuit_recent_hard or "-"),
            tostring(ctx.circuit_open_until or "-"),
            tostring(ctx.circuit_open_for or "-"),
            tostring(ctx.circuit_transition or "-"),
            tostring(ctx.circuit_degraded or false),
            tostring(ctx.circuit_no_sample or false),
            tostring(ctx.circuit_actual_status or "-"),
            tostring(ctx.circuit_actual_upstream_status or "-"),
            tostring(ctx.circuit_actual_upstream_time or "-"))
    end

    -- mismatch telemetry (intelligence/correlation/consistency_check.lua).
    -- mm     = danh sách NHÁNH đã bắn; mm_raw = tổng TRƯỚC khi chặn trần 1.0
    -- (mm_raw > 1.0 = bão hoà, mismatch phẳng 55 điểm, mất khả năng phân biệt);
    -- h2bc   = h2_bot_confidence, ghi kèm để đo DOUBLE-COUNT: hai signal cùng
    --          weight 55 và cùng bắn trên h2_bot_pattern / h2_tls_mismatch.
    -- Hiệu chỉnh:
    --   grep -oP 'mm=\K\S+' antibot.log | tr ',' '\n' | sort | uniq -c | sort -rn
    --   grep -oP 'mm=\S*tls12\S*' antibot.log | wc -l     # nhánh mới sống
    --   grep 'mm=' antibot.log | grep -oP 'h2bc=\K\S+' | sort | uniq -c
    --
    -- ĐIỀU KIỆN LÀ **HOẶC**, không phải chỉ `mm_rules`. Trước đây `h2bc=` chỉ
    -- được ghi khi có ít nhất một nhánh `mismatch` bắn — nên một client chỉ
    -- dính `h2_tls_mismatch` (ví dụ webhook Go: `pseudo_header` kỳ vọng sai
    -- phiên bản TLS) KHÔNG để lại một dấu vết nào trong antibot.log, dù nó
    -- đang ăn 13,75 điểm. Cột đo mà tắt đúng lúc cần đo thì không phải cột đo.
    -- `mm=-` khi không có nhánh nào, để phân rã bằng awk vẫn chạy.
    local mm_str = ""
    local h2bc   = tonumber(ctx.h2_bot_confidence) or 0
    if (ctx.mm_rules and ctx.mm_rules ~= "") or h2bc > 0 then
        mm_str = string.format(" mm=%s mm_raw=%.2f h2bc=%.2f",
            (ctx.mm_rules and ctx.mm_rules ~= "") and ctx.mm_rules or "-",
            ctx.mm_raw or 0,
            h2bc)
    end

    -- Dấu WAF: CHỈ để nối sang waf.log, không phải để đọc ở đây. Chi tiết đầy
    -- đủ (target, matched, severity, wpauth) nằm bên waf.log; ghép hai file
    -- bằng cặp `id=` + `ts=`. Cố ý không ghi `matched=` vào antibot.log — đó là
    -- dữ liệu kẻ tấn công điều khiển, giữ nó ở đúng một file dễ kiểm soát hơn.
    local waf_str = ""
    if ctx.waf_hits and #ctx.waf_hits > 0 then
        local h = ctx.waf_hits[1]
        waf_str = string.format(" waf=%s wafv=%.2f", h.rule or "-", h.score or 0)
    end

    -- P1.1 Tier-2 provenance is emitted only after an IP crosses the lenient
    -- shared threshold, so normal traffic pays no log-volume cost. `ipru` is
    -- the legacy cookie population retained for farm policy; `ipku` is the
    -- strict first-party population that grants IP-ban immunity after warmup.
    local shared_ip_str = ""
    if ctx.ip_shared then
        shared_ip_str = string.format(
            " ipuas=%d ipru=%d ipku=%d ipsv=%s iptev=%s iptwarm=%s",
            tonumber(ctx.ip_tour_uas) or 0,
            tonumber(ctx.ip_real_users) or 0,
            tonumber(ctx.ip_known_users) or 0,
            tostring(ctx.ip_shared_verified or false),
            tostring(ctx.ip_tier2_cookie_evidence or "-"),
            tostring(ctx.ip_tier2_warming or false))
    end

    local proxy_str = ""
    if ctx.proxy_verified or ctx.proxy_spoof or ctx.proxy_degraded then
        proxy_str = string.format(
            " px=%s pxv=%s pxcv=%s pxagg=%s pxsrc=%s pxerr=%s pxhops=%s pxsp=%s pxtls=%s pxpf=%s pxpz=%s pxpg=%s",
            log_token(ctx.proxy_vendor, 32),
            tostring(ctx.proxy_verified == true),
            tostring(ctx.proxy_client_ip_verified == true),
            tostring(ctx.ip_is_aggregate == true),
            log_token(ctx.client_ip_source, 32),
            log_token(ctx.proxy_header_error, 32),
            ctx.proxy_hops == nil and "-" or tostring(ctx.proxy_hops),
            log_token(ctx.proxy_spoof_header, 32),
            log_token(ctx.transport_scope, 24),
            log_token(ctx.proxy_proof_state, 32),
            log_token(ctx.proxy_proof_zone, 253),
            log_token(ctx.proxy_proof_generation, 32))
    end

    -- Beacon coverage state (Step 0 telemetry).
    -- skip = không phải HTML-eligible (resource/api/auth) — beacon không áp dụng
    -- 1    = HTML eligible + có beacon data (canvas/webgl signal khả dụng)
    -- 0    = HTML eligible nhưng beacon chưa về (first visit / JS blocked / CSP fail)
    local beacon_state = "skip"
    if ctx.inject_candidate then
        beacon_state = ctx.beacon_received and "1" or "0"
    end

    -- Build structured log line — all fields on one line, space-separated key=value.
    -- richness ∈ [0,1] = ctx.session_richness, trust proxy (cookie payload +
    -- auth header). Log mỗi request để debug/audit; volume control qua daily
    -- rotate. grep richness=0\\.[89] antibot.log → tìm logged-in user, grep
    -- richness=0\\.0 → first-visit/bot pattern.
    local line = string.format(
        "[%s] [antibot] ts=%d domain=%s class=%s id=%s" ..
        " ip=%s rip=%s ua=%s tls13=%s h2=%s ja3=%s ja3p=%s ja3c=%d j3m=%.2f" ..
        " score=%.1f eff=%s mult=%s action=%s beacon=%s richness=%.2f rown=%s ckn=%s inapp=%.2f" ..
        " dev=%s sf=%d chm=%d m=%s ct=%s cl=%d rl=%d na=%d" ..
        " top=%s reason=%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s",
        os.date("%Y-%m-%d %H:%M:%S"),
        ngx.time(),
        host,
        class,
        tostring(ctx.identity or ctx.fp_light or "-"),
        tostring(ctx.ip or "-"),
        -- `rip=` — dia chi TCP THAT khi no khac `ip=`, tuc khi `real_ip_header`
        -- da ghi de. `-` nghia la khong co ghi de nao: hai gia tri bang nhau,
        -- hoac may nay khong bat realip.
        --
        -- Co cot nay vi truoc do KHONG CO CACH NAO nhin ra `ctx.ip` la dia chi
        -- that hay la mot header. Dung lop loi vua va o `207cde7`: truong ra
        -- quyet dinh khong nam trong log. Mot dong co `rip=` khac `ip=` nghia
        -- la moi khoa theo IP cua request do — `ban:`, `ip_risk:`, rate counter
        -- — deu dang gan vao gia tri do client cung cap.
        (ctx.ip_tcp and ctx.ip_tcp ~= "" and ctx.ip_tcp ~= ctx.ip)
            and ctx.ip_tcp or "-",
        ua_log,
        tostring(ctx.tls13_offered),
        tostring(ctx.h2_is_h2),
        tostring(ctx.ja3 or "-"),
        -- BA trạng thái, không phải hai. `tostring(ctx.ja3_partial or false)`
        -- làm `nil` sập thành `false`, mà `ja3.lua` đặt `ja3_partial = nil` ở
        -- CẢ BỐN nhánh không tính được JA3. Nên `ja3p=false` đã có nghĩa
        -- "JA3 đầy đủ" với người đọc, trong khi thực tế nó là "chưa từng có
        -- JA3" — và số JA3 đầy đủ trên toàn đàn máy là 0.
        --   true  = có JA3, thiếu cipher list (đánh đổi kiến trúc, xem ja3.lua)
        --   false = có JA3 ĐẦY ĐỦ
        --   -     = KHÔNG có JA3 (resource class, bridge miss, capture hỏng)
        -- Cùng con `false`-vs-`nil` đã cắn ở `waf/body.lua` (`php = false`).
        (ctx.ja3_partial == nil) and "-" or tostring(ctx.ja3_partial),
        -- `ja3c` = SỐ CIPHER bắt được từ ClientHello. Cột này tồn tại để cuộc
        -- triển khai `cfg.tls.ja3_cipher` kiểm được thay vì đoán:
        --   nấc "probe": ja3c > 0 mà ja3p vẫn `true`  ⇒ API chạy, hash chưa đổi
        --   ja3c = 0 hàng loạt ở nấc "probe"          ⇒ ĐỪNG lên "on"
        -- `j3m` = `ja3_allowlist_miss`, trọng số 50. Ở nấc "off"/"probe" luôn
        -- 0.00 (allowlist gác `ja3_partial`). Lên "on" mà thấy 0.60 hàng loạt
        -- thì đó đúng là ca 30 điểm oan — quay lại "probe" ngay.
        tonumber(ctx.ja3_cipher_n) or 0,
        tonumber(ctx.ja3_allowlist_miss) or 0,
        ctx.score or 0,
        -- BA TRẠNG THÁI, không phải hai — cùng con bug đã sửa cho `ja3p=` hôm
        -- 06-09, nay bắt được ở cột dùng để đọc MỌI quyết định.
        --   <số> = điểm hiệu dụng đã tính
        --   -     = CHƯA TỪNG TÍNH (engine thoát sớm)
        -- `enforcement/decision/engine.lua:_M.run` đặt `ctx.effective_score` ở
        -- ĐÚNG MỘT chỗ (dòng 538), mà trước đó có HAI lệnh `return`:
        -- `ctx.whitelisted` và `ctx.good_bot_verified`. Cả hai để trường này là
        -- `nil`. `or 0` biến `nil` thành `0.0`, y hệt `ja3p=false` từng có
        -- nghĩa "JA3 đầy đủ" trong khi thật ra là "chưa từng có JA3".
        --
        -- Hậu quả đo được 10-09: nhóm `ja3c=100` (16.040 request, 5.911 IP,
        -- 5 máy) đọc ra `eff=0.0` ở 100% số dòng trong khi `score` trung bình
        -- 8,9–13,3 và đỉnh 35,1. Đọc "eff=0" thành "hệ thống chấm 0 điểm" là
        -- kết luận ngược: hệ thống KHÔNG chấm. Muốn biết vì sao thì đọc
        -- `reason=` (`whitelisted` / `good_bot_verified` / …), không phải `eff=`.
        (ctx.effective_score == nil) and "-"
            or string.format("%.1f", ctx.effective_score),
        tostring(ctx.score_multiplier or 1.0),
        tostring(ctx.action or "-"),
        beacon_state,
        ctx.session_richness or 0,
        -- BA trang thai, khong phai hai. Day la so `auth_session_cap` THUC SU
        -- doc tu c8f5f8b; con `richness=` ngay trai no la so DA THUA KE tu
        -- `richness:max:<id>` trong Redis. Hai so nay khac nhau, va truoc dong
        -- nay chi so KHONG dung de quyet dinh moi duoc ghi ra — nen 3.604 luot
        -- block o `richness>=0.5` tren 186-126 ngay 12-09 khong doc duoc.
        -- Ghi `0` cho `nil` se bien "chua do" thanh "do duoc, bang 0": lop loi
        -- da lap lai sau lan trong repo nay. Lop session chua chay => `-`.
        (ctx.session_richness_own == nil) and "-"
            or string.format("%.2f", ctx.session_richness_own),
        -- `ckn=` — cookie request mang co phai ten do CHINH HOST NAY tung cap
        -- phat khong. `session_richness.lua:156` tinh o BUOC 5, tuc TRUOC
        -- `ip_ban_check` o buoc 6, nen truong nay co gia tri that ngay ca tren
        -- dong `banned_ip`.
        --
        -- BA TRANG THAI, va trang thai thu ba moi la cho quan trong:
        --   true  — mang mot ten cookie co trong so cua host
        --   false — host da hoc du >=3 ten, request khong mang ten nao
        --   `-`   — host chua hoc du: CHUA BIET, khong phai "khong co"
        -- Ep `nil` thanh `false` o day se tai tao dung cai loi ma
        -- `cookie_registry` sinh ra de tranh, chi la tai tao o tang doc log.
        --
        -- VI SAO CAN. Do 14-09: tieu chi `rown>=0.5 + block` cho 28 dong tren
        -- cloud171-96, va phai doc TUNG DONG mot moi phan loai duoc. Ba mau lay
        -- ra deu la bot: mot UA Chrome POST vao xmlrpc, va hai IP khac nhau
        -- phat lai CUNG mot bo cookie trong CUNG mot giay. `rown=0.80` chi
        -- chung minh mang du cookie, khong chung minh co nguoi nao. Co cot nay
        -- thi tieu chi thanh `ckn=true` + `rown>=0.5` + bi chan — dung to hop
        -- ma `ban_store_write` DA coi la bang chung cua mot phien that.
        (ctx.session_cookie_known == nil) and "-"
            or tostring(ctx.session_cookie_known),
        ctx.inapp_likeness or 0,
        dev_log,
        sf_log,
        chm_log,
        m_log,
        ct_log,
        cl_log,
        rl_log,
        na_log,
        top_str,
        tostring(ctx.action_reason or "-"),
        trust_str,
        throttle_str,
        tier_str,
        gbrate_str,
        gbclaim_str,
        gbverify_str,
        intel_str,
        auth_str,
        xf_str,
        sc_str,
        sw_str,
        mm_str,
        waf_str,
        admission_str,
        surge_str,
        origin_str,
        circuit_str
    )
    line = line .. endpoint_str .. automation_str
        .. " ubcwould=" .. (ctx.unknown_browser_contradiction_would == true and "1" or "0")
        .. " ubcbase=" .. (ctx.unknown_browser_contradiction_version ~= nil and "1" or "0")
        .. " ubcver=" .. tostring(ctx.unknown_browser_contradiction_version or "-")
        .. " ubcmode=" .. tostring(ctx.unknown_browser_contradiction_mode or "-")
        -- ffp: `-` = khong co JA3 day du / khong danh gia, `0` = JA3 chua la
        -- ung vien, `c` = ung vien chua danh dau, `f` = da danh dau dan bot.
        -- ffpn/ffph = so IP / so dong nguoi that ma analyzer dem duoc.
        .. " ffp=" .. tostring(ctx.ffp_state or "-")
        .. " ffpn=" .. tostring(ctx.ffp_ips or "-")
        .. " ffph=" .. tostring(ctx.ffp_h or "-")
        .. " ffpage=" .. tostring(ctx.ffp_age or "-")
        .. " ffpwould=" .. (ctx.ffp_would == true and "1" or "0")
        .. " ffpmode=" .. tostring(ctx.ffp_mode or "-")
        .. " bhv=" .. tostring(ctx.behavior_score or "-")
        .. " uaf=" .. tostring(ctx.ua_flag or "-")
        .. " anv=" .. tostring(ctx.anomaly_score or "-")
        .. automation_concurrency_str .. principal_churn_str
        .. dynamic_guard_str .. operator_str
        .. shared_ip_str .. proxy_str .. actor_str .. ban_str
        .. string.format(
            " pver=%s dschema=%s dkind=%s dsrc=%s drule=%s dmode=%s"
            .. " dscope=%s dsubject=%s dttl=%s dup=%s",
            log_token(ctx.policy_version, 64),
            log_token(ctx.decision_schema, 16),
            log_token(ctx.decision_kind, 32),
            log_token(ctx.decision_source, 64),
            log_token(ctx.decision_rule, 160),
            log_token(ctx.decision_mode, 16),
            log_token(ctx.decision_scope, 64),
            log_token(ctx.decision_subject, 160),
            ctx.decision_ttl == nil and "-"
                or tostring(math.max(0, math.floor(ctx.decision_ttl))),
            ctx.decision_upstream_reached == nil and "-"
                or tostring(ctx.decision_upstream_reached))

    write_log_line(line)

    -- CỐ Ý GIỮ Ở WARN — mặc định dòng này KHÔNG hiện ở đâu cả.
    --
    -- Chú thích cũ ghi "escalated events also go to nginx error log for
    -- visibility", nhưng `da_to_openresty.sh:313` sinh `error_log <path>;` không
    -- kèm mức ⇒ nginx lấy mặc định `error` ⇒ WARN bị lọc. Đo 2026-09-02: nâng
    -- lên ERR sẽ đổ 5.116 dòng/ngày vào error log của domain nhiều nhất, 38.273
    -- dòng/ngày cho riêng 15 domain đầu — biến error log của khách thành nhiễu
    -- antibot và phá đúng công dụng soi lỗi PHP của nó. Mà antibot.log đã có đủ
    -- action/reason/score/top cho từng dòng, bản sao này không thêm thông tin.
    --
    -- Nên coi đây là CÔNG CỤ GỠ LỖI THEO YÊU CẦU, không phải kênh log thường
    -- trực: khi cần xem block trực tiếp cho một domain, sửa vhost của riêng nó
    -- thành `error_log <path> warn;`, reload, xem, rồi trả lại.
    if ctx.action == "block" or ctx.action == "challenge" then
        ngx.log(ngx.WARN,
            "[antibot] ", ctx.action,
            " ip=", tostring(ctx.ip or "-"),
            " score=", string.format("%.1f", ctx.score or 0),
            " domain=", host,
            " top=", top_str)
    end

    -- Chỉ skip stats cho "infrastructure" whitelist (wp-cron LAN, bypass
    -- resource, admin IP/URL config, antibot endpoints). Các reason verified
    -- (cookie/device/earlyid) là human thật → vẫn count vào Clean để dashboard
    -- phản ánh đúng human traffic, không chỉ riêng fresh-visit pass detection.
    local SKIP_STATS_REASONS = {
        antibot_internal = true,
        lan_internal     = true,
        ip_whitelist     = true,
        url_whitelist    = true,
        bypass_path      = true,
    }
    if ctx.whitelisted and SKIP_STATS_REASONS[ctx.action_reason or ""] then
        return
    end

    local action = ctx.action or "allow"
    local date   = os.date("%Y%m%d")

    -- Dùng lại `dev_log` đã suy ra ở đầu hàm — MỘT nơi định nghĩa cho cả dòng
    -- log lẫn counter, để hai bên không bao giờ lệch nhau. Lý do phải tách
    -- `verified_fastpath`/`gate_exit` khỏi `unknown` ghi ở đó.
    -- (Chính vì trước đây gộp mà người đọc thấy "đã Unknown rồi mà vẫn flag ra
    -- badbot": phần badbot ấy là 40.623 `banned_ip` + 1.369 `fleet_dyn_block`
    -- đo 2026-08-10 trên cloud28-246 — chúng thoát trước device_classifier.)
    local device_type = dev_log
    local intent      = classify_intent(ctx)

    -- beacon_got = nil cho non-HTML request (skip counter), bool cho HTML-eligible.
    local beacon_got
    if ctx.inject_candidate then
        beacon_got = ctx.beacon_received == true
    end

    -- `ua` đặt TRƯỚC `beacon_got` vì beacon_got có thể nil (non-HTML request);
    -- giữ tham số nil ở vị trí cuối cùng để không có nil ở giữa danh sách.
    local ok, err = ngx.timer.at(0, write_stats, host, class, action, date,
                                 device_type, intent, ctx.ua or "", beacon_got)
    if not ok then
        ngx.log(ngx.DEBUG, "[logger] timer.at failed: ", tostring(err))
    end

    -- Track sess_res cho resource request trong logger (async).
    -- session_store chỉ chạy trong STEPS_FULL_DETECTION (navigation) —
    -- resource request chạy STEPS_RESOURCE không có detection_layer →
    -- sess_res không bao giờ được incr trong session_store →
    -- resource_ratio = 0 → resource_starved false positive với mọi user thật.
    -- Fix: incr sess_res ở đây cho resource class, dùng fp_light làm key.
    if class == "resource" then
        local fp = ctx.fp_light or ctx.identity
        if fp and fp ~= "" and fp ~= "-" then
            local res_key = "sess_res:" .. fp
            local ok2, err2 = ngx.timer.at(0, function(premature)
                if premature then return end
                local ok3, pool2 = pcall(require, "antibot.core.redis_pool")
                if not ok3 then return end
                local red2, _ = pool2.get()
                if not red2 then return end
                red2:incr(res_key)
                red2:expire(res_key, 300)
                pool2.put(red2)
            end)
            if not ok2 then
                ngx.log(ngx.DEBUG, "[logger] sess_res timer failed: ", tostring(err2))
            end
        end
    end
end

return _M
