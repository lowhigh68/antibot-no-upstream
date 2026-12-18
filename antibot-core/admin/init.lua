local _M = {}
local pool = require "antibot.core.redis_pool"
local cjson = require "cjson"
local admin_security = require "antibot.admin.security"
local proxy_admin = require "antibot.admin.proxy"

-- `limit` chỉ chặn số KẾT QUẢ, KHÔNG chặn số vòng quét — đó là lỗ hổng chi phí.
-- Một mẫu ít khoá (`fl:dyn:*` 1 khoá / trần 500, `nonce:*`, `ban_ctx:*`) không
-- bao giờ chạm trần kết quả nên vòng `until cursor == "0"` quét TRỌN keyspace
-- rồi trả về vài khoá. Mười tám mẫu như vậy trong một lần dựng trang, mà trang
-- tự nạp lại theo `setInterval` ở cuối file.
--
-- Đo 2026-08-09 (`INFO commandstats`): **57.470.696 lệnh SCAN** = 46,5% tổng số
-- lệnh Redis và **94,5% tổng thời gian xử lý lệnh** (2.000 trên 2.117 giây).
-- SCAN đắt gấp 27 lần GET (34,81 µs so với 2,13 µs).
--
-- Đặt lại tỷ lệ cho đúng: 2.000 giây CPU trên `uptime` 141.704 giây = **1,5%
-- một core**, nên đây KHÔNG phải nguồn của load average (thủ phạm là php-fpm).
-- Vẫn sửa vì chi phí thật nằm ở phía OpenResty: mỗi vòng SCAN là một lượt
-- round-trip cosocket kèm cấp phát bảng Lua, và nó tăng tuyến tính theo độ
-- phình của keyspace.
--
-- COUNT 100 → 1000: giảm 10 lần số round-trip cho cùng phạm vi quét.
-- SCAN_MAX_ITER: trần CỨNG, chặn chi phí bất kể keyspace lớn cỡ nào.
--
-- 2026-08-31 — COUNT 1000 → 10000. Trần phủ cũ (1000 × 100 = 100.000 khoá)
-- THẤP HƠN keyspace thật: `DBSIZE` đo được 250.647 / 259.071 / 317.756 trên ba
-- máy. Hậu quả KHÔNG phải "thiếu phần đuôi" mà là ba máy CÙNG DỮ LIỆU cho ba
-- kết quả KHÁC NHAU — bảng "Good Bot DNS Registry" hiện 18 / 17 / 15 mục trong
-- khi Redis có đủ 41 trên cả ba (`EXISTS goodbot:dns:<tên>` = 1 với mọi tên).
-- Các tập con còn chồng chéo lộn xộn: máy A có `googlebot-video` mà không có
-- `googlebot`, máy B thì ngược lại.
--
-- Vì sao cùng code cùng dữ liệu lại khác kết quả: bảo đảm "mọi khoá tồn tại
-- suốt quá trình lặp đều được trả về ít nhất một lần" của SCAN **chỉ có hiệu
-- lực khi chạy HẾT tới `cursor == 0`**. Cắt ở vòng 100 là tự bước ra ngoài cam
-- kết. Ngoài cam kết thì vị trí một khoá là `hash(tên) & (cỡ_bảng − 1)`, mà
-- bảng băm co giãn theo TỔNG số khoá (2^18 với 250k, 2^19 với 318k) ⇒ cùng một
-- tên rơi vào bucket khác nhau trên mỗi máy; điểm dừng ở vòng 100 lại phụ thuộc
-- mật độ của 250.000 khoá KHÔNG liên quan gì tới mẫu đang tìm.
--
-- Nâng COUNT chứ KHÔNG nâng MAX_ITER — cùng khối lượng duyệt keyspace nhưng:
--   COUNT 10000  → ~32 round-trip cho 318k khoá, trần phủ 1.000.000
--   MAX_ITER 400 → ~318 round-trip cho 318k khoá, trần phủ 400.000
-- Đánh đổi phải biết: Redis đơn luồng, mỗi lệnh SCAN chặn lâu hơn (~0,5ms thay
-- vì ~0,1ms). Panel admin mở thủ công nên chấp nhận được. Và COUNT chỉ là GỢI
-- Ý — Redis có quyền trả ít hơn mỗi vòng, nên "vòng × COUNT" là cận trên lạc
-- quan; cờ `truncated` vẫn là thứ duy nhất nói thật.
--
-- KHÔNG ảnh hưởng xử lý request. Đường xác minh đọc ĐÍCH DANH
-- (`detection/bot/ua_check.lua:100` — `safe_get("goodbot:dns:" .. tên)`), không
-- hề quét. Lỗi này thuần hiển thị: 15/41 trên bảng mà bot vẫn verify đủ.
local SCAN_COUNT    = 10000
local SCAN_MAX_ITER = 100   -- ≤ 1.000.000 khoá được soi mỗi mẫu

-- Hạn của mục good-bot thêm tay qua panel. Xem nhánh `goodbot_dns_add`.
local GOODBOT_MANUAL_TTL = 604800   -- 7 ngày

-- `max_iter` cho phép nới trần vòng lặp cho vài mẫu mà con số PHẢI đúng
-- (`ban:*` — bảng Bans có phân trang, cần đủ khoá thì tổng mới thật). Mặc định
-- vẫn là SCAN_MAX_ITER cho mọi mẫu chỉ cần lấy mẫu.
-- Lưu ý: MATCH lọc SAU khi quét, nên chi phí tỉ lệ với TỔNG keyspace chứ không
-- phải số khoá khớp — nới trần là nới chi phí thật, đừng nới đại trà.
local function scan_keys(red, pattern, limit, max_iter)
    local cursor, results, scanned = "0", {}, 0
    limit = limit or 500
    max_iter = max_iter or SCAN_MAX_ITER
    local iter = 0
    repeat
        local res, err = red:scan(cursor, "MATCH", pattern, "COUNT", SCAN_COUNT)
        if not res then results.error = err or "scan failed"; results.truncated = true; break end
        cursor = res[1]
        for _, k in ipairs(res[2]) do
            table.insert(results, k)
            scanned = scanned + 1
            if scanned >= limit then
                -- Cắt vì đủ `limit`. Đây là đường CẮT ÂM THẦM nguy hiểm nhất:
                -- SCAN duyệt theo thứ tự bucket (ngẫu nhiên với người đọc), nên
                -- phần bị bỏ lại KHÔNG phải "phần đuôi" mà là một tập tuỳ ý —
                -- một domain có thể còn khoá `req` nhưng mất khoá `allow`, cho
                -- ra Total=21.297 / Clean=0 trong khi domain bên cạnh vẫn đủ.
                --
                -- `truncated` để nơi gọi biết con số mình có chỉ là CẬN DƯỚI.
                -- Không có cờ này thì `#results` trông y hệt một tổng thật, và
                -- dashboard đi hiển thị đúng hằng số `limit` như thể nó là số
                -- liệu (đã xảy ra: "Threat Feed IPs" đứng yên ở 5000).
                results.truncated = true
                ngx.log(ngx.WARN, "[admin] scan_keys cham tran ket qua pattern=",
                        pattern, " limit=", limit, " — BANG HIEN THI BI CAT")
                return results
            end
        end
        iter = iter + 1
        if iter >= max_iter then
            -- Bảng hiển thị bị cắt. Log để người vận hành biết đang nhìn dữ
            -- liệu thiếu chứ không tưởng là keyspace đã hết.
            results.truncated = true
            ngx.log(ngx.WARN, "[admin] scan_keys cham tran vong lap pattern=",
                    pattern, " iter=", iter, " ket_qua=", scanned)
            break
        end
    until cursor == "0"
    return results
end

-- Clear every historical network namespace plus the current host-scoped actor
-- namespace. q2 carries the host before the actor id, so an operator action
-- must discover it; an exact legacy DEL alone would report false success.
local function clear_network_identity(red, id)
    red:del("ban:" .. id)
    red:del("ban:hit:" .. id)
    red:del("ban:age:" .. id)
    red:del("viol:" .. id)
    red:del("ban_ctx:" .. id)

    red:del("gban:" .. id)
    red:del("ghit:" .. id)
    red:del("gviol:" .. id)
    red:del("gctx:" .. id)

    if #id ~= 32 or not id:match("^[0-9a-fA-F]+$") then return 0 end
    local found = scan_keys(red, "qban:*:" .. id, 20000, 800)
    for _, ban_key in ipairs(found) do
        local suffix = ban_key:sub(#"qban:" + 1)
        red:del(ban_key)
        red:del("qhit:" .. suffix)
        red:del("qviol:" .. suffix)
        red:del("qctx:" .. suffix)
    end
    local q2_found = scan_keys(red, "q2:*:" .. id, 20000, 800)
    for _, ban_key in ipairs(q2_found) do
        local suffix = ban_key:sub(#"q2:" + 1)
        red:del(ban_key)
        red:del("q2hit:" .. suffix)
        red:del("q2v:" .. suffix)
        red:del("q2ctx:" .. suffix)
    end
    return #found + #q2_found
end

local function time_ago(ts)
    if not ts then return "-" end
    local diff = ngx.time() - tonumber(ts)
    if diff < 60 then return diff.."s ago"
    elseif diff < 3600 then return math.floor(diff/60).."m ago"
    else return math.floor(diff/3600).."h ago" end
end

local function mutation_target(req)
    if req.action == "unban_actor" then return req.host .. ":" .. req.id end
    return req.ip or req.id or req.prefix or req.pattern or req.name
        or req.hash or "-"
end

local function mutation_before(red, req)
    local action = req.action
    if action == "unban_actor" then return red:get("q2:" .. req.host .. ":" .. req.id) end
    if (action == "wl_ip_add" or action == "wl_ip_del") and req.ip then
        return red:get("wl:" .. req.ip)
    elseif action == "unban_ip" and req.ip then
        return red:get("ban:" .. req.ip)
    elseif (action == "wl_url_add" or action == "wl_url_del") and req.prefix then
        return red:sismember("wl:url_set", req.prefix)
    elseif (action == "ua_add" or action == "ua_del") and req.pattern then
        return red:sismember("badbot:ua_custom_set", req.pattern)
    elseif (action == "goodbot_dns_add" or action == "goodbot_dns_del") and req.name then
        return red:get("goodbot:dns:" .. req.name:lower())
    elseif req.hash and action == "ja3_allow" then
        return red:get("ja3:allow:" .. req.hash)
    elseif req.hash and (action == "ja3_block" or action == "ja3_remove") then
        return red:get("ja3:block:" .. req.hash)
    elseif action == "unban_id" or action == "wl_id" then
        return "multi_key_state"
    end
    return "-"
end

local function handle_whitelist_api(principal)
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    ngx.req.read_body()
    local body = ngx.req.get_body_data() or ""
    local ok, req = pcall(cjson.decode, body)
    if not ok or not req then
        ngx.status = 400
        admin_security.audit(principal, "invalid_json", "-", "denied", "-", "-")
        ngx.say(cjson.encode({error="Invalid JSON"}))
        return
    end

    local valid, validation_err = admin_security.validate_payload(req, #body)
    if not valid then
        ngx.status = validation_err == "mutation body too large" and 413 or 400
        admin_security.audit(principal,
                             type(req) == "table" and req.action or "-",
                             type(req) == "table" and mutation_target(req) or "-",
                             "denied", "-", validation_err)
        ngx.say(cjson.encode({ok=false, error=validation_err}))
        return
    end

    local red, err = pool.get()
    if not red then
        ngx.status = 500
        admin_security.audit(principal, req.action or "-", mutation_target(req),
                             "redis_error", "-", "-")
        ngx.say(cjson.encode({error="Redis: "..tostring(err)}))
        return
    end

    local action = req.action
    local result = {}
    local before = mutation_before(red, req)

    if action == "wl_ip_add" and req.ip then
        red:set("wl:" .. req.ip, "1")
        red:del("ban:" .. req.ip)
        red:del("ban:manual:" .. req.ip)
        result = {ok=true, msg="IP "..req.ip.." whitelisted & unbanned"}

    elseif action == "wl_ip_del" and req.ip then
        red:del("wl:" .. req.ip)
        result = {ok=true, msg="IP "..req.ip.." removed from whitelist"}

    elseif action == "unban_ip" and req.ip then
        red:del("ban:" .. req.ip)
        red:del("ban:manual:" .. req.ip)
        red:del("rep:" .. req.ip)
        result = {ok=true, msg="IP "..req.ip.." unbanned"}

    elseif action == "unban_actor" then
        local cleared, err = require("antibot.admin.actor_bans").clear(red, req.host, req.id)
        result = {ok=cleared ~= nil, msg=err or "Actor unbanned on selected host"}

    elseif action == "unban_id" and req.id then
        local id = req.id
        local host_count = clear_network_identity(red, id)
        red:del("risk:"     .. id)
        red:del("verified:" .. id)
        result = {ok=true, msg="Identity "..id:sub(1,16)..
            "... unbanned & cleared ("..host_count.." host seals)"}

    elseif action == "wl_id" and req.id then
        local id = req.id
        red:set("wl:id:"   .. id, "1")   -- persistent identity whitelist (ban_store checks this)
        local host_count = clear_network_identity(red, id)
        red:del("risk:"    .. id)
        result = {ok=true, msg="Identity "..id:sub(1,16)..
            "... whitelisted (persistent) & cleared ("..host_count.." host seals)"}

    elseif action == "wl_url_add" and req.prefix then
        local prefix = req.prefix
        red:sadd("wl:url_set", prefix)
        local members = red:smembers("wl:url_set") or {}
        red:set("wl:url_list", table.concat(members, "\n"))
        result = {ok=true, msg="URL prefix '"..prefix.."' whitelisted"}

    elseif action == "wl_url_del" and req.prefix then
        local prefix = req.prefix
        red:srem("wl:url_set", prefix)
        local members = red:smembers("wl:url_set") or {}
        red:set("wl:url_list", table.concat(members, "\n"))
        result = {ok=true, msg="URL prefix '"..prefix.."' removed"}

    elseif action == "ua_add" and req.pattern then
        local pat = req.pattern
        red:sadd("badbot:ua_custom_set", pat)
        red:del("badbot:ua_patterns")
        result = {ok=true, msg="Bad bot pattern '"..pat.."' added. Cache cleared."}

    elseif action == "ua_del" and req.pattern then
        local pat = req.pattern
        red:srem("badbot:ua_custom_set", pat)
        red:del("badbot:ua_patterns")
        result = {ok=true, msg="Pattern '"..pat.."' removed. Cache cleared."}

    elseif action == "goodbot_dns_add" and req.name and req.suffixes then
        -- TTL 7 ngày, KHÔNG phải `SET` trần (2026-08-31). Hai lý do:
        --   1. TTL là dấu vết nguồn gốc — `core/goodbot_seed.lua` nhận ra khoá
        --      có hạn là "người vận hành đặt tạm" và chừa lại, còn khoá không
        --      hạn là của chính nó và ghi đè bằng `goodbot.json`. Không có TTL
        --      thì mục thêm tay CHE VĨNH VIỄN file, và git không sửa lại được.
        --   2. Hết hạn ⇒ lượt reload kế tiếp kéo về đúng nội dung trong git ⇒
        --      buộc bản vá lâu dài phải vào file, thay vì nằm lại trên một máy.
        red:setex("goodbot:dns:" .. req.name:lower(), GOODBOT_MANUAL_TTL, req.suffixes)
        result = {ok=true, msg="Good bot DNS (tạm 7 ngày): "..req.name.." → "..req.suffixes
                              .." — nhớ đưa vào core/data/goodbot.json"}

    elseif action == "goodbot_dns_del" and req.name then
        red:del("goodbot:dns:" .. req.name:lower())
        result = {ok=true, msg="Good bot DNS removed: "..req.name}

    -- `asn_type_set`/`asn_type_del` ĐÃ GỠ (2026-08-31). Chúng ghi `asn:type:<n>`,
    -- mà khoá đó chảy vào `ctx.ip_net_type` và DỪNG Ở ĐÓ — không module nào đọc
    -- (trục `ip_score` đã gỡ end-to-end, quyết định đúng: iCloud
    -- Private Relay / Zscaler / VPN doanh nghiệp khiến "datacenter = đáng ngờ"
    -- thành máy sinh FP). Nút bấm báo thành công rồi không đổi một điểm nào.
    --
    -- Tệ hơn "vô dụng": admin ghi KHÔNG TTL, mà `threat_feed_sync.sh:251` lại
    -- `continue` khi thấy `asn:type:<n>` tồn tại — `continue` đó nhảy qua CẢ
    -- dòng ghi `rep:asn:<n>` ngay dưới. `rep:asn:` mới là thứ sống (trọng số 35
    -- qua `intelligence/threat/asn_reputation.lua`). Nên đánh dấu tay một ASN là
    -- "datacenter" lại GỠ MẤT hình phạt datacenter của chính nó — ngược hẳn ý
    -- định người bấm, im lặng, vĩnh viễn.
    --
    -- Ba nhu cầu khai báo ASN có thật đều đã giải bằng hardcode đi qua git:
    --   ISP tiêu dùng bị gắn nhầm  → MANUAL_OVERRIDE_RESIDENTIAL (xoá rep:asn:)
    --   datacenter VN feed không biết → VN_DATACENTER_ASNS
    --   good bot trên ASN mới        → goodbot:asn: qua core/data/goodbot.json
    -- Không cái nào dùng `asn:type:`. ĐỪNG dựng lại panel này.

    elseif action == "ja3_allow" and req.hash then
        red:set("ja3:allow:" .. req.hash, "1")
        result = {ok=true, msg="JA3 "..req.hash:sub(1,8).."... added to allowlist"}

    -- "Suspect", KHONG phai "Block" — nut nay truoc day ghi "Block" trong khi
    -- duong di that su la: ja3_allowlist dat `ja3_allowlist_miss = 1.0`, trong
    -- so 50, ma challenge bat dau o 55 va block o 80. Mot minh no chi toi
    -- monitor. Panel noi mot dang, he thong lam mot dang khac.
    --
    -- QUYET DINH (2026-09-06): giu nguyen muc 50, doi TEN cho dung — chu KHONG
    -- nang thanh chan cung. Mot JA3 la van tay cua MOT BAN DUNG trinh duyet;
    -- hang trieu nguoi dung chung mot hash. Chan cung theo JA3 la quy toi tap
    -- the, dung thu ma `ip_shared` va `canvas_change` sinh ra de chong. Khoa
    -- Redis van la `ja3:block:` de khong pha `scan_keys` va cac ban ghi dang co.
    elseif action == "ja3_block" and req.hash then
        red:set("ja3:block:" .. req.hash, "1")
        result = {ok=true, msg="JA3 "..req.hash:sub(1,8).."... danh dau nghi ngo (+50 diem, KHONG phai chan cung)"}

    elseif action == "ja3_remove" and req.hash then
        red:del("ja3:allow:" .. req.hash)
        red:del("ja3:block:" .. req.hash)
        result = {ok=true, msg="JA3 "..req.hash:sub(1,8).."... removed"}

    elseif action == "ua_sync" then
        local ok2 = os.execute(
            "bash /usr/local/openresty/nginx/conf/scripts/ua_sync.sh > " ..
            "/var/log/ua_sync.log 2>&1 &")
        result = {ok=true, msg="UA sync triggered. Check /var/log/ua_sync.log"}

    else
        result = {ok=false, msg="Unknown action: "..(action or "nil")}
        ngx.status = 400
    end

    pool.put(red)
    admin_security.audit(principal, action or "-", mutation_target(req),
                         result.ok and "ok" or "rejected", before,
                         result.msg or result.error or "-")
    ngx.say(cjson.encode(result))
end

local function render_data()
    ngx.header["Content-Type"] = "application/json; charset=utf-8"

    local red, err = pool.get()
    if not red then
        ngx.say(cjson.encode({error="Redis: "..tostring(err)}))
        return
    end

    -- `ban:*` là mẫu DUY NHẤT được nới trần: bảng Bans có phân trang nên con số
    -- tổng phải thật, không được là cỡ trang trá hình. Mỗi IP bị cấm sinh tới 2
    -- khoá (`ban:<ip>` + `ban:hit:<ip>`), identity thêm `ban:age:<id>` — nên
    -- 1.884 IP đang cấm đã ngốn quá 5.000 khoá cũ.
    -- 800 vòng × COUNT 1000 ≈ 800.000 khoá soi được, trên `DBSIZE` đo được
    -- 331.906 (2026-08-10) ⇒ biên gấp 2,4 lần. Đừng hạ sát nút: `COUNT` chỉ là
    -- GỢI Ý, Redis có quyền trả ít hơn mỗi vòng, nên "vòng × COUNT" là cận
    -- trên lạc quan chứ không phải bảo đảm. Chạm trần thì `truncated` bật và
    -- error.log có dòng WARN — đó là lúc nới tiếp.
    local ban_keys  = scan_keys(red, "ban:*",     40000, 800)
    local actor_keys = scan_keys(red, "q2:*", 2000, 100)
    local actor_rows, actor_error = require("antibot.admin.actor_bans").list(red, actor_keys)
    local rep_keys  = scan_keys(red, "rep:*",       500)
    local risk_keys = scan_keys(red, "risk:*",     5000)
    -- `rep:*` chỉ dùng để lấy 20 dòng mẫu cho tab Threats (vòng lặp dưới break
    -- ở 20). Quét 5000 khoá để lấy 20 là lãng phí thuần tuý — feed nạp hàng
    -- trăm nghìn khoá `rep:` nên mọi giới hạn đều là mẫu, không phải "top".
    -- 500 giữ nguyên tính chất mẫu với 1/10 chi phí.
    -- (`rl:*` từng được quét ở đây cho thẻ "Rate Abusers" — đã gỡ, xem HTML.)
    local wl_ip_keys = scan_keys(red, "wl:*",      1000)
    -- (`nonce:*` từng được quét cho thẻ "Pending Challenge" — đã gỡ. Số nonce
    --  chưa giải tại một thời điểm không nói lên điều gì mà "Challenge hôm nay"
    --  cộng "Phiên đã xác minh" chưa nói rõ hơn.)
    local verified_keys = scan_keys(red, "verified:*", 500)
    local today_key = os.date("%Y%m%d")

    -- ── Danh sách domain của hôm nay ─────────────────────────────────────
    -- Chỉ mục `stat:hosts:<ngày>` do async/logger.lua dựng. SCAN `stat:*` giờ
    -- chỉ còn là ĐƯỜNG LÙI cho ngày deploy đầu tiên — mọi số liệu thống kê đọc
    -- đích danh từ danh sách này, không qua SCAN nữa.
    --
    -- Vì sao bắt buộc phải bỏ SCAN ở đây: mỗi domain sinh ~50-60 khoá stat mỗi
    -- ngày, nên `limit` cắt giữa chừng theo thứ tự bucket. Với bảng Domain nó
    -- cho ra Total=21.297/Clean=0; với tab Devices nó còn tệ hơn — tử số
    -- (`ibd_<nhóm>_<ý định>`) và mẫu số (`dev_<nhóm>`) là các KHOÁ RIÊNG, bị
    -- cắt ĐỘC LẬP nhau, nên tỷ lệ vọt lên **Human 114%** dù về mặt ghi log
    -- chúng luôn tăng cùng nhau đúng 1:1.
    local host_set = red:smembers("stat:hosts:" .. today_key)
    if not host_set or host_set == ngx.null then host_set = {} end
    if #host_set == 0 then
        local seen = {}
        -- Mẫu khớp ĐỦ BA phần để `stat:hosts:<ngày>` (hai phần) không bị đọc
        -- nhầm thành một domain tên "hosts".
        for _, k in ipairs(scan_keys(red, "stat:*:" .. today_key, 5000)) do
            local h = k:match("^stat:([^:]+):[^:]+:%d+$")
            if h and not seen[h] then
                seen[h] = true
                table.insert(host_set, h)
            end
        end
    end

    local ban_ctx_keys  = scan_keys(red, "ban_ctx:*",  500)
    local ua_count     = red:get("badbot:ua_count") or "0"
    local ua_sync_time = red:get("badbot:ua_sync_time") or "never"
    local ua_custom    = red:smembers("badbot:ua_custom_set") or {}

    local function is_ipv4(s)
        return s ~= "" and s:match("^%d+%.%d+%.%d+%.%d+$") ~= nil
    end
    local function is_identity(s)
        return s ~= "" and #s == 32 and s:match("^[0-9a-f]+$") ~= nil
    end

    -- ── Danh sách ban ────────────────────────────────────────────────────
    -- Bản cũ đọc TUẦN TỰ: mỗi mục 3-4 lệnh `red:get`/`red:ttl` riêng lẻ, mỗi
    -- lệnh một round-trip. Với 1.884 IP đang cấm thì là ~7.500 round-trip cho
    -- một lần tải trang — không dùng được, và đó chính là lý do có cái `break`
    -- ở 50. Cái trần đó rồi lại bị đem hiển thị như thể là tổng.
    --
    -- Nay đọc theo LÔ: một pipeline cho IP, một cho identity ⇒ 2 round-trip
    -- bất kể bao nhiêu mục. Nhờ vậy mới đủ dữ liệu cho phân trang thật.
    --
    -- Show entry nếu còn ý nghĩa:
    --   ACTIVE (đang enforce) → luôn show
    --   IDLE + TTL >= 60s     → vẫn trong thời gian ban → show với badge IDLE
    --   IDLE + TTL < 60s      → sắp expire + không enforce → ẩn khỏi bảng
    --   PERMANENT (TTL = -1)  → show (không bao giờ hết hạn)
    --
    -- `ban:hit:*` và `ban:age:*` tự bị loại vì không khớp is_ipv4/is_identity.
    -- Đo thật 2026-08-10 trên cloud28-246: 6.623 IP + 10.630 identity đang bị
    -- cấm. Con số 5.000 đặt trước đó là sizing theo một mẫu chưa đo (1.884) —
    -- đúng loại "hằng số cỡ trang trá hình" mà chính đợt sửa này đi dọn.
    -- 20.000 để dôi cho tăng trưởng; chạm trần thì `ban_detail_capped` bật.
    -- Vì sao tích tụ tới cỡ đó: `cfg.ttl.ban_steps` bậc cuối là 2.592.000s =
    -- 30 NGÀY, nên tổng luôn xấp xỉ "dòng vào mỗi ngày × 30".
    local BAN_DETAIL_MAX = 20000

    local ip_cands, id_cands = {}, {}
    for _, k in ipairs(ban_keys) do
        local v = k:gsub("^ban:", "")
        if     is_ipv4(v)     then table.insert(ip_cands, v)
        elseif is_identity(v) then table.insert(id_cands, v) end
    end
    -- Tổng THẬT (đếm chuỗi thuần, không chạm Redis) — độc lập với việc lấy
    -- chi tiết bên dưới có bị cắt hay không.
    local ban_ip_count, ban_id_count = #ip_cands, #id_cands

    local function trim(t, n)
        while #t > n do table.remove(t) end
    end
    trim(ip_cands, BAN_DETAIL_MAX)
    trim(id_cands, BAN_DETAIL_MAX)

    local function val_of(x)
        if x == nil or x == ngx.null then return nil end
        return x
    end

    local ban_ip_list, ban_id_list = {}, {}
    local ban_ip_hidden_count, ban_id_hidden_count = 0, 0

    if #ip_cands > 0 then
        red:init_pipeline()
        for _, v in ipairs(ip_cands) do
            red:ttl("ban:" .. v)
            red:get("ban:hit:" .. v)
            red:get("rep:" .. v)
            red:get("ip_risk:" .. v)
        end
        local res = red:commit_pipeline()
        if res then
            for i, v in ipairs(ip_cands) do
                local b        = (i - 1) * 4
                local ttl      = tonumber(res[b + 1]) or -1
                local hit      = val_of(res[b + 2])
                local status   = (hit and hit ~= "") and "active" or "idle"
                local last_hit = tonumber(hit) or 0
                if status ~= "active" and ttl > 0 and ttl < 60 then
                    ban_ip_hidden_count = ban_ip_hidden_count + 1
                else
                    table.insert(ban_ip_list, {
                        ip      = v,
                        rep     = tonumber(val_of(res[b + 3])) or 0,
                        ip_risk = tonumber(val_of(res[b + 4])) or 0,
                        ttl     = ttl > 0 and (math.floor(ttl / 60) .. "m") or "perm",
                        ttl_sec = ttl,
                        status  = status,
                        last_hit = last_hit > 0 and time_ago(last_hit) or "-",
                    })
                end
            end
        end
    end

    -- Bảng Bans CHỈ vẽ identity nào có IP cũng đang bị cấm (nó lồng identity
    -- dưới dòng IP). Trước đây cả 10.630 bản ghi vẫn được gửi xuống rồi bị
    -- trình duyệt vứt — vài MB mỗi 60 giây cho thứ không bao giờ hiện.
    -- Lọc ngay tại đây. Số bị loại vẫn được đếm và báo ra, không im lặng.
    local ip_banned = {}
    for _, r in ipairs(ban_ip_list) do ip_banned[r.ip] = true end
    local ban_id_orphan = 0

    if #id_cands > 0 then
        red:init_pipeline()
        for _, v in ipairs(id_cands) do
            red:ttl("ban:" .. v)
            red:get("ban:hit:" .. v)
            red:get("risk:" .. v)
            red:get("ban_ctx:" .. v)
        end
        local res = red:commit_pipeline()
        if res then
            for i, v in ipairs(id_cands) do
                local b        = (i - 1) * 4
                local ttl      = tonumber(res[b + 1]) or -1
                local hit      = val_of(res[b + 2])
                local status   = (hit and hit ~= "") and "active" or "idle"
                local last_hit = tonumber(hit) or 0
                if status ~= "active" and ttl > 0 and ttl < 60 then
                    ban_id_hidden_count = ban_id_hidden_count + 1
                else
                    local dev, ua_short, ip_addr, bs = "?", "", "", 0
                    local ctx_raw = val_of(res[b + 4])
                    if ctx_raw then
                        local ok3, obj = pcall(cjson.decode, ctx_raw)
                        if ok3 and obj then
                            dev     = obj.device_type or "?"
                            ip_addr = obj.ip          or ""
                            bs      = obj.bot_score   or 0
                            ua_short = (obj.ua or ""):sub(1, 60)
                        end
                    end
                    if not ip_banned[ip_addr] then
                        ban_id_orphan = ban_id_orphan + 1
                        goto next_id
                    end
                    table.insert(ban_id_list, {
                        id      = v,
                        risk    = tonumber(val_of(res[b + 3])) or 0,
                        ttl     = ttl > 0 and (math.floor(ttl / 60) .. "m") or "perm",
                        ttl_sec = ttl,
                        device  = dev, ua = ua_short, ip = ip_addr, bot_score = bs,
                        status  = status,
                        last_hit = last_hit > 0 and time_ago(last_hit) or "-",
                    })
                end
                ::next_id::
            end
        end
    end

    table.sort(ban_ip_list,  function(a,b) return math.max(a.rep,a.ip_risk) > math.max(b.rep,b.ip_risk) end)
    table.sort(ban_id_list,  function(a,b) return a.risk > b.risk end)

    local high_risk = {}
    for _, k in ipairs(risk_keys) do
        local fp  = k:gsub("^risk:", "")
        local val = tonumber(red:get(k)) or 0
        if val >= 0.5 then
            table.insert(high_risk, {id=fp, risk=val})
        end
        if #high_risk >= 15 then break end
    end
    table.sort(high_risk, function(a,b) return a.risk > b.risk end)

    local rep_ips = {}
    for _, k in ipairs(rep_keys) do
        local key = k:gsub("^rep:", "")
        if not key:find(":", 1, true) and is_ipv4(key) then
            local val = tonumber(red:get(k)) or 0
            if val > 0 then
                table.insert(rep_ips, {ip=key, score=val})
            end
        end
        if #rep_ips >= 20 then break end
    end
    table.sort(rep_ips, function(a,b) return a.score > b.score end)

    -- "Rate Abusers" ĐÃ GỠ. Ba lý do, theo thứ tự quan trọng:
    --   1. Nó gần như luôn rỗng, và rỗng vì lý do CẤU TRÚC chứ không phải vì
    --      hệ thống sạch: `rl:<ip>` chỉ sống 60 giây, còn kẻ lạm dụng nặng
    --      nhất đã bị `l7/ban/ip_ban_check` chặn ở cửa TRƯỚC khi tầng l7 kịp
    --      đếm ⇒ đúng nhóm cần thấy thì không bao giờ xuất hiện ở đây.
    --   2. Mẫu lấy từ SCAN 2000 khoá theo thứ tự bucket, nên kể cả khi có kẻ
    --      vượt 100 req/phút thì cũng dễ nằm ngoài mẫu.
    --   3. Nội dung trùng tab Bans/Threats — nơi đã có bằng chứng đầy đủ hơn.
    local wl_ips = {}
    for _, k in ipairs(wl_ip_keys) do
        if k:match("^wl:%d+%.%d+%.%d+%.%d+$") then
            table.insert(wl_ips, (k:gsub("^wl:", "")))
        end
    end

    local wl_urls = {}
    local url_members = red:smembers("wl:url_set") or {}
    for _, u in ipairs(url_members) do
        table.insert(wl_urls, u)
    end
    table.sort(wl_urls)

    local last_sync  = red:get("threat:last_sync") or "-"
    local stats_raw  = red:get("threat:stats")
    local tsync      = {ip_loaded=0, asn_loaded=0, last_sync=last_sync}
    if stats_raw then
        local ok2, obj = pcall(cjson.decode, stats_raw)
        if ok2 then
            tsync.ip_loaded  = obj.ip or 0
            -- 2026-08-31 — TRƯỚC ĐÂY đọc `obj.asn`, mà `threat_feed_sync.sh:365`
            -- ghi ra `{"ip":…,"asn_rep":…,"asn_type":…}`. Không có trường `asn`
            -- ⇒ `or 0` ⇒ ô "ASNs Loaded" **luôn hiện 0** kể từ khi có nó. Trông
            -- như số liệu vô nghĩa nên không ai buồn hỏi.
            --
            -- Giá của việc để nó hỏng: hôm nay phát hiện hai máy chạy bản
            -- threat_feed_sync.sh đời cũ, chỉ nạp 27 ASN thay vì 53.610 — tức
            -- `asn_rep` (trọng số 35) gần như mù suốt nhiều ngày. Nếu ô này
            -- chạy đúng thì nó đã hiện 27 cạnh 53.610 và lộ ra trong một cái
            -- liếc, thay vì phải lần từ log.
            --
            -- Chỉ hiện `asn_rep`. `asn_type` cố tình BỎ: khoá `asn:type:` không
            -- ảnh hưởng quyết định nào (xem nhánh action đã gỡ), hiện nó ra chỉ
            -- là dựng lại đúng thứ vừa dọn đi.
            tsync.asn_loaded = obj.asn_rep or 0
        end
    end

    local today = os.date("%Y%m%d")
    local domain_map = {}

    local device_map = {}  -- global across all domains
    local intent_map      = {}  -- bot vs human vs ambiguous
    local intent_by_device = {}  -- intent per device group

    -- ── Nhóm client + ý định: đọc ĐÍCH DANH, không qua SCAN ─────────────
    -- Tên khoá con là hữu hạn và biết trước, nên liệt kê được. Cái giá của
    -- việc liệt kê (phải sửa ở đây khi thêm nhóm/ý định mới) rẻ hơn nhiều so
    -- với cái giá của SCAN: tử số và mẫu số bị cắt độc lập ⇒ **Human 114%**.
    -- `verified` + `gate` KHÔNG phải loại thiết bị — chúng là hai lối đi mà
    -- `device_classifier` (STEPS_COMMON bước 10) không được chạy: cookie
    -- fast-path return trước cả STEPS_COMMON, còn ip_ban_check/fleet_check_block
    -- exit sớm hơn. Trước đây cả hai bị dồn vào "unknown" nên ô đó vừa to vừa
    -- vô nghĩa (người thật đã giải PoW nằm chung với lệnh chặn ở cửa).
    local DEV_GROUPS  = {"desktop","mobile","tablet","crawler","tool","unknown","no_ua","verified","gate"}
    local INTENTS     = {"human","goodbot","watch","bot"}
    -- Đúng bộ action mà logger ghi khoá riêng (mọi action khác `allow`).
    -- `allow` cố tình KHÔNG có khoá — nó là phần dư, và phần dư đó mới là Clean.
    local ACTIONS     = {"monitor","throttled","challenge","block"}

    local dev_fields = {}      -- tên khoá con cần đọc cho MỖI host
    for _, g in ipairs(DEV_GROUPS) do
        table.insert(dev_fields, {kind="dev_total",  key="dev_"..g, g=g})
        for _, a in ipairs(ACTIONS) do
            table.insert(dev_fields, {kind="dev_act", key="dev_"..g.."_"..a, g=g, a=a})
        end
        for _, ig in ipairs(INTENTS) do
            table.insert(dev_fields, {kind="ibd", key="ibd_"..g.."_"..ig, g=g, i=ig})
        end
    end
    for _, ig in ipairs(INTENTS) do
        table.insert(dev_fields, {kind="int_total", key="intent_"..ig, i=ig})
        for _, a in ipairs(ACTIONS) do
            table.insert(dev_fields, {kind="int_act", key="intent_"..ig.."_"..a, i=ig, a=a})
        end
    end

    -- Khởi tạo ĐỦ mọi ô về 0. Nhờ vậy nhóm không có lưu lượng vẫn hiện thành
    -- dòng "0" thay vì biến mất khỏi bảng — vắng mặt và bằng không là hai
    -- thông tin khác nhau.
    for _, g in ipairs(DEV_GROUPS) do
        device_map[g]       = {total=0, monitor=0, throttled=0, challenge=0, block=0}
        intent_by_device[g] = {bot=0, human=0, watch=0, goodbot=0}
    end
    for _, ig in ipairs(INTENTS) do
        intent_map[ig] = {total=0, monitor=0, throttled=0, challenge=0, block=0}
    end

    if #host_set > 0 then
        red:init_pipeline()
        for _, h in ipairs(host_set) do
            for _, f in ipairs(dev_fields) do
                red:get("stat:" .. h .. ":" .. f.key .. ":" .. today)
            end
        end
        local res = red:commit_pipeline()
        if res then
            local i = 0
            for _ = 1, #host_set do
                for _, f in ipairs(dev_fields) do
                    i = i + 1
                    local v = res[i]
                    local n = (v ~= nil and v ~= ngx.null) and (tonumber(v) or 0) or 0
                    if n > 0 then
                        if     f.kind == "dev_total" then device_map[f.g].total = device_map[f.g].total + n
                        elseif f.kind == "dev_act"   then device_map[f.g][f.a]  = device_map[f.g][f.a]  + n
                        elseif f.kind == "ibd"       then intent_by_device[f.g][f.i] = intent_by_device[f.g][f.i] + n
                        elseif f.kind == "int_total" then intent_map[f.i].total = intent_map[f.i].total + n
                        elseif f.kind == "int_act"   then intent_map[f.i][f.a]  = intent_map[f.i][f.a]  + n
                        end
                    end
                end
            end
        end
    end

    -- `throttled` PHẢI có mặt: logger đếm nó vào `req` như mọi action khác,
    -- nhưng trước đây bảng không có cột nào cho nó ⇒ Total luôn lớn hơn tổng
    -- bốn cột còn lại mà không giải thích được. Trên cloud28-246 ngày
    -- 2026-08-10 nó là 14.674/187.647 = 7,8% lưu lượng — không phải sai số làm
    -- tròn, mà là một cột bị thiếu.
    local DOMAIN_FIELDS = {"req", "allow", "monitor", "throttled", "challenge", "block"}
    if #host_set > 0 then
        red:init_pipeline()
        for _, h in ipairs(host_set) do
            for _, f in ipairs(DOMAIN_FIELDS) do
                red:get("stat:" .. h .. ":" .. f .. ":" .. today)
            end
        end
        local res = red:commit_pipeline()
        if res then
            local i = 0
            for _, h in ipairs(host_set) do
                -- Gộp `www.example.com` vào `example.com`: cùng một site, cùng
                -- một server block (server_name khai cả hai). Tách đôi chỉ bắt
                -- người đọc tự cộng nhẩm.
                local key = (h:gsub("^www%.", ""))
                local d = domain_map[key]
                if not d then
                    d = {req=0, allow=0, monitor=0, throttled=0,
                         challenge=0, block=0}
                    domain_map[key] = d
                end
                for _, f in ipairs(DOMAIN_FIELDS) do
                    i = i + 1
                    local v = res[i]
                    if v ~= nil and v ~= ngx.null then
                        -- CỘNG DỒN, không gán: sau khi gộp www thì mỗi ô nhận
                        -- số liệu từ hai host.
                        d[f] = d[f] + (tonumber(v) or 0)
                    end
                end
            end
        end
    end

    -- Tổng hôm nay, cộng từ domain_map (đã chính xác từ khi bỏ SCAN cho bảng
    -- Domain). Đây là con số DUY NHẤT ở Overview không lặp lại tab nào: tab
    -- Domains chỉ liệt kê từng dòng, không có hàng tổng.
    local today_tot = {req=0, allow=0, monitor=0, throttled=0, challenge=0, block=0}
    for _, s in pairs(domain_map) do
        for _, f in ipairs(DOMAIN_FIELDS) do
            today_tot[f] = today_tot[f] + (s[f] or 0)
        end
    end

    -- ── Chuỗi 7 ngày cho biểu đồ Overview ───────────────────────────────
    -- Khoá `stat:*` có TTL 7 ngày (async/logger.lua) nên 7 là ĐÚNG cửa sổ dữ
    -- liệu còn tồn tại — xin nhiều hơn chỉ ra cột rỗng.
    --
    -- Dùng danh sách host của HÔM NAY cho cả 7 ngày, không đọc
    -- `stat:hosts:<ngày cũ>`: chỉ mục đó mới có từ 2026-08-10 nên các ngày
    -- trước chưa có. Tập domain trên một máy shared hosting gần như đứng yên,
    -- nên sai số chỉ nằm ở domain vừa tạo/vừa xoá trong tuần — chấp nhận được,
    -- và tự hết sau 7 ngày.
    local daily = {}
    if #host_set > 0 then
        local days = {}
        for back = 6, 0, -1 do
            table.insert(days, os.date("%Y%m%d", os.time() - back * 86400))
        end
        red:init_pipeline()
        for _, dkey in ipairs(days) do
            for _, h in ipairs(host_set) do
                for _, f in ipairs(DOMAIN_FIELDS) do
                    red:get("stat:" .. h .. ":" .. f .. ":" .. dkey)
                end
            end
        end
        local res = red:commit_pipeline()
        if res then
            local i = 0
            for _, dkey in ipairs(days) do
                local row = {day = dkey:sub(7, 8) .. "/" .. dkey:sub(5, 6),
                             req=0, allow=0, monitor=0, throttled=0,
                             challenge=0, block=0}
                for _ = 1, #host_set do
                    for _, f in ipairs(DOMAIN_FIELDS) do
                        i = i + 1
                        local v = res[i]
                        if v ~= nil and v ~= ngx.null then
                            row[f] = row[f] + (tonumber(v) or 0)
                        end
                    end
                end
                table.insert(daily, row)
            end
        end
    end

    -- Build device stats list. Dùng lại DEV_GROUPS ở trên thay vì khai một
    -- danh sách thứ hai cùng nội dung — hai bản sao thì sớm muộn cũng lệch.
    local device_stats = {}
    for _, g in ipairs(DEV_GROUPS) do
        local s = device_map[g] or {total=0, monitor=0, throttled=0, challenge=0, block=0}
        -- Cột cũ tên "Cho qua" chứ không phải "Clean" là CÓ LÝ DO: nó là hiệu
        -- `total - block - challenge`, tức gộp cả `monitor` (cho đi nhưng đã
        -- ghi sổ) lẫn `throttled` (429 — bị từ chối). Gọi hiệu đó là "sạch" thì
        -- sai. Nay `monitor`/`throttled` có khoá riêng nên phần dư mới đúng
        -- nghĩa `allow`, và tên "Clean" mới trung thực — cùng nghĩa với Overview.
        local clean = math.max(0, s.total - s.monitor - s.throttled
                                          - s.challenge - s.block)
        table.insert(device_stats, {
            group     = g,
            total     = s.total,
            clean     = clean,
            monitor   = s.monitor,
            throttled = s.throttled,
            challenge = s.challenge,
            block     = s.block,
        })
    end

    local domain_list = {}
    for host, s in pairs(domain_map) do
        table.insert(domain_list, {
            host=host, req=s.req, allow=s.allow, monitor=s.monitor,
            throttled=s.throttled, challenge=s.challenge, block=s.block,
        })
    end
    table.sort(domain_list, function(a,b) return a.req > b.req end)

    local ban_ctx_list = {}
    for _, k in ipairs(ban_ctx_keys) do
        local key = (k:gsub("^ban_ctx:", ""))
        if key:match("^%d+%.%d+%.%d+%.%d+$") then
            local raw = red:get(k)
            if raw then
                local ok2, obj = pcall(cjson.decode, raw)
                if ok2 and obj then
                    local ttl_left = red:ttl(k)
                    table.insert(ban_ctx_list, {
                        ip       = key,
                        identity = obj.identity or "",
                        domain   = obj.domain   or "?",
                        score    = obj.score     or 0,
                        action   = obj.action    or "block",
                        ttl      = ttl_left > 0 and (math.floor(ttl_left/60).."m") or "perm",
                    })
                end
            end
        end
        if #ban_ctx_list >= 50 then break end
    end
    table.sort(ban_ctx_list, function(a,b) return a.score > b.score end)

    -- Good bot DNS registry
    local goodbot_keys = scan_keys(red, "goodbot:dns:*", 200)
    -- `ttl` phân biệt nguồn gốc, không phải trang trí: -1 = seed ghi từ
    -- `core/data/goodbot.json` (nguồn chuẩn, git quản); >= 0 = ai đó thêm tay
    -- qua panel và nó sẽ tự hết hạn. Không hiện ra thì hai loại trông y hệt
    -- nhau, và người xem không biết mục nào sắp biến mất.
    local goodbot_dns = {}
    for _, k in ipairs(goodbot_keys) do
        local name = k:gsub("^goodbot:dns:", "")
        local suffixes = red:get(k) or ""
        local ttl = tonumber(red:ttl(k)) or -1
        table.insert(goodbot_dns, {name=name, suffixes=suffixes, ttl=ttl})
    end
    table.sort(goodbot_dns, function(a,b) return a.name < b.name end)

    -- (Bảng "ASN Type Overrides" đã gỡ — xem chú thích ở nhánh action. Cùng lúc
    --  bỏ luôn `scan_keys(red, "asn:type:*", 500)`: quét 500 khoá mỗi lần tải
    --  trang để dựng một bảng không ảnh hưởng quyết định nào.)

    -- JA3 overrides
    local ja3_allow_keys = scan_keys(red, "ja3:allow:*", 200)
    local ja3_block_keys = scan_keys(red, "ja3:block:*", 200)
    local ja3_list = {}
    for _, k in ipairs(ja3_allow_keys) do
        table.insert(ja3_list, {hash=k:gsub("^ja3:allow:",""), status="allow"})
    end
    for _, k in ipairs(ja3_block_keys) do
        table.insert(ja3_list, {hash=k:gsub("^ja3:block:",""), status="block"})
    end

    -- Unknown UA samples để debug
    local ua_unknown_samples = red:lrange("stat:ua_unknown_sample", 0, 19) or {}

    -- Fleet detection candidates: read /24 flags + scores from Redis.
    -- MUST run before pool.put(red) — connection used below.
    local fleet_candidates = {}
    do
        local flag_keys = scan_keys(red, "fl:flag:24:*", 500)
        for _, fkey in ipairs(flag_keys) do
            local cidr = fkey:gsub("^fl:flag:24:", "")
            local status = red:get(fkey)
            if status and status ~= ngx.null then
                local score      = tonumber(red:get("fl:score:24:" .. cidr)) or 0
                local fp_poverty = tonumber(red:get("fl:axis:fp:"    .. cidr)) or 0
                local path_conv  = tonumber(red:get("fl:axis:path:"  .. cidr)) or 0
                local cookie_vac = tonumber(red:get("fl:axis:ck:"    .. cidr)) or 0
                local hits       = tonumber(red:get("fl:last:hits:"  .. cidr)) or 0
                local d_ips      = tonumber(red:get("fl:last:ips:"   .. cidr)) or 0
                local d_fp       = tonumber(red:get("fl:last:fp:"    .. cidr)) or 0
                local first_seen = tonumber(red:get("fl:first:"      .. cidr)) or 0
                table.insert(fleet_candidates, {
                    cidr             = cidr,
                    status           = status,
                    score            = score,
                    fp_poverty       = fp_poverty,
                    path_convergence = path_conv,
                    cookie_vacuum    = cookie_vac,
                    hits             = hits,
                    distinct_ips     = d_ips,
                    distinct_fp      = d_fp,
                    first_seen       = first_seen,
                })
            end
        end
        table.sort(fleet_candidates, function(a, b) return a.score > b.score end)
    end

    -- /16 roll-up flags
    local fleet_rollup_16 = {}
    do
        local rkeys = scan_keys(red, "fl:flag:16:*", 200)
        for _, fkey in ipairs(rkeys) do
            local cidr = fkey:gsub("^fl:flag:16:", "")
            local status = red:get(fkey)
            if status and status ~= ngx.null then
                local sub_count = tonumber(red:get("fl:rollup:count:" .. cidr)) or 0
                local first_seen = tonumber(red:get("fl:first:16:" .. cidr)) or 0
                table.insert(fleet_rollup_16, {
                    cidr        = cidr,
                    status      = status,
                    sub_count   = sub_count,
                    first_seen  = first_seen,
                })
            end
        end
        table.sort(fleet_rollup_16, function(a, b) return a.sub_count > b.sub_count end)
    end

    -- Dynamic blocks (enforce mode only)
    local fleet_dyn_blocks = {}
    do
        local dkeys = scan_keys(red, "fl:dyn:*", 500)
        for _, dkey in ipairs(dkeys) do
            local cidr = dkey:gsub("^fl:dyn:", "")
            local val = red:get(dkey)
            local ttl = red:ttl(dkey)
            if val and val ~= ngx.null then
                table.insert(fleet_dyn_blocks, {
                    cidr = cidr,
                    info = val,
                    ttl  = tonumber(ttl) or 0,
                })
            end
        end
    end

    local fleet_mode = "shadow"
    do
        local ok, cfg_mod = pcall(require, "antibot.core.config")
        if ok and cfg_mod.fleet_detection and cfg_mod.fleet_detection.mode then
            fleet_mode = cfg_mod.fleet_detection.mode
        end
    end

    pool.put(red)

    local function arr(t)
        if not t or #t == 0 then
            return setmetatable({}, cjson.array_mt)
        end
        return t
    end

    ngx.say(cjson.encode({
        summary = {
            ban_total     = #ban_keys,
            -- Tổng THẬT (đếm chuỗi), khác `ban_ip_shown` là số dòng vẽ được.
            ban_ip        = ban_ip_count,
            ban_id        = ban_id_count,
            ban_ip_shown  = #ban_ip_list,
            ban_id_shown  = #ban_id_list,
            -- SCAN `ban:*` chạm trần ⇒ hai con số trên chỉ là CẬN DƯỚI. UI thêm
            -- dấu "≥" thay vì im lặng trình bày chúng như tổng.
            ban_capped    = ban_keys.truncated and true or false,
            ban_ip_hidden = ban_ip_hidden_count,
            ban_id_hidden = ban_id_hidden_count,
            -- Identity bị cấm nhưng IP của nó KHÔNG bị cấm ⇒ bảng không có chỗ
            -- lồng nó vào. Lọc ở server để khỏi gửi thừa, nhưng đếm và báo ra.
            ban_id_orphan = ban_id_orphan,
            ban_detail_capped = (ban_ip_count > BAN_DETAIL_MAX
                                 or ban_id_count > BAN_DETAIL_MAX),
            -- (`risk_total`/`wl_ip_total`/`wl_url_total` đã gỡ cùng các thẻ
            --  Overview tương ứng — số liệu đó thuộc về tab Threats/Whitelist,
            --  nơi đã có danh sách đầy đủ.)
            verified      = #verified_keys,
            -- Cùng bệnh với ban: `verified:*` quét tối đa 500 nên khi vượt
            -- ngưỡng, thẻ sẽ đứng yên ở đúng 500. Đánh dấu để UI thêm "≥".
            verified_capped = verified_keys.truncated and true or false,
        },
        today = today_tot,
        daily = arr(daily),
        ban_ip_list  = arr(ban_ip_list),
        ban_id_list  = arr(ban_id_list),
        actor_bans = arr(actor_rows or {}),
        actor_bans_capped = actor_keys.truncated and true or false,
        actor_bans_error = actor_error or actor_keys.error,
        high_risk    = arr(high_risk),
        rep_ips      = arr(rep_ips),
        wl_ips       = arr(wl_ips),
        -- `wl:` là MIỄN TRỪ TOÀN PHẦN (whitelist.lua:161 → init.lua:162 return
        -- ngay, bỏ qua l7 + detection + enforcement). Soát an ninh trên một
        -- danh sách bị cắt âm thầm là soát hụt mà không biết mình đang hụt.
        wl_capped    = wl_ip_keys.truncated and true or false,
        wl_urls      = arr(wl_urls),
        threat_sync  = tsync,
        domain_stats = arr(domain_list),
        ban_ctx_list = arr(ban_ctx_list),
        ua_info = {
            count     = tonumber(ua_count) or 0,
            sync_time = ua_sync_time,
            custom    = arr(ua_custom),
        },
        goodbot_dns  = arr(goodbot_dns),
        -- Ba cờ dưới đây tồn tại vì 2026-08-31: ba máy cùng dữ liệu hiện ba
        -- danh sách khác nhau và KHÔNG có gì báo là đang nhìn dữ liệu thiếu.
        -- Xem khối chú thích ở `SCAN_COUNT`.
        goodbot_capped = goodbot_keys.truncated and true or false,
        ja3_list     = arr(ja3_list),
        ja3_capped   = (ja3_allow_keys.truncated or ja3_block_keys.truncated)
                       and true or false,
        device_stats         = arr(device_stats),
        ua_unknown_samples   = arr(ua_unknown_samples),
        intent_by_device     = intent_by_device,
        intent_stats         = {
            human   = intent_map["human"],
            goodbot = intent_map["goodbot"],
            bot     = intent_map["bot"],
            watch   = intent_map["watch"],
        },
        fleet_mode       = fleet_mode,
        fleet_candidates = arr(fleet_candidates),
        fleet_rollup_16  = arr(fleet_rollup_16),
        fleet_dyn_blocks = arr(fleet_dyn_blocks),
    }))
end

local function render_dashboard(principal)
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    ngx.header["Cache-Control"] = "no-store"
    ngx.header["X-Antibot-Admin-Role"] = principal.role
    local csrf, csrf_err = admin_security.issue_csrf(principal)
    if csrf then
        local cookie = "ab_admin_csrf=" .. csrf
            .. "; Path=/antibot-admin; Max-Age=900; SameSite=Strict"
        if (ngx.var.scheme or "http") == "https" then cookie = cookie .. "; Secure" end
        ngx.header["Set-Cookie"] = cookie
    else
        ngx.log(ngx.ERR, "[admin] cannot issue CSRF token: ", tostring(csrf_err))
        ngx.header["X-Antibot-CSRF-Status"] = "unavailable"
    end
    ngx.say([[<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AntiBot v4.3.6 — SOC Dashboard</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;min-height:100vh}
.hdr{background:#161b22;border-bottom:1px solid #30363d;padding:14px 24px;display:flex;align-items:center;justify-content:space-between;position:sticky;top:0;z-index:100}
.hdr h1{color:#58a6ff;font-size:18px;font-weight:600}
.badge{font-size:11px;padding:3px 9px;border-radius:20px;border:1px solid #30363d;color:#8b949e}
.badge.live{border-color:#3fb950;color:#3fb950}
.main{padding:20px 24px;max-width:1400px;margin:0 auto}
.tabs{display:flex;gap:4px;margin-bottom:20px;border-bottom:1px solid #30363d;padding-bottom:0}
.tab{padding:8px 16px;cursor:pointer;font-size:13px;color:#8b949e;border-bottom:2px solid transparent;margin-bottom:-1px}
.tab.active{color:#58a6ff;border-color:#58a6ff}
.tab:hover{color:#e6edf3}
.pane{display:none}.pane.active{display:block}
.g4{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:20px}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}
.g3{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-bottom:16px}
@media(max-width:900px){.g4{grid-template-columns:1fr 1fr}.g2,.g3{grid-template-columns:1fr}}
.sc{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:18px;text-align:center}
.sv{font-size:32px;font-weight:700;line-height:1.1;margin-bottom:2px}
.sl{font-size:12px;color:#8b949e}
.red{color:#f85149}.orange{color:#f0883e}.green{color:#3fb950}.blue{color:#58a6ff}.gray{color:#8b949e}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}
.card h2{font-size:14px;font-weight:600;margin-bottom:12px;display:flex;align-items:center;gap:6px}
.dot{width:7px;height:7px;border-radius:50%;background:#3fb950;display:inline-block;animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
table{width:100%;border-collapse:collapse;font-size:12px}
th{background:#21262d;color:#8b949e;font-weight:500;text-align:left;padding:7px 10px;border-bottom:1px solid #30363d}
td{padding:7px 10px;border-bottom:1px solid #21262d}
tr:last-child td{border-bottom:none}
tr:hover td{background:#1c2129}
.tag{display:inline-block;font-size:10px;padding:2px 7px;border-radius:10px;font-weight:500}
.tag-red{background:#3d1a1a;color:#f85149;border:1px solid #5c2323}
.tag-orange{background:#2d1f0e;color:#f0883e;border:1px solid #4d3213}
.tag-blue{background:#0e1f3d;color:#58a6ff;border:1px solid #1347a0}
.tag-green{background:#0e2d1a;color:#3fb950;border:1px solid #1a5c30}
.tag-gray{background:#1c2129;color:#8b949e;border:1px solid #30363d}
.mono{font-family:monospace;font-size:11px}
.bar-w{background:#21262d;border-radius:3px;overflow:hidden;width:70px;display:inline-block;vertical-align:middle;margin-right:5px;height:5px}
.bar{height:5px;border-radius:3px;transition:width .4s}
.inp{background:#0d1117;border:1px solid #30363d;color:#e6edf3;padding:6px 10px;border-radius:6px;font-size:13px;width:260px}
.inp:focus{border-color:#58a6ff;outline:none}
.btn{padding:6px 14px;border-radius:6px;border:none;cursor:pointer;font-size:13px;font-weight:500}
.btn-blue{background:#1347a0;color:#58a6ff}.btn-blue:hover{background:#1a5cbf}
.btn-red{background:#3d1a1a;color:#f85149}.btn-red:hover{background:#5c2323}
.btn-green{background:#0e2d1a;color:#3fb950}.btn-green:hover{background:#1a5c30}
.btn-gray{background:#21262d;color:#8b949e}.btn-gray:hover{background:#2d333b}
.wl-form{display:flex;gap:8px;align-items:center;margin-bottom:12px;flex-wrap:wrap}
.msg{font-size:12px;padding:6px 12px;border-radius:6px;margin-top:8px;display:none}
.msg.ok{background:#0e2d1a;color:#3fb950;border:1px solid #1a5c30}
.msg.err{background:#3d1a1a;color:#f85149;border:1px solid #5c2323}
#status{font-size:12px;color:#3fb950}
</style>
</head>
<body>

<div class="hdr">
  <h1>🛡 AntiBot v4.3.6 — SOC Dashboard</h1>
  <div style="display:flex;gap:10px;align-items:center">
    <span id="status">Loading...</span>
    <span class="badge live">● LIVE</span>
  </div>
</div>

<div class="main">

  <!-- -->
  <div class="tabs">
    <div class="tab active" onclick="showTab('overview')">📊 Overview</div>
    <div class="tab" onclick="showTab('bans')">🚫 Bans</div>
    <div class="tab" onclick="showTab('threats')">🔴 Threats</div>
    <div class="tab" onclick="showTab('whitelist')">✅ Whitelist</div>
    <div class="tab" onclick="showTab('sync')">📡 Feed &amp; Registry</div>
    <div class="tab" onclick="showTab('domains')">🌐 Domains</div>
    <div class="tab" onclick="showTab('devices')">📱 Devices</div>
    <div class="tab" onclick="showTab('fleet')">🎯 Fleet Detection</div>
    <div class="tab" onclick="showTab('waffim')">🛡️ WAF</div>
  </div>

  <!-- -->
  <div id="tab-overview" class="pane active">
    <div class="card" style="padding:10px 14px">
      <h2 style="margin:0">📊 Kết cục lưu lượng — 7 ngày</h2>
      <div style="font-size:12px;color:var(--color-text-secondary);margin-top:4px">
        Tổng của mọi domain. Số lớn = <b>hôm nay</b>; cột cuối cùng (viền sáng) cũng là hôm nay
        và còn đang chạy nên thấp hơn là bình thường. Tab Domains chỉ liệt kê từng dòng,
        không có hàng tổng — nên đây là số liệu duy nhất ở màn hình này không lặp lại tab khác.
      </div>
    </div>
    <div id="ov-charts" class="g4" style="grid-template-columns:repeat(5,1fr)"></div>

    <div class="card" style="padding:10px 14px">
      <h2 style="margin:0">🔒 Đang thực thi — ngay lúc này</h2>
      <!-- Chỉ hiện khi thực sự có số bị cắt. Đo 2026-08-17 trên cloud28-246:
           `ban:*`=17.680/trần 40.000, `verified:*`=105/trần 500, DBSIZE=299.935
           ⇒ không trần nào bị chạm, dấu ≥ không bao giờ xuất hiện. Để dòng này
           hiện thường trực là giải thích một ký hiệu vô hình. Nhưng xoá hẳn thì
           ngày `ban:*` vượt trần, con số sẽ lặng lẽ đứng yên mà không ai hiểu
           vì sao — nên giữ cơ chế, chỉ bỏ phần thường trực. -->
      <div id="ov-cap-note" style="display:none;font-size:12px;color:var(--color-accent-orange,#f0883e);margin-top:4px">
        ⚠ Dấu <b>≥</b> nghĩa là SCAN đã chạm trần nên con số là <b>cận dưới</b>, không phải tổng —
        nới <code>scan_keys</code> trong <code>admin/init.lua</code>.
      </div>
    </div>
    <div class="g4">
      <div class="sc"><div class="sv red" id="s-ban">—</div><div class="sl">IP đang cấm</div></div>
      <div class="sc"><div class="sv red" id="s-banid">—</div><div class="sl">Identity đang cấm</div></div>
      <div class="sc"><div class="sv orange" id="s-t-chal">—</div><div class="sl">Challenge hôm nay</div></div>
      <div class="sc"><div class="sv" id="s-verif">—</div><div class="sl">Phiên đã xác minh</div></div>
    </div>

    <!-- FIM. Đặt ở Overview, KHÔNG phải một tab riêng, và đó là cả điểm của nó:
         cảnh báo này đã từng kêu đúng 13 lần trong hai tháng vào mail cron mà
         không ai mở (vụ 20-09). Một tab phải bấm vào mới thấy là một hòm thư
         thứ hai. Card tự ẩn khi không có gì — xem `renderFim()`. -->
    <div class="card" id="fim-card" style="display:none;border-left:3px solid var(--color-red,#f85149)">
      <h2 style="margin:0 0 8px">🛡️ File lạ có thể chạy được <span id="fim-count" class="tag tag-red">0</span></h2>
      <div style="font-size:12px;color:var(--color-text-secondary);margin-bottom:10px">
        Từ <b>fim.sh</b> (cron, ngoài luồng request). <b>MUPLUG</b> = <code>wp-content/mu-plugins/</code> —
        WordPress <code>include</code> mọi <code>.php</code> ở đó trên <b>mọi</b> request, trước cả khi plugin
        bảo mật khởi động, và <b>không có request HTTP nào để WAF chặn</b>. Một file lạ ở đây đang chạy rồi.
        <b>CRITICAL</b> = uploads/ · wp-includes/ · wp-admin/.<br>
        Cập nhật plugin/theme không hiện ở đây. Đầy đủ: <code>/var/log/antibot/fim.log</code>.
      </div>
      <pre id="fim-lines" class="mono" style="font-size:11px;line-height:1.5;margin:0;max-height:320px;overflow:auto;white-space:pre-wrap;word-break:break-all"></pre>
    </div>

    <div class="card">
      <div style="font-size:12px;color:var(--color-text-secondary);line-height:1.7">
        <b>Overview chỉ giữ số tổng.</b> Mọi danh sách chi tiết nằm ở đúng tab của nó, không lặp lại ở đây:<br>
        🚫 <b>Bans</b> — danh sách IP/identity kèm nút gỡ cấm &nbsp;·&nbsp;
        🔴 <b>Threats</b> — IP rủi ro cao từ feed &nbsp;·&nbsp;
        ✅ <b>Whitelist</b> — IP/URL đã tha<br>
        📡 <b>Feed Sync</b> — số IP/ASN đã nạp và lần đồng bộ gần nhất &nbsp;·&nbsp;
        🌐 <b>Domains</b> — từng domain &nbsp;·&nbsp;
        🎯 <b>Fleet Detection</b> — dải đang bị chặn
      </div>
    </div>
  </div>

  <!-- -->
  <div id="tab-bans" class="pane">
    <h3>Actor bans by host</h3>
    <div id="actor-ban-status"></div>
    <table><thead><tr><th>Host</th><th>Actor</th><th>TTL</th><th>Reason</th><th>Action</th></tr></thead><tbody id="t-actor-bans"></tbody></table>
    <div class="card">
      <h2>🚫 Bans — nhóm theo IP <span id="ban-count" class="tag tag-red">0</span></h2>
      <div style="font-size:12px;color:var(--color-text-secondary);margin-bottom:10px">
        Chỉ hiển thị <b>IP đang bị ban</b>, kèm các <b>identity</b> (md5(ip+ua)) bị ban trên IP đó.
        <b>TTL</b> = thời gian ban còn lại (<i>vĩnh viễn</i> = permanent). Trỏ chuột vào identity để xem UA.
        Unban/Whitelist riêng cho từng cấp. Sắp xếp theo risk giảm dần, <b>100 IP mỗi trang</b>.
        Trang đang xem được giữ nguyên qua mỗi lần tự nạp lại (60 giây).
      </div>
      <div id="ban-filter" style="margin-bottom:8px"></div>
      <div id="ban-pager" style="margin-bottom:10px"></div>
      <table>
        <thead><tr>
          <th>IP / Identity</th>
          <th>Device</th>
          <th>Risk</th>
          <th>TTL</th>
          <th>Status</th>
          <th>Actions</th>
        </tr></thead>
        <tbody id="t-ban-grouped"></tbody>
      </table>
    </div>
  </div>

  <!-- -->
  <div id="tab-threats" class="pane">
    <div class="g2">
      <div class="card">
        <h2>🔴 Threat Intelligence Feed</h2>
        <table><thead><tr><th>IP</th><th>Score</th><th>Level</th></tr></thead>
        <tbody id="t-rep"></tbody></table>
      </div>
      <div class="card">
        <h2>⚠️ High Risk Identities</h2>
        <table><thead><tr><th>Identity</th><th>Risk</th><th>Level</th></tr></thead>
        <tbody id="t-risk"></tbody></table>
      </div>
    </div>
  </div>

  <!-- -->
  <div id="tab-whitelist" class="pane">
    <div class="card">
      <h2>✅ IP Whitelist</h2>
      <div class="wl-form">
        <input class="inp" id="inp-wl-ip" placeholder="1.2.3.4" type="text">
        <button class="btn btn-green" onclick="wlAction('wl_ip_add','ip','inp-wl-ip')">+ Whitelist IP</button>
        <button class="btn btn-red" onclick="wlAction('unban_ip','ip','inp-wl-ip')">Unban IP</button>
        <button class="btn btn-gray" onclick="wlAction('wl_ip_del','ip','inp-wl-ip')">Remove WL</button>
      </div>
      <div class="msg" id="msg-ip"></div>
      <table><thead><tr><th>IP</th><th>Action</th></tr></thead>
      <tbody id="t-wl-ip"></tbody></table>
    </div>
    <div class="card">
      <h2>✅ URL Prefix Whitelist</h2>
      <div style="margin-bottom:8px;font-size:12px;color:#8b949e">
        Thêm URL prefix để bypass antibot (VD: /media/, /fpc/, /api/)
      </div>
      <div class="wl-form">
        <input class="inp" id="inp-wl-url" placeholder="/api/v1/" type="text">
        <button class="btn btn-green" onclick="wlAction('wl_url_add','prefix','inp-wl-url')">+ Add URL</button>
        <button class="btn btn-gray" onclick="wlAction('wl_url_del','prefix','inp-wl-url')">Remove</button>
      </div>
      <div class="msg" id="msg-url"></div>
      <table><thead><tr><th>URL Prefix</th><th>Action</th></tr></thead>
      <tbody id="t-wl-url"></tbody></table>
    </div>
  </div>

  <!-- -->
  <!-- Feed & Registry — gộp tab Intelligence cũ vào đây (2026-08-31).
       Ba khối dưới cùng một bản chất: dữ liệu nạp từ NGOÀI vào Redis rồi
       antibot đọc ra. `threat_feed_sync.sh` sinh cả ba — IP/ASN reputation,
       JA3 DB dựng từ access log — còn registry good-bot thì seed từ
       `core/data/goodbot.json`. Tách chúng ra hai tab chỉ làm rối. -->
  <div id="tab-sync" class="pane">
    <div class="g3">
      <div class="sc"><div style="font-size:12px;color:#8b949e;margin-bottom:6px">Last Sync</div><div id="sync-time" style="font-size:14px">—</div></div>
      <div class="sc"><div style="font-size:12px;color:#8b949e;margin-bottom:6px">IPs Loaded</div><div id="sync-ip" style="font-size:28px;font-weight:700;color:#58a6ff">—</div></div>
      <div class="sc">
        <div style="font-size:12px;color:#8b949e;margin-bottom:6px">ASN Reputation</div>
        <div id="sync-asn" style="font-size:28px;font-weight:700;color:#3fb950">—</div>
        <div style="font-size:11px;color:#8b949e;margin-top:4px">
          Số ASN lần sync gần nhất nạp — nguồn của tín hiệu <code>asn_rep</code>.
          Lành mạnh ≈ <b>900</b>. Vài chục = <code>threat_feed_sync.sh</code> chạy bản cũ.
          Hàng chục nghìn = nguồn feed đổi định dạng, đang ghi rác vào <code>rep:asn:</code>.
        </div>
      </div>
    </div>

    <div class="card">
      <h2>🤖 Good Bot DNS Registry</h2>
      <div style="font-size:12px;color:#8b949e;margin-bottom:8px">
        Bots tự xưng là crawler sẽ được DNS-verified theo domain suffix đã đăng ký.
        <br><span class="tag tag-green">file</span> = seed từ <code>core/data/goodbot.json</code>,
        nguồn chuẩn do git quản, ghi đè lại mỗi lần reload.
        <span class="tag tag-orange">tạm</span> = thêm tay ở đây,
        <b>tự hết hạn sau 7 ngày</b> rồi quay về đúng nội dung file.
        Nút Add chỉ để cầm máu khi một crawler đang bị chặn oan — vá lâu dài phải vào
        <code>goodbot.json</code>, nếu không nó chỉ tồn tại trên đúng máy này.
      </div>
      <div class="wl-form">
        <input class="inp" id="inp-gb-name" placeholder="googlebot" type="text" style="width:130px">
        <input class="inp" id="inp-gb-sfx" placeholder="googlebot.com,google.com" type="text" style="width:240px">
        <button class="btn btn-green" onclick="goodbotDnsAdd()">+ Add</button>
      </div>
      <table><thead><tr><th>Bot Name</th><th>DNS Suffixes</th><th>Action</th></tr></thead>
      <tbody id="t-goodbot-dns"></tbody></table>
    </div>

    <div class="card">
      <h2>🔐 JA3 TLS Fingerprint</h2>
      <div style="font-size:12px;color:#8b949e;margin-bottom:8px">
        Allowlist: JA3 trình duyệt lấy từ production log — miss = 0, bỏ qua chấm cấu trúc.<br>
        <b>Suspect KHÔNG phải chặn cứng.</b> Nó cộng 50 điểm; challenge bắt đầu ở 55,
        block ở 80. Một mình nó chỉ tới monitor — cần thêm ít nhất một tín hiệu nữa
        mới thành challenge. Cố ý như vậy: một JA3 là vân tay của MỘT BẢN DỰNG
        trình duyệt, hàng triệu người dùng chung, nên chặn cứng theo JA3 là quy tội
        tập thể. Muốn chặn một client cụ thể thì dùng IP ban hoặc identity ban.<br>
        Cả hai danh sách chỉ có hiệu lực khi <code>cfg.tls.ja3_cipher = "on"</code>
        — JA3 partial không đủ phân biệt để tra danh sách.
      </div>
      <div class="wl-form">
        <input class="inp" id="inp-ja3" placeholder="32-char hex JA3 hash" type="text" style="width:320px">
        <button class="btn btn-green" onclick="ja3Action('ja3_allow')">+ Allow</button>
        <button class="btn btn-red" onclick="ja3Action('ja3_block')" title="Cong 50 diem, KHONG phai chan cung">Suspect +50</button>
      </div>
      <table><thead><tr><th>JA3 Hash</th><th>Status</th><th>Action</th></tr></thead>
      <tbody id="t-ja3-list"></tbody></table>
    </div>
  </div>

  <!-- -->
  <div id="tab-domains" class="pane">
    <div class="card">
      <h2>🌐 Domain Traffic — Hôm nay</h2>
      <table>
        <thead><tr>
          <th>Domain</th><th>Total</th><th>Clean</th>
          <th>Monitor</th><th>Throttled</th><th>Challenge</th><th>Block</th><th>Block%</th>
        </tr></thead>
        <tbody id="t-domain-stats"></tbody>
      </table>
    </div>
    <div class="card">
      <h2>🚫 Recent Bans by Domain</h2>
      <table>
        <thead><tr>
          <th>IP</th><th>Identity</th><th>Domain</th><th>Score</th><th>Expires</th><th>Action</th>
        </tr></thead>
        <tbody id="t-ban-domain"></tbody>
      </table>
    </div>
    <div class="card">
      <h2>Cloudflare origin proof</h2>
      <div style="font-size:12px;color:#8b949e;margin-bottom:10px">
        Inventory comes from DirectAdmin, not observed Host headers. Enable uses
        the configured Cloudflare API token to find the exact zone and manage one
        AntiBot-owned request-header rule. Activate is allowed only after the
        pending V2 proof has reached this origin. Disable revokes the generation
        locally before removing the Cloudflare rule; enabling again creates a
        different generation.
      </div>
      <div id="proxy-inventory-status" class="msg" style="display:none"></div>
      <table><thead><tr>
        <th>Domain / zone</th><th>Owner</th><th>State</th>
        <th>Generation</th><th>Seen at origin</th><th>Action</th>
      </tr></thead><tbody id="t-proxy-domains"></tbody></table>
    </div>
  </div>

</div><!-- -->

  <!-- Tab "Intelligence" ĐÃ GỠ (2026-08-31). Nó chứa ba thẻ:
         Good Bot DNS Registry  → chuyển sang tab Feed & Registry
         JA3 TLS Fingerprint    → chuyển sang tab Feed & Registry
         ASN Type Overrides     → XOÁ HẲN, xem chú thích ở nhánh action
       Còn lại một thẻ thì không đáng một tab riêng, nên gộp luôn: cả ba khối
       ở tab kia đều là "dữ liệu nạp từ ngoài vào Redis". 9 tab → 8. -->

</div><!-- -->

  <!-- Devices pane -->
  <div id="tab-devices" class="pane">
    <div class="g4" style="grid-template-columns:repeat(3,1fr);margin-bottom:20px">
      <div class="sc">
        <div class="sv blue" id="dev-desktop-total">—</div>
        <div class="sl">🖥 Browser · Desktop</div>
      </div>
      <div class="sc">
        <div class="sv blue" id="dev-mobile-total">—</div>
        <div class="sl">📱 Browser · Mobile</div>
      </div>
      <div class="sc">
        <div class="sv blue" id="dev-tablet-total">—</div>
        <div class="sl">📟 Browser · Tablet</div>
      </div>
      <div class="sc">
        <div class="sv orange" id="dev-crawler-total">—</div>
        <div class="sl">🕷 Crawler</div>
      </div>
      <div class="sc">
        <div class="sv orange" id="dev-tool-total">—</div>
        <div class="sl">🔧 Tool (HTTP client)</div>
      </div>
      <div class="sc">
        <div class="sv gray" id="dev-unknown-total">—</div>
        <div class="sl">❓ Unknown (UA lạ)</div>
      </div>
      <div class="sc">
        <div class="sv red" id="dev-no_ua-total">—</div>
        <div class="sl" title="Không gửi header User-Agent — tín hiệu bot đứng riêng, không phải 'chưa nhận dạng được'">🕳 Không gửi UA</div>
      </div>
      <div class="sc">
        <div class="sv green" id="dev-verified-total">—</div>
        <div class="sl" title="Cookie PoW còn hiệu lực — thoát ở fast-path trước STEPS_COMMON">🍪 Verified (fast-path)</div>
      </div>
      <div class="sc">
        <div class="sv red" id="dev-gate-total">—</div>
        <div class="sl" title="ban IP / fleet dyn-block — exit trước khi device_classifier chạy">🚪 Chặn ở cửa</div>
      </div>
    </div>
    <div class="g2">
      <div class="card">
        <h2>🧭 Client Distribution — Hôm nay</h2>
        <div style="font-size:12px;color:var(--color-text-secondary);margin-bottom:10px">
          Hai <b>trục khác nhau</b>, đừng cộng chéo:
          <b>AI TRUY CẬP</b> = phân loại ý định (mỗi request rơi vào đúng một ô ⇒ hàng cộng đúng 100%);
          <b>XỬ LÝ</b> = kết cục enforcement (5 cột cộng đúng bằng Tổng, cùng bộ từ vựng với Overview).
          Một "Bad bot" vẫn có thể Clean nếu điểm chưa tới ngưỡng.
          <br><b>Nhóm client = UA nói gì</b>, không phải phán quyết: <i>Crawler</i>/<i>Tool</i> là UA tự khai
          là máy, nên không bao giờ có ô Human. <i>Verified</i> và <i>Chặn ở cửa</i> không phải loại thiết bị —
          đó là hai lối request thoát TRƯỚC khi device_classifier kịp chạy (cookie fast-path và ban ở cửa),
          nên không có thông tin thiết bị để nói. <i>Không gửi UA</i> cũng không phải loại thiết bị: nó là
          <b>tín hiệu bot đứng riêng</b> — trước đây nằm lẫn trong Unknown và chiếm 95% ô đó, chôn mất
          nhóm UA-lạ-thật-sự vốn mới là thứ đáng soi.
        </div>
        <table>
          <thead>
            <tr>
              <th rowspan="2">Nhóm client</th>
              <th rowspan="2">Tổng</th>
              <th colspan="2" style="text-align:center;border-bottom:1px solid var(--color-border,#30363d)">👥 Ai truy cập</th>
              <th colspan="6" style="text-align:center;border-bottom:1px solid var(--color-border,#30363d)">⚖️ Xử lý</th>
            </tr>
            <tr>
              <th style="font-weight:400;font-size:11px">Thành phần (=100%)</th>
              <th class="red">Bad bot</th>
              <th class="green">Clean</th>
              <th>Monitor</th>
              <th class="orange">Throttled</th>
              <th class="orange">Challenge</th>
              <th class="red">Block</th>
              <th>Block%</th>
            </tr>
          </thead>
          <tbody id="t-device-stats"></tbody>
        </table>
      </div>
      <div class="card">
        <h2>🚫 Blocked by Device Type — Hôm nay</h2>
        <div id="dev-bar-chart" style="padding:8px 0"></div>
      </div>
    </div>
    <div class="card" style="margin-top:0">
      <h2>🎯 Intent Classification — Hôm nay</h2>
      <div style="font-size:12px;color:var(--color-text-secondary);margin-bottom:10px">
        Phân loại request theo hành vi thực tế, không phụ thuộc loại thiết bị.
      </div>
      <table>
        <thead><tr>
          <th>Intent</th><th>Total</th>
          <th class="green">Clean</th>
          <th>Monitor</th>
          <th class="orange">Throttled</th>
          <th class="orange">Challenge</th>
          <th class="red">Block</th>
          <th>Block%</th>
        </tr></thead>
        <tbody id="t-intent-stats"></tbody>
      </table>
    </div>
    <div class="card" style="margin-top:0">
      <h2>❓ Unknown Client — UA Samples (24h gần nhất)</h2>
      <div style="font-size:12px;color:#8b949e;margin-bottom:8px">
        UA có dáng browser nhưng KHÔNG khớp rule nào — crawler, HTTP tool, verified fast-path và "chặn ở cửa"
        đều đã tách thành nhóm riêng, nên bucket này giờ mới thực sự nhỏ và đáng soi.
        Phình lên = browser mới / UA lạ, cần thêm rule vào device_classifier.lua.
        (Trước đây danh sách này luôn RỖNG: hàm ghi tham chiếu biến <code>ua</code> chưa khai báo ⇒ luôn nil ⇒ không lần nào lưu mẫu.)
      </div>
      <table><thead><tr><th>User-Agent</th></tr></thead>
      <tbody id="t-ua-unknown"></tbody></table>
    </div>
  </div>

  <!-- Fleet Detection pane -->
  <div id="tab-fleet" class="pane">
    <div class="card">
      <h2>🎯 Fleet Detection — Distributed Web Scraping with Rotating IP Fleet</h2>
      <div style="font-size:12px;color:#8b949e;margin-bottom:10px">
        Active /24 + /16 detection via 3-axis confidence:
        <b>fp_poverty</b> (distinct_IPs / distinct_fingerprints — bot fleet rotates IPs cheaper than fingerprints),
        <b>path_convergence</b> (top-3 path share — bots target few endpoints),
        <b>cookie_vacuum</b> (1 − cookie present ratio — bots have no cookies).
        Mode: <b id="fleet-mode">—</b>.
        Confirm ≥ 0.7 → fleet detected. Suspect ≥ 0.5 → eligible for /16 roll-up.
      </div>
    </div>
    <div class="card">
      <h2>🔴 /24 Candidates <span id="fleet-cand-count" class="tag tag-red">0</span></h2>
      <table>
        <thead><tr>
          <th>/24 CIDR</th>
          <th>Status</th>
          <th>Score</th>
          <th>fp_poverty</th>
          <th>path_conv</th>
          <th>cookie_vac</th>
          <th>Hits</th>
          <th>D-IPs</th>
          <th>D-FP</th>
          <th>First seen</th>
        </tr></thead>
        <tbody id="t-fleet-24"></tbody>
      </table>
    </div>
    <div class="card">
      <h2>🌐 /16 Roll-up <span id="fleet-r16-count" class="tag tag-orange">0</span></h2>
      <table>
        <thead><tr>
          <th>/16 CIDR</th>
          <th>Status</th>
          <th>Confirmed /24 inside</th>
          <th>First seen</th>
        </tr></thead>
        <tbody id="t-fleet-16"></tbody>
      </table>
    </div>
    <div class="card">
      <h2>⛔ Dynamic Blocks (enforce mode) <span id="fleet-dyn-count" class="tag tag-red">0</span></h2>
      <table>
        <thead><tr>
          <th>CIDR</th>
          <th>Info</th>
          <th>TTL (s)</th>
        </tr></thead>
        <tbody id="t-fleet-dyn"></tbody>
      </table>
    </div>
  </div>

  <div id="tab-waffim" class="pane">
    <div class="card">
      <h2>🛡️ Giám sát toàn vẹn file — theo domain</h2>
      <div style="font-size:12px;color:#8b949e;line-height:1.6">
        Nguồn: <b>fim.sh</b> (cron, ngoài luồng request). Gom theo <b>domain</b> từ
        đường dẫn <code>/home/&lt;user&gt;/domains/&lt;domain&gt;/</code> — cùng phép ghép
        mà fim.sh dùng làm khoá Redis, nên subdomain/alias tự đúng.<br>
        <b>Điểm</b> là trục xếp hạng, lấy <b>cao nhất</b> trong domain (không phải
        tổng). Bảng "Điểm nghĩa là gì" bên dưới liệt kê từng mức ứng với thay đổi nào.<br>
        <b>Thư mục</b> là cột riêng, không trộn vào điểm: vị trí không phải mức độ.
        Một tệp trong <code>wp-includes/</code> có thể chỉ là bản cập nhật WordPress
        bình thường.
      </div>
    </div>

    <div class="card">
      <h2>Domain theo điểm nguy hiểm <span id="wf-dom-count" class="tag tag-red">0</span>
        <span style="font-size:11px;font-weight:400;color:#8b949e;margin-left:8px"
              id="wf-src">—</span></h2>
      <div id="wf-empty" style="display:none;font-size:13px;color:#8b949e"></div>
      <table id="wf-table">
        <thead><tr>
          <th title="Diem cao nhat cua mot tep trong domain nay. Xem bang y nghia ben duoi.">Điểm</th>
          <th>Domain</th>
          <th title="Tep co diem cao nhat — de khong phai bam vao moi biet la tep nao">Tệp đáng ngờ nhất</th>
          <th title="Thu muc chua tep do, tinh tu goc web (public_html)">Thư mục</th>
          <th title="Tong so tep co thay doi trong domain">Tổng tệp</th>
          <th title="Tep MOI xuat hien (chua tung co trong manifest)">Mới</th>
          <th title="Tep DA CO nhung noi dung/kich thuoc/mtime doi">Sửa</th>
          <th title="Tep BIEN MAT so voi manifest">Mất</th>
          <th title="Thoi diem sua tep gan nhat (mtime tren dia)">Sửa lần cuối</th>
          <th title="Thoi diem fim.sh quet va ghi nhan — KHAC luc tep bi sua">fim.sh ghi nhận</th>
        </tr></thead>
        <tbody id="t-wf-dom"></tbody>
      </table>
      <div id="wf-mt-note" style="display:none;font-size:11px;margin-top:8px;
           padding:8px 10px;border-radius:6px;background:rgba(210,153,34,.12);
           color:#d29922"></div>
      <div style="font-size:11px;color:#8b949e;margin-top:8px">
        <b>Sửa lần cuối</b> là mtime của tệp trên đĩa; <b>fim.sh ghi nhận</b> là lúc
        cron quét thấy. Hai cột cách nhau nhiều ngày nghĩa là tệp đã đổi từ lâu mà
        chu kỳ quét mới phát hiện.
      </div>
    </div>

    <div class="card">
      <h2>Điểm nghĩa là gì</h2>
      <div style="font-size:12px;color:#8b949e;margin-bottom:10px">
        Điểm là <b>cộng dồn</b>: một tệp có thể ăn nhiều mức cùng lúc (ví dụ tệp
        <code>.php</code> mới trong <code>wp-content/uploads/2026/01/</code> ăn 25,
        nếu tên còn giống tệp core bị chèn ký tự thì +25 nữa = 50).
        Không có mức nào một mình chứng minh tệp độc hại — ngưỡng
        <b>40</b> là mức fim.sh coi là đủ để báo động.
      </div>
      <table>
        <thead><tr><th>Điểm</th><th>Nghĩa</th><th>Ví dụ tệp nào ăn mức này</th></tr></thead>
        <tbody>
          <tr><td><span class="tag tag-red">+50</span></td>
              <td>Nội dung có khuôn mật khẩu webshell</td>
              <td><code>md5(md5(md5(</code> trong tệp — đo 5 máy: 2 tệp, cả 2 là webshell thật</td></tr>
          <tr><td><span class="tag tag-red">+25</span></td>
              <td>Tệp <code>.php</code> trong thư mục media</td>
              <td><code>wp-content/uploads/2026/01/x.php</code> — nơi chỉ nên có ảnh</td></tr>
          <tr><td><span class="tag tag-red">+25</span></td>
              <td>Tệp trong <code>wp-content/mu-plugins/</code></td>
              <td>WordPress <code>include</code> mọi <code>.php</code> ở đây trên <b>mọi</b> request — không cần ai gọi tới</td></tr>
          <tr><td><span class="tag tag-red">+25</span></td>
              <td>Tên tệp core bị chèn một ký tự</td>
              <td><code>wp-sett1ings.php</code>, <code>wp-cro1n.php</code> — bản sao trước khi sửa tệp thật</td></tr>
          <tr><td><span class="tag tag-orange">+20</span></td>
              <td>Tệp lạ ngay trong <code>wp-content/uploads/</code> (tầng 1)</td>
              <td>Gồm cả <code>.htaccess</code>. Lọc 98,8%: đo 20-09 có ~424 tệp <code>.php</code> trong uploads toàn dàn, chỉ 5 nằm thẳng tầng 1</td></tr>
          <tr><td><span class="tag tag-orange">+20</span></td>
              <td>Thư mục plugin có hậu tố hex ngẫu nhiên</td>
              <td><code>wp-helper-d698ed/</code> — không ai đặt tên plugin kiểu này</td></tr>
          <tr><td><span class="tag tag-blue">+15</span></td>
              <td>Tệp <code>.php</code> lạ ở gốc web, tên không thuộc core</td>
              <td>Core WordPress có đúng ~13 tệp <code>.php</code> ở tầng 0</td></tr>
          <tr><td><span class="tag tag-blue">+15</span></td>
              <td>Thư mục con lạ ở <code>wp-content/</code> tầng 1</td>
              <td>Core chỉ tạo <code>plugins/ themes/ uploads/ upgrade/ languages/</code></td></tr>
          <tr><td><span class="tag tag-blue">+10</span></td>
              <td>Tên hàm ghép từ mảnh chuỗi, hoặc sửa mà kích thước không đổi</td>
              <td>Trục yếu có nhiễu (22/23 là thư viện LESS hợp lệ) nên trọng số thấp — chỉ góp khi cộng dồn</td></tr>
          <tr><td><span class="tag tag-gray">−20</span></td>
              <td><b>Trừ</b>: tệp trạng thái đã biết, đổi liên tục</td>
              <td>Cache, log, datastore — đổi mỗi lượt quét là bình thường</td></tr>
        </tbody>
      </table>
      <div style="font-size:11px;color:#8b949e;margin-top:10px">
        Ngưỡng 40 hiệu chỉnh từ <b>1.357.213</b> mẫu tệp thật trên dàn máy.
        <b>0 điểm không chứng minh tệp lành</b> — chỉ nghĩa là không khớp trục nào
        đang có; một PHP tối giản vẫn đạt 0.
      </div>
    </div>

    <div class="card" id="wf-detail-card" style="display:none">
      <h2>Chi tiết — <span id="wf-detail-dom" class="mono"></span>
        <span id="wf-detail-n" class="tag tag-blue">0</span></h2>
      <div style="font-size:11px;color:#8b949e;margin-bottom:8px" id="wf-detail-note"></div>
      <table>
        <thead><tr>
          <th>Điểm</th>
          <th title="Moi = chua tung co; Sua = da co nhung doi; Mat = bien mat">Thay đổi</th>
          <th title="Thu muc tinh tu goc web">Thư mục</th>
          <th>Đường dẫn đầy đủ</th>
          <th title="mtime tren dia">Sửa lần cuối</th>
          <th title="Luc fim.sh quet thay">fim.sh ghi nhận</th>
        </tr></thead>
        <tbody id="t-wf-detail"></tbody>
      </table>
    </div>
  </div>

<script>
// ── Helpers ───────────────────────────────────────────────────
function tag(score){
  if(score>=0.8) return '<span class="tag tag-red">CRITICAL</span>'
  if(score>=0.6) return '<span class="tag tag-orange">HIGH</span>'
  if(score>=0.4) return '<span class="tag tag-blue">MEDIUM</span>'
  return '<span class="tag tag-gray">LOW</span>'
}
function bar(v,w){
  w=w||70
  var c=v>=0.8?'#f85149':v>=0.5?'#f0883e':'#3fb950'
  return '<div class="bar-w" style="width:'+w+'px"><div class="bar" style="width:'+Math.round(v*100)+'%;background:'+c+'"></div></div>'
}
function trunc(s,n){return s&&s.length>n?s.substring(0,n)+'…':s||'-'}
function setText(id,v){var e=document.getElementById(id);if(e)e.textContent=v}
function setHTML(id,v){var e=document.getElementById(id);if(e)e.innerHTML=v}
function showTab(name){
  document.querySelectorAll('.pane').forEach(p=>p.classList.remove('active'))
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'))
  document.getElementById('tab-'+name).classList.add('active')
  event.target.classList.add('active')
}

// ── Whitelist API ──────────────────────────────────────────────
function adminCsrf(){
  var m=document.cookie.match(/(?:^|; )ab_admin_csrf=([^;]+)/)
  return m?m[1]:''
}
function adminHeaders(){
  return {'Content-Type':'application/json','X-Antibot-CSRF':adminCsrf()}
}
function proxyCell(tr,value,mono){
  var td=document.createElement('td')
  td.textContent=value===undefined||value===null?'-':String(value)
  if(mono)td.className='mono'
  tr.appendChild(td)
  return td
}
function proxyAction(action,zone){
  if(action==='proxy_cf_disable' && !confirm('Revoke Cloudflare proof for '+zone+'?'))return
  fetch('/antibot-admin/proxy',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:action,zone:zone})
  }).then(async r=>({ok:r.ok,data:await r.json()})).then(x=>{
    if(!x.ok||!x.data.ok){alert(x.data.error||'Proxy update failed');return}
    if(x.data.warning)alert(x.data.warning)
    loadProxyDomains()
  }).catch(e=>alert(String(e)))
}
function loadProxyDomains(){
  fetch('/antibot-admin/proxy',{credentials:'include'})
  .then(r=>r.json()).then(d=>{
    var status=document.getElementById('proxy-inventory-status')
    if(!d.ok||!d.inventory_ok||!d.cloudflare_api_configured){
      status.className='msg err';status.style.display='block'
      status.textContent=d.error||d.inventory_error||d.cloudflare_api_error||
        'Cloudflare API credential unavailable'
    }else{status.style.display='none'}
    var body=document.getElementById('t-proxy-domains')
    if(!body)return
    body.textContent=''
    var rows=(d.domains||[]).concat((d.orphaned||[]).map(function(x){
      return {domain:x.zone,owner:'not in inventory',proxy_state:x.state,
              generation:x.generation,seen:x.seen,orphan:true}
    }))
    rows.forEach(function(x){
      var tr=document.createElement('tr')
      proxyCell(tr,x.domain,true);proxyCell(tr,x.owner||'-')
      var st=proxyCell(tr,x.proxy_state||'off')
      st.style.color=x.proxy_state==='active'?'#3fb950':
                     x.proxy_state==='pending'?'#f0883e':'#8b949e'
      proxyCell(tr,x.generation?x.generation.substring(0,8):'-',true)
      proxyCell(tr,x.seen?'yes':'no')
      var act=document.createElement('td')
      function button(label,cls,action){
        var b=document.createElement('button');b.textContent=label
        b.className='btn '+cls;b.style.marginRight='5px'
        b.onclick=function(){proxyAction(action,x.domain)};act.appendChild(b)
      }
      if(x.proxy_state==='off'||x.proxy_state==='revoked')button('Enable','btn-green','proxy_cf_enable')
      if(x.proxy_state==='pending'&&x.seen)button('Activate','btn-blue','proxy_cf_activate')
      if(x.proxy_state==='pending')button('Sync CF','btn-gray','proxy_cf_sync')
      if(x.proxy_state==='active')button('Repair CF','btn-gray','proxy_cf_sync')
      if(x.proxy_state==='pending'||x.proxy_state==='active')button('Disable','btn-red','proxy_cf_disable')
      tr.appendChild(act);body.appendChild(tr)
    })
    if(rows.length===0){
      var tr=document.createElement('tr');var td=document.createElement('td')
      td.colSpan=6;td.textContent='No domains in DirectAdmin inventory';tr.appendChild(td);body.appendChild(tr)
    }
  }).catch(function(e){
    var status=document.getElementById('proxy-inventory-status')
    if(status){status.className='msg err';status.style.display='block';status.textContent=String(e)}
  })
}
function wlAction(action,field,inputId){
  var val=document.getElementById(inputId).value.trim()
  if(!val){alert('Vui lòng nhập giá trị');return}
  var body={action:action}
  body[field]=val
  var msgId=inputId.includes('url')?'msg-url':'msg-ip'
  fetch('/antibot-admin/wl',{
    method:'POST',
    credentials:'include',
    headers:adminHeaders(),
    body:JSON.stringify(body)
  })
  .then(r=>r.json())
  .then(d=>{
    var el=document.getElementById(msgId)
    el.className='msg '+(d.ok?'ok':'err')
    el.textContent=d.msg||d.error||'Done'
    el.style.display='block'
    setTimeout(()=>el.style.display='none',3000)
    if(d.ok){document.getElementById(inputId).value='';load()}
  })
}
function removeWlIp(ip){
  if(!confirm('Remove whitelist: '+ip+'?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'wl_ip_del',ip:ip})
  }).then(()=>load())
}
function removeWlUrl(prefix){
  if(!confirm('Remove whitelist URL: '+prefix+'?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'wl_url_del',prefix:prefix})
  }).then(()=>load())
}
function unbanIp(ip){
  if(!confirm('Unban IP: '+ip+'?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'unban_ip',ip:ip})
  }).then(r=>r.json()).then(d=>{alert(d.msg);load()})
}
function unbanId(id){
  if(!confirm('Unban Identity: '+id.substring(0,16)+'...?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'unban_id',id:id})
  }).then(r=>r.json()).then(d=>{alert(d.msg);load()})
}
function whitelistId(id){
  if(!confirm('Whitelist Identity: '+id.substring(0,16)+'...?\n(persistent allow + clear ban/risk/viol)'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'wl_id',id:id})
  }).then(r=>r.json()).then(d=>{alert(d.msg);load()})
}

// ── FIM: canh bao file la ─────────────────────────────────────
// FETCH RIENG, khong gop vao `/antibot-admin/data`, va day la quyet dinh co y:
// `/data` chay ~18 lenh SCAN sang Redis va da tung that bai ca khoi khi Redis
// nghen. Gop vao do nghia la Redis nghen thi canh bao XAM NHAP bien mat cung.
// Hai nguon du lieu doc lap (file vs Redis) thi giu hai duong doc lap.
function renderFim(){
  fetch('/antibot-admin/fim', {credentials:'include'})
  .then(r => r.ok ? r.json() : null)
  .then(d => {
    var card = document.getElementById('fim-card')
    if(!card) return
    if(!d){ card.style.display='none'; return }

    // PHAN BIET "khong doc duoc" voi "khong co canh bao". Gop hai cai lai la ve
    // mot trang bao sach trong khi that ra khong nhin thay gi — dung loi da
    // giet `wp_paths.mark()` 4 thang.
    if(d.exists === false){
      card.style.display=''
      // HAI nguyen nhan, HAI hanh dong khac nhau. Gop chung mot cau la de nguoi
      // van hanh doan — ma `fim.sh` tao file RONG o moi lan chay, nen "khong co
      // file" la bang chung CHAC CHAN rang chua lan nao hoan tat.
      if(d.cause === 'never_run'){
        setText('fim-count','CHUA CHAY')
        setHTML('fim-lines',
          'fim.sh CHUA CHAY lan nao tren may nay — buoc 1 CHUA SONG.\n\n' +
          'fim.sh tao file rong o MOI lan chay, nen khong co file = chua lan nao xong.\n' +
          'Day KHONG phai "sach": chua co gi do ca.\n\n' +
          'Lam: chay baseline MOT LAN (tay, moi may):\n' +
          '  /usr/local/openresty/nginx/conf/antibot/waf/scripts/fim.sh baseline\n' +
          'Roi kiem cron da gan chua.')
      } else if(d.cause === 'no_permission'){
        setText('fim-count','MAT DUONG RA')
        setHTML('fim-lines',
          'File CO nhung nginx KHONG doc duoc — phat hien van chay, canh bao\n' +
          'khong toi duoc trang nay. Dung ho loi "canh bao khong den ai".\n\n' +
          'Lam:\n' +
          '  chgrp nginx /var/log/antibot/fim_critical.log\n' +
          '  chmod 0640  /var/log/antibot/fim_critical.log\n\n' +
          (d.reason||''))
      } else {
        setText('fim-count','?')
        setHTML('fim-lines','KHONG DOC DUOC '+ (d.reason||'') +
          ' (errno '+ (d.errno===undefined?'-':d.errno) +')' +
          '\n\nKiem: ls -la /var/log/antibot/fim_critical.log')
      }
      return
    }
    // `sections` = so khoi `=== ... ===` (SHADOW handler-strip, mu-plugins ton
    // dong, md5x3). Phai vao `n`: neu khong, mot phat hien CHI co khoi tieu de
    // (vi du ca thegioibds — go handler PHP) cho `muplug+critical==0` va the bi
    // an, dung ho `feedback_alert_reaches_nobody`.
    var listed = (d.muplug||0) + (d.critical||0)
    var n = listed + (d.sections||0)
    if(n === 0){ card.style.display='none'; return }

    card.style.display=''
    setText('fim-count', d.muplug ? (d.muplug+' mu-plugins / '+listed+' tong')
                                  : (listed>0 ? String(listed)
                                             : (d.sections||0)+' canh bao cau hinh'))
    // textContent, KHONG innerHTML: moi dong nay chua DUONG DAN FILE do ke tan
    // cong dat ten. Mot ten file chua `<img onerror=...>` se chay trong trang
    // admin dang dang nhap neu dung innerHTML.
    var pre = document.getElementById('fim-lines')
    if(pre) pre.textContent = (d.lines||[]).join('\n') +
      (d.truncated ? '\n\n… con '+(d.total-d.shown)+' dong cu hon, xem fim_critical.log' : '')
  })
  .catch(()=>{})
}

// ── Tab WAF: giam sat file theo domain ────────────────────────
//
// MOI o cay DOM, khong phai chuoi HTML. Duong dan file do KE TAN CONG dat ten,
// nen mot ten chua `<img onerror=...>` se chay trong trang admin DANG DANG NHAP
// neu dung innerHTML. `esc()` o tren thieu `>` nen cung khong du tin de dua vao
// o day — `textContent` thi khong co duong nao sot.
function wfCell(row, text, mono){
  var td = document.createElement('td')
  td.textContent = (text === undefined || text === null) ? '—' : String(text)
  if(mono) td.className = 'mono'
  row.appendChild(td)
  return td
}
// Mau theo DIEM, khong theo nhan vi tri. Nguong 40 la cua fim.sh (hieu chinh
// tu 1.357.213 mau); >=40 mot minh de bep moi phan nhanh vi tri trong `sev()`.
// Duoi 40 KHONG phai "an toan" — la "chua du mot minh de bao dong".
function wfScore(sc, ungraded, band, why){
  var s = document.createElement('span')
  if(sc === undefined || sc === null){
    // KHONG in 0: "chua cham diem" khac "da cham, 0 diem".
    s.className = 'tag tag-gray'
    s.textContent = ungraded ? 'gom nhóm' : '—'
    s.title = 'Dong gom nhom: fim.sh gop N file thanh mot dong nen khong co diem'
             + ' dai dien. Bam vao domain de xem tung file.'
    return s
  }
  s.className = 'tag ' + (sc >= 40 ? 'tag-red' : sc >= 20 ? 'tag-orange'
                        : sc > 0 ? 'tag-blue' : 'tag-gray')
  s.textContent = String(sc)
  // `band`/`band_why` tu server (chi server biet cac truc cua `pscore`).
  s.title = (band ? band + ' — ' : '') + (why || '')
  return s
}
// Dich NEW/CHG/DEL thanh tieng nguoi. Nhan goc la cua `fim.sh`, khong phai cua
// nguoi doc dashboard.
function wfKind(k){
  return k === 'NEW' ? 'Mới'
       : k === 'CHG' ? 'Sửa'
       : k === 'DEL' ? 'Mất' : (k || '—')
}
// Epoch -> ngay gio doc duoc. `fim.sh` in epoch THO (`mt=`) vi `strftime` la
// gawk-only va script goi `awk` khong dinh danh — dinh dang o day thay vi o do.
function wfTime(ep){
  if(!ep) return '—'
  var d = new Date(ep * 1000)
  function p(n){ return (n<10?'0':'')+n }
  return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+
         ' '+p(d.getHours())+':'+p(d.getMinutes())
}
function renderWafFim(domain){
  var url = '/antibot-admin/fimwaf' +
            (domain ? ('?domain=' + encodeURIComponent(domain)) : '')
  fetch(url, {credentials:'include'})
  .then(r => r.ok ? r.json() : null)
  .then(d => {
    var tb = document.getElementById('t-wf-dom')
    var empty = document.getElementById('wf-empty')
    if(!tb || !d) return

    // PHAN BIET ba trang thai, y nhu the o Overview. "Khong co domain nao" va
    // "chua chay fim lan nao" la HAI viec khac nhau cua nguoi van hanh.
    if(d.available === false){
      tb.innerHTML = ''
      document.getElementById('wf-table').style.display = 'none'
      empty.style.display = ''
      setText('wf-dom-count','0')
      if(d.cause === 'never_run'){
        empty.textContent = 'fim.sh CHUA CHAY lan nao tren may nay — buoc 1 chua song. '
          + 'Day KHONG phai "sach". Chay baseline mot lan (tay, moi may): '
          + 'waf/scripts/fim.sh baseline'
      } else if(d.cause === 'no_permission'){
        empty.textContent = 'File co nhung nginx KHONG doc duoc — phat hien van chay, '
          + 'canh bao khong toi duoc trang nay. Lam: chgrp nginx + chmod 0640 '
          + '/var/log/antibot/fim_critical.log'
      } else {
        empty.textContent = 'KHONG DOC DUOC: ' + (d.reason||'') +
          ' (errno ' + (d.errno===undefined?'-':d.errno) + ')'
      }
      return
    }

    document.getElementById('wf-table').style.display = ''
    setText('wf-src', 'fim_critical.log · ' + (d.crit_shown||0) + ' dong soi')
    var doms = d.domains || []
    setText('wf-dom-count', String(doms.length))
    tb.innerHTML = ''
    if(doms.length === 0){
      empty.style.display = ''
      empty.textContent = 'Khong co domain nao dang bao dong — fim.sh da chay va SACH.'
    } else {
      empty.style.display = 'none'
    }
    doms.forEach(function(x){
      var tr = document.createElement('tr')
      // DIEM dung cot dau: do la truc xep hang.
      var ts = document.createElement('td')
      ts.appendChild(wfScore(x.score > 0 ? x.score : (x.ungraded > 0 ? null : x.score),
                             x.ungraded > 0, x.band, x.band_why))
      tr.appendChild(ts)
      var td = document.createElement('td')
      var a = document.createElement('a')
      a.href = 'javascript:void(0)'
      a.className = 'mono'
      // Mau TRANG tuong minh: mac dinh cua <a> trong trang nay la xanh nhat,
      // doc kem tren o bang. Gach chan khi hover de van ro la bam duoc.
      a.style.color = '#e6edf3'
      a.style.textDecoration = 'none'
      a.onmouseover = function(){ a.style.textDecoration = 'underline' }
      a.onmouseout  = function(){ a.style.textDecoration = 'none' }
      a.textContent = x.domain
      a.title = 'Bam de xem tung tep cua domain nay'
      a.onclick = function(){ renderWafFim(x.domain) }
      td.appendChild(a); tr.appendChild(td)
      // TEP NANG NHAT — tra loi "file nao" ma khong phai bam. Chi ten tep, day
      // du o cot duong dan khi bam vao; `title` giu ca duong de xem nhanh.
      var tw = document.createElement('td')
      if(x.worst){
        tw.className = 'mono'
        tw.style.fontSize = '11px'
        tw.textContent = x.worst.replace(/^.*\//, '')
        tw.title = x.worst
      } else {
        tw.textContent = '—'
      }
      tr.appendChild(tw)
      // Thu muc: in CO dau `/`, moi thu muc mot dong khi co nhieu.
      var tz = document.createElement('td')
      tz.className = 'mono'
      tz.style.fontSize = '11px'
      tz.textContent = (x.zones_list && x.zones_list.length)
                       ? x.zones_list.join('\n') : '—'
      tz.style.whiteSpace = 'pre-line'
      tr.appendChild(tz)
      wfCell(tr, x.files)
      // BA cot rieng thay vi `N·C·D` — mot nhan viet tat chi nguoi viet hieu.
      // 0 in thanh `·` cho de doc: mat chu y vao con so khac 0.
      wfCell(tr, x.newn > 0 ? x.newn : '·')
      wfCell(tr, x.chgn > 0 ? x.chgn : '·')
      wfCell(tr, x.deln > 0 ? x.deln : '·')
      wfCell(tr, wfTime(x.mtime), true)
      wfCell(tr, x.detected, true)
      tb.appendChild(tr)
    })

    // Cot "Sua lan cuoi" TRONG het: noi ro VI SAO thay vi de nguoi doc doan.
    // `mt=` chi co tu `e412daf`; log cu khong co cot do.
    var mtn = document.getElementById('wf-mt-note')
    if(mtn){
      if(d.mt_absent){
        mtn.style.display = ''
        mtn.textContent = 'Cột "Sửa lần cuối" trống vì log hiện tại do bản fim.sh '
          + 'trước ghi — cột mtime chỉ có từ bản 10-10. Nó sẽ có dữ liệu sau lần '
          + 'fim.sh check kế tiếp (cron 30 phút), hoặc chạy ngay: '
          + 'waf/scripts/fim.sh check'
      } else {
        mtn.style.display = 'none'
      }
    }

    // Chi tiet: chi ve khi server da tra (tuc nguoi dung da bam mot domain).
    var card = document.getElementById('wf-detail-card')
    if(!card) return
    if(d.domain === undefined){ card.style.display = 'none'; return }
    card.style.display = ''
    setText('wf-detail-dom', d.domain)
    var dt = document.getElementById('t-wf-detail')
    dt.innerHTML = ''
    if(d.detail_error){
      setText('wf-detail-n','!')
      setText('wf-detail-note','KHONG DOC DUOC fim.log: ' + d.detail_error +
        ' (errno ' + (d.detail_errno===undefined?'-':d.detail_errno) + ')' +
        ' — bang o tren van dung, chi phan chi tiet thieu.')
      return
    }
    var det = d.detail || []
    setText('wf-detail-n', String(det.length))
    setText('wf-detail-note', 'fim.log · ' + (d.detail_scanned||0) +
      ' dong cuoi duoc soi · moi nhat len dau')
    if(det.length === 0){
      setText('wf-detail-note', 'Khong thay dong nao cho domain nay trong ' +
        (d.detail_scanned||0) + ' dong cuoi cua fim.log. ' +
        'Co the phat hien da cu hon cua so do.')
    }
    det.forEach(function(x){
      var tr = document.createElement('tr')
      var ts = document.createElement('td')
      ts.appendChild(wfScore(x.score, x.score === undefined || x.score === null,
                             x.band, x.band_why))
      tr.appendChild(ts)
      wfCell(tr, wfKind(x.kind))
      var dz = wfCell(tr, x.zone, true)
      dz.style.fontSize = '11px'
      // Duong dan DAY DU o day — day moi la cho tra loi "file nao".
      var tp = wfCell(tr, x.path, true)
      tp.style.fontSize = '11px'
      tp.style.wordBreak = 'break-all'
      wfCell(tr, wfTime(x.mtime), true)
      wfCell(tr, x.ts, true)
      dt.appendChild(tr)
    })
  })
  .catch(()=>{})
}

// ── Main data load ─────────────────────────────────────────────
function load(){
  renderFim()
  renderWafFim()
  loadProxyDomains()
  fetch('/antibot-admin/data', {credentials:'include'})
  .then(r=>{
    if(!r.ok) throw new Error('HTTP '+r.status)
    return r.json()
  })
  .then(d=>{
    var s=d.summary
    // ── Overview: 5 biểu đồ cột 7 ngày ──
    renderOverviewCharts(d.daily||[], d.today||{})
    setText('s-t-chal',  ((d.today||{}).challenge||0).toLocaleString())

    // ── Overview: trạng thái thực thi ──
    // "≥" khi SCAN chạm trần: con số là cận dưới, không phải tổng. Lời giải
    // thích chỉ hiện khi có ít nhất một số thật sự bị cắt — không có gì bị cắt
    // thì cũng không có ký hiệu nào cần giải thích.
    var ge = s.ban_capped ? '≥' : ''
    setText('s-ban',   ge+s.ban_ip)
    setText('s-banid', ge+s.ban_id)
    setText('s-verif', (s.verified_capped ? '≥' : '')+s.verified)
    var capNote = document.getElementById('ov-cap-note')
    if(capNote) capNote.style.display = (s.ban_capped || s.verified_capped) ? '' : 'none'

    // Ẩn khỏi bảng: IDLE + TTL < 60s (sắp expire, không enforce).
    // IDLE với TTL còn lớn vẫn hiển thị với badge IDLE.
    var hiddenTotal = (s.ban_ip_hidden||0) + (s.ban_id_hidden||0)
    var hiddenSfx = hiddenTotal > 0 ? ' (+'+hiddenTotal+' sắp hết hạn, đã ẩn)' : ''
    // Bảng chỉ vẽ tối đa 50 dòng (mỗi dòng tốn 3 lệnh Redis). Nói rõ ra thay vì
    // để người đọc tưởng tổng bằng số dòng đang thấy.
    var shownSfx = (s.ban_ip_shown < s.ban_ip) ? ' — nạp được '+s.ban_ip_shown : ''
    var orphanSfx = (s.ban_id_orphan||0) > 0
      ? ' · '+s.ban_id_orphan.toLocaleString()+' identity không thuộc IP nào đang cấm (không hiện)'
      : ''
    setText('ban-count',
      ge+s.ban_ip.toLocaleString()+' IP · '+s.ban_id.toLocaleString()+' identity'
      + shownSfx + hiddenSfx + orphanSfx)

    // Status tag: active = L7 có hit trong 5 phút; idle = entry vẫn còn TTL
    // nhưng không có hit → traffic đã ngừng tới L7 (L3 lọc upstream hoặc bot dừng)
    function statusTag(r){
      if(r.status==='active'){
        return `<span class="tag tag-red" style="font-size:9px" title="L7 hit: ${r.last_hit||'-'}">ACTIVE</span>`
      }
      return `<span class="tag tag-gray" style="font-size:9px" title="No L7 hit in 5m — L3 or traffic stopped">IDLE</span>`
    }

    // Bảng "Top Banned IPs" của Overview ĐÃ GỠ: nó cắt 10 dòng đầu của cùng
    // `ban_ip_list` mà tab Bans vẽ đầy đủ kèm identity con và nút gỡ cấm —
    // trùng lặp thuần tuý, lại còn khiến thẻ "50" và bảng "10 dòng" mâu thuẫn
    // nhau ngay trên một màn hình.

    // Bans tab: ONLY banned IPs, each with its banned identities (tidy)
    // Group headers = chỉ IP đang bị ban. Identity chỉ hiện nếu IP của nó cũng bị ban.
    var groups={}
    for(var r of d.ban_ip_list||[]){
      groups[r.ip]={ip:r.ip,risk:Math.max(r.rep||0,r.ip_risk||0),
                    ttl_sec:r.ttl_sec,status:r.status,last_hit:r.last_hit,ids:[]}
    }
    for(var r of d.ban_id_list||[]){
      if(r.ip && groups[r.ip]) groups[r.ip].ids.push(r)   // bỏ identity trên IP chưa bị ban
    }
    BANS.groups = groups
    BANS.keys = Object.keys(groups).sort(function(a,b){return (groups[b].risk||0)-(groups[a].risk||0)})
    // Giữ nguyên trang đang xem qua các lần tự nạp lại 60s — nhảy về trang 1
    // mỗi phút thì không ai đọc hết được 19 trang.
    renderBansPage(BANS.page)
    setHTML('actor-ban-status', d.actor_bans_error ? 'Actor ban lookup failed' :
      (d.actor_bans_capped ? 'Partial list: scan limit reached' : ''))
    setHTML('t-actor-bans', (d.actor_bans||[]).map(function(r){
      return `<tr><td>${esc(r.host)}</td><td class="mono">${esc(r.id)}</td><td>${fmtTTL(r.ttl_sec)}</td><td>${esc(r.reason)}</td><td><button class="btn btn-red" onclick="unbanActor('${r.host}','${r.id}')">Unban this host</button></td></tr>`
    }).join('') || nodata(5))

    // Threats: rep IPs
    var rt=''
    for(var r of d.rep_ips||[]){
      rt+=`<tr><td class="mono">${r.ip}</td><td>${bar(r.score)}${(r.score*100).toFixed(0)}%</td><td>${tag(r.score)}</td></tr>`
    }
    setHTML('t-rep', rt||nodata(3))

    // Threats: high risk FP
    var rk=''
    for(var r of d.high_risk||[]){
      rk+=`<tr><td class="mono">${trunc(r.id,20)}</td><td>${bar(r.risk)}${(r.risk*100).toFixed(0)}%</td><td>${tag(r.risk)}</td></tr>`
    }
    setHTML('t-risk', rk||nodata(3))

    // Whitelist IPs
    var wi=''
    for(var ip of d.wl_ips||[]){
      wi+=`<tr><td class="mono">${ip}</td>
      <td><button class="btn btn-gray" style="font-size:11px;padding:2px 7px" onclick="removeWlIp('${ip}')">Remove</button></td></tr>`
    }
    setHTML('t-wl-ip', (d.wl_capped?caprow(2):'')+(wi||nodata(2)))

    // Whitelist URLs
    var wu=''
    for(var u of d.wl_urls||[]){
      wu+=`<tr><td class="mono">${u}</td>
      <td><button class="btn btn-gray" style="font-size:11px;padding:2px 7px" onclick="removeWlUrl('${u}')">Remove</button></td></tr>`
    }
    setHTML('t-wl-url', wu||nodata(2))

    // Feed sync
    var ts=d.threat_sync||{}
    setText('sync-time', ts.last_sync||'-')
    setText('sync-ip',   (ts.ip_loaded||0).toLocaleString())
    setText('sync-asn',  (ts.asn_loaded||0).toLocaleString())

    setText('status','Updated: '+new Date().toLocaleTimeString('vi-VN'))
    renderDomains(d)
    renderDevices(d)
    renderFleet(d)
    // UA info
    if(d.ua_info){
      setText('ua-count', (d.ua_info.count||0).toLocaleString())
      setText('ua-sync-time', d.ua_info.sync_time||'never')
      var uc=''
      for(var p of (d.ua_info.custom||[])){
        uc+=`<tr><td class="mono">${p}</td>
        <td><button class="btn btn-gray" style="font-size:11px;padding:2px 7px"
            onclick="removeUaCustom('${p}')">Remove</button></td></tr>`
      }
      setHTML('t-ua-custom', uc||nodata(2))
    }
    // Intelligence tab data — inside .then(d) so 'd' is in scope
    // Good bot DNS
    var gb=''
    for(var r of (d.goodbot_dns||[])){
      // ttl >= 0 = them tay qua panel, se tu het han. ttl -1 = seed tu goodbot.json.
      var src = (r.ttl>=0)
        ? `<span class="tag tag-orange" title="Thêm tay qua panel — sẽ tự hết hạn. Đưa vào core/data/goodbot.json để giữ lâu dài.">tạm ${Math.ceil(r.ttl/86400)}n</span>`
        : `<span class="tag tag-green" title="Seed từ core/data/goodbot.json">file</span>`
      gb+=`<tr><td class="mono">${r.name} ${src}</td><td class="mono gray">${r.suffixes}</td>
      <td><button class="btn btn-gray" style="font-size:11px;padding:2px 7px" onclick="goodbotDnsDel('${r.name}')">Remove</button></td></tr>`
    }
    setHTML('t-goodbot-dns', (d.goodbot_capped?caprow(3):'')+(gb||nodata(3)))
    // JA3 list
    var jl=''
    for(var r of (d.ja3_list||[])){
      var sc=r.status==='allow'?'tag-green':'tag-red'
      jl+=`<tr><td class="mono" style="font-size:10px">${r.hash}</td>
      <td><span class="tag ${sc}">${r.status}</span></td>
      <td><button class="btn btn-gray" style="font-size:11px;padding:2px 7px" onclick="ja3Remove('${r.hash}')">Remove</button></td></tr>`
    }
    setHTML('t-ja3-list', (d.ja3_capped?caprow(3):'')+(jl||nodata(3)))
  })
  .catch(e=>setText('status','Error: '+e.message))
}

// ── Overview: 5 biểu đồ cột 7 ngày ──────────────────────────────────────
// Small multiples chứ không gộp một biểu đồ: năm đại lượng lệch nhau hàng chục
// lần (Tổng ~400k, Challenge ~1k), vẽ chung một trục thì bốn cột dưới bẹp thành
// đường kẻ. Mỗi biểu đồ tự chuẩn hoá theo đỉnh CỦA CHÍNH NÓ, nên đọc được
// XU HƯỚNG; con số tuyệt đối nằm ở dòng lớn phía trên và trong tooltip.
function renderOverviewCharts(daily, today){
  var METRICS=[
    {k:'req',       label:'Tổng request', color:'#58a6ff'},
    {k:'allow',     label:'Clean',        color:'#3fb950'},
    {k:'monitor',   label:'Monitor',      color:'#8b949e'},
    {k:'throttled', label:'Throttled',    color:'#f0883e'},
    {k:'block',     label:'Block',        color:'#f85149'}
  ]
  if(!daily || daily.length===0){
    setHTML('ov-charts','<div class="sc"><div class="sl">chưa có dữ liệu 7 ngày</div></div>')
    return
  }
  var tot=today.req||0
  var html=''
  for(var m of METRICS){
    var vals=daily.map(function(r){ return r[m.k]||0 })
    var max=Math.max.apply(null,[1].concat(vals))
    var cur=today[m.k]||0
    var sub=(m.k!=='req'&&tot>0) ? ((cur/tot)*100).toFixed(1)+'% lưu lượng' : 'hôm nay'

    var bars='', axis=''
    for(var i=0;i<vals.length;i++){
      var v=vals[i]
      var h=Math.round((v/max)*100)
      if(v>0&&h<3) h=3           // giá trị khác 0 luôn phải nhìn thấy được
      var last=(i===vals.length-1)
      var op=last?'1':'.5'
      var ring=last?';box-shadow:0 0 0 1px '+m.color:''
      bars+='<div title="'+(daily[i].day||'')+': '+v.toLocaleString()+'" '
          + 'style="flex:1;display:flex;align-items:flex-end;height:52px">'
          + '<div style="width:100%;height:'+h+'%;min-height:1px;background:'+m.color
          + ';opacity:'+op+';border-radius:2px 2px 0 0'+ring+'"></div></div>'
      axis+='<div style="flex:1;text-align:center;font-size:9px;color:#8b949e">'
          + (daily[i].day||'').split('/')[0]+'</div>'
    }
    html+='<div class="sc" style="text-align:left;padding:10px 12px">'
      + '<div style="font-size:11px;color:#8b949e">'+m.label+'</div>'
      + '<div style="font-size:20px;font-weight:700;color:'+m.color+';line-height:1.25">'
      +   cur.toLocaleString()+'</div>'
      + '<div style="font-size:10px;color:#8b949e;margin-bottom:6px">'+sub+'</div>'
      + '<div style="display:flex;gap:2px;align-items:flex-end">'+bars+'</div>'
      + '<div style="display:flex;gap:2px;margin-top:2px">'+axis+'</div>'
      + '</div>'
  }
  setHTML('ov-charts', html)
}

// ── Bảng Bans: phân trang phía client ────────────────────────────────────
// Dữ liệu về một lần rồi giữ trong BANS; nút chuyển trang chỉ vẽ lại, không
// gọi lại API. `page` được giữ qua mỗi lần tự nạp 60s — nhảy về trang 1 mỗi
// phút thì không ai đọc hết được 19 trang.
// `filter` mặc định 'active' — chỉ những IP CÒN ĐANG đâm vào tường.
// Lý do: đo 2026-08-10 trên cloud28-246 có 6.623 IP + 10.630 identity đang bị
// cấm, nhưng chỉ 44 khoá `ban:hit:*` (TTL 300s) tồn tại ⇒ **99,7% lệnh cấm
// đang ngủ**. Chúng là hồ sơ, không phải sự việc. Mặc định mở ra 67 trang hồ
// sơ ngủ thì không ai lật hết; mặc định 'active' cho thẳng thứ đang xảy ra.
var BANS={keys:[],groups:{},page:1,per:100,filter:'active'}

// Một IP tính là "đang hit" nếu chính nó, hoặc một identity dưới nó, có
// `ban:hit:` còn hạn (nghĩa là L7 vừa thi hành lệnh cấm trong 5 phút qua).
function banGroupActive(g){
  if(g.status==='active') return true
  for(var r of g.ids){ if(r.status==='active') return true }
  return false
}
function banVisibleKeys(){
  if(BANS.filter!=='active') return BANS.keys
  var groups=BANS.groups
  return BANS.keys.filter(function(k){ return banGroupActive(groups[k]) })
}
function setBanFilter(f){
  BANS.filter=f
  BANS.page=1
  renderBansPage(1)
}

var devIcons={'mobile':'📱','tablet':'📟','desktop':'🖥️','crawler':'🕷','tool':'🔧','unknown':'❓'}
var devMap={
  'mobile_chrome_android':'mobile','mobile_safari_ios':'mobile',
  'mobile_safari_ios_old':'mobile','custom_tab':'mobile','inapp':'mobile',
  'tablet_ipad':'tablet','tablet_android':'tablet',
  'desktop_chrome':'desktop','desktop_safari':'desktop',
  'desktop_firefox':'desktop','desktop_other':'desktop',
  'crawler':'crawler','http_client':'tool',
}
function devLabelOf(dev){
  var dg=devMap[dev||'']||'unknown'
  var di=devIcons[dg]||'❓'
  return dev&&dev!='?'?(di+' '+dev):'❓'
}
// TTL còn lại: -1 = vĩnh viễn, else s/m/h/d
function fmtTTL(sec){
  if(sec===undefined||sec===null) return '-'
  if(sec<0) return 'vĩnh viễn'
  if(sec<60) return sec+'s'
  if(sec<3600) return Math.floor(sec/60)+'m '+(sec%60)+'s'
  if(sec<86400) return Math.floor(sec/3600)+'h '+Math.floor((sec%3600)/60)+'m'
  return Math.floor(sec/86400)+'d '+Math.floor((sec%86400)/3600)+'h'
}
// Mọi dòng ở đây ĐỀU đang bị ban → badge BANNED; "đang hit" nếu còn traffic.
function banBadge(r){
  var hit = r.status==='active'
    ? ' <span class="gray" style="font-size:9px" title="Vẫn đang bị hit ('+(r.last_hit||'')+')">· đang hit</span>'
    : ''
  return '<span class="tag tag-red" style="font-size:9px">BANNED</span>'+hit
}
function esc(s){return (s||'').replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;')}

function unbanActor(host,id){
  if(!confirm('Unban actor on '+host+' only?')) return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'unban_actor',host:host,id:id})}).then(function(r){
      return r.json()
    }).then(function(r){alert(r.msg||'Done');location.reload()})
}

function renderBansPage(page){
  var groups=BANS.groups, per=BANS.per
  var gkeys=banVisibleKeys()

  // Thanh lọc — luôn hiện cả hai con số để không ai nhầm "44 dòng" là tổng.
  var nActive=0
  for(var k of BANS.keys){ if(banGroupActive(groups[k])) nActive++ }
  var fbtn=function(f,label,n){
    var on=BANS.filter===f
    if(on) return `<span class="tag tag-red" style="padding:4px 10px;margin-right:6px">${label} (${n.toLocaleString()})</span>`
    return `<button class="btn btn-gray" style="font-size:11px;padding:4px 10px;margin-right:6px" onclick="setBanFilter('${f}')">${label} (${n.toLocaleString()})</button>`
  }
  setHTML('ban-filter',
    fbtn('active','⚡ Đang hit',nActive)+fbtn('all','📋 Tất cả',BANS.keys.length)+
    `<span class="gray" style="font-size:11px">— "đang hit" = L7 vừa thi hành lệnh cấm trong 5 phút qua. Phần còn lại là hồ sơ còn hạn nhưng không có lưu lượng.</span>`)

  var pages=Math.max(1, Math.ceil(gkeys.length/per))
  if(page<1) page=1
  if(page>pages) page=pages
  BANS.page=page
  var from=(page-1)*per, to=Math.min(from+per, gkeys.length)

  var gh=''
  for(var k of gkeys.slice(from,to)){
    var g=groups[k]
    // ── IP group-header row (IP này CHẮC CHẮN đang bị ban) ──
    gh+=`<tr style="background:rgba(248,81,73,.07)">
      <td class="mono"><b>${g.ip}</b></td>
      <td class="gray" style="font-size:11px">IP · ${g.ids.length} id</td>
      <td>${bar(g.risk)}${(g.risk*100).toFixed(0)}%</td>
      <td class="gray" style="font-size:11px">${fmtTTL(g.ttl_sec)}</td>
      <td>${banBadge(g)}</td>
      <td><button class="btn btn-red" style="font-size:11px;padding:2px 7px" onclick="unbanIp('${g.ip}')">Unban IP</button>
          <button class="btn btn-green" style="font-size:11px;padding:2px 7px;margin-left:4px" onclick="wlFromBan('${g.ip}')">Whitelist IP</button></td>
    </tr>`
    // ── identity rows under this IP (UA ở tooltip để soi bot giả) ──
    for(var r of g.ids){
      gh+=`<tr>
        <td class="mono" style="font-size:11px;padding-left:20px" title="UA: ${esc(r.ua)}">↳ ${trunc(r.id,20)}</td>
        <td style="font-size:11px" title="UA: ${esc(r.ua)}">${devLabelOf(r.device)}</td>
        <td>${bar(r.risk)}${(r.risk*100).toFixed(0)}%</td>
        <td class="gray" style="font-size:11px">${fmtTTL(r.ttl_sec)}</td>
        <td>${banBadge(r)}</td>
        <td><button class="btn btn-red" style="font-size:11px;padding:2px 7px" onclick="unbanId('${r.id}')">Unban</button>
            <button class="btn btn-green" style="font-size:11px;padding:2px 7px;margin-left:4px" onclick="whitelistId('${r.id}')">Whitelist</button></td>
      </tr>`
    }
  }
  setHTML('t-ban-grouped', gh||nodata(6))

  // Thanh chuyển trang. Chỉ hiện khi thật sự có nhiều hơn một trang.
  if(pages<=1){ setHTML('ban-pager',''); return }
  var btn=function(p,label,dis){
    if(dis) return `<span class="tag tag-gray" style="padding:3px 9px;margin-right:4px">${label}</span>`
    return `<button class="btn btn-gray" style="font-size:11px;padding:3px 9px;margin-right:4px" onclick="renderBansPage(${p})">${label}</button>`
  }
  var nav=btn(1,'« đầu',page===1)+btn(page-1,'‹ trước',page===1)
  // Cửa sổ 5 số quanh trang hiện tại — 19 trang mà liệt kê hết thì rối mắt.
  var lo=Math.max(1,page-2), hi=Math.min(pages,lo+4)
  lo=Math.max(1,hi-4)
  for(var p=lo;p<=hi;p++){
    nav += p===page
      ? `<span class="tag tag-red" style="padding:3px 9px;margin-right:4px"><b>${p}</b></span>`
      : btn(p,String(p),false)
  }
  nav+=btn(page+1,'sau ›',page===pages)+btn(pages,'cuối »',page===pages)
  nav+=`<span class="gray" style="font-size:11px;margin-left:8px">trang ${page}/${pages} — IP ${from+1}–${to} / ${gkeys.length}</span>`
  setHTML('ban-pager', nav)
}

function renderDomains(d){
  // Domain stats table
  var ds=''
  for(var r of (d.domain_stats||[])){
    var total=r.req||0
    var blk=r.block||0
    var pct=total>0?((blk/total)*100).toFixed(1)+'%':'0%'
    var cls=blk>100?'red':blk>20?'orange':'green'
    ds+=`<tr>
      <td class="mono"><b>${r.host}</b></td>
      <td>${total.toLocaleString()}</td>
      <td class="green">${(r.allow||0).toLocaleString()}</td>
      <td class="gray">${(r.monitor||0).toLocaleString()}</td>
      <td class="orange">${(r.throttled||0).toLocaleString()}</td>
      <td class="orange">${(r.challenge||0).toLocaleString()}</td>
      <td class="red">${blk.toLocaleString()}</td>
      <td class="${cls}"><b>${pct}</b></td>
    </tr>`
  }
  setHTML('t-domain-stats', ds||nodata(8))

  // Ban context table
  var bc=''
  for(var r of (d.ban_ctx_list||[])){
    bc+=`<tr>
      <td class="mono">${r.ip}</td>
      <td class="mono gray" style="font-size:10px">${trunc(r.identity||'',16)}</td>
      <td class="mono">${r.domain}</td>
      <td>${bar(r.score/100)}${r.score}</td>
      <td class="gray" style="font-size:11px">${r.ttl}</td>
      <td><button class="btn btn-red" style="font-size:11px;padding:2px 7px"
          onclick="unbanIp('${r.ip}')">Unban IP</button>
          <button class="btn btn-green" style="font-size:11px;padding:2px 7px;margin-left:4px"
          onclick="wlFromBan('${r.ip}')">Whitelist</button></td>
    </tr>`
  }
  setHTML('t-ban-domain', bc||nodata(6))
}

function nodata(cols){
  return `<tr><td colspan="${cols}" style="text-align:center;color:#484f58;padding:16px">Không có dữ liệu</td></tr>`
}
// Dòng cảnh báo chèn ĐẦU bảng khi `scan_keys` chạm trần. Không có nó thì một
// danh sách thiếu trông y hệt một danh sách đủ — đúng cách lỗi 2026-08-31 sống
// sót: ba máy hiện 18/17/15 mục trên tổng 41, không máy nào báo gì.
function caprow(cols){
  return `<tr><td colspan="${cols}" style="color:var(--color-accent-orange,#f0883e);font-size:11px;padding:6px 8px">`
       + `⚠ Danh sách BỊ CẮT — SCAN chạm trần, đây không phải toàn bộ. `
       + `Đối chiếu bằng <code>redis-cli --scan</code>, và xem <code>scan_keys cham tran</code> trong error.log.</td></tr>`
}
function uaAction(action){
  var pat=document.getElementById('inp-ua-pat').value.trim()
  if(!pat){alert('Nhập pattern UA');return}
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',
    headers:adminHeaders(),
    body:JSON.stringify({action:action,pattern:pat})
  }).then(r=>r.json()).then(d=>{
    var el=document.getElementById('msg-ua')
    el.className='msg '+(d.ok?'ok':'err')
    el.textContent=d.msg
    el.style.display='block'
    setTimeout(()=>el.style.display='none',3000)
    if(d.ok){document.getElementById('inp-ua-pat').value='';load()}
  })
}
function uaSync(){
  if(!confirm('Sync UA patterns từ github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',
    headers:adminHeaders(),
    body:JSON.stringify({action:'ua_sync'})
  }).then(r=>r.json()).then(d=>alert(d.msg))
}
function removeUaCustom(pat){
  if(!confirm('Remove UA pattern: '+pat+'?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',
    headers:adminHeaders(),
    body:JSON.stringify({action:'ua_del',pattern:pat})
  }).then(()=>load())
}
function goodbotDnsAdd(){
  var name=document.getElementById('inp-gb-name').value.trim()
  var sfx=document.getElementById('inp-gb-sfx').value.trim()
  if(!name||!sfx){alert('Nhập bot name và DNS suffixes');return}
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'goodbot_dns_add',name:name,suffixes:sfx})
  }).then(r=>r.json()).then(d=>{alert(d.msg);load()})
}
function goodbotDnsDel(name){
  if(!confirm('Remove good bot: '+name+'?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'goodbot_dns_del',name:name})
  }).then(r=>r.json()).then(d=>{load()})
}
function ja3Action(action){
  var hash=document.getElementById('inp-ja3').value.trim()
  if(!hash||hash.length!==32){alert('Nhập JA3 hash (32 hex chars)');return}
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:action,hash:hash})
  }).then(r=>r.json()).then(d=>{alert(d.msg);load()})
}
function ja3Remove(hash){
  if(!confirm('Remove JA3: '+hash.substring(0,8)+'...?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'ja3_remove',hash:hash})
  }).then(r=>r.json()).then(d=>{load()})
}
function wlFromBan(ip){
  if(!confirm('Whitelist & unban IP: '+ip+'?'))return
  fetch('/antibot-admin/wl',{method:'POST',credentials:'include',headers:adminHeaders(),
    body:JSON.stringify({action:'wl_ip_add',ip:ip})
  }).then(r=>r.json()).then(d=>{alert(d.msg);load()})
}

function renderDevices(d){
  var devs = d.device_stats || []
  var icons = {desktop:'🖥',mobile:'📱',tablet:'📟',crawler:'🕷',tool:'🔧',unknown:'❓',no_ua:'🕳',verified:'🍪',gate:'🚪'}
  var labels = {desktop:'Browser · Desktop',mobile:'Browser · Mobile',tablet:'Browser · Tablet',
                crawler:'Crawler',tool:'Tool',unknown:'Unknown (UA lạ)',no_ua:'Không gửi UA',
                verified:'Verified (cookie fast-path)',gate:'Chặn ở cửa'}
  var notes  = {unknown:'UA có dáng browser nhưng không khớp rule nào trong device_classifier',
                no_ua:'Không gửi header User-Agent. Bản thân điều đó là tín hiệu bot (ua_anomaly đặt ua_flag=0.5), không phải "chưa nhận dạng được"',
                verified:'Đã giải PoW từ trước, cookie còn hiệu lực — thoát trước STEPS_COMMON nên không phân loại thiết bị',
                gate:'ban IP / fleet dyn-block — exit trước device_classifier (STEPS_COMMON bước 10)'}

  // Summary cards
  for(var dev of devs){
    setText('dev-'+dev.group+'-total', (dev.total||0).toLocaleString())
  }

  // Bảng hai trục. Trục "ai truy cập" luôn cộng đúng 100% vì async/logger.lua
  // tăng `dev_<nhóm>` và `ibd_<nhóm>_<ý định>` CÙNG MỘT LẦN cho mỗi request.
  // Nếu chúng lệch nhau thì đó là lỗi ĐỌC chứ không phải lỗi ghi — nên hiển thị
  // cảnh báo thay vì lặng lẽ in ra một tỷ lệ vô lý (Human 114%).
  var rows = ''
  var ibd  = d.intent_by_device || {}
  var maxTotal = Math.max(1, ...devs.map(d=>d.total||0))
  var grand = 0
  for(var dv of devs){ grand += dv.total||0 }

  var INTENT_VIEW = [
    {k:'human',   label:'Human',    color:'#3fb950'},
    {k:'goodbot', label:'Good bot', color:'#58a6ff'},
    {k:'watch',   label:'Watch',    color:'#8b949e'},
    {k:'bot',     label:'Bad bot',  color:'#f85149'}
  ]

  for(var dev of devs){
    var total   = dev.total     || 0
    var clean   = dev.clean     || 0
    var mon     = dev.monitor   || 0
    var thr     = dev.throttled || 0
    var chal    = dev.challenge || 0
    var blk     = dev.block     || 0
    var pct     = total > 0 ? ((blk/total)*100).toFixed(1)+'%' : '0%'
    var cls     = blk > total*0.3 ? 'red' : blk > total*0.1 ? 'orange' : 'green'
    var dg      = dev.group
    var src     = ibd[dg] || {}

    // Mẫu số là TỔNG CÁC Ô Ý ĐỊNH, không phải `dev_<nhóm>`. Nhờ vậy thanh luôn
    // đúng 100% kể cả khi hai nguồn lệch; phần lệch được nêu riêng ở cột Tổng.
    var isum = 0
    for(var iv of INTENT_VIEW){ isum += (src[iv.k]||0) }

    var seg = '', legend = ''
    if(isum > 0){
      for(var iv of INTENT_VIEW){
        var n = src[iv.k]||0
        if(n === 0) continue
        var w = (n/isum)*100
        seg += '<div title="'+iv.label+': '+n.toLocaleString()+' ('+w.toFixed(1)+'%)" '
             + 'style="width:'+w+'%;background:'+iv.color+'"></div>'
        if(w >= 8) legend += '<span style="color:'+iv.color+';margin-right:8px">'
             + iv.label+' '+w.toFixed(0)+'%</span>'
      }
    }
    var barCell = isum > 0
      ? '<div style="display:flex;height:9px;border-radius:3px;overflow:hidden;min-width:120px">'+seg+'</div>'
        + '<div style="font-size:10px;margin-top:3px">'+legend+'</div>'
      : '<span class="gray" style="font-size:11px">chưa có dữ liệu</span>'

    var botPct = isum > 0 ? (((src.bot||0)/isum)*100).toFixed(0)+'%' : '-'
    var botCls = (src.bot||0) > isum*0.5 ? 'red' : (src.bot||0) > isum*0.2 ? 'orange' : 'gray'

    // Lệch > 1% giữa hai nguồn = dấu hiệu số liệu bị cắt. Nêu ra, đừng giấu.
    var drift = (total > 0 && isum > 0) ? Math.abs(isum-total)/total : 0
    var warn = drift > 0.01
      ? ' <span class="orange" style="font-size:10px" title="dev_'+dg+'='+total.toLocaleString()
        +' nhưng tổng các ô ý định='+isum.toLocaleString()+'. Hai nguồn phải bằng nhau — lệch nghĩa là dữ liệu đọc bị thiếu.">⚠ lệch '
        +(drift*100).toFixed(0)+'%</span>'
      : ''
    var share = grand > 0 ? ' <span class="gray" style="font-size:10px">'
                + ((total/grand)*100).toFixed(1)+'%</span>' : ''

    var note = notes[dg] ? ' <span class="gray" style="cursor:help" title="'+notes[dg]+'">ⓘ</span>' : ''

    rows += '<tr>'
      + '<td><b>' + (icons[dg]||'') + ' ' + (labels[dg]||dg) + '</b>' + note + '</td>'
      + '<td>' + total.toLocaleString() + share + warn + '</td>'
      + '<td style="min-width:150px">' + barCell + '</td>'
      + '<td class="' + botCls + '"><b>' + botPct + '</b></td>'
      + '<td class="green">' + clean.toLocaleString() + '</td>'
      + '<td class="gray">' + mon.toLocaleString() + '</td>'
      + '<td class="orange">' + thr.toLocaleString() + '</td>'
      + '<td class="orange">' + chal.toLocaleString() + '</td>'
      + '<td class="red">' + blk.toLocaleString() + '</td>'
      + '<td class="' + cls + '"><b>' + pct + '</b></td>'
      + '</tr>'
  }
  setHTML('t-device-stats', rows || nodata(10))

  // Bar chart
  var chart = ''
  for(var dev of devs){
    var total  = dev.total   || 0
    var blk    = dev.block   || 0
    var chal   = dev.challenge || 0
    // `monitor` (ghi sổ nhưng cho đi) và `throttled` (429) gộp thành một dải
    // giữa — chúng không sạch mà cũng không phải bị chặn hẳn.
    var mid    = (dev.monitor||0) + (dev.throttled||0)
    var clean  = dev.clean || 0
    if(total === 0) continue
    var wPct   = Math.round((total/maxTotal)*100)
    var blkW   = total > 0 ? Math.round((blk/total)*100)  : 0
    var chalW  = total > 0 ? Math.round((chal/total)*100) : 0
    var midW   = total > 0 ? Math.round((mid/total)*100)  : 0
    var actW   = Math.max(0, 100 - blkW - chalW - midW)
    chart += '<div style="margin-bottom:14px">'
      + '<div style="display:flex;justify-content:space-between;margin-bottom:3px">'
      + '<span style="font-size:12px">' + (icons[dev.group]||'') + ' ' + (labels[dev.group]||dev.group) + '</span>'
      + '<span style="font-size:11px;color:#8b949e">' + total.toLocaleString() + ' reqs</span>'
      + '</div>'
      + '<div style="background:#21262d;border-radius:4px;height:18px;overflow:hidden;display:flex">'
      + '<div style="width:'+actW+'%;background:#3fb950;transition:width .4s" title="Clean: '+clean+'"></div>'
      + '<div style="width:'+midW+'%;background:#8b949e;transition:width .4s" title="Monitor + Throttled: '+mid+'"></div>'
      + '<div style="width:'+chalW+'%;background:#f0883e;transition:width .4s" title="Challenge: '+chal+'"></div>'
      + '<div style="width:'+blkW+'%;background:#f85149;transition:width .4s" title="Block: '+blk+'"></div>'
      + '</div>'
      + '<div style="display:flex;gap:12px;margin-top:3px;font-size:10px;color:#8b949e">'
      + '<span style="color:#3fb950">■ Clean: '+clean.toLocaleString()+'</span>'
      + '<span style="color:#8b949e">■ Monitor+Throttled: '+mid.toLocaleString()+'</span>'
      + '<span style="color:#f0883e">■ Challenge: '+chal.toLocaleString()+'</span>'
      + '<span style="color:#f85149">■ Block: '+blk.toLocaleString()+'</span>'
      + '</div>'
      + '</div>'
  }
  setHTML('dev-bar-chart', chart || '<div style="color:#8b949e;font-size:12px;padding:16px">Chưa có dữ liệu hôm nay</div>')

  // Unknown UA samples
  var samples = d.ua_unknown_samples || []
  var sr = ''
  for(var ua of samples){
    var cls = ua.match(/python|curl|go-http|java|scrapy|okhttp|requests/i)
      ? 'red' : ua.match(/mozilla|webkit|gecko/i) ? 'orange' : 'gray'
    sr += '<tr><td class="mono ' + cls + '" style="font-size:11px;word-break:break-all">' + ua + '</td></tr>'
  }
  setHTML('t-ua-unknown', sr || nodata(1))

  // Intent stats
  var intents = d.intent_stats || {}
  var irows = ''
  var imap = [
    {key:'human',   label:'👤 Human',      cls:'green'},
    {key:'goodbot', label:'✅ Good bot',   cls:'blue'},
    {key:'bot',     label:'🤖 Bad bot',    cls:'red'},
    {key:'watch',   label:'👁 Watch',      cls:'orange'},
  ]
  for(var im of imap){
    var s = intents[im.key] || {total:0,monitor:0,throttled:0,challenge:0,block:0}
    // Cùng nguyên tắc như bảng trên: Clean là phần dư SAU KHI trừ hết mọi
    // action có tên, không phải "mọi thứ không bị chặn".
    var clean = Math.max(0, (s.total||0) - (s.monitor||0) - (s.throttled||0)
                                         - (s.challenge||0) - (s.block||0))
    var pct = s.total > 0 ? (((s.block||0)/s.total)*100).toFixed(1)+'%' : '0%'
    irows += '<tr>'
      + '<td><b class="'+im.cls+'">'+im.label+'</b></td>'
      + '<td>'+(s.total||0).toLocaleString()+'</td>'
      + '<td class="green">'+clean.toLocaleString()+'</td>'
      + '<td class="gray">'+((s.monitor||0)).toLocaleString()+'</td>'
      + '<td class="orange">'+((s.throttled||0)).toLocaleString()+'</td>'
      + '<td class="orange">'+((s.challenge||0)).toLocaleString()+'</td>'
      + '<td class="red">'+((s.block||0)).toLocaleString()+'</td>'
      + '<td class="'+im.cls+'"><b>'+pct+'</b></td>'
      + '</tr>'
  }
  setHTML('t-intent-stats', irows || nodata(8))
}

function fmtFirstSeen(ts){
  if(!ts || ts<=0) return '-'
  var diff = Math.floor(Date.now()/1000) - ts
  if(diff < 60)    return diff + 's ago'
  if(diff < 3600)  return Math.floor(diff/60) + 'm ago'
  if(diff < 86400) return Math.floor(diff/3600) + 'h ago'
  return Math.floor(diff/86400) + 'd ago'
}

function fleetStatusTag(s){
  if(s === 'confirm') return '<span class="tag tag-red">CONFIRM</span>'
  if(s === 'suspect') return '<span class="tag tag-orange">SUSPECT</span>'
  return '<span class="tag tag-gray">'+(s||'-')+'</span>'
}

function renderFleet(d){
  setText('fleet-mode', d.fleet_mode || 'shadow')

  var cands = d.fleet_candidates || []
  setText('fleet-cand-count', cands.length)
  var rows = ''
  for(var c of cands){
    var scoreCls = c.score >= 0.7 ? 'red' : (c.score >= 0.5 ? 'orange' : 'gray')
    rows += '<tr>'
      + '<td class="mono"><b>' + c.cidr + '</b></td>'
      + '<td>' + fleetStatusTag(c.status) + '</td>'
      + '<td class="' + scoreCls + '"><b>' + (c.score||0).toFixed(2) + '</b></td>'
      + '<td>' + (c.fp_poverty||0).toFixed(2) + '</td>'
      + '<td>' + (c.path_convergence||0).toFixed(2) + '</td>'
      + '<td>' + (c.cookie_vacuum||0).toFixed(2) + '</td>'
      + '<td class="mono">' + (c.hits||0).toLocaleString() + '</td>'
      + '<td class="mono">' + (c.distinct_ips||0) + '</td>'
      + '<td class="mono">' + (c.distinct_fp||0) + '</td>'
      + '<td>' + fmtFirstSeen(c.first_seen) + '</td>'
      + '</tr>'
  }
  setHTML('t-fleet-24', rows || nodata(10))

  var r16 = d.fleet_rollup_16 || []
  setText('fleet-r16-count', r16.length)
  var rows16 = ''
  for(var r of r16){
    rows16 += '<tr>'
      + '<td class="mono"><b>' + r.cidr + '</b></td>'
      + '<td>' + fleetStatusTag(r.status) + '</td>'
      + '<td class="mono">' + (r.sub_count||0) + '</td>'
      + '<td>' + fmtFirstSeen(r.first_seen) + '</td>'
      + '</tr>'
  }
  setHTML('t-fleet-16', rows16 || nodata(4))

  var dyn = d.fleet_dyn_blocks || []
  setText('fleet-dyn-count', dyn.length)
  var rowsd = ''
  for(var dn of dyn){
    rowsd += '<tr>'
      + '<td class="mono"><b>' + dn.cidr + '</b></td>'
      + '<td style="font-size:11px;color:#8b949e">' + (dn.info||'-') + '</td>'
      + '<td class="mono">' + (dn.ttl||0) + '</td>'
      + '</tr>'
  }
  setHTML('t-fleet-dyn', rowsd || nodata(3))
}

// 10s -> 60s. Moi lan nap chay ~18 lenh scan_keys, moi lenh la mot loat
// round-trip SCAN sang Redis. Mot tab de mo o 10s = ~18 vong quet keyspace
// moi 10 giay, chay lien tuc ca ngay. Xem chu thich scan_keys dau file.
setInterval(load,60000)
load()
</script>
</body>
</html>]])
end

-- ── FIM: canh bao CRITICAL/MUPLUG tu `waf/scripts/fim.sh` ─────────────
--
-- VI SAO ROUTE NAY TON TAI. Vu 20-09-2026: 13 webshell trong `mu-plugins` song
-- hai thang tren mot site. `fim.sh` DA phat hien va DA bao dung ngay dau — no
-- in ra stdout, cron gui mail, `exit 1`. Co che chay du. No hong o cho mail cron
-- tren shared hosting la mot ho den: 13 lan bao, khong ai mo.
--
-- Nen day KHONG phai mot canh bao nua, ma la doi NOI canh bao di toi. `fim.sh`
-- ghi `fim_critical.log` (chi MUPLUG + CRITICAL, tu cat vong o 400 dong); trang
-- nay doc file do.
--
-- `io.open` HOP LE o day: router chay trong `content_by_lua`, khong phai
-- `log_by_lua`. Luat cam cosocket o log phase khong ap vao day, va day la doc
-- file chu khong phai Redis.
--
-- KHONG dung `lua_shared_dict` moi: file la nguon su that duy nhat, va them mot
-- ban sao trong shm la them mot cho de hai ben lech nhau.
local FIM_CRITLOG = "/var/log/antibot/fim_critical.log"
local FIM_MAX_LINES = 200

local function render_fim()
    ngx.header["Content-Type"] = "application/json"

    local fh, oerr, oerrno = io.open(FIM_CRITLOG, "r")
    if not fh then
        -- PHAN BIET "khong co canh bao" voi "khong doc duoc". Gop hai cai lai la
        -- dung loi da giet `wp_paths.mark()` 4 thang: mot trang bao "sach" trong
        -- khi that ra no khong nhin thay gi. `exists=false` de UI noi duoc dieu
        -- do, thay vi ve mot bang rong.
        --
        -- `cause` tach tiep hai nguyen nhan, vi chung la HAI VIEC KHAC NHAU va
        -- bo chung cung mot cau la lap lai chinh loi gop o tren o mot tang sau:
        --   ENOENT(2) -> `fim.sh` CHUA CHAY lan nao   -> buoc 1 CHUA SONG
        --   EACCES(13)-> file co, nginx khong doc duoc -> MAT DUONG RA
        -- Do duoc tu code `fim.sh` 10-10: dong 243-245 tao `$CRITLOG` RONG o MOI
        -- lan chay, TRUOC khi quet. Nen "file khong ton tai" la bang chung chac
        -- chan rang chua lan chay nao hoan tat, chu khong phai "chay roi, sach".
        -- Hai tinh huong doi hoi hai hanh dong khac nhau cua nguoi van hanh:
        -- mot cai can `fim.sh baseline`, cai kia can `chgrp nginx`.
        local cause = "unknown"
        if oerrno == 2       then cause = "never_run"
        elseif oerrno == 13  then cause = "no_permission" end
        ngx.say(cjson.encode({
            exists = false,
            cause  = cause,
            errno  = oerrno,
            reason = tostring(oerr),
            lines  = setmetatable({}, cjson.array_mt),
        }))
        return
    end

    -- Doc het roi giu N dong CUOI. File da bi `fim.sh` cat o 400 dong nen day la
    -- gioi han thu hai, khong phai gioi han duy nhat.
    local all, n = {}, 0
    for line in fh:lines() do
        n = n + 1
        all[n] = line
    end
    fh:close()

    local from = n - FIM_MAX_LINES + 1
    if from < 1 then from = 1 end
    local out, m = {}, 0
    for i = from, n do
        m = m + 1
        out[m] = all[i]
    end

    -- Dem theo BAC, de trang chinh hien duoc mot con so ma khong phai doc het.
    -- Chi dem dong liet ke/gom nhom that (co nhan o dau dong), khong dem dong
    -- `[trang thai]`.
    --
    -- `sections` dem dong tieu de `=== ... ===`. VI SAO CAN, do duoc tu code
    -- `fim.sh` 10-10: BA khoi ghi `$CRITLOG` bang tieu de `=== ... ===` + dong
    -- chi tiet thut le HAI space (SHADOW `h-:php` — chinh chu ky thegioibds,
    -- ton dong mu-plugins, khuon md5x3), KHONG dong nao mang tien to
    -- `MUPLUG `/`CRITICAL `. Nen neu mot trong ba la phat hien DUY NHAT thi
    -- `muplug+critical == 0`, va JS an ca the (`n===0`) — phat hien nam trong
    -- log nhung VO HINH tren dashboard. Dung lai ho `feedback_alert_reaches_nobody`
    -- ma chinh the nay sinh ra de bit. Dem tieu de de `n>0` khi co bat ky khoi nao.
    local muplug, crit, sections = 0, 0, 0
    for i = 1, m do
        if     out[i]:find("^MUPLUG ")   then muplug   = muplug + 1
        elseif out[i]:find("^CRITICAL ") then crit     = crit + 1
        elseif out[i]:find("^=== ")      then sections = sections + 1 end
    end

    ngx.say(cjson.encode({
        exists   = true,
        total    = n,
        shown    = m,
        truncated = (from > 1),
        muplug   = muplug,
        critical = crit,
        sections = sections,
        lines    = (m > 0) and out or setmetatable({}, cjson.array_mt),
    }))
end

-- ── /antibot-admin/fimwaf: tab WAF — giam sat file theo DOMAIN ────────
--
-- VI SAO CAN MOT ENDPOINT RIENG, khong mo rong `/fim`. `/fim` tra N dong CUOI
-- cua `fim_critical.log` nguyen van, de ve the canh bao o Overview. Tab WAF hoi
-- cau KHAC: "domain nao dang co nguy co, va trong domain do file nao doi".
-- Cung mot nguon nhung khac phep gom, khac thang do, khac kich thuoc tra ve —
-- tron vao mot endpoint thi moi ben keo no theo mot huong roi ca hai sai.
--
-- HAI NGUON, HAI VAI (nguoi dung chot 10-10):
--   BANG tong hop   <- `fim_critical.log`  (nho, da loc, `fim.sh` cat o 400 dong)
--   CHI TIET domain <- `fim.log`           (day du: NEW/CHG/DEL, co lich su)
-- Vi sao khong dung mot nguon: `fim_critical.log` KHONG co `CHG`, ma `CHG` tren
-- `.htaccess` chinh la chu ky `thegioibds` (`h-:php` -> .php tai ve dang text).
-- Con `fim.log` thi KHONG tu cat, co the hang chuc MB — khong duoc nap het.
--
-- DINH DANG DONG, doc tu `fim.sh` 10-10 (dong 2921 va 2931):
--   "%-8s %-3s %s  sc=%d\n"        -> CRITICAL NEW  /duong/dan  sc=45
--   "%-8s %-3s %4d file trong %s"  -> MUPLUG   NEW     4 file trong /thu/muc
-- Nhan o cot 1, loai (NEW/CHG/DEL) o cot 2. `crit=` trong `fim.sh` neo dau dong
-- nen thu tu nay la HOP DONG, khong phai tinh co.
--
-- DOMAIN lay tu duong dan, KHONG tu `Host:`: `/home/<user>/domains/<domain>/`.
-- Day la cung phep ghep ma `fim.sh` dung lam khoa Redis (`document_root` ..
-- `script_path`), nen subdomain/pointer/alias tu dung. Bat bang mau
-- `/domains/([^/]+)/` chu khong tach chuoi theo vi tri: webroot cua subdomain
-- la THU MUC CON cua public_html.
local FIM_FULLLOG  = "/var/log/antibot/fim.log"
local FIMWAF_TAIL  = 4096          -- so dong cuoi cua `fim.log` duoc soi
local FIMWAF_CHUNK = 256 * 1024    -- doc nguoc tung khoi, khong nap ca tep

-- Doc N dong CUOI ma khong nap ca tep: nhay ve cuoi roi lui tung khoi cho den
-- khi du dong. `fim.log` khong tu cat nen nap het la rui ro THAT, khong phai
-- phong xa — mot tep 50 MB se lam worker giu RAM do trong suot cu goi.
local function tail_lines(path, want)
    local fh, oerr, oerrno = io.open(path, "r")
    if not fh then return nil, oerr, oerrno end
    local size = fh:seek("end")
    local buf, pos = "", size
    while pos > 0 do
        local step = (pos >= FIMWAF_CHUNK) and FIMWAF_CHUNK or pos
        pos = pos - step
        fh:seek("set", pos)
        buf = fh:read(step) .. buf
        local _, nl = buf:gsub("\n", "")
        if nl > want then break end
    end
    fh:close()
    local lines = {}
    for line in buf:gmatch("[^\n]+") do lines[#lines + 1] = line end
    -- KHONG can bo dong dau du khoi cuoi cung doc duoc co the bi cat GIUA dong.
    -- Ban dau cua ham nay CO mot `table.remove(lines, 1)` o day; dot bien 10-10
    -- go no ra ma test van xanh, va phep do truc tiep cho thay vi sao:
    --   * Khi vong `break`: mot KHOI chua NHIEU dong (256 KB vs ~80 byte/dong),
    --     nen buffer vuot `want` ngay o khoi lam no vuot — do thuc 206 dong cho
    --     `want=200`. Phep cat `from` ngay duoi loai dong khuyet cung voi cac
    --     dong du khac.
    --   * Khi vong chay het tep: `pos == 0`, dong dau la dong THAT, khong duoc bo.
    -- Nen nhanh do khong bao gio doi ket qua. Bat bien can giu la `FIMWAF_CHUNK`
    -- PHAI lon hon do dai mot dong — dung thi mot khoi luon mang du dong de cat.
    local from = #lines - want + 1
    if from < 1 then from = 1 end
    local out = {}
    for i = from, #lines do out[#out + 1] = lines[i] end
    return out
end

-- Bac theo nhan, de sap domain. So CANG CAO cang nguy. Giu DUNG thu tu thang do
-- cua `fim.sh` (`0SCORE < 1MUPLUG < 2CRITICAL < 3HIGH < 4ROUTINE`) nhung DAO
-- chieu: o `fim.sh` so nho la nang (de `sort` dua len dau), o day so lon la
-- nang (de `table.sort` giam dan). KHONG phat minh thang do moi.
local FIM_RANK = {
    MUPLUG = 5, CRITICAL = 4, HIGH = 3, SCORE = 2, ROUTINE = 1,
}

-- VUNG trong webroot, tach RIENG khoi diem. `fim.sh` noi thang trong chu thich
-- `sev()`: "mot bac duy nhat phai vua la 'o dau' vua la 'la gi', nen no khong
-- the la ca hai". Nhan `CRITICAL` CHI co nghia "nam trong uploads/ wp-includes/
-- wp-admin/" — thuan VI TRI. Moi site WordPress deu co cap nhat trong
-- `wp-includes/`, nen xep hang theo nhan do lam MOI domain thanh CRITICAL va
-- cot do khong con phan biet duoc gi (nguoi dung bat 10-10).
-- Tra ve duong dan THAT trong webroot, co dau `/`, de nguoi doc nhan ra ngay
-- thay vi mot nhan viet lien khong dau. Thu tu quan trong: `mu-plugins/` nam
-- TRONG `wp-content/` nen phai xet truoc.
local function fim_zone(path)
    if path:find("/wp-content/mu-plugins/", 1, true) then return "wp-content/mu-plugins/" end
    if path:find("/wp-content/uploads/",    1, true) then return "wp-content/uploads/"    end
    if path:find("/wp-content/plugins/",    1, true) then return "wp-content/plugins/"    end
    if path:find("/wp-content/themes/",     1, true) then return "wp-content/themes/"     end
    if path:find("/wp-includes/",           1, true) then return "wp-includes/"  end
    if path:find("/wp-admin/",              1, true) then return "wp-admin/"     end
    if path:find("/wp-content/",            1, true) then return "wp-content/"   end
    if path:match("/public_html/[^/]+$")            then return "(goc web)"      end
    return "(khac)"
end

-- DIEN GIAI mot moc diem thanh cau nguoi doc hieu duoc. Bang nay la BAN SAO CO
-- Y cua cac truc trong `pscore()` (`fim.sh` ~dong 2614-2747) — khong the goi
-- sang awk, nen phai nhac lai. Doi trong so ben do thi SUA CA O DAY.
--
-- Diem la CONG DON, khong loai tru nhau: mot tep co the an 25 + 20. Nen o day
-- chi suy ra duoc bang CHAN DUOI ("it nhat phai co truc nay"), va dieu do la du
-- cho cau hoi "20 diem nghia la gi".
local FIM_SCORE_BANDS = {
    { min = 50, label = "RAT NANG",  why = "co khuon mat khau webshell trong noi dung (do 5 may: 2 tep, ca 2 la webshell)" },
    { min = 40, label = "BAO DONG",  why = "vuot nguong 40 cua fim.sh — mot minh du de bao dong, de bep moi nhan vi tri" },
    { min = 25, label = "DANG NGO",  why = "vi du: tep moi trong uploads/YYYY/MM, trong mu-plugins, hoac ten tep core bi chen mot ky tu" },
    { min = 15, label = "CO TIN HIEU", why = "vi du: tep la o uploads/ tang 1, ten thu muc plugin co hau to hex, tep la o goc web" },
    { min = 1,  label = "YEU",       why = "khop mot truc trong so thap — mot minh KHONG du bao dong, chi gop phan khi cong don" },
    { min = 0,  label = "0 diem",    why = "khong khop truc nao dang co. KHONG chung minh tep lanh — chi nghia la fim.sh khong co tin hieu nao cho no" },
}
local function fim_band(sc)
    if not sc then return nil end
    for _, b in ipairs(FIM_SCORE_BANDS) do
        if sc >= b.min then return b.label, b.why end
    end
    return nil
end

-- Tach mot dong bao cao. Tra nil neu khong phai dong liet ke — dong tieu de
-- `=== ... ===`, dong `!!`, dong thut le cua khoi SHADOW.
--
-- Dinh dang (doc tu `fim.sh` 10-10, hai cho in):
--   "%-8s %-3s %s  sc=%d[  mt=%d]"        mot file
--   "%-8s %-3s %4d file trong %s  (ghi chu)"  gom nhom (KHONG co sc=/mt=)
local function parse_fim_line(s)
    local lab, kind, rest = s:match("^(%u+)%s+(%u+)%s+(.+)$")
    if not lab or not FIM_RANK[lab] then return nil end
    -- Dong GOM NHOM: so file la bang chung MANH hon mot file le, phai dem dung.
    -- Nhom nay khong mang `sc=`: `fim.sh` gom N file thanh mot dong nen khong co
    -- mot diem nao dai dien duoc. Tra `nil` cho score chu KHONG tra 0 — 0 la
    -- "da cham, khong dang ngo", con day la "khong cham tung tep".
    local nfile, dir = rest:match("^%s*(%d+) file trong (%S+)")
    if nfile then
        return lab, kind, dir, tonumber(nfile), nil, nil, true
    end
    -- Dong mot file. `sc=`/`mt=` o CUOI (hop dong cua fim.sh), nen bat tu cuoi.
    local path  = rest:match("^(%S+)")
    local score = tonumber(rest:match("sc=(%d+)"))
    local mtime = tonumber(rest:match("mt=(%d+)"))
    return lab, kind, path, 1, score, mtime, false
end

local function render_fimwaf()
    ngx.header["Content-Type"] = "application/json"

    -- `?domain=` -> che do CHI TIET, doc `fim.log` loc theo domain do.
    -- KHONG cho duong dan tuy y: chi nhan ten domain roi TU ghep mau. Nguoi
    -- dung da qua Basic-auth, nhung mot tham so di thang vao mau Lua la cho de
    -- chen ky tu lop (`%`, `(`) lam treo worker hoac lam mau khop sai.
    local want_dom = ngx.var.arg_domain
    if want_dom and not want_dom:match("^[%w%.%-_]+$") then want_dom = nil end

    -- NGUON BANG: `fim_critical.log`. Phan biet ba trang thai y nhu `/fim` —
    -- khong co tep (ENOENT) la "CHUA CHAY lan nao", KHAC "da chay, sach".
    -- `fim.sh:243-245` tao tep RONG o moi lan chay nen phan biet nay chac chan.
    local crit_lines, cerr, cerrno = tail_lines(FIM_CRITLOG, FIM_MAX_LINES)
    if not crit_lines then
        local cause = "unknown"
        if cerrno == 2      then cause = "never_run"
        elseif cerrno == 13 then cause = "no_permission" end
        ngx.say(cjson.encode({
            available = false, cause = cause, errno = cerrno,
            reason  = tostring(cerr),
            domains = setmetatable({}, cjson.array_mt),
        }))
        return
    end

    -- ── CHI LAY LUOT QUET GAN NHAT, khong gom ca lich su ────────────
    --
    -- `$CRITLOG` la log CONG DON (`>>`, giu 400 dong cuoi). Nen mot dong
    -- `.htaccess sc=20` ghi TRUOC khi mien tru duoc them van nam do mai mai, va
    -- `fim.sh check` sau do KHONG ghi gi moi ve tep do — no khong con NEW/CHG.
    -- Do duoc 10-10: buoc 1 ghi `sc=20`, buoc 2 (da mien tru) ghi them `sc=0`,
    -- ca HAI dong cung ton tai; buoc 3 khong ghi gi.
    --
    -- Ban truoc gom MOI dong trong 200 dong cuoi, tuc trinh bay LICH SU nhu
    -- HIEN TRANG. Day dung la he qua thu hai cua `feedback_alert_reaches_nobody`:
    -- "may do THAY DOI khong tra loi duoc cau 'dang co gi'".
    --
    -- PHAN BIET HAI LOAI KHOI, va day la cho khong duoc cat bua:
    --   * khoi QUET      `=== <ts> [tier] ===`  -> thay doi cua DUNG luot do.
    --     Chi lay khoi CUOI: luot truoc da duoc thay the.
    --   * khoi TON DONG  `=== <ts> [tier] TON DONG mu-plugins ===`,
    --     `... KHUON XAC THUC md5x3 ===`, `... SHADOW: ... ===`
    --     -> chung bao HIEN TRANG, co co che chong lap rieng (chi bao khi TAP
    --     doi). GIU HET. Neu cat theo "khoi cuoi" thi 13 webshell cua
    --     `thegioibds` — bao mot lan roi nam im — se RUNG khoi bang.
    local KEEP = { ["TON DONG"] = true, ["KHUON XAC"] = true, ["SHADOW"] = true }

    -- MOT phep thu duy nhat cho "tieu de nay la mot LUOT QUET", dung o CA HAI
    -- vong duoi. Hai ban sao cua cung dieu kien da la cach lo 12-10 sinh ra:
    -- `fim.sh` them mot dang moc thu ba va chi mot trong hai cho duoc sua thi
    -- bang dong bang tro lai.
    --
    --   `""`                   = khoi QUET co phat hien (dang goc)
    --   `[sach]`               = lot quet khong con bac nao (tu 11-10)
    --   `[ngoai pham vi: N]`   = lot quet CO N bac ma tep nay khong chua, vi
    --                            `$CRITLOG` chi gom CRITICAL/MUPLUG con `HIGH`
    --                            thi khong (tu 12-10)
    --
    -- Ca BA deu la mot luot quet, nen ca ba deu duoc lam `last_scan`.
    --
    -- VI SAO PHAI TINH. Truoc khi `fim.sh` ghi cac dong do, mot lot khong co
    -- phat hien khong de lai dau vet nao trong `$CRITLOG`, nen "khoi cuoi" la
    -- lan cuoi CO PHAT HIEN chu khong phai lan cuoi CHAY — bang dong bang o anh
    -- chup cu VINH VIEN. Do duoc 11-10: mien tru `.htaccess` da dung (`check`
    -- tra `+0 dong`) ma bang van hien 39 dong cua khoi `17:01` ghi TRUOC khi
    -- deploy.
    local function is_scan_head(tail)
        return tail == "" or tail == "[sach]"
            or tail:find("^%[ngoai pham vi: %d+%]$") ~= nil
    end

    local last_scan = 0
    for i, line in ipairs(crit_lines) do
        local tail = line:match("^=== %d%d%d%d%-%d%d%-%d%d %d%d:%d%d %[%w+%]%s*(.-)%s*===$")
        if tail and is_scan_head(tail) then last_scan = i end
    end

    -- Gom theo domain. Mot domain co nhieu dong; giu bac CAO NHAT, tong so file,
    -- va moc thoi gian cua khoi tieu de dung TRUOC no.
    local agg, order = {}, {}
    local cur_ts = nil
    local in_scope = (last_scan == 0)  -- khong co khoi quet nao -> nhan het
    for idx, line in ipairs(crit_lines) do
        -- Cap nhat pham vi khi gap mot tieu de khoi.
        local tail = line:match("^=== %d%d%d%d%-%d%d%-%d%d %d%d:%d%d %[%w+%]%s*(.-)%s*===$")
        if tail then
            if is_scan_head(tail) then
                in_scope = (idx == last_scan)   -- chi khoi QUET CUOI
            else
                local keep = false
                for k in pairs(KEEP) do if tail:find(k, 1, true) then keep = true end end
                in_scope = keep                 -- khoi TON DONG: giu het
            end
        end
        -- `cur_ts` cap nhat o MOI tieu de, ke ca khoi bi loai: no la moc cua
        -- khoi dang doc, va dat sau `in_scope` thi mot khoi duoc giu nam sau mot
        -- khoi bi loai se nhan moc CU.
        local ts = line:match("^=== FIM (%d%d%d%d%-%d%d%-%d%d %d%d:%d%d)")
                or line:match("^=== (%d%d%d%d%-%d%d%-%d%d %d%d:%d%d)")
        if ts then cur_ts = ts end
    if in_scope then
        local lab, kind, path, nfile, score, mtime, grouped = parse_fim_line(line)
        if lab and path then
            local dom = path:match("/domains/([^/]+)/") or "(khong ro domain)"
            local a = agg[dom]
            if not a then
                -- `zseen` la map CHONG TRUNG, khong serialize (cjson se bien
                -- map rong thanh `{}` chu khong `[]`, va JS doi mang). `zones_list`
                -- moi la cai gui di.
                a = { domain = dom, score = 0, files = 0,
                      newn = 0, chgn = 0, deln = 0,
                      zseen = {}, zones_list = setmetatable({}, cjson.array_mt),
                      worst = nil, worst_sc = -1, mtime = nil,
                      detected = cur_ts, ungraded = 0 }
                agg[dom] = a
                order[#order + 1] = a
            end
            -- DIEM la truc xep hang: lay CAO NHAT trong domain, khong phai tong.
            -- Tong se lam 50 tep cap nhat 0 diem vuot mot webshell 75 diem —
            -- dung cai sai ma ban truoc mac khi sap theo so tep.
            if score and score > a.score then a.score = score end
            -- Tep NANG NHAT, de nguoi doc biet NGAY file nao ma khong phai bam.
            -- Day la cau "khong xac dinh duoc chinh xac file nao" cua nguoi dung.
            if score and score > a.worst_sc then
                a.worst_sc, a.worst = score, path
            end
            -- Dong gom nhom khong co `sc=`: dem rieng de cot diem khong noi doi
            -- la "da cham het". Mot domain chi co dong gom se co `score=0` MA
            -- `ungraded>0` — hai thu khac nhau, hien thi phai noi duoc.
            if grouped then a.ungraded = a.ungraded + 1 end
            -- MTIME moi nhat: "file doi lan cuoi ngay nao" (cau cua nguoi dung).
            -- KHAC `detected` = luc `fim.sh` chay. Khoang cach giua hai cai la
            -- do tre cua chu ky quet.
            if mtime and (not a.mtime or mtime > a.mtime) then a.mtime = mtime end
            local z = fim_zone(path)
            if not a.zseen[z] then
                a.zseen[z] = true
                a.zones_list[#a.zones_list + 1] = z
            end
            a.files = a.files + (nfile or 1)
            if     kind == "NEW" then a.newn = a.newn + (nfile or 1)
            elseif kind == "CHG" then a.chgn = a.chgn + (nfile or 1)
            elseif kind == "DEL" then a.deln = a.deln + (nfile or 1) end
            if cur_ts then a.detected = cur_ts end
        end
    end   -- if in_scope
    end   -- for
    -- XEP HANG theo DIEM (`sc=`), khong theo nhan vi tri. `fim.sh` dung nguong
    -- 40 da hieu chinh tu 1.357.213 mau, va `pscore >= 40` DE BEP moi phan nhanh
    -- vi tri (`sev()` dong ~2536 tra `0SCORE` truoc khi xet uploads/wp-includes).
    -- Nen diem la thang do THAT; nhan chi la vung.
    --
    -- Domain chi co dong GOM NHOM (khong diem) van phai thay duoc: dua len theo
    -- so dong chua cham, sau moi domain co diem.
    table.sort(order, function(x, y)
        if x.score ~= y.score then return x.score > y.score end
        if x.ungraded ~= y.ungraded then return x.ungraded > y.ungraded end
        return x.files > y.files
    end)

    -- Bo truong lam viec truoc khi gui: `zseen` la map chong trung (cjson se
    -- bien map rong thanh `{}` lam JS doi mang bi nham) va `worst_sc` chi de so
    -- sanh trong vong tren. Gui thu khong ai doc la moi cho lech ve sau.
    for _, a in ipairs(order) do
        a.zseen, a.worst_sc = nil, nil
    end

    -- Dien giai moc diem + cho biet CO dong nao mang `mt=` khong.
    --
    -- `mt_absent` ton tai vi mot cot TRONG khong noi duoc vi sao no trong. Cot
    -- `mt=` chi co tu `e412daf` (10-10), nen moi dong ghi boi ban `fim.sh`
    -- TRUOC do khong co — va nguoi doc se tuong giao dien hong. Phan biet
    -- "khong co du lieu" voi "chua co du lieu VI SAO": y nhu `exists=false` o
    -- tren phan biet never_run voi no_permission.
    local any_mt = false
    for _, a in ipairs(order) do
        a.band, a.band_why = fim_band(a.score > 0 and a.score or (a.ungraded > 0 and nil or a.score))
        if a.mtime then any_mt = true end
    end

    local res = {
        available  = true,
        domains    = (#order > 0) and order or setmetatable({}, cjson.array_mt),
        crit_shown = #crit_lines,
        -- true = KHONG dong nao co `mt=` -> log duoc ghi boi ban fim.sh cu,
        -- phai chay lai `fim.sh check` moi co. KHAC "co ma rong".
        mt_absent  = (#order > 0) and (not any_mt) or nil,
    }

    -- CHI TIET: chi doc `fim.log` khi nguoi dung DA bam vao mot domain. Doc tep
    -- lon moi lan ve bang la phi, va day la tep KHONG tu cat.
    if want_dom then
        local full, ferr, ferrno = tail_lines(FIM_FULLLOG, FIMWAF_TAIL)
        if not full then
            -- Bang van hien. Phan biet "domain nay sach trong fim.log" voi
            -- "khong doc duoc fim.log" — gop lai la ve mot bang sach trong khi
            -- that ra khong nhin thay gi.
            res.detail_error = tostring(ferr)
            res.detail_errno = ferrno
        else
            -- `find` voi `plain=true`: khong bien ten domain thanh mau. Dau `-`
            -- va `.` trong domain la ky tu lop Lua, nen cach nay vua dung vua re.
            local needle = "/domains/" .. want_dom .. "/"
            local det, ts = {}, nil
            for _, line in ipairs(full) do
                local t = line:match("^=== FIM (%d%d%d%d%-%d%d%-%d%d %d%d:%d%d)")
                if t then ts = t end
                if line:find(needle, 1, true) then
                    local lab, kind, path, nfile, score, mtime = parse_fim_line(line)
                    if lab and path then
                        local bd, bw = fim_band(score)
                        det[#det + 1] = { ts = ts, label = lab, kind = kind,
                                          path = path, score = score,
                                          mtime = mtime, files = nfile,
                                          zone = fim_zone(path),
                                          band = bd, band_why = bw }
                    end
                end
            end
            -- DIEM cao len dau, roi moi den moi-nhat. Cau nguoi doc hoi khi da
            -- bam vao mot domain la "trong domain nay cai nao dang lo", chu
            -- khong phai "cai nao vua xay ra" — mot webshell 75 diem tu hom qua
            -- quan trong hon mot `readme.txt` 0 diem 5 phut truoc.
            --
            -- `det` dang theo thu tu TEP (cu -> moi), nen dao truoc roi sap on
            -- dinh: trong cung muc diem, moi nhat van len tren.
            local rev = {}
            for i = #det, 1, -1 do rev[#rev + 1] = det[i] end
            -- `table.sort` KHONG on dinh, nen gan khoa thu tu truoc khi sap de
            -- hai tep cung diem giu dung thu tu moi-truoc.
            for i, x in ipairs(rev) do x._i = i end
            table.sort(rev, function(p, q)
                local ps, qs = p.score or -1, q.score or -1
                if ps ~= qs then return ps > qs end
                return p._i < q._i
            end)
            for _, x in ipairs(rev) do x._i = nil end
            res.domain         = want_dom
            res.detail         = (#rev > 0) and rev or setmetatable({}, cjson.array_mt)
            res.detail_scanned = #full
        end
    end

    ngx.say(cjson.encode(res))
end


-- Doc bo dem telemetry cua khung WAF V2.
--
-- VI SAO CAN MOT ENDPOINT. `waf/telemetry.lua` ghi vao `antibot_cache` tu duong
-- request. Truoc ban nay khong co MOT noi nao doc lai, nen giai doan bong ghi so
-- lieu vao mot cho khong ai xem — dung ho loi "canh bao khong den ai": kiem
-- DUONG RA chu khong chi kiem phat hien.
--
-- Chi doc, khong ghi, khong xoa. `snapshot()` KHOA dict trong luc quet nen no chi
-- duoc goi tu day (nguoi van hanh bam), khong bao gio tu duong request.

-- ── /antibot-admin/l7: bo dem suc khoe cua L7 ────────────────────────
--
-- VI SAO CO ENDPOINT NAY. `l7/admission` dem `l7adm:dicterr:*` vao
-- `antibot_stats` vi duong ra qua `error.log` KHONG DANG TIN: `last_dict_error`
-- la bien PER-WORKER voi rate-limit 60 giay, nen do 06-10 tren 171-96 ra 17
-- luot `adm=*dict_error` trong `antibot.log` ma `error.log` 0 DONG.
--
-- Nhung mot bo dem KHONG AI DOC DUOC thi y nhu khong co bo dem — do dung la ho
-- loi vua sua cho `error.log`, nen de nguyen la tu tao lai no. Day la duong ra.
--
-- `antibot_stats` truoc ban nay CHUA TUNG duoc module nao doc hay ghi (khai bao
-- 1m trong nginx.conf tu dau, trong rong). Nen khong co mau san de theo; ham nay
-- di theo `render_fim`/`render_waf_v2`: PHAN BIET "khong co so lieu" voi "khong
-- doc duoc", vi gop hai cai lai la dung loi da giet `wp_paths.mark()` 4 thang.
local function render_l7()
    ngx.header["Content-Type"] = "application/json"

    local dict = ngx.shared and ngx.shared.antibot_stats
    if not dict then
        -- Dict thieu khai bao: bo dem khong the ton tai. KHAC HAN "bo dem = 0".
        ngx.say(cjson.encode({
            available = false,
            reason    = "lua_shared_dict antibot_stats khong co trong nginx.conf",
        }))
        return
    end

    -- `get_keys(0)` quet TOAN dict va giu khoa lau hon du kien; `antibot_stats`
    -- nho (1m) nen tran 1024 la du rong, va no CHAN truong hop mot ban sau them
    -- bo dem theo host/IP vao day.
    local keys, kerr = dict:get_keys(1024)
    if not keys then
        ngx.say(cjson.encode({
            available = false,
            reason    = "get_keys that bai: " .. tostring(kerr),
        }))
        return
    end

    -- `dicterr` LUON co ba khoa, ke ca khi bang 0. Hai ly do:
    --
    --   1. `cjson.empty_object` KHONG ton tai trong ban nay (do: `nil`), nen mot
    --      bang rong bi encode thanh `{}` hay bi BO khoi JSON tuy ngu canh —
    --      client khong phan biet duoc "khong co loi" voi "truong thieu".
    --   2. Khoa co san voi gia tri 0 noi duoc "da do, bang 0". Khoa VANG noi
    --      "chua do". Do dung la phan biet ma `render_fim` giu bang `exists`.
    local dicterr = { full = 0, missing = 0, unknown = 0 }
    local total = 0
    for _, k in ipairs(keys) do
        local kind = k:match("^l7adm:dicterr:(.+)$")
        if kind then
            local v = tonumber(dict:get(k)) or 0
            dicterr[kind] = (dicterr[kind] or 0) + v
            total = total + v
        end
    end

    -- `truncated`: neu dict that su co hon 1024 khoa thi con so o tren la MOT
    -- PHAN, va noi ra la cach duy nhat de nguoi doc khong ket luan tu tap thieu.
    ngx.say(cjson.encode({
        available      = true,
        dicterr        = dicterr,
        dicterr_total  = total,
        keys_seen      = #keys,
        truncated      = (#keys >= 1024) or nil,
        -- `dicterr_total > 0` nghia la admission DA fail-open va request di qua
        -- ma khong duoc dem — mot lo ngan sach, khong phai mot canh bao hieu
        -- nang. Noi ro o day de UI khong ve no thanh mot bieu do cho vui.
        note = "dicterr>0 = antibot_cache DAY, admission fail-open, request KHONG duoc dem",
    }))
end

local function render_waf_v2()
    ngx.header["Content-Type"] = "application/json"

    local ok_t, telemetry = pcall(require, "antibot.waf.telemetry")
    local ok_c, config     = pcall(require, "antibot.waf.config")
    if not (ok_t and ok_c) then
        ngx.say(cjson.encode({
            available = false,
            reason    = "khong nap duoc antibot.waf.telemetry / .config",
        }))
        return
    end

    -- Cau hinh DANG CHAY, khong phai mac dinh. `config.defaults()` dung khi chua
    -- ai goi `waf.configure()`, nhung SAI ngay khi co: no se doc mot dict/prefix
    -- khac voi cai dang duoc ghi, va bao "khong co su kien" — mot phep do tra 0
    -- vi khong do duoc, khong phai vi bang 0. Lui ve `defaults()` chi khi khong
    -- nap duoc `waf.init`.
    local ok_w, waf = pcall(require, "antibot.waf.init")
    local cfg = (ok_w and waf.active_config) and waf.active_config()
                or config.defaults()

    -- `max` CHI con y nghia cho nhom per-host (nhom duy nhat phai quet). Clamp o
    -- `snapshot()`, nhung chan `?max=0` ngay tu day: `get_keys(0)` quet TOAN dict
    -- va khoa no lau hon du kien.
    local want_max = tonumber(ngx.var.arg_max)
    if want_max ~= nil and want_max < 1 then want_max = nil end

    local snap, err = telemetry.snapshot(cfg, ngx, want_max)
    if not snap then
        -- PHAN BIET "chua co so lieu" voi "khong doc duoc". Gop hai cai lai la
        -- dung loi da giet `wp_paths.mark()` 4 thang.
        ngx.say(cjson.encode({ available = false, reason = tostring(err) }))
        return
    end

    snap.available     = true
    snap.registry_ok   = ok_w and waf.registry_ok or nil
    snap.registry_errors = (ok_w and waf.registry_errors and
                            #waf.registry_errors > 0) and waf.registry_errors or nil
    ngx.say(cjson.encode(snap))
end

function _M.router()
    local principal = admin_security.authenticate()
    if not principal then return end

    local uri = (ngx.var.uri or ""):gsub("//+","/"):gsub("/+$","")
    local method = ngx.var.request_method or "GET"

    if uri == "/antibot-admin" or uri == "/antibot-admin/index" then
        return render_dashboard(principal)
    end
    if uri == "/antibot-admin/data" then
        return render_data()
    end
    if uri == "/antibot-admin/proxy" and method == "GET" then
        return proxy_admin.render()
    end
    if uri == "/antibot-admin/proxy" and method == "POST" then
        local allowed, status, message = admin_security.authorize_mutation(principal)
        if not allowed then
            admin_security.audit(principal, "proxy_mutation_gate", uri, "denied",
                                 "-", message)
            return admin_security.deny_mutation(status, message)
        end
        return proxy_admin.mutate(principal)
    elseif uri == "/antibot-admin/proxy" then
        ngx.header["Allow"] = "GET, POST"
        return admin_security.deny_mutation(405, "GET or POST required")
    end
    if uri == "/antibot-admin/wl" and method == "POST" then
        local allowed, status, message = admin_security.authorize_mutation(principal)
        if not allowed then
            admin_security.audit(principal, "mutation_gate", uri, "denied",
                                 "-", message)
            return admin_security.deny_mutation(status, message)
        end
        return handle_whitelist_api(principal)
    elseif uri == "/antibot-admin/wl" then
        ngx.header["Allow"] = "POST"
        return admin_security.deny_mutation(405, "POST required")
    end
    if uri == "/antibot-admin/fim" then
        return render_fim()
    end
    -- Tab WAF. Dat canh `/fim` vi cung nguon, nhung la endpoint RIENG: `/fim`
    -- ve the canh bao o Overview, `/fimwaf` ve bang theo domain + chi tiet.
    if uri == "/antibot-admin/fimwaf" then
        return render_fimwaf()
    end
    if uri == "/antibot-admin/l7" then
        return render_l7()
    end
    if uri == "/antibot-admin/waf" then
        return render_waf_v2()
    end

    ngx.status = 404
    ngx.say("Not found")
end

return _M
