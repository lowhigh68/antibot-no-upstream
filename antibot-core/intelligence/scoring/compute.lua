local _M = {}
local pool = require "antibot.core.redis_pool"
local cfg  = require "antibot.core.config"

local DEFAULT_WEIGHTS = {

    rate_flag           = 30,
    burst_flag          = 25,
    -- ip_surge: aggregate per-IP rate exceeded cfg.rate.ip_surge_threshold.
    -- Weight kept moderate — alone, ip_surge=1 contributes 25 toward MONITOR
    -- threshold (engine.lua T.MONITOR=25), not CHALLENGE (55) or BLOCK (80).
    -- A real bot at high rate usually also fires ua_flag/header_flag/cluster
    -- → combined score reaches block. A clean-fingerprint browser bursting
    -- briefly contributes ip_surge alone → stays at monitor → allowed.
    ip_surge            = 25,
    -- ip_tour: single source touring many distinct tenant domains on shared
    -- hosting (detection/ip_tour.lua). Weight 25 = MONITOR-level for aggregation
    -- + explainability; the deterministic challenge comes from the ip_tour floor
    -- in engine.lua (challenge-first). Combined with other bot signals it can
    -- still reach BLOCK naturally for egregious cases.
    ip_tour             = 25,
    -- proxy_spoof: header khai la di qua reverse proxy (`CF-Connecting-IP`,
    -- `True-Client-IP`, `X-Forwarded-For`, `X-Real-IP`) nhung dia chi KHONG thuoc
    -- dai proxy nao da xac minh. Mot client thuong khong co ly do gui header nay.
    -- Trong so 30 = MONITOR-level mot minh, khong tu gay BLOCK: mot so proxy noi
    -- bo cua khach (chua khai rule CIDR+host trong `cfg.proxy_origin`) cung sinh header nay, va o
    -- do FP la operator quen khai bao chu khong phai tan cong. Ghep voi tin hieu
    -- khac thi len BLOCK tu nhien.
    --
    -- Day la huong DUY NHAT header duoc phep anh huong diem: lam TANG. Gia tri
    -- header KHONG BAO GIO duoc doc de dat `ctx.ip` — xem `core/proxy_origin.lua`.
    proxy_spoof         = 30,
    behavior_score      = 0, -- shadow: measure bhv against rown before promotion
    session_flag        = 20,
    graph_flag          = 20,

    bot_score           = 45,
    ua_flag             = 30,

    anomaly_score       = 35,

    ip_rep              = 45,

    asn_rep             = 35,

    ip_risk             = 15,

    mismatch            = 55,
    risk                = 30,
    h2_bot_confidence   = 55,
    ja3_allowlist_miss  = 50,

    cluster_score       = 25,

    entropy_inv         = 35,

    -- `canvas_change` ĐÃ GỠ (2026-09-06). Trọng số cũ 50 — cao thứ nhì bảng —
    -- nhưng vĩnh viễn bằng 0: `verify_token.lua` GHI `fp:canvas_change:<identity>`
    -- còn `get_signal` ĐỌC `fp:canvas_change:<ctx.ip>`. Hai khoá không bao giờ
    -- khớp (identity là md5(ip+ua), ip là dạng chấm).
    --
    -- VÀ KHÔNG SỬA ĐƯỢC BẰNG CÁCH NỐI ĐÚNG KHOÁ. Nối phía đọc sang `identity`
    -- là bật một tín hiệu 50 điểm (một lần đánh dấu = 17,5đ; từ ba lần = 50đ)
    -- lên đúng nhóm vừa GIẢI XONG PoW — tức vừa tự chứng minh là trình duyệt
    -- thật. Mà `identity = md5(ip+ua)`: sau CGNAT, hai điện thoại khác nhau
    -- cùng UA Chrome dùng CHUNG một identity với hai canvas khác nhau ⇒ đánh
    -- dấu ⇒ đúng kiểu quy tội tập thể mà `ip_shared` sinh ra để chống.
    -- Nối phía ghi sang `ip` thì còn tệ hơn: mọi IP dùng chung bị đánh dấu.
    --
    -- Ý tưởng chỉ sống lại được khi có định danh THEO THIẾT BỊ thật — mà thứ
    -- đó lại đang dựa vào chính canvas (`build_device_id`), nên vòng tròn.
    -- `fp:canvas:<id>` (không có `_change`) GIỮ NGUYÊN: nó nuôi
    -- `build_device_id` → `verified:device:` ở đường lùi của whitelist.
    -- `fast_solve` ĐÃ GỠ (cùng lúc trang challenge bỏ WebCrypto). Nó đo `sm`
    -- do client tự khai và đánh dấu khi `< 50ms` — ngưỡng đó chỉ đúng với bộ
    -- giải cũ, vốn đi qua một Promise + `setTimeout(0)` MỖI LẦN BĂM nên không
    -- thể xong dưới 50ms. Bộ giải đồng bộ mới xong trong 10–40ms trên máy để
    -- bàn bình thường ⇒ giữ lại là đánh dấu chính người dùng thật, +8,75 điểm
    -- một lần. Xem `enforcement/challenge/verify_token.lua` để biết vì sao
    -- chỉnh ngưỡng cũng không cứu được. Không để lại mục trọng số 0: một tín
    -- hiệu không còn ai ghi mà vẫn nằm trong bảng thì người đọc sau tưởng nó
    -- đang chạy.

    resource_starved    = 30,

    -- session_richness: NEGATIVE weight = TRUST signal (trừ score).
    -- ctx.session_richness ∈ [0,1] đo client state với server (cookie payload,
    -- auth header). Logged-in user (r=0.8) trừ 24 pts → đẩy fresh-warmup
    -- FP (mismatch + h2_bot_confidence khi connection coalescing) dưới
    -- challenge threshold. Bot fake cookie vẫn phải qua anomaly/h2_bot/
    -- IP reputation/anomaly signals remain independent and cannot bypass detection.
    -- Lưu ý compute loop dưới: pts âm không vào top_signals (filter pts>0.5),
    -- nhưng vẫn trừ vào total. Antibot.log có field richness riêng để debug.
    session_richness    = -30,

    -- headless_score: JS beacon confirmed headless browser signals (webdriver,
    -- domAutomation, chrome.runtime absent). Weight 70 = single strong signal
    -- (wd=1 alone → 59.5 pts effective → CHALLENGE; wd+da → 70+ → near BLOCK).
    -- Only fires when ctx.beacon_received=true (JS ran → bot must execute JS).
    headless_score      = 70,

    -- ext_rep: cross-server IP reputation from Central Redis intel network.
    -- IPs confirmed blocked on ANY of the 15 servers (eff_score>=60, new detection)
    -- propagate here with 7-day TTL. Weight 40 < ip_rep=45 (same-server EMA) to
    -- account for possible cross-server FP (shared hosting IP, ISP NAT range).
    ext_rep             = 40,

    -- beh_void: desktop user with zero mouse movement AND zero scroll over 3s
    -- time-on-page → strong bot signal. Only fires when beacon_received=true and
    -- device_is_mobile==false (mouse events don't fire on touchscreens).
    -- Weight 35 alone reaches MONITOR (25) but not CHALLENGE (55) — contributes
    -- to aggregate score alongside other signals.
    beh_void            = 35,

    wp_attack_score     = 80,

    -- swarm_attack: GÁC — trọng số 0 từ 10-10-2026.
    --
    -- Đo trên BA máy khác kiến trúc (171-96 WordPress, 183-139 code tay,
    -- 168-123 hỗn hợp), cùng cửa sổ 13 giờ ngày 10-10:
    --   * 5.596 lượt bị chặn trên các nhóm `domain|UA` mà số identity chứng
    --     minh là khách thật (2.314 `quatructuyen.vn|Windows` với 2.155
    --     identity; 2.540 `no1computer.vn|Mac` với 7.577 identity; 742
    --     `msmobile.vn|Mac` với 3.190 identity);
    --   * **0 lượt** vào bot: không một UA scanner/bot/crawler nào đạt
    --     `swn >= 10` trên bất kỳ máy nào trong ba máy.
    --
    -- Tín hiệu đo sai thứ ngay từ định nghĩa. Khoá `swarm:<host>:<ua_hash>`
    -- đếm số /24 dùng MỘT UA; với UA phổ biến (Mac/Windows Chrome) trên site
    -- đông khách, con số đó tỉ lệ với LƯỢNG KHÁCH. `no1computer.vn` đạt
    -- `swn=326` — gấp 9,3 lần hard=35 — với 7.577 identity, tức ~23 identity
    -- trên mỗi /24. Botnet rotate IP cho hình dạng NGƯỢC LẠI: nhiều /24, ít
    -- identity (ngày 06 trên 168-123: 1.874 identity × 1 lượt block).
    --
    -- Ba ngưỡng đã thử và loại:
    --   tuyệt đối (soft/hard)   — bắn ở 25/9.930 dải, ca FP khoá khách 8,5 giờ
    --   tỉ lệ `swn/swall`       — cổng 0,15 giữ lại 0/8.346 lượt (xem
    --                             `detection/distributed_swarm.lua`)
    --   `n_id/swn`              — khác nhau theo kiến trúc site (WordPress sinh
    --                             nhiều identity/IP hơn code tay), không có
    --                             ngưỡng dùng chung được
    -- Không ngưỡng nào chữa được vì bản thân phép đếm không phân biệt.
    --
    -- ── TRỤC THỨ TƯ cũng loại (12-10-2026) → GỠ KHỎI BẢNG NÀY ──────────
    --
    -- Trục cuối được thử là **số identity trên cùng một UA** — chính trục mà
    -- `project_swarm_ratio_refuted` tự đề xuất ("botnet mua được nhiều /24 nhưng
    -- không mua được identity có cookie ở lại"). Đo 3 máy, log đầy ngày 11-10
    -- (166k/202k/84k dòng), điều kiện đăng ký TRƯỚC: tồn tại `K` mà ≥80% UA bot
    -- vượt `K` và ≤1% UA khách thật vượt `K`.
    --
    -- Không có `K` nào, và nó thất bại ở CẢ HAI đầu:
    --   * trên 171-96 **cùng một UA** (`Chrome/151 Win`) đứng đầu CẢ HAI bảng:
    --     1.457 identity toàn log, trong đó **757** là khách có cookie thật
    --     (`rown>0`). Mọi `K` bắt được nó đều cắt 757 khách — nhóm khách ĐÔNG
    --     NHẤT máy đó, không phải 1%;
    --   * bot thật thì số THẤP: `Googlebot` 446, `AhrefsBot` 960, `YandexBot`
    --     109 trên 28-246 — dưới `Chrome/151` (7.473) một bậc. Bot AI trên
    --     171-96 (`Claude-SearchBot` 67, `PerplexityBot` 73) nằm dưới MỌI ngưỡng
    --     còn bắt được Chrome.
    --
    -- BỐN trục chết vì CÙNG MỘT nguyên nhân cấu trúc: `id=` là `ctx.identity`,
    -- băm CÓ IP. Nên mọi đại lượng dựng từ (UA × IP × host) tăng theo LƯỢNG
    -- KHÁCH trước khi tăng theo tính bất thường. Đó không phải lỗi chọn công
    -- thức — nên KHÔNG tìm trục thứ năm.
    --
    -- GIỮ TELEMETRY: `detection/distributed_swarm.lua` vẫn chạy và vẫn đặt
    -- `ctx.swarm_attack`, `swn`/`swall`/`swr` vẫn vào antibot.log. Người dùng
    -- chốt 11-10: "giữ telemetry, gỡ tính toán". Cột `swn` cao + `swall` cao vẫn
    -- là bằng chứng hữu ích khi chẩn đoán FP (= site đông khách, KHÔNG phải đàn
    -- bot) — xem `feedback_ban_ctx_first`.
    --
    -- Bật lại cần một trục phân biệt được bot trong dữ liệu THẬT trước, và sau
    -- bốn lần thất bại thì gánh nặng chứng minh nằm ở phía đề xuất.
    --
    -- `canvas_change` (`project_dead_signals`) là ca KHÁC: nó trọng số 50 mà
    -- vĩnh viễn bằng 0 vì ghi theo identity đọc theo ip — một tín hiệu CHƯA bao
    -- giờ chạy, không phải một tín hiệu đã đo và đã loại.

    -- waf_wp_path: luật đường dẫn WordPress KHÔNG chặn (waf/wordpress/paths.lua).
    -- Hai luật chặn ở đó thoát ngay tại access phase nên không bao giờ tới đây;
    -- chỉ hai luật `signal` đổ vào signal này.
    -- Cân trọng số theo ngưỡng của engine.lua (MONITOR=25, CHALLENGE=55):
    --   wp_root_unknown  0,50 × 50 = 25,0 → chạm đúng MONITOR khi đứng một mình
    --   wp_plugin_direct 0,25 × 50 = 12,5 → dưới MONITOR, chỉ góp vào tổng
    -- Cố ý để một mình không đủ challenge: gọi thẳng file PHP trong plugin là
    -- chuyện plugin hợp lệ vẫn làm. Phải cộng thêm tín hiệu khác mới leo thang.
    waf_wp_path         = 50,

    -- waf_arg: luật THAM SỐ (`waf/args.lua`), tách hẳn khỏi `waf_wp_path`.
    --
    -- Tách chứ không gộp, vì đây là bằng chứng về một PHẦN KHÁC của request:
    -- `/index.php?f=../../wp-config.php` có đường dẫn hoàn toàn bình thường.
    -- Gộp làm một thì không hiệu chỉnh riêng được, mà hai họ luật này có bản
    -- chất FP khác hẳn nhau — đường dẫn PHP lạ là chuyện site tự viết vẫn làm,
    -- còn `php://` trong tham số thì không có bản sao hợp lệ nào.
    --
    -- ĐANG Ở 0 — CHẾ ĐỘ QUAN SÁT, CÓ CHỦ ĐÍCH.
    --
    -- Ba luật này chưa có cổng gì cả: chúng áp cho MỌI site như nhau. So sánh
    -- với `wp_root_unknown`, vốn có cổng `is_wp_root` chính vì đã đo được rằng
    -- trên site code TỰ VIẾT, PHP tuỳ ý ở web root là chuyện bình thường
    -- (cloud183-139, 366k request/ngày). Cổng đó sinh ra từ số liệu.
    --
    -- Luật tham số chưa có số liệu tương đương, và code PHP cũ viết tay là đúng
    -- chỗ `../` trong tham số CÓ THỂ hợp lệ — router kiểu `?page=../inc/x.php`
    -- rất phổ biến trong mã cũ. Trên WordPress chuyện đó không tồn tại, nên bộ
    -- test hiện có kiểm đúng thứ đã biết và mù đúng thứ cần biết.
    --
    -- Trọng số 0 = `waf.log` vẫn ghi ĐẦY ĐỦ mọi lượt chạm luật, điểm đóng góp
    -- bằng không. Và không mất gì khi đo: waf.log có cột `richness=`, nên vẫn
    -- suy được tác động thi hành giả định (`richness ≥ 0.5` thì `auth_session_cap`
    -- đã chặn ở monitor; `richness = 0.00` mới là nhóm có thể bị challenge oan).
    --
    -- Khi có số, cân theo ngưỡng engine.lua (MONITOR=25, CHALLENGE=55) thì 50 là
    -- mức đã tính: 1,00 × 50 = 50 → dưới CHALLENGE khi đứng một mình.
    waf_arg             = 0,

    -- TÁCH KHỎI `waf_arg`, cùng lý do đã tách `waf_arg` khỏi `waf_wp_path`:
    -- hai họ bằng chứng có bản chất FP khác hẳn nhau nên phải hiệu chỉnh riêng.
    --
    -- Thân request chứa NỘI DUNG NGƯỜI DÙNG SOẠN. Một quản trị viên viết bài về
    -- stream wrapper PHP rồi bấm Lưu sẽ gửi `php://` trong thân POST tới
    -- `/wp-admin/post.php`; một ticket hỗ trợ dán đường dẫn `../` cũng vậy.
    -- Query string không bao giờ có chuyện đó.
    --
    -- Chú thích này đã có trong `waf/CLAUDE.md` từ `9890ad6`, nhưng lúc đó cả
    -- hai vẫn đổ vào MỘT tín hiệu một trọng số — tức lập luận đúng mà cấu trúc
    -- không cho phép hành động theo nó.
    waf_body_arg        = 0,

    -- waf_body_php: thân request chứa `<?php` hoặc `<?=`.
    --
    -- TÁCH khỏi `waf_body_arg` vì đo ra hai họ bằng chứng khác hẳn nhau. Số
    -- liệu 5 máy (2026-09-12, toàn bộ waf.log còn giữ):
    --
    --   argrule  269 lượt, và `arg_traversal fnm=0` là 24/24 có trạng thái
    --            phiên  -> FP thuần, giữ trọng số 0.
    --   fnrule     6 lượt trên CẢ đàn máy (riêng 28-246 quét 309.838 thân)
    --            -> tín hiệu chết, không nối.
    --   php    2.495 lượt, và dân số hợp lệ chỉ nằm ở MỘT đường dẫn.
    --
    -- Vì sao `php` khác hẳn: nội dung người dùng soạn có thể chứa `../` hay
    -- `php://` một cách hoàn toàn bình thường (bài viết, ticket hỗ trợ) — đó là
    -- lý do `waf_body_arg` phải nằm ở 0. Nhưng `<?php` trong thân một POST thì
    -- không: mọi thứ trong danh sách đo được, trừ `/wp-admin/async-upload.php`,
    -- đều là đích của scanner KHÔNG TỒN TẠI trên các site này —
    -- `/cgi-bin/php-cgi` và `/php-cgi/php-cgi.exe` (CVE-2024-4577),
    -- `/jquery-file-upload/server/php/`, `/module/ueditor/php/action_upload.php`,
    -- `/eoffice10/…/OfficeServer.php`.
    --
    -- CẢNH BÁO CHO NGƯỜI ĐỌC SAU: đừng lọc FP bằng `richness >= 0.5`. Chính đợt
    -- đo này cho thấy một trình dò `/cgi-bin/php5` vẫn đạt ngưỡng đó —
    -- `session_richness` đo "CÓ TRẠNG THÁI", không đo "ĐÃ XÁC THỰC", và bốn
    -- cookie rác cộng 500 byte là đủ 0.80. Căn cứ là ĐƯỜNG DẪN, không phải cột
    -- richness.
    --
    -- 50 KHÔNG PHẢI số chọn bừa: bằng `waf_wp_path`, và bằng đúng mức FIM nâng
    -- một tín hiệu lên (1.0 = 50 điểm). Nó nằm DƯỚI ngưỡng CHALLENGE 55, nên
    -- tín hiệu này KHÔNG BAO GIỜ tự quyết định một mình — phải có bằng chứng
    -- thứ hai. Dân số FP duy nhất là quản trị viên upload media qua
    -- `async-upload.php`, và họ đã được `auth_session_cap` che sẵn.
    waf_body_php        = 50,

    -- waf_upload (P1): TEN FILE upload chay duoc tren server — `waf/upload.lua`.
    --
    -- TRONG SO 0 — CHE DO QUAN SAT. Cung khuon da dung cho `waf_arg` va
    -- `waf_body_arg`, va la ly do `arg_null_byte` khong pha 43 domain: luat
    -- chay, ghi log, KHONG cong diem cho toi khi co so lieu tu `waf.log`.
    --
    -- Tin hieu trong so 0 KHONG duoc co mat trong `waf_signal()` o
    -- `antibot/init.lua`. Do la hop dong HAI CHIEU ma `waf/scripts/contract_test.lua`
    -- gac: >0 thi PHAI co, ==0 thi KHONG DUOC co. Ngay nang khoi 0, chay `[3b]`
    -- va cong se noi phai them gi.
    --
    -- Vi sao khong dat 50 ngay du `.php` gan nhu khong co ban sao hop le: dan so
    -- chay qua luat nay la kho anh va tai lieu cua khach. Chua co MOT so do nao
    -- tu dan may nay ve ten file upload — va "gan nhu khong co" la mot phong
    -- doan, dung loai phong doan da sai 6 lan trong phien xay tang body.
    waf_upload          = 0,

    fp_degraded_pen     = 0,
    -- `correlated_boost = 15` DA BI GO (2026-09-06): vong lap cham diem co mot
    -- nhanh `if name == "correlated_boost" then goto continue end` VO DIEU KIEN,
    -- nen trong so nay chua bao gio cong mot diem nao. Diem tu tuong quan di
    -- qua `corr_rule_weight` ngay duoi, tinh tren tung rule.
    corr_rule_weight    = 50,
}

local SIGNAL_SOURCE = {
    cluster_score  = "cluster",
    anomaly_score  = "anomaly",
    entropy_inv    = "browser",
}

local function safe_val(v)
    if type(v) == "boolean" then return v and 1.0 or 0.0 end
    if type(v) == "number"  then return v end
    return 0.0
end

-- On a HIGH-USER shared IP (mobile CGNAT / mobile farm / office WAN — flagged
-- ctx.ip_shared by detection/ip_tour.lua), per-IP reputation signals are
-- COLLECTIVE guilt: one bad actor raises ip_risk/ip_rep/ext_rep for every real
-- user behind the same IP. Dampen them there so clients are judged PER-DEVICE
-- (bot_score/headless/behaviour/anomaly still fire per identity). Not zeroed —
-- an all-bad shared IP keeps a residual signal.
--
-- 2026-09-19 — `ctx.ip_is_aggregate` kich hoat CUNG duong nay khi proxy khong
-- cung cap duoc client IP hop le. Voi domain sau
-- Cloudflare, `ctx.ip` la dia chi EDGE: do tren `in3mien.com` thay 431 IP edge
-- phuc vu 456 identity (218 luot co cookie that) ⇒ tin hieu theo IP o do la toi
-- tap the dung nghia. Giam, KHONG xoa: mot edge chi toan bot van con tin hieu du.
local SHARED_REP_FACTOR = 0.25
local function per_ip_rep(ctx, v)
    if ctx.ip_shared or ctx.ip_is_aggregate then return v * SHARED_REP_FACTOR end
    return v
end

-- session_flag + graph_flag đều rút ra từ THỨ TỰ URI trong sess:<fp_light>.
-- Khi nhiều client thật dùng chung một fp_light (văn phòng image đồng nhất —
-- xem cfg.session_shared), danh sách đó là phiên TRỘN của nhiều người: URI
-- trang chủ lặp >=4 lần trong 10 request cuối là điều CHẮC CHẮN xảy ra, khiến
-- graph/pattern_detect.detect_loop bắn 0.9 (=18 điểm) cộng session_flag (tới
-- 20 điểm) — thuần FP, không phản ánh hành vi của bất kỳ ai.
-- Zero (không giảm nhẹ) vì pattern từ phiên trộn là VÔ NGHĨA, không phải nhiễu.
-- Signal per-request (anomaly/h2/mismatch/bot_score) + per-IP/subnet
-- (cluster/swarm/fleet/ip_tour) KHÔNG bị ảnh hưởng → bot vẫn bị bắt.
--
-- MẶC ĐỊNH TẮT (cfg.session_shared.enforce=false) từ 2026-07-31: đo 55k request
-- cho thấy chỉ 0.034% chạm ngưỡng, graph_flag không hề xuất hiện trong top-signal,
-- và bộ dò bị cookie-churn thổi phồng → gây FN trên bot thật. Phép đo vẫn chạy
-- (ctx.sess_clients vào antibot.log) để hiệu chỉnh. Xem core/config.lua.
local function session_derived(ctx, v)
    local sc = cfg.session_shared
    if ctx.sess_shared and sc and sc.enforce then return 0.0 end
    return v
end

local function get_signal(name, ctx)
    if name == "rate_flag"          then return safe_val(ctx.rate_flag) end
    if name == "burst_flag"         then return safe_val(ctx.burst_flag) end
    if name == "ip_surge"           then return per_ip_rep(ctx, ctx.ip_surge and 1.0 or 0.0) end
    if name == "ip_tour"            then return ctx.ip_tour and 1.0 or 0.0 end
    -- proxy_spoof: KHONG boc `per_ip_rep`. Day la tin hieu ve CHINH REQUEST (mot
    -- header mau thuan voi dia chi gui no), khong phai uy tin tap the cua mot IP,
    -- nen khong co ly do giam nhe khi dia chi la edge chia se.
    if name == "proxy_spoof"        then return ctx.proxy_spoof and 1.0 or 0.0 end
    if name == "behavior_score"     then return safe_val(ctx.behavior_score) end
    if name == "session_flag"       then return session_derived(ctx, safe_val(ctx.session_flag)) end
    if name == "graph_flag"         then return session_derived(ctx, safe_val(ctx.graph_flag)) end
    if name == "bot_score"          then return safe_val(ctx.bot_score) end
    if name == "ua_flag"            then return safe_val(ctx.ua_flag) end
    if name == "anomaly_score"      then return safe_val(ctx.anomaly_score) end
    if name == "ip_rep"             then return per_ip_rep(ctx, safe_val(ctx.ip_rep)) end
    if name == "asn_rep"            then return safe_val(ctx.asn_rep) end
    if name == "ip_risk"            then return per_ip_rep(ctx, safe_val(ctx.ip_risk)) end
    if name == "mismatch"           then return safe_val(ctx.mismatch) end
    if name == "risk"               then return safe_val(ctx.risk) end
    if name == "h2_bot_confidence"  then return safe_val(ctx.h2_bot_confidence) end
    if name == "ja3_allowlist_miss" then return safe_val(ctx.ja3_allowlist_miss) end
    if name == "cluster_score"      then return safe_val(ctx.cluster_score) end
    if name == "entropy_inv" then
        if not ctx.beacon_received then return 0.0 end
        local e = ctx.entropy or 1.0
        return math.max(0.0, 1.0 - e)
    end

    if name == "resource_starved" then
        return ctx.resource_starved and 1.0 or 0.0
    end

    if name == "session_richness" then
        return ctx.session_richness or 0.0
    end

    if name == "headless_score" then
        return safe_val(ctx.headless_score)
    end

    if name == "ext_rep" then
        return per_ip_rep(ctx, safe_val(ctx.ext_rep))
    end

    if name == "beh_void" then
        if not ctx.beacon_received then return 0.0 end
        if ctx.device_is_mobile ~= false then return 0.0 end  -- only explicit desktop
        local beh = ctx.browser and ctx.browser.beh
        if not beh then return 0.0 end
        -- No mouse AND no scroll over 3+ seconds on a desktop = bot pattern.
        -- td=0 means page loaded less than 2s before beacon (2s delay in JS)
        -- or navigationStart unavailable — skip to avoid FP on fast page loads.
        if (beh.mm or 0) == 0 and (beh.sc or 0) == 0
           and (beh.td or 0) > 3000 then
            return 1.0
        end
        return 0.0
    end

    if name == "wp_attack_score" then
        return safe_val(ctx.wp_attack_score)
    end

    -- `swarm_attack` GỠ khỏi đây 12-10 cùng với `DEFAULT_WEIGHTS` (bốn trục đều
    -- loại — xem chú thích ở bảng trọng số). `ctx.swarm_attack` VẪN được
    -- `distributed_swarm.lua` đặt, nhưng không còn đường nào đưa nó vào
    -- `ctx.score`: `compute` chỉ đi qua `DEFAULT_WEIGHTS`, nên gỡ ở bảng là đủ,
    -- và gỡ cả nhánh này để không ai tưởng tín hiệu còn được đọc.

    if name == "waf_wp_path" then
        return safe_val(ctx.waf_wp_path)
    end

    if name == "waf_arg" then
        return safe_val(ctx.waf_arg)
    end

    if name == "waf_body_arg" then
        return safe_val(ctx.waf_body_arg)
    end

    if name == "waf_body_php" then
        return safe_val(ctx.waf_body_php)
    end

    if name == "waf_upload" then
        return safe_val(ctx.waf_upload)
    end

    return 0.0
end

function _M.run(ctx)
    local weights = DEFAULT_WEIGHTS
    local skip    = ctx.skip_layers or {}

    local total      = 0.0
    local pos_total  = 0.0  -- Sum of positive contributions cho %, không bị
                            -- méo bởi trust signal âm (session_richness).
    local top        = {}
    local corr_bonus = 0.0

    for name, weight in pairs(weights) do

        local src = SIGNAL_SOURCE[name]
        if src and skip[src] then goto continue end

        if name == "resource_starved"
           and (ctx.req_class == "api_callback"
	   	or ctx.req_class == "resource") then
            goto continue
        end

        local val = get_signal(name, ctx)

        if name == "fp_degraded_pen" then
            if ctx.fp_degraded then
                total     = total     + weight
                pos_total = pos_total + weight
            end
            goto continue
        end

        if name == "corr_rule_weight" then
            if ctx.corr_rules then
                for _, rule in ipairs(ctx.corr_rules) do
                    local add = (rule.score or 0) * weight
                    corr_bonus = corr_bonus + add
                    if add > 0 then pos_total = pos_total + add end
                end
            end
            goto continue
        end

        local pts = val * weight
        if pts > 0.5 then
            top[#top+1] = { signal = name, pts = pts, weight = weight, val = val }
            pos_total = pos_total + pts
        end
        -- pts âm (trust signal như session_richness) vẫn vào total nhưng KHÔNG
        -- vào pos_total → contribution_pct của các signal threat không bị méo.
        total = total + pts

        ::continue::
    end

    total = total + corr_bonus

    table.sort(top, function(a, b) return a.pts > b.pts end)

    local top_out = {}
    local top_n   = math.min(5, #top)
    for i = 1, top_n do
        top_out[i] = {
            signal           = top[i].signal,
            pts              = top[i].pts,
            contribution_pct = math.floor(top[i].pts / math.max(pos_total, 1) * 100),
        }
    end

    ctx.score       = math.max(0, total)
    ctx.top_signals = top_out
end

return _M
