local _M = {}
local ua_shape = require "antibot.core.ua_shape"

_M.CLASS_CONFIG = {
    resource = {
        score_multiplier = 0.2,
        rate_weight      = 0.1,
        skip_layers      = { graph=true, cluster=true, anomaly=true,
                             behavior=true, session=true, browser=true },
        is_static        = true,
    },
    navigation = {
        score_multiplier = 1.0,
        rate_weight      = 1.0,
        skip_layers      = {},
        is_static        = false,
    },
    interaction = {
        score_multiplier = 0.6,
        rate_weight      = 0.3,
        skip_layers      = { graph=true, cluster=true, browser=true },
        is_static        = false,
    },
    -- Server-to-server POST callbacks: payment gateways, webhooks, IPN.
    api_callback = {
        score_multiplier = 0.5,
        rate_weight      = 0.5,
        skip_layers      = { graph=true, cluster=true, browser=true,
                             anomaly=true, behavior=true, session=true },
        is_static        = false,
    },
    -- Auth/sensitive endpoints: wp-login, xmlrpc, admin-ajax, wp-json users.
    -- Bruteforce target → multiplier cao hơn navigation để bắt sớm.
    auth_endpoint = {
        score_multiplier = 1.5,
        rate_weight      = 1.5,
        skip_layers      = {},
        is_static        = false,
    },
    -- Feed / sitemap / robots: crawler legit (Googlebot, Bingbot, RSS readers)
    -- hit thường xuyên → multiplier thấp tránh FP. Vẫn chạy threat layer
    -- để chặn bot scraping content qua feed.
    feed_or_meta = {
        score_multiplier = 0.4,
        rate_weight      = 0.3,
        skip_layers      = { graph=true, cluster=true, browser=true,
                             anomaly=true, behavior=true, session=true },
        is_static        = false,
    },
    -- In-app browser: Zalo, Facebook, Instagram, Line, TikTok, v.v.
    -- Người dùng thật mở link được share qua app chat.
    -- Đặc điểm: thiếu Sec-Fetch-* headers (WebView không gửi),
    -- JA3 khác Chrome/Safari → score cao sai → cần giảm multiplier.
    -- Vẫn chạy threat intelligence (ip_rep, asn_rep) để block bot
    -- giả UA in-app. Skip browser/anomaly vì WebView không có
    -- navigator.plugins, canvas khác, v.v. — những signal này
    -- không có ý nghĩa với in-app browser.
    inapp_browser = {
        score_multiplier = 0.4,
        rate_weight      = 0.6,
        skip_layers      = { graph=true, cluster=true, browser=true,
                             anomaly=true, behavior=true },
        is_static        = false,
    },
    -- Path/method không match rule nào → không classify được.
    -- Nguyên tắc bayesian: uncertainty GIẢM penalty, không tăng.
    -- Bot thật hiếm khi tạo edge-case URL — chúng thường imitate
    -- navigation/interaction pattern → đã rơi vào class cụ thể.
    -- Path lạ thường là CMS admin panel (Joomla /administrator,
    -- Drupal /?q=admin, Magento /admin/dashboard, custom apps).
    -- Mult 0.5 vẫn cho phép signal khác (anomaly/h2_bot/cluster)
    -- escalate nếu thực sự bot.
    unknown = {
        score_multiplier = 0.5,
        rate_weight      = 0.5,
        skip_layers      = {},
        is_static        = false,
    },
}

local RESOURCE_EXT = {
    js=1, css=1, map=1,
    png=1, jpg=1, jpeg=1, gif=1, webp=1,
    ico=1, svg=1,
    woff=1, woff2=1, ttf=1, eot=1, otf=1,
    mp4=1, webm=1, mp3=1, ogg=1, ogv=1, m4a=1, m4v=1,
    pdf=1, zip=1, ["7z"]=1, rar=1, tgz=1, gz=1, htc=1,
}

-- Auth endpoint detection — generic semantic vocabulary, KHÔNG framework
-- enumeration.
--
-- Nguyên lý (cùng nguyên lý session_richness):
--   Đo BẢN CHẤT (semantic), không đo BRAND (framework). Một auth endpoint
--   có gì chung bất kể CMS? — Path component (giữa các /) chứa keyword
--   thuộc semantic auth vocabulary. Endpoint nào dùng tên `/login`,
--   `/auth/*`, `/register` CỐ Ý signal "đây là auth-related" — semantic
--   intent rõ ràng, ngôn ngữ vocabulary stable theo thời gian.
--
-- Vd cùng được catch bởi single keyword "login":
--   /wp-login.php             (WP)
--   /user/login               (Drupal)
--   /customer/account/login   (Magento)
--   /api/v1/auth/login        (REST custom)
--   /login                    (any custom CMS)
--   /strapi/admin/auth/login  (CMS tương lai chưa có hiện tại)
--
-- Trade-off vs enumeration:
--   + Pro: zero maintenance khi CMS mới ra; cover custom apps; consistent
--          với principle "không hardcode brand list" áp dụng cho cookies,
--          inapp_browser, ASN, etc.
--   − Con: CMS đặt tên unconventional (Magento `loginpost` component)
--          có thể miss. Chấp nhận trade-off vì 95%+ frameworks dùng
--          semantic naming.
--
-- Chỉ match POST: GET tới /login là user mở trang đăng nhập (legitimate
-- navigation), không phải bruteforce attempt.

-- Semantic auth vocabulary — KHÔNG phải framework list.
-- Mỗi keyword là một concept auth chuẩn. Anyone naming an endpoint
-- với các từ này CỐ Ý chỉ ra intent "auth-related".
local AUTH_KEYWORDS = {
    "login", "signin", "signup", "register", "logon",
    "auth", "oauth", "oauth2", "sso",
    "password", "passwd",
    "token",
    "session", "sessions",
    "2fa", "mfa",
    "credentials",
}

-- Legacy exception list — paths bị abuse bruteforce nhưng KHÔNG chứa
-- semantic keyword nào trong URI VÀ body không có form-urlencoded credential
-- marker. Rate limiting (rate_weight=1.5) là mục tiêu chính — ngăn
-- burst AJAX từ nhiều admin session đồng thời. Mỗi entry phải justify.
-- CMS admin backend paths không có auth keyword trong URI.
-- Mục tiêu chính: rate_weight=1.5 throttle admin AJAX burst (cùng lý do
-- wp-admin/admin-ajax.php ban đầu). is_auth_endpoint() guard method=POST
-- nên GET navigation đến admin panel không bị ảnh hưởng.
-- FP risk "/admin/": custom app không phải CMS có POST đến /admin/ sẽ
-- nhận rate_weight=1.5 thay vì 0.3. Chấp nhận được — admin authenticated
-- user được bảo vệ bởi session_richness threshold lift.
local AUTH_LEGACY_PATHS = {
    -- WordPress
    "^/xmlrpc%.php$",           -- XML-RPC: xml body, bruteforce via system.multicall
    "^/wp%-admin/",             -- admin panel: heartbeat/AJAX/autosave burst
    "^/wp%-json/wp/v2/users",   -- REST user endpoint: creation + enumeration target
    "^/wp%-comments%-post%.php$", -- comment submission: high-volume spam vector

    -- Joomla (global #2 CMS, VN government/enterprise sites)
    "^/administrator/",

    -- Generic /admin/ prefix — một entry cover nhiều CMS:
    --   Drupal (không đổi được path), Magento 2 (default, thường rename),
    --   OpenCart (default), NukeViet (VN gov CMS), MyBB, Bagisto, Strapi...
    -- Note: PrestaShop random /admin[suffix]/ không thể hardcode (by design).
    "^/admin/",

    -- TYPO3 backend (European CMS: German gov, universities — fixed path)
    "^/typo3/",

    -- Ghost CMS admin panel (popular blog platform)
    "^/ghost/",

    -- phpBB admin area (popular VN community forums — fixed /adm/ path)
    "^/adm/",

    -- XenForo admin front-controller (popular VN forum platform)
    "^/admin%.php$",

    -- vBulletin admin control panel (legacy VN forums)
    "^/admincp/",

    -- Laravel admin packages (growing VN Laravel ecosystem)
    "^/filament/",
    "^/nova/",
}

-- Credential markers trong form-urlencoded body.
-- Scoped to application/x-www-form-urlencoded only — JSON/multipart không
-- phải credential transmission vector theo browser form submit convention.
-- Match bằng literal find (không regex) → fast, zero false positive.
-- CAPTCHA fields (g-recaptcha-response, h-captcha) không bao gồm — xuất
-- hiện trong contact/comment form, quá broad, không phải auth signal.
local AUTH_BODY_MARKERS = {
    "password=", "passwd=", "pwd=", "passphrase=",
    "client_secret=",
    "grant_type=password",
    "otp=", "totp=",
    "mfa_code=", "mfa_token=",
    "verification_code=",
}

-- Word-boundary match: keyword phải LÀ component hoặc bounded bởi
-- separator path-safe (- _ .). Tránh FP như "author" matching "auth"
-- (không separator giữa "auth" và "or" → không match).
local function path_component_matches_kw(component, kw)
    return component == kw                          -- /login
        or component:find("^" .. kw .. "[-_.]")     -- /login-form, /login.do
        or component:find("[-_.]" .. kw .. "$")     -- /wp-login, /user_login
        or component:find("[-_.]" .. kw .. "[-_.]") -- /wp-login.php
end

local function has_auth_keyword_in_path(lower_uri)
    for component in lower_uri:gmatch("[^/]+") do
        for i = 1, #AUTH_KEYWORDS do
            if path_component_matches_kw(component, AUTH_KEYWORDS[i]) then
                return true
            end
        end
    end
    return false
end

-- Trả về pattern khớp (truthy) hoặc nil — dùng cho measurement provenance.
-- Callers dùng như boolean (chuỗi non-nil là truthy) nên hành vi không đổi.
local function matches_legacy_path(lower_uri)
    for i = 1, #AUTH_LEGACY_PATHS do
        if lower_uri:find(AUTH_LEGACY_PATHS[i]) then return AUTH_LEGACY_PATHS[i] end
    end
    return nil
end

-- Query string keyword detection — Joomla/OpenCart routing patterns
-- (?option=com_users&task=user.login, ?route=account/login). Boundary
-- thêm "/" vì query value có thể chứa nested path.
local function has_auth_keyword_in_args(lower_args)
    for param in lower_args:gmatch("[^&]+") do
        local _, val = param:match("([^=]+)=(.+)")
        if val then
            for i = 1, #AUTH_KEYWORDS do
                local kw = AUTH_KEYWORDS[i]
                if val == kw
                    or val:find("^" .. kw .. "[-_./]")
                    or val:find("[-_./]" .. kw .. "$")
                    or val:find("[-_./]" .. kw .. "[-_./]") then
                    return true
                end
            end
        end
    end
    return false
end

-- Body inspection (slow path) — chỉ chạy khi keyword/legacy/qs đều miss
-- VÀ Content-Type là application/x-www-form-urlencoded.
-- REST/JSON → return false ngay (zero read_body). Multipart = file upload
-- (không phải credential vector). Cap body 8KB: auth body < 1KB typical.
local function body_contains_auth_marker(ct)
    if not ct or not ct:find("application/x-www-form-urlencoded", 1, true) then
        return false
    end
    ngx.req.read_body()
    local body = ngx.req.get_body_data()
    if not body or body == "" or #body > 8192 then return false end

    local lower = body:lower()
    for i = 1, #AUTH_BODY_MARKERS do
        if lower:find(AUTH_BODY_MARKERS[i], 1, true) then return true end
    end
    return false
end

-- v3-hybrid: keyword fast path + body semantic fallback.
-- Fast path catches 95% standard CMS frameworks (zero body read).
-- Body fallback catches obfuscated paths (/portal/enter, /api/v9/handshake,
-- Magento `loginpost` không có separator) khi body chứa credential field.
-- Hai layer độc lập → defense-in-depth, attacker phải bypass cả hai.
-- Returns (is_auth, provenance, legacy_pattern). provenance = MEASUREMENT
-- (bước 1) để đánh giá có bỏ được AUTH_LEGACY_PATHS (enumeration brand-path):
--   generic        = keyword-in-path HOẶC query-string bắt → path-list KHÔNG cần
--   generic+legacy = cả generic lẫn legacy khớp → legacy REDUNDANT cho case này
--   legacy_only    = CHỈ path-list bắt (keyword/args đều miss) → bỏ list sẽ MẤT case này
--   body           = form-urlencoded body có credential marker (generic, no path)
-- Cheap checks (kw/legacy/qs) đánh giá độc lập, không short-circuit, để đo
-- provenance chính xác; body giữ nguyên chỉ chạy khi cheap-checks miss.
local function is_auth_endpoint(method, uri, args, ct, allow_body)
    if method ~= "POST" then return false end

    local lower_uri = uri:lower()

    local kw       = has_auth_keyword_in_path(lower_uri)
    local legacy_p = matches_legacy_path(lower_uri)                       -- pattern | nil
    local qs       = (args and args ~= "")
                     and has_auth_keyword_in_args(args:lower()) or false

    if kw or qs then
        return true, (legacy_p and "generic+legacy" or "generic"), legacy_p
    end
    if legacy_p then
        return true, "legacy_only", legacy_p
    end

    -- SLOW PATH: form-urlencoded body credential scan (chỉ chạy khi cheap miss).
    -- REST/JSON/multipart → zero overhead (CT guard returns false immediately).
    if allow_body ~= false and body_contains_auth_marker(ct) then
        return true, "body", nil
    end
    return false
end

-- In-app browser detection — generic structural signals, KHÔNG app brand
-- enumeration.
--
-- Nguyên lý (cùng pattern session_richness, auth_endpoint v3):
--   Đo BẢN CHẤT của WebView request thay vì list app brands. WebView có
--   structural signatures khác standalone browser:
--     - Android: X-Requested-With = app bundle ID (com.X.Y reverse-domain)
--     - UA tail: append brand token sau Safari version (non-canonical)
--     - Missing client hints despite Chrome UA (WebView không expose)
--
-- Output: ctx.inapp_likeness ∈ [0,1] — continuous modifier (cùng pattern
-- session_richness). Threshold 0.4 swap class → inapp_browser (apply
-- existing skip_layers + mult 0.4 config). Class+modifiers hybrid.
--
-- Generic catches MỌI app hiện tại và tương lai:
--   Android: Facebook (com.facebook.katana), Zalo (com.zing.zalo),
--            Instagram, TikTok, WeChat, Alipay, DingTalk, Douyin, ...
--   iOS:     Facebook, Instagram, Zalo, Line, ... (UA tail token)
--   Tương lai: Threads, BeReal, Lemon8 — auto-covered, zero code change.

-- OS-level engine markers — safety net cho platforms KHÔNG có
-- Android/iOS WebView signals (Signal 1+2 miss).
--
-- Quy tắc IN LIST: chỉ OS-level identifier hoặc WebView engine, KHÔNG
-- app brand. App brand caught bởi Signal 1+2. Standalone browser brand
-- caught bởi Signal 2 (non-canonical Safari ending).
--
-- Event launch: 1-2 lần / decade. Maintain simple — add 1 string với
-- inline comment khi OS mới launch.
local OS_ENGINE_MARKERS = {
    "OpenHarmony",   -- HarmonyOS NEXT pure runtime (2024+, post-Android)
    "HarmonyOS",     -- HarmonyOS legacy (≤4.x, Android-compatible)
    "HMSCore",       -- Huawei Mobile Services (any Huawei device)
    "ArkWeb",        -- HarmonyOS NEXT WebView engine
    "TBS/",          -- Tencent X5 WebView (WeChat/QQ embedded browser)
    "KAIOS",         -- KaiOS feature phones (India/Africa market)
}

local INAPP_CLASS_THRESHOLD = 0.4   -- threshold swap class

local function compute_inapp_likeness(ua, xrw, sec_ch_ua)
    if not ua or ua == "" then return 0.0 end

    -- Bot self-identification: crawlers intentionally append tokens after
    -- Safari/X.Y (RFC 9309 contact URL / compatible comment) → Signal 2 FP.
    -- In-app browsers never self-identify as bots.
    -- Structural declaration uses bounded bot suffixes, spider/crawler, an
    -- RFC-style +http/+https/+mailto contact, or an explicit `compatible`
    -- agent comment.  It deliberately does not use a raw `find("bot")`: phone
    -- models such as CUBOT contain those letters.
    local ua_l = ua:lower()
    if ua_shape.self_declared_crawler(ua)
       or ua_l:match("%(compatible;[^%)]+%)%s*$") then
        return 0.0
    end

    -- Prerequisite: mobile context (extended cho non-Android/iOS OS)
    local is_mobile = ua:find("Mobile/", 1, true)
                   or ua:find("Android", 1, true)
                   or ua:find("OpenHarmony", 1, true)
                   or ua:find("HarmonyOS", 1, true)
                   or ua:find("KAIOS", 1, true)
    if not is_mobile then return 0.0 end

    local score = 0.0

    -- SIGNAL 1 (strong, 0.6): Android WebView X-Requested-With reverse-domain.
    -- Pattern com.X.Y / vn.X.Y / io.X.Y / app.X.Y (any TLD-style prefix).
    -- Android tự động set header này = app bundle ID. Standalone browser
    -- không có. Strongest signal vì khó fake mà không break UX.
    if xrw and xrw ~= "" and
       xrw:find("^%l[%l%d]*%.[%l%d][%w%-%.]+") then
        score = score + 0.6
    end

    -- SIGNAL 2 (medium, 0.3): UA không kết thúc canonical Safari/X.Y.
    -- Standard browser: "... Safari/537.36" hoặc "... Safari/604.1"
    -- WebView/non-standard: append tokens SAU Safari version, hoặc bỏ
    -- Safari hẳn (iOS WKWebView Facebook: "... Mobile/15E148 [FBAN/...]")
    if not ua:match("Safari/[%d%.]+%s*$") then
        score = score + 0.3
    end

    -- Supporting iOS WebView signal (0.15).  Standalone browsers on iOS
    -- normally retain a canonical `Mobile/... Safari/...` tail.  WKWebView
    -- requests embedded in an app either omit Safari or append an app product
    -- after it.  Signal 2 alone stays below the 0.4 boundary because legitimate
    -- Android browsers can also end without Safari; the iOS WebKit+Mobile
    -- structure makes the combined 0.45 specific without naming any app.
    local ios_webkit_mobile =
        (ua:find("iPhone", 1, true) or
         ua:find("iPod",   1, true) or
         ua:find("iPad",   1, true))
        and ua:find("AppleWebKit/", 1, true)
        and ua:find("Mobile/", 1, true)
    if ios_webkit_mobile and not ua:match("Safari/[%d%.]+%s*$") then
        score = score + 0.15
    end

    -- SIGNAL 3 (weak, 0.15): Chrome 90+ UA thiếu Sec-Ch-Ua client hints.
    -- Standalone Chrome 90+ luôn gửi. WebView thường thiếu (not exposed
    -- through WebView API).
    local chrome_ver = ua:match("Chrome/(%d+)")
    if chrome_ver and tonumber(chrome_ver) >= 90
       and (not sec_ch_ua or sec_ch_ua == "") then
        score = score + 0.15
    end

    -- SIGNAL 4 (safety net, 0.3): OS-level engine marker (HarmonyOS NEXT,
    -- Tencent X5, KaiOS — edge case khi UA canonical ending + xrw không set).
    for i = 1, #OS_ENGINE_MARKERS do
        if ua:find(OS_ENGINE_MARKERS[i], 1, true) then
            score = score + 0.3
            break   -- no double-count nếu UA chứa multiple markers
        end
    end

    if score > 1.0 then score = 1.0 end
    return score
end

-- Detect inapp + return (is_inapp, likeness) cho caller mutate ctx.
local function detect_inapp(ua)
    local xrw       = ngx.var.http_x_requested_with or ""
    local sec_ch_ua = ngx.var.http_sec_ch_ua or ""
    local likeness  = compute_inapp_likeness(ua, xrw, sec_ch_ua)
    return likeness >= INAPP_CLASS_THRESHOLD, likeness
end

local function classify(ctx, allow_body)
    local uri    = ngx.var.uri                or ""
    local args   = ngx.var.args               or ""
    local method = ngx.var.request_method     or "GET"
    local accept = ngx.var.http_accept        or ""
    local ct     = ngx.var.http_content_type  or ""
    local xrw    = ngx.var.http_x_requested_with or ""
    local sec_fetch_dest = ngx.var.http_sec_fetch_dest or ""
    local sec_fetch_mode = ngx.var.http_sec_fetch_mode or ""
    local sec_fetch_site = ngx.var.http_sec_fetch_site or ""
    local ua     = ngx.var.http_user_agent    or ""

    -- Resource CHI la static CANDIDATE do server suy ra tu GET/HEAD + extension.
    -- Sec-Fetch-* la header client tu khai, khong duoc tu minh chon lane nhe.
    -- Static MISS (`try_files` khong thay tep -> `@static_backend` -> Apache/PHP)
    -- KHONG duoc dem o day. `l7/admission.lua` moi la noi phan biet: no kiem
    -- `document_root .. uri` tren dia (co cache TTL ngan) va dua static miss vao
    -- ngan sach `dynamic`. Ban truoc cua chu thich nay noi "se bi @static_backend
    -- admission guard dem lai" — guard do DA BI THU HOI (review 3, rang buoc
    -- Lua-only), va `da_to_openresty.sh` dat `access_by_lua_block { return; }`
    -- trong named location, tuc TAT han Lua o do.
    local ext = uri:match("%.([%a%d]+)$")
    if (method == "GET" or method == "HEAD")
       and ext and RESOURCE_EXT[ext:lower()] then
        ctx.resource_candidate = true
        return "resource"
    end

    -- Feed / sitemap / robots — crawler-friendly endpoints, hit nhiều bởi
    -- Googlebot/Bingbot/RSS readers. Đặt SỚM (trước branch resource ext
    -- không match cho /feed/) để tránh rơi vào navigation mult 1.0 và bị
    -- FP với crawler legit.
    if uri == "/robots.txt" or
       uri:find("^/feed/?$") or
       uri:find("^/feed/") or
       uri:find("^/sitemap[^/]*%.xml$") or
       uri:find("^/sitemap%-") then
        return "feed_or_meta"
    end

    -- Browser-declared sub-resource fetch chi la telemetry. Truoc day nhanh nay
    -- `return resource` TRUOC auth detection: bot chi can gui
    -- `Sec-Fetch-Dest: image` la POST /wp-login.php bo qua toan bo l7_layer.
    if sec_fetch_dest == "image"  or
       sec_fetch_dest == "script" or
       sec_fetch_dest == "style"  or
       sec_fetch_dest == "font"   then
        ctx.resource_declared = true
    end

    -- Auth endpoint — PHẢI check TRƯỚC interaction JSON.
    -- POST tới /wp-json/wp/v2/users với Content-Type: application/json
    -- (REST API modern) sẽ match interaction nếu để sau → bypass auth
    -- amplified mult 1.5. Đặt sớm để mọi auth POST đi đúng class
    -- bất kể content-type. Generic patterns cover WP/Joomla/Drupal/
    -- Magento/OAuth/2FA — xem AUTH_PATH_PATTERNS ở đầu file.
    -- Load-brake surface, deliberately WIDER than the scoring class below.
    -- `is_auth_endpoint` gates on POST because only a POST can carry a
    -- credential attempt -- correct for SCORING.  It is wrong for a load
    -- brake: `GET /wp-login.php` renders the same form through the same PHP
    -- worker and holds the same pool slot.  Measured 08-12-2026 on
    -- cloud186-126: 49,867 requests in 24h across this surface on one
    -- docroot, 31,272 upstream-seconds, spread over so many addresses that
    -- every IP-keyed axis still read `1/30`.
    --
    -- Path evidence only -- no body scan.  A credential marker in a body is
    -- meaningful for a POST verdict, but reading a body to decide a brake
    -- would make the brake itself the expensive thing.  `ctx.req_class` stays
    -- POST-only, so no score, multiplier or rate weight changes here.
    local low_auth_uri = uri:lower()
    ctx.auth_surface = (has_auth_keyword_in_path(low_auth_uri)
        or matches_legacy_path(low_auth_uri)) and true or false

    local is_auth, auth_prov, auth_legacy =
        is_auth_endpoint(method, uri, args, ct, allow_body)
    if is_auth then
        ctx.auth_prov   = auth_prov     -- measurement provenance (bước 1)
        ctx.auth_legacy = auth_legacy    -- pattern nếu legacy khớp, nil nếu không
        return "auth_endpoint"
    end

    -- Interaction: explicit API/data requests
    if ct:find("application/json", 1, true) or
       accept:find("application/json", 1, true) then
        return "interaction"
    end

    if xrw == "XMLHttpRequest" then
        return "interaction"
    end

    if sec_fetch_mode == "cors" or sec_fetch_mode == "no-cors" then
        return "interaction"
    end

    if sec_fetch_dest == "empty" then
        return "interaction"
    end

    -- Navigation: browser form POST with Sec-Fetch context
    if method == "POST" and
       (ct:find("application/x-www-form-urlencoded", 1, true) or
        ct:find("multipart/form-data", 1, true)) and
       (sec_fetch_mode ~= "" or sec_fetch_site ~= "") then
        return "navigation"
    end

    -- api_callback: server-to-server POST without browser Sec-Fetch context.
    if method == "POST" and
       (ct:find("application/x-www-form-urlencoded", 1, true) or
        ct:find("multipart/form-data", 1, true) or
        ct == "") and
       sec_fetch_mode == "" and sec_fetch_site == "" then
        return "api_callback"
    end

    -- Interaction: non-form POST without JSON
    if method == "POST" and
       not ct:find("application/x-www-form-urlencoded", 1, true) and
       not ct:find("multipart/form-data", 1, true) then
        return "interaction"
    end

    -- In-app browser: structural WebView signals (X-Requested-With bundle ID,
    -- non-canonical Safari tail, missing client hints). Đặt TRƯỚC text/html
    -- check vì in-app WebView cũng gửi Accept: text/html — nếu để sau,
    -- branch này là dead code và mọi in-app rơi vào "navigation" mult 1.0.
    local is_inapp, inapp_likeness = detect_inapp(ua)
    ctx.inapp_likeness = inapp_likeness
    if is_inapp then
        return "inapp_browser"
    end

    -- Navigation: explicit browser navigation
    if accept:find("text/html", 1, true) then
        return "navigation"
    end

    if sec_fetch_mode == "navigate" then
        return "navigation"
    end

    return "unknown"
end

local function apply_class(ctx, allow_body)
    local class  = classify(ctx, allow_body)
    local config = _M.CLASS_CONFIG[class]

    ctx.req_class        = class
    ctx.score_multiplier = config.score_multiplier
    ctx.rate_weight      = config.rate_weight
    ctx.is_static        = config.is_static

    -- SAO CHÉP NÔNG, KHÔNG gán tham chiếu.
    --
    -- `config.skip_layers` là bảng cấp module, dùng chung cho MỌI request cùng
    -- class. Gán thẳng tham chiếu thì bất kỳ ai ghi vào `ctx.skip_layers` đều
    -- sửa vĩnh viễn cấu hình của cả class đó trong worker — hết sạch vòng đời
    -- worker, không có gì khôi phục lại.
    --
    -- Đã xảy ra thật, im lặng suốt 2,5 tháng kể từ 2026-05-19:
    -- `detection/bot/init.lua` (contact_attest + analyzer_attest) đặt
    -- `skip_layers.cluster/graph = true` cho tier S2.5 ⇒ cú attest ĐẦU TIÊN sau
    -- mỗi lần reload tắt cluster+graph cho TOÀN BỘ class đó.
    --
    -- Bằng chứng đo 2026-08-08 trên cloud168-101 (file 2,29 triệu dòng):
    --   class          dòng      attest    cluster trong top=
    --   auth_endpoint  186.464        5      5.007   (2,69%  — gần như sạch)
    --   navigation     743.459  200.686         62   (0,008% — đã tắt)
    --   unknown        665.553   32.080         74   (0,011% — đã tắt)
    -- 62 lượt của navigation dồn vào ĐÚNG 12 phút phân biệt trên tổng ~11.000
    -- phút, thành 3 cụm ngay sau 3 lần worker khởi động lại, rồi im lặng tuyệt
    -- đối 5 ngày. Một tín hiệu bắn 22 lần trong một phút rồi bằng 0 suốt 7.000
    -- phút kế tiếp là một CÔNG TẮC BỊ GẠT, không phải một phân bố.
    --
    -- Ảnh hưởng: cluster + graph chết trên 1.409.012 dòng = 62% tổng lưu lượng,
    -- 78% lưu lượng ngoài resource.
    --
    -- Vá tại ĐÂY chứ không ở hai chỗ ghi: đây là nơi sinh ra bí danh, nên mọi
    -- đoạn code sau này lỡ ghi vào `ctx.skip_layers` đều an toàn. Vá ở chỗ ghi
    -- thì quả mìn vẫn nằm nguyên cho người tới sau.
    local sl = {}
    for k, v in pairs(config.skip_layers) do sl[k] = v end
    ctx.skip_layers = sl

    ngx.log(ngx.DEBUG,
        "[classifier] class=", class,
        " mult=", config.score_multiplier,
        " rate_w=", config.rate_weight,
        " inapp=", string.format("%.2f", ctx.inapp_likeness or 0),
        " uri=", ngx.var.uri or "?")

    return true, false
end

-- Fast pass truoc verified-cookie exit: khong doc body, chi can class du de
-- admission tach resource candidate / dynamic / auth path ro rang.
function _M.run_fast(ctx)
    return apply_class(ctx, false)
end

function _M.run(ctx)
    return apply_class(ctx, true)
end

return _M
