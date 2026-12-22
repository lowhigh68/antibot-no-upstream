-- T — kiem HOP DONG GIUA CAC MODULE, khong phai hanh vi cua mot ham.
--
-- CHAY: ./run.sh
--
-- VI SAO BO TEST NAY TON TAI. Ngay 2026-09-03, `waf_arg` duoc them vao
-- (f9124a3) va TAT CA unit test deu xanh — trong khi tin hieu do bi hai cua
-- thoat tin cay trong `antibot/init.lua` nuot sach voi moi client co cookie
-- verified. Unit test cua args.lua khong the thay lo do: no kiem mot ham, con
-- loi nam o CHO NOI GIUA hai file.
--
-- Day khong phai integration test that (do can nginx song + cookie verified).
-- Day la kiem CAU TRUC: doi chieu hai danh sach o hai file phai khop nhau. No
-- bat duoc dung lop loi da lot, va chay duoc trong cong [3b] khong can ha tang.
--
-- NO CHI DANG TIN THEO MOT CHIEU. Bo test nay TIM CHUOI trong ma nguon, khong
-- phan tich cu phap Lua. Mot chuoi `name == "waf_arg"` nam trong mot khoi chu
-- thich, hoac trong mot nhanh khong bao gio chay, van lam phep kiem qua. Nen:
--   BAO DO  => chac chan co loi. Sua truoc khi deploy.
--   BAO XANH => khong chung minh duoc gi ca.
-- Sua duoc chuyen do thi phai viet mot bo phan tich cu phap Lua, va cai gia do
-- khong xung voi mot lop lint. Ghi ro ra day de khong ai doc mau xanh thanh mot
-- bao dam.
--
-- Nhung thu khac no KHONG chung minh, noi ro de khong ai tuong nham:
--   - khong chung minh diem so thuc su toi enforcement
--   - khong chung minh thu tu cac buoc trong pipeline
--     (muc [25] bat dau lam viec nay: no so vi tri buoc GHI vs buoc DOC cho
--      mot danh sach co tuong minh — khong phai moi co, xem chu thich o do)
--   - khong chung minh gi ve race hay timer

local SRC = os.getenv("ANTIBOT_SRC")
if not SRC or SRC == "" then
    io.write("thieu bien moi truong ANTIBOT_SRC\n"); os.exit(2)
end

local pass, fail = 0, 0
local function bad(fmt, ...)
    fail = fail + 1
    io.write(string.format(fmt, ...))
end

local function slurp(path)
    local fh = io.open(path, "r")
    if not fh then return nil end
    local s = fh:read("*a")
    fh:close()
    return s
end

-- ── 0. MOI file .lua phai BIEN DICH DUOC ────────────────────────────
--
-- `nginx -t` KHONG bat duoc loi cu phap trong nhung module chi duoc `require`
-- luc chay: no chi kiem cau hinh, khong nap cay Lua. Nen mot dau ngoac thieu
-- trong, vi du, `enforcement/challenge/init.lua` se im lang di qua ca `-t` lan
-- `reload`, roi no o request DAU TIEN cham vao no — tuc la o tren may that,
-- voi khach that.
--
-- Cong nay dac biet can vi may dev KHONG CO Lua: khong co gi giua "viet xong"
-- va "day len fleet". Do dung la cach ma `RX_FILENAME` hong (8dfafd2) di lot
-- toi tan git.
--
-- `loadfile` chi BIEN DICH, khong chay — nen an toan voi moi module, ke ca
-- nhung module cham `ngx` ngay o than file.
io.write("bien dich duoc: moi file .lua\n")
do
    local ph = io.popen("find '" .. SRC .. "' -name '*.lua' -type f 2>/dev/null")
    if not ph then
        bad("  SAI  khong chay duoc `find` de duyet cay nguon\n")
    else
        local n, broken = 0, 0
        for path in ph:lines() do
            n = n + 1
            local chunk, err = loadfile(path)
            if not chunk then
                broken = broken + 1
                -- cat tien to bang do dai, KHONG bang `gsub`: SRC la duong
                -- dan that nen co the chua `-` hay `.`, ca hai deu la ky tu
                -- dac biet trong mau Lua.
                bad("  SAI  %s\n       %s\n", path:sub(#SRC + 1), tostring(err))
            end
        end
        ph:close()
        if n == 0 then
            bad("  SAI  khong tim thay file .lua nao duoi %s\n", SRC)
        elseif broken == 0 then
            pass = pass + 1
            io.write(string.format("  OK   %d file\n", n))
        end
    end
end

local compute = slurp(SRC .. "intelligence/scoring/compute.lua")
local root    = slurp(SRC .. "init.lua")
if not compute or not root then
    io.write("khong doc duoc compute.lua hoac init.lua\n"); os.exit(2)
end

-- ── 1. `waf_signal` phai KHOP DUNG tap tin hieu co trong so > 0 ──────
--
-- `waf_signal(ctx)` trong antibot/init.lua quyet dinh tin hieu WAF nao du suc
-- vo hieu hoa cookie fast-path. Kiem HAI CHIEU, va chieu thu hai moi la cai da
-- thieu:
--
--   trong so > 0  PHAI co trong waf_signal
--       Thieu => tin hieu bi nuot IM LANG voi moi client da giai PoW, tuc dung
--       lo hong ma ca tang WAF sinh ra de bit. Da xay ra that voi `waf_arg`.
--
--   trong so == 0  KHONG DUOC co trong waf_signal
--       Thua => "che do quan sat" khong con la quan sat. Tin hieu cong 0 diem
--       nhung van day request qua het pipeline, noi mot tin hieu KHAC co the
--       dua no len challenge. waf.log ghi `rule=arg_traversal ... final=
--       challenge` va nguoi doc ket luan luat gay FP — trong khi that ra no
--       doi phan quyet qua duong DOI LUONG. Do la lech am tham dung tren cot
--       sinh ra de chong lech.
--
-- Vi tieu chi la TRONG SO chu khong phai ten, danh sach trong init.lua khong
-- con phai nho bang tay: ngay nang `waf_arg` len khoi 0, chieu mot bao do va
-- noi phai them gi.
io.write("\nhop dong: tin hieu WAF <-> cua thoat tin cay\n")

local guard = root:match("local function waf_signal%b()(.-)\nend")
if not guard then
    bad("  SAI  khong tim thay ham `waf_signal` trong init.lua\n")
else
    -- Lay ten VA trong so tu DEFAULT_WEIGHTS: dong dang `waf_xxx = <so>,`
    local names, weights, n = {}, {}, 0
    for name, w in compute:gmatch("\n%s*(waf_[%w_]+)%s*=%s*([%d%.]+)") do
        n = n + 1
        names[n] = name
        weights[name] = tonumber(w)
    end

    if n == 0 then
        bad("  SAI  khong tim thay tin hieu `waf_*` nao trong DEFAULT_WEIGHTS\n")
    else
        io.write(string.format("  tim thay %d tin hieu waf_* trong compute.lua\n", n))
        for i = 1, n do
            local nm = names[i]
            -- Neo bien tu: khong co no thi `ctx.waf_arg` khop nham vao mot ten dai hon
            -- co cung tien to, va do la mot lan BAO XANH SAI.
            local in_guard = guard:find("ctx%." .. nm .. "%f[%W]") ~= nil
            local enforced = (weights[nm] or 0) > 0

            if enforced and not in_guard then
                bad("  SAI  `%s` co trong so %s nhung KHONG co trong waf_signal()\n" ..
                    "       => tin hieu nay bi nuot voi moi client co cookie verified\n",
                    nm, tostring(weights[nm]))
            elseif not enforced and in_guard then
                bad("  SAI  `%s` co trong so 0 nhung LAI co trong waf_signal()\n" ..
                    "       => che do quan sat dang doi luong request, khong con\n" ..
                    "          la quan sat. Bo no khoi waf_signal, hoac nang trong so.\n",
                    nm)
            else
                pass = pass + 1
            end
        end
    end
end

-- ── 1b. CHIEU NGUOC: moi `ctx.waf_*` trong guard phai co trong DEFAULT_WEIGHTS
--
-- Vong lap o tren duyet danh sach TEN LAY TU compute.lua, nen no khong bao gio
-- nhin thay mot cai ten CHI ton tai trong `waf_signal()`. Ai do them thang
-- `ctx.waf_new_signal` vao guard ma quen dang ky trong DEFAULT_WEIGHTS thi:
--   - guard tra ve truthy => pha fast-path
--   - `compute.lua` khong co trong so => 0 diem
-- Tuc mot tin hieu doi LUONG DI cua request nhung khong doi diem, va khong co
-- gi bao. Dung dang loi da phai sua o `f69b896`, chi khac chieu.
io.write("\nhop dong: chieu nguoc — guard -> DEFAULT_WEIGHTS\n")

if guard then
    for nm in guard:gmatch("ctx%.(waf_[%w_]+)") do
        if compute:find("\n%s*" .. nm .. "%s*=%s*%d") then
            pass = pass + 1
        else
            bad("  SAI  `ctx.%s` co trong waf_signal() nhung KHONG co trong " ..
                "DEFAULT_WEIGHTS\n       => pha fast-path ma khong dong gop " ..
                "diem nao\n", nm)
        end
    end
end

-- ── 2. Moi tin hieu `waf_*` phai co nhanh trong `get_signal` ─────────
--
-- Dang ky trong DEFAULT_WEIGHTS ma quen `get_signal` thi trong so co that nhung
-- gia tri luon 0 — dong gop bang khong, va khong co loi nao bao.
io.write("\nhop dong: DEFAULT_WEIGHTS <-> get_signal\n")

for name in compute:gmatch("\n%s*(waf_[%w_]+)%s*=%s*%d") do
    if compute:find('name == "' .. name .. '"', 1, true) then
        pass = pass + 1
    else
        bad("  SAI  `%s` co trong DEFAULT_WEIGHTS nhung KHONG co nhanh trong " ..
            "get_signal()\n       => trong so co that nhung gia tri luon 0\n", name)
    end
end

-- ── 3. Moi rule_id phai co mat trong bang RULES cua module minh ──────
--
-- `waf/init.lua` tra `rules[rule_id]` roi doc `.action`/`.score`. Mot rule_id
-- duoc `check()` tra ve ma thieu muc trong RULES se lam ca lan cham luat do bi
-- bo qua im lang (`if not rule then return false end`).
io.write("\nhop dong: rule_id tra ve <-> bang RULES\n")

-- `rules_file` tach rieng vi tu 05-09 hai thu KHONG con o cung mot file:
-- `args.lua` giu bang RULES, con `check()` da chuyen xuong `body_core.lua` —
-- ban Lua thuan, vi ban chay trong `ngx.run_worker_thread` khong duoc dung
-- `ngx.re`. Quen tham so nay thi phep kiem tim `return "arg_..."` trong
-- args.lua, khong thay gi, va BAO XANH voi 0 lan kiem — dung kieu bao xanh
-- rong ma ca file nay canh bao o dau.
-- `fn` GIOI HAN pham vi quet vao dung mot ham. Bat buoc tu 05-09: `body_core`
-- con chua `ct_family` (`return "multipart"`, `return "json"`...) va `enc`
-- (`return "1"`, `return "0"`), nen quet ca file thi tam chuoi vo can bi bao la
-- rule_id thieu muc RULES. Cung meo `%b()(.-)\nend` da dung cho `waf_signal`:
-- `end` phai o cot 0 nen `end` thut vao cua vong lap ben trong khong khop.
local function check_rules(file, label, rules_file, fn)
    local src = slurp(SRC .. file)
    if not src then bad("  SAI  khong doc duoc %s\n", file) return end
    local rules_src = src
    if rules_file then
        rules_src = slurp(SRC .. rules_file)
        if not rules_src then bad("  SAI  khong doc duoc %s\n", rules_file) return end
    end

    local scope = src
    if fn then
        scope = src:match("local function " .. fn .. "%b()(.-)\nend")
        if not scope then
            bad("  SAI  %s: khong tim thay ham `%s` trong %s\n", label, fn, file)
            return
        end
    end

    -- rule_id do `check()` tra ve: dong dang `return "xxx_yyy"`
    local seen, n = {}, 0
    for id in scope:gmatch('return%s+"([%w_]+)"') do
        if not seen[id] then seen[id] = true; n = n + 1 end
    end
    if n == 0 then
        bad("  SAI  %s: khong tim thay rule_id nao trong %s\n" ..
            "       => phep kiem nay dang khong kiem gi ca\n", label, file)
        return
    end

    for id in pairs(seen) do
        -- Bang RULES khai dang `xxx_yyy = { action = ...`
        if rules_src:find(id .. "%s*=%s*{%s*action") then
            pass = pass + 1
        else
            bad("  SAI  %s: `check()` tra ve `%s` nhung khong co muc trong RULES\n" ..
                "       => lan cham luat do bi bo qua im lang\n", label, id)
        end
    end
end

check_rules("waf/wordpress/paths.lua",  "wp_paths")
check_rules("waf/exposed.lua",   "exposed")
check_rules("waf/body_core.lua", "args (loi dung chung)", "waf/args.lua",
            "check_args_lower")

-- ── 4. `args.check` phai la CHINH ham cua loi, khong phai ban sao ────
--
-- Hai ban cai dat cua cung ba luat da lech that: ban `ngx.re` cu khong
-- `lower()` lai sau moi vong giai ma, nen `%50hp%3A%2F%2Finput` giai ra
-- `Php://input` va truot mau chu thuong — mot bypass hoan chinh cua
-- `arg_php_wrapper`. Trung lap la BAT BUOC ve kien truc neu ai do viet lai ban
-- `ngx.re`, nen chan ngay o day.
io.write("\nhop dong: args.check <-> body_core.check_args\n")

local args_src = slurp(SRC .. "waf/args.lua")
if not args_src then
    bad("  SAI  khong doc duoc waf/args.lua\n")
elseif not args_src:find("_M%.check%s*=%s*core%.check_args") then
    bad("  SAI  `args.lua` khong con uy quyen `check` xuong `body_core`\n" ..
        "       => hai ban cai dat cua cung ba luat, va chung se lech\n")
elseif args_src:find("ngx%.re%.") then
    bad("  SAI  `args.lua` con goi `ngx.re.*`\n" ..
        "       => ban nay khong chay duoc trong worker thread\n")
else
    pass = pass + 1
end

-- ── 4b. RX_PHP_EXEC: hai ban phai khop TUNG BYTE ────────────────────
--
-- `waf/exposed.lua` va `waf/wordpress/paths.lua` moi ben giu mot ban cua cung
-- mot mau. Trung lap la CO Y: `exposed.lua` chay TRUOC, khong cong host, va phai
-- dung duoc tren may khong CMS nao (183-139 la code tay) nen no khong duoc phu
-- thuoc module WordPress.
--
-- Nhung trung lap co y van la trung lap: sua mot ben roi quen ben kia thi mot
-- duoi thuc thi bi chan o `/wp-content/` ma di qua o `/.well-known/`, va khong ai
-- thay. Day dung ho loi "mot gia tri di qua ranh gioi va hai ben hieu khac nhau"
-- ma muc 5 duoi day liet ke.
--
-- Da xay ra that trong lan them `wellknown_exec` (25-09): moi lan viet lai mau
-- qua heredoc/printf deu mat mot lop backslash, nen ban dau `exposed.lua` co
-- `(?=[/;.\]|$)` con `paths.lua` co `(?=[/;.\\]|$)` — lech dung mot ky tu, va
-- `bash -n` khong thay vi mau nam trong chuoi Lua. Phai sao chep nguyen dong tu
-- file kia moi dung. Phep kiem nay ghim dieu do lai.
io.write("\nhop dong: RX_PHP_EXEC (exposed.lua <-> wordpress/paths.lua)\n")

local exp_src  = slurp(SRC .. "waf/exposed.lua")
local path_src = slurp(SRC .. "waf/wordpress/paths.lua")
if not exp_src or not path_src then
    bad("  SAI  khong doc duoc waf/exposed.lua hoac waf/wordpress/paths.lua\n")
else
    -- `%[%[(.-)%]%]` lazy: lay dung than long-string, khong an sang dong sau.
    local a = exp_src:match("RX_PHP_EXEC%s*=%s*%[%[(.-)%]%]")
    local b = path_src:match("RX_PHP_EXEC%s*=%s*%[%[(.-)%]%]")
    if not a then
        bad("  SAI  `exposed.lua` khong con dinh nghia RX_PHP_EXEC dang [[...]]\n")
    elseif not b then
        bad("  SAI  `paths.lua` khong con dinh nghia RX_PHP_EXEC dang [[...]]\n")
    elseif a ~= b then
        bad("  SAI  hai ban RX_PHP_EXEC DA LECH nhau:\n" ..
            "       exposed.lua: " .. a .. "\n" ..
            "       paths.lua  : " .. b .. "\n" ..
            "       Sua mot ben ma quen ben kia = mot duoi thuc thi bi chan o\n" ..
            "       /wp-content/ nhung di qua o /.well-known/. Sao chep NGUYEN\n" ..
            "       DONG tu file kia, dung viet lai bang tay.\n")
    else
        pass = pass + 1
    end
end

-- ── 4c. Ngoai le .well-known khong duoc mien CA CAY ─────────────────
--
-- Ngoai le ACME la bat buoc (mat no = khong gia han duoc chung chi, hong lang le
-- toi dung ngay het han) nhung no mien DUNG MOT segment. Ban `3366255` viet
-- `return nil` ngay sau phep kiem PHP, va nam URI lot:
--     /.well-known/.env  /.well-known/.htaccess  /.well-known/foo/.git/config
--     /.well-known/acme-challenge/.user.ini  /.well-known/.well-known/.env
-- Lap luan "noi dung tinh thi an toan" SAI: `.env` la noi dung tinh va no chua
-- credential database.
io.write("\nhop dong: .well-known mien mot segment, khong mien cay\n")

if not exp_src then
    bad("  SAI  khong doc duoc waf/exposed.lua\n")
else
    local branch = exp_src:match("if%s+low:sub%(1,%s*#WELL_KNOWN%).-\n%s*end")
    if not branch then
        bad("  SAI  khong tim thay nhanh WELL_KNOWN trong exposed.lua\n")
    elseif not branch:find("RX_DOTFILE") then
        bad("  SAI  nhanh `.well-known` khong con quet RX_DOTFILE tren phan con lai.\n" ..
            "       `/.well-known/.env` se di qua — do la credential database, va\n" ..
            "       `.env` LA noi dung tinh nen lap luan \"tinh thi an toan\" khong cuu.\n")
    else
        pass = pass + 1
    end
end

-- ── 5. Trang challenge <-> endpoint /antibot/verify ─────────────────
--
-- BO TEST NAY RA DOI VI MOT LOI DA SONG RAT LAU MA MOI NUA DEU "DUNG".
--
-- `challenge/init.lua` gui ket qua PoW bang `fetch()`. `verify_token.lua` tra
-- ve mot TRANG HTML co `window.location.replace(dest)`. Doc rieng tung file thi
-- khong file nao sai. Nhung `fetch` VUT than phan hoi, nen trang do khong bao
-- gio chay: `localStorage` khong duoc ghi, va client roi xuong duong lui
-- `document.referrer` — TRONG voi khach vao lan dau (go URL, bookmark, quet QR,
-- mo tu app) — nen moi lien ket sau bi nem ve `/`.
--
-- Do la dung MOT LOAI loi da lap lai suot: mot GIA TRI di qua RANH GIOI va hai
-- ben hieu khac nhau. `php = false` vs nil. `fntr` co vs ly do. `dec()` tra
-- `"-"` vs nil qua ranh gioi thread. Mau regex viet trong long string vs cai
-- PCRE nhan. Hai ban cai dat cua `args.check`.
--
-- Nen phep kiem dung KHONG phai la them test cho tung nua, ma la GHIM HOP DONG
-- giua chung. Bon phep duoi day la hop dong do.
io.write("\nhop dong: trang challenge <-> /antibot/verify\n")

local ch = slurp(SRC .. "enforcement/challenge/init.lua")
local vt = slurp(SRC .. "enforcement/challenge/verify_token.lua")

if not ch or not vt then
    bad("  SAI  khong doc duoc challenge/init.lua hoac verify_token.lua\n")
else
    -- 5a. Client phai GUI dich den. Thieu no thi may chu chi con Referer, va
    --     Referer trong voi dung nhom khach vao lan dau.
    if ch:find("'dest'", 1, true) then pass = pass + 1 else
        bad("  SAI  trang challenge khong gui truong `dest`\n" ..
            "       => may chu phai doan dich bang Referer, va Referer TRONG\n" ..
            "          voi khach vao lan dau => moi lien ket sau ve `/`\n")
    end

    -- 5b. May chu phai tra thu ma `fetch` DOC DUOC.
    if vt:find("application/json", 1, true) then pass = pass + 1 else
        bad("  SAI  /antibot/verify khong tra JSON\n" ..
            "       => client dung `fetch`, than phan hoi bi vut. Mot trang\n" ..
            "          HTML tu chuyen huong o day KHONG BAO GIO chay.\n")
    end

    -- 5c. Client phai DOC cai do. (Truoc day kiem `r.json()` cua `fetch`;
    --     client nay dung XHR nen phep doc la `JSON.parse`.)
    if ch:find("JSON.parse", 1, true) then pass = pass + 1 else
        bad("  SAI  trang challenge khong doc JSON tra ve\n" ..
            "       => dich den dung nam o may chu ma khong toi duoc client\n")
    end

    -- 5d. Dich den la du lieu do CLIENT gui, nen phai duoc kiem. Mot gia tri
    --     tu do dat vao `Location:` la open redirect; lot `\r\n` la header
    --     injection.
    if vt:find("safe_dest", 1, true) then pass = pass + 1 else
        bad("  SAI  verify_token khong kiem `dest` truoc khi dung\n" ..
            "       => open redirect, va header injection neu lot CR/LF\n")
    end
end

-- ── 6. Trang challenge phai KET THUC DUOC tren moi nhanh ────────────
--
-- Muc 5 ghim NOI DUNG hai nua noi voi nhau. Muc nay ghim mot thu khac han:
-- MAY TRANG THAI cua trang phai co diem dung tren MOI nhanh.
--
-- Vi sao can rieng mot muc. Trieu chung "giai challenge treo, mai khong xong"
-- da duoc va nhieu lan, moi lan mot nguyen nhan: `crypto.subtle` khong ton tai
-- ngoai secure context (va bo sinh config CO chay antibot tren `listen 80`),
-- `setTimeout(0)` moi lan bam bi tran 4ms roi bi ha xuong 1s khi tab chay nen,
-- `fetch` khong co han gio, `document.referrer` trong. Bon nguyen nhan, bon
-- ban va — va lan nao cung "xong" cho toi nguyen nhan thu nam.
--
-- Cai chung cua ca bon: MOT NHANH KHONG CO DIEM DUNG. Nen phep kiem dung khong
-- phai la liet ke bon nguyen nhan do, ma la ghim cac THUOC TINH khien trang
-- khong the treo — ke ca vi mot nguyen nhan chua ai biet.
--
-- Chi kiem trong CHUOI HTML sinh ra trang, khong kiem ca file: chu thich trong
-- file co nhac ten `crypto.subtle`, `fetch`, `referrer` de giai thich vi sao
-- chung bi go. Khong khoanh vung thi chinh loi giai thich se lam test do.
io.write("\nhop dong: trang challenge phai ket thuc duoc\n")

local function page_of(src)
    if not src then return nil end
    return src:match("string%.format%(%[=%[(.-)%]=%]")
end

local page = page_of(ch)

if not page then
    bad("  SAI  khong tach duoc chuoi HTML trong challenge/init.lua\n" ..
        "       => hoac file da doi cau truc, hoac chuoi dai khong dong\n")
else
    -- 6a. Khong duoc phu thuoc thu co the BIEN MAT MA KHONG BAO LOI.
    --     Moi ten duoi day, khi vang mat, deu nem loi ra ngoai IIFE hoac
    --     tao mot Promise bi tu choi ma khong ai bat => con quay quay mai.
    local forbidden = {
        ["crypto.subtle"]   = "khong ton tai ngoai secure context (khach vao bang http://)",
        ["TextEncoder"]     = "khong co tren WebView cu",
        ["URLSearchParams"] = "khong co tren WebView cu",
        ["document.referrer"] = "TRONG voi khach vao lan dau => nem ho ve `/`",
    }
    local dirty = false
    for name, why in pairs(forbidden) do
        if page:find(name, 1, true) then
            dirty = true
            bad("  SAI  trang challenge dung `" .. name .. "`\n" ..
                "       => " .. why .. "\n")
        end
    end
    -- `fetch(` rieng: ten qua ngan de tim tho, phai co dau mo ngoac.
    if page:find("fetch%s*%(") then
        dirty = true
        bad("  SAI  trang challenge dung `fetch(`\n" ..
            "       => khong co han gio; Promise treo thi `.catch` khong chay\n")
    end
    if not dirty then pass = pass + 1 end

    -- 6b. Luoi cuoi cung cho nguyen nhan CHUA BIET. Day la phep kiem quan
    --     trong nhat o muc nay: no khong can biet cai gi hong.
    if page:find("WATCHDOG_MS", 1, true) then pass = pass + 1 else
        bad("  SAI  trang challenge khong co dong ho canh\n" ..
            "       => mot nguyen nhan moi = mot nhanh treo moi, khong co day\n")
    end

    -- 6c. Vong tai lai phai co TRAN. Khong tran thi 403 lap vo han va nguoi
    --     dung chi thay mot con quay khong doi.
    if page:find("MAX_RELOAD", 1, true) then pass = pass + 1 else
        bad("  SAI  vong tai lai sau 403 khong co tran\n")
    end

    -- 6d. Moi lan gui phai co han gio rieng.
    if page:find("xhr.timeout", 1, true) then pass = pass + 1 else
        bad("  SAI  yeu cau verify khong co han gio\n" ..
            "       => doi mang / app vao nen / TCP nua mo = treo vinh vien\n")
    end

    -- 6e. JS bi tat cung phai co mot man hinh noi duoc dieu gi.
    if page:find("<noscript>", 1, true) then pass = pass + 1 else
        bad("  SAI  khong co <noscript>\n")
    end

    -- 6f. Ban SHA-256 tu viet PHAI tu kiem truoc khi dung. Mot ban sai ma im
    --     lang con te hon treo: no gui len loi giai khong hop le va an 403 mai.
    if page:find("ba7816bf8f01cfea414140de5dae2223"
                 .. "b00361a396177a9cb410ff61f20015ad", 1, true) then
        pass = pass + 1
    else
        bad("  SAI  SHA-256 trong trang khong tu kiem bang vector chuan\n")
    end

    -- 6g. Chuoi nay di qua `string.format`. MOT dau `%` le lam ca trang khong
    --     dung duoc — va loi do khong lo ra o bat ky test don vi nao, giong het
    --     ca `RX_FILENAME` viet trong long string hoi 2026-09.
    local i, stray, nq = 1, 0, 0
    while true do
        local p = page:find("%%", i)
        if not p then break end
        local two = page:sub(p, p + 1)
        if two == "%%" then i = p + 2
        elseif two == "%q" then nq = nq + 1; i = p + 2
        else stray = stray + 1; i = p + 1 end
    end
    if stray > 0 then
        bad("  SAI  co %d dau `%%` le trong chuoi challenge\n" ..
            "       => `string.format` se hong hoac nuot ky tu\n", stray)
    else
        pass = pass + 1
    end
    -- So `%q` phai KHOP so doi so truyen vao (token, difficulty, id, cid).
    if nq == 4 then pass = pass + 1 else
        bad("  SAI  co %d cho `%%q` nhung ham truyen 4 doi so\n", nq)
    end
end

-- 6h. Trang challenge KHONG duoc nam lai trong bo nho dem: no mang mot nonce
--     dung mot lan va nam o dung URL bai viet. Lay lai ban cu = giai bang
--     token da chet = 403 = tai lai = vong lap khong loi thoat.
if ch and ch:find("no%-store") then pass = pass + 1 else
    bad("  SAI  trang challenge khong dat Cache-Control: no-store\n" ..
        "       => trinh duyet lay lai ban cu sau khi verify => vong lap\n")
end

-- ── 7. Nguong quyet dinh: MOT nguon, va cac hang so dan xuat phai theo ──
--
-- Truoc thay doi nay, nguong nam o HAI noi va khong noi nao doc noi kia:
-- `cfg.thresholds` ghi challenge=80/block=100 kem chu thich giai thich vi sao
-- da nang len, con engine viet cung 55/80. KHONG mot dong nao doc
-- `cfg.thresholds`. Nen lan hieu chinh do chua bao gio co hieu luc — va nguoi
-- sua config khong co cach nao biet.
--
-- Do lai la dung MOT LOAI loi da lap lai suot: mot gia tri di qua ranh gioi va
-- hai ben hieu khac nhau. Nen phep kiem khong phai la "config bang 55" (roi se
-- lac hau ngay khi ai do doi chinh sach), ma la BAT BIEN giua cac con so.
io.write("\nhop dong: nguong quyet dinh\n")

local engine_src = slurp(SRC .. "enforcement/decision/engine.lua")
local cfg_src    = slurp(SRC .. "core/config.lua")

local function num(src, pat)
    if not src then return nil end
    return tonumber(src:match(pat))
end

if not engine_src or not cfg_src then
    bad("  SAI  khong doc duoc engine.lua hoac config.lua\n")
else
    -- Doc trong THAN BANG `_M.thresholds`, khong doc ca file: chu thich phia
    -- tren bang co nhac "challenge=80" de giai thich, va mot mau tho se doc
    -- nham chinh loi giai thich do.
    local tbl = cfg_src:match("_M%.thresholds%s*=%s*{(.-)}") or ""
    local MON = tonumber(tbl:match("monitor%s*=%s*(%d+)"))
    local CHA = tonumber(tbl:match("challenge%s*=%s*(%d+)"))
    local BLO = tonumber(tbl:match("block%s*=%s*(%d+)"))

    if not MON or not CHA or not BLO then
        bad("  SAI  khong doc duoc `_M.thresholds` trong config.lua\n")
    else
        -- 7a. Engine PHAI doc config, khong duoc viet cung lai.
        if engine_src:find("cfg%.thresholds") then pass = pass + 1 else
            bad("  SAI  engine.lua khong doc `cfg.thresholds`\n" ..
                "       => nguong lai co hai nguon, va sua config vo tac dung\n")
        end

        -- 7b. Thu tu co ban.
        if MON < CHA and CHA < BLO then pass = pass + 1 else
            bad("  SAI  nguong khong tang dan: monitor=%d challenge=%d block=%d\n",
                MON, CHA, BLO)
        end

        -- 7c. San cua kill-switch phai NAM TREN nguong tuong ung, neu khong
        --     thi kill-switch khong kill gi ca. Chung duoc dan xuat trong
        --     engine, nen o day chi kiem viec dan xuat con nguyen.
        if engine_src:find("KILL_CHALLENGE_EFF%s*=%s*T%.CHALLENGE")
           and engine_src:find("KILL_BLOCK_EFF%s*=%s*T%.BLOCK") then
            pass = pass + 1
        else
            bad("  SAI  KILL_*_EFF khong con dan xuat tu nguong\n" ..
                "       => nang nguong se lam resource kill-switch chet lang:\n" ..
                "          san 60 duoi challenge 80 = chi con monitor\n")
        end

        -- 7d. Hai kill-switch cho class bi giam diem la PHAN TRAM nen KHONG
        --     tu di theo nguong. Day la cho de chet lang nhat.
        local SR = num(engine_src, "local KILL_DAMP_SOFT_RAW%s*=%s*([%d%.]+)")
        local SP = num(engine_src, "local KILL_DAMP_SOFT_PCT%s*=%s*([%d%.]+)")
        local HR = num(engine_src, "local KILL_DAMP_HARD_RAW%s*=%s*([%d%.]+)")
        local HP = num(engine_src, "local KILL_DAMP_HARD_PCT%s*=%s*([%d%.]+)")
        if not (SR and SP and HR and HP) then
            bad("  SAI  khong doc duoc hang so KILL_DAMP_* trong engine.lua\n")
        elseif SR * SP < CHA then
            bad("  SAI  kill_damp_soft chet lang: raw %d x %.2f = %.1f < challenge %d\n" ..
                "       => class bi giam diem khong con len duoc challenge\n",
                SR, SP, SR * SP, CHA)
        elseif HR * HP < BLO then
            bad("  SAI  kill_damp_hard chet lang: raw %d x %.2f = %.1f < block %d\n" ..
                "       => ca 20.9.70.139 trong CLAUDE.md se khong con bi chan\n",
                HR, HP, HR * HP, BLO)
        else
            pass = pass + 1
        end

        -- 7e. Nguong ha khi ip_risk cao phai THAP HON nguong thuong, neu
        --     khong thi no khong ha gi ca.
        local CAP = num(engine_src, "local IP_RISK_CHALLENGE_CAP%s*=%s*(%d+)")
        if CAP and CAP < CHA then pass = pass + 1 else
            bad("  SAI  IP_RISK_CHALLENGE_CAP=%s khong thap hon challenge=%d\n",
                tostring(CAP), CHA)
        end
    end
end

-- ── 8. Trang thai mot lan thach do: phat <-> kiem ───────────────────
--
-- Verifier cu chi kiem `sha256(token .. n)` co tien to dung roi xoa
-- `nonce:<identity>`. No KHONG kiem token co phai do may chu phat hay khong,
-- nen mot bot chi can tim MOT cap (token, n) hop le DUNG MOT LAN roi dung lai
-- mai mai, cho moi danh tinh, moi ten mien. Chi phi PoW bi triet tieu.
--
-- Loi thu hai bi loi thu nhat CHE: `nonce_store` dung SETNX theo danh tinh va
-- `challenge/init.lua` bo qua ket qua, nen hai tab nhan token moi trong khi
-- Redis giu nonce cu. Vi token khong duoc kiem nen khong ai thay. Sua nua
-- truoc ma giu nua sau thi loi bi che se thanh loi verify that.
io.write("\nhop dong: trang thai mot lan thach do\n")

local ns = slurp(SRC .. "enforcement/challenge/nonce_store.lua")

if not ns or not ch or not vt then
    bad("  SAI  khong doc duoc nonce_store/challenge/verify_token\n")
else
    -- 8a. Trang thai phai khoa theo LAN thach do, khong theo danh tinh.
    -- `:setnx` chu khong phai `setnx`: bat LOI GOI HAM (`red:setnx(...)`),
    -- khong bat chu SETNX trong chinh doan chu thich giai thich vi sao no bi go.
    if ns:find("chal:", 1, true) and not ns:find(":setnx", 1, true) then
        pass = pass + 1
    else
        bad("  SAI  nonce_store khong ghi `chal:<cid>` hoac con dung SETNX\n" ..
            "       => hai tab dung chung mot khoa: tab sau de tab truoc\n")
    end

    -- 8b. Client phai GUI ma cua lan thach do do.
    if ch:find("'c', cid", 1, true) then pass = pass + 1 else
        bad("  SAI  trang challenge khong gui ma lan thach do\n")
    end

    -- 8c. Verifier phai DOC trang thai va SO SANH token.
    if vt:find("chal:", 1, true) and vt:find("const_eq", 1, true) then
        pass = pass + 1
    else
        bad("  SAI  verify_token khong doi chieu token voi trang thai da luu\n" ..
            "       => PoW tinh truoc mot lan roi dung lai vo han\n")
    end

    -- 8d. Tieu thu phai NGUYEN TU: chi ke nhan DEL == 1 moi duoc di tiep.
    if vt:find('red:del%("chal:"') and vt:find("~= 1") then
        pass = pass + 1
    else
        bad("  SAI  verify_token khong tieu thu trang thai nguyen tu\n")
    end

    -- 8e. Khoa cu phai BIEN MAT hoan toan khoi ca hai nua.
    if not ns:find('"nonce:"', 1, true)
       and not vt:find('"nonce:"', 1, true) then
        pass = pass + 1
    else
        bad("  SAI  con sot khoa `nonce:<identity>` cu\n" ..
            "       => hai so do song song, va chung se lech\n")
    end
end

-- ── 9. Thang ba nac cua cipher list JA3 ─────────────────────────────
--
-- Ghim CAU TRUC, khong ghim GIA TRI: nguoi van hanh se doi
-- `cfg.tls.ja3_cipher` giua off/probe/on, nen mot phep kiem "phai bang off"
-- se chan deploy dung luc dang trien khai. Cai phai giu nguyen la hai tinh
-- chat an toan cua thang do.
io.write("\nhop dong: thang cipher list JA3\n")

local ja3_src = slurp(SRC .. "transport/tls/ja3.lua")
local cfgsrc  = slurp(SRC .. "core/config.lua")

if not ja3_src or not cfgsrc then
    bad("  SAI  khong doc duoc ja3.lua hoac config.lua\n")
else
    -- 9a. Nac giua PHAI khong the tu bat. Chi so sanh voi "on" moi duoc phep
    --     xoa co partial; thieu phep so sanh do thi "probe" lam doi hash JA3
    --     cua toan bo dan may ma khong ai chu y.
    if ja3_src:find('CIPHER_MODE == "on"', 1, true) then pass = pass + 1 else
        bad("  SAI  ja3.lua khong con gac `CIPHER_MODE == \"on\"`\n" ..
            "       => nac `probe` se doi hash JA3 that => fp_light doi mot\n" ..
            "          luot tren toan dan may, ngoai y muon\n")
    end

    -- 9b. KHONG duoc doan hinh dang tra ve cua API. Doan sai => danh sach
    --     cipher rong => ja3_allowlist cham `cipher_count < 5` = 0.6 x 50
    --     = 30 diem oan cho TAT CA.
    if ja3_src:find('type(raw) == "table"', 1, true)
       and ja3_src:find('type(raw) == "string"', 1, true) then
        pass = pass + 1
    else
        bad("  SAI  parse_ciphers khong con xu ly ca bang lan chuoi byte\n" ..
            "       => doan sai hinh dang = 30 diem oan cho moi client\n")
    end

    -- 9c. Phai co nac de KIEM. Khong co `probe` thi chi con off/on, tuc la
    --     nhay thang vao thay doi hanh vi ma khong co buoc quan sat nao.
    if cfgsrc:find("ja3_cipher", 1, true) and ja3_src:find("cipher_probe", 1, true) then
        pass = pass + 1
    else
        bad("  SAI  mat nac `probe` (log `[ja3] cipher_probe`)\n" ..
            "       => len `on` la doan, khong phai do\n")
    end

    -- 9d. Cot log phai ton tai, neu khong thi ca cuoc trien khai la mu.
    local lg = slurp(SRC .. "async/logger.lua")
    if lg and lg:find("ja3c=", 1, true) and lg:find("j3m=", 1, true) then
        pass = pass + 1
    else
        bad("  SAI  antibot.log thieu cot `ja3c=` hoac `j3m=`\n" ..
            "       => khong doc duoc API co lay duoc cipher khong, va\n" ..
            "          khong thay duoc ja3_allowlist_miss khi len `on`\n")
    end
end
-- ── 10. parse_ciphers: CHAY THAT, khong tim chuoi ───────────────────
--
-- Muc 9 tim chuoi trong ma nguon. Dau file nay da ghi ro dieu do khong chung
-- minh duoc gi — mot phep so sanh nam trong khoi chu thich van lam no xanh.
-- Voi thang cipher, mau xanh gia dat hon o moi cho khac: bat nac "on" doi
-- chinh sach cham diem cua CA DAN MAY trong mot lan reload.
--
-- Nen muc nay NAP module va GOI HAM. `ja3.lua` khong dung `ngx` nao o muc
-- top-level va `require` config duoc boc pcall, nen `loadfile` chay duoc kho
-- ma khong can ha tang gi.
io.write("\nhanh vi: parse_ciphers (chay that)\n")

local ja3_chunk = loadfile(SRC .. "transport/tls/ja3.lua")
if not ja3_chunk then
    bad("  SAI  khong nap duoc transport/tls/ja3.lua\n")
else
    local ok_load, ja3_mod = pcall(ja3_chunk)
    local pc = ok_load and type(ja3_mod) == "table" and ja3_mod._parse_ciphers
    if not pc then
        bad("  SAI  ja3.lua khong lo `_parse_ciphers` (muc 10 khong chay duoc)\n")
    else
        -- Moi ca: {nhan, dau vao, so cipher mong doi, `valid` mong doi}
        local cases = {
            -- Bang so hop le: 5 suite that cua mot ClientHello TLS 1.3.
            { "bang so hop le",
              { 4865, 4866, 4867, 49195, 49199 }, 5, true },
            -- Chuoi byte: 0x1301 0x1302 = TLS_AES_128/256_GCM_SHA384.
            { "chuoi byte chan",
              "\19\1\19\2", 2, true },
            -- GREASE (0x0a0a) phai bi loai, phan con lai giu nguyen.
            { "GREASE bi loai",
              { 0x0a0a, 4865, 4866 }, 2, true },
            -- DO DAI LE = doc lech khung 2 byte. Phai VUT CA DANH SACH.
            { "chuoi byte le -> khong hop le",
              "\19\1\19", 0, false },
            -- Mot phan tu khong phai so = hieu sai kieu tra ve. Vut ca danh sach.
            { "bang co phan tu rac -> khong hop le",
              { 4865, "rac" }, 0, false },
            -- Ngoai 0..65535 = khong phai cipher id.
            { "so ngoai khoang -> khong hop le",
              { 4865, 70000 }, 0, false },
            -- API tra nil (khong ton tai / loi da nuot).
            { "nil -> khong hop le",
              nil, 0, false },
        }

        for _, c in ipairs(cases) do
            local label, input, want_n, want_valid = c[1], c[2], c[3], c[4]
            local ok_call, out, shape, valid = pcall(pc, input)
            if not ok_call then
                bad("  SAI  parse_ciphers nem loi voi ca `%s`: %s\n",
                    label, tostring(out))
            elseif #out ~= want_n then
                bad("  SAI  `%s`: mong %d cipher, nhan %d (shape=%s)\n",
                    label, want_n, #out, tostring(shape))
            elseif valid ~= want_valid then
                bad("  SAI  `%s`: mong valid=%s, nhan %s (shape=%s)\n",
                    label, tostring(want_valid), tostring(valid),
                    tostring(shape))
            else
                pass = pass + 1
            end
        end

        -- 10b. SAN PHAI KHOP VOI NGUONG PHAT O PHIA BEN KIA.
        --
        -- `ja3.lua` chi bo co `partial` khi so cipher >= MIN_PLAUSIBLE_CIPHERS.
        -- `ja3_allowlist.lua` phat 0.6 (x trong so 50 = 30 diem) khi
        -- `cipher_count < 5`. Neu san tut xuong duoi 5 thi moi danh sach nam
        -- giua hai con so do duoc cong bo la "JA3 day du" roi an 30 diem oan —
        -- dung con duong ma san nay sinh ra de chan.
        local min = ja3_mod._MIN_PLAUSIBLE_CIPHERS
        local allow_src = slurp(SRC .. "intelligence/threat/ja3_allowlist.lua")
        -- Bat MA THAT (`if cipher_count < N then`), khong bat chu thich — dung cai
    -- bay ma chinh dau file nay canh bao.
    local pen = allow_src and allow_src:match("if%s+cipher_count%s*<%s*(%d+)%s+then")
        if type(min) ~= "number" then
            bad("  SAI  ja3.lua khong lo `_MIN_PLAUSIBLE_CIPHERS`\n")
        elseif not pen then
            bad("  SAI  khong tim thay nguong `cipher_count < N` trong ja3_allowlist.lua\n")
        elseif min < tonumber(pen) then
            bad("  SAI  san %d < nguong phat %s\n" ..
                "       => danh sach %d..%d cipher se duoc cong bo la JA3 day\n" ..
                "          du roi an 0.6 x 50 = 30 diem oan\n",
                min, pen, min, tonumber(pen) - 1)
        else
            pass = pass + 1
        end

        -- ── 10c. TRI-STATE `tls13`: round-trip serialize -> deserialize ──
        --
        -- Bug that, 2026-09-07:
        --     is_tls13 = (parts[1] == "?") and nil or (parts[1] == "1")
        -- Trong Lua `x and nil or y` KHONG BAO GIO tra ve duoc nil — ve giua
        -- bang nil nen `and` cho nil, roi thang sang ve `or` => "?" thanh
        -- **false**. Ma `false` co nghia "client chao TLS 1.2", va
        -- `consistency_check` nhanh `tls12` cong +0.35 x 55 = 19,25 diem cho
        -- moi client ma loi duy nhat la TA doc khong noi.
        --
        -- Muc 9 (tim chuoi) KHONG bat duoc: chuoi "?" van nam trong ma nguon
        -- nen mau van xanh. Chi round-trip that moi bat.
        local ser, deser = ja3_mod._serialize, ja3_mod._deserialize
        if type(ser) ~= "function" or type(deser) ~= "function" then
            bad("  SAI  ja3.lua khong lo `_serialize`/`_deserialize`\n")
        else
            local rt = {
                { "true  -> 1 -> true",  true,  true  },
                { "false -> 0 -> false", false, false },
                { "nil   -> ? -> nil",   nil,   nil   },
            }
            for i = 1, 3 do
                local c = rt[i]
                local label, input, want = c[1], c[2], c[3]
                local ok_s, payload = pcall(ser, input, {}, {}, {}, {}, true)
                if not ok_s then
                    bad("  SAI  serialize nem loi voi `%s`: %s\n",
                        label, tostring(payload))
                else
                    local ok_d, out = pcall(deser, payload)
                    if not ok_d or type(out) ~= "table" then
                        bad("  SAI  deserialize hong voi `%s`\n", label)
                    elseif out.is_tls13 ~= want then
                        bad("  SAI  `%s`: mong %s, nhan %s (payload=%q)\n",
                            label, tostring(want), tostring(out.is_tls13),
                            payload)
                    else
                        pass = pass + 1
                    end
                end
            end

            -- Nua con lai cua cung mot bug: sua "?" ma van de RAC roi vao
            -- `false` thi cua cong diem oan chua dong. Rac phai ra nil.
            for _, junk in ipairs({ "x", "", "01", "true", "?!" }) do
                local out = deser(junk .. "|||||1")
                if out and out.is_tls13 ~= nil then
                    bad("  SAI  rac %q giai ma thanh %s, phai la nil\n",
                        junk, tostring(out.is_tls13))
                else
                    pass = pass + 1
                end
            end
        end

        -- ── 10d. Extension VANG khac extension CO MA THAN RONG ───────────
        --
        -- Vang = su that ve client, JA3 ma hoa bang truong rong => ok=true.
        -- Than 0 byte = khung hong (RFC 8422 doi 2 byte do dai, RFC 4492 doi
        -- 1 byte) => ok=false. Gop hai cai lam mot thi mot ClientHello di dang
        -- sinh ra DUNG chuoi JA3 cua client hop le khong gui extension — mot
        -- va cham bat chuoc duoc.
        local pg, pf = ja3_mod._parse_groups, ja3_mod._parse_pt_fmts
        if type(pg) ~= "function" or type(pf) ~= "function" then
            bad("  SAI  ja3.lua khong lo `_parse_groups`/`_parse_pt_fmts`\n")
        else
            -- BA cua vao cua cung mot lo hong, khong phai hai:
            --   VANG han          -> hop le (su that ve client)
            --   than 0 byte       -> hong
            --   than co truong do dai, KHAI BAO danh sach rong -> hong
            -- Cua thu ba lot qua moi phep kiem cu (`0 % 2 == 0`, `2+0 == 2`)
            -- roi tra `{}, true`, tuc sinh ra DUNG chuoi JA3 cua client hop le
            -- khong gui extension.
            local ec = {
                { "supported_groups VANG        -> ok",   pg, nil, true  },
                { "supported_groups than rong   -> hong", pg, "",  false },
                { "supported_groups khai bao 0  -> hong", pg,
                  string.char(0, 0), false },
                { "ec_point_formats VANG        -> ok",   pf, nil, true  },
                { "ec_point_formats than rong   -> hong", pf, "",  false },
                { "ec_point_formats khai bao 0  -> hong", pf,
                  string.char(0), false },
            }
            for i = 1, 6 do
                local c = ec[i]
                local label, fn, input, want = c[1], c[2], c[3], c[4]
                local ok_call, _, okflag = pcall(fn, input)
                if not ok_call then
                    bad("  SAI  `%s` nem loi\n", label)
                elseif okflag ~= want then
                    bad("  SAI  `%s`: mong ok=%s, nhan %s\n",
                        label, tostring(want), tostring(okflag))
                else
                    pass = pass + 1
                end
            end
        end

        -- ── 10e. `supported_versions`: BA TRANG THAI, va cua thu ba ──────
        --
        -- `false` phai co nghia "client KHONG chao TLS 1.3" — mot SU THAT —
        -- chu khong duoc kiem luon nghia "doc hong", vi `consistency_check`
        -- doc `ctx.tls13_offered == false` roi cong 0.35 x 55 = 19,25 diem.
        -- Truoc day phan nay nam INLINE trong `capture()` nen khong co cach
        -- nao kiem bang test hanh vi; nay tach thanh `_parse_versions`.
        local pv = ja3_mod._parse_versions
        if type(pv) ~= "function" then
            bad("  SAI  ja3.lua khong lo `_parse_versions`\n")
        else
            local vc = {
                { "vang han ext 43           -> false", nil,                 false },
                { "than rong                 -> nil",   "",                  nil   },
                { "KHAI BAO do dai 0         -> nil",   string.char(0),      nil   },
                { "khai bao le               -> nil",   string.char(3,3,3),  nil   },
                { "khai bao khong khop than  -> nil",   string.char(4,3,4),  nil   },
                { "co 0x0304                 -> true",  string.char(2,3,4),  true  },
                { "chi co 0x0303             -> false", string.char(2,3,3),  false },
                { "0x0304 o vi tri 2         -> true",  string.char(4,3,3,3,4), true },
            }
            for i = 1, 8 do
                local c = vc[i]
                local label, input, want = c[1], c[2], c[3]
                local ok_call, got = pcall(pv, input)
                if not ok_call then
                    bad("  SAI  `%s` nem loi: %s\n", label, tostring(got))
                elseif got ~= want then
                    bad("  SAI  `%s`: mong %s, nhan %s\n",
                        label, tostring(want), tostring(got))
                else
                    pass = pass + 1
                end
            end
        end
    end
end


-- ── 11. Cong `ext_ok`: extension khong dung duoc thi KHONG duoc goi la
--        JA3 day du ────────────────────────────────────────────────────
--
-- Cung hinh dang muc 10, truc khac. `parse_ciphers` da co cong; nhung mot JA3
-- co du 5 cipher ma danh sach extension RONG (API thieu/loi) hoac MAT THU TU
-- (lua-resty-core < 0.1.25 tra bang bam) van tung duoc cong bo la day du:
--   • rong    -> `ja3_allowlist` dem browser_ext_count = 0 -> ext_score 0.4
--                x trong so 50 = 20 diem oan
--   • mat thu tu -> hash doi giua cac lan duyet bang -> fp_light churn,
--                `sess:` mo coi, va `ja3:allow:` dat tay khong bao gio khop
io.write("\nhanh vi: cong ext_ok cua JA3\n")

local ja3_b = slurp(SRC .. "transport/tls/ja3.lua")
if not ja3_b then
    bad("  SAI  khong doc duoc transport/tls/ja3.lua\n")
else
    -- 11a. Co phai co ca hai ve trong dieu kien ha `is_partial` khong.
    if ja3_b:find("and data%.ext_ok") then pass = pass + 1 else
        bad("  SAI  run() khong con doi hoi `data.ext_ok` truoc khi bo partial\n" ..
            "       => extension rong/mat thu tu van thanh JA3 day du\n")
    end

    -- 11b. Co phai `ext_ok` that su di qua duoc shared dict khong. Neu chi tinh
    --      o capture ma khong serialize thi run() luon doc ra nil.
    if ja3_b:find("ext_ok and \"1\" or \"0\"", 1, true)
       and ja3_b:find("ext_ok     = parts[6]", 1, true) then
        pass = pass + 1
    else
        bad("  SAI  `ext_ok` khong duoc serialize/deserialize\n" ..
            "       => co tinh o capture nhung run() doc ra nil\n")
    end

    -- 11c. Payload CU (4 hoac 5 truong, con nam trong shared dict toi da 300s
    --      sau reload) phai van giai ma duoc. Them truong vao GIUA la gay het.
    local des = ja3_b:match("local function deserialize.-\nend")
    if des and des:find("#parts < 4", 1, true) then pass = pass + 1 else
        bad("  SAI  deserialize khong con chap nhan payload 4 truong\n" ..
            "       => moi ket noi mo truoc reload mat JA3 trong 300s\n")
    end

    -- 11d. Hai bo phan tich extension phai TU CHOI du lieu bi cat ngan, chu
    --      khong `math.min` cho vua roi tra ve nhu binh thuong.
    if not ja3_b:find("math%.min%(pos %+ len %- 1, #ext_data%)")
       and not ja3_b:find("math%.min%(1 %+ flen, #ext_data%)")
       and ja3_b:find("return {}, false", 1, true) then
        pass = pass + 1
    else
        bad("  SAI  parse_supported_groups/parse_ec_point_formats quay lai\n" ..
            "       cat theo `math.min` => cong bo mot JA3 sai ma khong ai biet\n")
    end
end

-- ── 12. `tls13` la CLIENT CHAO, khong phai phien ban DA THUONG LUONG ──
--
-- Ten cu `ctx.tls13` moi goi lan sua sau doc no thanh "phien ban TLS that".
-- No KHONG phai: no doc tu extension `supported_versions` cua ClientHello.
-- Voi tang `mismatch` thi "client tu nhan gi" moi dung la thu can so — nhung
-- dieu do phai nam trong TEN, khong phai trong chu thich (CLAUDE.md cua repo
-- nay: chu thich sai co he thong).
io.write("\nhop dong: ten truong tls13\n")
do
    local leftovers = {}
    for _, rel in ipairs({
        "transport/tls/ja3.lua",
        "intelligence/correlation/consistency_check.lua",
        "transport/http2/pseudo_header.lua",
        "enforcement/decision/engine.lua",
        "async/logger.lua",
    }) do
        local s = slurp(SRC .. rel)
        if s and s:find("ctx%.tls13[^_]") then leftovers[#leftovers+1] = rel end
    end
    if #leftovers == 0 then pass = pass + 1 else
        bad("  SAI  con `ctx.tls13` (khong hau to `_offered`) tai: %s\n" ..
            "       => hai ten cho mot truong, dung sai ngu nghia la chuyen som muon\n",
            table.concat(leftovers, ", "))
    end
end

-- ── 13. `fp_light` KHONG duoc bam tu `h2_sig` ────────────────────────────
--
-- Do 2026-09-07 tren 5 may, trong pham vi tung ket noi TLS: 1213/1228
-- (98,8%) ket noi H2 co `fp_light` doi la ket noi co `h2_sig` doi. Ba trong
-- sau thanh phan cua `h2_sig` la thuoc tinh cua REQUEST, khong phai cua
-- client (`transport/http2/signature.lua:3`).
--
-- Hai cach lam hong lai, muc nay chan ca hai:
--   1. doi `table.concat(components, "|", 1, HASH_PARTS)` ve `(components, "|")`
--   2. bo `h2_sig` khoi CA `components` — se rut mau so `fp_quality` tu 5
--      xuong 4, day client H2 thieu ja3+asn tu 0,60 xuong 0,50 => qua nguong
--      0,55 => +5 diem `fp_degraded` oan. Nen `#components` PHAI con la 5.
io.write("\nfp_light: khong bam tu h2_sig\n")
do
    local src = slurp(SRC .. "core/fingerprint/build_light.lua")
    if not src then
        bad("  SAI  khong doc duoc core/fingerprint/build_light.lua\n")
    else
        local n = src:match("local%s+HASH_PARTS%s*=%s*(%d+)")
        if n ~= "4" then
            bad("  SAI  HASH_PARTS = %s, phai la 4 (ip|ua|asn|ja3)\n",
                tostring(n))
        else pass = pass + 1 end

        -- Bat DONG LENH THAT, khong bat chu thich.
        local hash_line = src:match("\n%s*ctx%.fp_light%s*=%s*([^\n]+)")
        if not hash_line then
            bad("  SAI  khong tim thay dong gan `ctx.fp_light`\n")
        elseif not hash_line:find("HASH_PARTS", 1, true) then
            bad("  SAI  ctx.fp_light bam ma KHONG gioi han HASH_PARTS:\n" ..
                "         %s\n" ..
                "       => h2_sig quay lai trong bam => fp_light churn moi\n" ..
                "          request H2 => sess:<fp_light> vun nat.\n", hash_line)
        else pass = pass + 1 end

        local qual_line = src:match("\n%s*ctx%.fp_quality%s*=%s*([^\n]+)")
        if not qual_line then
            bad("  SAI  khong tim thay dong gan `ctx.fp_quality`\n")
        elseif not qual_line:find("#components", 1, true) then
            bad("  SAI  fp_quality khong con chia cho `#components`:\n" ..
                "         %s\n" ..
                "       => neu mau so tut ve 4 thi client H2 thieu ja3+asn\n" ..
                "          roi tu 0,60 xuong 0,50 => +5 diem oan.\n", qual_line)
        else pass = pass + 1 end
    end

    -- 13b. HANH VI, khong phai tim chuoi. `HASH_PARTS == 4` KHONG khoa duoc
    -- THU TU: doi `components` de `h2_sig` len vi tri 4 thi ba phep kiem tren
    -- van xanh ma bug quay lai nguyen ven. Chi goi ham that moi bat duoc.
    --
    -- `build_light.lua` require `identity` o top-level khong boc pcall, ma
    -- thu muc trong cay nguon ten `antibot-core` chu khong phai `antibot` nen
    -- `require` khong giai duoc. Nap san mot ban gia — muc nay kiem CACH BAM,
    -- khong kiem `identity`.
    package.preload["antibot.core.fingerprint.identity"] = function()
        return { build = function() end }
    end
    package.preload["antibot.core.state_scope"] = function()
        return { fingerprint_seed = function(_, base) return base end }
    end
    local bl_chunk = loadfile(SRC .. "core/fingerprint/build_light.lua")
    if not bl_chunk then
        bad("  SAI  khong nap duoc core/fingerprint/build_light.lua\n")
    else
        local ok_bl, bl = pcall(bl_chunk)
        if not ok_bl or type(bl) ~= "table" or type(bl.run) ~= "function" then
            bad("  SAI  build_light.lua khong tra ve module co `run`\n")
        else
            local function mk(h2s, ja3)
                return { ip = "1.2.3.4", ua = "Mozilla/5.0", ja3 = ja3,
                         asn = { asn_number = 12345 }, h2_sig = h2s }
            end
            local a, b, c = mk("AAA", "J1"), mk("BBB", "J1"), mk("AAA", "J2")
            -- GIỮ kết quả `pcall`. Vứt đi thì một lỗi ném ra SAU khi
            -- `ctx.fp_light` đã được gán sẽ bị nuốt trọn: ba phép so bên dưới
            -- vẫn xanh trong khi `run()` thật ra đã chết giữa chừng. Hôm nay
            -- sau dòng gán chỉ còn khối `fp_degraded` gọi `ngx.log`, nhưng
            -- test tồn tại để bắt cái NGÀY MAI thêm vào. Và đây đúng là hình
            -- dạng lỗi cả mục 10 đang chặn: "không biết" bị nhét thành "biết".
            local errs = {}
            for _, t in ipairs({ { "a", a }, { "b", b }, { "c", c } }) do
                local ok_run, err_run = pcall(bl.run, t[2])
                if not ok_run then
                    errs[#errs + 1] = t[1] .. ": " .. tostring(err_run)
                end
            end
            if #errs > 0 then
                bad("  SAI  build_light.run NEM LOI: %s\n",
                    table.concat(errs, " | "))
            end

            if not a.fp_light then
                bad("  SAI  build_light.run khong dat `fp_light`\n")
            else
                if a.fp_light ~= b.fp_light then
                    bad("  SAI  CHI `h2_sig` doi ma `fp_light` DOI THEO.\n" ..
                        "       => h2_sig quay lai trong bam. Do 2026-09-07:\n" ..
                        "          1235/1250 ket noi H2 churn la vi no.\n")
                else pass = pass + 1 end

                if a.fp_light == c.fp_light then
                    bad("  SAI  `ja3` doi ma `fp_light` KHONG doi => ja3 da\n" ..
                        "       roi khoi bam, mat mot thanh phan van tay THAT.\n")
                else pass = pass + 1 end

                if type(a.fp_quality) ~= "number" then
                    bad("  SAI  build_light.run khong dat `fp_quality`\n")
                elseif a.fp_quality < 0.999 then
                    bad("  SAI  fp_quality = %.3f, mong 1.000 khi du ca 5\n" ..
                        "       thanh phan => mau so da tut khoi 5 => client\n" ..
                        "       H2 thieu ja3+asn roi tu 0,60 xuong 0,50 =\n" ..
                        "       +5 diem `fp_degraded` oan.\n", a.fp_quality)
                else pass = pass + 1 end
            end
        end
    end
end


-- ── 14. RANH GIOI API: `nil` vs `nil, err` ───────────────────────────────
--
-- `ngx.ssl.clienthello` dung quy uoc chung cua lua-resty-core: extension VANG
-- tra `nil` tron, con DOC LOI tra `nil, err`. Nhan moi gia tri dau ma vut gia
-- tri thu hai la bien "khong doc duoc" thanh "khong ton tai" — dung con bug
-- ba cua truoc, chi dich len tang API.
--
-- HAI LOP KIEM, vi hai kieu hong khac nhau va khong lop nao thay duoc lop kia:
--   14a/14b HANH VI — hai ham thuan quyet dinh DUNG chua. Bat duoc viec ai do
--           xoa `ext_ok = false` o nhanh api_err, thu ma tim-chuoi khong thay.
--   14c NGUON — cho GOI co nhan gia tri thu hai khong. Ham thuan co dung den
--           may cung vo nghia neu `err` khong bao gio toi duoc no; luc do
--           `api_state(true, nil, nil)` tra "absent" va cua lai mo nguyen.
io.write("\nja3: ranh gioi API tra `nil, err`\n")
do
    local src = slurp(SRC .. "transport/tls/ja3.lua")
    local ja3_chunk = loadfile(SRC .. "transport/tls/ja3.lua")
    local ja3m
    if ja3_chunk then
        local ok_l, m = pcall(ja3_chunk)
        if ok_l then ja3m = m end
    end

    if not src or type(ja3m) ~= "table" then
        bad("  SAI  khong nap duoc transport/tls/ja3.lua\n")
    else
        -- 14a. `api_state`: BON trang thai, khong phai hai.
        local st = ja3m._api_state
        if type(st) ~= "function" then
            bad("  SAI  ja3.lua khong lo `_api_state`\n")
        else
            local cases = {
                -- ok_call, value, err            -> mong doi
                { true,  "\003\004", nil,   "ok"      },
                { true,  nil,        nil,   "absent"  },
                { true,  nil,        "boom","api_err" },
                { false, "loi lua",  nil,   "throw"   },
                -- gia tri co that + err rac: KHONG duoc doc thanh loi
                { true,  "\003\004", "x",   "ok"      },
            }
            for i = 1, #cases do
                local c   = cases[i]
                local got = st(c[1], c[2], c[3])
                if got ~= c[4] then
                    bad("  SAI  api_state(%s,%s,%s) = %s, mong %s\n",
                        tostring(c[1]), tostring(c[2]), tostring(c[3]),
                        tostring(got), c[4])
                else pass = pass + 1 end
            end
        end

        -- 14b. `read_ext_list`: BON trang thai vao, HAI quyet dinh ra.
        --
        -- Day la muc chan duoc con regression dat nhat: `absent` phai GIU
        -- `ext_ok`, con `api_err`/`throw` phai HA no. Lan nguoc hai cai do la
        -- hoac cong bo JA3 thieu extension la day du (mo cua cho nac cipher
        -- "on"), hoac danh dau moi ClientHello hop le khong gui
        -- `supported_groups` la "thieu".
        local rl = ja3m._read_ext_list
        if type(rl) ~= "function" then
            bad("  SAI  ja3.lua khong lo `_read_ext_list`\n")
        else
            local function parse_ok(v)   return { 23, 24 }, true  end
            local function parse_bad(v)  return {},         false end

            local cases = {
                -- state,     parser,    mong ok,  nhan
                { "absent",   parse_bad, true,
                  "vang that => ext_ok GIU NGUYEN (client duoc phep khong gui)" },
                { "api_err",  parse_ok,  false,
                  "doc loi => ext_ok PHAI ha, du parser co noi gi" },
                { "throw",    parse_ok,  false,
                  "pcall bat loi => ext_ok PHAI ha" },
                { "ok",       parse_ok,  true,
                  "doc duoc + parser xanh => giu" },
                { "ok",       parse_bad, false,
                  "doc duoc + parser do => ha" },
            }
            for i = 1, #cases do
                local c = cases[i]
                local list, ok_flag = rl(c[1], "\000\002\000\023", c[2])
                if ok_flag ~= c[3] then
                    bad("  SAI  read_ext_list(%s) tra ok=%s, mong %s\n" ..
                        "       %s\n",
                        c[1], tostring(ok_flag), tostring(c[3]), c[4])
                elseif type(list) ~= "table" then
                    bad("  SAI  read_ext_list(%s) khong tra bang\n", c[1])
                else pass = pass + 1 end
            end

            -- `api_err` va `throw` phai tra DANH SACH RONG, khong duoc de lot
            -- ket qua cua parser ra ngoai: mot danh sach nua voi con te hon
            -- danh sach rong vi no van di vao chuoi JA3.
            for _, s in ipairs({ "api_err", "throw" }) do
                local list = rl(s, "\000\002\000\023", parse_ok)
                if #list ~= 0 then
                    bad("  SAI  read_ext_list(%s) tra %d phan tu, phai rong\n",
                        s, #list)
                else pass = pass + 1 end
            end
        end

        -- 14c. NGUON: `err` co toi duoc ham thuan khong.
        for _, t in ipairs({ { "0x002b", "supported_versions" },
                             { "0x000a", "supported_groups"   },
                             { "0x000b", "ec_point_formats"   } }) do
            local pat = "local%s+[%w_]+%s*,%s*[%w_]+%s*=%s*"
                        .. "ssl_clt%.get_client_hello_ext%(" .. t[1] .. "%)"
            if not src:find(pat) then
                bad("  SAI  %s (%s): khong nhan gia tri thu hai cua\n" ..
                    "       get_client_hello_ext => `err` khong bao gio toi\n" ..
                    "       api_state, va loi API thanh 'extension vang'.\n",
                    t[2], t[1])
            else pass = pass + 1 end
        end

        for _, t in ipairs({ "get_client_hello_ext_present",
                             "get_client_hello_ciphers" }) do
            local pat = "local%s+[%w_]+%s*,%s*[%w_]+%s*,%s*[%w_]+%s*="
                        .. "%s*\n?%s*pcall%(ssl_clt%." .. t
            if not src:find(pat) then
                bad("  SAI  pcall(%s) khong nhan bien thu ba:\n" ..
                    "       API loi cho ra `true, nil, err` va `err` roi mat.\n", t)
            else pass = pass + 1 end
        end

        -- 14d. Log loi API phai CO TRAN. Mot ban thu vien hong he thong se
        -- sinh mot dong ERR moi bat tay TLS — hang tram nghin dong/ngay, tu
        -- tay giet chinh file dung de chan doan.
        --
        -- HANH VI, khong phai hinh thuc. Ban 14d dau tien chi grep regex nen
        -- no xanh voi CA hai cai dat: counter chung va counter theo loai. Ma
        -- counter chung chinh la khiem khuyet — no khong phai "lay mau it di",
        -- no la "co loai KHONG BAO GIO in".
        local bump = ja3m._bump
        if type(bump) ~= "function" then
            bad("  SAI  ja3m._bump khong duoc export => 14d khong kiem duoc\n")
        else
            -- Lan dau cua MOI loai phai in ngay.
            local t1 = {}
            local n_a, say_a = bump(t1, "a")
            local n_b, say_b = bump(t1, "b")
            if not (n_a == 1 and say_a and n_b == 1 and say_b) then
                bad("  SAI  bump: lan dau cua moi loai phai in va dem rieng\n" ..
                    "       (a=%s/%s b=%s/%s) => counter dung chung\n",
                    tostring(n_a), tostring(say_a),
                    tostring(n_b), tostring(say_b))
            else pass = pass + 1 end

            -- HAI LOAI XEN KE DEU DAN. Voi counter chung, "b" roi vao cac lan
            -- chan nen `% 200 == 1` KHONG BAO GIO dung => b im lang vinh vien.
            local t2, said_a, said_b = {}, 0, 0
            for _ = 1, 400 do
                local _, sa = bump(t2, "a"); if sa then said_a = said_a + 1 end
                local _, sb = bump(t2, "b"); if sb then said_b = said_b + 1 end
            end
            if said_a ~= 2 or said_b ~= 2 then
                bad("  SAI  bump: 400 loi xen ke moi loai -> a in %d lan, " ..
                    "b in %d lan (phai 2/2).\n" ..
                    "       Mot loai bi loai kia che = dung chung counter.\n",
                    said_a, said_b)
            else pass = pass + 1 end

            -- Va van phai CO TRAN: 400 loi cung loai chi duoc 2 dong.
            local t3, said = {}, 0
            for _ = 1, 400 do
                local _, s = bump(t3, "a"); if s then said = said + 1 end
            end
            if said ~= 2 then
                bad("  SAI  bump: 400 loi cung loai in %d dong (phai 2)\n", said)
            else pass = pass + 1 end

            -- Dem in ra phai la cua CHINH loai do, khong phai tong worker.
            local t4 = {}
            for _ = 1, 50 do bump(t4, "on_ao") end
            local n_hiem = bump(t4, "hiem")
            if n_hiem ~= 1 then
                bad("  SAI  bump: loai hiem dem ra %d, phai 1 " ..
                    "(dang dem tong cua worker)\n", n_hiem)
            else pass = pass + 1 end
        end

        -- NGUON: moi nhanh "doc hong" phai di qua bo lay mau, khong con
        -- `ngx.log(ngx.ERR` tran trui. `cipher_invalid` la nhanh bi bo sot o
        -- ban truoc: no ghi ERR o CA hai nac probe VA on.
        for _, nm in ipairs({ "supported_groups", "point_formats",
                              "supported_versions" }) do
            if not src:find('log_api_err%("' .. nm) then
                bad("  SAI  nhanh %s khong di qua log_api_err (ERR khong tran)\n",
                    nm)
            else pass = pass + 1 end
        end
        -- `ext_present_hash` va `ext_present_unavail` la THUOC TINH PHIEN BAN
        -- thu vien, khong phai su co: tren lua-resty-core cu chung ghi mot
        -- dong MOI BAT TAY ma khong can loi gi ca. Chung phai co tran.
        for _, nm in ipairs({ "cipher_invalid", "ext_not_ok", "cipher_too_few",
                              "sv_parse", "ext_present_type",
                              "ext_present_hash", "ext_present_throw",
                              "ext_present_unavail",
                              "sg_truncated", "pf_truncated" }) do
            if not src:find('log_sampled%("' .. nm) then
                bad("  SAI  nhanh %s ghi ERR khong qua log_sampled:\n" ..
                    "       mot API hong he thong = mot dong moi bat tay TLS.\n",
                    nm)
            else pass = pass + 1 end
        end
        -- Token ma `do_sang.sh` dang dem phai con nguyen.
        if not src:find('"cipher_invalid shape="') then
            bad("  SAI  mat token `cipher_invalid shape=` => do_sang.sh mu\n")
        else pass = pass + 1 end
    end
end

-- ── hanh vi: is_browser_pattern (chay that) ──────────────────────────
--
-- NAP TU NGUON, KHONG `require`. `ua_check.lua` mo dau bang
-- `require "antibot.core.redis_pool"` va `ngx.shared.antibot_ua_cache`, ma
-- `run.sh` goi `resty` KHONG kem lua_package_path lan shdict do — `loadfile`
-- ca module se hong VINH VIEN, tuc mot test do mai mai ma khong ai doc nua.
-- Ham nay THUAN (chi doc tham so `ua`, khong upvalue) nen trich than ham ra
-- `load()` la chay that duoc. Ai them upvalue vao no thi goi se no => bao do,
-- dung y.
io.write("\nhanh vi: is_browser_pattern (chay that)\n")
local uc_src = slurp(SRC .. "detection/bot/ua_check.lua")
local fn_src = uc_src and uc_src:match("(local function is_browser_pattern.-\nend)")
if not fn_src then
    bad("  SAI  khong trich duoc `is_browser_pattern` tu ua_check.lua\n")
else
    local chunk, lerr = load(fn_src .. "\nreturn is_browser_pattern")
    local ok_c, f = false, nil
    if chunk then ok_c, f = pcall(chunk) end
    if not ok_c or type(f) ~= "function" then
        bad("  SAI  khong nap duoc `is_browser_pattern`: %s\n", tostring(lerr))
    else
        -- {nhan, UA, ket qua mong doi}
        local ua_cases = {
            { "Chrome desktop",
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " ..
              "(KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36", true },
            -- DAY la nhanh CHET cua ban cu: UA Firefox khong he co
            -- `AppleWebKit/`, nen `AppleWebKit AND (… or Firefox)` luon sai.
            { "Firefox desktop",
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:119.0) " ..
              "Gecko/20100101 Firefox/119.0", true },
            -- Ba ca duoi day bi ban cu loai OAN: co AppleWebKit nhung khong
            -- co token `Chrome/`.
            { "Safari macOS",
              "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " ..
              "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 " ..
              "Safari/605.1.15", true },
            { "Chrome tren iOS (CriOS)",
              "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) " ..
              "AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/119.0.0.0 " ..
              "Mobile/15E148 Safari/604.1", true },
            { "Firefox tren iOS (FxiOS)",
              "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) " ..
              "AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/119.0 " ..
              "Mobile/15E148 Safari/605.1.15", true },
            { "Edge", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " ..
              "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 " ..
              "Safari/537.36 Edg/139.0.0.0", true },
            { "curl",            "curl/8.4.0",            false },
            { "Go client",       "Go-http-client/2.0",    false },
            { "python requests", "python-requests/2.31.0", false },
            { "chuoi rong",      "",                      false },
        }
        for _, c in ipairs(ua_cases) do
            local got = f(c[2]) and true or false
            if got ~= c[3] then
                bad("  SAI  is_browser_pattern(%s) = %s, phai %s\n",
                    c[1], tostring(got), tostring(c[3]))
            else pass = pass + 1 end
        end
        -- TEN THUONG HIEU khong duoc quay lai. Ban cu hardcode `Chrome/` va
        -- `Firefox/` — vi pham chinh nguyen tac ghi o dau `ua_check.lua`
        -- ("No specific bot names, company names, or tool names are
        -- hardcoded") va do la goc cua nhanh chet.
        if fn_src:find("Firefox/", 1, true) or fn_src:find("Chrome/", 1, true) then
            bad("  SAI  is_browser_pattern lai hardcode TEN TRINH DUYET.\n" ..
                "       Khoa vao token dong co (AppleWebKit/ , Gecko/) thay vi ten.\n")
        else pass = pass + 1 end
    end
end

-- ── moi tin hieu waf_* co trong so PHAI co noi GAN no ────────────────
--
-- Phep kiem hai chieu o muc 1 doi chieu `compute.lua` voi `init.lua`. No KHONG
-- nhin thay truong hop te nhat: ten co trong DEFAULT_WEIGHTS, co trong
-- `waf_signal`, hop dong bao XANH — nhung khong mot dong ma nao GAN
-- `ctx.<ten>`, nen tin hieu vinh vien bang 0. Do dung la cach `wp_paths.mark()`
-- chet trong im lang bon thang.
--
-- Tim phep GAN (`ctx.<ten> =`), khong phai phep DOC. `waf_signal` va
-- `get_signal` chi doc, nen chung khong duoc tinh — vi vay chi quet trong
-- `waf/`, noi duy nhat co quyen dat co nay.
io.write("\nhop dong: tin hieu co trong so phai co noi GAN\n")
do
    local waf_init = slurp(SRC .. "waf/init.lua") or ""
    local waf_body = slurp(SRC .. "waf/body.lua") or ""
    local setters  = waf_init .. "\n" .. waf_body
    local n_checked = 0
    for name, w in compute:gmatch("\n%s*(waf_[%w_]+)%s*=%s*([%d%.]+)") do
        if tonumber(w) > 0 then
            n_checked = n_checked + 1
            -- `%f[%W]` neo bien tu: khong co no thi `ctx.waf_arg =` khop nham
            -- vao `ctx.waf_arg_x =`, tuc mot lan BAO XANH SAI.
            --
            -- HAI DANG GAN, va ca hai deu hop le:
            --   truc tiep   `ctx.waf_body_php = 1`
            --   gian tiep   `max_field(ctx, "waf_wp_path", n)` -> `ctx[field] = v`
            --
            -- Dang gian tiep xuat hien tu ban khung V2: `waf_wp_path` duoc nhieu
            -- nhanh dat va phai giu GIA TRI LON NHAT, nen no di qua mot ham chung
            -- thay vi gan thang. Phep kiem cu chi tim dang truc tiep va bao do
            -- OAN — tin hieu CO duoc gan, chi khong gan thang.
            --
            -- Nhan dang gian tiep bang `"<ten>"` trong chuoi: do la doi so cua
            -- `max_field`, va muc 4d duoi day ghim rang `max_field` chi nhan ten
            -- field thuoc mot danh sach dong. Thieu muc 4d thi cho nay se nhan ca
            -- mot ten viet sai chinh ta nam trong bat ky chuoi nao.
            local direct   = setters:find("ctx%." .. name .. "%f[%W]%s*=")
            local indirect = setters:find('"' .. name .. '"', 1, true) and
                             setters:find("ctx%[field%]%s*=")
            if not direct and not indirect then
                bad("  SAI  `%s` co trong so %s nhung KHONG CHO NAO gan\n" ..
                    "       `ctx.%s = ...` trong waf/. Tin hieu se vinh vien\n" ..
                    "       bang 0 va hop dong hai chieu van bao xanh.\n",
                    name, w, name)
            else pass = pass + 1 end
        end
    end
    if n_checked == 0 then
        bad("  SAI  khong tin hieu waf_* nao co trong so > 0 — muc nay khong kiem gi\n")
    else
        io.write(string.format("  %d tin hieu co trong so, deu co noi gan\n", n_checked))
    end
end

-- ── V7: moi vung cua `body_core.scan` duoc phat, moi luat co anh xa vung file ─
--
-- Thay cho hop dong V4 (`arg_origin` + `reroute_body_arg`). Ba chieu, moi chieu la
-- mot cach bang chung mat TRONG IM LANG:
--
--   (a) `_M.scan` tra mot truong `<vung>_rules` ma `init.lua` khong duyet
--       (`BODY_REGIONS`) -> vung do soi xong roi bi vut, khong mot dong log.
--   (b) Mot luat trong `args.RULES` khong co dong trong `registry` `FILE_REGION`
--       -> van giu diem (mac dinh an toan), nhung la mot quyet dinh KHONG AI DUA
--       RA. Them mot luat tham so moi thi phai quyet vung `file` cho no.
--   (c) Mot dong `FILE_REGION` tro toi luat KHONG co trong registry ->
--       `policy.emit` tra `unknown_rule` va fact mat han.
--
-- Phien ban giao thuc KHONG kiem o day: muc `[27c]` ben duoi da ghim.
io.write("\nhop dong: V7 — ba vung duoc phat, moi luat co anh xa vung file\n")
do
    local core_src = slurp(SRC .. "waf/body_core.lua") or ""
    local init_src = slurp(SRC .. "waf/init.lua") or ""
    local reg_src  = slurp(SRC .. "waf/registry.lua") or ""
    local args_src = slurp(SRC .. "waf/args.lua") or ""

    local scanfn = core_src:gsub("%-%-[^\n]*", ""):match("function _M%.scan%b()(.-)\nend")
                   or ""
    local n = 0
    for field in scanfn:gmatch("([%w_]+_rules)%s*=") do
        n = n + 1
        if init_src:find('field = "' .. field .. '"', 1, true) then
            pass = pass + 1
        else
            bad("  SAI  (a) `body_core.scan` tra `%s` nhung `BODY_REGIONS` trong\n" ..
                "       `waf/init.lua` khong duyet no — vung do bi vut IM LANG.\n", field)
        end
    end
    if n == 0 then
        bad("  SAI  (a) khong tim thay truong `*_rules` nao trong `_M.scan`\n")
    else
        io.write(string.format("  %d vung, init.lua duyet het\n", n))
    end

    local fr_block = reg_src:match("local FILE_REGION = (%b{})")
    if not fr_block then
        bad("  SAI  (b) khong tim thay `local FILE_REGION = {...}` trong registry.lua\n")
    else
        local file_region = {}
        for k, v in fr_block:gmatch('([%w_]+)%s*=%s*"([%w_]+)"') do file_region[k] = v end
        local nr = 0
        for id in (args_src:match("local RULES = (%b{})") or ""):gmatch("\n%s*([%w_]+)%s*=%s*{") do
            nr = nr + 1
            if file_region[id] then
                pass = pass + 1
            else
                bad("  SAI  (b) luat tham so `%s` KHONG co dong trong `FILE_REGION` —\n" ..
                    "       chua ai quyet no thanh luat gi trong NOI DUNG tep.\n", id)
            end
        end
        if nr == 0 then bad("  SAI  (b) khong doc duoc `args.RULES`\n") end
        for k, v in pairs(file_region) do
            if reg_src:find('add%("' .. v .. '"') then
                pass = pass + 1
            else
                bad("  SAI  (c) `FILE_REGION.%s = \"%s\"` tro toi luat KHONG co trong\n" ..
                    "       registry — `policy.emit` tra `unknown_rule`, fact MAT HAN.\n", k, v)
            end
        end
    end
end

-- ── `body_core.SCAN_STATUS` phai phu MOI ma `scan` cua BA file ──────────────
--
-- Phep kiem nay da bo sot HAI LAN, va moi lan theo mot chieu khac:
--
--   lan 1  chi tim `unscanned%(...)` nen bo sot `spill_thread`/`nothread` —
--          chung di qua bien `reason`, khong phai chuoi truc tiep.
--   lan 2  chi quet `body.lua` nen bo sot BAY ma: sau cai cua `body_worker.lua`
--          (`spill_path`, `spill_open`, `spill_seek`, `spill_big`, `spill_read`,
--          `spill_short`) va `bad_payload` cua `body_core.lua`. Bao XANH trong
--          khi 7/11 ma khong duoc kiem.
--
-- Hau qua cua lan 2: counter `waf:v2:scan:spill_open` VAN duoc ghi nhung
-- `snapshot()` khong doc ra — bang so lieu thieu lang le dung cac ma noi request
-- that su hong.
--
-- Nay chi con MOT danh sach (`body_core.SCAN_STATUS`) va `telemetry.lua` doc no
-- thay vi go tay. Phep kiem vi vay doi huong: khong con so hai danh sach voi nhau,
-- ma so DANH SACH voi MA NGUON cua ca ba file.
io.write("\nhop dong: SCAN_STATUS phu het ma scan cua body.lua + worker + core\n")
do
    local core_src   = slurp(SRC .. "waf/body_core.lua") or ""
    local body_src   = slurp(SRC .. "waf/body.lua") or ""
    local worker_src = slurp(SRC .. "waf/body_worker.lua") or ""
    local tele_src   = slurp(SRC .. "waf/telemetry.lua") or ""

    local allowed = {}
    local block = core_src:match("_M%.SCAN_STATUS = {(.-)\n}")
    if not block then
        bad("  SAI  khong tim thay `_M.SCAN_STATUS = {...}` trong body_core.lua\n")
    else
        for name in block:gmatch('"([%w_]+)"') do allowed[name] = true end
    end

    -- Moi ma, tu moi duong sinh ra no. Bon pattern cho bon dang thuc te:
    --   `unscanned(family, false, "empty", 0)`     chuoi truc tiep
    --   `reason = "spill_thread"` / `~= "nothread"` qua bien
    --   `pack_error("spill_open")`                  trong worker
    --   `return nil, "bad_payload"`                 trong core
    --
    -- KHONG quet `no_proof("ct")` cua core: do la ly do CHUNG MINH (cot `pf=`),
    -- mot ho khac, khong bao gio thanh `scan=`. V6 luc dau viet chung thanh
    -- `return nil, "ct"` va muc nay bao 7 ma "thieu" — cach sua dung la TACH ho
    -- do ra, KHONG phai them chung vao SCAN_STATUS.
    local seen = {}
    for r in body_src:gmatch('unscanned%([^)]-"([%w_]+)"')   do seen[r] = true end
    for r in body_src:gmatch('reason%s*=%s*"([%w_]+)"')      do seen[r] = true end
    for r in body_src:gmatch('reason%s*~=%s*"([%w_]+)"')     do seen[r] = true end
    for r in body_src:gmatch('payload%s+or%s+"([%w_]+)"')    do seen[r] = true end
    for r in worker_src:gmatch('pack_error%("([%w_]+)"')     do seen[r] = true end
    for r in core_src:gmatch('pack_error%("([%w_]+)"')       do seen[r] = true end
    for r in core_src:gmatch('return nil, "([%w_]+)"')       do seen[r] = true end

    local n = 0
    for r in pairs(seen) do
        n = n + 1
        if not allowed[r] then
            bad("  SAI  ma `scan = \"%s\"` duoc sinh trong ma nguon nhung KHONG co\n" ..
                "       trong `body_core.SCAN_STATUS` — counter `waf:v2:scan:%s`\n" ..
                "       se duoc GHI ma khong bao gio duoc DOC ra.\n", r, r)
        else pass = pass + 1 end
    end
    if not allowed["ok"] then
        bad("  SAI  `SCAN_STATUS` thieu \"ok\" — gia tri cua moi than da soi xong\n")
    else pass = pass + 1 end

    -- Va `telemetry.lua` phai DOC danh sach do chu khong go lai tay. Thieu phep
    -- kiem nay thi ai do co the them mot `local SCANS = {...}` moi va hai danh
    -- sach lai lech nhu truoc.
    if tele_src:find("body_core", 1, true) and
       tele_src:find("SCAN_STATUS", 1, true) then
        pass = pass + 1
    else
        bad("  SAI  `telemetry.lua` khong doc `body_core.SCAN_STATUS` — no dang\n" ..
            "       giu mot danh sach RIENG, va hai danh sach se lech.\n")
    end

    if n == 0 then
        io.write("  (khong tim thay ma scan nao — muc nay khong kiem gi)\n")
    else
        io.write(string.format("  %d ma scan trong ma nguon, deu co trong SCAN_STATUS\n", n))
    end
end

-- ── Moi module `waf.*` ma `body_core` require phai duoc PRELOAD trong cac bo test ──
--
-- Xay ra that hom nay: them `require "antibot.waf.upload_content"` vao `body_core`
-- lam BA bo test chet ngay luc nap (`module not found`) chu khong hong mot assertion
-- — va `run.sh` in "0 hong" cho cac bo con lai nen output trong nhu chi mot bo hong.
-- Phep kiem nay ghim: moi `require "antibot.waf.X"` trong `body_core`/`args`/`upload`
-- phai co mot dong `package.preload["antibot.waf.X"]` trong MOI bo test tu preload.
io.write("\nhop dong: bo test preload moi module ma body_core require\n")
do
    -- MOI bo test co GOC NAP RIENG, va phep kiem phai theo dung goc do. Ban dau
    -- toi hop `require` cua ca bon file nguon lai roi doi MOI bo test preload het
    -- — sai theo huong nguoc: `body_test` khong nap `init.lua` nen no khong can
    -- `args`/`body`, va phep kiem bao SAI oan.
    --
    -- `waf/init.lua` CO trong bang nay, va do la lo vua bi bat sot: muc 5 them
    -- `require "antibot.waf.routes"` vao `init.lua` (khong phai vao `body_core`),
    -- nen phep kiem cu khong thay, va `policy_test` CHET luc nap — `run.sh` in
    -- "0 hong" cho cac bo con lai nen output trong nhu chi mot bo vang mat.
    local ROOTS = {
        ["body_test.lua"]   = { "waf/body_core.lua" },
        ["args_test.lua"]   = { "waf/args.lua", "waf/body_core.lua" },
        ["policy_test.lua"] = { "waf/init.lua", "waf/body_core.lua",
                                "waf/args.lua", "waf/upload.lua" },
    }
    local n = 0
    for suite, srcs in pairs(ROOTS) do
        local needed = {}
        for _, src in ipairs(srcs) do
            local s = slurp(SRC .. src) or ""
            for m in s:gmatch('require "antibot%.waf%.([%w_]+)"') do needed[m] = true end
        end
        local s = slurp(SRC .. "waf/scripts/" .. suite) or ""
        -- Bo test dung `package.preload` moi phai co day du; bo nao nap qua
        -- `package.path` that thi khong can.
        if s:find("package.preload", 1, true) then
            for m in pairs(needed) do
                n = n + 1
                -- HAI dang preload deu hop le, va phep kiem dau tien cua toi chi nhan
                -- dang thu nhat nen bao SAI oan cho `policy_test`:
                --   `package.preload["antibot.waf.upload"] = ...`   (chuoi co dinh)
                --   `for _, name in ipairs({ "upload", ... })`      (vong lap)
                -- Dang thu hai nhan bang cach tim TEN MODULE trong mot danh sach
                -- ipairs cung file. Dung khuon "doc ma, khong doc gia dinh ve hinh
                -- dang" — cung ho loi da lam `paste - -` bao 0 khi thuc te 87.099.
                local direct = s:find('package.preload["antibot.waf.' .. m .. '"]', 1, true)
                local looped = s:find('"' .. m .. '"', 1, true) and
                               s:find("package.preload%[\"antibot%.waf%.\" %.%. name%]")
                if direct or looped then
                    pass = pass + 1
                else
                    bad("  SAI  `%s` KHONG preload `antibot.waf.%s` — bo test se CHET luc\n" ..
                        "       nap (module not found), khong phai hong mot assertion.\n",
                        suite, m)
                end
            end
        end
    end
    if n == 0 then
        bad("  SAI  khong doc duoc `require` nao — phep kiem nay khong kiem gi\n")
    else
        io.write(string.format("  %d cap (bo test, module) deu co preload\n", n))
    end

    -- `tools/wafdiff` co HAI danh sach preload, o hai file khac nhau: mot trong
    -- `wafdiff.lua` (bo do that) va mot trong `run.sh` (phep tien-kiem "nap duoc
    -- khong"). Lech nhau thi `run.sh` thoat 2 truoc khi chay mot ca nao — tuc fuzz
    -- KHONG chay, va no bao dung nhu the. Da xay ra that khi them `upload_magic`.
    --
    -- Duong dan tu `SRC` (`antibot-core/`) len `tools/`: bo test nay khong biet goc
    -- repo, nen di len mot muc. Doc khong duoc thi BAO SAI chu khong bo qua im lang
    -- — mot phep kiem tu tat khi doi cay thu muc la mot phep kiem vo dung.
    local wd_lua = slurp(SRC .. "../tools/wafdiff/wafdiff.lua")
    local wd_sh  = slurp(SRC .. "../tools/wafdiff/run.sh")
    if not wd_lua or not wd_sh then
        bad("  SAI  khong doc duoc `tools/wafdiff` — hai danh sach preload khong duoc gac\n")
    else
        local function modlist(s)
            local out = {}
            -- Ca hai file dung mot vong `ipairs({ ... })` liet ke ten module.
            local body = s:match("ipairs%(%{([^}]*)%}%)") or ""
            for m in body:gmatch("['\"]([%w_]+)['\"]") do out[m] = true end
            return out
        end
        local a, b = modlist(wd_lua), modlist(wd_sh)
        local diff = {}
        for m in pairs(a) do if not b[m] then diff[#diff + 1] = "run.sh thieu " .. m end end
        for m in pairs(b) do if not a[m] then diff[#diff + 1] = "wafdiff.lua thieu " .. m end end
        if next(a) == nil then
            bad("  SAI  khong doc duoc danh sach preload trong `wafdiff.lua`\n")
        elseif #diff > 0 then
            bad("  SAI  hai danh sach preload cua wafdiff LECH nhau: %s\n" ..
                "       `run.sh` se thoat 2 (hoac bo qua mot module) truoc khi chay ca nao.\n",
                table.concat(diff, ", "))
        else
            pass = pass + 1
            io.write("  wafdiff: hai danh sach preload khop nhau\n")
        end
    end
end

-- ── V8: giao thuc `pack`/`unpack` phai KHOP nhau, va phien ban phai duoc nang ──
--
-- `unpack` gac bang `#f ~= <so truong>`. Neu ai do them mot truong vao `pack` ma
-- quen so do, hoac quen nang phien ban, thi than DA SPILL tra `bad_payload` trong
-- im lang — tuc dung nhom upload lon. Muc nay dem `enc(` trong `pack` roi doi chieu
-- voi con so trong `unpack`, va doi hai ben cung mot chuoi phien ban.
io.write("\nhop dong: V8 — so truong cua pack == so truong unpack gac\n")
do
    local core_src = slurp(SRC .. "waf/body_core.lua") or ""
    -- BO CHU THICH truoc khi dem: chinh chu thich cua `pack` co nhac `enc(`, va
    -- phep dem dau tien cua toi dem ca no (17 thay vi 15). Dung khuon "doc ma, khong
    -- doc chu thich" da dung cho `scanfn` o muc V7.
    local pack = (core_src:match("function _M%.pack%b()(.-)\nend") or "")
                     :gsub("%-%-[^\n]*", "")
    local n_enc = 0
    for _ in pack:gmatch("enc%(") do n_enc = n_enc + 1 end
    local ver_pack = pack:match('"(V%d+)"')
    local ver_un, n_gate = core_src:match('f%[1%] ~= "(V%d+)" or #f ~= (%d+)')
    if not ver_pack or not ver_un then
        bad("  SAI  khong doc duoc chuoi phien ban o `pack` hoac `unpack`\n")
    else
        -- `enc(` dem ca chuoi phien ban? Khong: `"V8"` di truc tiep, nen so truong
        -- tong la `enc(` + 1.
        local total = n_enc + 1
        if ver_pack ~= ver_un then
            bad("  SAI  `pack` ghi %s nhung `unpack` gac %s — than spill se `bad_payload`\n",
                ver_pack, ver_un)
        else pass = pass + 1 end
        if tonumber(n_gate) ~= total then
            bad("  SAI  `pack` co %d truong nhung `unpack` gac `#f ~= %s`\n", total, n_gate)
        else
            pass = pass + 1
            io.write(string.format("  %s, %d truong, hai ben khop\n", ver_pack, total))
        end
    end

    -- Moi co trong `CONTENT_FLAGS` phai duoc mot cho nao do DAT, neu khong no la mot
    -- co khai bao roi khong ai ghi — dung ho loi `canvas_change` (trong so 50, ghi
    -- theo identity doc theo ip, vinh vien bang 0).
    local flags = core_src:match("local CONTENT_FLAGS = (%b{})") or ""
    local nflag = 0
    for name in flags:gmatch('"([%w_]+)"') do
        nflag = nflag + 1
        -- Dat o `body_core` (`php_tag`), `upload_content.lua` (buoc 3: `handler`/
        -- `autoload`) hoac `upload_magic.lua` (muc 7: `magic_exec`/`magic_mismatch`).
        --
        -- Danh sach nguon nay phai MO RONG khi co nguon moi, khong duoc noi thanh
        -- "tim o moi file trong waf/": cai gia tri cua phep kiem nay la no biet
        -- CHINH XAC cho nao duoc quyen dat co noi dung. Mot `find` toan thu muc se
        -- xanh khi ten co chi tinh co xuat hien trong mot chu thich.
        local uc = (slurp(SRC .. "waf/upload_content.lua") or "") ..
                   (slurp(SRC .. "waf/upload_magic.lua") or "")
        if core_src:find(name .. " = true", 1, true) or uc:find(name .. " = true", 1, true) then
            pass = pass + 1
        else
            bad("  SAI  co `%s` co trong CONTENT_FLAGS nhung KHONG cho nao dat no —\n" ..
                "       mot co khai bao ma khong ai ghi thi vinh vien bang false.\n", name)
        end
    end
    if nflag == 0 then bad("  SAI  `CONTENT_FLAGS` rong\n") end
end

-- ── B1: moi ma trong `FN_INCOMPLETE` phai la trang thai bo quet SINH RA ──────
--
-- Go sai mot ma (`hdrs`, `bmx`) thi `body_multipart_incomplete` khong bao gio ban
-- cho nhom do — mot vung mu duoc khai bao ma khong ai nghe thay.
io.write("\nhop dong: FN_INCOMPLETE chi chua ma co trong STATUS_RANK\n")
do
    local core_src = slurp(SRC .. "waf/body_core.lua") or ""
    local rank = core_src:match("local STATUS_RANK = (%b{})") or ""
    local inc  = core_src:match("_M%.FN_INCOMPLETE = (%b{})")
    if not inc then
        bad("  SAI  khong tim thay `_M.FN_INCOMPLETE = {...}` trong body_core.lua\n")
    else
        local known = {}
        for k in rank:gmatch("([%w_]+)%s*=%s*%d") do known[k] = true end
        local n = 0
        for k in inc:gmatch("([%w_]+)%s*=%s*true") do
            n = n + 1
            if known[k] then
                pass = pass + 1
            else
                bad("  SAI  `FN_INCOMPLETE.%s` khong co trong `STATUS_RANK` — ma do khong\n" ..
                    "       bao gio duoc sinh, nen B1 khong bao gio ban cho no.\n", k)
            end
        end
        if n == 0 then bad("  SAI  `FN_INCOMPLETE` rong\n") end
        io.write(string.format("  %d ma, deu la trang thai co that\n", n))
    end
end

-- ── 4d. `max_field` chi duoc dat ten field CO TRONG compute.lua ──────
--
-- Muc tren nhan dang gan gian tiep `max_field(ctx, "<ten>", v)`. Dieu do mo mot
-- duong hong moi: mot ten viet sai chinh ta (`waf_wp_paths`, `waf_wp_path2`) van
-- lam muc tren bao XANH trong khi `compute.lua` doc mot khoa khong ai ghi — dung
-- lop loi ma ca hai muc sinh ra de chan.
--
-- Nen ghim nguoc lai: MOI ten chuoi truyen cho `max_field` phai la mot tin hieu
-- co that trong `DEFAULT_WEIGHTS`. Day la phep kiem NGUON nen no khong chung
-- minh duoc chieu con lai, nhung no bat duoc dung cai loi go sai.
io.write("\nhop dong: max_field chi dat ten field co trong compute.lua\n")
do
    local waf_init = slurp(SRC .. "waf/init.lua") or ""
    local known = {}
    for name in compute:gmatch("\n%s*(waf_[%w_]+)%s*=%s*[%d%.]+") do
        known[name] = true
    end
    local n = 0
    for name in waf_init:gmatch('max_field%([^,]+,%s*"([%w_]+)"') do
        n = n + 1
        if not known[name] then
            bad("  SAI  `max_field(ctx, \"%s\", ...)` — `%s` KHONG co trong\n" ..
                "       `DEFAULT_WEIGHTS` cua compute.lua. `compute.lua` se doc\n" ..
                "       mot khoa khong ai ghi, va tin hieu vinh vien bang 0.\n",
                name, name)
        else pass = pass + 1 end
    end
    if n == 0 then
        io.write("  (khong co loi goi max_field nao — muc nay khong kiem gi)\n")
    else
        io.write(string.format("  %d loi goi max_field, ten deu hop le\n", n))
    end
end

-- ── cua tin cay `auth_session_cap` phai gac tren r_own ───────────────
--
-- `ctx.session_richness` la MAX qua cua so TTL — `core/session_richness.lua`
-- nang no len tu `richness:max:<id>`. Gac mot cua TIN CAY tren gia tri thua ke
-- nghia la mot client tung gui cookie beo MOT lan duoc che cho moi request ve
-- sau, ke ca request rong. Muc nay ghim lai su phan biet do.
--
-- La phep kiem NGUON, nen no chi chung minh duoc mot chieu: bao do = chac chan
-- sai. Nhung no du de chan viec doi nguoc lai trong im lang.
io.write("\nhop dong: auth_session_cap gac tren richness cua CHINH request\n")
do
    local eng = slurp(SRC .. "enforcement/decision/engine.lua") or ""
    local sr  = slurp(SRC .. "core/session_richness.lua")       or ""

    if not sr:find("ctx%.session_richness_own%s*=") then
        bad("  SAI  session_richness.lua khong dat `ctx.session_richness_own`.\n" ..
            "       Cong tin cay se doc nil va cap khong bao gio ban.\n")
    else pass = pass + 1 end

    -- Lay DUNG dieu kien cua auth_session_cap, khong quet ca file: `engine.lua`
    -- con dung `session_richness` o cho khac mot cach hop le.
    local cond = eng:match("(if%s*%(ctx%.session_richness[^\n]-AUTH_SESSION_RICHNESS)")
    if not cond then
        bad("  SAI  khong tim thay dieu kien `auth_session_cap` trong engine.lua\n")
    elseif not cond:find("session_richness_own", 1, true) then
        bad("  SAI  auth_session_cap dang gac tren `session_richness` (gia tri\n" ..
            "       THUA KE tu Redis) thay vi `session_richness_own`.\n" ..
            "       Mot client tung gui cookie beo mot lan se duoc che mai mai.\n")
    else pass = pass + 1 end
end

-- ── dia chi noi bo: mot header khong bao gio duoc khai ──────────────
--
-- Buoc 2 cua `access/whitelist.lua` cap DAC QUYEN manh nhat he thong: dia chi
-- dai noi bo thi mien TOAN BO pipeline — khong scoring, khong l7, khong
-- ip_ban_check, va tin hieu WAF thang duoc `verified` nhung KHONG thang
-- `whitelisted`.
--
-- Chu thich cu cua no tu tuyen bo ly do an toan: "RFC1918 khong route qua
-- public Internet; khong the spoof tu ngoai." Cau do chi dung chung nao
-- `$remote_addr` con la dia chi TCP that. Mot dong `real_ip_header
-- CF-Connecting-IP` trong config nginx — nam NGOAI kho nay, khong phep kiem Lua
-- nao thay duoc — bien `$remote_addr` thanh gia tri sao chep tu header, ma
-- nginx KHONG kiem tra no co phai IP cong cong. Luc do dac quyen tren mo ra cho
-- bat ky ai gui dung mot dong header.
--
-- Ghim ca bon dau, vi moi dau deu co the bi "don gian hoa" nguoc lai trong im
-- lang va khong dau nao lam hong mot test chuc nang nao.
io.write("\nhop dong: dai noi bo phai gac tren dia chi TCP that\n")
do
    local wl  = slurp(SRC .. "core/access/whitelist.lua") or ""
    local cix = slurp(SRC .. "core/ctx/init.lua")         or ""

    if not cix:find("ctx.ip_tcp", 1, true) then
        bad("  SAI  ctx/init.lua khong dat `ctx.ip_tcp`.\n" ..
            "       whitelist.lua se doc nil roi quay ve `ctx.ip` — tuc quay ve\n" ..
            "       dung lo hong ma no sinh ra de chan.\n")
    else pass = pass + 1 end

    if not cix:find("ip_scope.is_non_public", 1, true) then
        bad("  SAI  ctx/init.lua khong con phep kiem tu choi dia chi non-public do\n" ..
            "       header khai. `CF-Connecting-IP: 127.0.0.1` se tro thanh\n" ..
            "       `ctx.ip` va mien toan bo pipeline.\n")
    else pass = pass + 1 end

    local p_proxy = wl:find("ctx%.proxy_verified%s*~=%s*true")
    local p_peer  = wl:find("ip_scope%.is_private%(ctx%.ip_tcp%s+or%s+ip%)")
    local p_lan   = wl:find('return%s+true,%s+"lan_internal"')
    if not p_lan then
        bad("  SAI  khong tim thay nhanh `lan_internal` trong whitelist.lua\n")
    elseif not p_peer then
        bad("  SAI  nhanh `lan_internal` dang gac tren `ctx.ip` (gia tri CO THE\n" ..
            "       do header dat) thay vi `ctx.ip_tcp`.\n" ..
            "       Mot dong `CF-Connecting-IP: 127.0.0.1` mien toan bo pipeline.\n")
    elseif not p_proxy or p_proxy > p_peer or p_peer > p_lan then
        bad("  SAI  nhanh `lan_internal` khong loai trusted proxy peer.\n" ..
            "       Proxy RFC1918 se whitelist tap the moi client di qua no.\n")
    else pass = pass + 1 end

    if wl:find("local function is_private", 1, true) then
        bad("  SAI  whitelist.lua co lai ban sao cuc bo cua phep kiem dai noi bo.\n" ..
            "       Phai dung `core/ip_scope.lua`: hai ban sao cua mot phep kiem\n" ..
            "       an ninh se lech nhau, va lech o phia mo cua.\n")
    else pass = pass + 1 end
end

-- ── so ten cookie: ba trang thai va bo loc ten ──────────────────────
--
-- HAI thu duoc ghim o day, va ca hai deu thuoc loai "don gian hoa mot cai la
-- thanh lo hong ma khong ai thay":
--
--   1. Cong tin cay phai viet `~= false`, KHONG phai `== true`. `nil` nghia la
--      host chua hoc duoc ten cookie nao. Doi sang `== true` bien phep kiem tu
--      an toan theo huong MO thanh an toan theo huong DONG: moi host chua hoc
--      kip mat cap ngay lap tuc, tuc mot dot FP hang loat dung vao admin that.
--
--   2. Ten cookie KHONG duoc chua dau phay. Chuoi luu trong Redis lay dau phay
--      lam ky tu phan cach, nen mot ten chua no se tu che thanh hai muc va lam
--      hong so — ma noi dung `Set-Cookie` thi do ung dung cua khach quyet dinh.
io.write("\nhop dong: so ten cookie theo host\n")
do
    local eng = slurp(SRC .. "enforcement/decision/engine.lua") or ""
    local cr  = slurp(SRC .. "core/cookie_registry.lua")        or ""

    -- 1. huong an toan cua cong
    -- `.-` chu khong phai `[^\n]-`: dieu kien trai NAM dong, ma `[^\n]-`
    -- khong vuot duoc xuong dong nen se khong khop va bao do OAN. Trong mau Lua,
    -- `.` CO khop `\n`. Lazy nen dung o `then` dau tien, chinh la cua dieu kien.
    local cond = eng:match("(if%s*%(ctx%.session_richness_own.-then)")
    if not cond then
        bad("  SAI  khong tim thay dieu kien `auth_session_cap` trong engine.lua\n")
    elseif cond:find("session_cookie_known%s*==%s*true") then
        bad("  SAI  cong tin cay dung `session_cookie_known == true`.\n" ..
            "       `nil` = host CHUA HOC duoc gi. Viet `== true` lam moi host\n" ..
            "       chua hoc kip mat cap ngay lap tuc = FP hang loat vao admin that.\n" ..
            "       Phai la `~= false`.\n")
    elseif not cond:find("session_cookie_known%s*~=%s*false") then
        bad("  SAI  cong tin cay khong doc `ctx.session_cookie_known ~= false`\n")
    else pass = pass + 1 end

    -- 1b. cuc NGUOC LAI o mien tru ban IP: trao dac quyen => fail-CLOSED.
    local bsw = slurp(SRC .. "enforcement/ban/ban_store_write.lua") or ""
    if bsw:find("session_cookie_known", 1, true)
       or bsw:find('\"ban:\"%s*%.%.%s*ip') then
        bad("  SAI  mien tru ban IP dung `session_cookie_known ~= false`.\n" ..
            "       Do la TRAO DAC QUYEN nen phai fail-CLOSED: `== true`.\n" ..
            "       Viet `~= false` bien moi host CHUA CO SO thanh khong the\n" ..
            "       ban theo IP — mat phong tuyen re nhat truoc tan cong dung luong.\n")
    elseif not bsw:find("quarantine%.keys")
       or not bsw:find('ban_id_kind%s*=%s*\"actor\"') then
        bad("  SAI  ban_store_write khong doc `ctx.session_cookie_known == true`\n")
    else pass = pass + 1 end

    -- 2. bo loc ten: nap TU NGUON va goi that.
    -- `cookie_registry.lua` mo dau bang `require` + `ngx.shared`, nen `loadfile`
    -- ca module se hong o day. `cookie_name` thuan, chi dung upvalue NAME_OK —
    -- trich ca hai roi `load()`.
    local pat = cr:match("(local NAME_OK%s*=%s*[^\n]+)")
    local fn  = cr:match("(local function cookie_name.-\nend)")
    if not pat or not fn then
        bad("  SAI  khong trich duoc `NAME_OK`/`cookie_name` tu cookie_registry.lua\n")
    else
        local chunk = load(pat .. "\n" .. fn .. "\nreturn cookie_name")
        local ok_c, f = false, nil
        if chunk then ok_c, f = pcall(chunk) end
        if not ok_c or type(f) ~= "function" then
            bad("  SAI  khong nap duoc `cookie_name`\n")
        else
            local cases = {
                { "wordpress_logged_in_abc=v; Path=/", "wordpress_logged_in_abc" },
                { "PHPSESSID=x; HttpOnly",             "PHPSESSID" },
                { "wp-settings-time-1=1; Path=/",      "wp-settings-time-1" },
                -- DAU PHAY: phai bi loai, neu khong no che doi so trong Redis.
                { "ev,il=1; Path=/",                   nil },
                -- Khong co `=` thi khong phai mot phep dat cookie.
                { "rac-khong-co-dau-bang",             nil },
                -- Ten rong.
                { "=value",                            nil },
                -- Khoang trang trong ten.
                { "co khoang trang=1",                 nil },
            }
            for _, c in ipairs(cases) do
                local got = f(c[1])
                if got ~= c[2] then
                    bad("  SAI  cookie_name(%q) = %s, phai %s\n",
                        c[1], tostring(got), tostring(c[2]))
                else pass = pass + 1 end
            end
            -- Ten qua dai bi loai (tran 64).
            if f(string.rep("a", 65) .. "=1") ~= nil then
                bad("  SAI  cookie_name khong chan ten dai qua 64 ky tu\n")
            else pass = pass + 1 end
        end
    end

    -- 3. hoc PHAI qua timer: cosocket bi cam o log phase.
    if not cr:find("ngx%.timer%.at") then
        bad("  SAI  cookie_registry khong dung `ngx.timer.at`.\n" ..
            "       Hoc chay o LOG PHASE, noi cosocket BI CAM — goi thang\n" ..
            "       `pool.safe_*` se hong TRONG IM LANG.\n")
    else pass = pass + 1 end
end

-- ── 20. ua_claims_good_bot chi duoc co MOT ban, trong ua_claim.lua ────
--
-- Phep kiem nay tung bi SAO CHEP SAU lan va cac ban DA LECH NHAU that:
-- `detection/fleet/trusted.lua` thieu `mediapartners` va `bingpreview` so voi
-- nam ban con lai, nen `Mediapartners-Google` khong duoc mien khoi viec gom
-- nhom fleet trong khi moi noi khac coi no la good-bot claim. Do 18-09-2026.
do
    local files = {
        "antibot-core/l7/ban/ip_ban_check.lua",
        "antibot-core/l7/expensive_filter_guard.lua",
        "antibot-core/core/access/whitelist.lua",
        "antibot-core/detection/fleet/trusted.lua",
        "antibot-core/detection/ip_tour.lua",
    }
    for _, path in ipairs(files) do
        local src = slurp(path)
        if src then
            if src:find("local function ua_claims_good_bot") then
                bad("  SAI  %s giu ban sao rieng cua ua_claims_good_bot.\n" ..
                    "       Phai dung `require \"antibot.detection.bot.ua_claim\"`.\n" ..
                    "       Sau ban sao da lech nhau that — xem ua_claim.lua.\n", path)
            else pass = pass + 1 end

            if not src:find("antibot%.detection%.bot%.ua_claim") then
                bad("  SAI  %s khong require ua_claim.\n", path)
            else pass = pass + 1 end
        end
    end

    local uc = slurp(SRC .. "detection/bot/ua_claim.lua")
    local gr = slurp(SRC .. "core/goodbot_registry.lua")
    if not uc or not gr then
        bad("  SAI  thieu detection/bot/ua_claim.lua\n")
    else
        if not uc:find('require "antibot.core.goodbot_registry"', 1, true) then
            bad("  SAI  ua_claim.lua khong delegate vao goodbot_registry.\n")
        else pass = pass + 1 end
        -- Bay token phai giu nguyen, khong duoc bot khi ai do "don dep".
        for _, tok in ipairs({ "bot", "spider", "crawler", "facebookexternal",
                               "mediapartners", "bingpreview", "meta-external" }) do
            if not gr:find('"' .. tok .. '"', 1, true) then
                bad("  SAI  goodbot_registry thieu token goc %q\n", tok)
            else pass = pass + 1 end
        end
        -- UA dung bang `Google` phai khop TUYET DOI, khong phai substring:
        -- substring "google" se khop ca UA trinh duyet that, ma whitelist.lua
        -- dung phep kiem nay theo huong TU CHOI (chan khoi lane nguoi).
        if not gr:find("OPERATOR_EXACT", 1, true)
           or not gr:find('["google"]', 1, true) then
            bad("  SAI  ua_claim phai khop `google` bang phep so BANG TUYET DOI,\n" ..
                "       khong phai substring — whitelist.lua dung no de TU CHOI.\n")
        else pass = pass + 1 end
    end
end

-- ── 21. wp_login_notc_repeat phai co cua thoat richness, va KHONG duoc 444 ──
--
-- Bo dem `wp_login_notc:<ip>` khoa theo IP nen no GOP MOI NGUOI tren cung dia
-- chi. Khi mot botnet do mat khau dang nen `wp-login.php`, bo dem cua IP do da
-- vuot nguong; mot quan tri vien THAT di ra tu cung IP bi chan ngay lan POST
-- dau. Do 18-09-2026: 240/139/113/103 luot chan client mang cookie do chinh
-- host cap (`rown > 0`).
--
-- KHONG duoc "don dep" bang cach doi bo dem sang `ctx.identity`: do 18-09 cho
-- thay ke tan cong xoay ~10 UA moi IP nen no da co san ~10 identity — doi sang
-- identity chi nhan nguong len 10 lan CHO KE TAN CONG, khong cuu ai.
do
    local wp = slurp(SRC .. "detection/wp_hardening.lua")
    if not wp then
        bad("  SAI  thieu detection/wp_hardening.lua\n")
    else
        local i = wp:find("wp_login_notc_repeat", 1, true)
        if not i then
            bad("  SAI  khong tim thay nhanh wp_login_notc_repeat\n")
        else
            local head = wp:sub(1, i)
            -- Cua thoat phai nam TRUOC cho dat action_reason.
            if not head:find("session_richness") then
                bad("  SAI  wp_login_notc_repeat thieu cua thoat richness.\n" ..
                    "       Bo dem khoa theo IP => gop moi nguoi tren cung dia chi;\n" ..
                    "       admin that cung IP voi botnet bi chan ngay POST dau.\n")
            else pass = pass + 1 end

            if not head:find("0%.5") then
                bad("  SAI  nguong richness phai la 0.5, dong bo SHARED_ID_RICHNESS\n" ..
                    "       o l7/ban/ban_store.lua (cung mot lop van de).\n")
            else pass = pass + 1 end
        end

        -- 444 dong ket noi khong tra gi => trinh duyet hien LOI MANG, nguoi dung
        -- thay "site chet". Voi botnet hai ma nhu nhau; voi nguoi that thi khac han.
        local seg = wp:match("ZONE_LOGIN then.-\n    end\n")
        if seg and seg:find("ngx%.exit%(444%)") then
            bad("  SAI  nhanh wp-login van dung ngx.exit(444).\n" ..
                "       Phai la 403 co than: 444 lam trinh duyet hien loi mang.\n")
        else pass = pass + 1 end
    end
end

-- ── 22. Dang ky trong goodbot.json PHAI trich xuat duoc ten tu UA ──────
--
-- `ua_check.lua` trich `bot_name` bang chuoi pattern, roi moi tra cuu
-- `goodbot:dns:<bot_name>`. Mot muc trong `goodbot.json` ma khong pattern nao
-- trich ra duoc la muc CHET: khong gi tra cuu no, va crawler do khong bao gio
-- duoc xac minh — no im lang roi xuong duong cham diem va nuoi bucket fleet.
--
-- Da tra gia 19-09-2026: `ahrefssiteaudit` duoc them vao goodbot.json o
-- `1e5dc87` nhung ba pattern greedy dau chuoi deu doi chu "bot"/"spider"/
-- "crawler", ma `AhrefsSiteAudit` khong co chu nao => bot_name = nil.
-- `AhrefsBot` (co chu "bot") thi chay dung: 8.879 luot `good_bot_verified`.
do
    package.loaded["antibot.core.ua_shape"] =
        loadfile(SRC .. "core/ua_shape.lua")()
    local parser = loadfile(SRC .. "core/goodbot_registry.lua")
    local gb     = slurp(SRC .. "core/data/goodbot.json")
    local data   = gb and require("cjson.safe").decode(gb) or nil
    if not parser or not data or type(data.bots) ~= "table" then
        bad("  SAI  thieu/hong goodbot_registry.lua hoac goodbot.json\n")
    else
        local registry = parser()
        for name in pairs(data.bots) do
            local result = registry.inspect(name .. "/1.0")
            if result.canonical_name ~= name:lower() then
                bad("  SAI  goodbot.json co %q nhung parser tra %q.\n",
                    name, tostring(result.canonical_name))
            else pass = pass + 1 end
        end
    end
end


-- [23] Trusted proxy: header chi duoc dat client IP SAU CIDR gate.
--
-- Hai bat bien khac nhau trong cung mot muc:
--   (a) Tin hieu dang ky mot nua la tin hieu CHET — dung ho voi muc [22]
--       (`ahrefssiteaudit` dang ky ma khong trich duoc ten).
--   (b) `ctx.ip` chi duoc lay tu header khi TCP peer khop CIDR da compile.
--       Header tu direct client van la proxy_spoof va khong doi danh tinh.
do
    local comp = slurp(SRC .. "intelligence/scoring/compute.lua")
    local po   = slurp(SRC .. "core/proxy_origin.lua")
    local ini  = slurp(SRC .. "init.lua")
    if not comp or not po or not ini then
        bad("  SAI  thieu compute.lua / proxy_origin.lua / init.lua\n")
    else
        -- (a) ca hai nua
        local in_weights = comp:find("proxy_spoof%s*=%s*%d")
        local in_signal  = comp:find('name%s*==%s*"proxy_spoof"')
        if in_weights and in_signal then pass = pass + 1
        elseif in_weights then
            bad("  SAI  proxy_spoof co trong DEFAULT_WEIGHTS nhung THIEU trong\n" ..
                "       get_signal() => trong so la so CHET, khong bao gio cong diem.\n")
        elseif in_signal then
            bad("  SAI  proxy_spoof co trong get_signal() nhung THIEU trong\n" ..
                "       DEFAULT_WEIGHTS => compute khong bao gio hoi tin hieu nay.\n")
        else
            bad("  SAI  proxy_spoof khong duoc dang ky o dau ca.\n")
        end

        -- (b) CIDR/peer gate phai nam truoc header extraction va assignment.
        local p_match   = po:find("matching_rule%(rules, peer%)")
        local p_extract = po:find("extract_client%(rule, h, rules%)")
        local p_assign  = po:find("ctx%.ip%s*=%s*client")
        if not p_match or not p_extract or not p_assign
           or p_match > p_extract or p_extract > p_assign then
            bad("  SAI  proxy_origin khong ghim thu tu peer CIDR -> header -> ctx.ip.\n")
        else pass = pass + 1 end
        if not po:find("ctx%.ip_tcp") or not po:find("ip_cidr%.contains_any") then
            bad("  SAI  proxy_origin khong xac minh TCP peer bang CIDR.\n")
        else pass = pass + 1 end
        if not po:find("proxy_client_ip_verified")
           or not po:find("ip_is_aggregate") then
            bad("  SAI  proxy contract thieu provenance/aggregate state.\n")
        else pass = pass + 1 end
        if not po:find("origin_proof%.verify")
           or not po:find('proxy_header_error%s*=%s*"proof_"')
           or not po:find("ctx%.ip_is_aggregate%s*=%s*true") then
            bad("  SAI  Cloudflare thieu/sai origin proof khong fail-safe aggregate.\n")
        else pass = pass + 1 end

        -- (c) proxy_origin phai la buoc DAU sau ctx init, truoc moi counter.
        local p_po = ini:find("layer%s*=%s*proxy_origin")
        local p_bc = ini:find("layer%s*=%s*ip_ban_check")
        local p_cl = ini:find("layer%s*=%s*classifier")
        local p_ag = ini:find("layer%s*=%s*automation_guard")
        if not p_po or not p_bc or not p_cl or not p_ag then
            bad("  SAI  khong tim thay proxy_origin hoac ip_ban_check trong pipeline STEPS_*\n")
        elseif p_po > p_bc or p_po > p_cl or p_po > p_ag then
            bad("  SAI  proxy_origin dung sau mot consumer theo IP.\n")
        else pass = pass + 1 end

        local cr = slurp(SRC .. "core/fingerprint/collect_request.lua") or ""
        if not cr:find("ctx%.ip%s*=%s*ctx%.ip%s+or") then
            bad("  SAI  collect_request ghi de client IP da restore.\n")
        else pass = pass + 1 end

        local adm = slurp(SRC .. "l7/admission.lua") or ""
        if not adm:find("proxy_origin%.run%(ctx%)") then
            bad("  SAI  endpoint content handlers bo qua proxy provenance.\n")
        else pass = pass + 1 end

        local tr = slurp(SRC .. "transport/init.lua") or ""
        if not tr:find("ctx%.proxy_verified%s*==%s*true") then
            bad("  SAI  transport van quy JA3/H2 cua edge cho end-client.\n")
        else pass = pass + 1 end

        local wl = slurp(SRC .. "core/access/whitelist.lua") or ""
        if not wl:find("ctx%.proxy_verified%s*~=%s*true") then
            bad("  SAI  trusted private proxy co the bi nham thanh LAN client.\n")
        else pass = pass + 1 end

        local ips = slurp(SRC .. "core/ip_scope.lua") or ""
        if not ips:find("ctx%.proxy_client_ip_verified%s*==%s*true")
           or not ips:find("return false", 1, true) then
            bad("  SAI  degraded private proxy co the bi nham thanh self traffic.\n")
        else pass = pass + 1 end
    end
end

-- [24] MOI cho doc/ghi `ban:<ip>` phai co cong `ctx.ip_is_aggregate`.
--
-- Dia chi edge cua reverse proxy cong cong khong dinh danh ai, nen `ban:<ip>` o
-- do la ban TAP THE — va vo hieu voi ke tan cong (CF chon edge cho tung ket noi,
-- bot bi ban mot edge chi can ket noi lai). Do 19-09-2026 tren cloud171-96: 72
-- khoa `ban:<ip>` la IP edge Cloudflare, TTL ~2.591.000s tuc vua duoc ghi.
--
-- Bat bien: THEM mot cho ghi `ban:<ip>` ma quen cong nay la mo lai lo hong. Test
-- nay liet ke moi file co chuoi ghi `ban:` theo ip va doi file do phai nhac
-- `ip_is_aggregate`.
do
    local sites = {
        { "detection/ip_tour.lua",               "strike_ban"    },
        { "detection/wp_hardening.lua",          "xmlrpc"        },
        { "l7/expensive_filter_guard.lua",       "ip_bannable"   },
        { "l7/rate/adaptive_limit.lua",          "ip_surge"      },
    }
    for i = 1, #sites do
        local f, what = sites[i][1], sites[i][2]
        local src = slurp(SRC .. f)
        if not src then
            bad("  SAI  thieu %s\n", f)
        elseif not src:find("ip_is_aggregate", 1, true) then
            bad("  SAI  %s ghi `ban:<ip>` (%s) nhung KHONG co cong\n" ..
                "       `ctx.ip_is_aggregate`. Dia chi edge reverse proxy khong dinh\n" ..
                "       danh ai => ban tap the, va bot di vong bang cach ket noi\n" ..
                "       lai qua edge khac. Xem ban_store_write.lua.\n", f, what)
        elseif not src:find("ip_claim_unproven", 1, true) then
            -- 2026-12-22: CF zone without origin proof uses CF-Connecting-IP
            -- as a partition key only. A forged value must not ban a real IP.
            bad("  SAI  %s ghi `ban:<ip>` (%s) nhung KHONG co cong\n" ..
                "       `ctx.ip_claim_unproven` (IP tu header CF chua co proof).\n", f, what)
        else pass = pass + 2 end
    end
    do
        local fagg_u = slurp(SRC .. "detection/fleet/aggregator.lua") or ""
        if not fagg_u:find("ip_claim_unproven", 1, true) then
            bad("  SAI  fleet aggregator ghi subnet state tu IP CF chua co proof.\n")
        else pass = pass + 1 end
    end

    local ipbc = slurp(SRC .. "l7/ban/ip_ban_check.lua") or ""
    if not ipbc:find("ip_is_aggregate", 1, true) then
        bad("  SAI  ip_ban_check van doc ban tap the cua unresolved edge.\n")
    else pass = pass + 1 end

    -- Fleet has both a writer and an early read/enforcement path.  Guarding
    -- only ordinary ban writers is insufficient: fl:dyn itself is a subnet
    -- sentence and check_block returns a hard TCP RST.
    local fagg = slurp(SRC .. "detection/fleet/aggregator.lua") or ""
    local fchk = slurp(SRC .. "detection/fleet/check_block.lua") or ""
    local fa_guard = fagg:find("ctx%.ip_is_aggregate%s*==%s*true")
    local fa_ip    = fagg:find("local%s+ip%s*=%s*ctx%.ip")
    if not fa_guard or not fa_ip or fa_guard > fa_ip then
        bad("  SAI  fleet aggregator ghi subnet state truoc cong aggregate edge.\n")
    else pass = pass + 1 end
    local fc_guard = fchk:find("ctx%.ip_is_aggregate%s*==%s*true")
    local fc_read  = fchk:find("pool%.get%(%)")
    if not fc_guard or not fc_read or fc_guard > fc_read then
        bad("  SAI  fleet check_block doc fl:dyn truoc cong aggregate edge.\n")
    else pass = pass + 1 end

    -- Durable state is actor-scoped. A valid signed actor stays precise behind
    -- an aggregate proxy, so q2 must not depend on the edge/client IP at all.
    local nq = slurp(SRC .. "core/network_quarantine.lua") or ""
    local bw = slurp(SRC .. "enforcement/ban/ban_store_write.lua") or ""
    if not nq:find("actor_presented%s*~=%s*true")
       or not nq:find('ban%s*=%s*\"q2:\"') then
        bad("  SAI  durable quarantine khong doi actor presented -> q2.\n")
    else pass = pass + 1 end
    if bw:find('\"ban:\"%s*%.%.%s*ip')
       or bw:find('\"qban:\"', 1, true) or bw:find('\"gban:\"', 1, true) then
        bad("  SAI  q2 writer van ghi namespace collective cu.\n")
    elseif not bw:find("quarantine%.keys") then
        bad("  SAI  q2 writer khong dung hop dong quarantine keys.\n")
    else pass = pass + 1 end
end

-- [24b] `BOT_TOKENS` trong identity.lua phai la TAP CON cua
-- `OPERATOR_SUBSTRINGS` trong goodbot_registry.lua.
--
-- `identity.lua` co y KHONG `require` gi (module pure, nam DUOI registry), nen
-- danh sach token bot bi nhan doi. Hai ban sao thi lech nhau — day la cach
-- chung lech im lang: them token vao registry ma quen identity thi mot
-- scraform moi lai chung ro voi browser that, dung lo da gay su co 21-10-2026.
do
    local idsrc  = slurp(SRC .. "core/fingerprint/identity.lua")
    local regsrc = slurp(SRC .. "core/goodbot_registry.lua")
    if not idsrc or not regsrc then
        bad("  SAI  thieu identity.lua hoac goodbot_registry.lua\n")
    else
        local idblock  = idsrc:match("local BOT_TOKENS%s*=%s*{(.-)}")
        local regblock = regsrc:match("local OPERATOR_SUBSTRINGS%s*=%s*{(.-)}")
        if not idblock then
            bad("  SAI  khong tim thay `BOT_TOKENS` trong identity.lua\n")
        elseif not regblock then
            bad("  SAI  khong tim thay `OPERATOR_SUBSTRINGS` trong registry\n")
        else
            local regset = {}
            for t in regblock:gmatch('"([^"]+)"') do regset[t] = true end
            local n, missing = 0, nil
            for t in idblock:gmatch('"([^"]+)"') do
                n = n + 1
                if not regset[t] then missing = missing or t end
            end
            if n == 0 then
                bad("  SAI  `BOT_TOKENS` rong — moi scraper se chung ro browser\n")
            elseif missing then
                bad("  SAI  token `%s` co trong identity.BOT_TOKENS nhung KHONG\n" ..
                    "       co trong goodbot_registry.OPERATOR_SUBSTRINGS. Hai\n" ..
                    "       danh sach da lech; dong bo lai hoac bo token do.\n",
                    missing)
            else
                io.write(string.format(
                    "  OK   BOT_TOKENS (%d) la tap con cua OPERATOR_SUBSTRINGS\n", n))
                pass = pass + 1
            end
        end
    end

    -- Nhanh bot phai dat TRUOC moi nhanh browser. Cac nhanh browser `return`
    -- ngay khi khop, nen mot nhanh bot dat SAU chung se khong bao gio chay voi
    -- UA ghep token o duoi — dung hinh dang da gay su co.
    -- Neo vao CHO GOI thuc su
    -- (`local bot_token, crawler_product = bot_token_in_ua(`) va vao
    -- `v = s:match("Edg/` — KHONG neo vao manh pattern nhu `%s+Mobile`: ban
    -- dau tien lam vay va `find(..., true)` da khop chinh chuoi do trong KHOI
    -- CHU THICH o dau tep, cho ra mot canh bao gia.
    local idsrc2 = slurp(SRC .. "core/fingerprint/identity.lua") or ""
    local bot_pos = idsrc2:find(
        "local bot_token, crawler_product = bot_token_in_ua(", 1, true)
    local edg_pos = idsrc2:find('local v = s:match("Edg/', 1, true)
    local mob_pos = idsrc2:find('v = s:match("Version/', 1, true)
    if not bot_pos or not edg_pos then
        bad("  SAI  khong doc duoc vi tri nhanh bot / nhanh Edg trong identity\n")
    elseif bot_pos > edg_pos or (mob_pos and bot_pos > mob_pos) then
        bad("  SAI  nhanh `bot_token_in_ua` dat SAU nhanh browser. Browser\n" ..
            "       `return` ngay khi khop nen UA ghep token o duoi se chung\n" ..
            "       ro voi browser that => ban tap the tren CGNAT.\n")
    else pass = pass + 1 end
end

-- [25] BAT BIEN THU TU CO: khong co `ctx.<co>` nao duoc DOC o mot buoc chay
-- TRUOC buoc GHI no.
--
-- VI SAO CO MUC NAY. Bon ca trong MOT phien 19-09-2026, khong ca nao bi
-- `luajit -b` hay `nginx -t` bat (cu phap dung, ngu nghia sai):
--   `ctx.xf_over`   gan o nhanh fall-through => 100% dong bi chan ghi `false`
--   `h2=`/`tls13=`  transport la buoc cuoi => moi request thoat som ghi `nil`
--   `ctx.ip_shared` `ban_store` doc o buoc 6, `ip_tour` ghi o buoc 10
--                   => Fix B la CODE CHET hai thang, chu thich van mo ta nhu
--                      dang hoat dong
--   `ja3=`          toi de xuat dung no de tach client tren dung tap
--                   `banned_id` — ma `ja3` KHONG THE ton tai o do
--
-- Muc [22][23][24] chan ba ca CU THE. Muc nay chan TINH CHAT, nen no bat duoc
-- ca thu nam chua ai biet. Do la khac biet giua va loi va sua lop loi.
--
-- CACH LAM: trich map bien->file tu cac dong `local X = require "antibot.a.b"`,
-- trich thu tu tu cac bang `STEPS_*`, roi voi moi co trong DANH SACH CANH GAC
-- duoi day, so vi tri buoc ghi va buoc doc.
--
-- DANH SACH la tuong minh, KHONG tu dong quet moi `ctx.*`: mot co co the duoc
-- ghi o log phase hoac boi timer, va mot test tu dong se bao do hang loat roi
-- bi tat di — te hon la khong co test. Them co vao day khi no gac mot QUYET
-- DINH (mien tru, chan, hay bo qua tang).
do
    local ini = slurp(SRC .. "init.lua")
    if not ini then
        bad("  SAI  thieu init.lua\n")
    else
        -- 1) map bien -> duong dan file
        local var2file = {}
        for v, mod in ini:gmatch("local%s+([%w_]+)%s*=%s*require%s*\"antibot%.([%w_.]+)\"") do
            var2file[v] = mod:gsub("%.", "/") .. ".lua"
        end

        -- 2) thu tu pipeline: ADMISSION chay truoc COMMON. Tu 04-10-2026,
        -- proxy_origin + ip_ban_check nam trong ADMISSION de moi fast-path
        -- (verified/resource) deu di qua hai cong nay.
        local order, n = {}, 0
        local function append_steps(tbl)
            local body = ini:match("local " .. tbl .. "%s*=%s*{(.-)\n}")
            if not body then return false end
            for v in body:gmatch("layer%s*=%s*([%w_]+)") do
                n = n + 1
                if not order[v] then order[v] = n end
            end
            return true
        end

        append_steps("STEPS_ADMISSION")

        -- Root pipeline tach access ra khoi bang common de mot whitelist allow
        -- co the `surge.admit()` truoc terminal return.  Thu tu ngu nghia van
        -- la PRE -> access -> POST; contract phai mo hinh dung luong thuc thay
        -- vi ep code quay lai mot bang duy nhat va tai tao lo capacity.
        local has_pre = append_steps("STEPS_COMMON_PRE_ACCESS")
        local has_access = ini:find("access_layer%.run%(ctx%)") ~= nil
        if has_access then
            n = n + 1
            order.access_layer = order.access_layer or n
        end
        local has_post = append_steps("STEPS_COMMON_POST_ACCESS")
        local has_common = has_pre and has_access and has_post

        -- Cac bang sau COMMON: gan vi tri > moi buoc cua COMMON.
        local after = n
        for _, tbl in ipairs({
            "STEPS_FULL_DETECTION", "STEPS_INTERACTION",
            "STEPS_RESOURCE_PRE", "STEPS_RESOURCE_FINAL",
        }) do
            local body = ini:match("local " .. tbl .. "%s*=%s*{(.-)\n}")
            if body then
                for v in body:gmatch("layer%s*=%s*([%w_]+)") do
                    after = after + 1
                    if not order[v] then order[v] = after end
                end
            end
        end

        if not has_common then
            bad("  SAI  khong trich duoc PRE -> access -> POST tu init.lua\n")
        else
            -- 3) canh gac: co -> { noi GHI (bien layer), cac noi DOC }
            -- 3) Canh gac: co -> { w = buoc GHI (bien layer trong STEPS_*),
            --                      r = danh sach { file DOC, buoc ma file do chay } }
            --
            -- NOI DOC PHAI KHAI BANG FILE + BUOC, KHONG bang bien layer.
            -- Ban dau toi khai bang bien layer va test BAO XANH cho mot loi dang
            -- ton tai: `ip_shared` duoc doc trong `l7/ban/ban_store.lua`, nhung
            -- toi khai noi doc la `ip_ban_check` — hai FILE KHAC NHAU cung nam
            -- trong `l7/ban/`. `ip_ban_check.lua` khong chua chuoi `ctx.ip_shared`
            -- nen phep kiem `reads` tra nil va test bo qua. Test luon xanh con te
            -- hon khong co test.
            --
            -- Buoc phai khai TAY vi mot file co the duoc goi giua duong: `ban_store`
            -- khong nam trong STEPS_* nao ca — `l7/init.lua` goi no, tuc no chay
            -- theo `l7_layer`. Chinh cho nay da lam toi ket luan sai "Fix B la code
            -- chet" (xem khoi DINH CHINH trong `l7/ban/ban_store.lua`).
            local L7 = order["l7_layer"] or 99
            local guarded = {
                ip_shared_verified = {
                    w = "ip_tour",
                    r = { { "detection/wp_hardening.lua",          order["detection_layer"]   or 99 } },
                },
                ip_is_aggregate = {
                    w = "proxy_origin",
                    r = { { "detection/ip_tour.lua",               order["ip_tour"]           or 99 },
                          { "detection/wp_hardening.lua",          order["detection_layer"]   or 99 },
                          { "l7/expensive_filter_guard.lua",       order["xfilter_guard"]     or 99 },
                          { "l7/admission.lua",                    order["l7_admission"]      or 99 },
                          { "l7/ban/ip_ban_check.lua",             order["ip_ban_check"]      or 99 },
                          { "l7/principal_churn.lua",              order["principal_churn"]   or 99 },
                          { "l7/rate/adaptive_limit.lua",          L7 },
                          { "intelligence/scoring/compute.lua",    order["intelligence_layer"] or 99 } },
                },
                asn = {
                    w = "asn_layer",
                    r = { { "detection/fleet/trusted.lua", order["fleet"] or 99 } },
                },
            }

            for flag, spec in pairs(guarded) do
                local wpos = order[spec.w]
                if not wpos then
                    bad("  SAI  [25] co `%s`: khong tim thay buoc ghi `%s` trong\n" ..
                        "       bang STEPS_* nao. Sua danh sach canh gac trong test.\n",
                        flag, spec.w)
                else
                    for i = 1, #spec.r do
                        local rfile, rpos = spec.r[i][1], spec.r[i][2]
                        local rsrc = slurp(SRC .. rfile)
                        if not rsrc then
                            bad("  SAI  [25] co `%s`: khong doc duoc file `%s`.\n", flag, rfile)
                        elseif not rsrc:find("ctx%." .. flag) then
                            -- FAIL-CLOSED: khai mot noi doc ma file do khong con
                            -- doc co nay nua => danh sach canh gac da lac hau, va
                            -- neu bo qua im lang thi test tu rong dan theo thoi
                            -- gian cho toi luc khong con gac gi.
                            bad("  SAI  [25] `%s` KHONG con doc `ctx.%s`. Danh sach canh\n" ..
                                "       gac lac hau — go dong do khoi test, hoac khoi phuc\n" ..
                                "       phep doc neu no bi xoa nham.\n", rfile, flag)
                        elseif rpos < wpos then
                            bad("  SAI  [25] `%s` DOC `ctx.%s` o buoc %d nhung `%s` GHI\n" ..
                                "       no o buoc %d => co LUON la gia tri khoi tao.\n" ..
                                "       Sua: doc gia tri tai cho, hoac doi thu tu buoc.\n",
                                rfile, flag, rpos, spec.w, wpos)
                        else
                            pass = pass + 1
                        end
                    end
                end
            end

            -- ĐA GO assertion "logger.lua phai nhac chu `transport` o chu thich".
            --
            -- No la Y KIEN PHONG CACH doi lot bat bien: mot test do vi THIEU CHU
            -- THICH buoc nguoi khac sua VAN BAN moi deploy duoc, va no da chan
            -- dung mot ban deploy hop le (19-09). Test hop dong chi duoc gac thu
            -- KIEM CHUNG DUOC: mot co doc truoc khi ghi la sai khach quan; mot
            -- dong chu thich thieu thi khong.
            --
            -- Kien thuc do van dang gia, nen no duoc ghi vao DUNG CHO: khoi chu
            -- thich o dau `async/logger.lua` va `transport/CLAUDE.md:122`.
        end
    end
end

-- [26] Moi `slurp(` trong CHINH file test nay phai neo vao `SRC`.
--
-- Bat bien hep, nhung dung cho file DUY NHAT da mac loi nay: ngay 19-09-2026 bon
-- muc moi cua toi viet `slurp("antibot-core/detection/...")` thay vi
-- `slurp(SRC .. "detection/...")`. Duong dan tuong doi phu thuoc cwd, ma:
--   `run.sh` dat cwd = thu muc chua no
--   `deploy.sh` goi tu `$REPO_DIR`
--   toi thu bang perl tu goc repo
-- Ba noi, ba ket qua. Tren may dev no "chay dung" nen toi commit, roi cong [3b]
-- chan deploy voi bon dong "SAI thieu file" cho file dang ton tai.
--
-- DA THU va DA GO mot lop tuong tu trong `luacheck.pl`: kiem o muc TOAN CAY thi
-- hoac bao xanh cho dung loi can bat (neu kiem "file ton tai"), hoac sinh 18
-- false positive (neu kiem "co ghep voi bieu thuc neo") — vi file nay giu duong
-- dan trong BANG DU LIEU roi moi ghep `SRC .. $f` luc dung, ma theo vet bien
-- qua bang va vong lap la viec cua parser chu khong phai regex.
-- Gac o day thi pham vi hep, khong bao sai, va van chan dung loi da xay ra.
do
    local self = slurp(SRC .. "waf/scripts/contract_test.lua")
    if not self then
        bad("  SAI  [26] khong tu doc duoc contract_test.lua\n")
    else
        local bad_n = 0
        -- Moi lan goi `slurp(` phai la `slurp(SRC` hoac `slurp(<bien>`; chuoi
        -- van thuan dang `slurp("..."` la loi.
        -- Bo COMMENT truoc khi quet: chu thich o tren CO Y viet vi du dang
        -- `slurp(` kem chuoi, va mot phep kiem khop ca comment se bao do vinh
        -- vien. Da mac dung loi nay o muc [23] hom nay (assertion `set_real_ip`
        -- khop chinh dong chu thich giai thich vi sao khong dung no).
        local code = self:gsub("%-%-[^\n]*", "")
        for lit in code:gmatch('slurp%(%s*"([^"]*)"') do
            bad_n = bad_n + 1
            bad("  SAI  [26] `slurp(\"%s\")` dung duong dan TUONG DOI, khong neo\n" ..
                "       vao SRC. Chay tu cwd khac la vo — `run.sh` va `deploy.sh`\n" ..
                "       dat cwd khac nhau. Sua thanh `slurp(SRC .. \"%s\")`.\n",
                lit, lit)
        end
        if bad_n == 0 then pass = pass + 1 end
    end
end

-- ── 27. P1: `up_rule` phai di TRON duong, va `pack`/`unpack` cung phien ban ──
--
-- VI SAO CAN MOT MUC RIENG du [1]/[1b]/[2] da gac trong so. Ba muc do gac
-- `waf_upload` o TANG TIN HIEU (DEFAULT_WEIGHTS <-> get_signal <-> waf_signal).
-- Chung khong thay duoc doan duong TRUOC do: `up_rule` phai chay qua BON chang
--
--     scan_disposition_headers -> scan_one_boundary -> filename_rule -> scan
--
-- va moi chang co nhieu loi `return` som. Bo sot MOT `return` thi tin hieu mat
-- TRONG IM LANG o dung nhom do — vi du tran `MAX_PARTS`: mot upload 70 phan co
-- `shell.php` o phan thu 3 thoat qua nhanh `n` va bao cao "khong co gi".
--
-- Do dung la khuon loi da cat 4 thang cua `wp_paths.mark()`, va la ho loi da
-- bat 5 lan trong dan nay (xem muc [25]).
io.write("\nhop dong: [27] P1 — up_rule di tron duong\n")
do
    local core = slurp(SRC .. "waf/body_core.lua")
    if not core then
        bad("  SAI  [27] khong doc duoc body_core.lua\n")
    else
        local code = core:gsub("%-%-[^\n]*", "")

        -- 27a. Moi `return` trong `scan_one_boundary` phai co 2 gia tri, gia tri
        -- thu HAI la `up_rule` (hoac `nil` tuong minh).
        --
        -- Ham nay tra `status, up_rule`. Luat tham so trong ten tep (vung
        -- `filename`) ghi vao mot TAP truyen vao, nen mot loi ra som khong danh roi
        -- duoc chung. `up_rule` thi di bang GIA TRI TRA VE, nen mot `return status`
        -- con sot lai la mot loi ra danh roi P1 TRONG IM LANG.
        --
        -- CON SO DA DOI BA LAN: 3 (P1), 5 (V4 them `arg_field`/`arg_content`), 2
        -- (V7 bo hai kenh do va `rule`). Mot hop dong dem SO LUONG phai sua moi lan
        -- ham doi chu ky, va neu ai do sua con so ma khong doc lai thi phep kiem van
        -- xanh trong khi mot loi ra da dat `up_rule` sai o. Nen muc nay kiem CA VI
        -- TRI, khong chi so luong.
        --
        -- `return` nhieu dong: `fn:gmatch("return ([^\n]+)")` chi lay dong dau, nen
        -- mot loi ra ngat dong se bi dem thieu. Gop dong truoc khi dem.
        local fn = code:match("local function scan_one_boundary.-\nend")
        if not fn then
            bad("  SAI  [27a] khong tim thay `scan_one_boundary`\n")
        else
            local joined = fn:gsub(",%s*\n%s*", ", ")
            local bad_n = 0
            for ret in joined:gmatch("return ([^\n]+)") do
                local depth, commas = 0, 0
                local parts = {}
                local cur = ""
                for ch in ret:gmatch(".") do
                    if ch == "(" then depth = depth + 1; cur = cur .. ch
                    elseif ch == ")" then depth = depth - 1; cur = cur .. ch
                    elseif ch == "," and depth == 0 then
                        commas = commas + 1
                        parts[#parts + 1] = cur
                        cur = ""
                    else cur = cur .. ch end
                end
                parts[#parts + 1] = cur
                if commas ~= 1 then
                    bad_n = bad_n + 1
                    bad("  SAI  [27a] `scan_one_boundary` co `return %s`\n" ..
                        "       => %d gia tri, phai la 2 (status, up_rule). Mot loi\n" ..
                        "       ra danh roi `up_rule` lam P1 mat tin hieu IM LANG.\n",
                        ret, commas + 1)
                else
                    -- `nil` TUONG MINH la hop le: mot loi ra som (vi du "khong tim
                    -- thay dau phan cach nao") chac chan chua co `up_rule`. Chi mot
                    -- TEN BIEN KHAC moi la loi.
                    local second = (parts[2] or ""):gsub("^%s+", ""):gsub("%s+$", "")
                    second = second:gsub("%s*end%s*$", "")
                    if second ~= "nil" and not second:find("up_rule", 1, true) then
                        bad_n = bad_n + 1
                        bad("  SAI  [27a] gia tri thu HAI cua `return` la `%s`, phai\n" ..
                            "       la `up_rule` hoac `nil` tuong minh.\n" ..
                            "       `filename_rule` doc theo VI TRI.\n", second)
                    end
                end
            end
            if bad_n == 0 then pass = pass + 1 end
        end

        -- 27a-bis. KHONG duoc `return` ngay khi `check_args` khop.
        --
        -- VI SAO [27a] MOT MINH KHONG DU, va day la diem yeu cua chinh no:
        -- [27a] doi moi `return` MANG THEO `up_rule`. No bao XANH tren ca ban co
        -- duong ne lan ban da sua, vi ban co duong ne cung mang `up_rule` —
        -- chi la mang mot gia tri CHUA DAY DU (part phia sau chua duoc soi).
        --
        -- Duong ne that:
        --     part 1  filename="../../photo.jpg"  -> khop arg_traversal
        --     part 2  filename="shell.php"        -> khong bao gio duoc soi
        -- Ke tan cong dat mot ten file VO HAI co `../` len dau la P1 mu voi moi
        -- part sau. Hai kenh doc lap o cap DU LIEU nhung viec DUYET van chung.
        --
        -- Gac bang cach doi: trong `scan_one_boundary`, thu sau `if rule` KHONG
        -- duoc la `return`. Phai ghi vao TAP roi duyet tiep.
        do
            local fn2 = code:match("local function scan_one_boundary.-\nend")
            if fn2 then
                -- tim `if rule` di kem
                -- `return` ngay sau trong cung dong hoac dong ke
                local ne = fn2:match("if%s+rule%s+then%s+return")
                if ne then
                    bad("  SAI  [27a-bis] `scan_one_boundary` co `if rule then return`\n" ..
                        "       => part phia sau KHONG duoc soi khi part truoc khop\n" ..
                        "       `check_args`. Duong ne: `../../a.jpg` roi `shell.php`.\n" ..
                        "       Phai ghi vao TAP `fn_set` roi duyet tiep het cac part.\n")
                else
                    pass = pass + 1
                end
            end
        end

        -- 27a-ter. Cung bat bien do o cap TRONG MOT PART.
        do
            local fn3 = code:match("local function scan_disposition_headers.-\nend")
            if fn3 then
                local ne = fn3:match("if%s+rule%s+then%s+return")
                if ne then
                    bad("  SAI  [27a-ter] `scan_disposition_headers` co " ..
                        "`if rule then return`\n" ..
                        "       => cac `filename` sau trong CUNG part khong duoc soi.\n")
                else
                    pass = pass + 1
                end
            end
        end

        -- 27d. `up_rule` phai gop bang `worse_up`, khong phai "giu cai dau".
        --
        -- `if part_up and not up_rule then up_rule = part_up end` la giu luat DAU
        -- TIEN theo thu tu part — ma thu tu part la thu KE GUI dieu khien. Dat
        -- `web.config` (nhan yeu nhat) o part 1 la lam so lieu mat `php_ext` o
        -- part 2. Khong doi diem o trong so 0, nhung lam ban chinh con so dung de
        -- quyet dinh trong so.
        if code:find("and%s+not%s+up_rule%s+then%s+up_rule%s*=") then
            bad("  SAI  [27d] `up_rule` dang giu luat DAU TIEN.\n" ..
                "       Phai dung `upload.worse_up()` de giu luat NGHIEM TRONG\n" ..
                "       NHAT — thu tu part do ke gui dieu khien.\n")
        elseif not code:find("upload%.worse_up") then
            bad("  SAI  [27d] khong thay `upload.worse_up()` trong body_core.\n")
        else
            pass = pass + 1
        end

        -- 27b. `scan()` phai dat `up_rule` vao bang tra ve.
        local scanfn = code:match("function _M%.scan%b()(.-)\nend")
        if not scanfn then
            bad("  SAI  [27b] khong tim thay `_M.scan`\n")
        elseif not scanfn:find("up_rule%s*=%s*up_rule") then
            bad("  SAI  [27b] `_M.scan` khong dat `up_rule` vao bang tra ve\n" ..
                "       => luat chay nhung ket qua khong ra khoi ham.\n")
        else
            pass = pass + 1
        end

        -- 27c. `pack` va `unpack` phai cung phien ban VA cung so truong.
        -- Day la cho hong AM THAM nhat cua P1: `unpack` gac bang `#f ~= <n>`,
        -- nen lech mot truong thi than DA SPILL tra `bad_payload` — tuc dung
        -- nhom upload lon, nhom dang quan tam nhat, im lang bien mat.
        local pv = code:match('table%.concat%(%s*{%s*"(V%d+)"')
        local uv, un = code:match('f%[1%] ~= "(V%d+)" or #f ~= (%d+)')
        if not pv or not uv then
            bad("  SAI  [27c] khong doc duoc phien ban pack/unpack\n")
        elseif pv ~= uv then
            bad("  SAI  [27c] `pack` ghi %s nhung `unpack` cho %s\n" ..
                "       => moi than spill tra `bad_payload`, IM LANG.\n", pv, uv)
        else
            -- dem so `enc(` trong pack, so sanh voi #f cua unpack
            local packfn = code:match("function _M%.pack%b()(.-)\nend")
            local nenc = 0
            for _ in packfn:gmatch("enc%(") do nenc = nenc + 1 end
            -- +1 cho chinh chuoi phien ban
            if nenc + 1 ~= tonumber(un) then
                bad("  SAI  [27c] `pack` ghi %d truong (ke ca %s) nhung `unpack` " ..
                    "cho #f == %s\n       => lech mot truong la `bad_payload` " ..
                    "tren moi than spill.\n", nenc + 1, pv, un)
            else
                pass = pass + 1
            end
        end
    end
end

-- ── 28. P1: `.svg` KHONG o bang duoi chay duoc — va vi sao `.inc` THI CO ────
--
-- `.svg`: quyet dinh 19-09, xu ly RIENG. Khong phai vi vo hai — nguoc lai — ma
-- vi no la loai nguy hiem KHAC: chay o trinh duyet nan nhan (XSS), khong chay o
-- server (RCE). Va khac o cho dat gia nhat: khach hang upload logo/icon SVG
-- THAT, hang ngay. Mot luat chan `.svg` luc upload se chan dung viec do, de doi
-- lay viec KHONG bao ve duoc cac file SVG da nam tren dia tu truoc — tra gia FP
-- cao nhat cho vung phu nho nhat.
--
-- ── `.inc`: BAN DAU CUA MUC NAY DA SAI, va sai theo kieu te nhat ────
--
-- Ban dau [28] gac ca `inc` cung voi `svg`/`html`, dua tren cau toi tu viet
-- trong `upload.lua`: ".inc khong duoc anh xa sang PHP handler theo mac dinh".
-- Do luong tren fleet 19-09 BAC BO:
--
--     httpd-hostname.conf:4      AddHandler ...php74...  .inc .php .phtml
--     httpd-php-handlers.conf:5  AddHandler ...lsphp     .inc .php .php5 .phtml
--     httpd-php-handlers.conf:12 AddHandler ...lsphp     .inc .php .php5 .phtml
--
-- `.inc` dung NGAY CANH `.php` trong ca ba dong. Tren dan may nay no la ma chay
-- duoc, va bo no ra la mot lo THAT: webshell ten `x.inc` chay binh thuong.
--
-- Bai hoc phuong phap, ghi o day chu khong o CLAUDE.md vi day la cho nguoi ta
-- doc khi sua bang: toi da lay mot phong doan chua do va CAI NO VAO MOT TEST
-- nhu mot bat bien. Test khong lam phong doan thanh su that — no chi khoa cung
-- phong doan lai, va lam nguoi sua DUNG ve sau bi bao do. Mot bat bien chi duoc
-- dat vao test khi no den tu phep do hoac tu quyet dinh tuong minh.
--
-- Nen muc nay gio gac HAI chieu:
--   `svg`/`html`/`htm`  KHONG duoc co trong PHP_EXT  (quyet dinh FP)
--   `php`/`inc`         PHAI co trong PHP_EXT        (do tren fleet)
io.write("\nhop dong: [28] P1 — bang duoi: svg khong, inc CO\n")
do
    local up = slurp(SRC .. "waf/upload.lua")
    if not up then
        bad("  SAI  [28] khong doc duoc upload.lua\n")
    else
        local code = up:gsub("%-%-[^\n]*", "")
        local tbl = code:match("local PHP_EXT = {(.-)}")
        if not tbl then
            bad("  SAI  [28] khong tim thay bang `PHP_EXT`\n" ..
                "       (bang cu ten `EXEC_EXT` — doi ten thi sua muc nay)\n")
        else
            local bad_n = 0
            local function has(ext)
                return tbl:find("%f[%w]" .. ext .. "%s*=%s*true") ~= nil
            end

            -- 28a. KHONG duoc co — quyet dinh ve FP.
            for _, ext in ipairs({ "svg", "html", "htm" }) do
                if has(ext) then
                    bad_n = bad_n + 1
                    bad("  SAI  [28a] `%s` nam trong PHP_EXT.\n" ..
                        "       `.svg` xu ly rieng (XSS o trinh duyet, khong phai RCE\n" ..
                        "       o server) — xem waf/CLAUDE.md. `.html` khong duoc anh\n" ..
                        "       xa sang PHP handler tren fleet nay. Them vao day la\n" ..
                        "       bat oan file that cua khach.\n", ext)
                end
            end

            -- 28b. PHAI co — do duoc tren fleet 19-09.
            for _, ext in ipairs({ "php", "inc", "php5", "phtml" }) do
                if not has(ext) then
                    bad_n = bad_n + 1
                    bad("  SAI  [28b] `%s` KHONG nam trong PHP_EXT.\n" ..
                        "       Do tren fleet 19-09: `AddHandler` o\n" ..
                        "       httpd-php-handlers.conf va httpd-hostname.conf liet ke\n" ..
                        "       `.inc .php .php5 .phtml` — ca bon deu la ma chay duoc.\n" ..
                        "       Bo mot cai ra la mot lo THAT, khong phai mot dong log.\n", ext)
                end
            end

            -- 28c. Cac duoi CHUA thay tren fleet phai o tang legacy, khong o
            -- PHP_EXT: tron chung vao lam ban chinh con so dung de quyet dinh
            -- trong so.
            for _, ext in ipairs({ "phar", "phps", "php7", "pht" }) do
                if has(ext) then
                    bad_n = bad_n + 1
                    bad("  SAI  [28c] `%s` nam trong PHP_EXT nhung CHUA thay trong\n" ..
                        "       `AddHandler` nao tren fleet. No thuoc `PHP_LEGACY` de\n" ..
                        "       dem RIENG — gop vao PHP_EXT lam con so `upload_php_ext`\n" ..
                        "       khong tra loi duoc \"bao nhieu la duoi that su chay duoc\".\n", ext)
                end
            end

            if bad_n == 0 then pass = pass + 1 end
        end
    end
end


-- ── Tin hieu DA GAC khong duoc song lai trong im lang ────────────────
--
-- `swarm_attack` bi gac 10-10-2026: do tren BA may khac kien truc, 13 gio,
-- 5.596 luot chan vao khach that va **0** luot vao bot (khong UA bot/scanner
-- nao dat `swn >= 10`). Ba nguong da thu va loai: tuyet doi, ti le `swn/swall`
-- (cong 0,15 giu lai 0/8.346), va `n_id/swn` (khac nhau theo kien truc site).
--
-- Hai cho PHAI cung gac, va day la ly do co bo kiem nay: trong so 0 o
-- `compute.lua` KHONG chan duoc `ban_store_write.lua`, vi file do doc
-- `ctx.swarm_attack` TRUC TIEP, bo qua bang trong so. De nguyen mot cho thi
-- tin hieu da gac van ghi `ban:<ip>` 24h — dung duong da gay FP khoa khach
-- 8,5 gio ngay 06-10.
io.write("\nhop dong: tin hieu da GAC phai gac o MOI noi doc no\n")

-- 12-10: truc THU TU (identity-per-UA) cung loai → `swarm_attack` GO HAN khoi
-- `DEFAULT_WEIGHTS` va khoi `get_signal()`. Bo kiem doi tu "trong so = 0" sang
-- "KHONG CO MAT": mot dong `= 0` nam lai trong bang la mot tin hieu dang cho
-- ai do doi thanh so khac, con vang mat thi phai them lai CO Y.
local sw_w = compute:match("\n%s*swarm_attack%s*=")
if sw_w then
    bad("  SAI  `swarm_attack` van con trong `DEFAULT_WEIGHTS`.\n" ..
        "       BON truc da loai (tuyet doi, `swr`, `n_id/swn`, identity/UA) va\n" ..
        "       ca bon chet vi CUNG mot nguyen nhan: moi dai luong dung tu\n" ..
        "       (UA x IP x host) tang theo LUONG KHACH truoc khi tang theo tinh\n" ..
        "       bat thuong. Them lai can mot truc phan biet duoc bot trong du\n" ..
        "       lieu THAT, do TRUOC khi viet ma.\n")
else
    pass = pass + 1; io.write("  OK   `swarm_attack` khong con trong DEFAULT_WEIGHTS\n")
end

-- `get_signal()` cung khong duoc con nhanh doc no: gi chi mot trong hai cho thi
-- nguoi doc ma khong noi duoc tin hieu con song hay khong.
if compute:match('name%s*==%s*"swarm_attack"') then
    bad("  SAI  `get_signal()` van co nhanh doc `swarm_attack` du bang trong so\n" ..
        "       khong con no — mot nhanh khong ai goi, de nguoi sau tin la con dung.\n")
else
    pass = pass + 1; io.write("  OK   `get_signal()` khong con nhanh `swarm_attack`\n")
end

-- TELEMETRY PHAI CON: nguoi dung chot 11-10 "giu telemetry, go tinh toan". Neu
-- ai go luon cot log thi mat kha nang chan doan FP (`swn` cao + `swall` cao =
-- site dong khach, KHONG phai dan bot) va mat luon kha nang do lai sau nay.
-- Kiem CHUOI DINH DANG, khong kiem chuoi `swn=` tran: `swn=` xuat hien trong CA
-- chu thich quanh do, nen mot bo kiem `match("swn=")` van XANH du dong
-- `string.format` da bi xoa. Da thu bang dot bien: doi `swn=%d` thanh `swnX=%d`
-- KHONG bi bat. Phai neo vao chinh dong sinh ra cot.
-- P1.0: logger WAF phai xuat candidate CAUSAL cua truc gia dinh. Chi co
-- `would=block` tren moi hit la khong du: bao cao se gan nham phan quyet request
-- cho tat ca `rule=` va dem mot request nhieu lan.
local wlg = slurp(SRC .. "async/waf_logger.lua") or ""
if wlg:match("dec%.would_reason") and wlg:match("dec%.would_rule_mode") and
   wlg:match("would=%%s%s+wreason=%%s%s+wrmode=%%s") then
    pass = pass + 1
    io.write("  OK   waf_logger xuat wreason/wrmode causal\n")
else
    bad("  SAI  waf_logger thieu `wreason`/`wrmode` causal.\n" ..
        "       Khong duoc suy would-block tu `rule=` cua tung dong hit.\n")
end

local lg = slurp(SRC .. "async/logger.lua") or ""
if lg:match('"%s*swn=%%d%s+swall=%%d%s+swr=%%%.3f"') then
    pass = pass + 1; io.write("  OK   chuoi dinh dang `swn=%d swall=%d swr=%.3f` van con\n")
else
    bad("  SAI  chuoi dinh dang cot `swn`/`swall`/`swr` da mat khoi logger.\n" ..
        "       Go TINH TOAN thi duoc, go TELEMETRY thi khong: do la thu duy\n" ..
        "       nhat con lai cua module, va la thu cho phep do lai sau nay.\n")
end

local bsw = slurp(SRC .. "enforcement/ban/ban_store_write.lua")
if bsw:match("swarm_active%s*=.-ctx%.swarm_attack") then
    bad("  SAI  `ban_store_write.lua` van doc `ctx.swarm_attack` lam bang chung\n" ..
        "       ban. Trong so 0 KHONG chan duoc duong nay — no doc truc tiep.\n")
else
    pass = pass + 1; io.write("  OK   `ban_store_write.lua` khong con dung `swarm_attack` lam bang chung ban\n")
end
-- ── CONG THOI GIAN cua `fim_test` trong `run.sh` ────────────────────
--
-- `fim_test` chiem 27,3s / 32,4s (84%) nen `run.sh` chi chay no khi commit cham
-- `fim.sh`. Mot cong BO QUA SAI thi im lang va tin sai — nen hai bat bien duoi
-- phai duoc ghim, va ca hai deu da that su hong mot lan:
--
--   1. PATHSPEC `:/`. `git -C "$HERE"` dat cwd o `waf/scripts/`, va pathspec cua
--      git tinh TUONG DOI VOI CWD. Thieu `:/` thi `antibot-core/waf/scripts/
--      fim.sh` thanh `waf/scripts/antibot-core/...`, khong khop gi, `changed`
--      RONG -> cong BO QUA du commit CO sua `fim.sh`. Phep thu 10-10 bat duoc
--      dung ca nay tren `e412daf` (commit sua fim.sh) truoc khi kip commit.
--   2. FAIL-CLOSED. Khong co git / khong phai repo / khong co ref -> phai
--      `return 0` (CHAY). Doi thanh `return 1` la cong tat tren may khong co
--      git, trong im lang.
io.write("\nhop dong: cong thoi gian cua `fim_test` phai fail-closed\n")

local runsh = slurp(SRC .. "waf/scripts/run.sh")

-- Bash doc file tu tren xuong: ham goi truoc dong dinh nghia KHONG duoc hoist.
-- Ban cu goi `postdeploy_touched` truoc dinh nghia; shell bao command-not-found
-- trong command substitution, nhanh `else` bo qua suite, nhung `run.sh` van 0.
-- Ghim thu tu cho ca hai cong de loi nay khong quay lai khi sap xep file.
for _, name in ipairs({ "postdeploy_touched", "fim_touched" }) do
    local def  = runsh:find("\n" .. name .. "() {", 1, true)
    local call = runsh:find("reason=$(" .. name .. "); then", 1, true)
    if not def or not call or def >= call then
        bad(string.format(
            "  SAI  `%s` phai duoc dinh nghia TRUOC khi goi trong run.sh.\n" ..
            "       Bash khong hoist ham; sai thu tu co the bo qua suite ma van rc=0.\n",
            name))
    else
        pass = pass + 1
        io.write(string.format("  OK   `%s` duoc dinh nghia truoc khi goi\n", name))
    end
end

local gate  = runsh:match("\ntouched%(%)%s*{(.-)\n}")
if not gate then
    bad("  SAI  khong tim thay ham `touched` trong `run.sh`\n")
else
    -- 1. `touched` phai TU them `:/` vao moi pathspec. Kiem o HAM chu khong o
    --    tung cho goi: mot cho goi quen tien to la lo hong y nhu cu, va de o
    --    ham thi chi co MOT khuon phai dung.
    if not gate:match('specs%+=%("?:/%$p"?%)') then
        bad("  SAI  `touched` khong tu them tien to `:/` vao pathspec.\n" ..
            "       `git -C \"$HERE\"` dat cwd o waf/scripts/ nen pathspec tinh\n" ..
            "       tuong doi voi CWD -> khong khop -> cong BO QUA du co sua.\n" ..
            "       Da hong that 10-10 tren `e412daf`.\n")
    else
        pass = pass + 1
        io.write("  OK   `touched` tu neo pathspec vao goc repo (`:/`)\n")
    end

    -- 2. ba nhanh "khong xac dinh duoc" phai tra 0 (CHAY), khong phai 1
    local closed = true
    for _, pat in ipairs({ "khong co git", "khong phai git repo", "git diff that bai" }) do
        local line = gate:match("[^\n]*" .. pat .. "[^\n]*")
        if not line or not line:match("return 0") then closed = false end
    end
    if not closed then
        bad("  SAI  nhanh \"khong xac dinh duoc\" cua `touched` khong `return 0`.\n" ..
            "       Khong biet co sua gi thi phai CHAY, khong duoc bo qua.\n")
    else
        pass = pass + 1
        io.write("  OK   `touched` fail-closed: khong xac dinh duoc thi CHAY\n")
    end

    -- 3. MOI cong phai di qua `touched`, khong tu goi `git` rieng. Mot cong viet
    --    tay lai la mot cho co the quen `:/` hay quen fail-closed.
    --
    -- Kiem THAN ham, BO dong khai bao: ten ham `postdeploy_touched() {` tu no da
    -- chua chuoi "touched", nen `body:match("touched")` tren ca khoi LUON dung
    -- va phep kiem thanh vo dung. Dot bien 10-10 (doi mot cong sang tu goi
    -- `git diff`) KHONG bi bat vi dung loi nay — bat buoc phai cat dong dau.
    local own = 0
    for name, body in runsh:gmatch("\n(%w+_touched)%(%)%s*{\n(.-)\n}") do
        if name ~= "touched" then
            -- Than hop le: goi `touched "<nhan>"`. Than SAI: tu chay `git`.
            if body:match("git%s") or not body:match("touched%s+\"") then
                own = own + 1
            end
        end
    end
    if own > 0 then
        bad(string.format(
            "  SAI  %d ham `*_touched` khong goi `touched` dung chung.\n" ..
            "       Moi cong viet tay la mot cho co the quen `:/`/fail-closed.\n", own))
    else
        pass = pass + 1
        io.write("  OK   moi cong `*_touched` deu dung chung ham `touched`\n")
    end
end

-- ── `fim_config_active`: MOT tien to khoa, khong phai hai ─────────────────
--
-- Tien to cu `waf:fimchg:` go 12-10-2026 sau khi do `--scan` = 0 tren CA 6 MAY.
-- Phep kiem nay o day vi ca HAI bo test hanh vi (`fim_test` muc 30,
-- `policy_test`) KHONG bat duoc dot bien `nk = ns * 2`: mock cua chung dem
-- `ngx.null` cho moi chi so vuot `#chain`, nen xin THEM khoa la vo hinh.
--
-- Hau qua cua dot bien do la im lang nhung that: moi request di qua tang nay se
-- `MGET` GAP DOI so khoa can thiet tren HOT PATH — dung cai chi phi ma ban go
-- nay ton tai de loai bo. Mot phep kiem CAU TRUC la cho duy nhat bat duoc.
do
    local src = slurp(SRC .. "waf/init.lua") or ""
    local nk = src:match("\n%s*nk%s*=%s*ns%s*%*%s*2\n")
    if nk then
        bad("  SAI  `waf/init.lua` dat `nk = ns * 2` — xin GAP DOI so khoa `MGET`\n" ..
            "       tren hot path, nhung chi con MOT tien to (`waf:fimcfg:`).\n" ..
            "       Khong bo test hanh vi nao bat duoc dieu nay: mock cua chung\n" ..
            "       tra `ngx.null` cho chi so vuot `#chain`.\n")
    else
        pass = pass + 1
        io.write("  OK   `fim_config_active` xin DUNG `ns` khoa, mot tien to\n")
    end
    -- Va tien to cu khong duoc quay lai duoi dang chuoi ghep khoa.
    if src:match('"waf:fimchg:"') then
        bad("  SAI  `waf/init.lua` lai ghep khoa `waf:fimchg:` — tien to do da go\n" ..
            "       12-10 sau khi do 0 khoa tren ca 6 may.\n")
    else
        pass = pass + 1
        io.write("  OK   khong con ghep khoa tien to cu `waf:fimchg:`\n")
    end
end

-- ── `pipeline_contract` phai co spy cho MOI `require` cua root ───────────
--
-- `tests/pipeline_contract.lua` `loadfile` truc tiep `antibot-core/init.lua` va
-- KHONG dat `package.path`, nen moi `require "antibot.*"` trong root phai co mot
-- entry `package.loaded[...]`. Thieu MOT cai thi ca bo kiem NO ngay o `require`
-- (`antibot.so not found`) chu khong fail mot assertion — `run.sh` tra rc=1
-- nhung KHONG in dong ket qua nao, nen doc output se thay "thieu mot bo kiem"
-- thay vi "mot bo kiem hong".
--
-- Do la dung ca 14-10: `init.lua` them `require
-- "antibot.core.access.verified_human"` va danh sach spy khong di theo. Phep
-- kiem nay bat lop loi do, khong phai mot ca cu the.
do
    local root_src = slurp(SRC .. "init.lua") or ""
    local spy_src  = slurp(SRC .. "tests/pipeline_contract.lua") or ""
    if root_src == "" or spy_src == "" then
        bad("  SAI  khong doc duoc `init.lua` hoac `tests/pipeline_contract.lua`\n")
    else
        local missing = {}
        -- Chi xet `require` o CAP MODULE (dau dong, gan vao local): nhung
        -- `require` nam trong than ham chay lazy va co the khong bao gio cham
        -- trong bo kiem.
        for mod in root_src:gmatch('\n%s*local%s+[%w_]+%s*=%s*require%s*"(antibot%.[%w_%.]+)"') do
            if not spy_src:find('package.loaded["' .. mod .. '"]', 1, true) then
                missing[#missing + 1] = mod
            end
        end
        if #missing > 0 then
            bad(string.format(
                "  SAI  `pipeline_contract.lua` thieu spy cho %d module ma\n" ..
                "       `init.lua` require o cap module:\n", #missing)
                .. "         " .. table.concat(missing, "\n         ") .. "\n" ..
                "       Thieu spy = bo kiem NO o `require`, KHONG fail assertion:\n" ..
                "       `run.sh` rc=1 ma khong in dong ket qua nao.\n")
        else
            pass = pass + 1
            io.write("  OK   `pipeline_contract` co spy cho moi `require` cua root\n")
        end
    end
end

io.write(string.format("\n%d qua, %d hong\n", pass, fail))
os.exit(fail == 0 and 0 or 1)
