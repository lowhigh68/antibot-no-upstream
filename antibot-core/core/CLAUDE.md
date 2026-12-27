# core/

## Current boundaries (2026-12-18)

Admission restores proxy provenance before counters and IP ban checks.
`site_scope.host` uses canonical server_name, not an arbitrary Host alias.
`ip_scope.is_private` is the narrow LAN-trust gate; CGNAT 100.64/10 and
IPv4 link-local 169.254/16 are deliberately excluded. Header-claimed client IPs
use `is_non_public` instead, so those ranges are rejected without granting trust.
IPv6 loopback/ULA/link-local handling exists; see ip_scope and ip_cidr.
Header values are read for provenance, classification and trust; this is not
an exclusively header-name pipeline. Redis writers extend beyond goodbot_seed.
`request_handoff` preserves static-miss admission state across named redirects
that clear ngx.ctx. Worker-local request-pointer + start-time keys are consumed
once in log phase, bounded to 8192 live entries, with no Redis/client key. Entries survive until log phase; only when the table is full are entries older than 3600s reclaimed (leak guard, longer than any upstream timeout). Saturation then returns 503 before backend, recorded in the decision ledger as `capacity/handoff_capacity`, with ordinary log-phase release.


- 2026-12-13: RWB keeps its global `shadow` default. Its sole `canaries` row
  selects local node + selected Nginx site + DA docroot suffix + resource ID.
  It is safe to distribute the same config through Git to all nodes: only
  cloud168-117 / dichthuatsaigon.net / ac656eb65c49acc3 promotes to enforce.
  Row mode `shadow` withdraws it; no secret, service or Nginx directive needed.
  See l7/CLAUDE.md for the 24-hour canary review and rollback criteria.

Foundational primitives. Loaded by every other module. No business logic — pure utilities.

## Purpose
Config, Redis pool, ctx lifecycle, request classification, fingerprint primitives, good-bot registry seed.

## Files

| File | Role |
|---|---|
| `config.lua` | Thresholds (rate, burst, slow, trust), TTL, PoW difficulty, weights |
| `redis_pool.lua` | `safe_get/safe_set/safe_incr/safe_scard/pipeline/get/put` — only Redis interface allowed |
| `req_classifier.lua` | Sets `ctx.req_class` ∈ `{resource, navigation, interaction, api_callback, auth_endpoint, feed_or_meta, inapp_browser, unknown}`, plus `score_multiplier`, `rate_weight`, `skip_layers` |
| `ctx/init.lua` | `init(ctx)` — populate `ctx.ip`, `ctx.ua`, `ctx.req` from nginx vars; reset all flags. `finalize(ctx)` — fallback identity if missing |
| `fingerprint/identity.lua` | `build_from(ip, ua)` → md5 — coarse identity (used by rate counter when no full fp yet) |
| `fingerprint/asn.lua` | mmdb lookup → `ctx.asn = {asn_number, asn_org}` |
| `fingerprint/device_classifier.lua` | UA → `ctx.device_type`, `ctx.device_is_mobile`, `device_sec_fetch_expected`, `device_ch_ua_mobile_expected` |
| `fingerprint/collect_request.lua` | Aggregates fp_full from all fp parts |
| `fingerprint/init.lua` | Orchestrate fp collection |
| `goodbot_registry.lua` | Pure source for operator claims, verification-name parsing, static ASN/PTR metadata and rate-family matching; no Redis/I/O |
| `goodbot_seed.lua` | Worker 0 seeds JSON DNS suffixes and ptr-only flags into Redis (deferred via `ngx.timer.at` because cosocket is disabled in init-worker context) |
| `data/goodbot.json` | DNS suffix + ptr-only registry; static ASN evidence lives in `goodbot_registry.lua` |

## ctx fields written (mostly init+populate)
`ip`, `port`, `ua`, `req.{uri,method,host,scheme,accept,referer,proto,…}`, `device_*`, `asn`, `req_class`, `score_multiplier`, `rate_weight`, `skip_layers`. **All flags reset to defaults**.

## ctx fields read
None at init phase — first module to run.

## Flow
`access_by_lua` first call → `ctx_layer.init(ctx)` from `STEPS_COMMON[0]` → all later modules consume `ctx.ip/ua/req/device_type/req_class`.

## Related
- Consumed by: every layer
- Reads: `nginx.var.*` only
- Writes Redis: `goodbot_seed.lua` only (one-time, worker 0)

## Important rules
- Never instantiate `resty.redis` directly — always `redis_pool.safe_*`
- New `lua_shared_dict` → declare in `nginx/nginx.conf:49-53` only
- Adding a class in `req_classifier.lua` ripples into score_multiplier + rate_weight + skip_layers — must reconcile with `intelligence/scoring/compute.lua`
- Adding a verified good bot → extend `goodbot.json` and, only when static infrastructure proof exists, `core/goodbot_registry.lua`; the behavioral matrix must parse every JSON name

## Update log
- 2026-12-27 — **`config.lua` đọc override riêng từng máy `/etc/antibot/config.local.lua` (ngoài git, ngoài rsync).** Sự cố gốc: sửa tay `config.lua` trên cloud168-117 (`ja3_cipher="on"`) làm `git pull` từ chối ở mọi lần deploy sau. File override chỉ là dữ liệu (`return { tls = { ja3_cipher = "probe" } }`, chạy trong môi trường rỗng), chỉ ghi đè khóa đã có và cùng kiểu; khóa lạ ở cấp đầu, sai kiểu, lỗi cú pháp vào `_M.local_override_errors` + `ngx.ERR`. `nginx/deploy.sh`: bước [1] tự bỏ thay đổi cục bộ khi mọi dòng thêm/bỏ đã có trong thay đổi của upstream (có sao lưu ở `/root/antibot-local-backup/`), còn thay đổi riêng thì DỪNG và chỉ cách chuyển sang override; bước [3d] nạp thử override, lỗi là hủy trước rsync; bước [4b] chuẩn hóa quyền `640 root:nginx` và kiểm worker đọc được (không đọc được thì `io.open` trả nil và âm thầm về mặc định). Test `tests/config_local_contract.lua` (15 ca; bỏ `setfenv` thì đỏ). Bước [1] thử trên repo giả 5 ca: trùng upstream (kể cả hunk sát nhau mà `git merge-file` báo xung đột) / riêng / máy đặt giá trị khác upstream / sạch / trùng + thêm dòng riêng.
- 2026-12-27 — **`deploy.sh` bỏ qua khi không có gì mới.** Ngay sau `git pull`: nếu không có tham số nào và `sha=HEAD local=<sha256 config.local.lua|none>` trùng `/etc/antibot/.last_ok_deploy` thì in `DA MOI NHAT` và `exit 0`. Dấu chỉ ghi ở CUỐI script khi có reload, và bị xóa ngay khi một lần chạy thật bắt đầu, nên lần hỏng (nginx -t, rollback, bước sau reload) và `--no-reload` không để lại dấu. Không dùng `VERSION` vì nó ghi ở [4], trước nginx -t. `--force` chạy hết (sửa tay nginx.conf, cần [8b]/[9]). Thử 12 ca trên repo giả trong WSL.
- 2026-12-22 — **Cloudflare KHÔNG proof: `CF-Connecting-IP` thành KHOÁ TÁCH khách, không cấp quyền (`ctx.ip_claim_unproven`).** Quyết định của người vận hành: khách không tự cấu hình được Transform Rule trên CF, còn edge aggregate làm mọi khách chung một trạng thái. Sự cố gốc là maitel.vn 22-12 (bot thật bị gán `fake_good_bot`, `ip_risk:<edge>` hạ ngưỡng xuống 40, khách bị 403 lặp lại).
  - **Bất biến cũ ở mục 2026-09-19 ("KHÔNG đọc GIÁ TRỊ header") được nới có điều kiện.** Peer phải thuộc dải CF, proof thiếu hoặc registry chưa `active`, và giá trị header phải là IP public không thuộc dải CF (Worker vẫn aggregate). Khi đó `ctx.ip` = IP khách, `ip_is_aggregate=false`, `ip_claim_unproven=true`, `pxsrc=unproven_<header>`, còn `pxerr=proof_*` giữ nguyên nên postdeploy mục 26 vẫn liệt kê được domain. Proof có mặt nhưng sai (chữ ký/zone/format) thì vẫn aggregate.
  - **Không cấp đặc quyền:** không `self_request` (`proxy_client_ip_verified` vẫn false) và không `wl:<ip>`.
  - **Không ghi phạt lâu dài theo IP:** `ban:<ip>` (ip_tour, wp_hardening, expensive_filter, adaptive_limit), fleet subnet, `ip_risk` (không tăng cũng không giảm). Đọc vẫn cho phép, vì giá trị giả chỉ hại chính người giả.
  - **Rate/session/score/identity và xác minh bot DNS/ASN chạy theo IP khách như direct.**
  - **Rủi ro còn lại:** nếu CF để lọt giá trị header do client đặt, kẻ giả có thể né rate theo IP và mạo danh IP Google để qua xác minh bot.
  - **Tắt:** `cfg.proxy_origin.cloudflare.unproven_client = false`.
  - Test: `tests/proxy_origin_contract.lua` (8 ca đỏ trên code cũ), `intelligence_contract` (ip_risk), `contract_test` [24] (`ip_claim_unproven` ở mọi nơi ghi `ban:<ip>` và ở fleet; đột biến đã thử).
  - **Apache cũng nhận IP khách.** `nginx/da_to_openresty.sh` khai `set $antibot_client_ip $remote_addr` ở mỗi server và gửi `X-Client-IP $antibot_client_ip` (3 chỗ: `location /` HTTP/HTTPS + `@static_backend`). `proxy_origin.run` ghi đè biến khi `behind_proxy`, không aggregate và `ctx.ip ~= ctx.ip_tcp` (proven lẫn unproven). Ghi trong `pcall` vì vhost sinh trước bản này không có biến; chúng vẫn gửi `$remote_addr` cho tới khi generator chạy lại. Đã thử trên nginx thật (WSL): giá trị sống qua `try_files` → named location. `X-Forwarded-For` giữ nguyên.
- 2026-12-08 — **`req_classifier.lua`: thêm `ctx.auth_surface` — bề mặt PHANH TẢI, rộng hơn `req_class == "auth_endpoint"` một cách có chủ đích.**
  - `is_auth_endpoint` gác `method ~= "POST"` vì chỉ POST mới mang được một lần thử mật khẩu. **Đúng cho chấm điểm, sai cho phanh tải:** `GET /wp-login.php` dựng cùng cái form qua cùng một PHP worker và giữ cùng một slot pool. Đo 08-12-2026 trên `asiaprinting.net` (cloud186-126): 49.867 lượt/24h trên bề mặt này, 31.272 giây upstream, trong khi `rate.ip.auth_endpoint` (`short=30`, `rate_weight=4.0`) và mọi trục khoá theo IP đều đọc `1/30` — đợt tấn công đến với khoảng một request mỗi địa chỉ.
  - Cờ chỉ dùng bằng chứng **đường dẫn**: `has_auth_keyword_in_path` + `matches_legacy_path`. **Không đọc body** — một dấu hiệu credential trong body có nghĩa cho phán quyết POST, nhưng đọc body để quyết định một cái phanh thì chính cái phanh thành thứ đắt đỏ.
  - **`ctx.req_class` KHÔNG đổi.** Nó vẫn chỉ-POST, nên `score_multiplier`, `rate_weight` và mọi tầng đọc class đều không bị ripple. Cờ mới chỉ có một người đọc: `l7/dynamic_guard.lua` trục `auth_total`.
  - Ranh giới từ khoá là thứ phải giữ: `path_component_matches_kw` khớp theo `[-_.]`, nên `/author/linh/` (1.599 lượt/24h trên docroot đo được) **không** thành bề mặt auth. Có test ghim; đột biến bỏ ranh giới làm nó hỏng.
- 2026-11-18 — **Origin proof thay thế inventory host Cloudflare thủ công.**
  `core/proxy_origin.lua` vẫn bắt buộc TCP peer thuộc CIDR đã compile, nhưng
  Cloudflare chỉ được khôi phục `CF-Connecting-IP` khi có thêm
  `X-Antibot-Origin-Proof: v2.<zone>.<generation>.<HMAC>` hợp lệ. MAC được bind với cả tên
  rule và zone; token apex chỉ phủ apex/subdomain đúng biên, không xuyên zone.
  Edge phải **ghi đè** header, không phải thêm khi thiếu. Current/previous key
  nằm riêng trong `/etc/antibot/secrets.json`, không dùng lại PoW/actor secret.
  Thiếu/sai proof không block request: giữ edge trong `ctx.ip`, đặt
  `ip_is_aggregate=true`, bỏ toàn bộ phán quyết tập thể theo edge và tiếp tục
  WAF/L7/scoring. Vì actor/q2 đã tách án dài hạn khỏi IP+UA, proof chỉ mở lại
  định danh client tức thời, không hồi sinh án xuyên CGNAT/proxy. Proxy generic
  riêng vẫn dùng CIDR+host; mạng proxy dùng chung có thể bật cùng proof bằng
  `require_origin_proof=true` mà không cần inventory host.
  Token V2 không tự cấp quyền chỉ vì MAC đúng: `core/origin_registry.lua` đọc
  Redis ở worker-0 timer, đưa `(rule, zone, generation, state)` vào shared dict,
  và hot path chỉ chấp nhận đúng generation đang `active`. Admin liệt kê domain
  từ `/etc/virtual/domainowners`; Enable tạo `pending`, request edge đầu tiên chỉ
  đánh dấu `seen` và vẫn aggregate, Activate mới restore client IP. Disable đổi
  sang `revoked`; re-enable sinh generation mới. Chữ ký cache không cache trạng
  thái registry, nên revoke có hiệu lực cả khi token đã từng cache hợp lệ.
  Timer chỉ được root pipeline khởi động trên worker 0. Đồng bộ nhiều zone dùng
  `SMEMBERS + MGET` (hai round-trip cố định), không dùng một `GET` cho mỗi zone.
- 2026-09-19 — **`proxy_origin.lua` (MỚI) — domain sau Cloudflare: `ctx.ip` là địa chỉ EDGE nên mọi tầng khoá theo IP đang gom hàng trăm khách thật thành một thực thể.**
  - **Số liệu buộc phải có tầng này (cloud171-96, `in3mien.com`):** **431 IP edge phục vụ 456 identity**, trong đó **218 lượt có cookie thật** (`rown` 0,65 và 0,80). `rate:<ip>`, `ip_risk:<ip>`, `ext_rep`, `ip_tour` đều tính họ như một. Quy mô: **6 host sau CF trên 171-96, 5 trên 183-139**.
  - **Cơ chế mới:** `core/proxy_origin.lua` ghép **TCP peer CIDR + host scope + đúng một header được phép**. Cloudflare có IPv4/IPv6 chính thức; proxy khác khai rule trong `cfg.proxy_origin`. Client IP hợp lệ được khôi phục vào `ctx.ip` và vẫn chịu toàn pipeline. Chỉ khi header thiếu/hỏng mới đặt `ctx.ip_is_aggregate=true` để cấm phán quyết IP tập thể. Không còn `SADD waf:proxyhosts <host>` vì host đơn độc không chứng minh được proxy.
  - **VỊ TRÍ BẮT BUỘC: trước `ip_ban_check`.** Hệ quả trực tiếp: ở đó **không có tín hiệu transport** (`ja3`/`tls13`/`h2` nằm ở bước 11, cuối `STEPS_COMMON`) — đừng dựa thiết kế nào vào chúng. Contract test **[23](c)** gác thứ tự này.
  - **KHÔNG đọc GIÁ TRỊ header — bất biến an ninh, không phải sở thích.** `ctx.ip` là khoá của ban/rate/reputation; tin `CF-Connecting-IP` nghĩa là bất kỳ ai cũng tự khai được danh tính, và kẻ tấn công thuê một CF Worker thì cả điều kiện "ip thuộc dải CF" cũng thoả. Fleet này **cố ý không tích hợp Cloudflare** — tầng này không mở cửa sau cho quyết định đó. Contract test **[23](b)/(b2)**.
  - **Bất đối xứng an toàn:** header CHỈ được làm request bị soi **kỹ hơn**. `ctx.proxy_spoof` = có `CF-Connecting-IP`/`True-Client-IP`/`X-Forwarded-For`/`X-Real-IP` mà địa chỉ **không** thuộc dải nào đã xác minh ⇒ tín hiệu **xấu**, trọng số 30 (MONITOR-level một mình: một số proxy nội bộ của khách chưa khai báo cũng sinh header này, và ở đó FP là operator quên khai chứ không phải tấn công). Đo 19-09: 12 lượt `msmobile.vn` + 2 lượt `no1computer.vn` — hai site KHÔNG dùng CF — mang dấu hiệu này.
  - **`proxy_spoof` KHÔNG bọc `per_ip_rep`:** nó là tín hiệu về CHÍNH REQUEST (một header mâu thuẫn với địa chỉ gửi nó), không phải uy tín tập thể của một IP.
  - **Ba hướng đã BÁC BỎ bằng số liệu, ghi lại để không dựng lại:**
    - **Đổi khoá `identity` sang `fp_light`** — `fp_light = md5(ip + ua + asn + ja3)`, nhưng đo trên tập `banned_id` cho `ja3=-` ở **848/848 lượt**, `ja3` riêng biệt = **1**. `fp_light` thoái hoá về `md5(ip+ua+asn)`, vẫn gộp theo IP edge. Nguyên nhân: `banned_id` thoát ở bước 6, `transport` ở bước 11 — `transport/CLAUDE.md:122` đã ghi sẵn.
    - **Khách thật bị gộp** — KHÔNG xảy ra. Đếm UA/identity **chỉ trong tập có cookie thật** (`rown > 0`): **= 1** trên cả ba domain sau CF. Thước đo "đếm UA bị gộp" mà không lọc cookie thì bot xoay UA cho số y như collapse.
    - **`suachualexus.com` là FP** — SAI. Identity mang 41 UA đó là botnet mạo danh Jetpack: `Jetpack/12.x;_WordPress/6.x;_http://siteNNNNNNNN.com`, **tên miền sinh tự động**, không IP nào thuộc dải Automattic. `identity` gộp chúng lại là **làm đúng việc**; 398/920 = 43% `banned_id` là chặn đúng.
  - **Chưa làm (cố ý):** học tự động "host nào sau proxy" từ lưu lượng — 6 host thì khai tay đủ, và một ngưỡng mới là một ngưỡng phải hiệu chỉnh. Mở rộng khi có proxy khác xuất hiện thật. IPv6 chưa phủ (`is_cloudflare` trả `false`, fail-open).
  - **Bẫy regex đã tránh:** dải CF **không** kiểm được bằng tiền tố chuỗi thập phân — `104.16.0.0/13` trải dài `104.16`..`104.23` nên `104.1[6-9]` vừa bỏ sót `104.2x` vừa bắt lầm `104.160.*`. Chính một regex kiểu đó đã làm đọc sai một phép đo hôm 19-09. Đã kiểm 34 IP thật (16 phải-là-CF gồm cả biên, 18 phải-không-phải gồm `104.160.0.1`, `104.15.255.255`, `172.63.255.255`, `172.72.0.1`): 34/34 đúng.
  - **XÁC MINH SAU DEPLOY (cloud171-96, 3 giờ 40 phút, mốc 12:37:46 → 16:18:20):** **3.524 lượt CF** trong cửa sổ ⇒ layer có lưu lượng thật để xử lý. `in3mien.com`: **1.754 lượt / 391 có cookie thật** (mẫu số tăng 1,8× so với 218 lúc trước deploy) và **0 lượt bị chặn**. Trên TOÀN BỘ lưu lượng CF (phủ cả `suachualexus.com`): 1.156 `block`, trong đó chỉ **1 lượt có cookie thật** ⇒ 1.155/1.156 là chặn đúng.
    - **Phân bố `reason` của 1.156 block:** `banned_id` 763 + `banned_ip` 104 = **75% là khoá ban cũ** (thoát ở bước 6, `score=0.0`) — `proxy_origin` KHÔNG đụng tới và không nên đụng. Chỉ **268 `reason=score`** (23%) là phần bản vá thật sự ảnh hưởng, và FP ở đó = 1.
    - **`proxy_spoof` = 0** trên 3.524 lượt ⇒ chưa ai gửi header khai proxy từ ngoài dải. Chưa phân biệt được "không ai mạo danh" với "header mạo danh không tới" — nhưng vì hướng này chỉ LÀM TĂNG điểm, `0` không gây hại.
    - **PHÉP ĐO ĐẦU TIÊN CỦA TÔI THIẾU MẪU SỐ và suýt đọc sai.** Vòng đầu cho ba số `0` (`proxy_spoof`, `banned_id` trên `in3mien.com`, FP) và tôi định đọc là "bản vá hoạt động". Sai: không lệnh nào xác nhận có lưu lượng CF trong cửa sổ, nên `0` có thể là "không có dữ liệu". Đúng họ lỗi `memory/feedback_flag_read_before_write.md`. Vòng hai thêm mẫu số mới kết luận được. **`banned_id` trên `in3mien.com` về 0 KHÔNG do bản vá** — `[V5]` cho 3.324 khoá `ban:<id>` còn sống, tức TTL hết tự nhiên.
  - **Hai hướng mở rộng đã BÁC BỎ bằng số liệu cùng vòng:**
    - **"Request qua CF đã được lọc phần nào nên giảm nghi ngờ" — SAI.** 33% lưu lượng CF bị ta chặn (1.156/3.524); nếu CF lọc giúp thì con số không thể như vậy. CF miễn phí/Pro mặc định chỉ chặn dải IP đã biết xấu; Managed Rules / Bot Fight Mode phải bật riêng, phần lớn là gói trả tiền. Nặng hơn: **CF là proxy nên bot dùng nó để TỰ ẨN** — botnet mạo danh Jetpack (`siteNNNNNNNN.com`) đi qua CF, CF không chặn, chỉ giúp nó giấu IP gốc. Cho `behind_proxy` giảm điểm như tín hiệu tin cậy = mở đường lách bằng 5 phút cấu hình cho mọi bot biết đặt CF trước site nạn nhân. **Thông tin mà proxy cho ta không phải "đã được lọc" mà là "địa chỉ này chắc chắn không phải thiết bị cuối"** — nên chỉ ba tín hiệu theo IP mất trọng số, mọi tín hiệu theo THIẾT BỊ giữ nguyên.
    - **`fleet` gom /24 của edge thành fleet giả — KHÔNG xảy ra.** `redis-cli --scan 'fl:dyn:*'` không có dải CF nào. Đã lo vì một /24 edge có hàng nghìn khách khắp nơi nên trông y hệt fleet (nhiều IP, ít vân tay, hội tụ đường dẫn, không cookie) — cùng bài toán Baidu. Không cần code gì.
  - **Mục nhỏ đáng theo, CHƯA sửa:** `[W2]` cho **3 lượt `reason=ip_farm_suspect`** trên CF. Cờ đó là "nhiều UA + tỷ lệ cookie rất thấp" (`detection/ip_tour.lua` Phase 2), mà **một edge CF luôn có nhiều UA** ⇒ về cấu trúc có thể FP trên dải proxy. 3 lượt thì chưa đáng sửa; nếu tăng thì nhìn đúng chỗ này.
- 2026-09-15 — **Dia chi cua chinh may: NHAN DANG TU DONG tai cho, khong khai tay.** `$server_addr` mot minh chi du cho hai trong ba hinh thai mang: (1) khong NAT, card chi co IP public — cloud171-96 `123.30.171.96`, cloud183-139, cloud28-246; (2) co NAT, card mang CA public lan private — cloud186-126 co `123.30.186.126/25` VA `192.168.186.126/24` cung tren `ens160`, va `$server_addr` la dia chi cua socket DA NHAN ket noi nen tu khop dung duong request di vao. Hinh thai (3) thi khong: **co NAT, card CHI co IP private** — cloud168-101 chi co `192.168.168.101` tren card, vao va ra deu qua `123.30.168.101`; hai gia tri KHONG BAO GIO khop nen ca hai cong (`ban_store_write` khong tu ket an, `ip_tour` khong tu gan nhan farm) im lang khong kich hoat. **Giai phap: `nginx/deploy.sh` sinh `conf/antibot/self_addrs.txt` TAI CHO tren tung may moi lan deploy** — `ip -4 -o addr show scope global` cho dia chi tren card (hinh thai 1, 2) va `getent ahostsv4 $(hostname -f)` cho dia chi ma hostname tro toi (hinh thai 3; qua NSS nen an theo ca `/etc/hosts` lan DNS, khong can `dig`); loai loopback va `0.0.0.0`. `ip_scope.lua` doc file mot lan luc nap module — moi lan deploy deu reload nginx nen file duoc doc lai, khong can timer, khong cham Redis, khong ton gi o duong request. Phai ghi SAU rsync vi `--delete` se xoa file khong co trong nguon, dung ly do `VERSION` cung nam sau. **Vi sao khong khai trong `config.lua`:** file do deploy CHUNG cho ca dan may, nen khai tay se bat moi may mang danh sach IP cua moi may khac, va may thu sau lai phai sua tay lan nua. **Chong that bai am tham:** file thieu hoac rong => `ngx.WARN` mot lan moi gio (chot bang `antibot_cache:add`, TTL 3600), vi che do hong o day khong phai bao loi ma la khong lam gi ca — dung lop da giet `wp_paths.mark()` bon thang. Hinh thai 1 va 2 van an toan khi thieu file nho `$server_addr`; chi hinh thai 3 mat bao ve.
- 2026-09-15 — **`ip_scope.lua`: them `is_self()`.** Phep kiem "request nay do CHINH MAY NAY phat ra" — `tcp_peer() == $server_addr`. Hai noi dung no: `enforcement/ban/ban_store_write.lua` (khong tu ket an) va `detection/ip_tour.lua` (khong tu gan nhan farm). **So voi `tcp_peer()`, KHONG so voi `ctx.ip`:** `ctx.ip` co the do `real_ip_header` ghi de, va `ctx/init.lua` chi tu choi dia chi NOI BO do header khai — dia chi CONG CONG cua chinh may van lot qua. Ham nay cap MIEN TRU, tuc mot dac quyen, nen phai so voi gia tri khong gia mao duoc. Cung ly do da gom `is_private` ve day: hai ban sao cua mot phep kiem cap dac quyen se lech nhau. Luu y van hanh: may co the co NHIEU dia chi tren mot card (do 14-09 tren cloud186-126: `192.168.186.126/24` VA `123.30.186.126/25` cung tren `ens160`) — `$server_addr` la dia chi cua socket DA NHAN ket noi nen van dung cho tung dia chi, khac han cach lay "dia chi dau tien tren card" da lam mot lenh do bao `0` sai su that.

- 2026-09-13 — **`ip_scope.lua` mới + `ctx.ip` không còn tin header khai địa chỉ nội bộ.** `whitelist.lua` bước 2 cấp đặc quyền mạnh nhất hệ thống (miễn TOÀN BỘ pipeline; tín hiệu WAF thắng `verified` nhưng KHÔNG thắng `whitelisted`), và chú thích cũ của nó tự tuyên bố lý do an toàn: *"RFC1918 không route qua public Internet; không thể spoof từ ngoài."* Câu đó chỉ đúng khi `$remote_addr` là địa chỉ TCP thật. Nhánh `chore/add-spec-kit` thêm `nginx/CF/cloudflare-realip.conf` với `real_ip_header CF-Connecting-IP`, include vào `http{}` toàn cục — `$remote_addr` thành giá trị sao chép nguyên văn từ header, và module realip của nginx **không** kiểm tra địa chỉ thay thế có phải IP công cộng. Chuỗi khai thác: `CF-Connecting-IP: 127.0.0.1` → `ctx.ip="127.0.0.1"` → `lan_internal` → `ctx.whitelisted=true` → thoát ở bước 4, bỏ qua scoring/l7/`ip_ban_check`/detection/PoW/luật WAF. Sửa ở **tầng Lua** chứ không chỉ ở config, vì bất biến này phải đúng dù ai thêm `set_real_ip_from` ở đâu: (1) `ip_scope.lua` giữ **một** bản duy nhất của phép kiểm dải nội bộ — bản `local is_private_lan` trong `whitelist.lua` đã gỡ; (2) `ctx/init.lua` đặt `ctx.ip_tcp` (địa chỉ TCP thật, ba trạng thái — `$realip_remote_addr` rỗng nghĩa là "không có realip", không phải "địa chỉ rỗng") và **từ chối** mọi địa chỉ nội bộ do header ghi đè, ghi `ngx.WARN` + `ctx.ip_spoofed`; (3) `whitelist.lua` bước 2 đọc `ctx.ip_tcp`, không đọc `ctx.ip`. Ghim bằng 4 mục trong `contract_test.lua`. Giới hạn đã biết: IP **công cộng** giả mạo vẫn qua được — đó là bản chất của việc tin header một proxy, và chỗ sửa nằm ở phạm vi `set_real_ip_from`, không ở đây.
- 2026-09-12 — **`cookie_registry.lua` mới: sổ tên cookie mà TỪNG HOST thực sự cấp phát.** Giai đoạn 2 của tầng WAF — loại luật **học theo host** thay vì mã hoá quy ước.
  - **Vấn đề.** `session_richness` chỉ đếm **khối lượng** cookie, và `has_auth` trong công thức **chỉ** có nghĩa "có header `Authorization`". WordPress xác thực bằng **cookie**, nên admin WordPress không bao giờ nhận 0,3 điểm thưởng đó — điểm của họ trần ở **0,80**, **trùng khít** với một scanner gửi 4 cookie rác nặng 500 byte. Đo 2026-09-12 trên 5 máy: một trình dò `/cgi-bin/php5` vẫn đạt `richness >= 0.5`, tức ngưỡng `auth_session_cap` dùng làm **cửa tin cậy**.
  - **Vì sao HỌC chứ không dùng danh sách tên.** Cookie đăng nhập WordPress là `wordpress_logged_in_<md5 siteurl>` — hậu tố khác nhau ở từng site, không danh sách tĩnh nào viết ra được. Học thì bắt đúng tên thật, và tự đúng với Joomla, Laravel, app tự viết.
  - **Học ở LOG PHASE, không cần `header_filter`.** `ngx.resp.get_headers()` đọc được `Set-Cookie` ngay trong `log_by_lua`, nên toàn bộ tính năng nằm trong `antibot-core/` — **không sửa một dòng nào trong `nginx/da_to_openresty.sh`**. Cosocket bị CẤM ở log phase nên mọi phép chạm Redis đi qua `ngx.timer.at(0, …)`.
  - **Khoá theo `ngx.var.server_name`, KHÔNG theo `Host`.** `Host` do client gửi nên giả được — đúng lỗ đã làm hỏng việc đánh dấu host WordPress (một `GET /wp-admin/` với Host giả ghi cờ 30 ngày cho host bất kỳ). Thêm lợi ích: domain pointer/alias dùng chung một sổ, đúng với thực tế chúng chung docroot.
  - **BA TRẠNG THÁI** — `true` (mang tên trong sổ) / `false` (host **có** sổ, request không mang tên nào) / `nil` (host **chưa** có sổ). Cổng viết `~= false` **chứ không** `== true`: chỉ siết khi có hiểu biết **dương tính**. Nhờ vậy ngày bật lên không một host nào đổi hành vi, và từng host tự siết khi học xong. Đổi thành `== true` là chuyển sang an toàn theo hướng **đóng** — mọi host chưa học kịp mất cap ngay lập tức, tức một đợt FP hàng loạt vào admin thật. `contract_test.lua` ghim đúng điều này.
  - **Trần chống phình:** 24 tên / 512 byte mỗi host, và **chỉ ghi Redis khi sổ thực sự đổi** — ghi lại y nguyên để gia hạn TTL sẽ biến "30 ngày" thành vĩnh viễn, đúng lỗi tự-gia-hạn đã sửa ở `richness:max:<id>`. Tên chứa **dấu phẩy** bị loại vì dấu phẩy là ký tự phân cách của chuỗi lưu trong Redis; nội dung `Set-Cookie` do ứng dụng của khách quyết định nên đây là đầu vào không tin được.
  - **Giới hạn đã biết:** kẻ tấn công gửi một request thường trước để nhận `PHPSESSID` rồi mang nó theo thì qua được cửa. Nó **không** chứng minh "đã đăng nhập" — nó chứng minh "đã từng nói chuyện với chính site này". Đổi lại, dân số scanner đo được (gửi cùng một mớ cookie rác cho mọi host) trượt sạch.
- 2026-09-09 — **Đo xong, gỡ telemetry. Và ba lần đo trước đều sai vì cùng một lý do.**
  - **Kết quả cuối, cửa sổ 22 giờ liền mạch, 22 442 kết nối H2 trên 5 máy:**

    | | trước 73b413d | sau |
    |---|---|---|
    | churn H2 (gộp) | 24,5% | **4,1%** |
    | `h2s` đơn độc trong số churn H2 | chủ đạo | **2/917 = 0,22%** |
    | đối chứng H1 — churn quy về `ua` | 98,5% | **97,8%** (2857/2920) |
    | `kn doi IP` (nhiễm bẩn khoá `pid:conn`) | — | **0/27 243** |

  - **BA LẦN ĐO TRƯỚC ĐÓ ĐỀU CÓ LỖI, và cả ba cùng một hình dạng** — hai loại giá
    trị đi chung một cột, đúng con bug mà bản vá `73b413d`/`98f602f` sinh ra để
    đuổi. Ghi ra vì đây là bài học về DỤNG CỤ ĐO, không phải về production:
    1. **Nhóm `?` = cookie fast-path.** `init.lua:134` gán `ctx.fp_light = cookie`
       rồi trả về ở dòng 206, **trước** `run_steps(STEPS_COMMON)` ở 209. Nên `fpl=`
       của những dòng đó là **giá trị cookie**, không phải `md5(ip|ua|asn|ja3)`, và
       không có transport nên `h2=nil`/`ja3=-`/`asn=-`. Một kết nối trộn hai loại
       sẽ thấy `fpl` nhảy — script đếm đó là churn. 714 kết nối, 391 "churn", và
       **100% trong số đó mang nhãn `asn`** (tất nhiên: fast-path không có ASN).
    2. **Mục 5 dùng MAX của `richness`** trên cả kết nối. Bot xoay UA có identity
       khác nhau từng request; chỉ cần MỘT request nhìn giàu là cả kết nối bị dán
       nhãn "đã đăng nhập" — đúng những kết nối churn cao nhất. Phải dùng MIN.
    3. Hai lỗi trên cộng dồn đúng vào nhóm cần đo nhất: **admin đã đăng nhập CHÍNH
       LÀ nhóm có cookie verified**, nên kết nối của họ gần như chắc chắn trộn hai
       loại. Con số "auth_endpoint đã đăng nhập churn 8,7% (08-09) / 19,8% (09-09)"
       **đều là ảo**.
  - **Số thật sau khi lọc cả hai lỗi + tách cột "trong đó UA đổi"** — admin thật
    KHÔNG đổi UA giữa một kết nối, nên chỉ cột UA-ổn-định mới là churn chưa giải
    thích được:

    | | n | churn | UA đổi | **churn UA ổn định** |
    |---|---|---|---|---|
    | `auth_endpoint` đã đăng nhập | 120 | 26 | 17 | **9 (7,5%)** |
    | `interaction` đã đăng nhập | 384 | 41 | 35 | **6 (1,6%)** |

    15 kết nối trên toàn đàn máy. **Ca FP gốc (`enforcement/CLAUDE.md` 2026-07-06)
    không còn bị churn `fp_light` dẫn dắt nữa.**
  - **`khong-ro` có nguyên nhân xác định, không phải bí ẩn:** `logger.lua` ghi
    `ua_raw:sub(1,120)` còn `build_light` băm UA **đầy đủ**. Hai UA giống nhau 120
    ký tự đầu → cột `ua=` y hệt mà hash khác. 43 ca (33 trên cloud186-126). UA
    Chrome hiện đại ~110-130 ký tự nên vượt 120 là chuyện thường. Đây là **điểm mù
    của phép đo**, và nó giải thích luôn 2 ca `h2s` đơn độc còn lại.
  - **Đã gỡ khối telemetry `fpl/h2s/conn/creq/slen/peer/asn`** khỏi `logger.lua`
    (~70 byte/dòng × ~130k dòng/ngày/máy). Mất theo: `do_churn.sh` không chạy được
    nữa. Muốn đo lại thì `git revert` commit này rồi deploy — rẻ hơn là giữ nó
    chạy mãi cho một câu hỏi đã trả lời.
  - **Còn mở, KHÔNG phải lỗi:** cloud183-139 churn H2 **11,2%**, nhưng 596/604 =
    98,7% dính `UA`. Đó là bot xoay UA trên H2 — `fp_light` đổi theo UA là ĐÚNG,
    một UA khác là một tuyên bố danh tính khác. cloud28-246 có một nhóm **cookie
    giàu + UA xoay** (32/34 churn `interaction` đã-đăng-nhập): giống phát lại
    session hơn là FP, nhưng đó là câu hỏi bảo mật riêng, không thuộc việc này.
- 2026-09-07 — **`fingerprint/build_light.lua` — `h2_sig` bị loại khỏi băm `fp_light`. Nó là dấu vân tay của REQUEST, không phải của client.**
  - **Phép đo (5 máy, trong phạm vi TỪNG KẾT NỐI TLS):** cùng `conn` = `worker_pid:$connection` thì chắc chắn cùng client tại thời điểm đó, nên không dính bẫy CGNAT hay `identity = md5(ip+ua_norm)` gộp cả văn phòng. Quy trách nhiệm đầy đủ trên 1835 kết nối có churn:

    | | churn | do `h2_sig` | do `ua` | `ja3` đơn thuần | không rõ |
    |---|---|---|---|---|---|
    | H2 | 1250 | **1235 (98,8%)** | 161 | 6 | 1 |
    | H1 | 585 | 0 | **576 (98,5%)** | 7 | 1 |

    cloud186-126 khớp tuyệt đối 390/390. Nhãn `IP` **không xuất hiện lần nào** trên máy nào ⇒ khoá `conn` lành, không có chuyện gộp nhầm hai kết nối. `khong-ro` = 2/1835 ⇒ `asn` không phải yếu tố.
  - **Dự đoán kiểm chứng, từng máy** (sau fix một kết nối chỉ còn churn nếu `ja3` hoặc `ua` đổi): cloud186 43,2%→**1,2%**, cloud171 18,3%→**3,1%**, cloud168 12,0%→**3,1%**, cloud28 25,3%→**4,1%**, cloud183 26,6%→**8,1%**. Lệch nhiều = giả thuyết sai, đo lại.
  - **Nguyên nhân, đọc thẳng từ `transport/http2/signature.lua:3`:** 3/6 thành phần là thuộc tính của request — `h2_behavior_profile.navigation` lật giữa điều hướng và request con; `h2_request_anomaly` và `h2_bot_pattern` **nối thêm có điều kiện** nên đến độ dài chuỗi cũng đổi. Một trình duyệt tải 1 trang + N tài nguyên trên một kết nối nhận N+1 `fp_light`.
  - **Giá phải trả:** `sess:<fp_light>` vụn nên `sess_len` không lớn lên được, mà `cfg.trust` đòi ≥ 5. Đau đúng chỗ cần nhất — `auth_endpoint` churn **92,9%** (cloud171-96), 52,7% (cloud28-246); `interaction` 28-51%. Cùng hình dạng ca FP ở `enforcement/CLAUDE.md` 2026-07-06 (admin thật richness 0,80 bị block ở `/wp-admin` rồi `banned_id` dây chuyền).
  - **GIỮ `h2_sig` trong `components`, chỉ loại khỏi băm.** `fp_quality = real / #components`; rút mẫu số 5 → 4 sẽ đẩy client H2 thiếu **cả** `ja3` lẫn `asn` từ 3/5 = 0,60 xuống 2/4 = 0,50, qua ngưỡng 0,55 ⇒ **+5 điểm `fp_degraded` oan**. Trên cloud171-96 (92% request không có JA3) đó là hàng chục nghìn request. Cách hiện tại đổi **đúng một thứ**: cái băm.
  - **KHÔNG thay bằng `{h2_is_h2, h2_order}`:** `h2_order` chưa được đo là có ổn định trong một kết nối hay không. Đưa vào là lặp lại đúng giả định vừa bị bác bỏ.
  - **NỢ HIỆU CHỈNH đã biết, cố ý chưa trả:** `fp_quality` giờ đếm một trường (`h2_sig`) **không tham gia fingerprint**, và vì H1 luôn nhận sentinel `NO_H2` nên nó **tự động ưu ái H2 hơn H1** một bậc 1/5. Giữ nguyên là quyết định tương thích — gỡ ngay sẽ đổi chính sách chấm điểm cùng lúc với đổi identity, hai thay đổi trộn vào một lần deploy thì không quy được nguyên nhân. Trả nợ đúng thứ tự: (1) tách hẳn *tập tạo hash* khỏi *tập tính quality*, (2) đo phân phối `fp_quality` thật sau khi churn đã hết, (3) hiệu chỉnh lại ngưỡng `FP_QUALITY_THRESHOLD = 0.55` trên số liệu đó — chứ không phải giữ nguyên ngưỡng rồi đổi mẫu số.
  - **Lợi ích kèm:** client chuyển H1 ↔ H2 (Chrome connection coalescing) nay giữ nguyên `fp_light` — đúng FP đã hoãn ở `antibot-core/CLAUDE.md` 2026-05-23 "Defer C'".
  - **Churn H1 KHÔNG phải lỗi, đừng sửa:** 100% churn H1 (302 kết nối, 2 máy) là do `ua` đổi giữa các request trên cùng kết nối keep-alive — bot xoay UA (cloud171-96: 10,1 req/kết nối, 2,47 `fp_light`). `ip` không đổi lần nào ⇒ khoá `conn` lành. `fp_light` đổi theo UA là **đúng**.
  - **⚠ Deploy = `fp_light` đổi một lượt toàn đàn máy:** `sess:` mồ côi, `ban:<fp_light>` hết khớp, rate/burst counter reset. **Giờ thấp điểm.** Kiểm chứng: chạy lại `do_churn.sh`, churn H2 phải tụt từ 26-43% xuống ngang H1 (2-8%). `contract_test` mục 13 gác cả hai đường làm hỏng lại.
- 2026-08-31 — **`goodbot_seed.lua` — TTL làm dấu vết nguồn gốc; `goodbot.json` trở thành nguồn chuẩn thật sự.**
  - **Hai lỗi cùng một dòng.** Bản cũ chỉ ghi khoá CHƯA tồn tại. Hệ quả: (1) **sửa suffix của một bot ĐÃ CÓ trong `goodbot.json` không có tác dụng** — khoá tồn tại ⇒ nhánh `skipped` ⇒ file đổi, Redis đứng yên, không log không lỗi; (2) **gỡ một tên khỏi file không gỡ khỏi Redis** — khoá không TTL, sống mãi. `deploy.sh` phải mọc cờ `--goodbot <tên>` để xoá tay và ghi rõ "đã trả giá 2 lần, ahrefsbot là ca gần nhất".
  - **Cách phân biệt mà không cần khoá đánh dấu: dùng chính TTL.** `TTL = -1` (có khoá, không hạn) → của seed → **ghi đè** bằng nội dung file. `TTL = -2` (chưa có) → ghi mới. `TTL >= 0` (có hạn) → người vận hành đặt tạm → **giữ**, để tự hết hạn. `admin/init.lua` giờ ghi mục thêm tay bằng `SETEX` 7 ngày nên rơi vào nhánh ba; hết hạn thì reload kế tiếp kéo về đúng nội dung git. Cùng nguyên tắc fail-closed của khoá `mon:` bên enforcement.
  - **⚠ ĐỔI HÀNH VI.** Chú thích cũ hứa *"admin override qua redis-cli SET vẫn được giữ"* — **không còn đúng**. `SET` trần không TTL nay bị coi là khoá của seed và sẽ bị ghi đè. Muốn đè tay: `SET goodbot:dns:<tên> "<suffixes>" EX 604800`, hoặc bấm nút trên panel.
  - **Vẫn KHÔNG tự xoá khoá thừa.** TTL phân biệt được "seed" với "admin đặt tạm", nhưng không phân biệt được "seed đời cũ" với "ai đó `SET` tay từ trước khi có quy ước này" — xoá nhầm một bot đang chạy tệ hơn giữ một khoá thừa. Việc đó vẫn để `deploy.sh --goodbot <tên>`.
  - Đọc TTL và ghi đều gom vào `pool.pipeline` (2 round-trip cho cả registry thay vì 41 lượt `safe_get`). Dòng tổng kết nâng từ `ngx.INFO` lên **`ngx.WARN`** để thật sự nhìn thấy trong `error.log`: `written=` (đồng bộ từ file) và `kept_override=` (mục thêm tay còn hạn). Đọc TTL hỏng ⇒ mặc định GHI — ghi đè nhầm một override tạm nhẹ hơn là để nội dung file không bao giờ tới được Redis, đúng lỗi đang sửa.
- 2026-08-08 — **`req_classifier.lua:536` — `skip_layers` gán THAM CHIẾU lên bảng dùng chung ⇒ một cú attest tắt vĩnh viễn cluster+graph cho cả class. Ngủ im 2,5 tháng.**
  - **Cơ chế:** `ctx.skip_layers = config.skip_layers` với `config = CLASS_CONFIG[class]` (bảng cấp module). `detection/bot/init.lua` (`contact_attest` dòng 163-165, `analyzer_attest` 202-204) ghi `skip_layers.cluster/graph = true` cho tier S2.5 ⇒ **sửa thẳng vào cấu hình class**, hết vòng đời worker, không gì khôi phục.
  - **Bằng chứng (cloud168-101, file 2,29 triệu dòng):** `auth_endpoint` **5** attest → cluster xuất hiện trong `top=` **2,69%**; `navigation` **200.686** attest → **0,008%**; `unknown` 32.080 attest → 0,011%. `interaction` = 0 đúng thiết kế (đã tắt sẵn) — dùng làm **điểm chuẩn xác nhận phép đo chạy đúng**.
  - **Bằng chứng quyết định là HÌNH DẠNG, không phải tỷ lệ:** 62 lượt cluster của `navigation` rơi vào đúng **12 phút phân biệt / ~11.000 phút**, thành 3 cụm ngay sau 3 lần worker khởi động lại, rồi **im lặng tuyệt đối 5 ngày**. Bắn 22 lần trong một phút rồi bằng 0 suốt 7.000 phút = công tắc bị gạt, không phải phân bố. Cần hình dạng vì tỷ lệ thô KHÔNG kết luận được: `top=` chỉ ghi 3 tín hiệu đóng góp cao nhất nên vắng mặt ≠ không chạy, và `auth_endpoint` (mult 1,5, đất bruteforce) tự nhiên xếp cluster cao hơn.
  - **Ảnh hưởng:** cluster + graph chết trên **1.409.012 dòng = 62% tổng lưu lượng, 78% ngoài resource**.
  - **Vá tại nơi sinh ra bí danh** (sao chép nông trong `req_classifier`), KHÔNG vá ở hai chỗ ghi — để code tương lai ghi vào `ctx.skip_layers` cũng an toàn.
  - **KHÔNG phải bản vá trung tính.** Nó **bật lại hai tầng chấm điểm cho 62% lưu lượng** sau 2,5 tháng tắt: điểm `navigation`/`unknown` sẽ tăng, một phần vượt ngưỡng monitor/challenge vốn đang không vượt, và thêm chi phí Redis mỗi request. Trọng số `cluster_score`/`graph_flag` chưa từng hiệu chỉnh trên dữ liệu hiện tại. **Deploy RIÊNG, giờ thấp điểm, theo dõi `action=` 30 phút đầu, vọt thì revert** (commit độc lập, đảo một dòng).
- 2026-08-02 — **`fingerprint/asn.lua`: log phụ-thuộc-thiếu nâng `WARN` → `ERR`. Sự cố `resty.maxminddb` không cài ⇒ 4 cơ chế chết âm thầm nhiều ngày.**
  - **Triệu chứng:** file `/usr/share/GeoIP/GeoLite2-ASN.mmdb` (11 MB) **có mặt bình thường**, nhưng module `resty.maxminddb` KHÔNG được cài ⇒ `pcall(require, ...)` fail ⇒ `return nil` ⇒ **`ctx.asn = nil` trên 100% request**.
  - **Chữ ký nhận dạng (bằng chứng runtime, không phải suy diễn):** `grep -oP ' reason=\Kgood_bot\S*' antibot.log | sort | uniq -c` ra **chỉ** `good_bot_verified` (30.281), **0** `good_bot_asn_verified` và **0** `good_bot_asn_lite`. Đường DNS vẫn sống nên phần lớn crawler vẫn qua ⇒ **che mất triệu chứng**.
  - **Bốn thứ chết theo:** (1) S3 `asn_fallback_verify` — Googlebot/Bingbot mất lưới đỡ khi DNS timeout/NXDOMAIN; (2) S3 `lite_verify` cho class `resource` — mọi ảnh/CSS crawler tải đi qua chấm điểm đầy đủ kèm kill-switch resource; (3) `fleet.is_good_crawler` return false ở dòng 71 ⇒ **Google/Bing/Meta/Apple/CocCoc KHÔNG có lá chắn fleet** (đúng rủi ro mà `fleet/trusted.lua` gọi là "SEO disaster"); (4) `fleet.is_trusted` ⇒ dải ISP tiêu dùng VN có thể bị gắn cờ /24.
  - **Vì sao ẩn được lâu:** log báo ở `ngx.WARN`, mà per-domain `error_log` mặc định mức `error` ⇒ lọc sạch. Đây là lần thứ N của cùng một bẫy — xem `memory/feedback_measure_before_conclude.md`. Đã nâng cả hai nhánh (module thiếu + mmdb init fail) lên `ngx.ERR` kèm nêu rõ hậu quả trong chính dòng log.
  - **Khi cài lại `opm install leafo/lua-resty-maxminddb` + reload:** `fp_light = md5(ip|ua|asn|ja3|h2)` ⇒ `asn` đổi nil→thật ⇒ **toàn bộ `fp_light` đổi một lần** (`sess:<fp>` mồ côi, `ban:<fp_light>` hết khớp, counter reset), y như lần bật JA3. Reload giờ thấp điểm, bỏ qua số liệu 1-2 giờ đầu.
- 2026-07-21 — **`fingerprint/identity.lua` — lưu ý granularity: `ua_norm` gộp Chrome→`"Chrome/<major>"`** (bỏ minor/build/**OS**), `identity.lua:72-73`. Hệ quả: văn phòng (chung IP NAT + cùng major browser) COLLAPSE về MỘT `ctx.identity` → `ban:<id>` khóa cả cụm chứ không per-device (chữ ký: nhiều người cùng `id=<hash>`+`ip=` bị `banned_id`, score=0, richness cao). KHÔNG sửa identity (giữ để chống collision bot↔user trên CGNAT). FP vá ở tầng đọc ban — xem `l7/CLAUDE.md` 2026-07-21 (Fix A richness gate + Fix B shared-IP challenge trong `l7/ban/ban_store.lua`). Fix gốc "identity mịn per-device" để sau.
- 2026-07-07 — **`access/whitelist.lua` — bot-UA can never enter the verified-HUMAN lane** (Meta leak fix). A UA that self-identifies as a crawler (`ua_claims_good_bot` — `bot`/`spider`/`crawler`/`meta-external`/`facebookexternal`/`mediapartners`/`bingpreview`, same def as `l7/ban/ban_store`) is now rejected from all three human-verify paths: `cookie_verified` (5), `device_canvas_verified` (6, gated inside `lookup_device_by_ua`), `earlyid_verified` (7). Infra whitelists (internal/LAN/IP/URL) + static bypass untouched.
  - **Recognition signature:** a self-declared good bot getting `reason=device_canvas_verified` in antibot.log (instead of `good_bot_*`), AND its `gb_rate:<bot>` counter stuck at low rpm while nginx shows a burst. Root: `verify_token.lua` grants `verified:device` keyed on `(md5(UA), IP/16)` when the canvas beacon PoW is solved — but **rendering crawlers (meta-externalagent) execute JS and solve it**, then short-circuit at the whitelist verified fast-path (before class dispatch) → bypass good-bot rate ceiling AND scoring. Measured: ~31k req/day on the human lane vs ~3k on the good-bot lane; after fix Meta moved to `good_bot_verified`/`good_bot_asn_lite` + `good_bot_rate_aggressive` (adaptive promotion auto-throttled it, no hardcode needed). Registry (DNS/ASN goodbot.json) UNAFFECTED — it is a separate lane and becomes the sole authoritative path to bot-trust. Grant side (`verify_token.lua`) left as-is (read-side gating makes its keys inert; dead keys self-expire).
- 2026-07-10 — **`config.lua` `_M.expensive_filter` — thêm `ban_enabled`/`ban_ip_combos(20)`/`ban_ttl(86400)`** cho nhánh BAN 24h theo bằng chứng per-IP (crawler tập trung) của `l7/expensive_filter_guard.lua`. Ban TÁCH RỜI khỏi trip 429 resource-aggregate (tránh ban oan user thật lỡ dính 429); distributed 1-req/IP swarm không ban được → giữ 429. `ban_enabled=false` = về nguyên tắc cũ chỉ 429. See `l7/CLAUDE.md` 2026-07-10.
- 2026-07-07 — **`config.lua` `_M.expensive_filter`** — config for `l7/expensive_filter_guard.lua` (RESOURCE-keyed combinatorial-crawl guard). `mode=shadow` default. See `l7/CLAUDE.md` 2026-07-07.
- 2026-07-05 — `fingerprint/device_classifier.lua` — **added `crawler` + `http_client` structural device types** (before the browser tree). `crawler` = self-declared bot (bot-suffix `bot/`;`)` space, `spider`/`crawler`, or `(+http` contact URL — meta-external etc.); `http_client` = no `Mozilla/` AND no engine token (curl/python-requests/Go-http/Java/okhttp). Drains the old catch-all `unknown` (which was ~#1) into meaningful buckets. Enforcement-neutral (device_type isn't scored). Paired with `async/logger.lua` DEVICE_GROUP (`crawler`→"crawler", `http_client`→"tool") and intent rename `good_bot`→`goodbot` / `ambiguous`→`watch` (goodbot removes the only underscore in intent names → fixes admin `%w+` stat-parse that silently dropped good_bot). Admin "Device Distribution" → "Client Distribution". See `admin/CLAUDE.md` 2026-07-05.
- 2026-07-04 — `fingerprint/asn.lua` — **made idempotent + moved earlier**. `asn.run` now returns immediately if `ctx.asn.asn_number` already set. Wired into `init.lua` STEPS_COMMON (right after `ctx_layer.init`, before the fleet aggregator) so `ctx.asn` exists when `detection/fleet/trusted.is_good_crawler` runs — previously asn only resolved in the fingerprint layer (after class dispatch), so fleet's ASN-based bypass silently never fired (`ctx.asn=nil` → always false). The later fingerprint-layer `asn.run` now no-ops. Net: no extra mmdb lookups (moved, not added). Root cause of legit crawler ranges being at risk of fleet /16-dyn-block (Meta actively blocked in prod; Google/Bing preventive). See `antibot-core/CLAUDE.md` 2026-07-04 fleet entry.
- 2026-07-04 — `config.lua` — **`_M.ip_tour` block added** for cross-domain shared-hosting tour detector (`detection/ip_tour.lua`). Keys: `window=90`, `distinct_domains=5`, `distinct_ua_max=3` (NAT gate), `richness_max=0.5` (multi-site admin exempt), `strike_ban=12`, `ban_ttl=300`/`ban_ttl_repeat=3600`. See `detection/CLAUDE.md` 2026-07-04.
- 2026-06-19 (later) — `config.lua` — **`_M.subnet_block` REMOVED** + `_M.fleet_detection` ADDED. `cfg.subnet_block` + `core/access/subnet_block.lua` deleted (was just slow iptables — wasted antibot's request-stream visibility). Replaced by active 3-axis subnet aggregator (`detection/fleet/`). `_M.fleet_detection` holds thresholds/weights/modes/trusted_asn — see `antibot-core/CLAUDE.md` 2026-06-19 (replace operator-driven CIDR list) entry.
- 2026-06-19 — `config.lua` — **`_M.subnet_block` list** added then removed same day (see entry above). Initial design was operator-curated CIDR block; superseded by active fleet detection.
- 2026-06-19 — `config.lua` — **reverted threshold-based anti-sharing tables** (`_M.cookie` / `_M.verified_share`). Methodology was thin; operator empirical test proved subnet-level block is correct layer. See `antibot-core/CLAUDE.md` update log.
- 2026-06-18 — `config.lua` — **`_M.rate.good_bot_rate` table** for generic verified-bot rate ceiling (replaces ad-hoc Meta ASN limit). 3 classes polite/moderate/aggressive/default + bot_name→class map. Adaptive promotion via `gb_aggression:<bot>` TTL self-decay. See `enforcement/CLAUDE.md`.
- 2026-05-24 (v4.4.10) — `req_classifier.lua` — **AUTH_LEGACY_PATHS multi-CMS expansion**: thêm `^/wp-json/wp/v2/users`, `^/admin/` (Drupal/Magento/OpenCart/NukeViet/MyBB), `^/typo3/`, `^/ghost/`, `^/adm/` (phpBB), `^/admin%.php$` (XenForo), `^/admincp/` (vBulletin). File upload xác nhận không ảnh hưởng: multipart blocked bởi CT guard (Fix A) và /wp-admin/ caught bởi FAST PATH 2 trước slow path.
- 2026-05-24 (v4.4.9) — `req_classifier.lua` — **Fix A: body scan CT guard + Fix B: AUTH_LEGACY_PATHS expansion**.
  - Fix A: `body_contains_auth_marker(ct)` — gate trên `application/x-www-form-urlencoded` trước `read_body()`. REST/JSON/multipart → return false ngay, zero read_body overhead. `AUTH_BODY_MARKERS` giảm 19 → 11 entries (loại bỏ JSON/multipart markers — orphaned bởi Fix A).
  - Fix B: `AUTH_LEGACY_PATHS` mở rộng: `^/wp-admin/admin-ajax.php` → `^/wp-admin/` (all WP admin POST); thêm `^/administrator/` (Joomla), `^/filament/` (Laravel Filament), `^/nova/` (Laravel Nova). Mục tiêu: rate_weight=1.5 throttle admin AJAX burst trên multi-CMS server.
- 2026-05-24 (v4.4.7) — `req_classifier.lua` — **inapp_browser FP fix: bot-exclusion guard**.
  - `compute_inapp_likeness()`: thêm guard đầu hàm — nếu `ua` chứa `bot`/`spider`/`crawler` → return 0.0. Bots tự identify tên mình trong UA (RFC 9309); Signal 2 (non-canonical Safari tail) fire oan vì chúng gắn contact URL sau `Safari/X.Y`. In-app browser KHÔNG bao giờ self-identify là bot.
  - Incident: Googlebot smartphone UA `...Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://...)` → inapp_likeness=0.45 → blocked 13 lần trên www.hoanmy.vn (IPs 66.249.66.40, 66.249.71.132 = AS15169). Xác nhận từ log thực tế.
- 2026-05-24 — `req_classifier.lua` — **inapp_browser: generic structural detection, xoá brand-token enumeration**:
  - Xoá `INAPP_UA_TOKENS` (FBAN, ZALO, INSTAPP, ...) và `is_inapp_browser()`. Same anti-pattern: app mới → thêm token = dead-end maintenance.
  - Thay bằng `compute_inapp_likeness(ua, xrw, sec_ch_ua)` → Signal 1 (X-Requested-With reverse-domain `0.6`), Signal 2 (non-canonical Safari tail `0.3`), Signal 3 (Chrome 90+ thiếu Sec-Ch-Ua `0.15`), OS-engine safety net (`0.3` — HarmonyOS, TBS/, KaiOS). Output: `ctx.inapp_likeness ∈ [0,1]`. Threshold 0.4 → class=`inapp_browser`.
  - Mọi Android WebView app hiện tại + tương lai auto-covered qua Signal 1. iOS in-app via Signal 2. Zero code change khi app mới ra.
  - `classify()` updated: call `detect_inapp(ua)` → set `ctx.inapp_likeness` + return class. DEBUG log thêm `inapp=X.XX`.
  - `async/logger.lua`: thêm `inapp=%.2f` vào log format.
- 2026-05-24 (v3-hybrid) — `req_classifier.lua` — **auth_endpoint thêm body semantic fallback**:
  - v2 keyword path detection vẫn assume framework dùng semantic naming. Gap với Magento `loginpost` (no separator), custom obfuscated paths.
  - v3 thêm SLOW PATH: `ngx.req.read_body()` + scan body cho `AUTH_BODY_MARKERS` (password=, passwd=, pwd=, "password", name="password", client_secret=, grant_type=password, otp=, totp=, mfa_code=, verification_code=, ...). Body cap 8KB, chỉ POST mới đến nhánh này. Fast path keyword catches 95% requests → slow path chỉ trigger minority POST.
  - Defense-in-depth: attacker phải bypass cả URI keyword AND body marker (đổi tên password field phá UX).
  - `AUTH_LEGACY_PATHS` giảm 2 → 1 entry (chỉ `/xmlrpc.php` — XML body không có literal `password=`). `/wp-admin/admin-ajax.php` removed vì body detection catch action=login qua marker pwd=.
  - Performance: fast path zero overhead (chỉ 95% requests); slow path ~10-50µs per POST trigger → site 100 req/s với 10% POST → 0.1ms aggregate latency.
- 2026-05-24 (v2) — `req_classifier.lua` — **refactor auth_endpoint từ enumeration → semantic vocabulary**:
  - v1 (commit 32bed76) hardcode ~30 CMS-specific patterns — anti-pattern (cùng vấn đề cookie list trước đây ở session_richness).
  - v2 refactor: `AUTH_KEYWORDS` table 15 từ semantic vocabulary (login, signin, register, auth, oauth, password, token, session, 2fa, mfa, credentials...). `has_auth_keyword_in_path` split URI theo "/", check mỗi component match keyword với word boundary `[-_.]` (tránh FP "author" matching "auth"). Cùng keyword "login" catches /wp-login.php, /user/login, /customer/account/login, /login, /strapi/admin/auth/login bất kể CMS. Generic, zero maintenance khi CMS mới ra.
  - `AUTH_LEGACY_PATHS` exception list nhỏ (2 entries) cho paths bruteforce không có semantic keyword (xmlrpc.php, wp-admin/admin-ajax.php). Mỗi entry có justification rõ ràng.
  - Order fix giữ nguyên từ v1: auth_endpoint check trước interaction JSON (bug POST /wp-json/wp/v2/users với CT application/json bị classify nhầm).
  - Trade-off: Magento `loginpost` (component không có separator giữa login+post) miss — acceptable 95%+ framework dùng semantic naming chuẩn.
- 2026-05-23 (v2) — `session_richness.lua` (NEW) — generic trust proxy for "client has state with server". Measures cookie payload bytes + count + Authorization/CSRF header presence. Output `ctx.session_richness ∈ [0,1]`. Wired in `STEPS_COMMON` (init.lua) after ctx_layer.init. Consumed by `l7/rate/adaptive_limit.lua`, `l7/burst/burst_decision.lua` (threshold lift), `intelligence/scoring/compute.lua` (negative signal weight -30), `async/logger.lua` (richness field in antibot.log). KHÔNG hardcode tên cookie CMS — generic cho WP/Joomla/Drupal/Magento/SPA/JWT/future. Calibration constants (SIZE_SATURATION=500, COUNT_SATURATION=4, AUTH_BONUS=0.3, CSRF_BONUS=0.2) tunable trong file. `config.lua rate.class_burst_factor` table mới: per-class burst threshold multiplier (navigation 0.67, interaction 1.5, api_callback 2.0, auth_endpoint 0.8, feed_or_meta 0.5).
- 2026-05-23 — `req_classifier.lua` — `unknown` class `score_multiplier` 1.0 → 0.5, `rate_weight` 1.0 → 0.5. Nguyên tắc: uncertainty class nên GIẢM penalty, không tăng. Trước đây path không match rule nào (CMS admin lạ: Joomla `/administrator`, Drupal `/?q=admin`, Magento `/admin/dashboard`, custom paths) bị áp full score×1.0 → escalate sớm. Bot thật imitate navigation/interaction pattern (đã rơi class cụ thể). Signal khác (anomaly/h2_bot/cluster) vẫn fire độc lập, đủ bắt nếu thực sự bot. Fix FP cho tuart.xuongweb.com WP admin install — xem `version.txt` 2026-05-23.
- 2026-05-22 — supporting changes for l7 ip_surge hybrid (see `l7/CLAUDE.md`):
  - `config.lua` — new keys in `_M.rate`: `ip_surge_extreme=5000`, `ip_surge_distinct_min=3`, `ip_surge_ban_ttl=300`. Existing `ip_surge_threshold=1500` now means "signal trigger" not "hard-ban trigger".
  - `redis_pool.lua` — new `safe_scard(key)` helper used by `l7/rate/adaptive_limit.lua` to read distinct-identity count from `rate:ids:<ip>` set.
- `72f0415` (2026-05-03) — no changes here, Phase 1 only touched l7/
