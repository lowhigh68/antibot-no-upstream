# l7/

## Current review contracts (2026-12-18)

- `ip_is_aggregate` exempts tenant/client and server/client inflight, path-spray
  attribution and selective query-churn rejection. Tenant/auth total capacity
  gates remain active: protecting backend capacity is not an individual verdict.
- Query churn observes all sources; selective mode may enforce on eligible,
  non-aggregate sources. Its rejection uses `selective_retry_after`.
- `principal_churn.before` observes before admission classification; enforcement
  belongs to `admit`. `surge_guard.before` currently reserves no slot; late
  `admit` owns capacity acquisition. Do not move it before local verdicts.
- Principal axis `ip_ja3` records ledger scope `ip_ja3`; other axes use `ip`.
- Expensive-filter IP bans remain disabled. If enabled, they default to 300s
  and are bounded to 3600s, matching the legacy IP-ban reader. These are not
  durable actor bans (`q2:<canonical-host>:<actor-id>`).
- See `automation_guard.lua`, `endpoint_guard.lua`, `operator_concurrency.lua`
  and `dynamic_guard.lua` for current admission mechanisms; older identity-hash
  persistence descriptions below do not describe the actor quarantine store.


## RWB canary, 2026-12-13

`dynamic_guard.resource_work_budget.mode` remains `shadow`. The single
`canaries` row promotes only local Nginx `$hostname=cloud168-117` (also its
`.1hosting.com.vn` FQDN), selected `$server_name=dichthuatsaigon.net` (www
alias accepted), DA document root ending `/domains/dichthuatsaigon.net/public_html`,
and resource `ac656eb65c49acc3`. Raw Host/forwarded headers are not selectors.
Every machine can pull the same Git commit; a different node, absent domain,
different root/resource or malformed row cannot activate this canary. A custom
docroot must be reviewed explicitly; it stays shadow with `docroot_mismatch`.

Measured on 168-117: this resource reached 1158.82 upstream occupancy-seconds,
54 completions, three populated buckets, untrusted share 1.0. Enforce the existing
AND gates: work >=360 in ten 60s buckets, requests >=10, buckets >=3, share >=.80,
and no request-own known-cookie+richness / presented valid actor / PoW proof.
This is a resource work gate, NOT an inflight limit or a bot verdict. It returns
429 + Retry-After 3 before Apache, releases slots, writes no ban/reputation and
does not teach cost from the local response. The rolling window can keep it
active for roughly ten minutes; Retry-After is a retry hint, not unblock time.
Other anonymous legitimate visitors to the same costly shape can still meet it.

Telemetry: `rwbmode` effective mode, `rwbcanary` selected row, `rwbsel` selection
result, `rwbreject=true` only when THIS axis caused the actual local rejection.
Decision subject is docroot scope + resource, never just the cross-host shape ID.
Existing work counters and QCH/actor deployment markers remain unchanged.

After deploy run `bash /usr/local/openresty/nginx/conf/antibot/waf/scripts/rwbcanary.sh 30`
on 168-117 at 15-30 minutes and two hours; use argument `1440` at 24 hours.
The wrapper never resets markers. It restricts distribution/outcome parsing to
the chosen site/resource; numeric samples dedupe overlapping windows, request
outcomes do not sum rolling work. `would` is NOT actual rejected requests.
`actual_reject`, `reject_429`, `no_upstream` must agree; protected or inconsistent
rejections must be zero. Those are invariants, not proof that every anonymous
429 is a bot. Review customer navigation failures and the selected site's
upstream latency/5xx as well. Revert this row to `mode="shadow"` immediately on
a confirmed legitimate navigation failure attributable to the canary, or any
protected rejection. Decide keep/adjust/withdraw within 24 hours of deploy;
no fresh seven-day shadow. Zero candidates means enforcement was unexercised,
not evidence of effectiveness or absence of FP. Do not widen to the fleet from
this one resource's result. Withdraw by changing only the row mode and reload;
keep the global default shadow and the measurements.

Layer 7 traffic shaping: local admission, Redis rate/burst signals, expensive
resource guard, and IP/identity ban. Local admission runs before WAF body scan,
verified/whitelist exits, Redis ban lookup, and class dispatch.

## Purpose
Keep OpenResty/Apache/PHP alive independently of bot classification, then add
security signals and reject identities that already have a supported ban.

## Files

| File | Role | Phase |
|---|---|---|
| `slots.lua` | Shared clock, dict lookup, atomic increment/decrement, deletion, bucket summation and upstream-time parsing. No policy/config imports or logging. Callers retain key namespaces, time-window defaults and request lifecycle |
| `admission.lua` | Mandatory local fixed-bucket budgets: global, host, host-group, route-shard and IP. Reuses the existing `antibot_cache`; internal endpoint handlers call it directly. Returns 429 only, never writes reputation/ban. **Static MISS is charged to the `dynamic` budget, not `resource`** — it probes `document_root .. uri` on disk (cached, short TTL) because `try_files` sends a miss to `@static_backend` → Apache/PHP, which is dynamic load whatever the extension says |
| `surge_guard.lua` | Lua-only per-host dynamic in-flight guard. `before()` rejects an already-full host early in enforce mode; `admit()` atomically acquires only after WAF/antibot allows the request; `after()` releases exactly once in log phase. Static hits, subrequests and local blocks do not consume slots. Shadow by default; `sgdur` vs `sgup` exposes slow-client/buffering overcount before enforcement |
| `dynamic_guard.lua` | Generic docroot/source, server/source **and docroot-total** live concurrency, bounded distinct-path spray, query-mutation distribution telemetry (`qch`/`qcd` plus shadow-only `qcw`/`qcb`/`qcx`/`qcr`), coarse cumulative completed-work telemetry (`cwb`/`cwbn`/`cwbb`/`cwbwould`), resource/query-shape completed-work telemetry (`rwb`/`rwbn`/`rwbb`/`rwbu`/`rwbus`/`rwbwould`) and request-target integrity/pressure. Resource work is shadow-only by default and never uses the mixed pressure cohort. No CMS/endpoint/plugin patterns; all axes fail open |
| `origin_guard.lua` | Diagnostic-only snapshot of Apache + the PHP-FPM pool mapped to this docroot. `should_enforce()` is hard **false** — live pressure has no attribution and the module must never become a cross-tenant 503 gate. `pool_capacity()` publishes one thing that is a fact about the machine rather than an observation about traffic: the pool's own `pm.max_children`. `dynamic_guard` logs it as `dgttpm=` and deliberately sizes **nothing** from it — it is 10 for every host on this fleet, so a derived threshold buys no accuracy and hides the exceptional pool inside a multiplication. Returns `nil` on missing/stale snapshot or `fpm_state ~= "pool"`: unknown capacity is never reported as a quantity |
| `principal_churn.lua` | Generic temporary quarantine telemetry when one IP or IP+JA3 claims several canonical automation principals. Reverse-proxy edges are skipped; no score or durable ban; shadow by default |
| `circuit_breaker.lua` | Per-host backend health gate. Learns **only** from requests that reached an upstream (`ngx.var.upstream_status`), and only from dynamic ones — so static hits keep being served while an unhealthy PHP path is open. Only hard failures (502/503/504) open the state machine; a slow 200 is recorded as `cbslowcand` but **never** sheds traffic. 503 + `Retry-After`, never a ban |
| `init.lua` | Per-class Redis L7 orchestrator: `ban_store`, `rate.counter`, `adaptive_limit`, `burst_counter`, `burst_decision` |
| `ban/ip_ban_check.lua` | Read `ban:<ip>` from Redis. Hit → set `ctx.action="block"`, `ctx.action_reason="banned_ip"`, `ngx.exit(403)` |
| `ban/ban_store.lua` | Read `ban:<identity>`, escalate repeat hits and exit 403. Good-bot defer requires cached positive crawler proof; shared-identity lift requires a known first-party cookie plus request-own richness |
| `rate/counter.lua` | Approximate sliding window from current/previous `rl:ip:*:<bucket>` and `rl:id:*:<bucket>`. No unlimited same-URI retry discount; Redis failure marks degraded while local admission remains active |
| `rate/res_ip_counter.lua` | Fixed bucket `res_ip:<ip>:<bucket>` for resource activity used by `session_store.lua` |
| `rate/adaptive_limit.lua` | Soft rate/IP-surge signals plus immediate short hard-ban for extreme IP rate. Hard-ban immunity requires `ip_shared_verified` or a verified reverse-proxy origin, never raw UA cardinality |
| `burst/burst_counter.lua` | Fixed one-second `burst:<id>:<bucket>` counter; session length no longer disables measurement |
| `burst/burst_decision.lua` | Sets `burst_flag`; any threshold lift uses request-own richness from a known first-party cookie |
| `expensive_filter_guard.lua` | Resource-keyed distinct-combination guard. Verified fast-path calls it directly; other traffic calls it in COMMON. Self-declared crawler UA is exempt only with cached positive crawler proof |

## Identity hash discipline
`ban_store.lua` and `ban_store_write.lua` MUST read/write key with same `id` source (`ctx.identity || ctx.fp_light`). Order matters — identity = md5(ip+ua_norm), fp_light = md5(ip+ua+asn+ja3) (h2_sig removed in 73b413d — it was a REQUEST fingerprint, see `core/CLAUDE.md` 2026-09-07). If write key X read key Y → ban exists in Redis but never matched → bot loops forever.

## ctx fields written
`admission_limited`, `admission_reason/count/limit/window/group/route_shard`,
`admission_use/use_axis` (highest budget utilisation, on EVERY line),
`resource_actual` (false = static miss, charged to the dynamic budget),
`surge_state/mode/inflight/limit/use/remaining/would_reject/transition/degraded`,
`surge_duration/upstream_time/sampled/slot_expired` (capacity telemetry, never reputation),
`dynamic_guard_*`, `dynamic_tenant_*`, `dynamic_server_*`, `dynamic_total_*`
(tổng đồng thời theo docroot, không chia theo nguồn — `dgttn=`; `pm.max_children`
của pool là telemetry, `dgttpm=`, KHÔNG dùng đặt trần), `dynamic_path_*`,
`query_churn_*` (`qch`/`qcd`), `dynamic_uri_*`, `dynamic_pressure_*`, `principal_churn_*` (generic capacity
telemetry; never reputation),
`circuit_state/mode/cause/would_reject/probe/probe_stale/no_sample/degraded`,
`circuit_total/rps/slow_ratio/hard_ratio/slow_candidate/open_until/transition`,
`backend_class`, `banned`, `rate`, `ip_rate`, `burst`, `burst_flag`, `ip_surge`,
`rate_flag` (also `action`, `action_reason` before `ngx.exit`).

## ctx fields read
`ip`, `identity`, `fp_light`, `ua`, `req.uri`, `req_class`, `rate_weight`,
`score_multiplier`, `session_richness_own`, `session_cookie_known`,
`actor_id`, `actor_presented`, `actor_valid`, `ip_shared_verified`,
`behind_proxy`, `ip_is_aggregate`, `skip_layers`, `skip_rate`.
`behind_proxy` chỉ mô tả topology; chỉ `ip_is_aggregate=true` (không khôi phục
được end-client) mới được miễn phán quyết tập thể theo IP. Client đã restore
vẫn chịu đầy đủ admission/rate/ban như direct traffic.

## Flow
```
ADMISSION → ctx + fast class + proxy origin
          → principal_churn.before → observe contradictory automation claims
          → local admission      → immediate 429 on capacity budget
          → circuit_breaker.before → 503 while the host backend is OPEN
          → surge_guard.before   → early 503 if dynamic slots are already full
          → ip_ban_check         → 403 if IP banned
          → WAF pre-scan
          → verified fast path still crosses expensive-filter guard
            ↓
COMMON / class dispatch
            ↓
FULL/INT → ban_store             → 403 if identity ban is enforceable
         → rate.counter          → approximate sliding rate signals
         → adaptive_limit        → signal or immediate extreme-rate block
         → burst_counter         → fixed one-second count
         → burst_decision        → burst signal
ALLOW    → principal_churn.admit  → add JA3-backed churn evidence if present
         → dynamic_guard.admit    → acquire (docroot,IP) + (server,IP) slots;
                                     observe bounded path/URI shape and
                                     query qch/qcd distribution (no verdict)
         → surge_guard.admit      → atomically acquire one host dynamic slot
                                     after all local block/challenge decisions
LOG      → dynamic_guard.after    → release source slots; learn completed
                                     upstream work and costly path outcomes
         → surge_guard.after      → release exactly once, sample once/host/sec
         → circuit_breaker.after  → learns from upstream_status, elects one
                                     evaluator per host/second

RESOURCE → resource counter + lite crawler verification
         → failed proof escalates to FULL; proved crawler stays lightweight
```

## Related
- Upstream: `core/ctx`, `core/req_classifier`, `core/fingerprint/identity`, `core/redis_pool`
- Downstream: `intelligence/scoring/compute.lua` reads `ip_rate`, `burst`, `slow`, `burst_flag`, `ip_surge`, `rate_flag` as signals
- Related ban writes: `enforcement/ban/ban_store_write.lua` writes `ban:<id>`.
  L7 writes `ban:<ip>` only for extreme rate or configured per-IP faceted crawl.

## Circuit breaker: what to check before `enforce`

Default is `mode = "shadow"`. Two things must be measured on a real machine
first, and both have a column in `antibot.log`.

**1. Is `upstream_status` even readable in the log phase?** No other file in the
tree reads it, so this is an unverified assumption. A request that never reached
an upstream is marked `cbnosample=true` — **once per second per host**, not on
every line, because most such requests are ones antibot itself blocked (PoW
page, 403, 429) and marking them all would inflate the log to answer a question
that needs one sample.

```bash
grep -c 'cbnosample=true' /var/log/antibot/antibot.log   # breaker is running
grep -o 'cbn=[0-9]*' /var/log/antibot/antibot.log | head # real upstream samples
```

Zero `cb=` lines **and** zero `cbnosample=true` means the module never ran.
Zero `cbn=` with `cbnosample=true` present means it ran but `upstream_status`
is unreadable — the breaker would be dead code, and that must be fixed before
`enforce` is even considered.

**2. The traffic floor.** Measured on a harness, backend 100% dead for 60s:

| dynamic req/s | opens? | second |
|---|---|---|
| 1–2 | **never** | — |
| 3 | yes | 10 |
| 4 | yes | 8 |
| 10 | yes | 3 |
| 30 | yes | 1 |

Below `min_samples` nothing opens, deliberately: a host that cannot fill 30
samples in 10s cannot drain the PHP pool either, so a 503 there is pure FP.
`min_samples` is the ONLY volume gate — `rps` is derived telemetry
(`total/window`), never a second threshold.

Shadow distribution measured 2026-10-05 (samples per 10s window, from `cbn=`):

| samples/window | 171-96 | 28-246 |
|---|---|---|
| 0–2 | 444 | 425 |
| 3–4 | 63 | 135 |
| 5–9 | 19 | 36 |
| 10–19 | 9 | 0 |
| 20–43 | 14 | 0 |
| **≥30 (eligible)** | **6** | **0** |

So the floor is selective, not dead: 171-96 peaks at 43 samples/10s and crosses
it in about 1% of windows — the windows where a host actually has sustained
load. At exactly 30 samples, `hard_error_ratio = 0.30` demands **9** real
502/503/504 in 10s before the state machine moves.

Do not measure this floor with per-domain hits/24h. `phuson.vn` is 752 hits/24h
≈ 0.009 req/s, which reads as "far under the floor", yet the same machine's
10-second windows reach 43 samples. The breaker's unit is the window, not the
day; a daily average hides exactly the bursts it exists for.

**Slow 200 never sheds.** `slow_candidate_ratio` only sets `cbslowcand`.
Measured before that split: at `slow_ratio = 0.60`, a heavy WordPress site with
60% of pages ≥ 2s — all returning a correct 200 — would have been given 503s.
Replacing a valid slow page with an error needs fleet evidence and its own
policy, not the hard-failure switch.

## Important rules
- Any `ngx.exit(...)` MUST set `ctx.action` AND `ctx.action_reason` first — log_by_lua produces `reason=-` otherwise (already done in ban_store.lua banned_id, ip_ban_check.lua banned_ip)
- UA text alone never bypasses an existing ban/guard; defer only with cached
  positive crawler proof.
- Capacity throttle (429) is not bot evidence and must not raise risk or ban TTL.
- L7 integration is Lua-only: do not add admission directives/shared dictionaries
  to `nginx.conf` or `da_to_openresty.sh`. There is no post-`try_files` fallback
  location hook — instead `admission.lua` probes `document_root .. uri` on disk
  (result cached, short TTL) so a static **miss** is charged to the `dynamic`
  budget. Measured 2026-10-04 before that split: 2000 IPs × 2 req/s of
  nonexistent `.jpg`, sustained 60s → **3200 req/s reached Apache (80% passed)**,
  because `host_group.resource.short` is 4000 while the same traffic as `.php`
  only passed 350 req/s. After the split: 100 req/s. A probe that cannot
  measure (empty `document_root`, dict error) **fails open to `resource`** — an
  uncertain measurement must never become a 429 for a real visitor.
- **`limit_conn` is a hard no** (operator, 2026-10-04): never add
  `limit_conn`/`limit_conn_zone`/`limit_req` to `nginx.conf` or the vhost
  generator, under any name. `surge_guard.lua` now covers the broad missing
  case — few dynamic requests held concurrently for a long time — without
  counting the page's static subrequests as backend work. It is still a proxy,
  not a native/backend truth source: release occurs in log phase, so buffered
  output and slow clients can keep a slot after PHP has finished. Keep it in
  shadow until `sgn`, `sgdur` and `sgup` have been measured against real
  PHP-FPM/Apache capacity. Exact busy-worker control belongs to the application
  server/OS layer, not to this WAF.
- `da_to_openresty.sh` needs no change. The three `access_by_lua_block { return; }`
  locations are all deliberate: ACME reads straight from disk and never reaches
  Apache (keeping Lua there breaks certs fleet-wide), `@static_backend` was already
  counted on first entry, and the two antibot endpoints call `run_endpoint()`
  themselves.
- Ban grace `ban:age:<id>` TTL 24h — first-time ban hit doesn't escalate

## Update log
- 2026-12-08 - Shared slot mechanics extracted from endpoint/dynamic/operator/surge/principal guards. Migration commits preserve policy and return behavior; release-TTL error reporting is normalized separately afterwards.
  - `increment(dict, key, delta, ttl)` has FOUR arguments. Three-argument module wrappers explicitly supply `delta=1`; dynamic work counters retain fractional deltas. Never alias a three-argument call directly to this signature.
  - `total_inflight(dict, base, current_bucket, span, current_value, key_for_bucket)` receives the caller's horizon and key function. The atomic current increment is authoritative (including zero), so it is not reread.
  - Keep `slot_settings`, `slot_key`, `conf`, and `log_dict_error` local: endpoint/dynamic/operator default to 30/180 seconds; surge defaults to 60/300 and owns the `sg:` prefix. Do not unify those defaults during helper cleanup.
  - Shared `dictionary()` returns a dict or `nil, error`. Each local wrapper logs through its own `log_dict_error` and returns ONLY `dict`, preserving the callers' contract. Declare in dependency order: shared helpers, `last_dict_error`, `now`, `log_dict_error`, then the local `dictionary` wrapper.
  - Prefixes, stats and missing-dict logging belong to each consumer, never the shared library. Log lines are limited to one per 60 seconds PER WORKER AND MODULE. Where a stats counter exists, it increments on every reported occurrence, BEFORE log rate limiting; it is not limited to one increment per minute. `principal_churn` has no dict-error stats counter.
  - A failed `expire()` AFTER decrement means the value already changed. Report degraded state without retrying the decrement; release hooks remain idempotent. Missing/expired counters remain `0, "not found"`. Release-TTL failures become newly visible in THREE consumers: endpoint, dynamic and operator. Surge already reported them; principal has no decrement. Missing-dict logging is newly added in FOUR consumers (all except surge).
  - `slots_contract` tests mechanics; `slots_consumers_contract` runs all five real guards in independent protected cases (or one via `SLOTS_CONSUMER`). It checks namespaces, original default TTLs, cross-bucket sums, release, and error handling. Its config, policy, decision, site_scope, origin_guard and ngx/shared-dict dependencies are fixtures: these results do not by themselves prove end-to-end production pipeline behavior.
  - Optional offline mutation check: `bash waf/scripts/slots_mutation_test.sh`. Only disposable helper copies are mutated. Test-only `SLOTS_UNDER_TEST` overrides slots within that fixture, never production loading. Three mutations cover five consumers and five cover four consumers: 35 applicable pairs. Principal uses only clock, dictionary lookup and increment. A failure in one consumer does not hide the others; unchanged mutants and mutants that cannot complete unit assertions (including syntax errors) are not counted as caught.
  - Rollout: no new shared dictionary or namespace is introduced; the normal deploy/test/reload workflow applies. If `auth_total` has not yet been deployed, this rollout also introduces that policy: attribute responses using `reason`/`dgcause` rather than assuming every new 503 comes from this refactor.
  - Investigate rising `*dicterr` counters using the module prefix, operation (`dictionary`, `release_*`, `*_ttl`) and error text (`no memory`, `expire failed`, etc.). Newly exposed old failures are one possibility, not a conclusion: also check for regressions introduced by the deployment before changing limits.
  - Rollback commits are review boundaries, not independent deployable units. Keep `slots.lua` installed while any consumer imports it. Reverting a consumer migration after the later TTL/logging normalization may conflict and requires checking the resulting API and return values. Run the affected contracts and full suite on the resulting rollback tree before deployment; do not blindly remove the shared-library commit.
- 2026-12-08 — **`dynamic_guard.lua` trục `auth_total`: tổng request dynamic đang mở trên BỀ MẶT AUTH của một docroot, KHÔNG chia theo nguồn. ENFORCE 12/24 ngay.**
  - **Lỗ:** `tenant_total` (40) đúng cho cả site nhưng quá rộng cho đường đăng nhập của nó. Mọi trục theo IP đều có sẵn và đều đọc bình thường: `rate.ip.auth_endpoint` là `short=30/long=180`, `rate_weight = 4.0` — không trục nào bắn, vì đợt tấn công đến với khoảng **một request mỗi địa chỉ**, cùng hình dạng đã ghi ở mục `tenant_total`.
  - **Đo 08-12-2026, `asiaprinting.net` (cloud186-126), 24h, 609.844 dòng nginx access log:**

    | đường | lượt | giây upstream | giây/lượt |
    |---|---|---|---|
    | `/wp-login.php` | **49.867** | 31.272 | 0,63 |
    | `/wp-admin/admin-ajax.php` | 9.779 | 18.984 | 1,94 |
    | `/wp-admin/index.php` | 8.683 | 8.678 | 1,00 |
    | **toàn docroot** | 609.844 | **783.657** | 1,28 |

    783.657 giây / 86.400 giây = **9,07 pool-giây mỗi giây** so với `pm.max_children = 10` → **91% pool bị chiếm bởi tải nền**. Bề mặt auth là ~4% của con số đó mà không phục vụ mục đích hợp lệ nào ở mức lưu lượng ấy.
  - **Cơ chế:** khoá `dg:auth:<scope_id(docroot)>` — **không có `source`**. Là tập con chặt của `tenant_total`: mọi request đếm ở đây cũng giữ một slot `dg:total`, nên hai trần **cộng nhau** chứ không tranh nhau. Tái dùng toàn bộ `acquire`/`decrement`/`total_inflight`/`slot_settings`/`scope_id`/`tenant_capacity` — không chép thêm dòng hạ tầng nào.
  - **`ctx.auth_surface` (mới, `core/req_classifier.lua`) RỘNG HƠN `req_class == "auth_endpoint"` một cách có chủ đích.** `is_auth_endpoint` gác `POST` vì chỉ POST mới mang được một lần thử mật khẩu — **đúng cho chấm điểm, sai cho phanh tải**: `GET /wp-login.php` dựng cùng cái form qua cùng một PHP worker và giữ cùng một slot pool. Cờ mới chỉ dùng bằng chứng **đường dẫn** (`has_auth_keyword_in_path` + `AUTH_LEGACY_PATHS`), **không đọc body** — đọc body để quyết định một cái phanh thì chính cái phanh thành thứ đắt đỏ. `ctx.req_class` giữ nguyên chỉ-POST, nên điểm, `score_multiplier` và `rate_weight` không đổi.
  - **Vì sao trần 12 là an toàn dù chặt:** `/wp-admin/` nằm trong `AUTH_LEGACY_PATHS`, nên heartbeat/AJAX của admin thật rơi vào trục này. Đo được 1,94 s/lượt trên `admin-ajax.php` ⇒ 12 slot đỡ được ~6 req/s công việc admin thật, tức khoảng 6 người làm song song ở 2 request mỗi người. Trình duyệt mở tối đa 6 kết nối/host nên một người không tự chạm tới.
  - **`first_party_limit = 24` là ưu tiên HỮU HẠN theo bằng chứng phiên, KHÔNG phải phép phân biệt admin/bot.** `tenant_capacity()` nhận `ckn=true` + `rown>=0.5` **HOẶC** `ctx.verified` — và nhánh thứ hai chỉ nghĩa là đã giải PoW ở `difficulty="000"`, **không** nghĩa là đã đăng nhập ứng dụng. Một bot giải được challenge cũng lên 24. Mức dự phòng làm **tăng giá** của việc chiếm bề mặt, nó không đóng cửa. Trần thật sự chặn một đợt phân tán chưa verified là `limit` (12).
  - **503 + `retry_after = 5`** trong production (fixture dùng 7 để chứng minh trục đọc cấu hình riêng của nó, không mượn của `tenant_total`).
  - **Trục này chặn theo SLOT ĐỒNG THỜI, không theo thời gian.** Các lượt thử **tuần tự** dưới trần — ví dụ 10 request/giây lần lượt, mỗi cái 0,6s — không bao giờ chạm 12 và đi qua bình thường. Phần đó thuộc `rate.ip.auth_endpoint` (`short=30/long=180`) và `rate_weight = 4.0`, vốn đã tồn tại; `auth_total` chỉ bịt lỗ mà trục theo IP không thấy được: nhiều địa chỉ cùng lúc. Hai lớp bù nhau, không thay nhau.
  - **503, không phải 401/403:** không một thông tin đăng nhập nào được xem xét. 503 nói bề mặt đăng nhập đang đầy — đó là điều thật sự xảy ra. Không ban, không điểm, không `ip_risk`.
  - **Cột log thật (đã xác minh trong `async/logger.lua`, không phỏng đoán):** `dgatn=<n>/<limit>`, `dgatmode=`, `dgatsurf=`. `dgatsurf=true` kèm `dgatn=-` nghĩa là request **ở trên** bề mặt nhưng không lấy slot (trục `off`, hoặc static MISS bypass) — **không** phải trục hỏng. Hai cột tách riêng có chủ đích: gộp lại sẽ làm "không ở trên bề mặt" và "ở trên, đo được 0" thành cùng một chuỗi — đúng lỗi `nil`-thành-0 mà file này đã trả giá hai lần.
  - **Điều kiện NỚI, viết trước:** lượt chặn mang `ckn=true` + `rown>=0.5` xuất hiện ⇒ **nâng** `limit`/`first_party_limit`. Không tắt trục: hình dạng phân tán nó bắt là thứ vô hình với mọi tầng khoá theo rate và theo điểm — chính vì vậy 49.867 request đi qua bề mặt này mà không tầng nào bắn.
  - **Kiểm bằng đột biến, 9 phép, tất cả đều bị bắt** (suite xanh một mình không chứng minh gì — `pool_ceiling` hôm trước đã sống sót qua đột biến vì không test nào chạm nó):

    | đột biến | kết quả |
    |---|---|
    | thêm `source` vào khoá `dg:auth` | `got=1 expected=4` |
    | bỏ `scope`, khoá toàn cục | `got=4 expected=1` |
    | bỏ gate `ctx.auth_surface` | `got=true expected=nil` |
    | ép status 429 | `got=429 expected=503` |
    | `subject` rơi về `ctx.ip` | hash docroot ≠ hash ip |
    | `ctx.auth_surface` luôn `false` | `got=false expected=true` |
    | gắn cờ theo `method == "POST"` | `got=false expected=true` |
    | bỏ ranh giới từ khoá (`/author/` → auth) | `got=true expected=false` |
    | bỏ một tham số của `logger` | `bad argument #107 to 'format'` |

  - **Ca `/author/linh/` không phải giả thuyết:** log đo được 1.599 lượt trên đường đó trong 24h. `path_component_matches_kw` khớp theo **ranh giới** (`[-_.]`), nên `author` không khớp `auth`; có test ghim, và đột biến bỏ ranh giới làm nó hỏng.
  - `L7_REGRESSION_OK 1227` (trước bản vá: 1196), `RC_RUNSH=0`, không dòng nào có số hỏng khác 0.
  - **Nợ kỹ thuật tại thời điểm viết patch auth:** đo được 396 dòng helper trên 5 module L7. Patch auth không thêm bản sao. Việc gom helper đã hoàn thành trong mục shared-slot mechanics ngày 2026-12-08 ở trên; `slot_settings`, `slot_key`, `conf`, `log_dict_error` và khối chứng minh WP trong `waf/endpoint_policy.lua` vẫn được giữ riêng có chủ đích.
  - **Vì sao KHÔNG đặt vào `endpoint_guard`** (đề xuất đầu của tôi, đã loại sau khi đọc code): `endpoint_guard` nhận endpoint qua `ctx.endpoint_id`, do `waf/endpoint_policy.lua` đặt — và module đó là **overlay WordPress** có cổng chứng minh trên đĩa (`is_wp_root`), lại thoát sớm cho mọi URI không chứa `/wp-json` hoặc `?rest_route=`. `/wp-login.php` **không bao giờ** tới `endpoint_for`. Đặt trục auth ở đó vừa không chạy, vừa biến generic layer thành overlay. `dynamic_guard` khoá theo `scope_id(docroot)` không cổng CMS — đúng chỗ.
- 2026-12-07 — **`dynamic_guard.lua` trục `tenant_total`: tổng request dynamic đang mở trên MỘT docroot, KHÔNG chia theo nguồn. ENFORCE 40/64 ngay, ngưỡng rộng, có FP thì nới.**
  - **Lỗ:** `tenant_client` và `server_client` đều khoá theo `source_id(ctx) = digest(ctx.ip)`. Một đợt tấn công rải trên hàng nghìn địa chỉ, mỗi địa chỉ 1–2 request, **không bao giờ** chạm trần nào trong hai trục đó, trong khi vẫn chiếm trọn pool PHP. `endpoint_guard.server_inflight` chỉ đếm request thuộc 4 endpoint đã khai, nên cũng không thấy.
  - **Đo 07-12-2026, `asiaprinting.net` (cloud186-126), cửa sổ 1 giờ:**

    | trục | giá trị | bất thường? |
    |---|---|---|
    | req/s gộp | 0,87 | không |
    | `score` | cụm chặt 7.5–8.4 | không — pageview hợp lệ |
    | req/IP | 1,5 (2.095 IP / 1.403 dải /24) | — |
    | `dgtn` / `dgsn` | 1/10 và 1/16 | **không trục nguồn nào thấy gì** |
    | `epswh` cao nhất ghi được | 8/12 | lệch 10× so với thật |
    | **đồng thời thật** | **đỉnh 86**, 609 giây ở mức 50–99 | **8,6× công suất** |
    | `pm.max_children` | 10 | — |
    | request trả 200 | **53 / 3.136** | site sập với khách thật |

  - **`499` là triệu chứng, không phải nguyên nhân.** 2.356/3.136 lượt `499`, trong đó 1.145 kết thúc đúng 29 giây. Đã loại bỏ ba giả thuyết: không có `fastcgi_read_timeout`/`max_execution_time` nào ở mốc đó (`[B1]` rỗng); không phải client bỏ đi sớm (PHP chạy thật, có 4 lượt `504`); không phải request đắt (`$request_time` trung bình thấp trên các route khác). Đỉnh nhọn ở 29s là **độ dài hàng đợi** khi 10 process nhận ~14 yêu cầu đồng thời.
  - **ENFORCE 40/64 ngay. Hai lần tôi đi chệch khỏi đây, và cả hai lần operator kéo lại.**
    - **Lần 1 — tôi đề xuất shadow trước.** Bị loại: repo có 41 `shadow` / 18 `enforce`, và một trục shadow có điều kiện thoát không bao giờ đạt được là mã ngủ (xem `endpoint_guard.wp_rest_tags_read.server_inflight`, rỗng *về ngữ nghĩa* khi `emergency` bật).
    - **Lần 2 — tôi dẫn xuất trần từ `pm.max_children` rồi quay lại shadow với hạn "≥3 ngày trên ≥3 máy".** Bị loại vì **ba** lý do, mỗi lý do đủ để loại: (a) `pm.max_children` = **10 cho mọi host** trên fleet này (cấu trúc chuẩn DA), nên phép dẫn xuất không mua được độ chính xác nào mà chỉ thêm khả năng tự hạ ngưỡng không có dữ liệu biện minh; (b) nó **xoá mất reserve first-party** trên pool nhỏ — pool 4 cho 16/16 thay vì 40/64 — biến ưu tiên công suất thành trần phẳng, và test tôi viết lại **ghim đúng hành vi sai đó** nên suite xanh không chứng minh chính sách đúng; (c) điều kiện "≥3 máy" tự mâu thuẫn với chính bản vá: `pool_multiple` tồn tại *vì* không có mẫu số chung, thì đòi một ngưỡng đúng chung trên 10 máy là việc **không thể hoàn thành** — lại một hạn không bao giờ tới, chỉ ngụy trang bằng số ngày.
    - **Chốt: ngưỡng rộng, enforce ngay, có FP thì nới.** 40 = 4× pool; trình duyệt mở tối đa 6 kết nối/host nên một khách thật không chạm tới. `first_party_limit = 64` giữ nguyên. `dgttpm=` vẫn công bố `pm.max_children` làm **telemetry** — ngày nào một pool thật sự khác thì nó hiện trong log và operator đổi số, thay vì code tự đổi chính sách.
  - **Điều kiện theo dõi phải dùng CỘT THẬT — tôi đã viết sai, lần thứ tư trong phiên.** Bản trước đòi đo `dgttwould=true`; **logger không phát cột đó** (`grep -c dgttwould logger.lua` = 0), nên phép lọc trả tập rỗng và sẽ đọc thành "không có FP". Cột thật:

    | cần biết | đọc ở đâu |
    |---|---|
    | ứng viên | `dgcause=` có chứa `tenant_total_concurrency` |
    | lượt chặn thật | `reason=dynamic_guard:tenant_total_concurrency` |
    | chiếm dụng | `dgttn=<n>/<limit>`, pool ở `dgttpm=` |
    | bằng chứng FP | lượt chặn mang `ckn=true` + `rown>=0.5` |

    Thấy FP → **nâng** `limit`/`first_party_limit`, không tắt trục: hình dạng phân tán nó bắt được là vô hình với mọi lớp theo tần suất và theo điểm.
  - Ba tính chất chặn FP: trần cách đỉnh thường ≥5× kèm bất biến trình duyệt mở tối đa 6 kết nối/host; `tenant_capacity()` nâng trần cho phiên `verified` hoặc cookie host + `richness ≥ 0.5`; từ chối là **503 + Retry-After 5**, không ban, không điểm, không ghi `ip_risk` — ngưỡng sai không cộng dồn được.
  - **Vì sao 503 chứ không 429:** 429 nói "anh gọi quá nhiều", mà ở trục này request bị từ chối **không phải** request gây ra tải — không có attribution. 503 nói đúng sự thật: backend hết chỗ. Và ở mức 40 đồng thời khách thật đang nhận `499` sau ~29 giây, nên 503 tức thì **tốt hơn cho chính họ** đồng thời giải phóng pool cho các request còn kịp hoàn thành.
  - **`admit()` nhả cả ba slot TRƯỚC khi reject** (mẫu có sẵn): một request bị từ chối không chạm backend nên không được giữ chỗ. Thiếu bước này pool rò và docroot không bao giờ hồi phục.
  - **`decision` ledger: subject là docroot scope, không phải IP.** `reject()` mặc định rơi về `ctx.ip`, nên một quyết định về **cả site** sẽ được công bố dưới tên một địa chỉ và consumer đọc ledger sẽ đếm nó như án per-IP. Nay `subject = ctx.dynamic_guard_scope` cho cause này.
    - Cùng lúc phát hiện một lỗi **có từ trước, độc lập**: chuỗi `or` tính `scope` so khớp `"tenant_client"`/`"server_client"` — tên **khoá cấu hình** — trong khi `add()` phát ra `"tenant_concurrency"`/`"server_concurrency"`. Nên **mọi** cause concurrency đã lặng lẽ rơi vào `"docroot"` và mất phân biệt per-source. Đã sửa cả hai nhánh.
  - **Đây là bộ đếm chiếm dụng REQUEST, không phải chiếm dụng PHP** — và phải nói đúng phạm vi điều đã chứng minh. Test ghim được: slot nhả **khi request kết thúc**; `request_time` 25s với `upstream_response_time` 0,05s không làm rò slot; khách đến sau không kế thừa. Test **không** loại bỏ chính phần overcount: slot nhả ở log phase, nên giữa lúc PHP xong và lúc client đọc xong, chỗ vẫn bị một request không chiếm worker nào giữ. Đó là **giới hạn đã biết của phép đo**, mà ngưỡng rộng hấp thụ — **không phải lý do hoãn enforce**. Operator đã quan sát trực tiếp nên **không** thêm `$upstream_response_time` vào `log_format` (giữ nguyên cấu hình nginx).
  - **Cột log `dgttn=<n>/<limit> dgttmode= dgttpm=`.** `dgttpm` = `pm.max_children` của pool đã map. `-` ở bất kỳ cột nào nghĩa là **chưa xác định** (trục không acquire: off, static miss, request chưa tới `admit`; hoặc công suất pool không đọc được) — **không đọc thành 0**.
  - **Test:** 38 assertion trong `l7_regression`. Hình dạng đo được (7 request, 7 IP khác nhau) ghim `dgtn`/`dgsn` ở 1 trong khi `dgttn` lên 7; cách ly hai docroot; pool là telemetry gồm năm ca (pool nhỏ **không** tự hạ trần, first-party **giữ** được reserve dù pool nhỏ, `fpm_state=partial` / snapshot quá hạn / không có snapshot đều báo `nil` và không đụng trần); slow-client. **Năm đột biến chủ đích** xác nhận bộ test gác thật: thêm `source` vào khoá → `got=1 expected=7`; khoá toàn cục → `got=7 expected=1`; status 429 → `got=429 expected=503`; đổi tên nhánh nhả → `got=nil expected=0`; đưa pool trở lại thành policy → `got=4 expected=6`.
    - Hai bài học về chính bộ test: (1) đột biến `pool_ceiling` **lọt** ở lần thử đầu, chứng minh mã đó khi ấy chưa có test nào chạm — nếu không thử đột biến thì đã commit một hàm không được kiểm; (2) khi phép dẫn xuất bị loại, bốn ca cũ phải **xoá chứ không sửa** — chúng ghim đúng hành vi mất reserve, nên chúng xanh là bằng chứng test đang bảo vệ một chính sách sai, không phải bằng chứng code đúng.
  - **KHÔNG sửa:** `pm.max_children`/`pm = ondemand` (file DA quản lý) và `DISABLE_WP_CRON` chưa bật trên site đó (`wp-cron.php` 245 lượt/70 phút từ `127.0.0.1`, tự tạo tải) — báo lỗ, operator quyết.
- 2026-09-19 — **`ban_store.lua` Fix B là CODE CHẾT — cờ được đọc ở bước 6 nhưng ghi ở bước 10.** Cộng một nguyên nhân FP thứ hai, độc lập: `identity` gộp nhiều khách thật sau reverse proxy.
  - **Cơ chế lỗi thứ tự:** dòng 118 đọc `ctx.ip_shared`, nhưng cờ đó do `detection/ip_tour.lua:134` ghi. Trong `STEPS_COMMON` (xem `init.lua`) đường `ip_ban_check` là **bước 6**, `ip_tour` là **bước 10** ⇒ tại dòng 118 `ctx.ip_shared` LUÔN là `false` (giá trị khởi tạo `core/ctx/init.lua:86`). Nhánh "IP chia sẻ + `Accept: text/html` → phục vụ PoW thay vì seal 403" **chưa từng chạy một lần nào** kể từ 2026-07-21.
  - **Vòng tự khoá, chặt hơn ca Baidu:** request bị `banned_id` thoát ở bước 6 bằng `ngx.exit(403)` nên không bao giờ tới bước 10 ⇒ `iptour:ua:<ip>` **không bao giờ được PFADD** cho chính IP đang bị cấm ⇒ `uas=0` ⇒ `ip_shared=false` ⇒ không có lối thoát ⇒ vẫn bị cấm. **Một identity đã bị cấm thì vĩnh viễn không thể tích luỹ bằng chứng để được tha**, vì bằng chứng duy nhất cứu được nó lại thu thập ở bước nó không tới. Đo xác nhận: `PFCOUNT iptour:ua:<ip>` = **0** trên cả ba IP đỉnh bảng, cả hai máy.
  - **CỐ Ý KHÔNG VÁ, và đây là phần quan trọng nhất của mục này.** Hồi sinh Fix B (đọc `PFCOUNT` tại chỗ qua pipeline sẵn có ở dòng 43 — rẻ, không thêm RTT, đúng mô hình `check_block.lua` dùng cho `crawler24`) đã được cân nhắc rồi **bác bỏ**: nó cũng chỉ đọc được `0` vì khoá không tồn tại, và nhóm hưởng lợi đầu tiên nếu nuôi khoá sớm lại là một **đàn bot xoay UA** đo được trên cùng máy — `84.8.253.11`/`84.13.142.21`/`84.8.97.123`: **50 UA riêng biệt / 1 domain / 12–13 identity**, ~950 lượt/50 phút mỗi IP. Với `cfg.pow.difficulty="000"` thì PoW không chặn được máy. **Chưa đo được văn phòng thật nào đang kẹt ⇒ không mở lối thoát.** Điều kiện để xét lại: có bằng chứng người thật bị kẹt mà Fix A (`richness ≥ 0.5`) không cứu.
  - **ĐÍNH CHÍNH 19-09 (cùng ngày):** kết luận "Fix B là code chết vì thứ tự" ở trên **SAI** và đã sửa chú thích tại chỗ. `ip_ban_check.lua` (bước 6) KHÔNG gọi `ban_store`; `ban_store.run` do `l7/init.lua` gọi ⇒ chạy theo `l7_layer`, **bước 15**, sau `ip_tour` (bước 11) — thứ tự ĐÚNG. `PFCOUNT = 0` cũng không chứng minh gì: khoá `iptour:ua:<ip>` TTL **90 giây**, phép đo chạy nhiều giờ sau cửa sổ log. Nhánh vẫn hiếm kích hoạt vì `distinct-UA >= 6` trong 90 giây trên cùng một IP là điều kiện hẹp, nhưng đó là chuyện khác. Bắt được nhờ chạy `contract_test` [25] — xem `waf/CLAUDE.md` 19-09.
  - **Nguyên nhân FP thứ hai, ĐỘC LẬP và CÓ THẬT: `identity` gộp khách sau reverse proxy.** `identity = md5(ip + ua_norm)`, `ua_norm` gộp về `Chrome/<major>`. Với domain đặt sau Cloudflare, `ip` là **IP edge** (fleet này KHÔNG có `set_real_ip_from` — chủ trương, không đổi) ⇒ nhiều khách thật khác nhau đổ vào MỘT hash.
    - **Bằng chứng trên `suachualexus.com` (cloud171-96):** một identity mang **41 UA đầy đủ khác nhau**, hai identity kế tiếp mang 34 và 18; tổng 183 UA / 130 identity / 126 IP edge; **392/847 = 46% là `banned_id`** — tỷ lệ cao nhất trong ba domain CF đo được.
    - **Vì sao thước đo này đáng tin trong khi hai thước trước đã sai:** nó KHÔNG hỏi "UA này là người hay bot" (đã sai 3 lần: `14.191.19.55` sqlmap, `88.175.56.69` bot 7 UA, và `84.8.*` bot 50 UA — xem `memory/project_ban_enabled_gate.md`). Nó đếm **có bao nhiêu UA riêng biệt bị gộp vào một khoá ban**. Một bot xoay UA trên IP riêng cũng cho 41, nhưng ở đây `ip` là edge CF mà **không client nào điều khiển được mình đi qua edge nào** ⇒ 41 UA = 41 kết nối khách khác nhau CF gom vào cùng edge.
    - **Đối chứng cùng vòng đo, hai domain CF khác KHÔNG collapse:** `in3mien.com` UA/identity = **2** (484 identity / 449 edge), chỉ 32/986 `banned_id`, và **`rown=0.65` 123 lượt + `rown=0.80` 69 lượt đều KHÔNG bị chặn** ⇒ Fix A đang làm đúng việc. `xosobadai.com` (cloud183-139) UA/identity = **2**, `score=42.1/42.2` + `dotfile_exposed` 107 + `banned_ip` 87, `rown=0.00` ở 1.855/2.051 ⇒ tấn công thật, chặn đúng. **Ba domain cùng sau CF, ba kết quả khác nhau ⇒ "sau proxy" một mình KHÔNG phải nguyên nhân; collapse mới là.**
  - **`score=0.0` ở 100% dòng `banned_id`** (4.072/4.072 trên 183-139; 9.133/9.133 trên 171-96) ⇒ `banned_id` không chặn theo điểm của lượt đó mà theo khoá ban còn hạn từ lượt trước. Nên câu hỏi "ngưỡng `SHARED_ID_RICHNESS` có đúng không" là **câu hỏi sai**; câu đúng là "khoá ban ghi từ đâu và sống bao lâu" (`enforcement/ban/ban_store_write.lua`).
  - **Đã bác bỏ trong cùng vòng đo, ghi lại để không dựng lại:** (1) `Jetpack_by_WordPress.com` 185 + `WordPress.com` 151 lượt trên 171-96 **KHÔNG phải FP** — không IP nào thuộc dải Automattic (`192.0.64.0/18`, `198.181.116.0/22`), là mạo danh, chặn đúng; đã định thêm vào `ua_claim` rồi rút. (2) Bản vá `min_values`/`card` của `expensive_filter_guard` **gác vĩnh viễn** — throttle còn 0 lượt/50 phút trên 171-96 và 1 trên 183-139. (3) Dải `168.100.149.0/24` theo dõi từ 19/08 là `good_bot_verified` cả 4 IP, không phải kẻ tấn công.
- 2026-09-17 — **`expensive_filter_guard.lua` — cột `xf_over=` trong antibot.log đọc NGƯỢC với sự thật ở đúng những dòng bị chặn.**
  - **Cơ chế:** `ctx.xf_over = over` nằm ở cuối hàm, trên đường rơi xuống. Nhánh 429 (5b) và nhánh ban (5a) đều `ngx.exit` rồi `return` **trước khi chạm tới nó**, nên `ctx.xf_over` còn `nil` ở log phase, và `tostring(ctx.xf_over or false)` trong `async/logger.lua:528` biến `nil` thành chuỗi `false`. Mọi request **bị chặn** ghi `xf_over=false`; `xf_over=true` chỉ còn xuất hiện khi base vượt ngưỡng mà request được `human_exempt` (richness ≥ 0.5) miễn.
  - **Chữ ký nhận dạng:** một base có lưu lượng rất lớn mà `xf_over=true` bằng 0 hoặc gần 0. Đo 17-09 trên cloud183-139: `msmobile.vn /thay-pin-dt274` — 900.798 dòng, `over=0`. Đọc thành "base chưa từng vượt ngưỡng" là sai; số đúng phải đếm `reason=expensive_filter`.
  - **Sửa:** dời phép gán lên ngay sau khi tính `over`, trước mọi nhánh thoát; gỡ bản sao thừa trong nhánh ban. Không đổi một hành vi chặn nào — đây là bản vá PHÉP ĐO.
  - Cùng lớp lỗi "không đọc được" tự thu thành "đọc được, và câu trả lời là X" đã giết `wp_paths.mark()` bốn tháng — xem `waf/CLAUDE.md` và `core/CLAUDE.md` 2026-09-09.
- 2026-08-04 — **`ban_store.lua` — lệnh cấm CHƯA TỪNG được thi hành với mọi UA chứa "bot"** (`+ detection/bot/init.lua`). Cơ chế cấm vĩnh viễn hoàn toàn vô hiệu với đúng nhóm nó nhắm tới.
  - **Chữ ký nhận dạng:** `redis-cli TTL ban:<id>` = **-1** (tồn tại, vĩnh viễn) mà `viol:<id>` vẫn leo không giới hạn. Đo trên production 2026-08-04: `viol=199` và `viol=163` (Amazonbot, GPTBot) — nếu lệnh cấm có hiệu lực thì bộ đếm phải dừng ở 4, vì lượt sau phải thoát ở `banned_id` trước khi tới `ban_store_write`.
  - **Gốc rễ:** nhánh defer `ua_claims_good_bot(ua)` khớp **bất kỳ UA nào chứa `bot`/`spider`/`crawler`** rồi `return false` vô điều kiện. Ý đồ đúng (đừng để Googlebot bị cấm nhầm kẹt vĩnh viễn) nhưng **không có gì ghi nhớ phán quyết DNS**. Vòng lặp mỗi request: bỏ qua ban → chạy trọn pipeline **kèm một truy vấn DNS ngược** → `fake_good_bot` (bot_score 0.85) → chấm điểm chặn → `viol++`. Vĩnh viễn.
  - **KHÔNG phải lỗ hổng bảo mật** — request vẫn bị chặn bằng chấm điểm. Là lỗ hổng **CHI PHÍ**: mỗi lượt tốn trọn pipeline + 1 DNS thay vì 1 lệnh Redis GET ở tầng l7.
  - **Fix:** `detection/bot/init.lua` ghi `botverdict:fake:<id>` (TTL 1800s) khi xác minh trượt, **chỉ khi** `ctx.ban_deferred_gb` (cờ do `ban_store` đặt lúc defer — tránh tốn SETEX cho bot giả danh chưa bị cấm). `ban_store` đọc khoá đó: có phán quyết ⇒ **thôi defer**, thi hành lệnh cấm.
  - **Tự phục hồi, không cần thao tác tay:** khoá seal ở l7 nên `detection/bot` không chạy ⇒ phán quyết không được làm mới ⇒ hết hạn sau 30 phút ⇒ bot được xác minh lại. Dựng đúng PTR/A là tự thoát. Chi phí đi từ "mỗi request một DNS" xuống "30 phút một DNS".
  - **Bối cảnh phát hiện:** Amazonbot là bot **THẬT** (PTR `*.crawl.amazonbot.amazon` xác nhận) nhưng trượt mọi đường xác minh: không có trong `goodbot.json`; `contact_attest` trượt vì **lệch TLD** — URL liên hệ `developer.amazon.com` (eTLD+1 `amazon.com`) vs PTR eTLD+1 `amazonbot.amazon` (Amazon sở hữu gTLD `.amazon` riêng); `cloud_suffixes` chỉ có `amazonaws.com`. GPTBot ở `74.7.227.147/148` **không có PTR** ⇒ không cơ chế DNS nào phân biệt được thật/giả.
- 2026-07-21 — **`ban_store.lua` — shared-identity FP guard (cả văn phòng bị `banned_id`)** (Fix A + Fix B). `ban:<id>` khóa NGUYÊN văn phòng thay vì 1 máy.
  - **Chữ ký nhận dạng:** nhiều người / cả văn phòng cùng bị "Access denied", antibot.log `reason=banned_id`, **cùng một `id=<hash>`**, cùng `ip=` (IP NAT), `score=0.0`, `richness` cao (0.6-0.8, UA browser thật). Các request `class=resource` vẫn `action=allow` (resource không set identity), chỉ `navigation` dính.
  - **Gốc rễ:** `ctx.identity = md5(ip + ua_norm)` và `normalize_ua` gộp Chrome về **`"Chrome/<major>"`** (bỏ minor/build/**OS**) — `core/fingerprint/identity.lua:72-73`. Văn phòng = chung IP NAT + cùng major browser → **collapse về MỘT identity hash** → `ban:<id>` = ban cả cụm (IP, browser-major), không per-device. Escalation (`viol++` mỗi F5) kéo tới permanent. Vì sao lá chắn cũ trượt: `ip_shared` cần distinct-**raw**-UA≥6 (có thể fire) nhưng thiết kế vẫn cố tình `ban:<id>` per-identity (giả định id=device — SAI khi collapse); `auth_session_cap` nằm trong ENGINE, chạy SAU khi `ban_store.lua` `ngx.exit(403)` seal ở cửa → không cứu được.
  - **Fix A (richness gate):** `ban:<id>` khớp + `session_richness ≥ SHARED_ID_RICHNESS(0.5)` → bỏ seal + KHÔNG escalate, trả về pipeline cho scoring phán live (score~0 → allow). richness tính PER-REQUEST (cookie/auth của chính request) → phân biệt từng người trong cùng identity. Đặt TRƯỚC khối escalation. Cứu nhân viên **đã đăng nhập**.
  - **Fix B (shared-IP challenge):** `ban:<id>` khớp + `ctx.ip_shared` + `Accept: text/html` → serve PoW (`enforcement.challenge.run`) thay vì 403, KHÔNG escalate. Người thật giải 1 lần → `verified:<cookie>` → bypass ở cookie fast-path (init.lua) cho mọi request sau; bot không giải nổi → chặn hiệu quả. Cứu nhân viên **duyệt ẩn danh**. `action_reason=banned_id_shared_challenge`. Request non-HTML (XHR/static) rơi xuống seal cứng — nhưng navigation đầu đã verify nên request sau được tha.
  - **Còn lại:** văn phòng monoculture cực đoan (mọi máy CÙNG raw-UA y hệt → distinct raw-UA<6 → `ip_shared` không fire) thì user ẩn danh vẫn bị; Fix A vẫn cứu user login. Fix gốc sâu hơn (identity mịn per-device) để sau. `SHARED_ID_RICHNESS` giữ đồng bộ với `engine.AUTH_SESSION_RICHNESS`.
- 2026-07-10 — **`expensive_filter_guard.lua` — BAN 24h theo bằng chứng PER-IP** (`+ core/config.lua _M.expensive_filter.ban_* + async/logger.lua xf_ipcombos`). Trước đây guard chỉ 429; giờ ban `ban:<ip>` TTL 24h cho crawler TẬP TRUNG.
  - **Cái bẫy FP tránh được:** 429 fire theo `over = combos > combos_threshold` = chỉ số của TÀI NGUYÊN (gộp mọi caller). Ban theo điều kiện đó = gánh tội tập thể → user thật ẩn danh (richness thấp) lỡ ghé listing đang bị botnet cào sẽ bị ban oan. Nên ban TÁCH RỜI khỏi `over`, chỉ dựa **per-IP distinct-combo**: HLL riêng `xf:ipc:<host>:<base>:<ip>:<bucket>` (PFADD cùng pipeline, res[7]). Ban khi `ip_combos >= cfg…ban_ip_combos(20)` — MỘT IP tự nó cào ≥20 tổ hợp filter nặng/window = crawler bất khả chối (người thật 1-3). Metering chạy TRƯỚC nhánh 429 nên request bị 429 vẫn cộng vào per-IP HLL → crawler leo dần tới 20 rồi ban; user thật 1-2 combo không bao giờ tới ngưỡng.
  - **Giới hạn bản chất (đã thống nhất với operator):** distributed 1-req/IP swarm (vd ca 372 IP × 1 req) có ~1 combo/IP → KHÔNG chạm ngưỡng → **không ban được theo IP** (đúng — 1 IP/1 req không phân biệt với người thật; ép ban = FP hàng loạt). Ca đó GIỮ NGUYÊN nguyên tắc cũ = 429 resource-throttle. Ban chỉ giải quyết crawler tập trung trên ít IP.
  - **Exempt (nhất quán hệ thống):** good bot + whitelist (return sớm), `ctx.ip_shared_verified` (Tier-2 office/CGNAT nhiều user cookie thật — 1 IP không ban nuke cả nhà; cờ có sẵn vì guard chạy sau `ip_tour`), `session_richness >= exempt_richness(0.5)` (phiên đã login). Loopback bỏ qua.
  - **Admin hiện đúng:** `write_ip_ban` mirror `enforcement/ban/ban_store_write` — viết `ban:<ip>` + `ban:hit:<ip>` (ACTIVE) + `ban_ctx:<ip>` (score=ip_combos, reason=expensive_filter_ban). Guard exit 403 tại STEPS_COMMON nên ban_store_write không chạy → phải tự viết. `l7/ban/ip_ban_check` (chạy trước guard) seal request kế ở cửa.
  - **Recognition signature:** antibot.log `reason=expensive_filter_ban` + `xf_ipcombos>=20`; error.log `[xf] BAN ip=… ip_combos=…`. IP hiện tab BAN TTL ~24h. Tuning: `grep xf_ipcombos antibot.log` xem phân bố per-IP; hạ/nâng `ban_ip_combos`. Tắt ban (về nguyên tắc cũ chỉ 429) = `cfg.expensive_filter.ban_enabled=false`.
- 2026-07-08 — **`expensive_filter_guard.lua` calibrated → ENFORCE**. Shadow 24h (thbvietnam.com): real users 1-3 distinct combos/base/window, good bots (Googlebot/Bing/Meta) ~28-109, attack botnet 320-543. Refinements before enabling: (1) **skip `req_class=="resource"`** (versioned asset queries like `js.cookie.min.js?ver=` false-triggered the dot-detector, harmless combos=1 but noise); (2) **`ua_claims_good_bot` excluded from BOTH meter and enforce** — good bots go the DNS/ASN registry lane + are limited by the good_bot rate ceiling; excluding them from PFADD stops their legit crawl (Googlebot alone drove a base to 109) from inflating the counter and collaterally 429-ing later real users; (3) **`session_richness >= exempt_richness(0.5)` exempt from 429 but STILL metered** (protects logged-in power-users doing multi-facet filters; keeps visibility if a bot games cookies to reach 0.5). `mode=enforce`, `combos_threshold=60` (20× margin over human max). Revert = `cfg.expensive_filter.mode="shadow"`. NOTE: good-bot exclusion + richness exemption ARE caller-keyed, but only on attributes not gameable here (DNS/ASN good-bot is infra-verified; current botnet is richness=0) — the resource-keyed COUNTER remains the primary defense.
- 2026-07-07 — **`expensive_filter_guard.lua` NEW — RESOURCE-keyed combinatorial-filter-crawl guard** (shadow mode). Third metering axis after `ip_tour` (per-IP) and `distributed_swarm` (per-/24): the first keyed PURELY on the target resource (base listing path), immune to IP/UA/verified rotation.
  - **Problem it solves:** two attacks hit the same faceted-filter endpoint but leak through different caller-keyed defenses — (a) verified bot (Meta) crawling PATH filters `/loc-a,b,c.html` bypasses via the good-bot/verified lane; (b) distributed botnet crawling QUERY filters `?filter_attr=a.b.c` evades per-IP scoring + `distributed_swarm` (UA-fragmented). Common invariant = the base listing page (uncacheable combinatorial DB query). Attacker rotates IP/UA/canvas-verified to fragment every per-caller counter; a per-base-path counter can't be fragmented (1000 IPs → 1000 contributions to ONE counter → trips faster as attack scales).
  - **Mechanism:** generic faceted-filter detection (≥`min_values` comma/dot separators in ONE path-segment or query-param value — structural, no param-name list) → `base` = uri with query + comma-segments stripped → `PFADD xf:combos:<host>:<base>:<bucket>` md5(combo) → PFCOUNT = distinct combos. DISTINCT-combo (not rate) is the human/crawler discriminator: humans reuse a few combos, crawlers enumerate hundreds; flash-crowd = high rate + low distinct → safe. **NOT exempt by verified/richness** (verification can be gamed — see the Meta `device_canvas_verified` leak, `core/CLAUDE.md` 2026-07-07); the metric itself is the FP protection.
  - **Placement:** `STEPS_COMMON` after `ip_tour`, before the post-COMMON good_bot/verified short-circuit → meters EVERY caller. `mode=shadow` (default) appends `xf_base/xf_combos/xf_hits/xf_over` to the **antibot.log** per-request line (via `async/logger.lua`) — NOT error.log; calibration greps antibot.log where full context (richness/class/ip/reason) lives on the same line. Flip `cfg.expensive_filter.mode=enforce` → 429 `action_reason=expensive_filter` when `combos > combos_threshold`. Redis HLL O(1)/base, self-expiring, fail-open. Only the `enforce` 429 event logs to error.log (escalated action, consistent with ban_write/rate-exceeded).
- 2026-05-23 (v2) — **burst/rate threshold lift hai chiều**:
  - `burst/burst_decision.lua` rewrite: `effective = burst_threshold × class_burst_factor[class] × (1 + ctx.session_richness × 2)`. Hai dimension orthogonal × multiplicative.
  - `rate/adaptive_limit.lua` per-ID `thresh = base × (1 - ip_score×risk_factor) × (1 + richness×2)`. KHÔNG apply richness vào ip_surge/extreme (per-IP có NAT mixed traffic).
  - Effective thresholds: WP admin AJAX 117/s, anonymous SPA 58/s, bot 45/s, multi-tab nav 20/s, login bot 24/s.
  - `class_burst_factor` config ở `core/config.lua rate.class_burst_factor`. `session_richness` compute ở `core/session_richness.lua` (STEPS_COMMON).
- 2026-05-23 — **`rate/res_ip_counter.lua` NEW** — track resource hit per IP (60s window) to feed `detection/session/session_store.lua` resource_starved IP-level gating. Wired into `STEPS_RESOURCE` (init.lua) because resource class bypasses `l7_layer.run`. Single `safe_incr("res_ip:<ip>", ttl.rate)` — lightweight, no pipeline. Solves FP: browser session loads CSS/JS but res_count per identity LUÔN = 0 (resource class skips fingerprint). With this counter, session_store can verify IP has actual resource activity before firing the signal. See `version.txt` 2026-05-23 + `detection/CLAUDE.md` for the gating logic.
- 2026-05-22 — **ip_surge hybrid model** (`rate/adaptive_limit.lua` rewrite + `rate/counter.lua` distinct-id SADD):
  - Old logic: `ip_rate > 1500/60s` → unilateral hard-ban IP for 1800s. Blind to identity diversity → false-positive on first-run browser-extension users (single identity bursts 1000-1500 in 60s during install/test), NAT/CGNAT, AI-agent navigation.
  - New Tier 1 (SIGNAL): `ip_rate > cfg.rate.ip_surge_threshold` (1500) → set `ctx.ip_surge=true`. Scoring layer adds weight 25 (registered in `intelligence/scoring/compute.lua DEFAULT_WEIGHTS + get_signal`). Alone reaches MONITOR (25), not CHALLENGE (55) — clean-fingerprint browser passes.
  - New Tier 2 (HARD BAN): `ip_rate > cfg.rate.ip_surge_extreme` (5000) **AND** `scard(rate:ids:<ip>) < cfg.rate.ip_surge_distinct_min` (3). Implausible rate AND single-source. TTL `cfg.rate.ip_surge_ban_ttl` (300s, was 1800).
  - `counter.lua`: SADD `rate:ids:<ip>` per request in same pipeline (TTL = `cfg.ttl.rate` = 60s).
  - `core/redis_pool.lua`: new helper `safe_scard(key)`.
  - Audit log: `[rate] HARD BAN ip_surge_extreme` (fired) or `[rate] ip_surge_extreme suppressed (NAT diversity)` (suppressed by distinct check) in error.log.
  - Incident: IP 118.70.131.98 banned 2026-05-21 when user installed/tested Claude Code Chrome extension on thbvietnam.com. Old logic fired Tier 1 hard-ban with TTL 1800s. Operator manually whitelisted IP as workaround.
- `72f0415` (2026-05-03) — Phase 1 mitigations:
  - `slow_detect.lua`: device-aware threshold (mobile×2.5, trusted×1.5) — fix 3G/4G FP
  - `rate/counter.lua`: retry-aware weight (0.3× for same URI within 3s) — fix browser auto-retry FP
  - `ban/ban_store.lua`: 5-min escalation grace via `ban:age:<id>` — fix permanent ban from network flap
