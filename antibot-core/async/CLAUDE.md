# async/

## Current maintenance contract (2026-12-19)

memory_guard incrementally removes orphan `sess:<fp>` lists; it does not clean
statistics or `sess:ck` HLLs. `risk_update.lua` uses local `IP_RISK_TTL=3600`
for `ip_risk`; identity risk uses `cfg.ttl.risk`. Timer setup failures are ERR;
scan failures are WARN and ordinary cycle summaries are INFO. Check nginx log
levels before treating WARN as visible in every virtual host.

- 2026-12-13: RWB logs effective `rwbmode`, selected `rwbcanary`, selection
  reason `rwbsel`, and `rwbreject` for actual resource-work rejections. A
  `rwbwould=true` on a completed request remains telemetry, not proof of a
  local 429. Parse the bounded `rwbev=ck=... ckn=... ap=... v=...` span; these
  keys also occur elsewhere in the line and must not overwrite global fields.

Background tasks run via `ngx.timer.at(0, fn)` from `log_by_lua_block` (after response sent). Never block request path.

## Purpose
Persist learning state, write logs, manage memory pressure — all OFF the request critical path.

## Files

| File | Role | Trigger |
|---|---|---|
| `risk_update.lua` | Update IP and identity risk asynchronously; IP TTL is the local `IP_RISK_TTL=3600`, identity TTL comes from config | `log_by_lua` |
| `intel_reporter.lua` | Publish confirmed block evidence to the intelligence store | deferred from `log_by_lua` |
| `logger.lua` | Format ctx, queue a bounded per-worker batch, append `/var/log/antibot/antibot.log`, and defer Redis statistics | `log_by_lua` + timers |
| `waf_logger.lua` | Write WAF request/body telemetry independently of the bot log | `log_by_lua` |
| `memory_guard.lua` | Incrementally scan session-list keys and delete lists whose active marker is absent | timer loop |

## ctx fields read
`action`, `action_reason`, `score`, `effective_score`, `ip`, `identity`, `req_class`, `top_signals`, `mismatch`, `kill_reason` plus all signal flags

## ctx fields written
None (read-only consumer of ctx state)

## Redis keys written
- `ip_risk:<ip>` (risk_update — local TTL 3600)
- statistics and intelligence keys documented by their owning modules

## Flow
```
[response sent to client]
            ↓
log_by_lua_block { antibot.log() }
   risk_update.run(ctx)     → schedules its own Redis timer
   on confirmed block:
       ngx.timer.at(0, intel_reporter.report)
   logger.run(ctx)         → bounded batch, normally flushed after 50 ms
   waf_logger.run(ctx)     → WAF telemetry
```

`init_worker_by_lua_block`:
- `memory_guard.start()` — long-running timer
- `goodbot_seed.run` (in core/) — one-time seed via deferred timer (cosocket disabled in init_worker)

## Related
- Upstream: `enforcement/decision/engine.lua` writes `ctx.action`/`ctx.action_reason`
- `intelligence/scoring/compute.lua` reads `ip_rep` (from `ip_risk:<ip>` updated here) on next request
- `core/goodbot_seed.lua` runs from init_worker similarly

## Important rules
- NEVER block in log phase — `ngx.timer.at(0, fn)` defers off-request
- Keep Redis/cosocket work outside log phase; each owner must defer it.
- The logger queue is bounded. A worker reload can lose the small unflushed
  tail; this is an accepted availability/performance trade-off, not a decision
  path dependency.
- Match log severity to the virtual-host error-log threshold; WARN may be filtered where the host uses the default `error` level
- Cosocket (Redis) is DISABLED in `init_worker_by_lua` — defer Redis work via `ngx.timer.at(0, fn)`. See `core/goodbot_seed.lua` invocation pattern in init.lua
- New async task → register in `init.lua:_M.log()`, gate by class to avoid resource noise

## Update log

- 2026-12-22 — **`risk_update.lua`: `ctx.ip_is_aggregate` → không ghi gì** (cả `risk:<id>` lẫn `ip_risk:<ip>`). Cùng khuôn `ip_shared_verified`, nhưng chặn cả identity vì `identity = md5(edge|ua)` cũng là tập thể. Khoá cũ trên IP edge hết theo TTL; nơi đọc đã gác ở `intelligence/` nên không cần xoá tay. Test `tests/intelligence_contract.lua` (RED: `ip_risk:<edge>` 0.90→0.92).

- 2026-12-08 — **`logger.lua`: thêm `dgatn=` `dgatmode=` `dgatsurf=`** (trục `dynamic_guard.auth_total`). `dgatn=<n>/<limit>` là chiếm dụng bề mặt auth trên docroot; `dgatsurf=` là **cột riêng, không gộp**: `true` + `dgatn=-` nghĩa là request ở TRÊN bề mặt nhưng không lấy slot (trục `off`, hoặc static MISS bypass), `false` là ca thường — request chưa từng chạm đường auth nên không có slot nào để báo. Gộp hai cột sẽ làm "không ở trên bề mặt" và "ở trên, đo được 0" thành cùng một chuỗi, đúng lỗi `nil`-thành-0 mà file này đã trả giá hai lần (`rown=`, `ckn=`). Kiểm số tham số `string.format` bằng cách **chạy thật** khối định dạng, không bằng đếm `%s` (chú thích cũng chứa `%s`): bỏ một tham số cho `bad argument #107 to 'format'`.

- 2026-10-21 — Documentation reconciled with the live hot path: removed the
  deleted adaptive-weight writer, documented batching, intel reporter,
  WAF logger and incremental Redis memory guard. Logger now exports the
  canonical P0 decision fields (`pver`, `dschema`, `dkind`, `dsrc`, `drule`,
  `dmode`, `dscope`, `dsubject`, `dttl`, `dup`).

- 2026-09-14 — **`logger.lua`: them cot `ckn=`** (`ctx.session_cookie_known`). `session_richness.lua:156` tinh no o BUOC 5, tuc TRUOC `ip_ban_check` o buoc 6, nen no co gia tri that ngay ca tren dong `banned_ip`. BA trang thai: `true` (mang ten cookie co trong so cua host) / `false` (host da hoc du >=3 ten, request khong mang ten nao) / `-` (host chua hoc du — CHUA BIET, khong phai "khong co"). Ep `nil` thanh `false` se tai tao dung cai loi ma `cookie_registry` sinh ra de tranh, chi la o tang doc log. **Vi sao can:** do 14-09, tieu chi `rown>=0.5 + block` cho 28 dong tren cloud171-96 va phai doc TUNG DONG moi phan loai duoc; ba mau lay ra deu la bot (mot UA Chrome POST vao xmlrpc voi `score=0.0 eff=-` tuc engine chua tung cham; va hai IP khac nhau phat lai CUNG mot bo cookie trong CUNG mot giay, `id=-` `dev=gate_exit`). `rown=0.80` chi chung minh mang du cookie, khong chung minh co nguoi. Tieu chi moi cho `ban_enabled`: **`ckn=true` + `rown>=0.5` + `action=block|challenge`** — dung to hop ma `ban_store_write` DA coi la bang chung cua mot phien that.
- 2026-09-13 — **`logger.lua`: them cot `rip=`** — dia chi TCP that (`ctx.ip_tcp`) khi no KHAC `ip=`, tuc khi `real_ip_header` da ghi de `$remote_addr`; `-` khi khong co ghi de nao. Truoc dong nay khong co cach nao nhin ra `ip=` la dia chi that hay mot header do client gui — cung lop loi vua va o `207cde7`. Mot dong co `rip=` khac `ip=` nghia la MOI khoa theo IP cua request do (`ban:`, `ip_risk:`, rate counter) dang gan vao gia tri client cung cap. Doc kem `core/CLAUDE.md` 2026-09-13.
- 2026-09-13 — **`logger.lua`: them cot `rown=`** (`ctx.session_richness_own`). `auth_session_cap` doi dau vao quyet dinh sang `session_richness_own` o `c8f5f8b`, nhung log van chi ghi `richness=` — tuc `ctx.session_richness`, gia tri DA THUA KE tu `richness:max:<id>`. Hau qua do duoc ngay 12-09: 3.604 luot `action=block` co `richness>=0.5` tren cloud186-126 va 445 tren cloud168-101, trong khi `auth_session_cap` chi kich hoat 18 lan / 0 lan. Hai cach giai thich trai nguoc — cap chay dung (richness rieng < 0.5) hay cap da chet (richness rieng >= 0.5) — va log KHONG tach duoc. Cot moi la ba trang thai: `-` khi lop session chua chay, de "chua do" khong sap thanh "do duoc, bang 0". Doc: `rown>=0.5` + `action=block` la FP that; `richness>=0.5` di mot minh thi khong ket luan duoc gi.
- 2026-07-05 — **`risk_update.lua` Tier-2 shared-IP guard**: `should_raise_ip_risk` returns false when `ctx.ip_shared_verified` (proven high-user shared IP — mobile CGNAT/farm/office with real cookied users). Stops one bad device from poisoning `ip_risk:<ip>` for every real user behind the same IP. Identity risk (`risk:<id>`) still rises for the bad device. UA-rotation bots (Tier 1 only, no real cookies) are NOT exempt → their IP still accrues ip_risk. See `enforcement/CLAUDE.md` + `antibot-core/CLAUDE.md` 2026-07-05.
- `72f0415` (2026-05-03) — no changes
- 2026-05-04 — `risk_update.lua`: treat `action="throttled"` like `allow`/`monitor` for both identity_risk and ip_risk decay paths. Verified good bot bị rate-limit hợp pháp KHÔNG bị penalty rep — bot identity đã verify qua DNS/ASN, throttle chỉ là backend protection
- 2026-05-04 — `logger.lua`: append ` trigger=<hard_qs_len|hard_param_count|soft_score> exp_score=<0..1.45>` ở cuối log line **CHỈ** khi `action=throttled`. Field empty cho mọi action khác → không bloat antibot.log cho normal traffic. Cho phép `grep good_bot_throttled antibot.log | grep -oP 'trigger=\w+' \| sort \| uniq -c` work direct (trước phải đọc nginx error log)
