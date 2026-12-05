-- Per-host dynamic in-flight surge guard.
--
-- This module is deliberately Lua-only.  It reuses `antibot_cache`, never
-- touches Redis, and never treats capacity pressure as bot evidence.
--
-- There are two access-phase calls.  `before()` is intentionally telemetry-only;
-- `admit()` is the atomic slot acquisition point after WAF/antibot has decided
-- that the request may continue to content/upstream.  The fleet default is
-- shadow.  A host can opt into enforcement through the exact host allowlist in
-- config, and only requests without first-party evidence are shed.
--
-- after() releases exactly one acquired slot in log phase.  Therefore static
-- hits, subrequests, WAF blocks, challenges and local 429/503 responses never
-- consume a slot.  A slot measures dynamic Nginx request lifetime from the end
-- of access phase to log phase.  It is a useful Lua-only proxy for concurrent
-- backend pressure, but not an exact PHP-FPM busy-worker count: buffered output
-- and a slow client can keep the slot after the upstream has completed.  The
-- sampled `surge_duration` and `surge_upstream_time` fields expose that gap.

local _M  = {}
local cfg = require "antibot.core.config"
local policy = require "antibot.core.policy"
local decision = require "antibot.core.decision"
local site_scope = require "antibot.core.site_scope"
local origin_guard = require "antibot.l7.origin_guard"

local last_dict_error = 0

local function conf(ctx)
    return policy.section(ctx, "l7_surge_guard", cfg.l7_surge_guard or {})
end

local function now()
    return ngx.now and ngx.now() or ngx.time()
end

local function set_ctx(ctx, fields)
    if not ctx then return end
    for k, v in pairs(fields) do ctx[k] = v end
end

local function log_dict_error(where, err)
    local stats = ngx.shared and ngx.shared.antibot_stats
    if stats then
        local skey = "l7surge:dicterr"
        if not stats:incr(skey, 1) then stats:add(skey, 1, 86400) end
    end

    local t = now()
    if t - last_dict_error >= 60 then
        last_dict_error = t
        ngx.log(ngx.ERR, "[l7_surge] shared-dict error at ", where,
            ": ", tostring(err or "unknown"), " (fail-open)")
    end
end

local function dictionary()
    local dict = ngx.shared and ngx.shared.antibot_cache
    if not dict then log_dict_error("dictionary", "antibot_cache missing") end
    return dict
end

local function safe_host()
    -- Use the fleet-wide canonical vhost scope, never the raw Host header.
    -- This keeps host overrides and all other per-site state on the same key.
    return site_scope.host()
end

local function host_config(c, host)
    local overrides = type(c.host_overrides) == "table"
        and c.host_overrides or nil
    local override = overrides and overrides[host]
    if type(override) ~= "table" then return nil end
    if override.enabled == false or tostring(override.mode or "") ~= "enforce" then
        return nil
    end

    -- Keep the override deliberately shallow and limited to this module's
    -- scalar capacity knobs.  It cannot replace the global policy table or
    -- enable enforcement through an arbitrary nested value.
    local out = {}
    for _, name in ipairs({
        "enabled", "mode", "status", "retry_after", "max_inflight",
        "surge_ratio", "recover_ratio", "recovery_seconds",
        "slot_bucket_seconds", "slot_retention_seconds", "state_ttl",
        "sample_interval", "first_party_richness",
    }) do
        out[name] = c[name]
    end
    for _, name in ipairs({
        "enabled", "mode", "status", "retry_after", "max_inflight",
        "surge_ratio", "recover_ratio", "recovery_seconds",
        "slot_bucket_seconds", "slot_retention_seconds", "state_ttl",
        "sample_interval", "first_party_richness",
    }) do
        if override[name] ~= nil then out[name] = override[name] end
    end
    out.mode = "enforce"
    return out
end

local function first_party(ctx, c)
    if not ctx then return false end
    if ctx.whitelisted == true or ctx.admin == true then return true end
    if ctx.verified == true then return true end
    if ctx.actor_presented == true and ctx.actor_valid == true then return true end
    local richness = tonumber(ctx.session_richness_own) or 0
    local minimum = tonumber(c.first_party_richness) or 0.5
    return ctx.session_cookie_known == true and richness >= minimum
end

local function reject_host(ctx, c, host, count, limit, reason, rule)
    ctx.surge_rejected = true
    ctx.surge_released = true -- the slot is rolled back before this call
    ctx.surge_would_reject = true
    ctx.surge_disposition = "shed_host"
    ctx.action = "throttled"
    ctx.action_reason = reason or "l7_surge:host_capacity"
    decision.set(ctx, {
        kind = "capacity", source = "l7_surge_guard",
        rule = rule or "host_capacity", mode = "enforce", scope = "host",
        subject = host, upstream = false,
    })
    local status = tonumber(c.status) or 503
    if status == 429 or status == 503 then
        ngx.header["Retry-After"] = tostring(c.retry_after or 2)
    end
    ngx.header["Cache-Control"] = "no-store"
    ngx.header["Content-Type"] = "text/plain"
    ngx.header["X-Bot-Action"] = "throttled"
    ngx.status = status
    ngx.say(status == 503 and "Service temporarily unavailable."
        or "Too many dynamic requests. Please retry later.")
    ngx.exit(status)
    return false, true
end

local function key(host, suffix)
    return "sg:" .. host .. ":" .. suffix
end

-- Slots are split by their start-time bucket instead of one eternal aggregate
-- key.  A worker crash can skip log phase; with one aggregate counter, any later
-- traffic would refresh that leaked count forever.  Closed time buckets stop
-- receiving TTL refreshes, so a leaked slot ages out even on a permanently busy
-- host.  The trade-off is explicit: a request older than the retention horizon
-- is no longer counted by this Lua proxy.
local function slot_settings(c)
    local seconds = math.max(
        math.floor(tonumber(c.slot_bucket_seconds) or 60), 1)
    local retention = math.max(
        math.floor(tonumber(c.slot_retention_seconds) or 300), seconds)
    local span = math.ceil(retention / seconds) + 1
    local ttl = retention + seconds + 1
    return seconds, span, ttl, retention
end

local function slot_key(host, bucket)
    return key(host, "slot:" .. tostring(bucket))
end

local function total_inflight(dict, host, c, t, current_value)
    local seconds, span = slot_settings(c)
    local current = math.floor(t / seconds)
    local total = 0
    for bucket = current - span + 1, current do
        if bucket == current and current_value ~= nil then
            total = total + current_value
        else
            total = total + (tonumber(dict:get(slot_key(host, bucket))) or 0)
        end
    end
    return total
end

local function dynamic_request(ctx)
    if not ctx then return false end
    if ngx.is_subrequest then return false end
    if ctx.admission_group ~= nil then
        return ctx.admission_group == "dynamic"
    end
    -- Admission normally supplies the authoritative static-hit/static-miss
    -- split.  If it is disabled, do not guess an unknown/resource request into
    -- a capacity verdict: uncertainty must fail open for real static assets.
    local class = ctx.req_class
    return class ~= nil and class ~= "resource"
end

local function thresholds(c)
    local limit = math.max(math.floor(tonumber(c.max_inflight) or 20), 1)
    local surge_ratio = tonumber(c.surge_ratio) or 0.75
    if surge_ratio < 0 then surge_ratio = 0 end
    if surge_ratio > 1 then surge_ratio = 1 end
    local recover_ratio = tonumber(c.recover_ratio) or 0.50
    if recover_ratio < 0 then recover_ratio = 0 end
    if recover_ratio > surge_ratio then recover_ratio = surge_ratio end

    local surge_at = math.max(math.ceil(limit * surge_ratio), 1)
    local recover_at = math.max(math.floor(limit * recover_ratio), 0)
    return limit, surge_at, recover_at
end

local function delete_key(dict, k)
    if dict.delete then return dict:delete(k) end
    return dict:set(k, nil)
end

-- Compatible add+incr path for OpenResty builds where incr(init, ttl) is not
-- available.  Refreshing the TTL is safe because expire() does not overwrite
-- the atomically incremented value.
local function increment(dict, k, ttl)
    local value, err = dict:incr(k, 1)
    if not value then
        if err ~= "not found" then return nil, err end
        local added, add_err = dict:add(k, 1, ttl)
        if added then
            value = 1
        elseif add_err == "exists" then
            value, err = dict:incr(k, 1)
            if not value then return nil, err end
        else
            return nil, add_err
        end
    end

    if dict.expire then
        local ok, expire_err = dict:expire(k, ttl)
        if not ok then return value, expire_err or "expire failed" end
    end
    return value
end

local function decrement(dict, k, ttl)
    local value, err = dict:incr(k, -1)
    if not value then
        if err == "not found" then return 0, "not found" end
        return nil, err
    end
    if value <= 0 then
        delete_key(dict, k)
        return 0
    end
    if dict.expire then
        local ok, expire_err = dict:expire(k, ttl)
        if not ok then return value, expire_err or "expire failed" end
    end
    return value
end

local function transition(dict, ctx, c, host, old_state, new_state, count,
                          limit, t)
    if old_state == new_state then return end

    local state_key = key(host, "state")
    local recovery_key = key(host, "recovery_until")
    local state_ttl = math.max(tonumber(c.state_ttl) or 300, 10)
    if new_state == "normal" then
        delete_key(dict, state_key)
        delete_key(dict, recovery_key)
    else
        local ok, err = dict:set(state_key, new_state, state_ttl)
        if not ok then
            log_dict_error("state", err)
            if ctx then ctx.surge_degraded = true end
            return
        end
        if new_state == "recovery" then
            local until_at = t + math.max(tonumber(c.recovery_seconds) or 2, 0)
            ok, err = dict:set(recovery_key, until_at, state_ttl)
            if not ok then
                log_dict_error("recovery_until", err)
                if ctx then ctx.surge_degraded = true end
            end
        elseif new_state == "surge" or new_state == "shed" then
            delete_key(dict, recovery_key)
        end
    end

    -- State writes may race at a boundary.  Elect one observable transition
    -- per host/state/second; the counter and enforcement remain atomic even if
    -- another worker wins this low-volume logging lease.
    local event = old_state .. ">" .. new_state
    local event_key = key(host,
        "transition:" .. event .. ":" .. tostring(math.floor(t)))
    local elected, elect_err = dict:add(event_key, 1, 2)
    if elected then
        if ctx then
            ctx.surge_transition = ctx.surge_transition
                and (ctx.surge_transition .. "," .. event) or event
        end
        ngx.log(ngx.WARN, "[l7_surge] transition host=", host,
            " state=", event,
            " inflight=", tostring(count),
            " limit=", tostring(limit),
            " mode=", tostring(c.mode))
    elseif elect_err ~= "exists" then
        log_dict_error("transition", elect_err)
        if ctx then ctx.surge_degraded = true end
    end
end

local function reconcile_state(dict, ctx, c, host, count, t)
    local limit, surge_at, recover_at = thresholds(c)
    local old_state = tostring(dict:get(key(host, "state")) or "normal")
    local new_state = old_state

    if count >= limit then
        new_state = "shed"
    elseif count >= surge_at then
        new_state = "surge"
    elseif old_state == "shed" or old_state == "surge" then
        if count <= recover_at then new_state = "recovery" end
    elseif old_state == "recovery" then
        local until_at = tonumber(dict:get(key(host, "recovery_until"))) or 0
        if count >= surge_at then
            new_state = "surge"
        elseif count <= recover_at and t >= until_at then
            new_state = "normal"
        end
    else
        new_state = "normal"
    end

    transition(dict, ctx, c, host, old_state, new_state, count, limit, t)
    set_ctx(ctx, {
        surge_state    = new_state,
        surge_mode     = c.mode,
        surge_limit    = limit,
        surge_inflight = count,
        surge_use      = math.floor((count / limit) * 100),
    })
    return new_state, limit
end

local function max_upstream_time(raw)
    if not raw or raw == "" or raw == "-" then return nil end
    local maximum
    for token in tostring(raw):gmatch("%d+%.?%d*") do
        local value = tonumber(token)
        if value and (not maximum or value > maximum) then maximum = value end
    end
    return maximum
end

-- Early access is telemetry-only.  It must not reserve a slot before WAF or a
-- challenge can terminate the request.  `admit()` remains the sole atomic
-- authority, including the host allowlist enforcement path and worker races.
function _M.before(ctx)
    local c = conf(ctx)
    if not c.enabled or c.mode == "off" or not dynamic_request(ctx) then
        return true, false
    end
    -- Moi phep do don ve `admit()`: mot lan doc sau khoa moi request, khong hai.
    return true, false
end

-- Acquire one slot immediately before the request is allowed to continue to
-- content/upstream.  The (limit + 1) request is the first rejected request;
-- at exactly `limit` all configured slots are occupied but none is revoked.
--
-- `admit()` kiem `count > limit` con `before()` kiem `count >= limit`, va hai
-- toan tu khac nhau do la DUNG: chung doc `count` o hai thoi diem khac nhau.
-- `before()` doc TRUOC khi co incr nao, nen `count == limit` nghia la "day";
-- `admit()` doc SAU incr cua chinh request nay, nen "day" la `count == limit+1`.
-- Hai bieu thuc mo ta CUNG mot trang thai vat ly. Dung sua mot ben cho
-- "khop" ben kia — doi `before()` sang `>` lam cong som gan nhu khong bao gio
-- ban (chi ban khi co slot ro), tuc bo han muc dich "tu choi truoc WAF/Redis",
-- va bo kiem `full host bi shed som` se bat ngay.
function _M.admit(ctx)
    local c = conf(ctx)
    if not c.enabled or c.mode == "off" or not dynamic_request(ctx) then
        return true, false
    end
    if ctx.surge_admitted and not ctx.surge_released then return true, false end

    local dict = dictionary()
    if not dict then
        if ctx then ctx.surge_degraded = true end
        return true, false
    end

    local host = safe_host()
    local host_c = host_config(c, host)
    local effective = host_c or c
    local t = now()
    local bucket_seconds, _, ttl = slot_settings(effective)
    local bucket = math.floor(t / bucket_seconds)
    local request_slot_key = slot_key(host, bucket)
    local bucket_count, err = increment(dict, request_slot_key, ttl)
    if not bucket_count then
        log_dict_error("admit", err)
        if ctx then ctx.surge_degraded = true end
        return true, false
    end
    if err then
        log_dict_error("admit_ttl", err)
        if ctx then ctx.surge_degraded = true end
    end

    set_ctx(ctx, {
        surge_admitted = true,
        surge_released = false,
        surge_host     = host,
        surge_admit_at = t,
        surge_slot_key = request_slot_key,
    })
    -- Use this request's atomic increment return for the current bucket instead
    -- of re-reading it.  Concurrent later increments must not make several
    -- workers all believe they were the unique (limit + 1) request and roll
    -- back valid slots together.
    local count = total_inflight(dict, host, effective, t, bucket_count)
    local state, limit = reconcile_state(dict, ctx, effective, host, count, t)

    -- The adaptive origin signal is imported by a worker-0 timer.  It is
    -- evaluated after the ordinary slot count, so the request pays one cheap
    -- shared-dict read and the exact same rollback path as host enforcement.
    -- A missing/stale snapshot is fail-open.  First-party evidence remains the
    -- final exemption and is checked here, immediately before any 503.
    local origin_would = origin_guard.evaluate(ctx, count)

    -- `sgwould=` is always telemetry.  Only an exact host entry with
    -- `mode="enforce"` can shed a request; the fleet-wide mode remains shadow.
    if count > limit then
        if ctx then ctx.surge_would_reject = true end
        if host_c and not first_party(ctx, effective) then
            local rolled, roll_err = decrement(dict, request_slot_key, ttl)
            if rolled == nil then
                ctx.surge_degraded = true
                log_dict_error("host_reject_rollback", roll_err)
                return true, false
            end
            return reject_host(ctx, effective, host, count, limit)
        elseif host_c then
            ctx.surge_disposition = "keep_first_party"
        end
    end

    if origin_would and origin_guard.should_enforce()
       and not first_party(ctx, effective) then
        local adaptive_limit = tonumber(ctx.origin_guard_limit) or limit
        local rolled, roll_err = decrement(dict, request_slot_key, ttl)
        if rolled == nil then
            ctx.surge_degraded = true
            log_dict_error("origin_reject_rollback", roll_err)
            return true, false
        end
        return reject_host(ctx, effective, host, count, adaptive_limit,
            "l7_surge:origin_capacity", "origin_capacity")
    elseif origin_would then
        -- Shadow is not a first-party exemption.  Keep the disposition honest
        -- so offline measurements do not mistake a bot candidate for a kept
        -- human request.
        if first_party(ctx, effective) then
            ctx.surge_disposition = "keep_first_party"
        else
            ctx.surge_disposition = "origin_shadow"
        end
    end
    return true, false
end

-- Log phase: release exactly one admitted slot and elect one telemetry sample
-- per host/second.  No Redis/cosocket call is made here.
function _M.after(ctx)
    local c = conf(ctx)
    if not c.enabled or c.mode == "off" or not ctx
       or not ctx.surge_admitted or ctx.surge_released then return end

    -- Mark first: even if shared-dict maintenance fails, a repeated call from a
    -- test/hook cannot decrement another request's slot.
    ctx.surge_released = true

    local dict = dictionary()
    if not dict then
        ctx.surge_degraded = true
        return
    end

    local host = ctx.surge_host or safe_host()
    local t = now()
    -- Reuse the host captured at admit time.  Apart from avoiding redundant
    -- normalization, this prevents a malformed/mutated context from releasing
    -- a slot under a different host key than the one it acquired.
    local host_c = host_config(c, host)
    local effective = host_c or c
    local _, _, ttl, retention = slot_settings(effective)

    ctx.surge_duration = math.max(t - (tonumber(ctx.surge_admit_at) or t), 0)
    ctx.surge_upstream_time = max_upstream_time(ngx.var.upstream_response_time)
    local within_horizon = ctx.surge_duration <= retention
    if not within_horizon then ctx.surge_slot_expired = true end

    local slot_remaining, err = decrement(
        dict, ctx.surge_slot_key or "", ttl)
    if slot_remaining == nil then
        ctx.surge_degraded = true
        log_dict_error("release", err)
        return
    end
    if err == "not found" then
        -- The request outlived the configured retention horizon.  Its slot is
        -- already absent from total_inflight, so this is expected fail-open
        -- aging rather than a shared-dict failure.
        ctx.surge_slot_expired = true
    elseif err then
        ctx.surge_degraded = true
        log_dict_error("release_ttl", err)
    end
    -- One sum after the decrement is enough.  A second full-window read before
    -- it would add six shared-dict gets to every request only to derive a
    -- telemetry value.  If this slot was still inside the counted horizon and
    -- existed, the immediately-before-release observation is remaining + 1.
    local remaining = total_inflight(dict, host, effective, t)
    local current = remaining
    if within_horizon and err ~= "not found" then current = current + 1 end
    ctx.surge_observed = current
    ctx.surge_remaining = remaining
    reconcile_state(dict, ctx, effective, host, remaining, t)

    local interval = math.max(tonumber(c.sample_interval) or 1, 0.1)
    local bucket = math.floor(t / interval)
    local sampled, sample_err = dict:add(
        key(host, "sample:" .. tostring(bucket)), 1, interval + 1)
    if sampled then
        ctx.surge_sampled = true
        -- Report the larger of the value observed at admission and immediately
        -- before release.  It is exact for this request, though intentionally
        -- not advertised as a per-second global peak.
        ctx.surge_sample_count = math.max(
            tonumber(ctx.surge_inflight) or 0, current)
        local limit = tonumber(ctx.surge_limit) or thresholds(c)
        ctx.surge_use = math.floor((ctx.surge_sample_count / limit) * 100)
    elseif sample_err ~= "exists" then
        ctx.surge_degraded = true
        log_dict_error("sample", sample_err)
    end
end

return _M
