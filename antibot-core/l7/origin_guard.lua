-- Adaptive origin-capacity signal.
--
-- The collector is deliberately outside OpenResty.  It writes a complete
-- key=value snapshot and renames it atomically.  A single worker (worker 0)
-- refreshes the snapshot into antibot_cache; request handlers only read the
-- already-parsed shared-dict values.  There is no curl, file I/O, Redis or
-- process execution on the request path.

local _M = {}
local cfg = require "antibot.core.config"

local TIMER_STARTED = false
local last_error = 0

local function conf()
    return cfg.l7_origin_guard or {}
end

local function dict()
    return ngx.shared and ngx.shared.antibot_cache
end

local function now()
    return ngx.now and ngx.now() or ngx.time()
end

local function log_error(msg)
    local t = now()
    if t - last_error < 60 then return end
    last_error = t
    ngx.log(ngx.WARN, "[origin_guard] ", msg)
end

local function number(v)
    if v == nil or tostring(v):match("^%s*$") then return nil end
    local n = tonumber(v)
    if not n or n < 0 or n ~= n then return nil end
    return n
end

local function parse(raw)
    if type(raw) ~= "string" or #raw > 4096 then
        return nil, "snapshot is empty or too large"
    end
    local out = {}
    -- Accept one-line snapshots (the collector's format) and newline-separated
    -- key/value files.  Values stop at whitespace so an extra field cannot
    -- consume the next metric.
    for k, v in raw:gmatch("([%w_]+)=([^%s\r\n]+)") do
        out[k] = v
    end

    local ts = number(out.ts)
    local busy = number(out.busy)
    local max = number(out.max)
    if not ts or not busy or not max or max <= 0 or busy > max then
        return nil, "snapshot lacks valid ts/busy/max"
    end
    local fpm_active = number(out.fpm_active)
    local fpm_max = number(out.fpm_max)
    if fpm_active and fpm_max and (fpm_max <= 0 or fpm_active > fpm_max) then
        return nil, "snapshot has invalid fpm_active/fpm_max"
    end
    out.ts = ts
    out.busy = busy
    out.max = max
    out.fpm_active = fpm_active
    out.fpm_max = fpm_max
    out.safe_capacity = number(out.safe_capacity)
    out.origin = tostring(out.origin or "unknown")
    return out
end

local function refresh()
    local c = conf()
    local path = tostring(c.snapshot_path or "/run/antibot/httpd-guard.status")
    local file, err = io.open(path, "r")
    if not file then
        log_error("cannot read " .. path .. ": " .. tostring(err))
        return false, err
    end
    local raw = file:read("*a")
    file:close()
    local snap, perr = parse(raw)
    if not snap then
        log_error("invalid snapshot: " .. tostring(perr))
        return false, perr
    end
    local d = dict()
    if not d then return false, "antibot_cache unavailable" end
    local ttl = math.max(math.floor(tonumber(c.stale_seconds) or 30) * 2, 10)
    -- One shared-dict value keeps the hot path to one get(), rather than one
    -- get per metric.  The collector's file is still the source of truth.
    local safe_origin = snap.origin:gsub("[|%s]", "_")
    local packed = table.concat({
        tostring(snap.ts), tostring(snap.busy), tostring(snap.max),
        tostring(snap.fpm_active or -1), tostring(snap.fpm_max or -1),
        tostring(snap.safe_capacity or -1), safe_origin
    }, "|")
    local ok, set_err = d:set("og:snapshot", packed, ttl)
    if not ok then
        log_error("shared-dict write failed: " .. tostring(set_err))
        return false, set_err
    end
    return true
end

local function snapshot()
    local d = dict()
    if not d then return nil end
    local packed = d:get("og:snapshot")
    local ts_raw, busy_raw, max_raw, fa_raw, fm_raw, safe_raw, origin
    if packed then
        local fields = {}
        for field in tostring(packed):gmatch("[^|]+") do
            fields[#fields + 1] = field
        end
        if #fields == 7 then
            ts_raw, busy_raw, max_raw = fields[1], fields[2], fields[3]
            fa_raw, fm_raw, safe_raw = fields[4], fields[5], fields[6]
            origin = fields[7]
        end
    end
    local ts = number(ts_raw)
    local busy = number(busy_raw)
    local max = number(max_raw)
    if not ts or not busy or not max or max <= 0 then return nil end
    local c = conf()
    if now() - ts > math.max(tonumber(c.stale_seconds) or 30, 1) then
        return nil
    end
    return {
        ts = ts, busy = busy, max = max,
        fpm_active = number(fa_raw) and (number(fa_raw) >= 0 and number(fa_raw) or nil),
        fpm_max = number(fm_raw) and (number(fm_raw) >= 0 and number(fm_raw) or nil),
        safe_capacity = number(safe_raw) and (number(safe_raw) >= 0 and number(safe_raw) or nil),
        origin = origin or "unknown",
    }
end

local function pressure(s)
    local p = s.busy / s.max
    if s.fpm_active and s.fpm_max and s.fpm_max > 0 then
        p = math.max(p, s.fpm_active / s.fpm_max)
    end
    return p
end

-- Returns a telemetry decision.  It is intentionally independent of first
-- party evidence; surge_guard applies its own keep-first-party rule before any
-- enforce action.
function _M.evaluate(ctx, inflight)
    local c = conf()
    if not c.enabled or c.mode == "off" then return false end
    local s = snapshot()
    if not s then return false end
    local p = pressure(s)
    local trigger = tonumber(c.pressure_ratio) or 0.85
    local safe = s.safe_capacity
    local limit = safe and safe > 0
        and math.max(math.floor(safe * (tonumber(c.host_share) or 0.20)), 1)
        or math.max(math.floor(tonumber(c.fallback_host_limit) or 20), 1)
    local count = tonumber(inflight) or 0
    local min_count = math.max(math.floor(tonumber(c.min_host_inflight) or limit), 1)
    -- In shadow we deliberately use a lower sampling floor.  The capacity
    -- floor is for a future enforce decision; reusing it in shadow would make
    -- an unknown FPM capacity (safe=-1 -> fallback 20) produce no candidates.
    local shadow_min = math.max(
        math.floor(tonumber(c.shadow_min_host_inflight) or 4), 1)
    local threshold = c.mode == "enforce"
        and math.max(limit, min_count) or shadow_min
    local would = p >= trigger and count >= threshold
    if ctx then
        ctx.origin_guard_seen = true
        ctx.origin_guard_pressure = p
        ctx.origin_guard_busy = s.busy
        ctx.origin_guard_max = s.max
        ctx.origin_guard_fpm_active = s.fpm_active
        ctx.origin_guard_fpm_max = s.fpm_max
        ctx.origin_guard_limit = limit
        ctx.origin_guard_threshold = threshold
        ctx.origin_guard_would = would
        ctx.origin_guard_origin = s.origin
    end
    return would
end

function _M.should_enforce()
    local c = conf()
    return c.enabled and c.mode == "enforce"
end

function _M.start()
    local c = conf()
    if not c.enabled or c.mode == "off" or TIMER_STARTED then return true end
    TIMER_STARTED = true
    local period = math.max(tonumber(c.refresh_seconds) or 5, 1)
    local ok, err = ngx.timer.every(period, function(premature)
        if premature then return end
        local ok_refresh, refresh_err = pcall(refresh)
        if not ok_refresh then
            log_error("refresh failed: " .. tostring(refresh_err))
        end
    end)
    if not ok then
        TIMER_STARTED = false
        return nil, err
    end
    -- Load once immediately in the timer context; stale/missing input remains
    -- fail-open and is visible in the error log rather than blocking startup.
    local ok_at, err_at = ngx.timer.at(0, function(premature)
        if premature then return end
        local ok_refresh, refresh_err = pcall(refresh)
        if not ok_refresh then log_error("initial refresh failed: " .. tostring(refresh_err)) end
    end)
    if not ok_at then log_error("initial timer failed: " .. tostring(err_at)) end
    ngx.log(ngx.INFO, "[origin_guard] started period=", period,
        "s mode=", tostring(c.mode))
    return true
end

_M.parse = parse
_M.snapshot = snapshot
_M.refresh = refresh

return _M
