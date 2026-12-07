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
    -- The file contains one mapping line per DirectAdmin docroot. It is read
    -- only by the worker timer, never on the request path.
    if type(raw) ~= "string" or #raw > 4 * 1024 * 1024 then
        return nil, "snapshot is empty or too large"
    end
    local out = { pools = {}, maps = {} }
    -- The collector writes one header followed by pool and docroot-map lines.
    -- Parse each line independently so repeated pool fields do not overwrite
    -- one another. Only the scoped v2 records are accepted by request code.
    local line_count = 0
    local max_lines = 10000
    for line in raw:gmatch("[^\r\n]+") do
        line_count = line_count + 1
        if line_count > max_lines then
            return nil, "snapshot has too many lines"
        end
        local fields = {}
        for k, v in line:gmatch("([%w_]+)=([^%s\r\n]+)") do
            fields[k] = v
        end
        if fields.pool_id and fields.pool_name then
            out.pools[#out.pools + 1] = fields
        elseif fields.map_docroot and fields.map_user then
            out.maps[#out.maps + 1] = fields
        else
            for k, v in pairs(fields) do out[k] = v end
        end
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
    out.fpm_pool = tostring(out.fpm_pool or "-")
    out.fpm_pools = number(out.fpm_pools) or 0
    out.fpm_unknown_active = number(out.fpm_unknown_active) or 0
    out.fpm_unknown_pools = number(out.fpm_unknown_pools) or 0
    out.fpm_state = tostring(out.fpm_state or "unknown")
    out.safe_capacity = number(out.safe_capacity)
    out.origin = tostring(out.origin or "unknown")
    for _, p in ipairs(out.pools) do
        p.pool_name = tostring(p.pool_name or "")
        p.pool_root = tostring(p.pool_root or p.pool_owner or "")
    end
    for _, m in ipairs(out.maps) do
        m.map_docroot = tostring(m.map_docroot or "")
        m.map_user = tostring(m.map_user or "")
        m.map_php_root = tostring(m.map_php_root or "-")
    end
    return out
end

local function docroot_key(root)
    root = tostring(root or "")
    if root == "" then return nil end
    if ngx.md5 then return ngx.md5(root) end
    return root:gsub("[^%w_.-]", "_")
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
    local pools_by_user = {}
    for _, p in ipairs(snap.pools) do
        local user = tostring(p.pool_name or "")
        pools_by_user[user] = pools_by_user[user] or {}
        pools_by_user[user][#pools_by_user[user] + 1] = p
    end
    local count = 0
    for _, m in ipairs(snap.maps) do
        local root, user = tostring(m.map_docroot or ""), tostring(m.map_user or "")
        local map_php_root = tostring(m.map_php_root or "-")
        local chosen
        if map_php_root ~= "ambiguous" then
          for _, p in ipairs(pools_by_user[user] or {}) do
            local same_user = tostring(p.pool_name or "") == user
            local same_root = map_php_root == "-"
                or tostring(p.pool_root or p.pool_owner or "") == map_php_root
            if same_user and same_root then
                if chosen then chosen = false; break end
                chosen = p
            end
          end
        end
        -- A missing or ambiguous DA join is deliberately omitted. It is safer
        -- to lose one telemetry sample than to assign another user's pool.
        if chosen and chosen ~= false then
            local key = docroot_key(root)
            local safe_pool = tostring(chosen.pool_id or "-"):gsub("[|%s]", "_")
            local packed = table.concat({
                "v2", tostring(snap.ts), tostring(snap.busy), tostring(snap.max),
                tostring(chosen.pool_active or -1), tostring(chosen.pool_max or -1),
                tostring(chosen.pool_safe or -1), safe_pool,
                tostring(chosen.pool_state or "unknown"), tostring(snap.fpm_pools or 0),
                tostring(snap.fpm_unknown_active or 0),
                tostring(snap.fpm_unknown_pools or 0),
                (tostring(snap.origin or "unknown"):gsub("[|%s]", "_"))
            }, "|")
            local ok, set_err = d:set("og:scope:" .. key, packed, ttl)
            if not ok then
                log_error("shared-dict write failed: " .. tostring(set_err))
                return false, set_err
            end
            count = count + 1
        end
    end
    return true, count
end

local function snapshot()
    local d = dict()
    if not d then return nil end
    local root = ngx.var and ngx.var.document_root or ""
    if not root or root == "" then return nil end
    local key = docroot_key(root)
    if not key then return nil end
    local packed = d:get("og:scope:" .. key)
    local ts_raw, busy_raw, max_raw, fa_raw, fm_raw, safe_raw, origin
    local fpm_pool, fpm_pools_raw, fpm_unknown_active_raw
    local fpm_unknown_pools_raw, fpm_state
    if packed then
        local fields = {}
        for field in tostring(packed):gmatch("[^|]+") do
            fields[#fields + 1] = field
        end
        if fields[1] == "v2" and #fields >= 12 then
            ts_raw, busy_raw, max_raw = fields[2], fields[3], fields[4]
            fa_raw, fm_raw, safe_raw = fields[5], fields[6], fields[7]
            fpm_pool, fpm_state = fields[8], fields[9]
            fpm_pools_raw, fpm_unknown_active_raw = fields[10], fields[11]
            fpm_unknown_pools_raw = fields[12]
            origin = fields[13] or "unknown"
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
        fpm_pool = fpm_pool or "-",
        fpm_pools = number(fpm_pools_raw) or 0,
        fpm_unknown_active = number(fpm_unknown_active_raw) or 0,
        fpm_unknown_pools = number(fpm_unknown_pools_raw) or 0,
        fpm_state = fpm_state or "unknown",
    }
end

local function pressure(s)
    -- Apache BusyWorkers is machine-global and therefore cannot be used for a
    -- per-host decision on DirectAdmin. Only the mapped host's FPM pool is a
    -- valid pressure signal; missing/ambiguous mapping fails open.
    if not s.fpm_active or not s.fpm_max or s.fpm_max <= 0 then return nil end
    return s.fpm_active / s.fpm_max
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
    if not p then return false end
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
        ctx.origin_guard_fpm_pool = s.fpm_pool
        ctx.origin_guard_fpm_pools = s.fpm_pools
        ctx.origin_guard_fpm_unknown_active = s.fpm_unknown_active
        ctx.origin_guard_fpm_unknown_pools = s.fpm_unknown_pools
        ctx.origin_guard_fpm_state = s.fpm_state
        ctx.origin_guard_limit = limit
        ctx.origin_guard_threshold = threshold
        ctx.origin_guard_would = would
        ctx.origin_guard_origin = s.origin
    end
    return would
end

-- Published capacity of the PHP-FPM pool mapped to THIS docroot, or nil when
-- the snapshot is missing, stale, or the DirectAdmin join was ambiguous.
--
-- This is the one number in the snapshot that is a fact about the machine
-- rather than an observation about traffic: `pm.max_children` as the pool's
-- own config declares it.  `dynamic_guard` publishes it as the `dgttpm=`
-- column and deliberately does NOT size any limit from it -- on this fleet
-- the value is 10 for every host, so deriving a threshold from it buys no
-- accuracy and hides the exceptional pool inside a multiplication.  Its
-- purpose is that when a pool really does differ, the operator sees it in the
-- log and changes the number.
--
-- Returning nil rather than a default is deliberate: "capacity unknown" must
-- never be reported as a quantity.  This is telemetry regardless; enforcing on
-- live pressure remains impossible here because `should_enforce()` is hard
-- false -- pressure has no attribution.
function _M.pool_capacity()
    local c = conf()
    if not c.enabled or c.mode == "off" then return nil end
    local s = snapshot()
    if not s then return nil end
    -- `fpm_state` is three-valued; only "pool" means the active/max figures
    -- belong to one identified pool.  "partial" and "ps_error" must not size
    -- anything -- see `antibot-origin-snapshot.sh`.
    if tostring(s.fpm_state) ~= "pool" then return nil end
    if not s.fpm_max or s.fpm_max <= 0 then return nil end
    return s.fpm_max
end

function _M.should_enforce()
    -- DirectAdmin isolates tenants in separate PHP-FPM pools.  This module's
    -- snapshot is diagnostic and must never become a cross-tenant 503 gate;
    -- route-level resource/inflight policy is the only future enforcement
    -- path. Keep the accessor for compatibility, but make the invariant hard.
    return false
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
