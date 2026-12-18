-- Generic dynamic-backend guard.
--
-- This module deliberately knows nothing about WordPress, plugins, endpoint
-- names or attack strings.  It protects four bounded behavioural axes:
--
--   1. live dynamic requests from one (docroot, source IP);
--   2. live dynamic requests from one source IP across the whole server;
--   3. many distinct dynamic paths from one (docroot, source IP), reinforced
--      by completed expensive responses;
--   4. completed upstream work per docroot and wall-clock window;
--   5. whole-node completed work with evidence-bound selective shedding;
--   6. client-aborted upstream work as telemetry only.
--   7. resource/query-shape completed work for distributed low-rate queries
--      (shadow by default; never keyed by raw query values or IP alone).
--
-- Slots are acquired only at the last common point before content/upstream and
-- released in log phase.  Static hits, subrequests and local WAF/ban/challenge
-- exits therefore never become backend occupancy.  All uncertain decisions
-- fail open.  Capacity is not reputation: this module never writes a ban or a
-- score.

local _M  = {}
local slot_helpers = require "antibot.l7.slots"
-- Forward declarations: admit() is defined before the resource-work helpers
-- below, but runs only after this module has finished loading.
local resource_work_config
local resource_work_eval
local resource_work_id
local cfg = require "antibot.core.config"
local policy = require "antibot.core.policy"
local decision = require "antibot.core.decision"
-- Read-only: only `pool_capacity()` is used, for sizing a ceiling.  This does
-- NOT make origin_guard an enforcement input -- `should_enforce()` is hard
-- false and stays that way.
local origin_guard = require "antibot.l7.origin_guard"

local last_dict_error = 0

local function conf(ctx)
    return policy.section(ctx, "dynamic_guard", cfg.dynamic_guard or {})
end

local now = slot_helpers.now

local function stat(name)
    local stats = ngx.shared and ngx.shared.antibot_stats
    if not stats then return end
    local key = "dynamic_guard:" .. name
    if not stats:incr(key, 1) then stats:add(key, 1, 86400) end
end

local function log_dict_error(where, err)
    stat("dicterr")
    local t = now()
    if t - last_dict_error >= 60 then
        last_dict_error = t
        ngx.log(ngx.ERR, "[dynamic_guard] shared-dict error at ", where,
            ": ", tostring(err or "unknown"), " (fail-open)")
    end
end

local function dictionary()
    local dict, err = slot_helpers.dictionary()
    if not dict then log_dict_error("dictionary", err) end
    return dict
end

local function digest(value)
    value = tostring(value or "")
    if ngx.md5 then return ngx.md5(value):sub(1, 16) end
    return value:gsub("[^%w_.-]", "_"):sub(1, 64)
end

local function dynamic_request(ctx)
    if not ctx or ngx.is_subrequest then return false end
    if ctx.admission_group ~= nil then
        return ctx.admission_group == "dynamic"
    end
    -- Admission normally owns the static-hit/static-miss distinction.  If it
    -- is disabled, never guess an unknown resource into a capacity verdict.
    return ctx.req_class ~= nil and ctx.req_class ~= "resource"
end

local function scope_id()
    local root = tostring(ngx.var.document_root or "")
    root = root:gsub("\\", "/"):gsub("/+$", ""):lower()
    if root ~= "" then return digest("root:" .. root) end
    -- server_name is selected by Nginx and has bounded fleet cardinality.  Raw
    -- Host is intentionally not used as a shared-dict key source.
    local host = tostring(ngx.var.server_name or "unknown"):lower()
    return digest("vhost:" .. host)
end

local function source_id(ctx)
    local ip = tostring((ctx and ctx.ip) or ngx.var.remote_addr or "")
    if ip == "" or ip == "-" then return nil end
    return digest(ip)
end

local delete_key = slot_helpers.delete_key

local increment = slot_helpers.increment

local decrement = slot_helpers.decrement

local function slot_settings(c)
    local seconds = math.max(math.floor(
        tonumber(c.slot_bucket_seconds) or 30), 1)
    local retention = math.max(math.floor(
        tonumber(c.slot_retention_seconds) or 180), seconds)
    return seconds, math.ceil(retention / seconds) + 1,
           retention + seconds + 1, retention
end

local function slot_key(base, bucket)
    return base .. ":slot:" .. tostring(bucket)
end

local function total_inflight(dict, base, c, t, current_value)
    local seconds, span = slot_settings(c)
    return slot_helpers.total_inflight(dict, base, math.floor(t / seconds),
        span, current_value, slot_key)
end

local function acquire(dict, base, axis, limit, c, t)
    local seconds, _, ttl = slot_settings(c)
    local key = slot_key(base, math.floor(t / seconds))
    local bucket_n, err = increment(dict, key, 1, ttl)
    if not bucket_n then return nil, err end
    return {
        axis = axis, key = key, base = base, limit = limit,
        count = total_inflight(dict, base, c, t, bucket_n),
    }, err
end

-- Static MISS: `req_class == "resource"` nhung tep KHONG co tren dia, nen
-- `admission` xep no vao ngan sach `dynamic` (85f7448, dong lo 3.200->100
-- req/s). Dung cho NGAN SACH — no that su den Apache/PHP. SAI cho
-- CONCURRENCY, vi mot trang thieu asset sinh hang chuc static-miss SONG SONG
-- tu mot khach that, va tran 10 bien ca trang thanh 429.
--
-- Do 02-11 tren cloud28-248 (24h): 693/733 luot `tenant_concurrency` tren
-- mhs.vn, 183/217 annasieuthisach.com, 146/158 thbvn.com, 18/27 tcare.vn deu
-- la `class=resource` + `adm_grp=dynamic`. Ba trong bon domain KHONG phai
-- Laravel, nen day la co che generic chu khong phai dac thu mot khung.
-- Doi chung: baoduongaudi.com 0/261 — nhung luot do la navigation that.
--
-- Cach sua: static-miss KHONG duoc cham hai live pool concurrency HOAC state
-- path-spray. Chi ha mode cua chinh request xuong shadow la chua du: no van
-- day state chung len, roi mot navigation that den sau se bi enforce oan.
-- Ngan sach `admission` theo host/route/IP van tinh static-miss la dynamic;
-- pressure van hoc upstream-seconds that cua no.
local function static_miss(ctx)
    return ctx ~= nil and ctx.resource_actual == false
end

local function axis_config(c, name, default_limit)
    local spec = type(c[name]) == "table" and c[name] or {}
    local mode = tostring(spec.mode or c.mode or "shadow")
    local limit = math.max(math.floor(
        tonumber(spec.limit) or default_limit), 0)
    return spec, mode, limit
end

-- Return the effective per-tenant capacity.  Cookie presence alone is not
-- evidence: the registry must recognize the cookie and the session must have
-- accumulated first-party richness.  Verified clients receive the same
-- bounded reserve.  The server_client axis is still acquired independently,
-- so this never turns into unlimited backend access.
local function tenant_capacity(ctx, spec, base_limit)
    local richness_min = tonumber(spec.first_party_richness) or 0.5
    local first_party = ctx.verified == true
        or (ctx.session_cookie_known == true
            and (tonumber(ctx.session_richness_own) or 0) >= richness_min)
    if not first_party then
        return base_limit
    end

    local reserve = math.max(math.floor(
        tonumber(spec.first_party_limit) or base_limit), 0)
    return math.max(base_limit, reserve)
end

-- Publish this docroot's PHP-FPM capacity as TELEMETRY only.
--
-- It deliberately does not size the ceiling.  `pm.max_children` is 10 for
-- every host on this fleet, so deriving the limit from it changed nothing in
-- the normal case while silently tightening below the reviewed number on any
-- smaller pool -- and the tightening also erased the first-party reserve,
-- turning a capacity-priority rule into a flat cap.  Sizing policy from a
-- figure that is constant in practice buys no accuracy and hides the one case
-- that matters inside a multiplication.
--
-- Logged as `dgttpm=` so the day a pool really differs, it appears in the log
-- and the operator changes the number, rather than the code changing policy
-- on its own with no data behind it.  nil = capacity unknown (no snapshot,
-- stale, `fpm_state ~= "pool"`, ambiguous DirectAdmin join), never zero.
local function pool_capacity()
    local ok, capacity = pcall(origin_guard.pool_capacity)
    if not ok or not capacity or capacity <= 0 then return nil end
    return capacity
end

local function path_shard(uri, shards)
    local hex = digest(uri)
    local n = tonumber(hex:sub(1, 8), 16)
    if not n and ngx.crc32_short then n = ngx.crc32_short(uri) end
    n = tonumber(n) or 0
    return n % shards
end

-- A diverse set of page-shaped targets is useful spray evidence.  The same
-- observation is normal for browser applications: editors and dashboards fan
-- out over REST/AJAX routes during one screen load.  These populations must
-- not share state; merely lowering the verdict for the current API request
-- would still let it prime a later navigation reject from the same IP.
--
-- Accept both a map (`navigation=true`) and an array (`{"navigation"}`) so a
-- compiled JSON policy can express the same bounded class set as the builtin
-- policy.  With no explicit set, preserve the safe builtin default.
local function semantic_lane(ctx, spec)
    local class = tostring((ctx and ctx.req_class) or "unknown")
    local classes = spec.enforce_classes
    local enforce_class

    if type(classes) == "table" then
        enforce_class = classes[class] == true
        if not enforce_class then
            for i = 1, #classes do
                if tostring(classes[i]) == class then
                    enforce_class = true
                    break
                end
            end
        end
    else
        enforce_class = class == "navigation" or class == "unknown"
    end

    local base_mode = tostring(spec.mode or "off")
    local mode = base_mode
    if not enforce_class and base_mode == "enforce" then
        mode = tostring(spec.other_classes_mode or "shadow")
    end
    if mode ~= "enforce" and mode ~= "shadow" and mode ~= "off" then
        mode = "shadow"
    end

    -- Navigation and unknown deliberately share one lane: changing Accept or
    -- Sec-Fetch headers must not multiply an attacker's page-spray budget.
    return enforce_class and "page" or "application", mode
end

local function observe_paths(dict, ctx, c, scope, source, t)
    local spec = type(c.path_spray) == "table" and c.path_spray or {}
    local lane, mode = semantic_lane(ctx, spec)
    ctx.dynamic_path_lane = lane
    ctx.dynamic_path_mode = mode
    if mode == "off" then return false end

    local window = math.max(math.floor(tonumber(spec.window) or 10), 1)
    local bucket = math.floor(t / window)
    local ttl = window * 2 + 2
    local base = "dg:path:" .. scope .. ":" .. source .. ":" .. lane .. ":"
        .. tostring(bucket)
    local hits, hit_err = increment(dict, base .. ":hits", 1, ttl)
    if not hits then
        ctx.dynamic_guard_degraded = true
        log_dict_error("path_hits", hit_err)
        return false
    end

    local shards = math.max(math.min(math.floor(
        tonumber(spec.shards) or 32), 64), 8)
    local uri = tostring(ngx.var.uri or (ctx.req and ctx.req.uri) or "/")
    local shard = path_shard(uri, shards)
    local distinct_key = base .. ":distinct"
    local distinct = tonumber(dict:get(distinct_key)) or 0
    if distinct < shards then
        local added, add_err = dict:add(
            base .. ":seen:" .. tostring(shard), 1, ttl)
        if added then
            local n, nerr = increment(dict, distinct_key, 1, ttl)
            if n then
                distinct = n
            else
                ctx.dynamic_guard_degraded = true
                log_dict_error("path_distinct", nerr)
            end
        elseif add_err ~= "exists" then
            ctx.dynamic_guard_degraded = true
            log_dict_error("path_seen", add_err)
        end
    end

    -- Cost is source/docroot scoped with an idle TTL rather than tied to the
    -- request-start bucket.  A request that takes longer than `window` seconds
    -- must still reinforce the next path; binding cost to its completion
    -- bucket would separate the two halves precisely for the expensive cases.
    local costly_key = "dg:path:" .. scope .. ":" .. source .. ":" .. lane
        .. ":costly_recent"
    local costly = tonumber(dict:get(costly_key)) or 0
    local min_hits = math.max(math.floor(tonumber(spec.min_hits) or 12), 2)
    local min_paths = math.max(math.floor(tonumber(spec.min_paths) or 8), 2)
    local min_costly = math.max(math.floor(tonumber(spec.min_costly) or 2), 1)
    ctx.dynamic_path_hits = hits
    ctx.dynamic_path_distinct = distinct
    ctx.dynamic_path_costly = costly
    ctx.dynamic_path_hit_limit = min_hits
    ctx.dynamic_path_distinct_limit = min_paths
    ctx.dynamic_path_costly_limit = min_costly
    ctx.dynamic_path_cost_key = costly_key
    local candidate = hits >= min_hits and distinct >= min_paths
        and costly >= min_costly
    ctx.dynamic_path_candidate = candidate
    return candidate
end

-- Measure query-bearing hits and distinct query fingerprints.  The query is
-- never parsed into a framework/parameter vocabulary and never retained:
-- only a bounded hash-shard number is used.  There is deliberately no
-- candidate or verdict here.  One attack incident proves that this axis is
-- useful, but not where legitimate filter/search traffic sits on p95/p99.
local function bounded_query_material(raw, max_bytes)
    raw = tostring(raw or "")
    if raw == "" then return nil end
    max_bytes = math.max(math.min(math.floor(
        tonumber(max_bytes) or 2048), 8192), 128)
    if #raw <= max_bytes then return raw end
    local half = math.floor((max_bytes - 24) / 2)
    return raw:sub(1, half) .. ":" .. tostring(#raw) .. ":"
        .. raw:sub(-half)
end

local function query_source(ctx, fallback)
    -- Prefer the signed host-bound actor only when the client PRESENTED it.
    -- `actor_issued_id` from this response is telemetry and must never become
    -- a subject.  This keeps office/CGNAT users separate without letting an
    -- attacker supply an arbitrary key.
    local actor = ctx and ctx.actor_id
    if ctx and ctx.actor_presented == true and ctx.actor_valid == true
       and type(actor) == "string" and #actor == 32
       and actor:match("^[0-9a-f]+$") then
        return digest("actor:" .. actor), "actor"
    end

    -- Label aggregate/shared populations so their distribution can be split
    -- from direct clients during analysis. Aggregate sources remain observation
    -- only: a shared edge is not a client for selective enforcement.
    local collective = ctx and (ctx.ip_is_aggregate == true
        or ctx.ip_shared_verified == true)
    return fallback, collective and "aggregate" or "ip"
end

local function observe_query_churn(dict, ctx, c, scope, source, t)
    local spec = type(c.query_churn) == "table" and c.query_churn or {}
    local lane, mode = semantic_lane(ctx, spec)
    local query_id, source_kind = query_source(ctx, source)
    ctx.dynamic_query_lane = lane
    ctx.dynamic_query_mode = mode
    ctx.dynamic_query_source_kind = source_kind
    if mode == "off" then return false end

    local method = tostring(ngx.var.request_method
        or (ctx.req and ctx.req.method) or "GET"):upper()
    if method ~= "GET" and method ~= "HEAD" then return false end

    local material = bounded_query_material(
        ngx.var.args, spec.max_query_bytes)
    if not material then return false end

    local window = math.max(math.floor(tonumber(spec.window) or 10), 1)
    local bucket = math.floor(t / window)
    local min_queries = math.max(math.floor(
        tonumber(spec.min_queries) or 10), 1)
    local min_buckets = math.max(math.floor(
        tonumber(spec.min_buckets) or 3), 1)
    -- Keep enough completed buckets to measure persistence, but cap the
    -- retention so a malformed policy cannot turn this into an unbounded
    -- shared-dict population.
    min_buckets = math.min(min_buckets, 12)
    local ttl = window * (min_buckets + 1) + 2
    local base = "dg:query:" .. scope .. ":" .. query_id .. ":" .. lane
        .. ":" .. tostring(bucket)
    local hits, hit_err = increment(dict, base .. ":hits", 1, ttl)
    if not hits then
        ctx.dynamic_guard_degraded = true
        log_dict_error("query_hits", hit_err)
        return false
    end

    local query_shards = math.max(math.min(math.floor(
        tonumber(spec.query_shards) or 64), 128), 8)
    local query_shard = path_shard(material, query_shards)
    local query_key = base .. ":queries"
    local queries = tonumber(dict:get(query_key)) or 0
    if queries < query_shards then
        local added, add_err = dict:add(
            base .. ":qseen:" .. tostring(query_shard), 1, ttl)
        if added then
            local n, nerr = increment(dict, query_key, 1, ttl)
            if n then
                queries = n
            else
                ctx.dynamic_guard_degraded = true
                log_dict_error("query_distinct", nerr)
            end
        elseif add_err ~= "exists" then
            ctx.dynamic_guard_degraded = true
            log_dict_error("query_seen", add_err)
        end
    end

    ctx.dynamic_query_observed = true
    ctx.query_churn_hits = hits
    ctx.query_churn_distinct = queries

    -- Raw candidate telemetry.  A bucket is evidence when it has at least
    -- min_queries distinct query shards. Count the current bucket and the
    -- immediately preceding buckets; no URI/parameter vocabulary is retained.
    -- A separate selective gate below may promote only a dominant, populated
    -- page source to a short 429.
    local bucket_count = 0
    for back = 0, min_buckets - 1 do
        local prior = bucket - back
        local prior_key = "dg:query:" .. scope .. ":" .. query_id .. ":"
            .. lane .. ":" .. tostring(prior) .. ":queries"
        local prior_queries = tonumber(dict:get(prior_key)) or 0
        if prior_queries >= min_queries then bucket_count = bucket_count + 1 end
    end
    local richness = tonumber(ctx.session_richness_own) or 0
    local exempt_richness = tonumber(spec.exempt_richness) or 0.5
    local exclusive = richness < exempt_richness
    -- The denominator is deliberately docroot/lane/bucket-wide: qcr means
    -- "what share of this domain's query traffic belongs to this source", not
    -- "what share of this source is exclusive".  The numerator remains
    -- source-local so two sources can be compared in the same bucket.
    local eligible_key = "dg:query:" .. scope .. ":" .. lane .. ":"
        .. tostring(bucket) .. ":srcall"
    local exclusive_key = base .. ":exclusive"
    local eligible = increment(dict, eligible_key, 1, ttl)
    local exclusive_count = tonumber(dict:get(exclusive_key)) or 0
    if exclusive then
        local n = increment(dict, exclusive_key, 1, ttl)
        if n then exclusive_count = n end
    end
    ctx.query_churn_bucket_count = bucket_count
    ctx.query_churn_exclusive = exclusive
    local eligible_num = tonumber(eligible)
    local exclusive_ratio = eligible_num and eligible_num > 0
        and (exclusive_count / eligible_num) or nil
    ctx.query_churn_exclusive_ratio = exclusive_ratio
    local candidate = queries >= min_queries
        and bucket_count >= min_buckets
        and exclusive
    local min_eligible = math.max(math.floor(
        tonumber(spec.min_eligible) or 20), 1)
    local min_ratio = tonumber(spec.min_exclusive_ratio) or 0.70
    if min_ratio < 0 then min_ratio = 0 end
    if min_ratio > 1 then min_ratio = 1 end
    local selective = candidate
        and ctx.ip_is_aggregate ~= true
        and eligible_num ~= nil
        and eligible_num >= min_eligible
        and exclusive_ratio ~= nil
        and exclusive_ratio >= min_ratio
        and lane == "page"
        and ctx.actor_presented ~= true
        and ctx.verified ~= true
    -- Keep the pre-candidate shape nil (as qch/qcd do for non-query traffic)
    -- so callers can distinguish "not a candidate" from an observed false
    -- verdict.  The logger emits qcw=false for both cases intentionally.
    ctx.dynamic_query_candidate = candidate and true or nil
    ctx.dynamic_query_would_reject = candidate and true or nil
    ctx.dynamic_query_selective_candidate = selective and true or nil
    ctx.dynamic_query_selective_would = selective
        and tostring(spec.selective_mode or "shadow") == "enforce"
        or false
    return false
end

-- A request-target is one URI.  A second absolute HTTP target serialized into
-- its path after whitespace/comma is a protocol-shape anomaly independent of
-- CMS, extension, locale or today's attack token.  Decode only structural
-- bytes, at most twice; never perform a general URI decode or retain the value.
local function observe_uri_integrity(ctx, c)
    local spec = type(c.uri_integrity) == "table" and c.uri_integrity or {}
    local mode = tostring(spec.mode or "off")
    ctx.dynamic_uri_mode = mode
    if mode == "off" then return false, mode end

    local raw = tostring(ngx.var.request_uri
        or ngx.var.uri or (ctx.req and ctx.req.uri) or "/")
    raw = raw:match("^([^?]*)") or raw
    local value = raw:lower()
    local function structural_decode(s)
        return (s:gsub("%%(%x%x)", function(hex)
            local n = tonumber(hex, 16)
            if n == 0x09 or n == 0x0a or n == 0x0d or n == 0x20
               or n == 0x2c or n == 0x2f or n == 0x3a
               or n == 0x25 then
                return string.char(n)
            end
            return "%" .. hex
        end))
    end
    value = structural_decode(structural_decode(value))
    local invalid = value:find("[%s,]https?://") ~= nil
    if invalid then
        ctx.dynamic_uri_shape = "second_absolute_target"
    else
        ctx.dynamic_uri_shape = "ok"
    end
    return invalid, mode
end

local function pressure_config(c)
    local spec = type(c.pressure) == "table" and c.pressure or {}
    return spec, tostring(spec.mode or "off")
end

local function server_pressure_config(c)
    local spec = type(c.server_pressure) == "table"
        and c.server_pressure or {}
    return spec, tostring(spec.mode or "off")
end

local function aborted_pressure_config(c)
    local spec = type(c.aborted_pressure) == "table"
        and c.aborted_pressure or {}
    return spec, spec.enabled == true
end

local function pressure_keys(scope)
    return "dg:pressure:" .. scope
end

local function server_pressure_keys()
    return "dg:server_pressure"
end

local function aborted_pressure_keys(scope)
    return "dg:aborted:" .. scope
end

local function read_pressure(dict, ctx, c, scope, t, _acquire_probe)
    local spec, mode = pressure_config(c)
    ctx.dynamic_pressure_mode = mode
    ctx.dynamic_pressure_policy = tostring(spec.policy or "blanket")
    if mode == "off" then return false end
    local base = pressure_keys(scope)
    local until_at = tonumber(dict:get(base .. ":open_until"))
    if not until_at then return false end

    if t < until_at then
        ctx.dynamic_pressure_open = true
        ctx.dynamic_pressure_until = until_at
        ctx.dynamic_pressure_would_reject = true
        return true
    end

    -- Cohort identity does not exist in the early hook.  Late-admit elects a
    -- probe per contributing cohort; a global probe would let one unrelated
    -- request decide recovery for every traffic family on the docroot.
    ctx.dynamic_pressure_open = true
    ctx.dynamic_pressure_until = until_at
    ctx.dynamic_pressure_half_open = true
    return false
end

local function read_server_pressure(dict, ctx, c, t)
    local spec, mode = server_pressure_config(c)
    ctx.dynamic_server_pressure_mode = mode
    ctx.dynamic_server_pressure_policy = tostring(spec.policy or "cohort")
    if mode == "off" then return false end
    local until_at = tonumber(dict:get(
        server_pressure_keys() .. ":open_until"))
    if not until_at or t >= until_at then
        ctx.dynamic_server_pressure_open = false
        return false
    end
    ctx.dynamic_server_pressure_open = true
    ctx.dynamic_server_pressure_until = until_at
    return true
end

local function pressure_automation(ctx)
    return ctx.automation_observed == true
        or ctx.automation_claimed == true
        or ctx.automation_meter_claimed == true
        or ctx.good_bot_claimed == true
        or ctx.good_bot_verified == true
end

local function length_bucket(n)
    if n <= 3 then return "s" end
    if n <= 8 then return "m" end
    if n <= 16 then return "l" end
    return "x"
end

local function segment_shape(segment)
    local value = tostring(segment or ""):lower()
    local ext = value:match("%.([%w]+)$")
    if ext and #ext > 8 then ext = "long" end
    local core = ext and value:sub(1, #value - #ext - 1) or value
    local kind
    if core:match("^%d+$") then
        kind = "n"
    elseif core:match("^%x+$") and core:match("%d") then
        kind = "h"
    elseif core:match("^[a-z]+$") then
        kind = "a"
    elseif core:match("^[a-z0-9_-]+$") then
        kind = "w"
    else
        kind = "m"
    end
    return kind .. length_bucket(#core) .. "." .. tostring(ext or "-")
end

local function query_shape(ctx)
    local args = ngx.var.args
    if args == nil then
        args = tostring((ctx.req and ctx.req.uri) or ""):match("%?(.*)$")
    end
    if not args or args == "" then return "-" end
    local keys, overflow = {}, false
    for field in tostring(args):gmatch("[^&;]+") do
        local key = (field:match("^([^=]+)") or ""):lower()
        key = key:gsub("%%[%x][%x]", "_"):gsub("[^%w_.-]", "_")
        if key ~= "" then
            if #keys < 8 then
                keys[#keys + 1] = key:sub(1, 32)
            else
                overflow = true
                break
            end
        end
    end
    table.sort(keys)
    return digest(table.concat(keys, ",") .. (overflow and ",+" or ""))
end

local function request_shape(ctx)
    local uri = tostring(ngx.var.uri
        or (ctx.req and ctx.req.uri) or "/")
    uri = (uri:match("^([^?]*)") or uri):lower()
    local parts, count = {}, 0
    for segment in uri:gmatch("[^/]+") do
        count = count + 1
        if #parts < 6 then parts[#parts + 1] = segment_shape(segment) end
    end
    if count > #parts then parts[#parts + 1] = "+" end
    if #parts == 0 then parts[1] = "root" end
    local method = tostring(ngx.var.request_method
        or (ctx.req and ctx.req.method) or "GET"):upper()
    return table.concat({
        method,
        tostring(ctx.req_class or "unknown"),
        tostring(ctx.admission_group or "dynamic"),
        table.concat(parts, "/"),
        query_shape(ctx),
    }, "|")
end

local function client_shape(ctx)
    local ja3 = tostring(ctx.ja3 or "")
    local transport
    if ja3 ~= "" and ja3 ~= "-" then
        transport = "j:" .. ja3
    else
        local ua = tostring(ctx.ua or ngx.var.http_user_agent or ""):lower()
        -- Browser patch/minor versions are churn, not new clients.  Keep the
        -- product grammar but erase numeric runs before hashing.
        ua = ua:gsub("%d+", "#"):sub(1, 192)
        transport = "u:" .. digest(ua)
    end
    return table.concat({
        tostring(ctx.device_type or "unknown"),
        transport,
        tostring((ctx.req and ctx.req.proto) or ngx.var.server_protocol or "-"),
    }, "|")
end

local function pressure_cohort(ctx)
    if ctx.dynamic_pressure_cohort_id then
        return ctx.dynamic_pressure_cohort_id,
               ctx.dynamic_pressure_cohort_kind
    end
    local kind, signature
    if pressure_automation(ctx) then
        -- Multiple crawler principals can jointly exhaust a tenant without
        -- any one principal crossing a rate limit.  They share the automation
        -- capacity lane, but only while that lane itself has measured work.
        kind, signature = "automation", "automation"
    else
        kind = "shape"
        signature = request_shape(ctx) .. "|" .. client_shape(ctx)
    end
    local id = digest("cohort:" .. kind .. ":" .. signature)
    ctx.dynamic_pressure_cohort_kind = kind
    ctx.dynamic_pressure_cohort_id = id
    return id, kind
end

local function pressure_cohort_base(base, id)
    return base .. ":c:" .. tostring(id)
end

-- Server-wide automation attribution must remain principal-specific.  The old
-- fixed-window server axis demonstrated why: one aggressive vendor made quiet
-- Claude/Perplexity traffic inherit its overload.  Weak self-claims share one
-- unverified lane; evidence-backed identities get independent lanes.
local function server_pressure_cohort(ctx)
    if ctx.dynamic_server_pressure_cohort_id then
        return ctx.dynamic_server_pressure_cohort_id,
               ctx.dynamic_server_pressure_cohort_kind
    end

    local kind, signature
    if pressure_automation(ctx) then
        kind = "automation"
        local principal = tostring(ctx.automation_principal
            or ctx.good_bot_name or ""):lower()
        local evidence_bound = ctx.good_bot_verified == true
            or (ctx.automation_tier == "operator"
                and ctx.operator_network_verified == true)
            or (ctx.automation_tier == "cloud_automation"
                and ctx.automation_proof == "contact_cloud_ptr")
        if evidence_bound and principal ~= "" and principal ~= "-" then
            signature = "principal:" .. principal
        else
            signature = "unverified_automation"
        end
    else
        kind = "shape"
        signature = request_shape(ctx) .. "|" .. client_shape(ctx)
    end

    local id = digest("server-cohort:" .. kind .. ":" .. signature)
    ctx.dynamic_server_pressure_cohort_kind = kind
    ctx.dynamic_server_pressure_cohort_id = id
    return id, kind
end

local function server_pressure_select(dict, ctx, c)
    local spec, mode = server_pressure_config(c)
    ctx.dynamic_server_pressure_mode = mode
    ctx.dynamic_server_pressure_policy = tostring(spec.policy or "cohort")
    if mode == "off" or not ctx.dynamic_server_pressure_open then return false end

    local id, kind = server_pressure_cohort(ctx)
    local base = server_pressure_keys()
    local cohort_base = pressure_cohort_base(base, id)
    local hot_work = tonumber(dict:get(cohort_base .. ":hot"))
    local hot_n = tonumber(dict:get(cohort_base .. ":hot_n"))
    local open_work = tonumber(dict:get(base .. ":open_work"))
    local min_share = math.max(math.min(
        tonumber(spec.cohort_min_share) or 0.15, 1), 0)
    local share = hot_work and open_work and open_work > 0
        and hot_work / open_work or 0
    local match = hot_work ~= nil and hot_n ~= nil
        and open_work ~= nil and share >= min_share

    ctx.dynamic_server_pressure_cohort_hot_work = hot_work
    ctx.dynamic_server_pressure_cohort_samples = hot_n
    ctx.dynamic_server_pressure_cohort_share = share
    ctx.dynamic_server_pressure_cohort_match = match
    ctx.dynamic_server_pressure_attributed = match

    if not match then
        ctx.dynamic_server_pressure_disposition = "keep_normal"
        return false
    end

    -- Server pressure can never spend a finite reserve belonging to an
    -- unrelated tenant.  Explicit policy and strong first-party state are
    -- unconditional keep paths on this cross-site axis.
    local richness = tonumber(ctx.session_richness_own) or 0
    local first_party = ctx.verified == true
        or (ctx.session_cookie_known == true
            and richness >= (tonumber(spec.first_party_richness) or 0.5))
    if ctx.whitelisted == true then
        ctx.dynamic_server_pressure_disposition = "keep_whitelist"
        return false
    end
    if first_party then
        ctx.dynamic_server_pressure_disposition = "keep_first_party"
        return false
    end

    ctx.dynamic_server_pressure_would_reject = true
    ctx.dynamic_server_pressure_selective_candidate = true
    ctx.dynamic_server_pressure_disposition = kind == "automation"
        and "shed_incident_automation" or "shed_incident_cohort"
    return true
end

-- Pressure detects an incident; measured cohort contribution decides who is
-- shed.  A docroot-wide overload is never authority to reject an unrelated
-- first visitor.  Cohorts contain no IP, raw URI, query value or CMS token.
local function pressure_select(dict, ctx, c, scope, t, slots)
    local spec = type(c.pressure) == "table" and c.pressure or {}
    local policy = tostring(spec.policy or "blanket")
    ctx.dynamic_pressure_policy = policy

    if not ctx.dynamic_pressure_open then return false end
    if policy == "blanket" and ctx.dynamic_pressure_would_reject then
        ctx.dynamic_pressure_disposition = "shed_all"
        ctx.dynamic_pressure_selective_candidate = true
        return true
    end
    if policy ~= "cohort" then
        ctx.dynamic_pressure_disposition = "keep_policy"
        return false
    end

    local id, kind = pressure_cohort(ctx)
    local base = pressure_keys(scope)
    local cohort_base = pressure_cohort_base(base, id)
    local hot_work = tonumber(dict:get(cohort_base .. ":hot"))
    local hot_n = tonumber(dict:get(cohort_base .. ":hot_n"))
    local open_work = tonumber(dict:get(base .. ":open_work"))
    local min_share = math.max(math.min(
        tonumber(spec.cohort_min_share) or 0.15, 1), 0)
    local share = hot_work and open_work and open_work > 0
        and (hot_work / open_work) or 0
    local cohort_candidate = hot_work ~= nil and hot_n ~= nil
    local match = cohort_candidate
        and open_work ~= nil and share >= min_share
    ctx.dynamic_pressure_cohort_hot_work = hot_work
    ctx.dynamic_pressure_cohort_samples = hot_n
    ctx.dynamic_pressure_cohort_share = share
    ctx.dynamic_pressure_cohort_candidate = cohort_candidate
    ctx.dynamic_pressure_cohort_match = match
    ctx.dynamic_pressure_attributed = match

    if not match then
        ctx.dynamic_pressure_disposition = "keep_normal"
        return false
    end

    -- After the global hold, each contributing cohort owns its probe lease.
    -- Unrelated traffic never consumes it and never decides recovery for it.
    if ctx.dynamic_pressure_half_open then
        local probe_ttl = math.max(tonumber(spec.probe_timeout) or 10, 1)
        local acquired, err = dict:add(cohort_base .. ":probe", 1, probe_ttl)
        if acquired then
            ctx.dynamic_pressure_probe = true
            ctx.dynamic_pressure_probe_cohort = id
            ctx.dynamic_pressure_half_open = false
            ctx.dynamic_pressure_disposition = "probe"
            return false
        end
        if err ~= "exists" then
            ctx.dynamic_guard_degraded = true
            ctx.dynamic_pressure_degraded = true
            ctx.dynamic_pressure_disposition = "keep_degraded"
            log_dict_error("pressure_cohort_probe", err)
            return false
        end
        ctx.dynamic_pressure_disposition = "shed_incident_wait"
        ctx.dynamic_pressure_selective_candidate = true
        return true
    end

    if not ctx.dynamic_pressure_would_reject then
        ctx.dynamic_pressure_disposition = "keep_normal"
        return false
    end

    -- Explicit operator policy (including internal callbacks) wins over the
    -- incident scheduler.  This is deliberately narrower than any Cookie.
    if ctx.whitelisted == true then
        ctx.dynamic_pressure_disposition = "keep_whitelist"
        return false
    end

    -- Verified crawlers are legitimate identities, but they are still
    -- automation and must yield while a tenant is consuming extreme backend
    -- work.  No vendor/principal name is needed here.
    if pressure_automation(ctx) then
        ctx.dynamic_pressure_disposition = "shed_incident_automation"
        ctx.dynamic_pressure_selective_candidate = true
        return true
    end

    local verified = ctx.verified == true
    local richness = tonumber(ctx.session_richness_own) or 0
    local first_party = ctx.session_cookie_known == true
        and richness >= (tonumber(spec.first_party_richness) or 0.5)
    if not verified and not first_party then
        ctx.dynamic_pressure_disposition = "shed_incident"
        ctx.dynamic_pressure_selective_candidate = true
        return true
    end

    local reserve = math.max(math.floor(
        tonumber(spec.first_party_reserve) or 4), 0)
    ctx.dynamic_pressure_reserve_limit = reserve
    if reserve <= 0 then
        ctx.dynamic_pressure_disposition = "shed_reserve"
        ctx.dynamic_pressure_selective_candidate = true
        return true
    end

    local slot, err = acquire(dict, pressure_keys(scope) .. ":priority",
        "pressure_reserve", reserve, c, t)
    if not slot then
        -- An uncertain capacity read must not lock out an authenticated user.
        ctx.dynamic_guard_degraded = true
        ctx.dynamic_pressure_degraded = true
        ctx.dynamic_pressure_disposition = "keep_degraded"
        log_dict_error("pressure_reserve", err)
        return false
    end
    slots[#slots + 1] = slot
    ctx.dynamic_pressure_reserve_inflight = slot.count
    if err then
        ctx.dynamic_guard_degraded = true
        ctx.dynamic_pressure_degraded = true
        ctx.dynamic_pressure_disposition = "keep_degraded"
        log_dict_error("pressure_reserve_ttl", err)
        return false
    end
    if slot.count > reserve then
        ctx.dynamic_pressure_disposition = "shed_reserve"
        ctx.dynamic_pressure_selective_candidate = true
        return true
    end

    ctx.dynamic_pressure_disposition = verified
        and "keep_verified" or "keep_first_party"
    return false
end

local function reject(ctx, c, cause, status)
    status = tonumber(status) or tonumber(c.status) or 429
    ctx.dynamic_guard_rejected = true
    ctx.action = "throttled"
    ctx.action_reason = "dynamic_guard:" .. tostring(cause)
    local security = cause == "uri_integrity" or cause == "path_spray"
    -- The cause names here are the ones `add()` emits, not the config key
    -- names: `tenant_concurrency`, not `tenant_client`.  An earlier version
    -- compared against the config keys, so every concurrency cause silently
    -- fell through to "docroot" and lost the per-source distinction.
    local scope = cause == "resource_work_budget" and "resource"
        or (cause == "server_pressure" and "server"
        or (cause == "server_concurrency" and "server_ip"
        or (cause == "tenant_concurrency" and "docroot_ip" or "docroot")))
    -- `tenant_total_concurrency` and `auth_total_concurrency` both belong to
    -- the whole docroot, so their subject is the docroot scope.  Falling
    -- through to `ctx.ip` would publish a capacity decision about a site under
    -- the name of one address, and a later consumer reading the ledger would
    -- count it as a per-IP verdict.
    local subject = (cause == "resource_work_budget"
        and (tostring(ctx.dynamic_guard_scope) .. ":" .. tostring(ctx.resource_work_id)))
        or ((cause == "tenant_total_concurrency"
             or cause == "auth_total_concurrency") and ctx.dynamic_guard_scope)
        or ctx.dynamic_server_pressure_cohort_id
        or ctx.endpoint_scope or ctx.ip
    decision.set(ctx, {
        kind = security and "security" or "capacity",
        source = "dynamic_guard", rule = cause,
        mode = "enforce", scope = scope,
        subject = subject,
        upstream = false,
    })
    if status == 429 or status == 503 then
        local retry_after = c.retry_after or 3
        if cause == "query_churn" then
            retry_after = (c.query_churn or {}).selective_retry_after or retry_after
        end
        if cause == "resource_work_budget"
           and type(c.resource_work_budget) == "table" then
            retry_after = c.resource_work_budget.retry_after or retry_after
        end
        if cause == "tenant_total_concurrency"
           and type(c.tenant_total) == "table" then
            retry_after = c.tenant_total.retry_after or retry_after
        end
        if cause == "auth_total_concurrency"
           and type(c.auth_total) == "table" then
            retry_after = c.auth_total.retry_after or retry_after
        end
        ngx.header["Retry-After"] = tostring(retry_after)
    end
    ngx.header["Cache-Control"] = "no-store"
    ngx.status = status
    ngx.say(status == 503 and "Service temporarily unavailable."
        or (status == 400 and "Bad request."
        or "Too many dynamic requests. Please retry later."))
    ngx.exit(status)
    return false, true
end

function _M.before(ctx)
    local c = conf(ctx)
    if not c.enabled or tostring(c.mode or "off") == "off"
       or not dynamic_request(ctx) then return true, false end

    local dict = dictionary()
    if not dict then
        ctx.dynamic_guard_degraded = true
        return true, false
    end
    local scope = scope_id()
    ctx.dynamic_guard_scope = scope
    -- Detection has not run yet, so this hook cannot distinguish automation,
    -- a verified human or a first-party session.  It only exposes breaker
    -- state; late-admit is the sole authority for selective shedding.
    read_pressure(dict, ctx, c, scope, now(), false)
    read_server_pressure(dict, ctx, c, now())
    return true, false
end

function _M.admit(ctx)
    local c = conf(ctx)
    if not c.enabled or tostring(c.mode or "off") == "off"
       or not dynamic_request(ctx) then return true, false end
    if ctx.dynamic_guard_admitted and not ctx.dynamic_guard_released then
        return true, false
    end

    local source = source_id(ctx)
    if not source then return true, false end
    local dict = dictionary()
    if not dict then
        ctx.dynamic_guard_degraded = true
        return true, false
    end

    local t = now()
    local scope = ctx.dynamic_guard_scope or scope_id()
    ctx.dynamic_guard_scope = scope
    local tenant_spec, tenant_mode, tenant_limit =
        axis_config(c, "tenant_client", 8)
    local _, server_mode, server_limit =
        axis_config(c, "server_client", 16)
    tenant_limit = tenant_capacity(ctx, tenant_spec, tenant_limit)
    -- Total live work on this docroot, independent of who is calling.  Both
    -- axes above key on the source, so a campaign at one request per address
    -- never reaches either limit while still filling the PHP pool.
    local total_spec, total_mode, total_limit =
        axis_config(c, "tenant_total", 40)
    total_limit = tenant_capacity(ctx, total_spec, total_limit)
    -- Telemetry only -- it does not touch `total_limit`.  See `pool_capacity`.
    ctx.dynamic_total_pool_max = pool_capacity()
    -- Auth surface on this docroot, independent of who is calling.  A strict
    -- subset of `tenant_total`: every request counted here also holds a
    -- `dg:total` slot, so the two ceilings compose rather than compete.
    --
    -- It exists because `tenant_total` sized for a whole site (40) is far too
    -- loose for its login surface.  Measured 08-12-2026 on cloud186-126:
    -- 49,867 requests in 24h over this surface on one docroot, 31,272
    -- upstream-seconds, while `rate.ip.auth_endpoint` (short=30) and every
    -- other IP-keyed axis read `1/30` -- the campaign arrived at roughly one
    -- request per address, exactly the shape that defeats a source key.
    --
    -- `ctx.auth_surface` comes from `req_classifier` and is WIDER than
    -- `req_class == "auth_endpoint"`: it drops the POST gate, because a GET
    -- that renders a login form occupies the same PHP worker.  Scoring is
    -- untouched.
    local auth_spec, auth_mode, auth_limit =
        axis_config(c, "auth_total", 12)
    auth_limit = tenant_capacity(ctx, auth_spec, auth_limit)
    ctx.dynamic_guard_mode = tostring(c.mode or "shadow")
    ctx.dynamic_tenant_mode = tenant_mode
    ctx.dynamic_server_mode = server_mode
    ctx.dynamic_total_mode = total_mode
    ctx.dynamic_tenant_limit = tenant_limit
    ctx.dynamic_server_limit = server_limit
    ctx.dynamic_total_limit = total_limit
    ctx.dynamic_auth_mode = auth_mode
    ctx.dynamic_auth_limit = auth_limit
    ctx.dynamic_auth_surface = ctx.auth_surface == true

    -- Khong acquire vao pool co quyen enforce neu request sap internal-redirect
    -- qua `@static_backend`. Ngoai nguy co mat `ngx.ctx`/duong release, ngay ca
    -- khi release van dung thi mot fan-out asset loi hop le cung khong duoc phep
    -- lam navigation ke tiep ke thua count. `enforce` la cong tac rollback co
    -- chu dich; moi gia tri khac deu giu hotfix an toan.
    local miss_bypass = static_miss(ctx)
        and c.static_miss_concurrency ~= "enforce"
    if miss_bypass then ctx.dynamic_guard_static_miss_bypass = true end
    local client_bypass = miss_bypass or ctx.ip_is_aggregate == true

    local slots = {}
    local degraded = false
    local tenant_slot, server_slot, total_slot, auth_slot, err
    if not client_bypass and tenant_mode ~= "off" and tenant_limit > 0 then
        tenant_slot, err = acquire(dict,
            "dg:tenant:" .. scope .. ":" .. source,
            "tenant", tenant_limit, c, t)
        if not tenant_slot then
            ctx.dynamic_guard_degraded = true
            log_dict_error("tenant_admit", err)
            return true, false
        end
        slots[#slots + 1] = tenant_slot
        if err then degraded = true; log_dict_error("tenant_ttl", err) end
    end

    if not client_bypass and server_mode ~= "off" and server_limit > 0 then
        server_slot, err = acquire(dict,
            "dg:server:" .. source, "server", server_limit, c, t)
        if not server_slot then
            -- A broken second axis must not leave a live first-axis slot.
            local _, _, ttl = slot_settings(c)
            for i = #slots, 1, -1 do decrement(dict, slots[i].key, ttl) end
            ctx.dynamic_guard_degraded = true
            log_dict_error("server_admit", err)
            return true, false
        end
        slots[#slots + 1] = server_slot
        if err then degraded = true; log_dict_error("server_ttl", err) end
    end

    -- Keyed on the docroot alone.  `source` is deliberately absent: this is the
    -- only axis a per-address campaign cannot fragment.
    if not miss_bypass and total_mode ~= "off" and total_limit > 0 then
        total_slot, err = acquire(dict,
            "dg:total:" .. scope, "tenant_total", total_limit, c, t)
        if not total_slot then
            local _, _, ttl = slot_settings(c)
            for i = #slots, 1, -1 do decrement(dict, slots[i].key, ttl) end
            ctx.dynamic_guard_degraded = true
            log_dict_error("total_admit", err)
            return true, false
        end
        slots[#slots + 1] = total_slot
        if err then degraded = true; log_dict_error("total_ttl", err) end
    end

    -- Keyed on the docroot alone, like `dg:total`.  `source` is deliberately
    -- absent -- that is the whole point: a per-address campaign fragments
    -- every source key but cannot fragment a sum.
    --
    -- Gated on `ctx.auth_surface`, so a docroot with no auth traffic never
    -- creates this key.  Ordering after `dg:total` keeps the rollback loop
    -- below correct: `slots` is unwound in reverse, so a failure here releases
    -- the three slots already held.
    if not miss_bypass and auth_mode ~= "off" and auth_limit > 0
       and ctx.auth_surface == true then
        auth_slot, err = acquire(dict,
            "dg:auth:" .. scope, "auth_total", auth_limit, c, t)
        if not auth_slot then
            local _, _, ttl = slot_settings(c)
            for i = #slots, 1, -1 do decrement(dict, slots[i].key, ttl) end
            ctx.dynamic_guard_degraded = true
            log_dict_error("auth_admit", err)
            return true, false
        end
        slots[#slots + 1] = auth_slot
        if err then degraded = true; log_dict_error("auth_ttl", err) end
    end

    ctx.dynamic_guard_admitted = true
    ctx.dynamic_guard_released = false
    ctx.dynamic_guard_admit_at = t
    ctx.dynamic_guard_slots = slots
    ctx.dynamic_guard_source = source
    ctx.dynamic_tenant_inflight = tenant_slot and tenant_slot.count or nil
    ctx.dynamic_server_inflight = server_slot and server_slot.count or nil
    ctx.dynamic_total_inflight = total_slot and total_slot.count or nil
    ctx.dynamic_auth_inflight = auth_slot and auth_slot.count or nil
    if degraded then ctx.dynamic_guard_degraded = true end

    local causes, enforced = {}, {}
    local function add(name, mode)
        causes[#causes + 1] = name
        if mode == "enforce" then enforced[#enforced + 1] = name end
    end
    if tenant_slot and tenant_slot.count > tenant_limit then
        add("tenant_concurrency", tenant_mode)
    end
    if server_slot and server_slot.count > server_limit then
        add("server_concurrency", server_mode)
    end
    if total_slot and total_slot.count > total_limit then
        add("tenant_total_concurrency", total_mode)
    end
    if auth_slot and auth_slot.count > auth_limit then
        add("auth_total_concurrency", auth_mode)
    end

    -- Path-spray la state lien request dung chung source/docroot. Mot trang co
    -- nhieu asset thieu, moi asset bootstrap CMS roi 404 cham, co the tu tao
    -- du hits/distinct/costly va chan navigation ke tiep. Vi vay static-miss
    -- phai bo qua CA observe va CA log-phase cost; chi ha verdict van lam ban
    -- state giong loi concurrency vua sua.
    local spray = false
    if not client_bypass then
        spray = observe_paths(dict, ctx, c, scope, source, t)
    end
    local spray_spec = type(c.path_spray) == "table" and c.path_spray or {}
    -- `observe_paths` resolves the effective mode for this semantic lane.
    -- Reading `spec.mode` here would silently turn application shadow back
    -- into enforce after it had already accumulated a legitimate candidate.
    local spray_mode = tostring(ctx.dynamic_path_mode
        or spray_spec.mode or "off")
    if spray then add("path_spray", spray_mode) end

    -- Query churn is independent from URI diversity. The raw distribution is
    -- observed; only the separately configured selective candidate may reject.
    -- Static misses are excluded so broken asset fan-out does not pollute it.
    if not miss_bypass then
        observe_query_churn(dict, ctx, c, scope, source, t)
    end
    local query_spec = type(c.query_churn) == "table" and c.query_churn or {}
    if ctx.dynamic_query_selective_candidate then
        add("query_churn", tostring(query_spec.selective_mode or "shadow"))
    end

    local uri_invalid, uri_mode = observe_uri_integrity(ctx, c)
    if uri_invalid then add("uri_integrity", uri_mode) end

    -- before() normally populated this.  Keep admit independently correct for
    -- verified/whitelist/test call sites that invoke only the late hook.
    -- Compute the cohort on every admitted request so log phase can attribute
    -- completed work even before any aggregate pressure state exists.
    pressure_cohort(ctx)
    server_pressure_cohort(ctx)
    if ctx.dynamic_pressure_open == nil or ctx.dynamic_pressure_half_open then
        read_pressure(dict, ctx, c, scope, t, true)
    end
    local _, pressure_mode = pressure_config(c)
    local pressure_shed = pressure_select(
        dict, ctx, c, scope, t, slots)
    if pressure_shed then
        add("pressure", pressure_mode)
    end

    if ctx.dynamic_server_pressure_open == nil then
        read_server_pressure(dict, ctx, c, t)
    end
    local _, server_pressure_mode = server_pressure_config(c)
    local server_pressure_shed = server_pressure_select(dict, ctx, c)
    if server_pressure_shed then
        add("server_pressure", server_pressure_mode)
    end

    -- Resource-level completed work is deliberately evaluated after the
    -- first-party context is available.  It is shadow by default; promotion
    -- is only safe for resources whose untrusted/trusted populations separate
    -- in the observed telemetry.
    local rwb_spec, rwb_mode = resource_work_config(c, ctx)
    if rwb_mode == "enforce" then
        local rwb_candidate = resource_work_eval(
            dict, ctx, rwb_spec, rwb_mode, scope, t)
        if rwb_candidate then add("resource_work_budget", rwb_mode) end
    end

    if #causes > 0 then
        ctx.dynamic_guard_would_reject = true
        ctx.dynamic_guard_cause = table.concat(causes, ",")
    end

    if #enforced > 0 and not ctx.dynamic_guard_degraded then
        local _, _, ttl = slot_settings(c)
        for i = #slots, 1, -1 do decrement(dict, slots[i].key, ttl) end
        ctx.dynamic_guard_released = true
        ctx.dynamic_guard_admitted = false
        local cause = enforced[1]
        if cause == "query_churn" then
            ctx.dynamic_query_rejected = true
        end
        if cause == "pressure" then
            ctx.dynamic_pressure_selective_rejected = true
        elseif cause == "server_pressure" then
            ctx.dynamic_server_pressure_rejected = true
        end
        local status = cause == "pressure"
            and ((type(c.pressure) == "table" and c.pressure.status) or 503)
            or (cause == "path_spray" and spray_spec.status or nil)
        if cause == "server_pressure" then
            local server_spec = type(c.server_pressure) == "table"
                and c.server_pressure or {}
            status = tonumber(server_spec.status) or 503
        end
        if cause == "resource_work_budget" then
            ctx.resource_work_rejected = true
            local resource_spec = type(c.resource_work_budget) == "table"
                and c.resource_work_budget or {}
            status = tonumber(resource_spec.status) or 429
        end
        if cause == "query_churn" then
            status = tonumber(query_spec.selective_status) or 429
        end
        if cause == "uri_integrity" then
            local uri_spec = type(c.uri_integrity) == "table"
                and c.uri_integrity or {}
            status = tonumber(uri_spec.status) or 400
        end
        -- Capacity, not blame: 503 says the backend is full, where 429 would
        -- claim this caller sent too much.  At this threshold the pool is
        -- already oversubscribed and clients are collecting 499s after tens of
        -- seconds, so an immediate 503 is the better answer for them too.
        if cause == "tenant_total_concurrency" then
            status = tonumber(total_spec.status) or 503
        end
        -- Same reasoning as the axis above, and deliberately NOT 401/403: the
        -- caller's credentials were never examined.  A 503 here says the login
        -- surface is saturated, which is what actually happened.
        if cause == "auth_total_concurrency" then
            status = tonumber(auth_spec.status) or 503
        end
        return reject(ctx, c, cause, status)
    end
    return true, false
end

local max_upstream_time = slot_helpers.max_upstream_time

local function record_path_cost(dict, ctx, c, up, t)
    -- Static-miss khong tham gia path-spray state. Dat gate tai day, khong dat
    -- quanh toan bo log-phase block: upstream-seconds cua no van la chi phi
    -- that va van phai day `pressure`/`server_pressure`.
    if ctx.dynamic_guard_static_miss_bypass or ctx.ip_is_aggregate == true then return end
    if not ctx.dynamic_guard_source or not ctx.dynamic_guard_scope then return end
    local spec = type(c.path_spray) == "table" and c.path_spray or {}
    -- Use the effective lane mode, not the global mode.  Otherwise an
    -- application lane configured `off` would skip arrival state but still
    -- create an unscoped costly key during log phase.
    if tostring(ctx.dynamic_path_mode or spec.mode or "off") == "off" then
        return
    end
    local costly_seconds = tonumber(spec.costly_seconds) or 2.0
    if not up or up < costly_seconds then return end
    local window = math.max(math.floor(tonumber(spec.window) or 10), 1)
    local ttl = window + 2
    local key = ctx.dynamic_path_cost_key or ("dg:path:"
        .. ctx.dynamic_guard_scope .. ":" .. ctx.dynamic_guard_source
        .. ":" .. tostring(ctx.dynamic_path_lane or "page")
        .. ":costly_recent")
    local _, err = increment(dict, key, 1, ttl)
    if err then
        ctx.dynamic_guard_degraded = true
        log_dict_error("path_cost", err)
    end
end

local function pressure_bucket(base, second, suffix)
    return base .. ":b:" .. tostring(second) .. ":" .. suffix
end

local function sum_pressure_buckets(dict, base, second, window)
    local samples, work, slow = 0, 0, 0
    for s = second - window + 1, second do
        samples = samples + (tonumber(dict:get(
            pressure_bucket(base, s, "n"))) or 0)
        work = work + (tonumber(dict:get(
            pressure_bucket(base, s, "work"))) or 0)
        slow = slow + (tonumber(dict:get(
            pressure_bucket(base, s, "slow"))) or 0)
    end
    return samples, work, slow
end

local function open_pressure(dict, ctx, spec, base, t, work, samples, slow)
    local hold = math.max(tonumber(spec.hold_seconds) or 20, 1)
    local probe = math.max(tonumber(spec.probe_timeout) or 10, 1)
    local until_at = t + hold
    local state_ttl = hold + probe + 5
    local ok, err = dict:set(base .. ":open_until", until_at, state_ttl)
    if not ok then
        ctx.dynamic_guard_degraded = true
        log_dict_error("pressure_open", err)
        return
    end
    local work_ok, work_err = dict:set(base .. ":open_work", work, state_ttl)
    local n_ok, n_err = dict:set(base .. ":open_n", samples, state_ttl)
    if not work_ok or not n_ok then
        -- Without the denominator no cohort share can be proven.  Leave the
        -- aggregate state visible, but cohort matching will fail open.
        ctx.dynamic_guard_degraded = true
        log_dict_error("pressure_open_evidence", work_err or n_err)
    end
    ctx.dynamic_pressure_open = true
    ctx.dynamic_pressure_until = until_at
    ctx.dynamic_pressure_transition = "open"
    ctx.dynamic_pressure_work = work
    ctx.dynamic_pressure_samples = samples
    ctx.dynamic_pressure_slow = slow
    stat("pressure_open")
end

local function reopen_pressure_cohort(dict, ctx, spec, base, cohort_base, t, up)
    local hold = math.max(tonumber(spec.hold_seconds) or 20, 1)
    local probe = math.max(tonumber(spec.probe_timeout) or 10, 1)
    local window = math.max(math.floor(tonumber(spec.window) or 10), 2)
    local state_ttl = hold + probe + 5
    local cohort_ttl = window + state_ttl
    local until_at = t + hold
    local hot_work = math.max(tonumber(dict:get(cohort_base .. ":hot")) or 0,
        tonumber(up) or 0)
    local hot_n = math.max(tonumber(dict:get(cohort_base .. ":hot_n")) or 0, 1)
    local ok1, err1 = dict:set(base .. ":open_until", until_at, state_ttl)
    local ok2, err2 = dict:set(base .. ":open_work", hot_work, state_ttl)
    local ok3, err3 = dict:set(base .. ":open_n", hot_n, state_ttl)
    local ok4, err4 = dict:set(cohort_base .. ":hot", hot_work, cohort_ttl)
    local ok5, err5 = dict:set(cohort_base .. ":hot_n", hot_n, cohort_ttl)
    if not ok1 or not ok2 or not ok3 or not ok4 or not ok5 then
        ctx.dynamic_guard_degraded = true
        log_dict_error("pressure_cohort_reopen",
            err1 or err2 or err3 or err4 or err5)
        return
    end
    ctx.dynamic_pressure_open = true
    ctx.dynamic_pressure_until = until_at
    ctx.dynamic_pressure_transition = "cohort_reopen"
    ctx.dynamic_pressure_cohort_hot_work = hot_work
    ctx.dynamic_pressure_cohort_samples = hot_n
    ctx.dynamic_pressure_cohort_match = true
    stat("pressure_reopen")
end

local function record_pressure(dict, ctx, c, up, t)
    local spec, mode = pressure_config(c)
    if mode == "off" or not up then return end
    local scope = ctx.dynamic_guard_scope
    if not scope then return end
    local base = pressure_keys(scope)
    local second = math.floor(t)
    local window = math.max(math.floor(tonumber(spec.window) or 10), 2)
    local ttl = window * 3 + 5
    local slow_seconds = tonumber(spec.slow_seconds) or 2.5
    local cohort_id = ctx.dynamic_pressure_cohort_id
        or select(1, pressure_cohort(ctx))
    local cohort_base = pressure_cohort_base(base, cohort_id)

    local _, nerr = increment(dict,
        pressure_bucket(base, second, "n"), 1, ttl)
    local _, werr = increment(dict,
        pressure_bucket(base, second, "work"), up, ttl)
    local serr
    if up >= slow_seconds then
        _, serr = increment(dict,
            pressure_bucket(base, second, "slow"), 1, ttl)
    end
    if nerr or werr or serr then
        ctx.dynamic_guard_degraded = true
        log_dict_error("pressure_record", nerr or werr or serr)
        return
    end

    -- Cohort cardinality is bounded by completed *slow* work, not arrivals.
    -- An attacker cannot fill shared memory with cheap unique URI/UA shapes.
    local cohort_samples, cohort_work, cohort_slow = 0, 0, 0
    if up >= slow_seconds then
        local _, cnerr = increment(dict,
            pressure_bucket(cohort_base, second, "n"), 1, ttl)
        local _, cwerr = increment(dict,
            pressure_bucket(cohort_base, second, "work"), up, ttl)
        local _, cserr = increment(dict,
            pressure_bucket(cohort_base, second, "slow"), 1, ttl)
        if cnerr or cwerr or cserr then
            ctx.dynamic_guard_degraded = true
            log_dict_error("pressure_cohort_record", cnerr or cwerr or cserr)
            return
        end
        cohort_samples, cohort_work, cohort_slow =
            sum_pressure_buckets(dict, cohort_base, second, window)
        ctx.dynamic_pressure_cohort_samples = cohort_samples
        ctx.dynamic_pressure_cohort_work = cohort_work
        ctx.dynamic_pressure_cohort_slow = cohort_slow

        local cohort_min_samples = math.max(math.floor(
            tonumber(spec.cohort_min_samples) or 3), 1)
        local cohort_work_limit = math.max(
            tonumber(spec.cohort_work_seconds) or 30, 0.1)
        local cohort_candidate = cohort_samples >= cohort_min_samples
            and cohort_work >= cohort_work_limit
        ctx.dynamic_pressure_cohort_candidate = cohort_candidate
        if cohort_candidate
           and not dict:get(cohort_base .. ":recovery") then
            local hot_ttl = window
                + math.max(tonumber(spec.hold_seconds) or 20, 1)
                + math.max(tonumber(spec.probe_timeout) or 10, 1) + 5
            local hok, herr = dict:set(
                cohort_base .. ":hot", cohort_work, hot_ttl)
            local nok, nseterr = dict:set(
                cohort_base .. ":hot_n", cohort_samples, hot_ttl)
            if not hok or not nok then
                ctx.dynamic_guard_degraded = true
                log_dict_error("pressure_cohort_hot", herr or nseterr)
                return
            end
        end
    end

    -- Probe result is direct evidence and must be handled before aggregate
    -- window evaluation.  A fast completion closes only its cohort; a slow
    -- completion directly renews that cohort and the aggregate hold.  It must
    -- not depend on rebuilding 180/12 after the breaker just shed arrivals.
    if ctx.dynamic_pressure_probe then
        local probe_id = ctx.dynamic_pressure_probe_cohort or cohort_id
        local probe_base = pressure_cohort_base(base, probe_id)
        delete_key(dict, probe_base .. ":probe")
        if up < slow_seconds then
            delete_key(dict, probe_base .. ":hot")
            delete_key(dict, probe_base .. ":hot_n")
            local recovery = math.max(tonumber(spec.recovery_seconds) or 5, 1)
            dict:set(probe_base .. ":recovery", 1, recovery)
            ctx.dynamic_pressure_open = false
            ctx.dynamic_pressure_cohort_match = false
            ctx.dynamic_pressure_transition = "cohort_close"
            stat("pressure_close")
            return
        end
        reopen_pressure_cohort(
            dict, ctx, spec, base, probe_base, t, up)
        return
    end

    local interval = math.max(tonumber(spec.eval_interval) or 1, 0.1)
    local elected, elect_err = dict:add(base .. ":eval:"
        .. tostring(math.floor(t / interval)), 1, interval + 1)
    if not elected then
        if elect_err ~= "exists" then
            ctx.dynamic_guard_degraded = true
            log_dict_error("pressure_elect", elect_err)
        end
        return
    end

    local samples, work, slow =
        sum_pressure_buckets(dict, base, second, window)
    ctx.dynamic_pressure_samples = samples
    ctx.dynamic_pressure_work = work
    ctx.dynamic_pressure_slow = slow
    ctx.dynamic_pressure_evaluated = true

    local min_samples = math.max(math.floor(
        tonumber(spec.min_samples) or 5), 1)
    local work_limit = math.max(tonumber(spec.work_seconds) or 15, 0.1)
    -- Freshness is non-negotiable: the response completing this evaluation
    -- must itself be slow.  Old expensive work left in the rolling window may
    -- support a decision but can never open a recovered docroot by itself.
    local candidate = samples >= min_samples and work >= work_limit
        and up >= slow_seconds
    ctx.dynamic_pressure_candidate = candidate
    ctx.dynamic_pressure_cohort_share = work > 0 and cohort_work / work or 0
    local min_share = math.max(math.min(
        tonumber(spec.cohort_min_share) or 0.15, 1), 0)
    ctx.dynamic_pressure_attributed =
        ctx.dynamic_pressure_cohort_candidate == true
        and ctx.dynamic_pressure_cohort_share >= min_share
    if candidate then
        open_pressure(dict, ctx, spec, base, t, work, samples, slow)
    end
end

-- Resource work is separate from pressure and its mixed cohorts. Effective
-- mode may promote one explicitly selected node/site/root/resource; every
-- other resource retains the configured default mode.
resource_work_config = function(c, ctx)
    local spec = type(c.resource_work_budget) == "table"
        and c.resource_work_budget or {}
    local mode = tostring(spec.mode or "off")
    local selected, selection = nil, "default"
    if mode ~= "off" and type(spec.canaries) == "table" then
        -- No raw Host fallback: only the local node and the selected vhost
        -- can promote. Strip only the fleet's known FQDN suffix, not arbitrary
        -- DNS suffixes which could make another node look like this one.
        local node = tostring(ngx.var.hostname or ""):lower():gsub("%.$", "")
        node = node:gsub("%.1hosting%.com%.vn$", "")
        local site = tostring(ngx.var.server_name or ""):lower():gsub("%.$", "")
        site = site:gsub("^www%.", "")
        local root = tostring(ngx.var.document_root or "")
            :gsub("\\", "/"):gsub("/+$", ""):lower()
        for _, rule in ipairs(spec.canaries) do
            if type(rule) ~= "table" or type(rule.id) ~= "string"
               or #rule.id > 64 or not rule.id:match("^[%w_.%-]+$")
               or type(rule.node) ~= "string" or rule.node == ""
               or type(rule.site) ~= "string" or rule.site == ""
               or type(rule.docroot_suffix) ~= "string"
               or rule.docroot_suffix:sub(1, 1) ~= "/"
               or #rule.docroot_suffix < 2
               or type(rule.resource) ~= "string" or #rule.resource ~= 16
               or not rule.resource:match("^[0-9a-f]+$")
               or (rule.mode ~= "enforce" and rule.mode ~= "shadow") then
                -- A malformed selector never becomes a wildcard promotion.
                selection = "invalid_canary"
            elseif node ~= rule.node then
                selection = "node_mismatch"
            elseif site ~= rule.site then
                selection = "site_mismatch"
            elseif root:sub(-#rule.docroot_suffix) ~= rule.docroot_suffix then
                selection = "docroot_mismatch"
            elseif resource_work_id(ctx, spec) ~= rule.resource then
                selection = "resource_mismatch"
            else
                mode, selected, selection = rule.mode, rule.id, "canary"
                break
            end
        end
    end
    if ctx then
        ctx.resource_work_mode = mode
        ctx.resource_work_canary = selected
        ctx.resource_work_selection = selection
    end
    return spec, mode
end

local function resource_work_bucket(base, bucket, suffix)
    return base .. ":b:" .. tostring(bucket) .. ":" .. suffix
end

resource_work_id = function(ctx, spec)
    local query_only = spec.query_only ~= false
    if query_only and query_shape(ctx) == "-" then return nil end
    -- request_shape is bounded: it contains only method/class/lane, up to six
    -- segment shapes, and a hash of query names.  Raw values never enter a
    -- shared-dict key or telemetry field.
    return digest("resource:" .. request_shape(ctx))
end

local function resource_work_state(dict, base, bucket, window_buckets)
    local work, requests, buckets, untrusted = 0, 0, 0, 0
    for b = bucket - window_buckets + 1, bucket do
        local n = tonumber(dict:get(resource_work_bucket(base, b, "n"))) or 0
        local w = tonumber(dict:get(resource_work_bucket(base, b, "work"))) or 0
        local un = tonumber(dict:get(resource_work_bucket(base, b, "untrusted"))) or 0
        requests = requests + n
        work = work + w
        untrusted = untrusted + un
        if n > 0 then buckets = buckets + 1 end
    end
    return work, requests, buckets, math.max(requests - untrusted, 0), untrusted
end

local function resource_work_evidence(ctx, spec)
    local exempt = tonumber(spec.exempt_richness) or 0.5
    local cookie = ctx.session_cookie_known == true
        and (tonumber(ctx.session_richness_own) or 0) >= exempt
    local actor = ctx.actor_presented == true and ctx.actor_valid == true
    local verified = ctx.verified == true
    local first_party = cookie or actor or verified
    local cookie_state = ctx.session_cookie_known == nil and "-"
        or tostring(ctx.session_cookie_known)
    return first_party, cookie, actor, verified, cookie_state
end

resource_work_eval = function(dict, ctx, spec, mode, scope, t)
    local id = resource_work_id(ctx, spec)
    if not id then return false end
    local bucket_seconds = math.max(math.min(math.floor(
        tonumber(spec.bucket_seconds) or 60), 300), 30)
    local window_buckets = math.max(math.min(math.floor(
        tonumber(spec.window_buckets) or 10), 60), 2)
    local bucket = math.floor(t / bucket_seconds)
    local base = "dg:rwb:" .. scope .. ":r:" .. id
    local work, requests, buckets, trusted, untrusted = resource_work_state(
        dict, base, bucket, window_buckets)
    local share = requests > 0 and (untrusted / requests) or 0
    local first_party = resource_work_evidence(ctx, spec)
    local min_requests = math.max(math.floor(
        tonumber(spec.min_requests) or 10), 1)
    local min_buckets = math.max(math.min(math.floor(
        tonumber(spec.min_buckets) or 3), window_buckets), 1)
    local budget = tonumber(spec.budget)
    local min_share = tonumber(spec.min_untrusted_share) or 0.8
    local candidate = budget and budget > 0
        and work >= budget and requests >= min_requests
        and buckets >= min_buckets and share >= min_share
        and not first_party

    ctx.resource_work_id = id
    ctx.resource_work = work
    ctx.resource_work_requests = requests
    ctx.resource_work_buckets = buckets
    ctx.resource_work_trusted = trusted
    ctx.resource_work_untrusted = untrusted
    ctx.resource_work_untrusted_share = share
    ctx.resource_work_would_reject = candidate and true or false
    local _, cookie, actor, verified, cookie_state = resource_work_evidence(ctx, spec)
    ctx.resource_work_evidence = string.format(
        "ck=%s ckn=%s ap=%s v=%s", tostring(cookie), cookie_state,
        tostring(actor), tostring(verified))
    ctx.resource_work_mode = mode
    return candidate
end

local function record_resource_work(dict, ctx, c, up, t)
    local spec, mode = resource_work_config(c, ctx)
    if mode == "off" or not up or not ctx.dynamic_guard_scope then return end
    local id = resource_work_id(ctx, spec)
    if not id then return end

    local bucket_seconds = math.max(math.min(math.floor(
        tonumber(spec.bucket_seconds) or 60), 300), 30)
    local window_buckets = math.max(math.min(math.floor(
        tonumber(spec.window_buckets) or 10), 60), 2)
    local ttl = bucket_seconds * (window_buckets + 1) + 10
    local bucket = math.floor(t / bucket_seconds)
    local base = "dg:rwb:" .. ctx.dynamic_guard_scope .. ":r:" .. id
    local activation = math.max(math.min(math.floor(
        tonumber(spec.activation_requests) or 2), 10), 1)
    local gate, gate_err = increment(dict, base .. ":g:" .. tostring(bucket),
        1, ttl)
    if not gate then
        ctx.dynamic_guard_degraded = true
        log_dict_error("resource_work_gate", gate_err)
        return
    end
    if gate < activation then
        ctx.resource_work_id = id
        ctx.resource_work_mode = mode
        return
    end

    local _, nerr = increment(dict,
        resource_work_bucket(base, bucket, "n"), 1, ttl)
    local _, werr = increment(dict,
        resource_work_bucket(base, bucket, "work"), tonumber(up), ttl)
    local first_party, cookie, actor, verified, cookie_state =
        resource_work_evidence(ctx, spec)
    local serr
    if not first_party then
        _, serr = increment(dict,
            resource_work_bucket(base, bucket, "untrusted"), 1, ttl)
    end
    if nerr or werr or serr then
        ctx.dynamic_guard_degraded = true
        log_dict_error("resource_work_record", nerr or werr or serr)
        return
    end

    resource_work_eval(dict, ctx, spec, mode, ctx.dynamic_guard_scope, t)
    ctx.resource_work_evidence = string.format(
        "ck=%s ckn=%s ap=%s v=%s", tostring(cookie), cookie_state,
        tostring(actor), tostring(verified))
end

local function completed_work_config(c)
    local spec = type(c.completed_work_budget) == "table"
        and c.completed_work_budget or {}
    return spec, tostring(spec.mode or "off")
end

local function completed_work_bucket(base, bucket, suffix)
    return base .. ":b:" .. tostring(bucket) .. ":" .. suffix
end

local function sum_completed_work(dict, base, bucket, window_buckets)
    local work, requests, buckets = 0, 0, 0
    for b = bucket - window_buckets + 1, bucket do
        local n = tonumber(dict:get(
            completed_work_bucket(base, b, "n"))) or 0
        local w = tonumber(dict:get(
            completed_work_bucket(base, b, "work"))) or 0
        requests = requests + n
        work = work + w
        if n > 0 then buckets = buckets + 1 end
    end
    return work, requests, buckets
end

local function record_completed_work(dict, ctx, c, up, t)
    local spec, mode = completed_work_config(c)
    if mode == "off" or not up or not ctx.dynamic_guard_scope then return end

    local bucket_seconds = math.max(math.min(math.floor(
        tonumber(spec.bucket_seconds) or 60), 300), 30)
    local window_buckets = math.max(math.min(math.floor(
        tonumber(spec.window_buckets) or 10), 60), 2)
    local ttl = bucket_seconds * (window_buckets + 1) + 10
    local cohort_id = ctx.dynamic_pressure_cohort_id
        or select(1, pressure_cohort(ctx))
    local bucket = math.floor(t / bucket_seconds)
    local base = "dg:cwb:" .. ctx.dynamic_guard_scope .. ":c:"
        .. tostring(cohort_id)

    -- Keep only a tiny gate for one-off cohort churn. The complete work
    -- series is created after repeated arrivals in the current bucket.
    local activation = math.max(math.min(math.floor(
        tonumber(spec.activation_requests) or 2), 10), 1)
    local gate, gate_err = increment(dict, base .. ":g:" .. tostring(bucket),
        1, ttl)
    if not gate then
        ctx.dynamic_guard_degraded = true
        log_dict_error("completed_work_gate", gate_err)
        return
    end
    if gate < activation then return end

    local _, nerr = increment(dict,
        completed_work_bucket(base, bucket, "n"), 1, ttl)
    local _, werr = increment(dict,
        completed_work_bucket(base, bucket, "work"), tonumber(up), ttl)
    if nerr or werr then
        ctx.dynamic_guard_degraded = true
        log_dict_error("completed_work_record", nerr or werr)
        return
    end

    local work, requests, buckets = sum_completed_work(
        dict, base, bucket, window_buckets)
    local exempt_richness = tonumber(spec.exempt_richness) or 0.5
    local cookie = ctx.session_cookie_known == true
    local richness = (tonumber(ctx.session_richness_own) or 0)
        >= exempt_richness
    local actor = ctx.actor_presented == true and ctx.actor_valid == true
    local verified = ctx.verified == true
    local first_party = (cookie and richness) or actor or verified
    local budget = tonumber(spec.budget)
    local min_requests = math.max(math.floor(
        tonumber(spec.min_requests) or 20), 1)
    local min_buckets = math.max(math.min(math.floor(
        tonumber(spec.min_buckets) or 3), window_buckets), 1)
    local candidate = budget and budget > 0
        and work >= budget and requests >= min_requests
        and buckets >= min_buckets and not first_party

    ctx.completed_work = work
    ctx.completed_work_requests = requests
    ctx.completed_work_buckets = buckets
    ctx.completed_work_would_reject = candidate and true or false
    local cookie_state = cookie and "true"
        or (ctx.session_cookie_known == nil and "-" or "false")
    -- `ck` is the boolean evidence actually used by the first-party gate;
    -- `ckn` preserves cookie_registry's three-state raw value for telemetry.
    ctx.completed_work_evidence = string.format(
        "ro=%.2f ck=%s ckn=%s ap=%s v=%s",
        tonumber(ctx.session_richness_own) or 0,
        tostring(cookie), cookie_state, tostring(actor), tostring(verified))
end

local function record_server_pressure(dict, ctx, c, up, t)
    local spec, mode = server_pressure_config(c)
    if mode == "off" or not up then return end
    local base = server_pressure_keys()
    local second = math.floor(t)
    local window = math.max(math.floor(tonumber(spec.window) or 10), 2)
    local hold = math.max(tonumber(spec.hold_seconds) or 20, 1)
    local ttl = window * 3 + hold + 5
    local slow_seconds = tonumber(spec.slow_seconds) or 2.5
    local cohort_id = ctx.dynamic_server_pressure_cohort_id
        or select(1, server_pressure_cohort(ctx))
    local cohort_base = pressure_cohort_base(base, cohort_id)

    local _, nerr = increment(dict,
        pressure_bucket(base, second, "n"), 1, ttl)
    local _, werr = increment(dict,
        pressure_bucket(base, second, "work"), up, ttl)
    local serr
    if up >= slow_seconds then
        _, serr = increment(dict,
            pressure_bucket(base, second, "slow"), 1, ttl)
    end
    if nerr or werr or serr then
        ctx.dynamic_server_pressure_degraded = true
        log_dict_error("server_pressure_record", nerr or werr or serr)
        return
    end

    local cohort_samples, cohort_work, cohort_slow = 0, 0, 0
    if up >= slow_seconds then
        local _, cnerr = increment(dict,
            pressure_bucket(cohort_base, second, "n"), 1, ttl)
        local _, cwerr = increment(dict,
            pressure_bucket(cohort_base, second, "work"), up, ttl)
        local _, cserr = increment(dict,
            pressure_bucket(cohort_base, second, "slow"), 1, ttl)
        if cnerr or cwerr or cserr then
            ctx.dynamic_server_pressure_degraded = true
            log_dict_error("server_pressure_cohort_record",
                cnerr or cwerr or cserr)
            return
        end
        cohort_samples, cohort_work, cohort_slow =
            sum_pressure_buckets(dict, cohort_base, second, window)
        ctx.dynamic_server_pressure_cohort_samples = cohort_samples
        ctx.dynamic_server_pressure_cohort_work = cohort_work
        ctx.dynamic_server_pressure_cohort_slow = cohort_slow

        local cohort_min_samples = math.max(math.floor(
            tonumber(spec.cohort_min_samples) or 3), 1)
        local cohort_work_limit = math.max(
            tonumber(spec.cohort_work_seconds) or 30, 0.1)
        local cohort_candidate = cohort_samples >= cohort_min_samples
            and cohort_work >= cohort_work_limit
        ctx.dynamic_server_pressure_cohort_candidate = cohort_candidate
        if cohort_candidate then
            local hot_ttl = window + hold + 5
            local hok, herr = dict:set(
                cohort_base .. ":hot", cohort_work, hot_ttl)
            local nok, nseterr = dict:set(
                cohort_base .. ":hot_n", cohort_samples, hot_ttl)
            if not hok or not nok then
                ctx.dynamic_server_pressure_degraded = true
                log_dict_error("server_pressure_cohort_hot",
                    herr or nseterr)
                return
            end
        end
    end

    local interval = math.max(tonumber(spec.eval_interval) or 1, 0.1)
    local elected, elect_err = dict:add(base .. ":eval:"
        .. tostring(math.floor(t / interval)), 1, interval + 1)
    if not elected then
        if elect_err ~= "exists" then
            ctx.dynamic_server_pressure_degraded = true
            log_dict_error("server_pressure_elect", elect_err)
        end
        return
    end

    local samples, work, slow =
        sum_pressure_buckets(dict, base, second, window)
    ctx.dynamic_server_pressure_samples = samples
    ctx.dynamic_server_pressure_work = work
    ctx.dynamic_server_pressure_slow = slow
    ctx.dynamic_server_pressure_evaluated = true
    local min_samples = math.max(math.floor(
        tonumber(spec.min_samples) or 12), 1)
    local work_limit = math.max(tonumber(spec.work_seconds) or 180, 0.1)
    local candidate = samples >= min_samples and work >= work_limit
        and up >= slow_seconds
    ctx.dynamic_server_pressure_candidate = candidate
    ctx.dynamic_server_pressure_cohort_share = work > 0
        and cohort_work / work or 0
    local min_share = math.max(math.min(
        tonumber(spec.cohort_min_share) or 0.15, 1), 0)
    ctx.dynamic_server_pressure_attributed =
        ctx.dynamic_server_pressure_cohort_candidate == true
        and ctx.dynamic_server_pressure_cohort_share >= min_share
    if not candidate then return end

    local until_at = t + hold
    local state_ttl = hold + window + 5
    local ok1, err1 = dict:set(base .. ":open_until", until_at, state_ttl)
    local ok2, err2 = dict:set(base .. ":open_work", work, state_ttl)
    local ok3, err3 = dict:set(base .. ":open_n", samples, state_ttl)
    if not ok1 or not ok2 or not ok3 then
        ctx.dynamic_server_pressure_degraded = true
        log_dict_error("server_pressure_open", err1 or err2 or err3)
        return
    end
    ctx.dynamic_server_pressure_open = true
    ctx.dynamic_server_pressure_until = until_at
    ctx.dynamic_server_pressure_transition = "open"
    stat("server_pressure_open")
end

local function record_aborted_pressure(dict, ctx, c, up, t)
    local spec, enabled = aborted_pressure_config(c)
    if not enabled or not up then return end
    local window = math.max(math.floor(tonumber(spec.window) or 10), 2)
    local ttl = window * 3 + 5
    local second = math.floor(t)
    local slow_seconds = tonumber(spec.slow_seconds) or 2.5

    local function record_one(base, label)
        local _, nerr = increment(dict,
            pressure_bucket(base, second, "n"), 1, ttl)
        local _, werr = increment(dict,
            pressure_bucket(base, second, "work"), up, ttl)
        local serr
        if up >= slow_seconds then
            _, serr = increment(dict,
                pressure_bucket(base, second, "slow"), 1, ttl)
        end
        if nerr or werr or serr then
            ctx.dynamic_aborted_degraded = true
            log_dict_error("aborted_" .. label, nerr or werr or serr)
            return nil
        end
        return { sum_pressure_buckets(dict, base, second, window) }
    end

    local doc = record_one(
        aborted_pressure_keys(ctx.dynamic_guard_scope), "docroot")
    local server = record_one(aborted_pressure_keys("server"), "server")
    ctx.dynamic_aborted_sample = true
    ctx.dynamic_aborted_upstream_time = up
    if doc then
        ctx.dynamic_aborted_doc_samples = doc[1]
        ctx.dynamic_aborted_doc_work = doc[2]
        ctx.dynamic_aborted_doc_slow = doc[3]
    end
    if server then
        ctx.dynamic_aborted_server_samples = server[1]
        ctx.dynamic_aborted_server_work = server[2]
        ctx.dynamic_aborted_server_slow = server[3]
    end
end

function _M.after(ctx)
    if not ctx or not ctx.dynamic_guard_scope then return end
    local c = conf(ctx)
    local dict = dictionary()
    if not dict then
        ctx.dynamic_guard_degraded = true
        return
    end

    local t = now()
    local up = max_upstream_time(ngx.var.upstream_response_time)
    local upstream = ngx.var.upstream_status
    ctx.dynamic_guard_actual_status = ngx.status
    ctx.dynamic_guard_upstream_status = upstream
    ctx.dynamic_guard_upstream_time = up

    if ctx.dynamic_guard_admitted and not ctx.dynamic_guard_released then
        ctx.dynamic_guard_released = true
        local _, _, ttl, retention = slot_settings(c)
        ctx.dynamic_guard_duration = math.max(
            t - (tonumber(ctx.dynamic_guard_admit_at) or t), 0)
        if ctx.dynamic_guard_duration > retention then
            ctx.dynamic_guard_slot_expired = true
        end
        local slots = ctx.dynamic_guard_slots or {}
        for i = #slots, 1, -1 do
            local slot = slots[i]
            local remaining, err = decrement(dict, slot.key or "", ttl)
            if err == "not found" then
                ctx.dynamic_guard_slot_expired = true
            elseif err then
                ctx.dynamic_guard_degraded = true
                log_dict_error("release_" .. tostring(slot.axis), err)
            elseif slot.axis == "tenant" then
                ctx.dynamic_tenant_remaining = remaining
            elseif slot.axis == "server" then
                ctx.dynamic_server_remaining = remaining
            elseif slot.axis == "tenant_total" then
                ctx.dynamic_total_remaining = remaining
            elseif slot.axis == "auth_total" then
                ctx.dynamic_auth_remaining = remaining
            elseif slot.axis == "pressure_reserve" then
                ctx.dynamic_pressure_reserve_remaining = remaining
            end
        end
    end

    -- A 499 carried real occupancy but not a completed upstream verdict.  It is
    -- recorded on an isolated telemetry plane and can never teach path cost,
    -- cohort guilt or breaker state.  This distinction prevents an overloaded
    -- server's client aborts from becoming self-amplifying enforcement proof.
    local aborted = tonumber(ngx.status) == 499 and up ~= nil
    if aborted and not ctx.dynamic_guard_aborted_recorded then
        ctx.dynamic_guard_aborted_recorded = true
        record_aborted_pressure(dict, ctx, c, up, t)
    end

    -- Only completed, non-aborted upstream work teaches cost.  Local
    -- 4xx/429/503 responses never poison pressure or expensive-path evidence.
    if not aborted and not ctx.dynamic_guard_outcome_recorded
       and upstream and upstream ~= "" and upstream ~= "-" and up then
        ctx.dynamic_guard_outcome_recorded = true
        record_path_cost(dict, ctx, c, up, t)
        record_pressure(dict, ctx, c, up, t)
        record_completed_work(dict, ctx, c, up, t)
        record_resource_work(dict, ctx, c, up, t)
        record_server_pressure(dict, ctx, c, up, t)
    end
end

return _M
