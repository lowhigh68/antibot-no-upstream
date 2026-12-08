-- Shared local-dict mechanics only. Callers own policy, key namespaces,
-- bucket/retention defaults, logging and request lifecycle.
local _M = {}

function _M.now()
    return ngx.now and ngx.now() or ngx.time()
end

function _M.dictionary()
    local dict = ngx.shared and ngx.shared.antibot_cache
    if not dict then return nil, "antibot_cache missing" end
    return dict
end

function _M.delete_key(dict, key)
    if dict.delete then return dict:delete(key) end
    return dict:set(key, nil)
end

-- delta precedes ttl; three-argument callers MUST explicitly supply 1.
function _M.increment(dict, key, delta, ttl)
    delta = delta or 1
    local value, err = dict:incr(key, delta)
    if not value then
        if err ~= "not found" then return nil, err end
        local added, add_err = dict:add(key, delta, ttl)
        if added then
            value = delta
        elseif add_err == "exists" then
            value, err = dict:incr(key, delta)
            if not value then return nil, err end
        else
            return nil, add_err
        end
    end
    if dict.expire then
        local ok, expire_err = dict:expire(key, ttl)
        if not ok then return value, expire_err or "expire failed" end
    end
    return value
end

-- During migration, TTL-refresh failures are separate from decrement errors:
-- legacy callers read two results, surge reads the third as well. The counter
-- has ALREADY changed when expire fails; never retry the decrement.
function _M.decrement(dict, key, ttl)
    local value, err = dict:incr(key, -1)
    if not value then
        if err == "not found" then return 0, "not found" end
        return nil, err
    end
    if value <= 0 then
        _M.delete_key(dict, key)
        return 0
    end
    if dict.expire then
        local ok, expire_err = dict:expire(key, ttl)
        if not ok then return value, nil, expire_err or "expire failed" end
    end
    return value
end

-- current/span are computed with the CALLER's defaults. key_for_bucket is a
-- stable module function (not a per-request closure), preserving its namespace.
function _M.total_inflight(dict, base, current, span, current_value, key_for_bucket)
    local total = 0
    for bucket = current - span + 1, current do
        if bucket == current and current_value ~= nil then
            total = total + current_value
        else
            total = total + (tonumber(dict:get(key_for_bucket(base, bucket))) or 0)
        end
    end
    return total
end

function _M.max_upstream_time(raw)
    if not raw or raw == "" or raw == "-" then return nil end
    local maximum
    for token in tostring(raw):gmatch("%d+%.?%d*") do
        local value = tonumber(token)
        if value and (not maximum or value > maximum) then maximum = value end
    end
    return maximum
end

return _M
