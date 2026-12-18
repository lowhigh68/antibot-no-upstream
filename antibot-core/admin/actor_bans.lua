local M = {}
local cjson = require "cjson"

function M.valid(host, id)
    return type(host) == "string" and #host > 0 and #host <= 253
        and host:match("^[a-z0-9_.%-]+$") ~= nil
        and type(id) == "string" and #id == 32
        and id:match("^[0-9a-f]+$") ~= nil
end

function M.list(red, keys)
    local rows, subjects = {}, {}
    for _, key in ipairs(keys) do
        local host, id = key:match("^q2:(.+):([0-9a-f]+)$")
        if M.valid(host, id) then
            subjects[#subjects + 1] = {host = host, id = id, key = key}
        end
    end
    if #subjects == 0 then return rows end
    red:init_pipeline()
    for _, row in ipairs(subjects) do
        red:ttl(row.key)
        red:get("q2ctx:" .. row.host .. ":" .. row.id)
    end
    local values, err = red:commit_pipeline()
    if not values then return nil, err or "actor ban lookup failed" end
    for i, row in ipairs(subjects) do
        local ttl = tonumber(values[i * 2 - 1])
        if ttl and (ttl > 0 or ttl == -1) then
            row.ttl_sec = ttl
            local raw = values[i * 2]
            local ok, context = pcall(cjson.decode, type(raw) == "string" and raw or "")
            row.reason = ok and type(context) == "table" and type(context.reason) == "string" and context.reason or "-"
            rows[#rows + 1] = row
        end
    end
    table.sort(rows, function(a, b) return a.key < b.key end)
    return rows
end

function M.clear(red, host, id)
    if not M.valid(host, id) then return nil, "invalid actor scope" end
    local suffix = host .. ":" .. id
    return red:del("q2:" .. suffix, "q2hit:" .. suffix,
        "q2v:" .. suffix, "q2ctx:" .. suffix)
end
return M
