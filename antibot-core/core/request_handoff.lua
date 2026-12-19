-- A named-location redirect clears ngx.ctx, but keeps the nginx request.
-- Worker-local, bounded storage retained until log phase; no client-controlled key/Redis.
local base = require "resty.core.base"
local M = {}
local entries, count = {}, 0
local LIMIT = 8192
local function key()
    local request = base.get_request()
    if not request then return nil end
    return tostring(request) .. ":" .. tostring(ngx.req.start_time())
end
function M.save(ctx)
    local id = key()
    if not id then return false end
    if not entries[id] and count >= LIMIT then
        ngx.log(ngx.ERR, "[handoff] capacity exhausted")
        return false
    end
    if not entries[id] then count = count + 1 end
    entries[id] = {ctx = ctx}
    return true
end
function M.take()
    local id = key()
    local entry = id and entries[id]
    if not entry then return nil end
    entries[id] = nil; count = count - 1
    return entry.ctx
end
return M
