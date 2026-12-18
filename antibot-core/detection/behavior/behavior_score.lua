local _M = {}

function _M.run(ctx)
    -- Session has its own scoring weight and is evaluated after behavior.
    -- Keep the existing timing coefficient; do not silently double-count it.
    local timing = ctx.pattern or 0.0
    ctx.behavior_score = math.min(1.0, timing * 0.6)
    return true, false
end
return _M
