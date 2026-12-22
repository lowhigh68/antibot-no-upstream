local _M   = {}
local pool = require "antibot.core.redis_pool"
local state_scope = require "antibot.core.state_scope"

-- IP reputation — kết hợp ip_rep (threat feed) và ip_risk (runtime).
-- ip_rep: từ threat feed (IPsum, Spamhaus), cập nhật mỗi ngày.
-- ip_risk: từ runtime behavior trong session hiện tại (Attack 1 fix).

function _M.run(ctx)
    local ip = ctx.ip
    if not ip or ip == "" then
        ctx.ip_rep  = 0.0
        ctx.ip_risk = 0.0
        return
    end

    -- Threat feed reputation
    local rep_val = pool.safe_get("rep:" .. ip)
    ctx.ip_rep = tonumber(rep_val) or 0.0

    -- Runtime IP risk (Attack 1: UA switching detection). An unresolved proxy
    -- edge is not one client: ip_risk:<edge> would lower the challenge bar
    -- (engine 55 -> 40) for everyone behind it. Threat-feed rep stays above.
    if ctx.ip_is_aggregate == true then
        ctx.ip_risk = 0.0
        return
    end
    local risk_val = pool.safe_get(state_scope.ip_risk_key(ctx, ip))
    ctx.ip_risk = tonumber(risk_val) or 0.0

    if ctx.ip_risk > 0.3 then
        ngx.log(ngx.DEBUG,
            "[ip_rep] ip_risk elevated ip=", ip,
            " risk=", string.format("%.3f", ctx.ip_risk))
    end
end

return _M
