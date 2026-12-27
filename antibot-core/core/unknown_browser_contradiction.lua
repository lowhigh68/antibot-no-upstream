local _M = {}

-- This rule is a narrow challenge candidate, not a human/bot classifier.
-- Keep request facts explicit so the same predicate can be replayed in tests.
function _M.matches(ctx, request)
    if ctx.req_class ~= "unknown" or ctx.device_sec_fetch_expected ~= true then return false end
    if request.scheme ~= "https" or request.method ~= "GET" or request.sec_fetch ~= false then return false end
    if ctx.session_richness_own ~= 0 or ctx.session_cookie_known == true then return false end
    if ctx.good_bot_claimed or ctx.good_bot_verified or ctx.bot_identity_tier == "S2.5" then return false end
    if ctx.verified or ctx.whitelisted then return false end
    if request.action ~= "allow" and request.action ~= "monitor" then return false end
    return (tonumber(ctx.score) or 0) >= 55
end

return _M
