local _M = {}

-- Conservative UBC rollout floors, NOT the historical introduction versions
-- of Fetch Metadata. Do not change the shared device classifier or scoring.
-- UA versions are claims: passing this gate grants no trust. Older/unknown
-- claims simply do not receive this additional challenge floor.
local function version_gate(ctx)
    local ua = type(ctx.ua) == "string" and ctx.ua or ""
    local device = ctx.device_type
    local major, floor
    if device == "desktop_chrome" or device == "mobile_chrome_android"
        or device == "tablet_android" then
        major, floor = ua:match("%f[%a]Chrome/(%d+)%.%d+"), 120
    elseif device == "desktop_firefox" then
        major, floor = ua:match("%f[%a]Firefox/(%d+)%.%d+"), 120
    elseif device == "desktop_safari" then
        -- Safari/605 is the engine token, not the browser version.
        major, floor = ua:match("%f[%a]Version/(%d+)%.%d+"), 17
    else
        return false, "unsupported_family"
    end
    major = tonumber(major)
    if not major then return false, "unknown_version" end
    if major < floor then return false, "old_version" end
    return true, "eligible_version"
end

-- This rule is a narrow challenge candidate, not a human/bot classifier.
-- Keep request facts explicit so the same predicate can be replayed in tests.
-- Second return value is present ONLY for the original pre-version cohort:
-- it allows operators to compare excluded and eligible traffic in one window.
function _M.matches(ctx, request)
    if ctx.req_class ~= "unknown" or ctx.device_sec_fetch_expected ~= true then return false end
    if request.scheme ~= "https" or request.method ~= "GET" or request.sec_fetch ~= false then return false end
    if ctx.session_richness_own ~= 0 or ctx.session_cookie_known == true then return false end
    if ctx.good_bot_claimed or ctx.good_bot_verified or ctx.bot_identity_tier == "S2.5" then return false end
    if ctx.verified or ctx.whitelisted then return false end
    if request.action ~= "allow" and request.action ~= "monitor" then return false end
    if (tonumber(ctx.score) or 0) < 55 then return false end
    return version_gate(ctx)
end

return _M
