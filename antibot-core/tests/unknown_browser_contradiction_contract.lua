local src = os.getenv("ANTIBOT_SRC") or "./antibot-core/"
if src:sub(-1) ~= "/" then src = src .. "/" end
local rule = assert(loadfile(src .. "core/unknown_browser_contradiction.lua"))()
local pass, fail = 0, 0
local function check(name, ctx, request, want)
    local got = rule.matches(ctx, request)
    if got == want then pass = pass + 1
    else fail = fail + 1; io.stderr:write("FAIL: ", name, "\n") end
end
local ctx = {
    req_class = "unknown", device_sec_fetch_expected = true,
    device_type = "desktop_chrome", session_richness_own = 0,
    ua = "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
    session_cookie_known = false, score = 80, action = "monitor",
}
local request = {scheme = "https", method = "GET", sec_fetch = false,
                 action = "monitor"}
local function copy(t)
    local c = {}; for k,v in pairs(t) do c[k] = v end; return c
end
check("candidate", ctx, request, true)
for name, change in pairs({
    head = {method="HEAD"}, http = {scheme="http"},
    fetch = {sec_fetch=true}, post = {method="POST"},
}) do
    local r = copy(request); for k,v in pairs(change) do r[k]=v end
    check(name, ctx, r, false)
end
for name, change in pairs({
    known_cookie = {session_cookie_known=true},
    rich_cookie = {session_richness_own=0.5},
    unknown_richness = {session_richness_own=false},
    low_score = {score=54.9},
    wrong_class = {req_class="navigation"},
    no_expectation = {device_sec_fetch_expected=false},
    crawler = {good_bot_claimed=true},
    s25 = {bot_identity_tier="S2.5"},
    verified = {verified=true},
}) do
    local c = copy(ctx); for k,v in pairs(change) do c[k]=v end
    check(name, c, request, false)
end
local blocked = copy(request); blocked.action = "block"
check("blocked", ctx, blocked, false)
for _, case in ipairs({
    {"desktop_chrome", "Chrome/48.0.2564.116", false, "old_version"},
    {"desktop_chrome", "Chrome/51.0.2704.103", false, "old_version"},
    {"desktop_chrome", "Chrome/62.0.3202.94", false, "old_version"},
    {"desktop_chrome", "Chrome/119.0.0.0", false, "old_version"},
    {"desktop_chrome", "Chrome/120.0.0.0", true, "eligible_version"},
    {"desktop_chrome", "Chrome/not-a-version", false, "unknown_version"},
    {"desktop_chrome", "", false, "unknown_version"},
    {"mobile_chrome_android", "Android Chrome/120.0.0.0 Mobile", true, "eligible_version"},
    {"desktop_firefox", "Firefox/119.0", false, "old_version"},
    {"desktop_firefox", "Firefox/120.0", true, "eligible_version"},
    {"desktop_safari", "Version/16.6 Safari/605.1.15", false, "old_version"},
    {"desktop_safari", "Version/17.0 Safari/605.1.15", true, "eligible_version"},
    {"desktop_safari", "Safari/605.1.15", false, "unknown_version"},
    {"custom_tab", "Chrome/131.0.0.0", false, "unsupported_family"},
}) do
    local c = copy(ctx); c.device_type, c.ua = case[1], case[2]
    check(case[1] .. ":" .. case[2], c, request, case[3])
    local _, reason = rule.matches(c, request)
    if reason == case[4] then pass = pass + 1 else
        fail = fail + 1; io.stderr:write("FAIL: version reason for ",case[2],"\n")
    end
end
io.write(string.format("unknown_browser_contradiction_contract: %d qua, %d hong\n", pass, fail))
os.exit(fail == 0 and 0 or 1)
