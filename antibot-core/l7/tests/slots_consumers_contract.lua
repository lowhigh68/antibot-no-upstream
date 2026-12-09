-- Independent cases: a failure in one real consumer never hides the others.
-- The five guard modules and slots are real. Config, policy, decision,
-- site_scope, origin_guard and ngx/shared-dict are fixtures below: this checks
-- consumer/helper integration, not the complete production request pipeline.
-- SLOTS_UNDER_TEST changes only the slots implementation within that fixture.
local src = assert(os.getenv("ANTIBOT_SRC"), "ANTIBOT_SRC required")
if src:sub(-1) ~= "/" then src = src .. "/" end
table.insert(package.loaders, 1, function(name)
    local rel = name:match("^antibot%.(.+)$")
    if name == "antibot.l7.slots" and os.getenv("SLOTS_UNDER_TEST") then
        return assert(loadfile(os.getenv("SLOTS_UNDER_TEST")))
    end
    if rel then return loadfile(src .. rel:gsub("%.", "/") .. ".lua") end
end)
local md5 = ngx.md5
local pass, fail = 0, 0
local function eq(actual, expected, label)
    if actual == expected then pass = pass + 1 else
        fail = fail + 1
        io.stderr:write("FAIL slots consumer: ", label, " got=", tostring(actual),
                        " expected=", tostring(expected), "\n")
    end
end
local clock
local function new_dict()
    local d = { values = {}, expiry = {} }
    function d:get(k)
        if self.expiry[k] and self.expiry[k] <= clock then self:delete(k) end
        return self.values[k]
    end
    function d:add(k, v, ttl)
        if self:get(k) ~= nil then return nil, "exists" end
        return self:set(k, v, ttl)
    end
    function d:set(k, v, ttl)
        self.values[k], self.expiry[k] = v, ttl and clock + ttl or nil
        return true
    end
    function d:delete(k) self.values[k], self.expiry[k] = nil, nil end
    function d:incr(k, delta)
        if self:get(k) == nil then return nil, "not found" end
        self.values[k] = self.values[k] + delta
        return self.values[k]
    end
    function d:expire(k, ttl)
        if self.expire_error then return nil, "expire denied" end
        if self:get(k) == nil then return nil, "not found" end
        self.expiry[k] = clock + ttl
        return true
    end
    return d
end
local function context(i)
    return {
        ip = "198.51.100." .. i, admission_group = "dynamic",
        req_class = "navigation", req = { uri = "/route" },
        endpoint_id = "probe", endpoint_scope = "scope-a",
        automation_principal = "probe", automation_tier = "operator",
        operator_network_verified = true,
        automation_meter_claimed = true,
    }
end
local cases = {
    endpoint_guard = { section = "endpoint_guard", count = "endpoint_inflight",
        key = "endpoint_slot_key", degraded = "endpoint_degraded", ttl = 211,
        up = "endpoint_upstream_time" },
    dynamic_guard = { section = "dynamic_guard", count = "dynamic_total_inflight",
        degraded = "dynamic_guard_degraded", ttl = 211,
        up = "dynamic_guard_upstream_time" },
    operator_concurrency = { section = "automation_concurrency",
        count = "automation_concurrency_inflight", key = "automation_concurrency_slot_key",
        degraded = "automation_concurrency_degraded", ttl = 211,
        up = "automation_concurrency_upstream_time" },
    surge_guard = { section = "l7_surge_guard", count = "surge_inflight",
        key = "surge_slot_key", degraded = "surge_degraded", ttl = 361,
        up = "surge_upstream_time" },
    principal_churn = { section = "principal_churn", count = "principal_churn_ip_count",
        degraded = "principal_churn_degraded" },
}
local selected = os.getenv("SLOTS_CONSUMER")
for _, name in ipairs({ "endpoint_guard", "dynamic_guard", "operator_concurrency",
                       "surge_guard", "principal_churn" }) do
    if not selected or selected == name then
        local case_start = fail
        local success, message = pcall(function()
            local spec = cases[name]
            clock = 59
            local d = new_dict()
            local logs = {}
            ngx = {
                now = function() return clock end, time = function() return clock end,
                md5 = md5, shared = { antibot_cache = d },
                var = { document_root = "/home/probe/public_html", server_name = "probe.test",
                        uri = "/route", request_method = "GET" },
                status = 200, header = {}, is_subrequest = false,
                ERR = 3, WARN = 2, INFO = 1,
                log = function(...) logs[#logs + 1] = {...} end,
                say = function() end, exit = function() error("unexpected rejection") end,
            }
            local c = { enabled = true, mode = "shadow", limit = 20, max_inflight = 20,
                endpoints = { probe = { inflight = { mode = "shadow", limit = 20 } } },
                tenant_total = { mode = "shadow", limit = 20 },
                tenant_client = { mode = "off" }, server_client = { mode = "off" },
            }
            package.loaded["antibot.core.config"] = { [spec.section] = c }
            package.loaded["antibot.core.policy"] = { section = function(_, _, fallback) return fallback end }
            package.loaded["antibot.core.decision"] = { set = function() error("unexpected decision") end }
            package.loaded["antibot.core.site_scope"] = { host = function() return "probe.test" end }
            package.loaded["antibot.l7.origin_guard"] = {
                evaluate = function() return false end, pool_capacity = function() return nil end,
            }
            package.loaded["antibot.l7." .. name] = nil
            local guard = require("antibot.l7." .. name)
            local function admit(ctx) guard.admit(ctx); return ctx end
            local function slot(ctx)
                if spec.key then return ctx[spec.key] end
                for _, s in ipairs(ctx.dynamic_guard_slots or {}) do
                    if s.axis == "tenant_total" then return s.key end
                end
            end
            local a = context(1)
            local b = context(2)
            if name == "principal_churn" then
                b.ip = a.ip; b.automation_principal = "second"
                admit(a); admit(b)
                eq(a[spec.count], 1, name .. " first principal")
                eq(b[spec.count], 2, name .. " second principal")
                local nkey
                for k in pairs(d.values) do if k:match(":n$") then nkey = k end end
                eq(d.expiry[nkey], 59 + 62, name .. " default window TTL")
                eq(nkey:match(":(%d+):n$"), "1", name .. " clock selects bucket")
            else
                admit(a)
                local akey = assert(slot(a), "no slot key")
                eq(a[spec.count], 1, name .. " first slot")
                eq(d.expiry[akey], 59 + spec.ttl, name .. " default retention TTL")
                if name == "surge_guard" then
                    eq(akey, "sg:probe.test:slot:0", name .. " key namespace")
                else
                    eq(akey:match(":slot:(%d+)$"), "1", name .. " default bucket seconds")
                end
                clock = 61
                admit(b)
                eq(b[spec.count], 2, name .. " sum across bucket boundary")
                ngx.var.upstream_response_time = "0.100, 2.750 : 0.200"
                guard.after(a)
                eq(a[spec.up], 2.75, name .. " upstream parser maximum")
                eq(d:get(akey), nil, name .. " empty slot removed")
                local bkey = slot(b)
                eq(bkey == akey, false, name .. " clock advances slot bucket")
                guard.after(a)
                eq(d:get(bkey), 1, name .. " release is idempotent")
                guard.after(b)
                eq(d:get(bkey), nil, name .. " last slot removed")
                ngx.var.upstream_response_time = nil

                -- A TTL refresh failure must never decrement twice; every
                -- live-slot consumer now reports the degraded meter.
                local x, y = admit(context(3)), admit(context(4))
                local xkey = slot(x)
                d.expire_error = true
                guard.after(x)
                eq(d:get(xkey), 1, name .. " TTL failure decrements exactly once")
                eq(x[spec.degraded], true, name .. " reports release TTL error")
                guard.after(x)
                eq(d:get(xkey), 1, name .. " failed TTL release stays idempotent")
                d.expire_error = nil
                guard.after(y)
            end
            ngx.shared = nil
            clock = 180 -- previous release-TTL error was logged at second 61
            local log_count = #logs
            local absent = context(9)
            admit(absent)
            eq(absent[spec.degraded], true, name .. " missing dict fails open visibly")
            eq(#logs > log_count, true, name .. " missing dict emits local error")
            local logged = #logs
            admit(context(10))
            eq(#logs, logged, name .. " repeated dict error is rate limited")
        end)
        if not success then
            fail = fail + 1
            io.stderr:write("FAIL slots consumer: ", name, " runtime ", tostring(message), "\n")
        end
        print(string.format("slots_consumer_%s: %d failures", name, fail - case_start))
    end
end
print(string.format("slots_consumers_contract: %d pass, %d fail", pass, fail))
os.exit(fail == 0 and 0 or 1)
