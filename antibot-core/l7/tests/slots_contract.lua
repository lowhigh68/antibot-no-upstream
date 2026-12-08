-- Pure shared-dict mechanics. No policy or live Redis dependency.
local src = assert(os.getenv("ANTIBOT_SRC"), "ANTIBOT_SRC required")
if src:sub(-1) ~= "/" then src = src .. "/" end
local slots = assert(loadfile(src .. "l7/slots.lua"))()
local pass, fail = 0, 0
local function eq(actual, expected, name)
    if actual == expected then pass = pass + 1 else
        fail = fail + 1
        io.stderr:write("FAIL slots: ", name, " got=", tostring(actual),
                        " expected=", tostring(expected), "\n")
    end
end
local clock = 100
local function dictionary()
    local d = { values = {}, ttls = {}, gets = 0, increments = 0 }
    function d:get(k) self.gets = self.gets + 1; return self.values[k] end
    function d:incr(k, delta)
        self.increments = self.increments + 1
        if self.incr_error then return nil, self.incr_error end
        if self.values[k] == nil then return nil, "not found" end
        self.values[k] = self.values[k] + delta
        return self.values[k]
    end
    function d:add(k, v, ttl)
        if self.add_error then return nil, self.add_error end
        if self.race then self.values[k] = 5; return nil, "exists" end
        self.values[k], self.ttls[k] = v, ttl
        return true
    end
    function d:expire(k, ttl)
        if self.expire_error then return nil, self.expire_error end
        self.ttls[k] = ttl
        return true
    end
    function d:delete(k) self.values[k], self.ttls[k] = nil, nil end
    function d:set(k, v) self.values[k] = v; return true end
    return d
end
local d = dictionary()
ngx = { now = function() return clock + 0.25 end,
        time = function() return clock end, shared = { antibot_cache = d } }
eq(slots.now(), 100.25, "fractional clock")
ngx.now = nil
eq(slots.now(), 100, "time fallback")
eq(slots.dictionary(), d, "shared dictionary")
ngx.shared = nil
local v, err = slots.dictionary()
eq(v, nil, "missing shared dictionary")
eq(err, "antibot_cache missing", "missing dictionary reason")

v, err = slots.increment(d, "unit", 1, 181)
eq(v, 1, "unit delta is not TTL")
eq(err, nil, "increment succeeds")
eq(d.ttls.unit, 181, "TTL stays fourth argument")
eq(slots.increment(d, "unit", 0.125, 47), 1.125, "fractional work delta")
eq(d.ttls.unit, 47, "refresh TTL")
eq(slots.increment(d, "default", nil, 19), 1, "explicit nil delta defaults to 1")
local race = dictionary(); race.race = true
eq(slots.increment(race, "race", 2, 40), 7, "add race retries atomic incr")
local broken = dictionary(); broken.add_error = "no memory"
v, err = slots.increment(broken, "a", 1, 20)
eq(v, nil, "allocation failure")
eq(err, "no memory", "allocation error preserved")
broken = dictionary(); broken.incr_error = "not a number"
v, err = slots.increment(broken, "a", 1, 20)
eq(v, nil, "incr failure")
eq(err, "not a number", "incr error preserved")
d.expire_error = "expire denied"
v, err = slots.increment(d, "unit", 1, 20)
eq(v, 2.125, "TTL failure still reports changed counter")
eq(err, "expire denied", "increment TTL error")
local before = d.increments
local ttl_err
v, err, ttl_err = slots.decrement(d, "unit", 20)
eq(v, 1.125, "decrement changes counter before TTL failure")
eq(err, nil, "migration preserves legacy second result")
eq(ttl_err, "expire denied", "checked caller sees TTL failure")
eq(d.increments - before, 1, "TTL failure never retries decrement")
d.expire_error = nil
v, err = slots.decrement(d, "unit", 22)
eq(v, 0.125, "positive decrement")
eq(d.ttls.unit, 22, "positive decrement refreshes TTL")
eq(slots.decrement(d, "unit", 22), 0, "nonpositive becomes zero")
eq(d.values.unit, nil, "zero counter deleted")
v, err = slots.decrement(d, "absent", 22)
eq(v, 0, "missing counter is expired")
eq(err, "not found", "missing is observable")
local fallback = dictionary(); fallback.delete = nil; fallback.values.x = 1
slots.delete_key(fallback, "x")
eq(fallback.values.x, nil, "delete fallback uses set nil")

local function key(base, bucket) return "custom:" .. base .. ":" .. bucket end
d.values = { [key("a", 8)] = 3, [key("a", 9)] = 2,
             [key("a", 10)] = 99, [key("a", 7)] = 1000,
             [key("b", 10)] = 1000 }
d.gets = 0
eq(slots.total_inflight(d, "a", 10, 3, 4, key), 9,
   "sum honors namespace, horizon and atomic current value")
eq(d.gets, 2, "atomic current value is not reread")
eq(slots.total_inflight(d, "a", 10, 3, 0, key), 5,
   "zero current value is authoritative")
eq(slots.total_inflight(d, "a", 10, 3, nil, key), 104,
   "read current value only when absent")
eq(slots.total_inflight(d, "a", 11, 3, 1, key), 102,
   "advance drops old bucket")
eq(slots.max_upstream_time("0.125, 3.500 : 1.200"), 3.5, "retry time maximum")
eq(slots.max_upstream_time("0.000"), 0, "zero upstream time")
eq(slots.max_upstream_time("-"), nil, "unmeasured upstream time")
eq(slots.max_upstream_time(nil), nil, "missing upstream time")
eq(slots.max_upstream_time(""), nil, "empty upstream time")
print(string.format("slots_contract: %d pass, %d fail", pass, fail))
os.exit(fail == 0 and 0 or 1)
