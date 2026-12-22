local pass, fail = 0, 0
local function ok(v, name)
    if v then pass = pass + 1
    else fail = fail + 1; io.stderr:write("FAIL proxy_origin: ", name, "\n") end
end
local function eq(got, want, name)
    ok(got == want, name .. " got=" .. tostring(got) .. " want=" .. tostring(want))
end

local src = os.getenv("ANTIBOT_SRC") or "./antibot-core/"
if src:sub(-1) ~= "/" then src = src .. "/" end

-- Keep this contract composable if the runner later executes several suites
-- inside one Lua VM.  Every module/global changed below is restored at EOF.
local original_ngx = _G.ngx
local touched_modules = {
    "antibot.core.config",
    "antibot.core.proxy_origin",
    "antibot.core.origin_proof",
    "antibot.core.origin_registry",
    "antibot.core.secrets",
    "antibot.core.ip_scope",
    "antibot.core.ip_cidr",
    "antibot.core.data.cloudflare_cidrs",
    "antibot.core.redis_pool",
    "antibot.core.fingerprint.identity",
    "antibot.detection.bot.ua_claim",
    "antibot.core.access.verified_human",
    "antibot.core.access.whitelist",
    "antibot.transport.tls",
    "antibot.transport.http2",
    "antibot.transport",
}
local original_loaded = {}
for i = 1, #touched_modules do
    local name = touched_modules[i]
    original_loaded[name] = {
        present = package.loaded[name] ~= nil,
        value = package.loaded[name],
    }
end

-- The deployed directory is named `antibot`, while the repository directory
-- is `antibot-core`.  Resolve the namespace explicitly so this contract runs
-- in both places without creating a source-tree symlink.
local test_loader = function(name)
    local rel = name:match("^antibot%.(.+)$")
    if not rel then return nil end
    rel = rel:gsub("%.", "/")
    local f = loadfile(src .. rel .. ".lua")
    if f then return f end
    return loadfile(src .. rel .. "/init.lua")
end
table.insert(package.loaders, 1, test_loader)

local current_headers = {}
local cache = {}
_G.ngx = {
    ERR = 3, WARN = 4,
    var = {
        remote_addr = "8.8.8.8", realip_remote_addr = "",
        server_addr = "198.51.100.10", host = "example.test",
    },
    req = { get_headers = function() return current_headers end },
    config = { prefix = function() return "/tmp/antibot-proxy-test/" end },
    shared = { antibot_cache = {
        get = function(_, k) return cache[k] end,
        set = function(_, k, v) cache[k] = v; return true end,
        add = function(_, k, v) if cache[k] then return nil end; cache[k] = v; return true end,
    } },
    log = function() end,
}

local cfg = require "antibot.core.config"
local original_generic_rules = cfg.proxy_origin.generic.rules
local secrets = require "antibot.core.secrets"
secrets._set_for_test({
    origin_proof_secrets = {
        current = string.rep("o", 32),
        previous = string.rep("r", 32),
    },
})
local proof = require "antibot.core.origin_proof"
local generation = "0123456789abcdef0123456789abcdef"
local registry_mode = "active"
local pending_observed = false
package.loaded["antibot.core.origin_registry"] = {
    check = function(_, _, got_generation)
        if got_generation ~= generation then return nil, "generation_mismatch" end
        if registry_mode ~= "active" then return nil, registry_mode end
        return true, "active"
    end,
    observe_pending = function()
        pending_observed = true
        return true
    end,
    start = function() return true end,
}

-- A future config edit must not be able to reopen fleet-wide header trust by
-- reintroducing hosts="*". Cloudflare ignores host inventory and requires a
-- rule+zone proof for every client-IP restoration.
cfg.proxy_origin.cloudflare.hosts = { "*" }
package.loaded["antibot.core.proxy_origin"] = nil
local star_proxy = require "antibot.core.proxy_origin"
local star_cf
for _, r in ipairs(star_proxy.rules_for_test()) do
    if r.name == "cloudflare" then star_cf = r; break end
end
eq(star_cf and #(star_cf.hosts or {}) or -1, 0,
   "Cloudflare hosts=* cannot become a header grant")
eq(star_cf and star_cf.require_origin_proof, true,
   "Cloudflare always requires origin proof")

cfg.proxy_origin.cloudflare.hosts = nil
cfg.proxy_origin.generic.rules = {
    {
        name = "company_proxy",
        cidrs = { "45.32.0.0/16", "2001:4860:abcd::/48" },
        hosts = { "proxy.example", "*.proxy.example" },
        header = "x-forwarded-for",
    },
    {
        -- A local reverse proxy is a particularly important boundary: its
        -- RFC1918 peer must never grant LAN/self privileges to Internet users.
        name = "local_proxy",
        cidrs = { "10.20.0.0/16" },
        hosts = { "local-proxy.example" },
        header = "x-forwarded-for",
    },
}

package.loaded["antibot.core.proxy_origin"] = nil
package.loaded["antibot.core.ip_scope"] = nil
local proxy = require "antibot.core.proxy_origin"
local cidr  = require "antibot.core.ip_cidr"
local ip_scope = require "antibot.core.ip_scope"

-- Special-use addresses are rejected as claimed client IPs, but never grant
-- the LAN-internal trust bypass.
eq(ip_scope.is_non_public("100.64.0.1"), true, "CGNAT is not a public client address")
eq(ip_scope.is_non_public("100.127.255.254"), true, "CGNAT upper edge is non-public")
eq(ip_scope.is_non_public("100.63.255.255"), false, "address below CGNAT is public")
eq(ip_scope.is_non_public("100.128.0.0"), false, "address above CGNAT is public")
eq(ip_scope.is_non_public("169.254.0.1"), true, "IPv4 link-local is non-public")
eq(ip_scope.is_non_public("169.254.255.254"), true, "IPv4 link-local upper edge is non-public")
eq(ip_scope.is_non_public("169.253.255.255"), false, "address below link-local is public")
eq(ip_scope.is_non_public("169.255.0.0"), false, "address above link-local is public")
eq(ip_scope.is_private("100.64.0.1"), false, "CGNAT does not grant LAN trust")
eq(ip_scope.is_private("169.254.0.1"), false, "link-local does not grant LAN trust")

local function origin_header(zone, rule)
    local token, err = proof.issue(zone, rule or "cloudflare", generation)
    assert(token, err)
    return token
end

local function request(peer, headers, host, opts)
    opts = opts or {}
    current_headers = headers or {}
    ngx.var.host = host or "example.test"
    ngx.var.remote_addr = opts.remote_addr or peer
    ngx.var.realip_remote_addr = opts.realip_remote_addr or ""
    ngx.var.antibot_client_ip = ngx.var.remote_addr
    local ctx = {
        ip = ngx.var.remote_addr,
        ip_tcp = opts.ctx_peer or (opts.realip_remote_addr ~= "" and opts.realip_remote_addr or peer),
        req = { host = ngx.var.host },
    }
    proxy.run(ctx)
    return ctx
end

do
    local c = request("8.8.8.8", {}, "plain.example")
    eq(c.ip, "8.8.8.8", "direct client unchanged")
    eq(c.proxy_verified, false, "direct client is not proxy")
    eq(c.ip_is_aggregate, false, "direct client is individual")
    eq(c.client_ip_source, "tcp", "direct provenance")
end

do
    local c = request("2001:4860:4860::8888", {}, "plain.example")
    eq(c.ip, "2001:4860:4860:0:0:0:0:8888", "direct IPv6 normalized")
    eq(c.ip_spoofed, nil, "IPv6 spelling is not treated as RealIP spoof")
end

do
    local c = request("8.8.8.8", {
        ["cf-connecting-ip"] = "1.1.1.1",
        ["x-antibot-origin-proof"] = origin_header("example.test"),
    })
    eq(c.ip, "8.8.8.8", "untrusted header cannot replace IP")
    eq(c.proxy_spoof, true, "untrusted proxy claim is observable")
end

do
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = origin_header("example.test"),
    })
    eq(c.ip, "8.8.4.4", "Cloudflare restores IPv4 client")
    eq(c.proxy_vendor, "cloudflare", "Cloudflare provider")
    eq(c.proxy_client_ip_verified, true, "Cloudflare client proof")
    eq(c.ip_is_aggregate, false, "restored client remains bannable")
    eq(c.transport_scope, "proxy_edge", "transport belongs to edge")
    eq(c.proxy_proof_state, "signed_current", "Cloudflare current proof")
    eq(c.proxy_proof_zone, "example.test", "Cloudflare proof zone")
end

do
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
    }, "not-listed.example")
    -- Unproven mode (2026-12-22): the header is a per-client partition key.
    eq(c.ip, "8.8.4.4", "proofless CF header partitions clients")
    eq(c.ip_claim_unproven, true, "proofless client IP is marked unproven")
    eq(c.proxy_verified, true, "proofless Host still recognizes Cloudflare topology")
    eq(c.proxy_client_ip_verified, false,
       "proofless Host has no client-IP provenance")
    eq(c.proxy_header_error, "proof_missing",
       "proofless Host emits explicit degraded reason")
    eq(c.ip_is_aggregate, false, "proofless claim is not one collective edge")
    eq(c.client_ip_source, "unproven_cf-connecting-ip", "unproven provenance")
    eq(c.ip_tcp, "173.245.48.10", "edge stays in ip_tcp")
    eq(c.proxy_spoof, false,
       "known Cloudflare topology is degraded, not a direct-header spoof")
    eq(ngx.var.antibot_client_ip, "8.8.4.4",
       "Apache receives the unproven client, not the edge")
end

do
    -- Backend export: proven client exported; direct traffic untouched.
    request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = origin_header("example.test"),
    })
    eq(ngx.var.antibot_client_ip, "8.8.4.4", "Apache receives proven client")
    request("8.8.8.8", { ["cf-connecting-ip"] = "1.1.1.1" }, "plain.example")
    eq(ngx.var.antibot_client_ip, "8.8.8.8",
       "direct request keeps remote_addr for Apache")
    -- A vhost generated before the variable existed must not break.
    local saved_var = ngx.var
    ngx.var = setmetatable({}, {
        __index = saved_var,
        __newindex = function(t, k, v)
            if k == "antibot_client_ip" then error("variable not found for writing") end
            rawset(t, k, v)
        end,
    })
    local okrun = pcall(proxy.run, {
        ip = "173.245.48.10", ip_tcp = "173.245.48.10",
        req = { host = "not-listed.example" },
    })
    ngx.var = saved_var
    ok(okrun, "missing nginx variable does not fail the request")
end

do
    -- A claim that is itself a Cloudflare address (Worker subrequest) stays
    -- aggregate, as on the proven path.
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "173.245.48.99",
    }, "not-listed.example")
    eq(ngx.var.antibot_client_ip, "173.245.48.10",
       "aggregate edge keeps remote_addr for Apache")
    eq(c.ip, "173.245.48.10", "unproven CF-range claim keeps edge")
    eq(c.ip_is_aggregate, true, "unproven CF-range claim is aggregate")
    eq(c.ip_claim_unproven, false, "aggregate edge is not an unproven claim")
end

do
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "127.0.0.1",
    }, "not-listed.example")
    eq(c.ip, "173.245.48.10", "unproven loopback claim rejected")
    eq(c.ip_is_aggregate, true, "unproven loopback claim stays aggregate")
end

do
    local c = request("173.245.48.10", {}, "not-listed.example")
    eq(c.ip, "173.245.48.10", "proofless request without header keeps edge")
    eq(c.ip_is_aggregate, true, "proofless request without header is aggregate")
end

do
    -- Claiming the server's own public address grants no self privilege.
    local saved_server = ngx.var.server_addr
    ngx.var.server_addr = "8.8.8.9"
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.8.9",
    }, "not-listed.example")
    eq(require("antibot.core.ip_scope").is_self_ip("8.8.8.9"), true,
       "fixture: claimed address really is a self address")
    eq(c.ip, "8.8.8.9", "unproven self claim is only a partition key")
    eq(c.self_request, nil, "unproven self claim sets no self_request")
    eq(require("antibot.core.ip_scope").is_self(c), false,
       "unproven self claim cannot grant self privilege")
    ngx.var.server_addr = saved_server
end

do
    -- Operator switch: unproven_client=false restores the old aggregate edge.
    local rules = proxy.rules_for_test()
    local cf_rule
    for i = 1, #rules do if rules[i].name == "cloudflare" then cf_rule = rules[i] end end
    cf_rule.unproven_client = false
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
    }, "not-listed.example")
    cf_rule.unproven_client = true
    eq(c.ip, "173.245.48.10", "switch off keeps edge")
    eq(c.ip_is_aggregate, true, "switch off keeps aggregate")
end

do
    local c = request("173.245.48.10", {
        ["x-antibot-origin-proof"] = origin_header("example.test"),
    })
    eq(c.ip, "173.245.48.10", "missing header retains edge")
    eq(c.proxy_degraded, true, "missing header is degraded")
    eq(c.proxy_header_error, "missing", "missing reason")
    eq(c.ip_is_aggregate, true, "unresolved edge is aggregate")
end

do
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "10.0.0.7",
        ["x-antibot-origin-proof"] = origin_header("example.test"),
    })
    eq(c.ip, "173.245.48.10", "private header cannot become client")
    eq(c.proxy_header_error, "invalid_client", "private client rejected")
    eq(c.ip_is_aggregate, true, "invalid client leaves collective edge")
end

do
    local c = request("2606:4700::1234", {
        ["cf-connecting-ip"] = "2001:4860:4860::8888",
        ["x-antibot-origin-proof"] = origin_header("cf.example"),
    }, "api.cf.example")
    eq(c.proxy_verified, true, "Cloudflare IPv6 edge recognized")
    eq(c.ip, "2001:4860:4860:0:0:0:0:8888", "IPv6 client normalized")
end

do
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "240.1.2.3",
        ["cf-connecting-ipv6"] = "2001:4860:4860::8844",
        ["x-antibot-origin-proof"] = origin_header("example.test"),
    })
    eq(c.ip, "2001:4860:4860:0:0:0:0:8844", "Pseudo IPv4 restores original IPv6")
    eq(c.client_ip_source, "cf-connecting-ipv6", "Pseudo IPv4 provenance")
end

do
    -- Coexists safely if nginx RealIP is enabled later: peer still comes from
    -- realip_remote_addr while current remote_addr is already the client.
    local c = request("173.245.48.10", {
            ["cf-connecting-ip"] = "8.8.4.4",
            ["x-antibot-origin-proof"] = origin_header("example.test"),
        },
        "example.test", {
            remote_addr = "8.8.4.4", realip_remote_addr = "173.245.48.10",
        })
    eq(c.ip, "8.8.4.4", "nginx RealIP and Lua agree")
    eq(c.ip_tcp, "173.245.48.10", "nginx RealIP preserves edge")
end

do
    local c = request("45.32.1.5", {
        ["x-forwarded-for"] = "8.8.8.8, 45.32.2.9",
    }, "shop.proxy.example")
    eq(c.proxy_vendor, "company_proxy", "generic provider matched")
    eq(c.ip, "8.8.8.8", "XFF walks right-to-left over trusted hop")
    eq(c.proxy_hops, 2, "XFF hop count")
end

do
    local c = request("45.32.1.5", {
        ["x-forwarded-for"] = "8.8.8.8",
    }, "wrong.example")
    eq(c.proxy_verified, false, "generic provider is host-scoped")
    eq(c.ip, "45.32.1.5", "host mismatch retains peer")
    eq(c.proxy_spoof, true, "host mismatch claim is spoof telemetry")
end

do
    local c = request("10.20.0.7", {
        ["x-forwarded-for"] = "8.8.8.8",
    }, "local-proxy.example")
    eq(c.proxy_verified, true, "private generic proxy is provenance-verified")
    eq(c.ip, "8.8.8.8", "private proxy restores public client")
    eq(require("antibot.core.ip_scope").is_self(c), false,
       "private proxy peer cannot grant self privilege")
end

do
    local c = request("10.20.0.7", {}, "local-proxy.example")
    eq(c.proxy_degraded, true, "private proxy missing header is degraded")
    eq(require("antibot.core.ip_scope").is_self(c), false,
       "degraded private proxy cannot grant self privilege")
end

-- LAN whitelist is valid only for a direct TCP client, not for a trusted
-- private proxy peer carrying an Internet client.
do
    package.loaded["antibot.core.redis_pool"] = {
        safe_get = function() return nil end,
        safe_set = function() return true end,
    }
    package.loaded["antibot.core.fingerprint.identity"] = {
        build_from = function() return "unused" end,
    }
    package.loaded["antibot.detection.bot.ua_claim"] = {
        is_browser_wrapped = function() return false end,
        claims_automation = function() return false end,
    }
    package.loaded["antibot.core.access.verified_human"] = {
        check_cookie = function() return false end,
    }
    package.loaded["antibot.core.access.whitelist"] = nil
    ngx.var.uri = "/shop"
    -- Empty UA keeps this test focused on the LAN boundary and avoids entering
    -- the unrelated device-cookie recovery path.
    ngx.var.http_user_agent = ""
    ngx.var.cookie_antibot_fp = nil
    ngx.var.scheme = "https"
    ngx.header = {}

    local whitelist = require "antibot.core.access.whitelist"
    local proxied = request("10.20.0.7", {
        ["x-forwarded-for"] = "8.8.8.8",
    }, "local-proxy.example")
    local allowed, reason = whitelist.check(proxied)
    eq(allowed, false, "private proxy does not enter LAN whitelist")
    eq(reason, nil, "private proxy has no LAN allow reason")

    package.loaded["antibot.core.redis_pool"].safe_get = function(k)
        if k == "wl:8.8.4.4" then return "1" end
        return nil
    end
    local claimed = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
    }, "not-listed.example")
    allowed, reason = whitelist.check(claimed)
    eq(allowed, false, "unproven CF claim cannot use operator IP whitelist")
    local real = request("8.8.4.4", {}, "plain.example")
    allowed, reason = whitelist.check(real)
    eq(reason, "ip_whitelist", "direct whitelisted IP still allowed")
    package.loaded["antibot.core.redis_pool"].safe_get = function() return nil end

    local direct = request("10.30.0.7", {}, "plain.example")
    allowed, reason = whitelist.check(direct)
    eq(allowed, true, "direct private client retains LAN whitelist")
    eq(reason, "lan_internal", "direct private client LAN reason")
end

do
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = { "8.8.8.8", "1.1.1.1" },
        ["x-antibot-origin-proof"] = origin_header("example.test"),
    })
    eq(c.proxy_header_error, "duplicate", "duplicate single-IP header rejected")
    eq(c.ip_is_aggregate, true, "duplicate header cannot sentence edge")
end

do
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = origin_header("other.test"),
    }, "example.test")
    eq(c.ip, "173.245.48.10", "cross-zone proof cannot restore client")
    eq(c.proxy_header_error, "proof_zone_mismatch", "cross-zone proof reason")
    eq(c.proxy_proof_zone, "other.test", "mismatch zone remains observable")
    eq(c.ip_is_aggregate, true, "cross-zone failure remains aggregate")
end

do
    local token = origin_header("example.test")
    token = token:sub(1, -2) .. (token:sub(-1) == "0" and "1" or "0")
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = token,
    }, "example.test")
    eq(c.proxy_header_error, "proof_signature", "bad proof signature rejected")
    eq(c.ip_is_aggregate, true, "bad proof cannot create individual IP")
end

do
    local old_v1 = "v1.example.test." .. string.rep("0", 64)
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = old_v1,
    }, "example.test")
    eq(c.proxy_header_error, "proof_format", "V1 token cannot bypass V2 registry")
end

do
    local other_generation = "11111111111111111111111111111111"
    local token = assert(proof.issue(
        "example.test", "cloudflare", other_generation))
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = token,
    }, "example.test")
    eq(c.proxy_header_error, "proof_registry_generation_mismatch",
       "signed but inactive generation is rejected")
end

do
    -- Warm the cryptographic cache first, then revoke authorization outside
    -- that cache.  A cache hit must still consult the live registry.
    local token = origin_header("example.test")
    registry_mode = "active"
    request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = token,
    }, "example.test")
    registry_mode = "pending"
    pending_observed = false
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = token,
    }, "example.test")
    eq(c.ip, "8.8.4.4", "pending registry falls back to unproven claim")
    eq(c.ip_claim_unproven, true, "pending registry is not a proven client")
    eq(c.proxy_client_ip_verified, false, "pending registry revokes cached proof")
    eq(c.proxy_header_error, "proof_registry_pending",
       "pending registry has explicit reason")
    eq(pending_observed, true, "pending proof observation is recorded")
    registry_mode = "active"
end

do
    local previous_secret = string.rep("r", 32)
    local current_secret = string.rep("o", 32)
    -- Generate with the previous key as current, then restore the rotation
    -- pair before verification.
    secrets._set_for_test({ origin_proof_secrets = { current = previous_secret } })
    proof._reset_cache_for_test()
    local previous_token = assert(proof.issue(
        "example.test", "cloudflare", generation))
    secrets._set_for_test({ origin_proof_secrets = {
        current = current_secret, previous = previous_secret,
    } })
    proof._reset_cache_for_test()
    local c = request("173.245.48.10", {
        ["cf-connecting-ip"] = "8.8.4.4",
        ["x-antibot-origin-proof"] = previous_token,
    }, "www.example.test")
    eq(c.ip, "8.8.4.4", "previous proof key remains valid during rotation")
    eq(c.proxy_proof_state, "signed_previous", "previous proof telemetry")
    eq(c.proxy_proof_zone, "example.test", "apex proof covers subdomain")
end

do
    local p29 = assert(cidr.compile("2a06:98c0::/29"))
    ok(cidr.contains(p29, "2a06:98c7:ffff::1"), "IPv6 /29 upper member")
    ok(not cidr.contains(p29, "2a06:98c8::1"), "IPv6 /29 boundary")
    local p13 = assert(cidr.compile("104.16.0.0/13"))
    ok(cidr.contains(p13, "104.23.255.255"), "IPv4 /13 upper member")
    ok(not cidr.contains(p13, "104.24.0.1"), "IPv4 /13 boundary")
end

-- Transport signals must not attribute the edge handshake to the client.
do
    local calls = { tls = 0, h2 = 0 }
    package.loaded["antibot.transport.tls"] = {
        run = function() calls.tls = calls.tls + 1 end,
    }
    package.loaded["antibot.transport.http2"] = {
        run = function() calls.h2 = calls.h2 + 1 end,
    }
    package.loaded["antibot.transport"] = nil
    local transport = assert(loadfile(src .. "transport/init.lua"))()
    local proxied = { proxy_verified = true, ja3 = "edge", h2_bot_confidence = 1 }
    transport.run(proxied)
    eq(calls.tls, 0, "proxy does not consume edge JA3")
    eq(calls.h2, 0, "proxy does not consume edge H2")
    eq(proxied.ja3, nil, "edge JA3 cleared")
    eq(proxied.h2_bot_confidence, 0.0, "edge H2 score cleared")
    transport.run({ proxy_verified = false })
    eq(calls.tls, 1, "direct transport still runs TLS")
    eq(calls.h2, 1, "direct transport still runs H2")
end

-- Restore mutable config before restoring package.loaded: another suite may
-- already hold the same config table by reference.
cfg.proxy_origin.cloudflare.hosts = nil
cfg.proxy_origin.generic.rules = original_generic_rules
eq(cfg.proxy_origin.generic.rules, original_generic_rules,
   "contract restores generic proxy policy")

for i = #package.loaders, 1, -1 do
    if package.loaders[i] == test_loader then
        table.remove(package.loaders, i)
        break
    end
end
for i = 1, #touched_modules do
    local name = touched_modules[i]
    local old = original_loaded[name]
    package.loaded[name] = old.present and old.value or nil
end
_G.ngx = original_ngx

print(("proxy_origin_contract: %d qua, %d hong"):format(pass, fail))
if fail > 0 then os.exit(1) end
