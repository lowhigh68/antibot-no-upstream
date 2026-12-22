-- Trusted reverse-proxy boundary.
--
-- A proxy range is transport provenance, never an allow verdict.  Only after
-- the unforgeable TCP peer matches a configured CIDR may a rule provide the
-- end-client IP from one named header.  The restored client then traverses the
-- normal AntiBot/WAF pipeline exactly like a direct client.

local _M = {}

local cfg       = require "antibot.core.config"
local ip_scope  = require "antibot.core.ip_scope"
local ip_cidr   = require "antibot.core.ip_cidr"
local cf_cidrs  = require "antibot.core.data.cloudflare_cidrs"
local origin_proof = require "antibot.core.origin_proof"
local origin_registry = require "antibot.core.origin_registry"

local CLAIM_HEADERS = {
    "cf-connecting-ip", "cf-connecting-ipv6", "true-client-ip",
    "x-forwarded-for", "x-real-ip", "x-antibot-origin-proof",
}
local ALLOWED_HEADERS = {
    ["cf-connecting-ip"] = true,
    ["cf-connecting-ipv6"] = true,
    ["true-client-ip"]   = true,
    ["x-forwarded-for"]  = true,
    ["x-real-ip"]        = true,
}

local function normalize_host(host)
    host = tostring(host or ""):lower():gsub("%.$", "")
    host = host:match("^([^:]+)") or host
    return host
end

local function host_matches(patterns, host)
    host = normalize_host(host)
    for i = 1, #(patterns or {}) do
        local p = normalize_host(patterns[i])
        if p == "*" or p == host then return true end
        if p:sub(1, 2) == "*." then
            local suffix = p:sub(2)
            if #host > #suffix and host:sub(-#suffix) == suffix then return true end
        end
    end
    return false
end

local function compile_rule(raw, fallback_name)
    if type(raw) ~= "table" then return nil end
    local header = tostring(raw.header or ""):lower()
    if not ALLOWED_HEADERS[header] then return nil end
    local ranges, errors = ip_cidr.compile_list(raw.cidrs)
    if #ranges == 0 then return nil end
    if #errors > 0 and ngx and ngx.log then
        ngx.log(ngx.ERR, "[proxy_origin] invalid CIDR rule=",
            tostring(raw.name or fallback_name), " errors=", table.concat(errors, ","))
    end
    return {
        name   = tostring(raw.name or fallback_name or "proxy"),
        header = header,
        fallback_header = ALLOWED_HEADERS[tostring(raw.fallback_header or ""):lower()]
            and tostring(raw.fallback_header):lower() or nil,
        hosts  = raw.hosts or {},
        ranges = ranges,
        require_origin_proof = raw.require_origin_proof == true,
        unproven_client = raw.unproven_client == true,
        proof_header = tostring(raw.proof_header
            or "x-antibot-origin-proof"):lower(),
    }
end

local function build_rules()
    local out = {}
    local c = cfg.proxy_origin or {}
    if c.enabled == false then return out end

    local cf = c.cloudflare or {}
    if cf.enabled ~= false then
        local rule = compile_rule({
            name   = "cloudflare",
            header = cf.header or "cf-connecting-ip",
            fallback_header = "cf-connecting-ipv6",
            -- Cloudflare is a shared multi-tenant network. CIDR membership is
            -- topology, not authority. A host-bound HMAC proof replaces the
            -- manual host inventory and is mandatory for header restoration.
            hosts  = {},
            cidrs  = cf_cidrs,
            require_origin_proof = true,
            -- false = old behaviour (proofless zone stays one aggregate edge).
            unproven_client = cf.unproven_client ~= false,
            proof_header = cf.proof_header,
        }, "cloudflare")
        if rule then out[#out + 1] = rule end
    end

    local generic = c.generic or {}
    for i = 1, #(generic.rules or {}) do
        local rule = compile_rule(generic.rules[i], "proxy_" .. tostring(i))
        if rule then out[#out + 1] = rule end
    end
    return out
end

-- Compiled once per worker/module load.  No DNS, Redis or file I/O occurs on
-- the request path; changing trust policy therefore deliberately needs reload.
local RULES = build_rules()

local function headers()
    local ok, h = pcall(ngx.req.get_headers)
    if not ok or type(h) ~= "table" then return {} end
    return h
end

local function header_value(h, name)
    local v = h[name]
    if type(v) == "table" then return nil, "duplicate" end
    if type(v) ~= "string" or v == "" then return nil, "missing" end
    return v, nil
end

local function applicable_rules(host)
    local out = {}
    for i = 1, #RULES do
        if RULES[i].require_origin_proof
           or host_matches(RULES[i].hosts, host) then
            out[#out + 1] = RULES[i]
        end
    end
    return out
end

local function trusted_by(rules, ip)
    for i = 1, #rules do
        if ip_cidr.contains_any(rules[i].ranges, ip) then return true end
    end
    return false
end

local function matching_rule(rules, peer)
    for i = 1, #rules do
        if ip_cidr.contains_any(rules[i].ranges, peer) then return rules[i] end
    end
    return nil
end

local function matching_named_rule(rules, peer, name)
    for i = 1, #rules do
        if rules[i].name == name
           and ip_cidr.contains_any(rules[i].ranges, peer) then
            return rules[i]
        end
    end
    return nil
end

local function single_client(value)
    local parsed = ip_cidr.parse(value)
    if not parsed or not ip_cidr.is_public(parsed) then return nil, "invalid_client" end
    return ip_cidr.normalize(parsed), nil, 1
end

local function xff_client(value, trusted_rules)
    local chain = {}
    for item in tostring(value):gmatch("[^,]+") do
        if #chain >= 32 then return nil, "too_many_hops" end
        local parsed = ip_cidr.parse(item)
        if not parsed then return nil, "invalid_hop" end
        chain[#chain + 1] = parsed
    end
    if #chain == 0 then return nil, "empty_chain" end

    -- Proxies append the address they received to the right.  Walk back across
    -- known proxies and stop at the nearest untrusted hop.
    for i = #chain, 1, -1 do
        if not trusted_by(trusted_rules, chain[i]) then
            if not ip_cidr.is_public(chain[i]) then return nil, "private_client" end
            return ip_cidr.normalize(chain[i]), nil, #chain
        end
    end
    return nil, "all_hops_trusted"
end

local function extract_client(rule, h, trusted_rules)
    local value, err = header_value(h, rule.header)
    if value then
        local client, parse_err, hops
        if rule.header == "x-forwarded-for" then
            client, parse_err, hops = xff_client(value, trusted_rules)
        else
            client, parse_err, hops = single_client(value)
        end
        if client then return client, nil, hops, rule.header end
        err = parse_err
    end

    -- Cloudflare Pseudo IPv4 "Overwrite Headers" uses a Class-E pseudo value
    -- in CF-Connecting-IP and preserves the real visitor in this IPv6 header.
    if rule.fallback_header then
        local fallback = header_value(h, rule.fallback_header)
        if fallback then
            local client, fallback_err, hops = single_client(fallback)
            if client then
                return client, nil, hops, rule.fallback_header
            end
            err = fallback_err or err
        end
    end
    return nil, err
end

local function mark_claim_spoof(ctx, h, peer, host)
    for i = 1, #CLAIM_HEADERS do
        local v = h[CLAIM_HEADERS[i]]
        if v and v ~= "" then
            ctx.proxy_spoof = true
            ctx.proxy_spoof_header = CLAIM_HEADERS[i]
            ngx.log(ngx.WARN,
                "[proxy_origin] untrusted peer sent proxy header peer=",
                tostring(peer), " host=", tostring(host),
                " header=", CLAIM_HEADERS[i])
            return
        end
    end
end

function _M.is_cloudflare(ip)
    for i = 1, #RULES do
        if RULES[i].name == "cloudflare" then
            return ip_cidr.contains_any(RULES[i].ranges, ip)
        end
    end
    return false
end

local function resolve(ctx)
    local peer = ctx.ip_tcp
    if not peer or peer == "" then peer = ip_scope.tcp_peer() end
    peer = ip_cidr.normalize(peer) or tostring(peer or "")

    local host = normalize_host((ctx.req and ctx.req.host) or ngx.var.host)
    local current = ctx.ip or ngx.var.remote_addr or peer
    local current_normalized = ip_cidr.normalize(current) or tostring(current or "")
    local h = headers()
    local rules = applicable_rules(host)
    local rule = matching_rule(rules, peer)

    ctx.ip_tcp                   = peer
    ctx.proxy_verified           = false
    ctx.proxy_vendor             = nil
    ctx.proxy_rule               = nil
    ctx.proxy_edge_ip            = nil
    ctx.proxy_client_ip_verified = false
    ctx.proxy_header             = nil
    ctx.proxy_header_error       = nil
    ctx.proxy_hops               = nil
    ctx.proxy_degraded           = false
    ctx.proxy_spoof              = false
    ctx.proxy_spoof_header       = nil
    ctx.proxy_proof_state        = nil
    ctx.proxy_proof_zone         = nil
    ctx.behind_proxy             = false
    ctx.ip_is_aggregate          = false
    ctx.ip_claim_unproven        = false
    ctx.client_ip_source         = "tcp"
    ctx.transport_scope          = "client"

    if not rule then
        -- Cloudflare CIDRs prove edge topology globally, but never grant
        -- client-header trust by themselves. This fallback also covers a
        -- disabled/malformed rule: retain the edge as aggregate and ignore
        -- every claim.
        local edge_rule = matching_named_rule(RULES, peer, "cloudflare")
        if edge_rule then
            ctx.ip                       = peer
            ctx.proxy_verified           = true
            ctx.behind_proxy             = true
            ctx.proxy_vendor             = edge_rule.name
            ctx.proxy_rule               = edge_rule.name
            ctx.proxy_edge_ip            = peer
            ctx.proxy_client_ip_verified = false
            ctx.proxy_header             = edge_rule.header
            ctx.proxy_header_error       = "host_untrusted"
            ctx.proxy_degraded           = true
            ctx.ip_is_aggregate          = true
            ctx.client_ip_source         = "proxy_edge"
            ctx.transport_scope          = "proxy_edge"
            return true, false
        end

        -- If nginx RealIP was enabled independently but Lua has no matching
        -- trust rule, never retain a public address copied from that header.
        if peer ~= "" and current_normalized ~= peer then
            ctx.ip_spoofed = current_normalized
            current = peer
        else
            current = current_normalized
        end
        ctx.ip = ip_cidr.normalize(current) or tostring(current or "")
        mark_claim_spoof(ctx, h, peer, host)
        return true, false
    end

    ctx.proxy_verified  = true
    ctx.behind_proxy    = true
    ctx.proxy_vendor    = rule.name
    ctx.proxy_rule      = rule.name
    ctx.proxy_edge_ip   = peer
    ctx.proxy_header    = rule.header
    ctx.transport_scope = "proxy_edge"

    if rule.require_origin_proof then
        local raw_proof, proof_header_err = header_value(h, rule.proof_header)
        local proof_ok, proof_state, proof_zone, proof_generation
        if raw_proof then
            proof_ok, proof_state, proof_zone, proof_generation = origin_proof.verify(
                raw_proof, host, rule.name)
        else
            proof_state = proof_header_err or "missing"
        end
        ctx.proxy_proof_state = proof_state
        ctx.proxy_proof_zone  = proof_zone
        ctx.proxy_proof_generation = proof_generation
        if proof_ok then
            local active, registry_state = origin_registry.check(
                rule.name, proof_zone, proof_generation)
            if not active then
                if registry_state == "pending" then
                    origin_registry.observe_pending(
                        rule.name, proof_zone, proof_generation)
                end
                proof_ok = false
                proof_state = "registry_" .. tostring(registry_state or "invalid")
                ctx.proxy_proof_state = proof_state
            end
        end
        if not proof_ok then
            ctx.proxy_client_ip_verified = false
            ctx.proxy_header_error       = "proof_" .. tostring(proof_state or "invalid")
            ctx.proxy_degraded           = true
            -- Unproven mode (2026-12-22, maitel.vn): customers cannot be
            -- expected to configure a CF Transform Rule, and an aggregate edge
            -- made every visitor share one IP state. A proofless (or not yet
            -- activated) zone therefore uses the CF header as a PARTITION key
            -- so scoring/rate/session behave per client as on direct traffic.
            -- It grants nothing: ip_claim_unproven blocks self/LAN trust
            -- (proxy_client_ip_verified stays false) and every persistent
            -- IP-keyed punitive write, so a forged value can only hurt the
            -- forger. A present-but-invalid proof stays aggregate.
            local unproven_ok = rule.unproven_client
                and (proof_state == "missing"
                     or tostring(proof_state):sub(1, 9) == "registry_")
            local client, _, hops, source
            if unproven_ok then
                client, _, hops, source = extract_client(rule, h, rules)
            end
            if client and not trusted_by(rules, client) then
                ctx.ip                = client
                ctx.ip_claim_unproven = true
                ctx.client_ip_source  = "unproven_" .. tostring(source or rule.header)
                ctx.proxy_hops        = hops
                ctx.ip_is_aggregate   = false
                return true, false
            end
            ctx.ip                       = peer
            ctx.client_ip_source         = "proxy_edge"
            ctx.ip_is_aggregate          = true
            return true, false
        end
    else
        ctx.proxy_proof_state = "not_required"
    end

    local client, err, hops, source = extract_client(rule, h, rules)
    if client then
        ctx.ip                       = client
        ctx.proxy_client_ip_verified = true
        ctx.client_ip_source         = source or rule.header
        ctx.proxy_header             = source or rule.header
        ctx.proxy_hops               = hops
        -- A value that is itself another trusted edge remains aggregate.  It
        -- may be a proxy-to-proxy/Worker request, not one end-user address.
        ctx.ip_is_aggregate = trusted_by(rules, client)
        -- Safe self-traffic recovery through a verified proxy.  The header
        -- cannot grant this unless the TCP peer already passed the CIDR gate.
        ctx.self_request = ip_scope.is_self_ip(client)
    else
        ctx.ip                       = peer
        ctx.proxy_client_ip_verified = false
        ctx.client_ip_source         = "proxy_edge"
        ctx.proxy_header_error       = err or "invalid"
        ctx.proxy_degraded           = true
        ctx.ip_is_aggregate          = true
    end

    return true, false
end

-- Apache behind OpenResty learns the client from X-Client-IP.  The generator
-- (nginx/da_to_openresty.sh) declares `set $antibot_client_ip $remote_addr`
-- per server and sends that variable instead of $remote_addr, so a request
-- through a proxy reaches Apache with the same client address Lua scores.
-- Only a client separated from the edge (verified or unproven) is exported;
-- an aggregate edge keeps $remote_addr.  pcall: a vhost generated before this
-- change has no such variable and must keep working unchanged.
local function export_backend_ip(ctx)
    if ctx.behind_proxy and not ctx.ip_is_aggregate
       and ctx.ip and ctx.ip ~= "" and ctx.ip ~= ctx.ip_tcp then
        pcall(function() ngx.var.antibot_client_ip = ctx.ip end)
    end
end

function _M.run(ctx)
    ctx = ctx or {}
    local ok, exit = resolve(ctx)
    export_backend_ip(ctx)
    return ok, exit
end

function _M.rules_for_test()
    return RULES
end

-- init_worker itself cannot use Redis cosockets.  The registry owns the
-- deferred timer and keeps request-path authorization in shared memory.
function _M.init_worker()
    return origin_registry.start()
end

return _M
