local _M = {}
local decision = require "antibot.core.decision"
local policy = require "antibot.core.policy"

local ip_scope = require "antibot.core.ip_scope"
local goodbot_registry = require "antibot.core.goodbot_registry"

local FATAL_FIELDS = { "ip", "ua", "req" }

function _M.init(ctx)
    -- MOT HEADER KHONG BAO GIO DUOC PHEP KHAI MINH LA DIA CHI NOI BO.
    --
    -- `ngx.var.remote_addr` chi la dia chi TCP that CHUNG NAO khong co
    -- `real_ip_header`. Khi co (vi du `nginx/CF/cloudflare-realip.conf` dat
    -- `real_ip_header CF-Connecting-IP`), no la gia tri sao chep NGUYEN VAN tu
    -- mot header, va module realip cua nginx KHONG kiem tra dia chi thay the co
    -- phai IP cong cong hay khong — `127.0.0.1`, `10.x`, `192.168.x`, `::1`
    -- deu duoc nhan.
    --
    -- Chuoi hau qua neu khong chan o day: `ctx.ip = "127.0.0.1"` =>
    -- `access/whitelist.lua` tra `lan_internal` => `ctx.whitelisted = true` =>
    -- pipeline thoat ngay o buoc 4. Bo qua scoring, l7, ip_ban_check,
    -- detection, PoW. Va tin hieu WAF thang duoc `verified` nhung KHONG thang
    -- `whitelisted`, nen ca luat chan WP-path lan `dotfile_exposed` cung bi bo
    -- qua. Tuc mot header duy nhat go bo toan bo he thong.
    --
    -- Chan o TANG LUA chu khong chi o config, vi bat bien nay phai dung du ai
    -- them `set_real_ip_from` o dau, luc nao, cho domain nao.
    --
    -- CHI thay the khi dia chi bi ghi de LA dai noi bo. IP cong cong gia mao
    -- thi khong xu ly duoc o day — do la ban chat cua viec tin header cua mot
    -- proxy, va cach sua nam o cho gioi han `set_real_ip_from`, khong phai o
    -- day.
    local tcp_ip = ip_scope.tcp_peer()
    local ip     = ngx.var.remote_addr or ""

    if tcp_ip ~= "" and ip ~= tcp_ip and ip_scope.is_non_public(ip) then
        ngx.log(ngx.WARN,
            "[ctx] tu choi dia chi noi bo do header khai: ", ip,
            " — dung dia chi TCP that: ", tcp_ip,
            " host=", ngx.var.host or "?")
        ctx.ip_spoofed = ip
        ip = tcp_ip
    end

    ctx.ip     = ip
    ctx.ip_tcp = tcp_ip
    ctx.port = tonumber(ngx.var.remote_port) or 0
    ctx.ua   = ngx.var.http_user_agent or ""

    ctx.req = {
        uri            = ngx.var.request_uri        or "/",
        method         = ngx.var.request_method     or "GET",
        host           = ngx.var.host               or "",
        scheme         = ngx.var.scheme             or "http",
        accept         = ngx.var.http_accept        or "",
        referer        = ngx.var.http_referer       or "",
        proto          = ngx.var.server_protocol    or "",
        content_type   = ngx.var.http_content_type      or "",
        accept_lang    = ngx.var.http_accept_language   or "",
        accept_enc     = ngx.var.http_accept_encoding   or "",
        connection     = ngx.var.http_connection        or "",
        sec_fetch_site = ngx.var.http_sec_fetch_site    or "",
        sec_fetch_mode = ngx.var.http_sec_fetch_mode    or "",
        sec_fetch_dest = ngx.var.http_sec_fetch_dest    or "",
    }

    ctx.ja3            = nil
    ctx.ja3_raw        = nil
    ctx.ja3_partial    = nil
    ctx.tls_version    = nil

    ctx.h2_sig         = nil
    ctx.h2_order       = nil

    ctx.identity       = nil
    ctx.network_id     = nil       -- coarse IP+ua_norm key; never a device identity
    ctx.actor_id       = nil       -- signed host-bound browser actor, never IP-derived
    ctx.actor_kind     = nil
    ctx.actor_presented = false    -- true only for a valid cookie received in this request
    ctx.actor_valid     = false
    ctx.actor_invalid   = nil
    ctx.actor_issued    = false
    ctx.actor_issue_error = nil
    ctx.ua_norm        = nil
    ctx.fp_light       = nil
    ctx.fp_full        = nil
    ctx.fp_quality     = 0.25
    ctx.fp_degraded    = false
    ctx.ban_id         = nil
    ctx.ban_id_kind    = nil
    ctx.ban_scope      = nil
    ctx.ban_host       = nil
    ctx.ban_key        = nil
    ctx.ban_legacy     = false
    ctx.ban_violation  = nil

    ctx.asn            = nil
    -- IP-type scoring da bi go end-to-end: cloud/datacenter ownership khong tu
    -- no phan biet bot voi user that tren shared hosting. `ip_rep`, `ip_risk`
    -- va `ext_rep` la cac truc reputation rieng con song.
    ctx.ip_shared      = false       -- Tier 1 (lenient): distinct-UA/IP high → dampen per-IP reputation
    ctx.ip_shared_verified = false   -- Tier 2 (strict): shared AND real cookied users → IP-ban immunity
    ctx.ip_real_users  = 0           -- legacy cookie-bearing identities (farm ratio)
    ctx.ip_known_users = 0           -- first-party-cookie identities (Tier-2 immunity)
    ctx.ip_farm_suspect = false      -- Phase 2: shared IP with mobile-farm signature (many UAs, very low cookie-ratio)
    -- Dat boi core/proxy_origin.lua ngay sau init, truoc moi bo dem theo IP.
    -- `behind_proxy` chi mo ta topology; `ip_is_aggregate` moi quyet dinh co
    -- duoc ket toi theo IP hay khong. Khi header da duoc xac minh, ctx.ip la
    -- client va van chay day du rate/ban/WAF nhu direct traffic.
    ctx.behind_proxy             = false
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
    ctx.proxy_proof_generation   = nil
    ctx.ip_is_aggregate          = false
    ctx.ip_claim_unproven        = false  -- CF header used without origin proof
    ctx.client_ip_source         = "tcp"
    ctx.transport_scope          = "client"

    ctx.ip_rep         = 0.0
    ctx.asn_rep        = 0.0

    ctx.rate_flag      = false
    ctx.burst_flag     = false
    ctx.rate           = 0
    ctx.burst          = 0

    ctx.session        = nil
    ctx.sess_len       = 0
    ctx.session_flag   = 0.0
    ctx.graph_flag     = 0.0
    ctx.ua_cluster     = 0
    ctx.ip_cluster     = 0
    ctx.uri_cluster    = 0
    ctx.swarm          = false
    ctx.anomaly_score  = 0.0
    ctx.bot_score      = 0.0
    ctx.behavior_score = 0.0
    ctx.baseline_ua    = false
    ctx.entropy        = 0.35
    ctx.subnet_diversity = 0

    ctx.whitelisted      = false
    ctx.good_bot_claimed = false
    ctx.banned           = false
    ctx.verified         = false

    -- Generic automation claim, available before every admission/WAF/ban
    -- fast-exit.  This is syntax, not trust: identity verification remains in
    -- detection/bot and may later promote unknown -> attested/verified or mark
    -- a registered identity contradicted.
    local automation = goodbot_registry.inspect(ctx.ua)
    ctx.automation_inspect   = automation
    ctx.automation_claimed   = automation.automation_claimed == true
    ctx.browser_wrapped_claim = automation.browser_wrapped == true
    -- Meter-only includes opaque machine clients (`product` or
    -- `product/version`).  Keep it separate from `automation_claimed`: a
    -- generic curl/app UA must not lose verified-human access merely because
    -- it is useful to count as machine-shaped traffic.
    ctx.automation_meter_claimed = automation.automation_meter_claimed == true
    ctx.automation_principal = automation.canonical_name
        or (automation.contact_claimed and "contact-client" or nil)
    ctx.automation_contact_only = automation.contact_claimed == true
        and automation.operator_claimed ~= true
    ctx.automation_contact_attestable = automation.contact_attestable == true
    ctx.automation_machine_only = automation.machine_claimed == true
        and ctx.automation_claimed ~= true
    ctx.automation_tier      = ctx.automation_meter_claimed and "unknown" or nil
    ctx.automation_proof     = ctx.automation_machine_only and "machine_shape"
        or (ctx.automation_claimed and "claim_only" or nil)
    ctx.automation_observed  = false
    ctx.operator_network_verified = false
    ctx.operator_network_name = nil
    ctx.operator_network_mode = nil
    ctx.operator_network_bind = nil

    -- S2.5 attest fields (Phase 1).
    -- ua_check populates {bot_ua_compliant, bot_contact_host, browser_ua_pattern, analyzer_marker}.
    -- bot/init.lua sets bot_identity_tier="S2.5" when contact_attest or analyzer_attest fires.
    -- dns_rev populated by dns_reverse (existing field, kept for back-compat).
    ctx.bot_ua_compliant    = false
    ctx.bot_contact_host    = nil
    ctx.browser_ua_pattern  = false
    ctx.analyzer_marker     = nil
    ctx.bot_identity_tier   = nil
    -- Resolve after the generic automation parser has produced the canonical
    -- principal, but before any admission/security decision reads config.
    -- The resolver is local-table only; no Redis/DNS/network dependency is
    -- introduced into the first request phase.
    policy.resolve(ctx)
    ctx.score            = 0.0
    ctx.action           = "allow"
    ctx.action_reason    = nil
    ctx.top_signals      = {}
    ctx.monitor_flag     = false
    ctx.intelligence_degraded = false
    ctx.intelligence_degraded_layers = {}
    decision.initialize(ctx)

    ctx.corr_rules     = {}
    ctx.mismatch       = 0.0

    return true, false
end

function _M.finalize(ctx)
    if not ctx.ip or ctx.ip == "" then
        return false, "FATAL: ctx.ip missing"
    end
    if not ctx.ua then
        ctx.ua = ""
    end
    if not ctx.req then
        return false, "FATAL: ctx.req missing"
    end

    if not ctx.identity then
        local identity_mod = require "antibot.core.fingerprint.identity"
        identity_mod.build(ctx)
        ctx.fp_degraded = true
        ngx.log(ngx.WARN,
            "[ctx.finalize] identity fallback ip=", ctx.ip,
            " id=", ctx.identity)
    end

    if not ctx.fp_light or ctx.fp_light == "" then
        ctx.fp_light = ctx.identity
    end

    return true, nil
end

return _M
