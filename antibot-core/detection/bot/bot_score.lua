local _M = {}

function _M.run(ctx)
    -- S4/S3 verified good bot OR S2.5 contact/analyzer attest → bot_score=0.
    -- bot_score=0 also auto-breaks the ip_risk EMA loop via the existing
    -- guard in async/risk_update.lua (bot_score > 0.3 required to raise).
    if ctx.good_bot_verified == true
       or ctx.bot_identity_tier == "S2.5" then
        ctx.bot_score = 0.0
        return true, false
    end

    local score = ctx.bot_score or 0.0

    -- UNKNOWN automation is scored as an ordinary self-identified client. DNS
    -- outage/missing PTR must not silently turn the claim into a zero-point
    -- trust bonus; only attested/verified evidence earns score zero above.
    if ctx.automation_tier == "unknown" then
        score = math.max(score, 0.4)
    end

    -- Generic cloud PTR proves machine provenance, not ownership of the
    -- contact domain copied into the UA. It gets no S2.5 zero-score waiver.
    if ctx.automation_tier == "cloud_automation" then
        score = math.max(score, 0.4)
    end

    if ctx.good_bot_claimed then
        if ctx.dns_rev_timeout or ctx.dns_rev_degraded then
            ctx.bot_score = score
            return true, false
        end

        if ctx.dns_fwd_timeout or ctx.dns_fwd_degraded then
            ctx.bot_score = math.max(score, 0.4)
            return true, false
        end
    end

    ctx.bot_score = math.min(1.0, score)
    return true, false
end

return _M
