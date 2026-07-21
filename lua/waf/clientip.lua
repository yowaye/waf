-- YoWaye WAF — client IP resolution.
--
-- The PoW challenge signature and the verification cookie are bound to the
-- client IP. In a direct deployment that is ngx.var.remote_addr. Behind a
-- trusted CDN ($waf_behind_cdn=1) the direct peer is the CDN edge node, whose
-- address varies between the /__waf/challenge fetch and the /__waf/verify POST
-- (and between one verified request and the next) — which makes the signature
-- and cookie fail to validate and loops the challenge forever. So in CDN mode
-- bind to the forwarded real client IP instead: accept the common CDN client-IP
-- headers (Tencent EdgeOne uses X-Forwarded-For / EO-Client-IP; others use
-- X-Real-IP) and fall back to the direct peer.
--
-- The header is read without a trusted-proxy allow-list, so a client connecting
-- directly to the origin could spoof it — but that is not a bypass: it only
-- changes which IP that client's own PoW/cookie binds to, the proof-of-work
-- must still be solved, and Nginx rate/concurrency limits still key off the
-- real peer ($binary_remote_addr). Lock the origin firewall to the CDN's
-- origin-pull ranges for strict correctness.

local _M = {}

local function first_ip(v)
    if type(v) ~= "string" then return nil end
    local ip = v:match("^%s*([^,%s]+)")
    if ip and ip ~= "" then return ip end
    return nil
end

function _M.get()
    if ngx.var.waf_behind_cdn == "1" then
        return first_ip(ngx.var.http_x_forwarded_for)
            or first_ip(ngx.var.http_eo_client_ip)
            or first_ip(ngx.var.http_eo_connecting_ip)
            or first_ip(ngx.var.http_x_real_ip)
            or ngx.var.remote_addr or ""
    end
    return ngx.var.remote_addr or ""
end

return _M
