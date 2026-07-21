-- YoWaye WAF — signed verification cookies.

local str    = require "resty.string"
local random = require "resty.random"
local crypto = require "waf.crypto"

local _M = {}

_M.TOKEN_TTL = 3600
_M.HINT_TTL  = 300
_M.NAMES     = { "hv_id", "hv_exp", "hv_sig", "hv_hint" }

local MAX_COOKIE_TIME = 9999999999

local function random_hex16()
    local raw = random.bytes(16, true)
    return raw and str.to_hex(raw) or nil
end

local function valid_secret(secret)
    return type(secret) == "string"
        and #secret == 64
        and secret:match("^[a-f0-9]+$") ~= nil
end

local function valid_identity(ip, ua)
    return type(ip) == "string"
        and ip ~= ""
        and type(ua) == "string"
        and ua ~= ""
        and #ua <= 2048
end

local function current_time(now_override)
    local now = now_override
    if now == nil then
        now = ngx.time()
    end
    if type(now) ~= "number"
        or now ~= now
        or now < 0
        or now >= math.huge
        or now ~= math.floor(now)
        or now > MAX_COOKIE_TIME
    then
        return nil
    end
    return now
end

local function payload(expires, id, ip, ua)
    return expires .. "|" .. id .. "|" .. ip .. "|" .. ua
end

local function signature(secret, expires, id, ip, ua)
    return crypto.hmac_sha256_hex(secret, payload(expires, id, ip, ua))
end

-- Returns a list of Set-Cookie header strings, or (nil, err).
function _M.issue(secret, ip, ua, now_override, domain)
    if not valid_secret(secret) then
        return nil, "invalid cookie secret"
    end
    if not valid_identity(ip, ua) then
        return nil, "missing or invalid client identity"
    end
    local now = current_time(now_override)
    if now == nil or now > MAX_COOKIE_TIME - _M.TOKEN_TTL then
        return nil, "invalid cookie timestamp"
    end
    local id = random_hex16()
    if not id then
        return nil, "csprng unavailable"
    end
    local expires = now + _M.TOKEN_TTL
    local sig = signature(secret, tostring(expires), id, ip, ua)
    if not sig then
        return nil, "cookie HMAC unavailable"
    end

    -- Optional parent-domain scope so one verification covers every subdomain
    -- (".example.com" shared by www./search./item./…). Operator-controlled via
    -- $waf_cookie_domain; host-only when unset. The domain is NOT part of the
    -- HMAC, so a cookie issued on one host validates on the others (identity is
    -- IP+UA) — the intended single-sign-across-subdomains behaviour.
    if type(domain) ~= "string" then
        local ok, v = pcall(function() return ngx.var.waf_cookie_domain end)
        domain = (ok and type(v) == "string") and v or ""
    end
    if domain:match("^[%w%.%-]+$") == nil then domain = "" end
    local scope = (domain ~= "") and ("; Domain=" .. domain) or ""
    local common = "; Path=/" .. scope .. "; Secure; SameSite=Lax"
    local http_only = common .. "; HttpOnly"
    local gmt = ngx.cookie_time(expires)

    return {
        "hv_id="   .. id                 .. "; Expires=" .. gmt .. http_only,
        "hv_exp="  .. expires            .. "; Expires=" .. gmt .. http_only,
        "hv_sig="  .. sig                .. "; Expires=" .. gmt .. http_only,
        "hv_hint=1; Max-Age=" .. _M.HINT_TTL .. common,  -- readable UX hint only
    }
end

function _M.is_verified(secret, cookies, ip, ua, now_override)
    if not valid_secret(secret)
        or not valid_identity(ip, ua)
        or type(cookies) ~= "table"
    then
        return false
    end
    local now = current_time(now_override)
    if now == nil then
        return false
    end

    local id = cookies.hv_id
    local exp = cookies.hv_exp
    local sig = cookies.hv_sig
    if type(id) ~= "string"
        or #id ~= 32
        or id:match("^[a-f0-9]+$") == nil
        or type(exp) ~= "string"
        or #exp < 1
        or #exp > 10
        or exp:sub(1, 1) == "0"
        or exp:match("^%d+$") == nil
        or type(sig) ~= "string"
        or #sig ~= 64
        or sig:match("^[a-f0-9]+$") == nil
    then
        return false
    end

    local expires = tonumber(exp)
    if expires <= now or expires > now + _M.TOKEN_TTL then
        return false
    end

    local expected = signature(secret, exp, id, ip, ua)
    if not expected then
        return false, "cookie HMAC unavailable"
    end
    return crypto.constant_time_equal(expected, sig)
end

return _M
