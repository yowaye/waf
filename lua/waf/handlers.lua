-- YoWaye WAF — endpoint handlers (replaces the reference Symfony controller).
--
-- Wired from Nginx via content_by_lua_block. Method enforcement, body-size cap
-- and rate limits are done in Nginx BEFORE these run; the checks here are
-- defensive duplicates.

local cjson  = require "cjson.safe"
local secret = require "waf.secret"
local pow    = require "waf.pow"
local cookie = require "waf.cookie"

local _M = {}

local SECRET_FILE = os.getenv("YWAF_SECRET_FILE") or "/etc/nginx/ywaf/secret.conf"
local MAX_BODY    = 8192

local function json(status, body)
    ngx.status = status
    ngx.header["Content-Type"]           = "application/json"
    ngx.header["Cache-Control"]          = "no-store, no-cache, must-revalidate, max-age=0"
    ngx.header["Pragma"]                 = "no-cache"
    ngx.header["X-Robots-Tag"]           = "noindex, nofollow, noarchive"
    ngx.header["X-Content-Type-Options"] = "nosniff"
    ngx.say(cjson.encode(body))
    return ngx.exit(status)
end

local function identity()
    -- No CDN/proxy in the default deployment: use the direct connection values,
    -- the same ones the request verifier binds into the cookie signature.
    return ngx.var.remote_addr or "", ngx.var.http_user_agent or ""
end

local function get_secret()
    local s, err = secret.load(SECRET_FILE)
    if not s then
        ngx.log(ngx.ERR, "waf: secret load failed: ", err)
        return nil
    end
    return s
end

-- GET /__waf/challenge
function _M.challenge()
    -- The server rewrite-phase verifier is the sole source of request truth.
    if ngx.var.waf_verified == "1" then
        return json(200, {
            ok = true, verified = true,
            expiresIn = math.max(
                0,
                (tonumber(ngx.var.cookie_hv_exp) or 0) - ngx.time()),
        })
    end

    local s = get_secret()
    if not s then return json(500, { ok = false, error = "server misconfigured" }) end

    local ip, ua = identity()
    if ip == "" or ua == "" then
        return json(400, { ok = false, error = "missing client identity" })
    end

    local challenge, err = pow.create_challenge(s, ip, ua)
    if not challenge then
        return json(400, { ok = false, error = err })
    end
    return json(200, challenge)
end

-- POST /__waf/verify
function _M.verify()
    local s = get_secret()
    if not s then return json(500, { ok = false, error = "server misconfigured" }) end

    ngx.req.read_body()
    local body = ngx.req.get_body_data() or ""
    if #body > MAX_BODY then
        return json(413, { ok = false, error = "request body too large" })
    end

    local payload = cjson.decode(body)
    if type(payload) ~= "table" then
        return json(400, { ok = false, error = "invalid JSON body" })
    end

    local ip, ua = identity()
    if ip == "" or ua == "" then
        return json(400, { ok = false, error = "missing client identity" })
    end

    if not pow.verify_challenge(s, payload, payload.solution, ip, ua) then
        return json(403, { ok = false, error = "verification failed" })
    end

    local cookies, err = cookie.issue(s, ip, ua)
    if not cookies then
        return json(500, { ok = false, error = err })
    end
    ngx.header["Set-Cookie"] = cookies
    return json(200, { ok = true, expiresIn = cookie.TOKEN_TTL })
end

return _M
