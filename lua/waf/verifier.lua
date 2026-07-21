-- YoWaye WAF -- Nginx request adapter for verification-cookie state.

local _M = {}

local SECRET_FILE = os.getenv("YWAF_SECRET_FILE") or "/etc/nginx/ywaf/secret.conf"
local LOG_THROTTLE_KEY = "cookie_verification_unavailable"

local function log_unavailable()
    -- Logging must never turn a fail-closed verification result into a 500.
    pcall(function()
        if ngx.shared.waf_meta:add(LOG_THROTTLE_KEY, true, 60) then
            ngx.log(ngx.ERR, "ywaf: cookie verification unavailable")
        end
    end)
end

function _M.request_state()
    local ok, verified, operational_failure = pcall(function()
        local secret = require "waf.secret"
        local cookie = require "waf.cookie"
        local value = secret.load(SECRET_FILE)
        if not value then
            return false, true
        end

        local valid, operational_error = cookie.is_verified(value, {
            hv_id = ngx.var.cookie_hv_id,
            hv_exp = ngx.var.cookie_hv_exp,
            hv_sig = ngx.var.cookie_hv_sig,
        }, require("waf.clientip").get(), ngx.var.http_user_agent)

        if operational_error then
            return false, true
        end
        return valid == true, false
    end)

    if ok and verified == true then
        return "1"
    end
    if not ok or operational_failure then
        log_unavailable()
    end
    return "0"
end

return _M
