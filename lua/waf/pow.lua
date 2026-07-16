-- YoWaye WAF — proof-of-work challenge signing and verification.
--
-- Faithful port of the reference PHP HumanVerificationService challenge logic
-- so the existing Python / Playwright contract tests remain valid acceptance
-- criteria. Challenge signature = HMAC-SHA256(nonce|expires|ip|ua, secret).
--
-- Dependencies: only libraries bundled with stock OpenResty (no luarocks/opm):
--   resty.sha256, resty.string, resty.random, waf.crypto

local sha256   = require "resty.sha256"
local str      = require "resty.string"
local random   = require "resty.random"
local crypto   = require "waf.crypto"

local _M = {}

_M.CHALLENGE_TTL = 300
_M.HEX_ZEROES    = 3
_M.MAX_SOLUTION  = 2000000

local function to_hex(bin)
    return str.to_hex(bin)
end

local function sha256_raw(value)
    local d = sha256:new()
    d:update(value)
    return d:final()
end

local function sha256_hex(value)
    return to_hex(sha256_raw(value))
end

-- 16 random bytes -> 32 hex chars, matching PHP bin2hex(random_bytes(16)).
local function random_hex16()
    local raw = random.bytes(16, true) -- true = cryptographically strong
    return raw and to_hex(raw) or nil
end

function _M.sign_challenge(secret, nonce, expires, ip, ua)
    return crypto.hmac_sha256_hex(
        secret,
        nonce .. "|" .. tostring(expires) .. "|" .. ip .. "|" .. ua)
end

-- Returns a challenge table (to be JSON-encoded) or (nil, err).
function _M.create_challenge(secret, ip, ua)
    if ip == "" or ua == "" or #ua > 2048 then
        return nil, "missing or invalid client identity"
    end
    local nonce = random_hex16()
    if not nonce then
        return nil, "csprng unavailable"
    end
    local expires = ngx.time() + _M.CHALLENGE_TTL
    local signature, err = _M.sign_challenge(secret, nonce, expires, ip, ua)
    if not signature then
        return nil, err
    end
    return {
        ok          = true,
        verified    = false,
        nonce       = nonce,
        expires     = expires,
        signature   = signature,
        hexZeroes   = _M.HEX_ZEROES,
        maxSolution = _M.MAX_SOLUTION,
    }
end

-- p = decoded JSON body (must contain nonce/expires/signature); solution is the
-- submitted integer. Returns boolean.
function _M.verify_challenge(secret, p, solution, ip, ua)
    if ip == "" or ua == "" or #ua > 2048 then
        return false
    end
    if type(p) ~= "table" then
        return false
    end

    local nonce = tostring(p.nonce or "")
    local expires = tonumber(p.expires) or 0
    local signature = tostring(p.signature or "")

    if #nonce ~= 32 or not nonce:match("^[a-f0-9]+$") then
        return false
    end
    local now = ngx.time()
    if expires < now or expires > now + _M.CHALLENGE_TTL then
        return false
    end
    if #signature ~= 64 or not signature:match("^[a-f0-9]+$") then
        return false
    end

    local expected = _M.sign_challenge(secret, nonce, expires, ip, ua)
    if not expected or not crypto.constant_time_equal(expected, signature) then
        return false
    end

    -- solution must be an integer 0..MAX_SOLUTION
    local n
    if type(solution) == "number" then
        n = solution
    elseif type(solution) == "string" and solution:match("^%d+$") then
        n = tonumber(solution)
    else
        return false
    end
    if n % 1 ~= 0 or n < 0 or n > _M.MAX_SOLUTION then
        return false
    end

    local digest = sha256_hex(nonce .. ":" .. n)
    return digest:sub(1, _M.HEX_ZEROES) == string.rep("0", _M.HEX_ZEROES)
end

return _M
