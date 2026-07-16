-- YoWaye WAF — shared secret loader.
--
-- Reads the secret used by the rewrite-phase Lua cookie verifier and endpoint
-- handlers, so every worker signs and verifies with the same key.
-- File format (identical to the Nginx `set` directive that includes it):
--     set $waf_secret "<64 lowercase hex chars>";
--
-- The parsed secret is cached per worker; rotating the file requires a reload.

local _M = {}

local cached

local function read_file(path)
    local fh, err = io.open(path, "r")
    if not fh then
        return nil, "cannot open secret file: " .. tostring(err)
    end
    local data = fh:read("*a")
    fh:close()
    return data
end

-- Returns the 64-hex secret string, or (nil, err). Never logs the secret.
function _M.load(path)
    if cached then
        return cached
    end
    local data, err = read_file(path)
    if not data then
        return nil, err
    end
    local hex = data:match('set%s+%$waf_secret%s+"([0-9a-fA-F]+)"%s*;')
    if not hex or #hex ~= 64 then
        return nil, "secret file is missing or malformed"
    end
    cached = hex:lower()
    return cached
end

-- Test hook only.
function _M._reset()
    cached = nil
end

return _M
