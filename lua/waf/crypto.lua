-- YoWaye WAF — dependency-free cryptographic helpers for stock OpenResty.

local sha256 = require "resty.sha256"
local str    = require "resty.string"
local bit    = require "bit"

local _M = {}

local BLOCK_SIZE = 64

local function sha256_raw(value, label)
    local digest = sha256:new()
    if not digest then
        return nil, label .. " digest initialization failed"
    end

    if not digest:update(value) then
        return nil, label .. " digest update failed"
    end

    local result = digest:final()
    if not result then
        return nil, label .. " digest finalization failed"
    end

    return result
end

function _M.hmac_sha256_hex(secret, value)
    if type(secret) ~= "string" or secret == "" then
        return nil, "HMAC secret must be a non-empty string"
    end
    if type(value) ~= "string" or value == "" then
        return nil, "HMAC value must be a non-empty string"
    end

    local key = secret
    if #key > BLOCK_SIZE then
        local err
        key, err = sha256_raw(key, "HMAC key")
        if not key then
            return nil, err
        end
    end
    if #key < BLOCK_SIZE then
        key = key .. string.rep("\0", BLOCK_SIZE - #key)
    end

    local outer_pad, inner_pad = {}, {}
    for index = 1, BLOCK_SIZE do
        local byte = key:byte(index)
        outer_pad[index] = string.char(bit.bxor(byte, 0x5c))
        inner_pad[index] = string.char(bit.bxor(byte, 0x36))
    end

    local inner, err = sha256_raw(table.concat(inner_pad) .. value, "HMAC inner")
    if not inner then
        return nil, err
    end

    local result
    result, err = sha256_raw(table.concat(outer_pad) .. inner, "HMAC outer")
    if not result then
        return nil, err
    end

    return str.to_hex(result)
end

function _M.constant_time_equal(a, b)
    if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then
        return false
    end

    local difference = 0
    for index = 1, #a do
        difference = bit.bor(difference, bit.bxor(a:byte(index), b:byte(index)))
    end
    return difference == 0
end

return _M
