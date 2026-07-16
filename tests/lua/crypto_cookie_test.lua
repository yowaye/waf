local failures = 0

local function format_value(value)
    return string.format("%q", tostring(value))
end

local function assert_equal(actual, expected, message)
    if actual ~= expected then
        error((message or "values differ")
            .. ": expected " .. format_value(expected)
            .. ", got " .. format_value(actual), 2)
    end
end

local function assert_true(value, message)
    if value ~= true then
        error((message or "expected true") .. ", got " .. format_value(value), 2)
    end
end

local function assert_false(value, message)
    if value ~= false then
        error((message or "expected false") .. ", got " .. format_value(value), 2)
    end
end

local function test(name, fn)
    local ok, err = pcall(fn)
    if ok then
        io.stdout:write("ok - " .. name .. "\n")
        return
    end

    failures = failures + 1
    io.stderr:write("not ok - " .. name .. ": " .. tostring(err) .. "\n")
end

local loaded, crypto = pcall(require, "waf.crypto")
if not loaded then
    io.stderr:write("not ok - load waf.crypto: " .. tostring(crypto) .. "\n")
    os.exit(1)
end

test("HMAC-SHA256 matches RFC 4231 case 1", function()
    local key = string.rep(string.char(0x0b), 20)
    local digest, err = crypto.hmac_sha256_hex(key, "Hi There")
    assert_equal(err, nil)
    assert_equal(digest,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
end)

test("constant_time_equal handles equal and unequal values", function()
    assert_true(crypto.constant_time_equal("same", "same"))
    assert_false(crypto.constant_time_equal("same", "diff"))
    assert_false(crypto.constant_time_equal("short", "longer"))
    assert_false(crypto.constant_time_equal(nil, "nil"))
    assert_false(crypto.constant_time_equal("1", 1))
end)

test("HMAC rejects empty and non-string inputs", function()
    local cases = {
        { "", "value" },
        { "secret", "" },
        { nil, "value" },
        { "secret", nil },
        { 123, "value" },
        { "secret", {} },
    }

    for _, inputs in ipairs(cases) do
        local ok, digest, err = pcall(crypto.hmac_sha256_hex, inputs[1], inputs[2])
        assert_true(ok, "invalid input must not throw")
        assert_equal(digest, nil, "invalid input must not produce a digest")
        assert_true(type(err) == "string" and err ~= "", "invalid input must return an error")
    end
end)

local function fake_sha256(failure_stage, failure_digest)
    local digest_count = 0

    return {
        new = function()
            digest_count = digest_count + 1
            local digest_number = digest_count
            if failure_stage == "new" and failure_digest == digest_number then
                return nil
            end

            return {
                update = function()
                    if failure_stage == "update" and failure_digest == digest_number then
                        return nil
                    end
                    return true
                end,
                final = function()
                    if failure_stage == "final" and failure_digest == digest_number then
                        return nil
                    end
                    return string.rep("\0", 32)
                end,
            }
        end,
    }
end

local function call_with_sha256(fake, fn)
    local saved_crypto = package.loaded["waf.crypto"]
    local saved_sha256 = package.loaded["resty.sha256"]

    package.loaded["waf.crypto"] = nil
    package.loaded["resty.sha256"] = fake

    local load_ok, fresh_crypto = pcall(require, "waf.crypto")
    local call_ok, result, err
    if load_ok then
        call_ok, result, err = pcall(fn, fresh_crypto)
    end

    package.loaded["waf.crypto"] = saved_crypto
    package.loaded["resty.sha256"] = saved_sha256

    return load_ok, fresh_crypto, call_ok, result, err
end

test("HMAC reports digest construction, update, and final failures", function()
    local failures_to_inject = {
        { "new", 1 },
        { "update", 1 },
        { "final", 1 },
        { "new", 2 },
        { "update", 2 },
        { "final", 2 },
    }
    local secret = "do-not-leak-this-secret"

    for _, injected in ipairs(failures_to_inject) do
        local load_ok, loaded_value, call_ok, digest, err = call_with_sha256(
            fake_sha256(injected[1], injected[2]),
            function(fresh_crypto)
                return fresh_crypto.hmac_sha256_hex(secret, "value")
            end)

        assert_true(load_ok, "fresh crypto module must load: " .. tostring(loaded_value))
        assert_true(call_ok, injected[1] .. " failure must not throw")
        assert_equal(digest, nil, injected[1] .. " failure must not produce a digest")
        assert_true(type(err) == "string" and err ~= "", injected[1] .. " failure must return an error")
        assert_false(err:find(secret, 1, true) ~= nil, "error must not expose the secret")
    end
end)

test("PoW challenge signing remains byte-compatible", function()
    local pow = require "waf.pow"
    local secret = string.rep("0123456789abcdef", 4)
    local signature, err = pow.sign_challenge(
        secret,
        "00112233445566778899aabbccddeeff",
        2000000000,
        "203.0.113.7",
        "TestAgent/1.0")

    assert_equal(err, nil)
    assert_equal(signature,
        "732d772c8d732c0b6835a03133c3b45b64ca9c481fd7ccafdd90974eb664db8a")
end)

local cookie = require "waf.cookie"
local cookie_secret = string.rep("0123456789abcdef", 4)
local cookie_ip = "203.0.113.7"
local cookie_ua = "TestAgent/1.0"
local cookie_id = "00112233445566778899aabbccddeeff"
local cookie_now = 2000000000

local function cookie_signature(secret, expires, id, ip, ua)
    local signature, err = crypto.hmac_sha256_hex(
        secret,
        expires .. "|" .. id .. "|" .. ip .. "|" .. ua)
    assert_equal(err, nil, "test signature must be available")
    return signature
end

local function valid_cookies(expires, id, ip, ua, secret)
    local exp = tostring(expires)
    local actual_id = id or cookie_id
    return {
        hv_id = actual_id,
        hv_exp = exp,
        hv_sig = cookie_signature(
            secret or cookie_secret,
            exp,
            actual_id,
            ip or cookie_ip,
            ua or cookie_ua),
    }
end

local function assert_normal_rejection(secret, cookies, ip, ua, now, message)
    local ok, verified, operational_error = pcall(
        cookie.is_verified,
        secret,
        cookies,
        ip,
        ua,
        now)
    assert_true(ok, (message or "invalid cookie") .. " must not throw")
    assert_false(verified, message)
    assert_equal(operational_error, nil, (message or "invalid cookie") .. " is not an operational error")
end

test("cookie validator accepts valid lower-bound and upper-bound expiries", function()
    local just_valid = valid_cookies(cookie_now + 1)
    local at_ttl = valid_cookies(cookie_now + cookie.TOKEN_TTL)

    assert_true(cookie.is_verified(cookie_secret, just_valid, cookie_ip, cookie_ua, cookie_now))
    assert_true(cookie.is_verified(cookie_secret, at_ttl, cookie_ip, cookie_ua, cookie_now))
end)

test("cookie validator rejects expired and overlong lifetimes", function()
    assert_normal_rejection(
        cookie_secret,
        valid_cookies(cookie_now),
        cookie_ip,
        cookie_ua,
        cookie_now,
        "expiry equal to now")
    assert_normal_rejection(
        cookie_secret,
        valid_cookies(cookie_now + cookie.TOKEN_TTL + 1),
        cookie_ip,
        cookie_ua,
        cookie_now,
        "expiry beyond TTL")
end)

local invalid_cookie_times = {
    { "string", "2000000000" },
    { "fractional", 2000000000.5 },
    { "NaN", 0 / 0 },
    { "positive infinity", math.huge },
    { "negative infinity", -math.huge },
    { "negative", -1 },
    { "maximum 10-digit timestamp", 9999999999 },
    { "huge finite", 1e308 },
    { "one above maximum issuance time", 10000000000 - cookie.TOKEN_TTL },
}

for _, invalid_time in ipairs(invalid_cookie_times) do
    test("cookie issue rejects " .. invalid_time[1] .. " clock override", function()
        local issue_ok, issued, issue_error = pcall(
            cookie.issue,
            cookie_secret,
            cookie_ip,
            cookie_ua,
            invalid_time[2])
        assert_true(issue_ok, "invalid clock override must not make issue throw")
        assert_equal(issued, nil, "invalid clock override must not issue cookies")
        assert_equal(issue_error, "invalid cookie timestamp")
    end)

    test("cookie verify rejects " .. invalid_time[1] .. " clock override", function()
        local verify_ok, verified, operational_error = pcall(
            cookie.is_verified,
            cookie_secret,
            valid_cookies(cookie_now + 1),
            cookie_ip,
            cookie_ua,
            invalid_time[2])
        assert_true(verify_ok, "invalid clock override must not make verify throw")
        assert_false(verified, "invalid clock override must not verify cookies")
        assert_equal(operational_error, nil)
    end)
end

test("cookie validator rejects non-canonical expiries", function()
    local invalid_expiries = {
        false,
        "0",
        "not-a-number",
        "2000000001.0",
        "2e9",
        "12345678901",
    }

    for _, invalid_expiry in ipairs(invalid_expiries) do
        local cookies = valid_cookies(cookie_now + 1)
        if invalid_expiry == false then
            cookies.hv_exp = nil
        else
            cookies.hv_exp = invalid_expiry
            cookies.hv_sig = cookie_signature(
                cookie_secret,
                invalid_expiry,
                cookie_id,
                cookie_ip,
                cookie_ua)
        end
        assert_normal_rejection(
            cookie_secret,
            cookies,
            cookie_ip,
            cookie_ua,
            cookie_now,
            "invalid expiry " .. tostring(invalid_expiry))
    end
    local leading_zero_now = 100000000
    local leading_zero_expiry = "0100000001"
    assert_normal_rejection(
        cookie_secret,
        {
            hv_id = cookie_id,
            hv_exp = leading_zero_expiry,
            hv_sig = cookie_signature(
                cookie_secret,
                leading_zero_expiry,
                cookie_id,
                cookie_ip,
                cookie_ua),
        },
        cookie_ip,
        cookie_ua,
        leading_zero_now,
        "10-digit leading-zero expiry")
end)

test("cookie validator rejects tampering and malformed fields", function()
    local expires = cookie_now + 1
    local cases = {
        {
            "tampered HMAC",
            { hv_id = cookie_id, hv_exp = tostring(expires), hv_sig = string.rep("0", 64) },
            cookie_ip,
            cookie_ua,
        },
        { "changed IP", valid_cookies(expires), "203.0.113.8", cookie_ua },
        { "changed user agent", valid_cookies(expires), cookie_ip, "OtherAgent/1.0" },
        {
            "malformed ID",
            { hv_id = string.rep("g", 32), hv_exp = tostring(expires), hv_sig = string.rep("0", 64) },
            cookie_ip,
            cookie_ua,
        },
        {
            "uppercase ID",
            { hv_id = string.upper(cookie_id), hv_exp = tostring(expires), hv_sig = string.rep("0", 64) },
            cookie_ip,
            cookie_ua,
        },
        {
            "short HMAC",
            { hv_id = cookie_id, hv_exp = tostring(expires), hv_sig = string.rep("0", 63) },
            cookie_ip,
            cookie_ua,
        },
        {
            "uppercase HMAC",
            { hv_id = cookie_id, hv_exp = tostring(expires), hv_sig = string.rep("A", 64) },
            cookie_ip,
            cookie_ua,
        },
        {
            "non-string ID",
            { hv_id = {}, hv_exp = tostring(expires), hv_sig = string.rep("0", 64) },
            cookie_ip,
            cookie_ua,
        },
        {
            "non-string expiry",
            { hv_id = cookie_id, hv_exp = expires, hv_sig = string.rep("0", 64) },
            cookie_ip,
            cookie_ua,
        },
        {
            "non-string HMAC",
            { hv_id = cookie_id, hv_exp = tostring(expires), hv_sig = {} },
            cookie_ip,
            cookie_ua,
        },
    }

    for _, case in ipairs(cases) do
        assert_normal_rejection(
            cookie_secret,
            case[2],
            case[3],
            case[4],
            cookie_now,
            case[1])
    end
end)

test("cookie issue and verify reject invalid secrets", function()
    local invalid_secrets = {
        "",
        string.rep("a", 63),
        string.rep("g", 64),
        string.rep("A", 64),
        false,
        {},
    }
    local cookies = valid_cookies(cookie_now + 1)

    for _, invalid_secret in ipairs(invalid_secrets) do
        local issued, issue_error = cookie.issue(
            invalid_secret,
            cookie_ip,
            cookie_ua,
            cookie_now)
        assert_equal(issued, nil, "invalid secret must not issue cookies")
        assert_true(type(issue_error) == "string" and issue_error ~= "", "invalid secret must return an issue error")
        assert_normal_rejection(
            invalid_secret,
            cookies,
            cookie_ip,
            cookie_ua,
            cookie_now,
            "invalid secret")
    end
end)

test("cookie issue and verify reject invalid client identity", function()
    local invalid_identities = {
        { "", cookie_ua, "empty IP" },
        { cookie_ip, "", "empty user agent" },
        { cookie_ip, string.rep("u", 2049), "overlong user agent" },
        { false, cookie_ua, "non-string IP" },
        { cookie_ip, false, "non-string user agent" },
    }
    local cookies = valid_cookies(cookie_now + 1)

    for _, identity in ipairs(invalid_identities) do
        local issued, issue_error = cookie.issue(
            cookie_secret,
            identity[1],
            identity[2],
            cookie_now)
        assert_equal(issued, nil, identity[3] .. " must not issue cookies")
        assert_true(type(issue_error) == "string" and issue_error ~= "", identity[3] .. " must return an issue error")
        assert_normal_rejection(
            cookie_secret,
            cookies,
            identity[1],
            identity[2],
            cookie_now,
            identity[3])
    end
end)

test("cookie validator safely rejects malformed cookie containers", function()
    assert_normal_rejection(
        cookie_secret,
        nil,
        cookie_ip,
        cookie_ua,
        cookie_now,
        "nil cookie container")

    local malformed = { false, "cookies", 1 }
    for _, cookies in ipairs(malformed) do
        assert_normal_rejection(
            cookie_secret,
            cookies,
            cookie_ip,
            cookie_ua,
            cookie_now,
            "malformed cookie container")
    end
end)

local function cookie_header(set_cookie_headers, name)
    for _, header in ipairs(set_cookie_headers) do
        if header:match("^" .. name .. "=") then
            return header
        end
    end
    return nil
end

local function cookie_value(set_cookie_headers, name)
    local header = cookie_header(set_cookie_headers, name)
    return header and header:match("^[^=]+=([^;]+)") or nil
end

test("maximum valid clock issues a canonical expiry that verifies", function()
    local max_now = 9999999999 - cookie.TOKEN_TTL
    local issued, err = cookie.issue(cookie_secret, cookie_ip, cookie_ua, max_now)
    assert_equal(err, nil)
    assert_true(type(issued) == "table")

    local id = cookie_value(issued, "hv_id")
    local expires = cookie_value(issued, "hv_exp")
    local signature = cookie_value(issued, "hv_sig")
    assert_equal(expires, "9999999999")
    local cookies = {
        hv_id = id,
        hv_exp = expires,
        hv_sig = signature,
    }
    assert_true(cookie.is_verified(
        cookie_secret, cookies, cookie_ip, cookie_ua, max_now))
    assert_true(cookie.is_verified(
        cookie_secret, cookies, cookie_ip, cookie_ua, max_now + 1))
    assert_true(cookie.is_verified(
        cookie_secret, cookies, cookie_ip, cookie_ua, tonumber(expires) - 1))
    assert_normal_rejection(
        cookie_secret,
        cookies,
        cookie_ip,
        cookie_ua,
        tonumber(expires),
        "maximum expiry at exact expiration")
end)

test("issued cookies use the symmetric HMAC-SHA256 contract", function()
    local issued, err = cookie.issue(cookie_secret, cookie_ip, cookie_ua, cookie_now)
    assert_equal(err, nil)
    assert_true(type(issued) == "table")

    local id = cookie_value(issued, "hv_id")
    local expires = cookie_value(issued, "hv_exp")
    local supplied_signature = cookie_value(issued, "hv_sig")
    for _, name in ipairs({ "hv_id", "hv_exp", "hv_sig" }) do
        local header = cookie_header(issued, name)
        assert_true(header:find("; Path=/; Secure; SameSite=Lax", 1, true) ~= nil)
        assert_true(header:find("; HttpOnly", 1, true) ~= nil)
    end
    local hint_header = cookie_header(issued, "hv_hint")
    assert_true(hint_header:find("; Path=/; Secure; SameSite=Lax", 1, true) ~= nil)
    assert_false(hint_header:find("; HttpOnly", 1, true) ~= nil)
    assert_true(type(id) == "string" and id:match("^[a-f0-9]+$") ~= nil and #id == 32)
    assert_equal(expires, tostring(cookie_now + cookie.TOKEN_TTL))
    assert_true(type(supplied_signature) == "string"
        and supplied_signature:match("^[a-f0-9]+$") ~= nil
        and #supplied_signature == 64)
    assert_equal(
        supplied_signature,
        cookie_signature(cookie_secret, expires, id, cookie_ip, cookie_ua))
    assert_true(cookie.is_verified(cookie_secret, {
        hv_id = id,
        hv_exp = expires,
        hv_sig = supplied_signature,
    }, cookie_ip, cookie_ua, cookie_now))
end)

local function call_with_cookie_crypto(fake_crypto, fn)
    local saved_cookie = package.loaded["waf.cookie"]
    local saved_crypto = package.loaded["waf.crypto"]

    package.loaded["waf.cookie"] = nil
    package.loaded["waf.crypto"] = fake_crypto

    local load_ok, fresh_cookie = pcall(require, "waf.cookie")
    local call_ok, first, second
    if load_ok then
        call_ok, first, second = pcall(fn, fresh_cookie)
    end

    package.loaded["waf.cookie"] = saved_cookie
    package.loaded["waf.crypto"] = saved_crypto

    return load_ok, fresh_cookie, call_ok, first, second
end

test("valid cookie verification uses constant-time comparison", function()
    local comparison_calls = 0
    local expected_signature = string.rep("a", 64)
    local fake_crypto = {
        hmac_sha256_hex = function()
            return expected_signature
        end,
        constant_time_equal = function(expected, supplied)
            comparison_calls = comparison_calls + 1
            assert_equal(expected, expected_signature)
            assert_equal(supplied, expected_signature)
            return true
        end,
    }

    local load_ok, loaded_value, call_ok, verified, operational_error =
        call_with_cookie_crypto(fake_crypto, function(fresh_cookie)
            return fresh_cookie.is_verified(cookie_secret, {
                hv_id = cookie_id,
                hv_exp = tostring(cookie_now + 1),
                hv_sig = expected_signature,
            }, cookie_ip, cookie_ua, cookie_now)
        end)
    assert_true(load_ok, "fresh cookie module must load: " .. tostring(loaded_value))
    assert_true(call_ok, "valid verification must not throw")
    assert_true(verified)
    assert_equal(operational_error, nil)
    assert_equal(comparison_calls, 1)
end)

test("cookie HMAC failures are sanitized operational errors", function()
    local fake_crypto = {
        hmac_sha256_hex = function()
            return nil, "injected failure"
        end,
        constant_time_equal = function(a, b)
            return a == b
        end,
    }

    local issue_load_ok, issue_loaded, issue_call_ok, issued, issue_error =
        call_with_cookie_crypto(fake_crypto, function(fresh_cookie)
            return fresh_cookie.issue(cookie_secret, cookie_ip, cookie_ua, cookie_now)
        end)
    assert_true(issue_load_ok, "fresh cookie module must load: " .. tostring(issue_loaded))
    assert_true(issue_call_ok, "HMAC issue failure must not throw")
    assert_equal(issued, nil)
    assert_equal(issue_error, "cookie HMAC unavailable")

    local verify_load_ok, verify_loaded, verify_call_ok, verified, verify_error =
        call_with_cookie_crypto(fake_crypto, function(fresh_cookie)
            return fresh_cookie.is_verified(
                cookie_secret,
                valid_cookies(cookie_now + 1),
                cookie_ip,
                cookie_ua,
                cookie_now)
        end)
    assert_true(verify_load_ok, "fresh cookie module must load: " .. tostring(verify_loaded))
    assert_true(verify_call_ok, "HMAC verify failure must not throw")
    assert_false(verified)
    assert_equal(verify_error, "cookie HMAC unavailable")
end)

if failures > 0 then
    io.stderr:write(string.format("%d test(s) failed\n", failures))
    os.exit(1)
end

io.stdout:write("all tests passed\n")
