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
    return (require("waf.clientip").get()), ngx.var.http_user_agent or ""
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

-- Interstitial challenge page. Self-contained: fetches a challenge, solves the
-- proof-of-work, posts the solution, then reloads to the original URL (now
-- verified). A sessionStorage guard prevents reload loops if the issued cookie
-- cannot validate (e.g. IP/UA mismatch behind an unconfigured proxy).
local CHALLENGE_PAGE = [==[<!doctype html>
<html lang="__LANG__"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive">
<meta http-equiv="Cache-Control" content="no-store">
<title>__TITLE__</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f4f6f8;color:#1f2937}main{padding:32px 36px;text-align:center;background:#fff;border-radius:14px;box-shadow:0 12px 36px #0002;max-width:90%}h1{font-size:19px;margin:0 0 8px}p{margin:0;color:#6b7280;line-height:1.6;font-size:14px}.f{margin-top:22px;font-size:12px}.f a{color:#1f5f4f;text-decoration:none}.f a:hover{text-decoration:underline}.s{width:28px;height:28px;border:3px solid #e5e7eb;border-top-color:#1f5f4f;border-radius:50%;margin:0 auto 18px;animation:r .8s linear infinite}@keyframes r{to{transform:rotate(360deg)}}</style>
</head><body>
<main><div class="s"></div><h1>__TITLE__</h1><p id="m">__SUB__</p><p class="f">__BRAND__</p></main>
<script>
(function(){
  var m=document.getElementById('m');
  function fail(t){m.textContent=t}
  if(!window.crypto||!crypto.subtle||!window.TextEncoder){return fail('__F_BROWSER__')}
  var k='ywaf_gate_v1',now=Date.now(),last=0;
  try{last=Number(sessionStorage.getItem(k)||0)}catch(e){}
  if(last&&now-last<15000){return fail('__F_LOOP__')}
  var enc=new TextEncoder();
  function sleep(ms){return new Promise(function(r){setTimeout(r,ms)})}
  function sha(v){return crypto.subtle.digest('SHA-256',enc.encode(v)).then(function(b){return Array.prototype.map.call(new Uint8Array(b),function(x){return x.toString(16).padStart(2,'0')}).join('')})}
  function solve(c){var p=new Array(Number(c.hexZeroes)+1).join('0'),mx=Number(c.maxSolution),n=0;return(function nx(){if(n>mx)return Promise.reject();var i=n++;return sha(c.nonce+':'+i).then(function(d){if(d.slice(0,p.length)===p)return i;return i%512===0?sleep(0).then(nx):nx()})})()}
  function run(){return fetch('/__waf/challenge',{cache:'no-store',credentials:'same-origin',headers:{Accept:'application/json'}}).then(function(r){if(!r.ok)throw 0;return r.json()}).then(function(c){if(c.verified)return true;return solve(c).then(function(s){return fetch('/__waf/verify',{method:'POST',cache:'no-store',credentials:'same-origin',headers:{'Content-Type':'application/json',Accept:'application/json'},body:JSON.stringify({nonce:c.nonce,expires:c.expires,signature:c.signature,solution:s})})}).then(function(r){return r.ok})})}
  function go(t){run().then(function(ok){if(ok){try{sessionStorage.setItem(k,String(Date.now()))}catch(e){}location.reload();return}if(t>0)setTimeout(function(){go(t-1)},1200);else fail('__F_RETRY__')}).catch(function(){if(t>0)setTimeout(function(){go(t-1)},1200);else fail('__F_FAIL__')})}
  go(3);
}());
</script></body></html>]==]

-- access-phase gate: serve the interstitial to unverified browser navigations
-- when $waf_challenge = "1". Verified users, spiders, static assets, non-HTML
-- (API/AJAX) requests and /__waf/* endpoints all pass straight through.
function _M.gate()
    -- $waf_mode "off" is the master switch an operator reaches for during an
    -- incident, so it must also stop the interstitial — the most visible
    -- blocking behaviour there is. Keeping the gate while disabling everything
    -- else is still available: that is exactly what "monitor" does.
    if ngx.var.waf_mode == "off"         then return end   -- master switch
    if ngx.var.waf_challenge ~= "1"      then return end   -- feature off (default)
    if ngx.var.waf_verified == "1"       then return end   -- already verified
    local uri = ngx.var.uri or ""
    if uri:sub(1, 7) == "/__waf/"        then return end   -- WAF's own endpoints
    if ngx.var.request_method ~= "GET"   then return end   -- only navigations
    if ngx.var.waf_is_static == "1"      then return end   -- static assets
    if ngx.var.is_spider == "1"          then return end   -- SEO allowlist
    local accept = ngx.var.http_accept or ""
    if not accept:find("text/html", 1, true) then return end  -- only HTML pages

    -- English by default; Chinese when the visitor's Accept-Language prefers zh.
    local zh = (ngx.var.http_accept_language or ""):lower():find("zh", 1, true) ~= nil

    -- Attribution link (a link, never a redirect). Shown unless $waf_branding is
    -- "0" — the commercial / white-label tier turns it off with no code change.
    local branding_on = true
    do
        local ok, v = pcall(function() return ngx.var.waf_branding end)
        if ok and v == "0" then branding_on = false end
    end
    local brand = ""
    if branding_on then
        brand = '<a href="https://yowaye.com/products/waf" target="_blank" rel="noopener">'
            .. (zh and "由 YoWaye WAF 提供保护" or "Protected by YoWaye WAF") .. "</a>"
    end

    local repl = zh and {
        LANG = "zh", TITLE = "正在验证浏览器…",
        SUB = "验证完成后将自动返回，请勿刷新。",
        F_BROWSER = "请使用现代浏览器访问。",
        F_LOOP = "验证已完成但页面未放行，请刷新重试，或检查浏览器 Cookie 与系统时间。",
        F_RETRY = "验证未通过，请刷新重试。",
        F_FAIL = "验证失败，请刷新重试。",
        BRAND = brand,
    } or {
        LANG = "en", TITLE = "Checking your browser…",
        SUB = "You will be sent through automatically once verification completes. Please do not refresh.",
        F_BROWSER = "Please use a modern browser to continue.",
        F_LOOP = "Verified, but the page did not unlock. Refresh to retry, or check your browser cookies and system clock.",
        F_RETRY = "Verification did not pass. Refresh to retry.",
        F_FAIL = "Verification failed. Refresh to retry.",
        BRAND = brand,
    }
    local html = CHALLENGE_PAGE:gsub("__([%u_]+)__", function(key) return repl[key] or "" end)

    ngx.status = 200
    ngx.header["Content-Type"]           = "text/html; charset=utf-8"
    ngx.header["Cache-Control"]          = "no-store, no-cache, must-revalidate, max-age=0"
    ngx.header["X-Robots-Tag"]           = "noindex, nofollow, noarchive"
    ngx.header["X-Content-Type-Options"] = "nosniff"
    ngx.print(html)
    return ngx.exit(200)
end

return _M
