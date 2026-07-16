/*!
 * YoWaye WAF — silent browser bootstrap.
 * Runs a background SHA-256 proof-of-work on ordinary page loads so real
 * browsers hold valid verification cookies BEFORE they hit protected/expensive
 * endpoints. No interstitial page; fails open for rendering. Endpoints are
 * Nginx/Lua only — no business backend involved.
 */
(function () {
    'use strict';

    var STATUS = '/__waf/status';
    var CHALLENGE = '/__waf/challenge';
    var VERIFY = '/__waf/verify';
    var LOCK_KEY = 'yowaye-waf-lock-v1';
    var LOCK_TTL = 15000;
    var WAIT_TTL = 30000;

    var encoder = new TextEncoder();
    var owner = Math.random().toString(36).slice(2) + Date.now().toString(36);
    var ready = null;

    function clearHint() {
        document.cookie = 'hv_hint=; Max-Age=0; Path=/; Secure; SameSite=Lax';
    }
    function sleep(ms) {
        return new Promise(function (r) { window.setTimeout(r, ms); });
    }

    function status() {
        return fetch(STATUS, { method: 'GET', credentials: 'same-origin', cache: 'no-store' })
            .then(function (res) { return res.headers.get('X-Human-Verified') === '1'; });
    }

    function readLock() {
        try { var v = window.localStorage.getItem(LOCK_KEY); return v ? JSON.parse(v) : null; }
        catch (_) { return null; }
    }
    function writeLock(exp) {
        try { window.localStorage.setItem(LOCK_KEY, JSON.stringify({ owner: owner, expires: exp })); }
        catch (_) {}
    }
    function clearLock() {
        try { var c = readLock(); if (c && c.owner === owner) window.localStorage.removeItem(LOCK_KEY); }
        catch (_) {}
    }
    function acquireLock() {
        var started = Date.now();
        return new Promise(function (resolve) {
            (function attempt() {
                var now = Date.now();
                var cur = readLock();
                if (cur && cur.expires > now && cur.owner !== owner) {
                    if (now - started >= WAIT_TTL) { resolve(false); return; }
                    sleep(Math.min(250, cur.expires - now)).then(attempt); return;
                }
                if (!cur || !cur.expires || cur.expires <= now || cur.owner === owner) {
                    writeLock(now + LOCK_TTL);
                    var claimed = readLock();
                    if (claimed && claimed.owner === owner && claimed.expires > now) { resolve(true); return; }
                }
                if (now - started >= WAIT_TTL) { resolve(false); return; }
                sleep(50).then(attempt);
            })();
        });
    }

    function sha256Hex(value) {
        return crypto.subtle.digest('SHA-256', encoder.encode(value)).then(function (buf) {
            return Array.prototype.map.call(new Uint8Array(buf), function (b) {
                return b.toString(16).padStart(2, '0');
            }).join('');
        });
    }
    function solve(ch) {
        var prefix = new Array(Number(ch.hexZeroes) + 1).join('0');
        var max = Number(ch.maxSolution);
        var n = 0;
        return (function next() {
            if (n > max) return Promise.reject(new Error('proof not found'));
            var cur = n++;
            return sha256Hex(ch.nonce + ':' + cur).then(function (d) {
                if (d.slice(0, prefix.length) === prefix) return cur;
                if (cur % 256 === 0) return sleep(0).then(next);
                return next();
            });
        })();
    }

    function issueProof() {
        return fetch(CHALLENGE, { method: 'GET', credentials: 'same-origin', cache: 'no-store',
            headers: { 'Accept': 'application/json' } })
            .then(function (res) { if (!res.ok) throw new Error('challenge unavailable'); return res.json(); })
            .then(function (ch) {
                if (ch.verified) return status();
                return solve(ch).then(function (sol) {
                    return fetch(VERIFY, { method: 'POST', credentials: 'same-origin', cache: 'no-store',
                        headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
                        body: JSON.stringify({ nonce: ch.nonce, expires: ch.expires, signature: ch.signature, solution: sol }) });
                }).then(function (res) { if (!res.ok) throw new Error('verification rejected'); return status(); });
            });
    }

    function ensureVerified() {
        if (ready) return ready;
        ready = status().then(function (ok) {
            if (ok) return true;
            clearHint();
            return acquireLock().then(function (got) {
                if (!got) return status();
                return status().then(function (again) { return again ? true : issueProof(); }).finally(clearLock);
            });
        }).catch(function () { ready = null; return false; });
        return ready;
    }

    // Silent background verification on every page load. hv_hint is a UX cache
    // hint only and is never trusted for access.
    window.__yowayeWafReady = ensureVerified();
}());
