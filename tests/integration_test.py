#!/usr/bin/env python3
"""End-to-end test against a running YoWaye WAF harness (enforce mode).

Usage:  python3 integration_test.py http://localhost:8080

Verifies, against real OpenResty + Lua, that:
  1. A legitimate browser completes status -> challenge -> PoW -> verify ->
     verified even while enforcement is ON (real users are not blocked).
  2. The bootstrap script is auto-injected into HTML.
  3. Abusive requests are dropped with Nginx 444 (connection closed, no reply):
     bad-bot UA, scanner path, and wrong method on a verification route.
"""
import hashlib
import http.client
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (WAF-Integration-Test)"


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Only exact loopback harness hosts bypass proxies so remote targets honor them.
# Local endpoints never redirect; refusing redirects prevents no-proxy remote hops.
DIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    NoRedirectHandler(),
)


def req(base, path, method="GET", body=None, cookie=None, ua=UA):
    url = base.rstrip("/") + path
    headers = {"User-Agent": ua, "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = body.encode()
    if cookie:
        headers["Cookie"] = cookie
    r = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        if urllib.parse.urlsplit(url).hostname in {"localhost", "127.0.0.1", "::1"}:
            resp = DIRECT_OPENER.open(r)
        else:
            resp = urllib.request.urlopen(r)
    except urllib.error.HTTPError as e:
        resp = e
    return resp.status, resp.headers, resp.read()


def is_closed(base, path, method="GET", ua=UA):
    """True if the server closed the connection with no HTTP reply (Nginx 444)."""
    try:
        req(base, path, method=method, ua=ua)
        return False
    except (http.client.RemoteDisconnected, http.client.BadStatusLine,
            ConnectionResetError, ConnectionError, socket.timeout):
        return True
    except urllib.error.URLError as e:
        return isinstance(e.reason, (http.client.RemoteDisconnected,
                                     ConnectionResetError, ConnectionError,
                                     socket.timeout))


def solve(nonce, hex_zeroes, max_solution):
    prefix = "0" * int(hex_zeroes)
    for n in range(int(max_solution) + 1):
        if hashlib.sha256(f"{nonce}:{n}".encode()).hexdigest().startswith(prefix):
            return n
    raise SystemExit("proof not found")


def main(base):
    fails = []

    # --- legitimate flow (must pass even under enforce) ---
    st, hd, _ = req(base, "/__waf/status")
    if st != 204 or hd.get("X-Human-Verified") != "0":
        fails.append(f"status(unverified): {st} verified={hd.get('X-Human-Verified')}")

    st, hd, body = req(base, "/__waf/challenge")
    ch = json.loads(body or b"{}")
    if st != 200 or "nonce" not in ch:
        fails.append(f"challenge: {st} body={body[:120]!r}")
        return report(fails)

    sol = solve(ch["nonce"], ch["hexZeroes"], ch["maxSolution"])
    payload = json.dumps({"nonce": ch["nonce"], "expires": ch["expires"],
                          "signature": ch["signature"], "solution": sol})
    st, hd, body = req(base, "/__waf/verify", method="POST", body=payload)
    jar = {}
    for c in (hd.get_all("Set-Cookie") or []):
        k, _, v = c.split(";", 1)[0].partition("=")
        jar[k.strip()] = v.strip()
    if st != 200 or not all(k in jar for k in ("hv_id", "hv_exp", "hv_sig")):
        fails.append(f"verify: {st} cookies={list(jar)} body={body[:120]!r}")
        return report(fails)
    if not re.fullmatch(r"[a-f0-9]{64}", jar["hv_sig"]):
        fails.append(f"verify: hv_sig is not a lowercase 64-hex HMAC: {jar['hv_sig']!r}")
        return report(fails)

    cookie = "; ".join(f"{k}={jar[k]}" for k in ("hv_id", "hv_exp", "hv_sig"))
    tampered_jar = dict(jar)
    tampered_jar["hv_sig"] = ("0" if jar["hv_sig"][0] != "0" else "1") + jar["hv_sig"][1:]
    tampered_cookie = "; ".join(
        f"{k}={tampered_jar[k]}" for k in ("hv_id", "hv_exp", "hv_sig"))

    st, hd, _ = req(base, "/__waf/status", cookie=tampered_cookie)
    if st != 204 or hd.get("X-Human-Verified") != "0":
        fails.append(f"status(tampered): {st} verified={hd.get('X-Human-Verified')}")

    st, hd, _ = req(base, "/__waf/status", cookie=cookie)
    if st != 204 or hd.get("X-Human-Verified") != "1":
        fails.append(f"status(verified): {st} verified={hd.get('X-Human-Verified')}")

    st, hd, _ = req(base, "/__waf/test-state")
    if (st != 204
            or hd.get("X-WAF-State") != "0"
            or (hd.get("X-WAF-Verified-Key") or "") != ""
            or hd.get("X-WAF-Unverified-Key") != UA):
        fails.append(
            "state(unverified): "
            f"{st} state={hd.get('X-WAF-State')!r} "
            f"verified_key={hd.get('X-WAF-Verified-Key')!r} "
            f"unverified_key={hd.get('X-WAF-Unverified-Key')!r}")

    st, hd, _ = req(base, "/__waf/test-state", cookie=cookie)
    if (st != 204
            or hd.get("X-WAF-State") != "1"
            or hd.get("X-WAF-Verified-Key") != jar["hv_id"]
            or (hd.get("X-WAF-Unverified-Key") or "") != ""):
        fails.append(
            "state(verified): "
            f"{st} state={hd.get('X-WAF-State')!r} "
            f"verified_key={hd.get('X-WAF-Verified-Key')!r} "
            f"unverified_key={hd.get('X-WAF-Unverified-Key')!r}")

    st, hd, _ = req(base, "/__waf/test-rewrite", cookie=cookie)
    if (st != 204
            or hd.get("X-WAF-State") != "1"
            or hd.get("X-WAF-Rewrite-State") != "1"):
        fails.append(
            f"state(location rewrite): {st} "
            f"state={hd.get('X-WAF-State')!r} "
            f"rewrite_state={hd.get('X-WAF-Rewrite-State')!r}")

    st, hd, _ = req(base, "/__waf/test-redirect", cookie=cookie)
    if st != 204 or hd.get("X-WAF-State") != "1":
        fails.append(f"state(internal redirect): {st} state={hd.get('X-WAF-State')!r}")

    _, _, body = req(base, "/")
    if b"/__waf/bootstrap.js" not in body:
        fails.append("sub_filter: bootstrap script not injected")

    # --- enforcement: these must be dropped with 444 (connection closed) ---
    if not is_closed(base, "/", ua="sqlmap/1.5"):
        fails.append("enforce: bad-bot UA (sqlmap) was NOT 444-dropped")
    if not is_closed(base, "/.env"):
        fails.append("enforce: scanner path /.env was NOT 444-dropped")
    if not is_closed(base, "/__waf/verify", method="GET"):
        fails.append("enforce: wrong method (GET verify) was NOT 444-dropped")

    return report(fails)


def report(fails):
    if fails:
        print("FAIL:")
        for f in fails:
            print("  -", f)
        return 1
    print("PASS: HMAC flow/tamper + limiter keys + rewrites OK; bad UA / scanner / bad method all 444-dropped")
    return 0


if __name__ == "__main__":
    base = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
    sys.exit(main(base))
