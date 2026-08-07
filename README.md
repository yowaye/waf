# YoWaye WAF — Lightweight Nginx Anti-Bot & Anti-Scraping Firewall

> [English](README.md) · [中文](README_CN.md)

<!-- badges: replace OWNER/REPO once published -->
![License](https://img.shields.io/badge/license-AGPL--3.0-blue)
![Status](https://img.shields.io/badge/status-alpha-orange)
![Nginx](https://img.shields.io/badge/nginx-OpenResty-green)

**YoWaye WAF** is a lightweight, self-hosted **anti-bot / anti-scraping firewall for
Nginx**. It adds silent **proof-of-work (PoW) human verification**, **AI-crawler and
scanner blocking**, and **layered rate limiting** to your existing Nginx server —
**no CDN, no reverse proxy, and no changes to your application code**. It runs inside
your current Nginx (OpenResty) via two `include` lines and keeps abusive traffic away
from PHP/your app/the database, lowering server CPU and load.

Built for self-hosted sites and **Baota (宝塔) / control-panel** stacks that want
Cloudflare-style bot protection **without** putting traffic behind a CDN, and without
the interstitial challenge page that hurts UX and SEO.

- 🛡️ **Silent PoW verification** — real browsers pass in the background; JS-less
  scrapers don't. No anime interstitial, no click-through.
- 🚫 **Scanner / bad-bot / AI-crawler drops** — `sqlmap`, `.env`/`.git` probes,
  `GPTBot`/`ClaudeBot`/`Bytespider`, etc. closed with Nginx `444` before your app runs.
- 📉 **Layered rate & concurrency limits** — global ceiling + higher budget for
  verified users + strict bucket for unverified shared-UA traffic.
- 🔎 **SEO-safe** — Google/Baidu/Bing crawlers are allow-listed so indexing is not hurt.
- 🪶 **Two-line install** — `include engine.conf;` + `include site.conf;`. Bootstrap
  script auto-injected via `sub_filter`; zero template edits.
- 🧪 **Safe by default** — ships in `monitor` (log-only) mode; flip to enforce when ready.

## How it compares

| | **YoWaye WAF** | Anubis | SafeLine / 雷池 | BunkerWeb |
|---|---|---|---|---|
| Deployment | **In-place, existing Nginx** | Reverse proxy | Reverse proxy | Reverse proxy |
| Extra process / hop | **No** | Yes | Yes | Yes |
| App/template changes | **None** | None | None | None |
| Interstitial page | **No (silent)** | Yes | Optional | Optional |
| SEO crawler allow-list | **Built-in** | Weak | Yes | Yes |
| Works without CDN | **Yes** | Yes | Yes | Yes |

> YoWaye WAF is not a Layer 3/4 DDoS mitigation: `444` still costs a TCP/TLS handshake.
> PoW stops JS-less scrapers, not full headless browsers. See [Security model](SECURITY.md).

## Quick start

### Online install-command generator (recommended for newcomers)

Visit <https://yowaye.com/products/waf/install/>, enter your domain and pick your
server environment, and it produces a copy-and-review-ready install command.

The generator never collects server passwords and never logs into your server;
the install runs in monitor mode by default. You can review the full script
before running it.

Prefer to do it by hand? The `curl` one-command install below still works.

### Manual one-command install

One-command install — detects 宝塔/aaPanel/plain Linux, verifies your Nginx,
lists your sites and lets you pick which to protect. It never touches your
Nginx config on its own; every edit is backed up, proven with `nginx -t`, and
auto-restored on failure:

```bash
curl -fsSL https://raw.githubusercontent.com/yowaye/waf/main/install.sh | sudo bash
```

Protect (more) sites any time — by domain, interactively, or by conf path:

```bash
ywaf sites                     # list detected sites ('*' = protected)
ywaf enable example.com        # matches Baota vhosts / server_name
ywaf enable                    # interactive picker
```

Or wire it manually — it's just two include lines:

```nginx
# in http {}
include /etc/nginx/ywaf/engine.conf;

# in the server {} you want to protect
include /etc/nginx/ywaf/site.conf;
```

```bash
ywaf detect         # what did we find: panel, nginx binary, modules
ywaf gen-secret     # generate the shared 32-byte secret (mode 640)
ywaf reload         # nginx -t && reload
# starts in monitor mode; set $waf_mode "on"; in /etc/nginx/ywaf/ywaf.conf to enforce
```

### See what is actually hitting your site

`ywaf report` classifies an access log with the same rulesets the WAF enforces,
so you can see how much scraper, scanner, and forged-crawler traffic you carry
**before** turning enforcement on. It is read-only and never touches your config:

```bash
ywaf report                       # auto-detects the access log of a protected site
ywaf report /path/to/access.log   # or point it at one
```

It reads the stock combined log format as well as the richer `waf` one, and
verifies hosts claiming to be Baidu/Google/Bing by reverse DNS — a forged
`Baiduspider` User-Agent shows up as a separate line rather than being trusted.

Per-environment details (宝塔/aaPanel, 1Panel, Docker, uninstall): [docs/deploy.md](docs/deploy.md).

**Stock OpenResty is the recommended and supported baseline.** It bundles
`ngx_http_lua_module`, `resty.sha256`, `resty.string`, `resty.random`, and the
LuaJIT `bit` library used for Lua-only HMAC-SHA256; no luarocks/opm package,
extra Nginx module, or recompile is needed. On Baota/aaPanel, switch Nginx to the
panel's OpenResty build and rerun the installer.

A custom Nginx build is advanced, best-effort support: it must include
`ngx_http_lua_module`, LuaJIT `bit`, and compatible `resty.sha256`,
`resty.string`, and `resty.random` libraries on `lua_package_path`. The
`nginx -V` check in `ywaf detect` is advisory; `ywaf test` against the final
installed configuration is authoritative. If a verified custom build exposes no
recognizable marker in `nginx -V`, the advanced `YWAF_ASSUME_LUA=1` override is
available; confirm every dependency first, then test immediately after adding
the includes. See [custom Nginx guidance](docs/deploy.md#deployment-guide).

Verified cookies are bound to the client IP and full User-Agent and checked by
server rewrite-phase Lua. Updating from the former MD5 cookie format invalidates
existing cookies; browsers silently run verification again and receive the new
HMAC-SHA256 cookie.

## Configuration (all optional, safe defaults)

```nginx
set $waf_mode       "monitor";  # monitor | on | off
set $waf_pow_level  "3";        # PoW difficulty (leading hex zeroes)
set $waf_inject     "1";        # auto-inject bootstrap script into HTML
set $waf_behind_cdn "0";        # 1 behind a trusted CDN — bind identity/limits to the forwarded client IP
```

The interstitial "hard gate" is enabled **per host**, not with a switch here —
see below.

**Two verification modes.** By default verification is *silent*: the bootstrap
script runs a background proof-of-work so real browsers hold a valid cookie
before they reach expensive endpoints, and unverified traffic is rate-limited.
For a *hard gate*, protect a host with `ywaf challenge on <domain>` (stored in
`challenge-hosts.conf`): an unverified browser navigation to that host is
answered with a lightweight "正在验证浏览器" page that solves the proof-of-work
and reloads to the real page — bots that don't run JS never reach your app.
Static assets, search spiders, and API/AJAX (non-HTML) requests always pass
through untouched. Turn it on for hosts that are actively scraped or flooded.

The gate is independent of `monitor`/`on` — a listed host is challenged in
either — but `$waf_mode "off"` stands everything down, the interstitial
included. To keep only the gate and drop the rest, stay in `monitor`.

**Behind a CDN.** Set `$waf_behind_cdn "1"` and the WAF reads the real client IP
from the forwarded header (X-Forwarded-For / EO-Client-IP / X-Real-IP) for the
challenge, the cookie, and the per-IP rate-limit key — because the origin's
direct peer is the CDN edge node, shared by many users. Never block or
rate-limit by IP at the origin behind a CDN (you would throttle a whole edge
node — hundreds of real users — as one client); do that at the edge instead.

## Status

**Alpha.** Ported from a production Nginx/Symfony hardening deployment and validated
end-to-end on OpenResty via `tests/harness` (`nginx -t` + full verification flow +
444 enforcement). Review and test on your own target before production use.

## License

**[AGPL-3.0](LICENSE), dual-licensed.** Free for any site, including commercial
ones — no seat limit, no request-rate cap, no "non-commercial use only" clause.

Running YoWaye WAF to protect your own sites triggers no obligation whatsoever.
The AGPL only asks something of you when you **redistribute a modified version,
or offer a modified version to others as a network service** — then that version
must be published under the AGPL too.

A **commercial licence** removes that obligation. You need one to:

- ship YoWaye WAF, modified or not, inside a closed-source product or appliance;
- offer it to customers as a managed or hosted service without publishing your
  changes;
- bundle it into a control panel, hosting plan, or OEM distribution without
  meeting the AGPL's source obligations.

Each of those is permitted under the AGPL too, provided you publish the
corresponding source. The commercial licence exists for when you would rather
not — it buys an exemption, not permission.

Also available separately: white-labelling (removing the attribution link),
an auto-updated threat-intelligence feed, and multi-site management.
Ask about commercial licensing at <https://yowaye.com/products/waf>.

Contributions require a signed [CLA](CLA.md), which is what keeps dual licensing
possible — see [CONTRIBUTING.md](CONTRIBUTING.md).

---
<sub>Keywords: nginx waf, anti-bot, anti-scraping, bot protection, proof of work,
AI crawler blocker, GPTBot / ClaudeBot / Bytespider blocking, scanner blocking,
rate limiting, OpenResty Lua, self-hosted, Baota 宝塔, no CDN, SEO-friendly.</sub>
