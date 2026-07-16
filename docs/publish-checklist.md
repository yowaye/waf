# Publish / SEO completion checklist

Ready-to-paste repository metadata and release steps for publishing YoWaye WAF.

## About → Description (paste into the repo About box, ≤350 chars)

```
Lightweight self-hosted Nginx anti-bot / anti-scraping WAF: silent proof-of-work verification, AI-crawler & scanner 444-blocking, layered rate limits. Two-line install, no CDN, no business-code changes. 轻量 Nginx 反爬/反扫描防火墙，宝塔可用。
```

## About → Website

```
https://github.com/yowaye/waf
```
(Switch to `https://waf.yowaye.com` once the docs site is live.)

## Topics (max 20; each lowercase / digits / hyphens, ≤50 chars)

Add these 18 one at a time (press Enter after each) — do NOT paste the whole
line as a single topic:

```
nginx
waf
anti-bot
bot-protection
anti-scraping
anti-crawler
ai-crawler
proof-of-work
openresty
lua
rate-limiting
ddos-protection
web-security
reverse-proxy
baota
self-hosted
seo
cloudflare-alternative
```

## Social preview image

Settings → General → **Social preview** → upload `docs/social-preview.png`
(1280×640). Source is `docs/social-preview.html` (re-render with headless
Chrome: `--headless=new --screenshot=... --window-size=1280,640`).

## First release (optional but good for SEO/credibility)

Tag `v0.1.0-alpha`, title "YoWaye WAF v0.1.0-alpha", notes:

```
First public alpha of YoWaye WAF — a lightweight, self-hosted Nginx anti-bot /
anti-scraping firewall.

- Silent proof-of-work human verification (real browsers pass in the
  background; JS-less scrapers don't).
- Drops scanners / bad bots / AI crawlers and bad methods with Nginx 444
  before your app or database runs.
- Layered rate + concurrency limits; SEO-safe (Google/Baidu/Bing allow-listed).
- Two-line install, script auto-injected via sub_filter — no business-code
  changes. Depends only on stock OpenResty.
- Ships in monitor (log-only) mode by default.

Validated end-to-end on OpenResty via tests/harness. Alpha — review and test on
your own target before production use. Not L3/L4 DDoS protection; PoW does not
stop full headless browsers (see SECURITY.md).
```

## Security reporting

Enable GitHub Private Vulnerability Reporting immediately after the repository
becomes public, and verify the **Report a vulnerability** entry is available at
<https://github.com/yowaye/waf/security/advisories/new>.

## Post-publish code TODOs

- CDN real-IP mode (`$waf_behind_cdn`), docs site, Pro modules.
