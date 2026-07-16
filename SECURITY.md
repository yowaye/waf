# Security Model & Reporting

## What YoWaye WAF does and does not do

**Does:**
- Silent proof-of-work verification so JS-less scrapers do not reach your app.
- Drops known scanners / bad bots / AI crawlers and bad methods with Nginx `444`
  before PHP / your app / the database runs — lowering CPU and load.
- Applies layered rate and concurrency ceilings even for randomized-UA traffic.
- Uses Lua-only HMAC-SHA256 for cookie authenticity. Server rewrite-phase Lua
  verifies signatures with a constant-time comparison before treating a request
  as human.

**Does NOT (be honest with users):**
- **Not L3/L4 DDoS mitigation.** A `444` still completes the TCP/TLS handshake and
  Nginx request parsing. Volumetric attacks need a firewall or CDN in front.
- **Not proof against headless browsers.** PoW stops clients that don't run JS;
  a real headless browser (Puppeteer/Playwright with stealth) can still pass.
- **UA allow/deny is a spoofable signal**, used only for traffic classification —
  never as authentication.
- **IP+UA binding assumes no proxy/CDN.** Behind a CDN you must configure trusted
  real-IP first (`$waf_behind_cdn 1`) and re-validate the binding.
- **The signed identity boundary is IP + full User-Agent.** This limits replay
  across identities but is not user authentication. NAT address changes, mobile
  network handoffs, browser UA changes, secret rotation, and cookie-format
  upgrades invalidate the cookie and trigger silent browser re-verification.

## Reporting a vulnerability

Please do not open a public issue for security reports. Use GitHub's private
vulnerability reporting at
<https://github.com/yowaye/waf/security/advisories/new> and include details plus
a proof-of-concept. We aim to acknowledge reports within 72 hours.
