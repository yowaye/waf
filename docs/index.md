# YoWaye WAF Docs

YoWaye WAF is a lightweight, self-hosted Nginx anti-bot and anti-scraping
firewall built for OpenResty. Start with the documentation that matches your
task:

- [Deployment guide](deploy.md)
- [Security policy](../SECURITY.md)
- [English README](../README.md)
- [简体中文 README](../README_CN.md)

## Roadmap

Planned high-value guides:

- Baota (宝塔) Nginx anti-scraping / anti-scanner setup guide
- How to block bots without Cloudflare / without a CDN
- Anubis / SafeLine (雷池) self-hosted alternative
- Block AI crawlers on Nginx (GPTBot / ClaudeBot / Bytespider)

Additional planned pages:

- `install.md` — two-line install, `ywaf init`, requirements
- `scoping.md` — protect the whole server vs specific paths (referenced by site.conf)
- `cdn.md` — running behind a trusted CDN, real-IP setup ($waf_behind_cdn)
- `tuning.md` — rate/burst tuning, monitor→on rollout, logs
- `security.md` — threat model (mirror of SECURITY.md)
