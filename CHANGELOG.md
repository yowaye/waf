# Changelog

All notable changes to YoWaye WAF are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versioning is [SemVer](https://semver.org/).

## [Unreleased]

### Added
- **Contributor License Agreement (`CLA.md`)** and `CONTRIBUTING.md`. The CLA
  follows the Apache Individual CLA structure: contributors keep their copyright
  and grant a perpetual licence that **includes the right to sublicense**, which
  is what makes dual licensing possible. Without it, a single merged outside
  contribution would remove the ability to relicense or to sell a commercial
  exception, because that contributor would own part of the code. Bilingual,
  with the English text governing.

### Changed
- **Licensing is stated explicitly in both READMEs.** AGPL-3.0 remains the
  licence and stays free for commercial sites — no seat limit, no rate cap, no
  non-commercial clause — with the obligation spelled out: protecting your own
  sites triggers nothing; redistributing a modified version, or offering one as
  a network service, requires publishing it. The cases that need a commercial
  licence (closed-source products, managed services, panel/OEM bundling) are now
  named rather than implied.
- **Allow-listed crawlers no longer receive the injected bootstrap script.**
  They already bypass the interstitial and never need a verification cookie, but
  a JS-executing crawler still ran the script, solved the proof-of-work, and
  posted `/__waf/verify` — which then failed, because a rendering fleet rarely
  fetches the challenge and posts the answer from the same address. On one
  production site this accounted for **98% of all `/__waf/verify` 403s**, making
  the logs look like a widespread verification outage while wasting both the
  crawler's budget and the server's CPU. The injected tag is now selected by
  `$waf_body_tag`. A spoofed spider User-Agent gains nothing from this: it
  already skipped the interstitial, and skipping injection only leaves it in the
  stricter unverified rate-limit bucket.

### Fixed
- **`$waf_mode "off"` now also stops the interstitial gate.** It previously
  disabled categorical blocking, rate limiting, and injection while a host
  listed in `challenge-hosts.conf` kept serving the challenge page — so the one
  switch an operator reaches for during an incident could not actually stand the
  WAF down, and the most visible blocking behaviour survived it. `off` is the
  master switch and now behaves like one, making the three modes a monotonic
  ladder. No capability is lost: keeping only the interstitial while everything
  else is disabled is what `monitor` already does.

### Added
- **`ywaf report` — traffic classification from an access log.** Applies the
  shipped rulesets to a log and prints how much of the traffic is scraper /
  scanner / forged-crawler, how much is real browsers, and what enforcing would
  catch. Read-only: it never touches configuration or Nginx. Reads the stock
  combined format as well as the `waf` log_format (the User-Agent is the
  second-to-last quoted field in both). Patterns come from the installed
  `rulesets/`, so a ruleset update improves the report with no code change.
  The access log is auto-detected from a protected vhost when not given.
- **Forged search-crawler detection.** Hosts whose User-Agent claims
  Baidu/Google/Bing/Sogou/Yandex/Apple are verified by reverse DNS suffix; a
  spoofed `Baiduspider` is reported separately instead of being trusted as a
  crawler. Lookups are capped and skippable with `--no-dns`. This is the cheap
  half of forward-confirmed rDNS — enough to expose a forged UA, not a
  substitute for an official IP-range list.
- **Interstitial challenge mode.** An unverified browser navigation is answered
  with a lightweight "正在验证浏览器" page that solves the proof-of-work entirely
  in Nginx/Lua and reloads to the real page once verified — an origin-side
  equivalent of a CDN "Under Attack" mode, with no business backend. Bots that
  don't run JavaScript never reach the app. Verified users, search spiders,
  static assets and API/AJAX (non-HTML) requests pass straight through. Off by
  default; served from the access phase.
- **Per-host challenge control.** The interstitial is enabled per host via
  `challenge-hosts.conf` (one `host 1;` per line; a leading dot wildcards all
  subdomains) instead of a single global switch — list the hosts to protect and
  the rest get only the silent verification. Manage it with
  `ywaf challenge on <domain>` / `off <domain>` / `list`, then `ywaf reload`.
- **CDN-aware identity.** Behind a trusted CDN (`$waf_behind_cdn "1"`) the origin
  peer is the edge node, shared by many users. A new `waf.clientip` module binds
  the PoW challenge and verification cookie to the forwarded client IP
  (X-Forwarded-For / EO-Client-IP / X-Real-IP), and the per-IP verification
  rate-limit keys on that real IP (`$waf_real_ip`) instead of the edge peer — so
  one busy edge node is no longer throttled as a single client (which had
  surfaced as 522s and challenge loops for whole groups of real users).
- **Parent-domain cookie** (`$waf_cookie_domain`, e.g. `.example.com`) so one
  verification covers every subdomain instead of re-challenging per host; the
  domain is not part of the cookie signature (identity stays IP + UA).
- **Localized interstitial + attribution.** The challenge page renders in English
  by default and switches to Chinese when the visitor's `Accept-Language` prefers
  it. It shows a small "Protected by YoWaye WAF" link — a link that opens in a new
  tab, never a redirect of your visitors. Hide it with `set $waf_branding "0"`
  (commercial / white-label tier).

### Changed
- **Breaking (alpha):** the interstitial is now controlled per host in
  `challenge-hosts.conf`, not by a global `set $waf_challenge`. `ywaf install`
  comments out any legacy `set $waf_challenge` in your `ywaf.conf` and seeds an
  empty `challenge-hosts.conf` (challenge stays off until you add a host).
- **Rate limiting no longer touches static assets.** Images, CSS, JS, fonts, and
  media (`$waf_is_static`) are excluded from every site-wide limiter, so an
  image-heavy page can no longer exhaust the ceiling and return 444 (which
  browsers surface as `ERR_HTTP2_PROTOCOL_ERROR`). Only dynamic requests are
  metered.
- **Sensible site-wide defaults.** The per-host global ceiling went from a
  chokepoint (`5r/s`, `burst=30`, `conn=20`) to a real volumetric-flood guard
  (`50r/s`, `burst=100`, `conn=100`), and the verified-user budget from `30r/m`
  to `120r/m` (`burst=40`). Values remain tunable in `engine.conf`/`site.conf`.
- **CDN guidance.** `ywaf.conf` documents that CDN deployments (Cloudflare,
  Tencent EdgeOne, …) must configure `real_ip` before `$waf_behind_cdn=1`, and
  should lock the origin firewall to the CDN's origin-pull ranges so attackers
  cannot bypass the CDN and hit the origin directly.

### Added
- **One-command installer** `install.sh` (`curl …/install.sh | sudo bash`): detects
  宝塔/aaPanel/1Panel/plain Linux, verifies the Lua module with
  actionable guidance, installs the source to `/usr/local/ywaf`, links the CLI,
  runs `ywaf init`, then shows the detected sites and lets you pick which to
  protect (Enter = skip). The installer itself never edits Nginx configs.
  `YWAF_MIRROR` supported for mainland-China downloads. If an unrelated `ywaf`
  command exists in PATH it is left untouched and the CLI is linked only as
  `yowaye-waf`.
- `ywaf detect`: environment report — panel, nginx binary/version, main conf,
  module capability, vhost dir.
- `ywaf sites`: list detected site configs (宝塔 vhosts / `sites-enabled` /
  `conf.d`) with primary domain and protection status.
- `ywaf enable` now also accepts a **domain** (matched against 宝塔 vhost file
  names and `server_name` lines), and with no argument opens an **interactive
  picker** (multi-select by number, domain, or custom conf path).
- `ywaf enable-http [http.conf]`: insert only the (inert-alone) engine include.
- Auto-detection: nginx binary across Baota/OpenResty/standard paths; main
  `http{}` conf from `nginx -V --conf-path`, so `ywaf enable <site.conf>` now
  needs a single argument.
- `ywaf enable` proves edits with `nginx -t` and restores its own backups on
  failure; backups are recorded in a ledger so `ywaf rollback` is exact.
- `ywaf install` rewrites internal absolute paths when `YWAF_DIR` is non-default
  (needed for container-mounted layouts like 1Panel).
- `docs/deploy.md`: per-environment deployment guide (plain Linux, 宝塔/aaPanel,
  1Panel, Docker, verification, uninstall).
- Initial open-source scaffold, decoupled from a production Nginx/Symfony hardening deployment.
- OpenResty/Lua verification core (`lua/waf/`): PoW challenge sign/verify, signed
  cookies, shared-secret loader.
- Domain-agnostic Nginx templates: `nginx/engine.conf` (http{}), `nginx/site.conf`
  (server{}) with `sub_filter` auto-injection and `444` enforcement.
- Updatable rulesets: bad-UA, scanner-URI, SEO spider allow-list.
- Generalized silent browser bootstrap (`assets/bootstrap.js`).
- `bin/ywaf` operator CLI: `install` (assemble layout, idempotent), `gen-secret`
  (openssl or /dev/urandom, mode 640), `enable` (backup + auto-insert the two
  include lines), `init`, `test`, `reload`, `rollback`. Exercised by the harness.
- Bilingual SEO README, SECURITY model, AGPL-3.0 license.

### Changed
- **Renamed the tool surface `waf` → `ywaf`** to avoid clashing with the Waf
  build system and other tools: CLI `bin/ywaf` (linked as `/usr/local/bin/ywaf`
  + `yowaye-waf`), config dir `/etc/nginx/ywaf/`, switches file `ywaf.conf`,
  source dir `/usr/local/ywaf`, env prefix `YWAF_*`, backup suffix
  `.ywaf-bak.*`. Internal names are unchanged on purpose (nginx `$waf_*`
  variables, `waf_*` limit zones, the `waf.*` Lua modules, `/__waf/*`
  endpoints, the `waf` log_format) — no config migration needed for them.
  Product name stays **YoWaye WAF**; the GitHub repo stays `yowaye/waf`.
- **Monitor mode is now fully zero-enforcement.** The site-wide rate/concurrency
  limiter keys fold in `$waf_mode` and stay empty unless it is `on`, so Nginx
  skips those limiters entirely in monitor/off mode — a busy site can no longer
  be rate-limited by a "log-only" install. The `/__waf/*` verify-endpoint
  limiters remain armed in all modes (they can only match WAF-owned URIs).
  This closes the former "limits stay active in monitor" M2 caveat.
- **Breaking (alpha):** `ywaf enable` argument order is now
  `<domain|server.conf> [http.conf]` — the http conf is optional and auto-detected.
- HMAC-SHA256 is now implemented from the bundled `resty.sha256` instead of
  `lua-resty-hmac`. YoWaye WAF depends only on **stock OpenResty** — no luarocks
  or opm packages required.
- **Breaking (alpha):** removed the runtime and installer dependency on Nginx's
  `ngx_http_secure_link_module`. Cookie signing and rewrite-phase verification
  are now Lua-only HMAC-SHA256 with constant-time comparison. The cookie format
  changes from keyed MD5, so existing cookies are invalidated on update and
  browsers silently verify again. Baota/aaPanel users can use the panel's
  OpenResty build without rebuilding it for the formerly required module.
- Added regression coverage proving a Lua-only Nginx can run `ywaf init`, that
  `ywaf detect` reports Lua HMAC-SHA256 cookie verification, and that runtime
  configuration contains no legacy verifier directives.
- Shared secret is preloaded in `init_by_lua` (master/root, before privilege
  drop) so worker processes inherit it and need no read access to the 640 file.

### Notes
- Validated end-to-end on OpenResty 1.31.1.1 (alpine) via `tests/harness`:
  `nginx -t` passes; in enforce mode the full status→challenge→verify→verified
  flow plus `sub_filter` injection PASS AND abusive traffic (bad-bot UA, scanner
  path, wrong method) is 444-dropped. See `tests/integration_test.py`.
- Fixed during first live run: Nginx cannot parse two adjacent vars in `if`
  (now uses a combined `$waf_gate`); removed a duplicate `sub_filter_types`.
