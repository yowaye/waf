# Deployment guide

YoWaye WAF installs **into your existing Nginx** — there is no daemon, no
database, no reverse proxy. "Deploying" means: put the files on the server,
add two `include` lines, reload. This page covers the one-command installer
and the per-environment details.

**Stock OpenResty is the recommended and supported baseline.** It bundles
`ngx_http_lua_module`, `resty.sha256`, `resty.string`, `resty.random`, and the
LuaJIT `bit` library used for Lua-only HMAC-SHA256. It needs no luarocks/opm
package, additional Nginx module, or Nginx recompile.

A custom Nginx build is advanced, best-effort support. It must include
`ngx_http_lua_module`, LuaJIT `bit`, and compatible `resty.sha256`,
`resty.string`, and `resty.random` libraries installed on `lua_package_path`.
The `nginx -V` capability reported by `ywaf detect` is advisory; only `ywaf test`
against the final installed configuration proves that its modules and libraries
load together. If—and only if—you have independently confirmed ngx_lua,
LuaJIT `bit`, and every compatible `resty.*` library, a custom build whose
`nginx -V` has no recognizable marker can bypass the heuristic:

```bash
sudo env YWAF_ASSUME_LUA=1 /usr/local/bin/yowaye-waf init
# Add/enable both includes, then immediately test the actual installed config:
sudo /usr/local/bin/yowaye-waf test
```

`YWAF_ASSUME_LUA=1` is an advanced assertion, not dependency detection. A failed
`ywaf test` means the override was incorrect; do not reload.

## One-command install (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/yowaye/waf/main/install.sh | sudo bash
```

Mainland China (GitHub unreachable/slow) — set `YWAF_MIRROR` to a GitHub proxy
prefix. The **same prefix must appear twice**: once in the `curl` URL that fetches
this script, and once in `YWAF_MIRROR` so the script can fetch the source archive
through it too.

```bash
curl -fsSL https://<mirror>/https://raw.githubusercontent.com/yowaye/waf/main/install.sh \
  | sudo YWAF_MIRROR=https://<mirror>/ bash
```

Public GitHub proxies come and go, and a dead one fails with `curl: (35)`,
`curl: (52)`, or `unexpected end of file` from `tar`. Probe before installing and
use whichever answers `200`:

```bash
RAW=https://raw.githubusercontent.com/yowaye/waf/main/install.sh
for m in https://ghfast.top/ https://ghproxy.net/ https://gh-proxy.com/; do
  printf '%s -> ' "$m"
  curl -sS -m 12 -o /dev/null -w '%{http_code}\n' "${m}${RAW}" || echo FAIL
done
```

If every mirror fails, install offline: clone or download the repository on a
machine that can reach GitHub, copy it to the server, and run the script from the
copy. It detects a local checkout and skips all downloading.

```bash
# on a machine with GitHub access
git clone https://github.com/yowaye/waf && tar czf ywaf-src.tar.gz waf
scp ywaf-src.tar.gz user@server:/root/
# on the server
tar xzf /root/ywaf-src.tar.gz -C /root && sudo bash /root/waf/install.sh
```

> Use the pipe form, not `sudo bash <(curl …)`: `sudo` closes inherited file
> descriptors, so the `/dev/fd/NN` created by process substitution does not
> exist inside the sudo'd shell (`bash: /dev/fd/63: No such file or directory`).
> `bash <(curl …)` works only if you are already root (e.g. after `sudo -i`).
> The interactive site picker still works when piped — it reads `/dev/tty`.

The installer is idempotent and **does not touch your Nginx configuration by
itself** — no reload, no restart, no vhost edits:

1. detects your environment (宝塔/aaPanel, 1Panel, plain Linux) and checks the
   Nginx binary for a Lua-capable build — it stops with instructions if not;
2. puts the source in `/usr/local/ywaf`, links the `ywaf` CLI into PATH
   (as `yowaye-waf` if an unrelated `waf` command already exists — see below);
3. assembles `/etc/nginx/ywaf/` and generates the shared secret (mode 640);
4. shows the sites it detected (宝塔 vhosts, `sites-enabled`, `conf.d`) and lets
   you pick which to protect — by number, by domain, or by a custom conf path.
   **Enter skips and nothing is changed** (`YWAF_NO_ENABLE=1` skips it entirely).

Every config edit is backed up first, proven with `nginx -t`, and
**auto-restored if the test fails**; activation uses graceful reload
(`nginx -s reload`), which never drops in-flight connections.

Protect more sites any time:

```bash
ywaf sites                     # list detected sites, '*' = protected
ywaf enable                    # interactive picker
ywaf enable example.com        # by domain (matches server_name too)
ywaf enable /path/to/site.conf # custom conf path
```

Before enforcing, see what the rulesets actually find in your traffic:

```bash
ywaf report                       # auto-detects a protected site's access log
ywaf report /path/to/access.log --no-dns
```

It classifies the log with the shipped rulesets and prints how much of your
traffic is scraper/scanner/forged-crawler, how much is real browsers, and what
enforcing would catch. Read-only — it never changes configuration. Hosts
claiming to be a search crawler are checked by reverse DNS, so a forged
`Baiduspider` is reported separately instead of being trusted; pass `--no-dns`
to skip those lookups on an air-gapped host.

Everything starts in **monitor** (log-only) mode — categorical blocking is
log-only **and the rate limiters are fully disarmed** (their keys are empty
unless `$waf_mode` is `on`), so existing traffic is not affected. The only
observable changes in monitor mode are the injected `<script>` tag (disable:
`set $waf_inject 0;`) and the `/__waf/*` endpoints. Watch the access log for
`block=1` / `human=0` false positives; when clean, enforce:

```bash
# /etc/nginx/ywaf/ywaf.conf
set $waf_mode "on";
```

```bash
ywaf reload
```

Undo any config edit made by `ywaf enable` with `ywaf rollback`.

### If a `ywaf` command already exists

The installer never shadows another tool: if an unrelated `ywaf` is found
anywhere in `PATH`, it is left untouched and this CLI is linked **only** as
`yowaye-waf` — every command works the same (`yowaye-waf enable example.com`).
If the name is free (or already points at this tool), both `ywaf` and
`yowaye-waf` are linked.

## Plain Linux (Debian/Ubuntu/RHEL, no panel)

If you don't have OpenResty yet, install it from the official repos
(<https://openresty.org/en/linux-packages.html>), migrate your existing
`nginx.conf`/vhosts (OpenResty is a drop-in Nginx), then run the installer.

- Main conf is auto-detected from `nginx -V --conf-path`
  (`/usr/local/openresty/nginx/conf/nginx.conf` for stock OpenResty).
- Site confs: pass whatever file holds the `server {}` you want to protect —
  `/etc/nginx/sites-enabled/example.conf`, `conf.d/example.conf`, etc.

## 宝塔面板 / aaPanel (Baota)

Baota's default Nginx build has **no Lua module**. Switch it to OpenResty
first: **软件商店 → Nginx → 设置 → 切换版本 → openresty** (aaPanel: App Store
→ Nginx → version → openresty). Your sites keep working — it's a drop-in.
The panel's OpenResty build is sufficient: a missing `secure_link` module is no
longer a blocker, and you do not need to rebuild Nginx. Rerun the installer after
switching versions.

Then:

```bash
curl -fsSL https://raw.githubusercontent.com/yowaye/waf/main/install.sh | sudo bash
# the installer lists your panel sites and lets you pick; or later:
ywaf sites                    # every site the panel manages
ywaf enable 你的域名 && ywaf reload
```

Paths the installer auto-detects on Baota:

| What | Where |
|---|---|
| Nginx binary | `/www/server/nginx/sbin/nginx` |
| Main conf (`http {}`) | `/www/server/nginx/conf/nginx.conf` |
| Per-site confs (`server {}`) | `/www/server/panel/vhost/nginx/<domain>.conf` |

> Note: if you re-save the site in the Baota UI, Baota may rewrite the vhost
> file. If protection stops, just run `ywaf enable <vhost>.conf` again — it is
> idempotent and skips lines that are already present.

## 1Panel

1Panel runs OpenResty **inside Docker**, so files under `/etc/nginx/ywaf` on the
host are invisible to it. Install into the container-mounted config dir instead:

```bash
git clone https://github.com/yowaye/waf /usr/local/ywaf
# host path mounted at /usr/local/openresty/nginx/conf inside the container
YWAF_DIR=/opt/1panel/apps/openresty/openresty/conf/ywaf /usr/local/ywaf/bin/ywaf install
YWAF_DIR=/opt/1panel/apps/openresty/openresty/conf/ywaf /usr/local/ywaf/bin/ywaf gen-secret
```

`ywaf install` rewrites all internal paths when `YWAF_DIR` is non-default, but the
include lines you add must use the **container-side** path
(`/usr/local/openresty/nginx/conf/ywaf/engine.conf` etc.). Add them via the
1Panel UI (网站 → 配置文件), then restart OpenResty from the panel.

## Docker (your own image)

Bake the files in at build time and add the two includes to your nginx conf:

```dockerfile
FROM openresty/openresty:1.27.1.1-alpine-fat
COPY . /tmp/ywaf-src/
RUN apk add --no-cache bash \
 && /tmp/ywaf-src/bin/ywaf install \
 && /tmp/ywaf-src/bin/ywaf gen-secret
```

`tests/harness/` contains the exact compose + Dockerfile setup the integration
tests run against — copy from there.

## Migrating from a hand-rolled anti-bot setup

If the server already runs a hand-written anti-scraping layer — UA/scanner `map`
blocks, a `secure_link` cookie check, a custom verification endpoint — it must be
removed, not kept alongside YoWaye WAF.

**They cannot coexist.** A legacy ruleset almost always defines the same variable
names this WAF defines (`$bad_ua`, `$scanner_uri`). Nginx rejects a second `map`
for an existing variable, so `nginx -t` fails outright while both are enabled.

Order matters more than anything else here:

1. **Install and enable YoWaye WAF first**, while the legacy layer is still
   serving. It stays in `monitor` and changes nothing.
2. Remove the legacy blocks from the `http {}` conf and every vhost: its `map`
   definitions, `limit_req`/`limit_conn` lines referencing legacy zones, its
   verification `location` blocks, `secure_link`/`secure_link_md5`, and any
   `log_format`/`access_log if=` clause referencing legacy variables.
3. `nginx -t`, reload, confirm the site serves normally.
4. Switch to `on` — and for a site whose expensive pages are actively scraped,
   turn on the interstitial for the host that receives the traffic.

> **Never leave a protection gap.** Removing the old layer before this WAF is
> live and enforcing exposes an already-targeted site with no protection at all.
> On a heavily scraped site, minutes are enough for crawler traffic to saturate
> the PHP-FPM/app worker pool and take the site down with `502`.

Two traps specific to panel servers:

- Switching the panel's Nginx version **rebuilds its `conf/` directory** and
  deletes any hand-placed include files, while vhosts keep referencing them —
  `nginx: [emerg] open() ".../agent_deny.conf" failed (2: No such file or
  directory)`. Comment out those include lines; do not restore the files.
- A legacy `log_format` may reference variables that no longer resolve (for
  example `$secure_link` on a build without that module). Redefine the format
  with built-ins only, rather than uncommenting the old one.

## Verify it's working

```bash
curl -sI https://your-site/__waf/status | grep -i x-human-verified   # 0 = unverified
curl -s  https://your-site/ | grep __waf/bootstrap.js                # injection active
tail -f <access_log>   # waf log_format fields: human= block= limit=
```

In enforce mode, a scraper UA should get connection-closed (curl: "Empty reply"):

```bash
curl -sA "python-requests/2.31" -o /dev/null -w '%{http_code}\n' https://your-site/  # 000
```

Verified cookies are checked by server rewrite-phase Lua using HMAC-SHA256 and
are bound to the client IP plus the full User-Agent. Updating from the former
MD5 cookie format invalidates existing cookies; browsers silently complete PoW
again and receive the new format. This is expected and needs no user action.

## Troubleshooting

### `nginx: [emerg] unknown "waf_mode" variable`

Two unrelated causes produce this identical message.

**The includes are half-wired.** `$waf_mode` is set in `ywaf.conf`, which
`site.conf` includes; `engine.conf` reads it. If `engine.conf` is in `http {}`
but no `server {}` includes `site.conf`, nothing defines the variable. **The two
includes are only valid as a pair.** Re-run `ywaf enable <domain>` to restore both.
This happens after a panel Nginx version switch rewrites vhosts.

**Or `nginx -t` ran without `sudo`.** An unprivileged user cannot read the panel's
vhost directory, so `include .../vhost/nginx/*.conf` silently expands to nothing,
`site.conf` never loads, and the variable is undefined — **while the on-disk
configuration is perfectly valid**. The giveaway is these lines above the error:

```text
nginx: [alert] could not open error log file ... (13: Permission denied)
[warn] the "user" directive makes sense only if the master process runs with
       super-user privileges, ignored
```

Always test with `sudo`.

### Edits to the main conf have no effect

The Nginx binary may read a different `nginx.conf` than the panel writes — a
version switch can leave a build whose compile prefix has an extra path segment
(for example `.../nginx/nginx/conf/nginx.conf`). Both files can have identical
size and timestamp, which makes this easy to miss. The binary is the only
authority:

```bash
sudo <nginx-binary> -V 2>&1 | tr ' ' '\n' | grep -- '--conf-path='
```

Edit the file it reports. Until the build is reinstalled with a correct prefix,
keep the panel-visible copy and the real one in sync.

### `sudo: ywaf: command not found`

`sudo` resets `PATH` and drops `/usr/local/bin`. Use the full path. If the host
has more than one Nginx binary, also pin the right one — auto-detection may pick
a non-Lua build and report "this Nginx lacks the Lua module":

```bash
sudo env NGINX_BIN=/path/to/openresty/sbin/nginx /usr/local/bin/ywaf <command>
```

To test and reload, call the Nginx binary directly; it needs no CLI lookup:

```bash
sudo /path/to/openresty/sbin/nginx -t && sudo /path/to/openresty/sbin/nginx -s reload
```

### The interstitial is enabled but traffic still reaches the app

Host matching is **exact**. `challenge-hosts.conf` is a `map $host` with
`hostnames`, so an entry for the apex does **not** cover `www`:

| Entry | Matches |
|---|---|
| `example.com 1;` | the apex only — **not** `www.example.com` |
| `www.example.com 1;` | that exact host only |
| `.example.com 1;` | the apex **and** every subdomain |

Check which host the traffic actually uses (the `host:` field in an app or error
log entry), then list that host:

```bash
ywaf challenge list
ywaf challenge off example.com
ywaf challenge on  www.example.com
ywaf reload
```

Hosts that are not listed get no interstitial, which is how you exempt an API or
image subdomain that shares one `server {}` block.

### `502 Bad Gateway` under crawler load

A `502` here usually does **not** mean the PHP/app process manager is down. Check
whether its worker pool is simply saturated:

```bash
ps aux | grep 'pool www' | grep -v grep | wc -l    # at/near pm.max_children?
```

Workers stuck in `R`/`D` state with upstream errors like
`connect() to unix:/…sock failed (11: Resource temporarily unavailable)` mean the
pool is full and Nginx cannot hand off new requests. High load average with idle
CPU points at database wait, not CPU exhaustion — typical of crawlers hitting
expensive filtered search or catalogue queries.

Put the WAF in front **before** restarting the pool, so the restarted workers are
not immediately saturated again:

```bash
# enforce + interstitial for the affected host, then reload Nginx, then:
sudo /etc/init.d/php-fpm-<version> restart
```

### Rate-limit hits do not appear in the error log

Limiter events are logged at `notice`. A server-wide `error_log … crit;` discards
them, so grepping for `limiting requests` legitimately returns nothing even while
limiting is active. Use the access log instead — it records the status regardless
of error-log level:

```bash
sudo grep '" 444 ' <access_log> | tail -30                              # what got dropped
sudo grep '" 444 ' <access_log> | grep -viE 'spider|bot|crawl' | tail   # possible false positives
```

Confirm suspected false positives by checking whether the real client's address
appears at all before concluding that the WAF blocked a genuine visitor.

### The panel serves a "site stopped" page

If `nginx -t` fails while a panel start/stop is in flight, the operation can be
left half-applied: the vhost `root` still points at the panel's stop directory
and every request is rewritten to its placeholder page, even though Nginx is
running. Fix the failing configuration first, then start the site from the panel
so it restores the real `root` and app handler. If the vhost was heavily edited by
hand, the panel may no longer recognize it — restore `root`, the front-controller
`location`, and the PHP include manually, and stop using the panel's start/stop
button for that site afterwards.

## Safe update and rollback

`ywaf install` preserves the current `ywaf.conf`, including an existing `on`
mode. Put the live site into `monitor` and reload **before** replacing runtime
files. Do not rotate `secret.conf` during a routine update. Save this guarded
script as `/root/ywaf-update.sh`, mode `700`:

```bash
#!/usr/bin/env bash
set -euo pipefail

readonly CLI=/usr/local/bin/yowaye-waf
die() { printf 'ywaf update: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"
: "${YWAF_REF:?set YWAF_REF to refs/tags/<reviewed-tag> or a full 40-hex commit}"
: "${YWAF_SHA256:?set YWAF_SHA256 to the reviewed archive SHA-256}"
if [[ ! $YWAF_REF =~ ^[0-9a-f]{40}$ && ! $YWAF_REF =~ ^refs/tags/[^/]+$ ]]; then
    die "YWAF_REF must be refs/tags/<reviewed-tag> or a full 40-hex commit"
fi
[[ $YWAF_SHA256 =~ ^[0-9a-fA-F]{64}$ ]] || die "YWAF_SHA256 must be 64 hex characters"
[[ -x $CLI ]] || die "$CLI is not executable"
[[ -d /usr/local/ywaf && -d /etc/nginx/ywaf ]] || die "active source/runtime missing"

sed -i -E 's/^[[:space:]]*set[[:space:]]+\$waf_mode[[:space:]]+"(monitor|on|off)";/set $waf_mode "monitor";/' /etc/nginx/ywaf/ywaf.conf
grep -Fqx 'set $waf_mode "monitor";' /etc/nginx/ywaf/ywaf.conf
"$CLI" test
"$CLI" reload

ts="$(date +%Y%m%d-%H%M%S)"
backup="/var/backups/ywaf-$ts"
stage="$(mktemp -d /tmp/ywaf-update.XXXXXX)"
archive="$stage/source.tar.gz"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$backup"
cp -a /usr/local/ywaf "$backup/source"
cp -a /etc/nginx/ywaf "$backup/runtime"
printf 'BACKUP_DIR=%s\n' "$backup"

curl -fsSL "https://github.com/yowaye/waf/archive/${YWAF_REF}.tar.gz" -o "$archive"
printf '%s  %s\n' "$YWAF_SHA256" "$archive" | sha256sum -c -
tar -xzf "$archive" -C "$stage"
shopt -s nullglob
roots=("$stage"/waf-*)
(( ${#roots[@]} == 1 )) || die "archive must contain exactly one waf-* directory"
src="${roots[0]}"
[[ -x $src/bin/ywaf ]] || die "staged bin/ywaf is not executable"

YWAF_DIR=/etc/nginx/ywaf "$src/bin/ywaf" install
YWAF_DIR=/etc/nginx/ywaf "$src/bin/ywaf" test
YWAF_DIR=/etc/nginx/ywaf "$src/bin/ywaf" reload

next="/usr/local/ywaf.next-$ts"
previous="/usr/local/ywaf.previous-$ts"
[[ ! -e $next && ! -e $previous ]] || die "staged/previous source path already exists"
cp -R "$src" "$next"
chown -R root:root "$next"
[[ -x $next/bin/ywaf ]] || die "prepared source CLI is not executable"

if ! mv /usr/local/ywaf "$previous"; then
    die "could not move current source; it remains active"
fi
if ! mv "$next" /usr/local/ywaf; then
    printf 'ywaf update: activating prepared source failed; restoring previous source\n' >&2
    if ! mv "$previous" /usr/local/ywaf; then
        printf 'ywaf update: CRITICAL: automatic source restore failed\n' >&2
    fi
    exit 1
fi
printf 'ywaf update complete; previous source: %s; runtime backup: %s\n' "$previous" "$backup"
```

Run it only with an explicit reviewed tag/full commit and the independently
verified archive digest (example placeholders shown):

```bash
sudo chmod 700 /root/ywaf-update.sh
sudo env YWAF_REF='refs/tags/vX.Y.Z' \
  YWAF_SHA256='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' \
  /root/ywaf-update.sh
```

The source switch is deliberately two guarded moves, not an atomic transaction.
After the initial monitor reload, any failure before the staged `reload` leaves
the old monitor-mode workers serving traffic; restore the on-disk runtime before
retrying. A failure after the staged reload does not roll workers back. Verify
`/__waf/status`, bootstrap injection, and access-log `human=`, `block=`, and
`limit=` fields before returning to `on` with another test and graceful reload.

For a manual restore, use the `BACKUP_DIR` printed by the script and its timestamp:

```bash
sudo bash
set -euo pipefail
ts='YYYYMMDD-HHMMSS' # the timestamp printed in BACKUP_DIR
backup="/var/backups/ywaf-$ts"
[[ -d $backup/source && -d $backup/runtime ]]
mv /etc/nginx/ywaf "/etc/nginx/ywaf.failed-$ts"
cp -a "$backup/runtime" /etc/nginx/ywaf
if [[ -e /usr/local/ywaf ]]; then
    mv /usr/local/ywaf "/usr/local/ywaf.failed-$ts"
fi
cp -a "$backup/source" /usr/local/ywaf
/usr/local/bin/yowaye-waf test
/usr/local/bin/yowaye-waf reload
exit
```

`ywaf rollback` only undoes include-line edits made by `ywaf enable`; it does
not restore a source/runtime update.

## Uninstall

```bash
ywaf rollback                 # repeat until all include insertions are restored
rm -rf /etc/nginx/ywaf /usr/local/ywaf /usr/local/bin/ywaf
nginx -t && nginx -s reload
```
