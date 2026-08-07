# Configurable Allow Policies Design

## Objective

Add upgrade-safe, operator-managed exceptions for legitimate machine traffic
without forcing operators to disable YoWaye WAF for an entire installation.
Exceptions can match an exact/wildcard host or a trusted source IP/CIDR and have
one of two explicit modes:

- `rate`: skip site-wide request and connection limits while retaining bad-UA,
  scanner-path, method, and interstitial enforcement.
- `full`: skip all active enforcement on ordinary site traffic while retaining
  passive classification and logging.

The safe default is `rate`. `full` must always be selected explicitly.

## Non-goals

- This is not an application authentication system.
- It does not trust arbitrary forwarded IP headers.
- It does not add path, header, cookie, ASN, country, or time-based expressions.
- It does not disable the safety limits on YoWaye WAF's own `/__waf/*`
  verification endpoints.
- It does not remove passive request classification, cookie-state evaluation,
  access logging, or the bootstrap asset from the Nginx request pipeline.

## Operator interface

The CLI gains one command family:

```text
ywaf allow add host <host> [--mode rate|full]
ywaf allow add ip <ip-or-cidr> [--mode rate|full]
ywaf allow remove host <host>
ywaf allow remove ip <ip-or-cidr>
ywaf allow list [host|ip]
```

Examples in product files use only reserved documentation values:

```bash
ywaf allow add host api.example.com
ywaf allow add host internal.example.com --mode full
ywaf allow add ip 203.0.113.10/32 --mode full
ywaf allow list
ywaf allow remove host api.example.com
```

`add` is idempotent. Adding an existing value with the same mode makes no
change; adding it with a different mode updates that entry. `remove` reports an
already-absent entry without failing. A successful mutation tells the operator
to reload; it does not reload automatically.

Every mutation:

1. validates and normalizes its input;
2. writes a temporary candidate file;
3. keeps a timestamped backup;
4. atomically replaces the live file;
5. runs the detected Nginx binary with `-t`;
6. restores the backup if the test fails.

The CLI never prints or stores unrelated configuration values.

Allow-file backups are separate from the existing `ywaf enable` backup ledger:
that ledger tracks vhost/main-config edits, whereas these backups track
operator policy files. A successful allow mutation keeps its timestamped
same-directory backup for manual recovery. A failed mutation automatically
restores that backup and reports both paths. This feature does not add another
general rollback command.

## Persistent configuration

Two operator-owned files live under `YWAF_DIR`:

```text
allow-hosts.conf
allow-sources.conf
```

The repository ships commented examples:

```text
nginx/allow-hosts.conf.example
nginx/allow-sources.conf.example
```

`ywaf install` copies each example on first install and never overwrites the
live file. Runtime templates and examples may be refreshed during an update,
but operator entries survive.

The generated line format is deliberately simple:

```nginx
# allow-hosts.conf
api.example.com 1;
internal.example.com 2;

# allow-sources.conf
203.0.113.10/32 2;
2001:db8::/32 1;
```

Numeric values are an internal stable representation:

- `0`: no exception
- `1`: `rate`
- `2`: `full`

The CLI and documentation present only the names `rate` and `full`.

## Input validation

### Hosts

Host input is lowercased. Accepted values are:

- an ASCII/Punycode hostname such as `api.example.com`;
- a leading-dot hostname such as `.example.com`, meaning that base hostname and
  all subdomains under Nginx `hostnames` map semantics.

The CLI rejects schemes, ports, paths, query strings, fragments, whitespace,
shell metacharacters, `*`, empty labels, labels longer than 63 bytes, names
longer than 253 bytes, and labels with a leading or trailing hyphen. Unicode
input is rejected with guidance to use its Punycode form.

### Sources

Source input may be an IPv4 address, IPv6 address, or CIDR. Before staging it,
the CLI permits only hexadecimal digits, decimal digits, dots, colons, and one
optional slash with a decimal prefix length. Obvious malformed/injection input
is rejected before file I/O. Nginx `geo` parsing during the mandatory `nginx -t`
is the final authority for address and prefix validity.

The CLI uses a deterministic textual identity:

- IPv4 octets must be decimal without leading zeroes. A bare IPv4 address is
  stored as `/32`.
- IPv6 input is lowercased. A bare IPv6 address is stored as `/128`; otherwise
  its compressed/expanded spelling is retained.
- CIDR prefix text is normalized to decimal without leading zeroes.
- `remove` applies the same normalization as `add`.

Nginx normalizes networks while parsing `geo` and emits a warning for duplicate
equivalent networks or CIDRs with non-zero host bits. Candidate validation
captures the full `nginx -t` output and treats `duplicate network` or
`low address bits` messages originating from `allow-sources.conf` as hard
failures, even when Nginx itself exits successfully. The prior file is restored.
This prevents alternate IPv6 spellings and non-network CIDRs from creating
ambiguous equal-prefix rules without adding an external normalization
dependency. Listing prints the exact stored identity. Prefix `/0` is rejected:
such a global exception must be expressed by changing the WAF mode, not hidden
in an allow file.

Source matching uses `$remote_addr`, not an untrusted raw forwarding header. A
deployment behind a CDN or reverse proxy must configure Nginx `real_ip` with
trusted proxy ranges before source exceptions can match the original client.
The trusted proxy must overwrite or safely sanitize the configured
`real_ip_header`; merely declaring trusted ranges is not sufficient if an
upstream preserves attacker-supplied header values. Origin access should be
restricted to those trusted proxies. If this is not configured, host
exceptions remain available but source exceptions must not fall back to
spoofable headers.

This requirement conflicts with an existing product setting and therefore needs
an active guard, not only prose. `$waf_behind_cdn "1"` deliberately does **not**
require Nginx `real_ip`: `waf.clientip` reads the forwarded header directly,
which is safe for its own purpose because it only selects which address a
proof-of-work and cookie bind to. Source exceptions have no such property. In a
CDN deployment configured the documented way — `$waf_behind_cdn "1"` and no
`real_ip` — `$remote_addr` is the CDN edge node, so:

- an operator adding their own office address gets a rule that silently never
  matches; and
- an operator adding the address they observe as the peer whitelists an entire
  shared edge node, granting the exception to every visitor arriving through it.

Both outcomes are silent. `ywaf allow add ip` must therefore detect
`$waf_behind_cdn "1"` together with no `set_real_ip_from` in the effective
configuration and refuse the mutation, naming `real_ip` as the prerequisite. An
explicit override may exist for operators who terminate the proxy elsewhere, but
the safe path must be the default one. Host exceptions are unaffected and remain
the recommended mechanism behind a CDN.

## Nginx architecture

### Match classification

`engine.conf` adds:

```nginx
map $host $waf_allow_host_level {
    hostnames;
    default 0;
    include /etc/nginx/ywaf/allow-hosts.conf;
}

geo $remote_addr $waf_allow_source_level {
    default 0;
    include /etc/nginx/ywaf/allow-sources.conf;
}
```

A combined map applies the strongest matching policy. `full` wins over `rate`;
`rate` wins over no exception. Derived booleans expose the policy to later
phases:

```text
$waf_allow_level
$waf_rate_bypass
$waf_full_bypass
```

The names describe enforcement exceptions, not authorization.

Precedence is explicit:

- Within host rules, Nginx specificity wins: an exact host overrides a leading-
  dot wildcard, and the most-specific wildcard wins.
- Within source rules, Nginx `geo` specificity wins: the longest matching CIDR
  overrides a broader CIDR.
- Between the resulting host and source policies, the stronger numeric level
  wins (`full` over `rate` over none).

This permits an operator to narrow a broad rule deliberately while preventing
a weaker host policy from downgrading a stronger trusted-source match (or vice
versa).

### Rate policy

`rate` and `full` both make every ordinary site-wide limit key empty:

- `waf_global`
- `waf_verified`
- `waf_unverified`
- `waf_global_conn`

The verification endpoint zones remain unchanged and armed:

- `waf_verify_global`
- `waf_verify_ip`

This keeps public proof endpoints protected even when a host exception exists.

The unverified shared-UA key is corrected to include the host as documented,
so the same common SDK User-Agent on two unrelated protected hosts no longer
shares one bucket.

### Full policy

`full` additionally prevents the categorical `444` enforcement gate from
firing and makes `waf.handlers.gate()` return before serving an interstitial.
Classification variables still populate, allowing logs to show what would
otherwise have matched.

`rate` does not bypass categorical enforcement or the interstitial. This makes
it safe for ordinary machine API hosts while retaining scanner and bad-client
protection.

Categorical enforcement is split into ordinary-site and WAF-endpoint guards.
`full` may bypass bad-UA and scanner-path enforcement for ordinary site
traffic, but it never bypasses `$waf_bad_method` on `/__waf/*`. The current mode
contract remains intact: wrong verification methods are categorically rejected
only in `on`, while verification request/connection safety limits remain armed
in every mode and every allow policy. A `full` exception cannot turn the public
verification endpoints into unrestricted endpoints.

### Observability

The `waf` access-log format adds the numeric allow level:

```text
allow=$waf_allow_level
```

This lets an operator distinguish ordinary passes from explicit exceptions
without logging the contents of the allow files in every request.

## CLI implementation boundaries

The `bin/ywaf` command owns:

- parsing and validating CLI arguments;
- converting `rate`/`full` to `1`/`2`;
- listing entries in human-readable form;
- candidate-file construction;
- backup, atomic replacement, Nginx test, and restore.

`nginx/engine.conf` owns request matching and rate-key selection.
`nginx/site.conf` owns categorical enforcement.
`lua/waf/handlers.lua` owns the interstitial skip.
No Lua module reads configuration files directly.

Shared shell helpers should be small and independently testable. Mutation code
must not be mixed into site discovery or enable/rollback logic.

## Error handling

- Missing `allow-*.conf` files are created from shipped examples by install.
- Direct CLI use before installation fails with a clear instruction to run
  `ywaf install`.
- Invalid host, source, mode, or extra argument exits nonzero before mutation.
- A failed temporary write leaves the live file untouched.
- Candidate files are created in the same directory as the live file, inherit
  its owner, group, and permission mode, and replace it with a same-filesystem
  atomic rename.
- A failed atomic replacement reports the backup location.
- A failed `nginx -t` restores the exact prior file and reruns `nginx -t` to
  report whether the restored state is healthy.
- Listing an empty file reports that no exceptions are configured.
- `full` additions print a concise warning that active WAF enforcement is being
  skipped for matching traffic.

## Documentation and changelog

Update:

- `README.md`
- `README_CN.md`
- `docs/deploy.md`
- `CHANGELOG.md`
- CLI help text

Documentation must explain the difference between `rate` and `full`, the safe
default, CDN/`real_ip` requirements, persistence across upgrades, and audit-log
behavior. It must not include any real customer hostname, endpoint, address, or
business detail.

The changelog entry is generic:

> Added configurable host and trusted-source exceptions with `rate` and `full`
> modes. Rate exceptions skip site-wide request and connection limits while
> retaining scanner and bad-UA enforcement. Full exceptions skip active WAF
> enforcement for explicitly trusted site traffic while preserving
> observability. Exception files survive upgrades and are managed through the
> `ywaf allow` CLI.

## Test strategy

### Static and shell tests

- Host acceptance: exact hostname, leading-dot wildcard, lowercase
  normalization, maximum valid lengths.
- Host rejection: scheme, port, path, wildcard `*`, Unicode, empty/oversized
  label, leading/trailing hyphen, whitespace, newline, quote, semicolon,
  command substitution, and extra arguments.
- Source acceptance: IPv4, IPv4 CIDR, IPv6, IPv6 CIDR.
- Source rejection: malformed prefix, multiple slashes, hostname, whitespace,
  newline, quote, semicolon, command substitution, and extra arguments.
- Equivalent IPv6 spellings that normalize to a duplicate Nginx network are
  rejected and restored.
- IPv4/IPv6 CIDRs with non-zero host bits are rejected and restored even when
  Nginx reports only a warning.
- A source addition is refused when `$waf_behind_cdn` is `1` and no
  `set_real_ip_from` is present, and the error names `real_ip` as the
  prerequisite; host additions still succeed in that state.
- Mode default is `rate`; invalid modes fail.
- Idempotent add, mode update, absent remove, and filtered list.
- Candidate replacement is atomic and preserves comments/unrelated entries.
- `nginx -t` failure restores the prior file.
- `ywaf install` creates missing allow files and preserves populated ones.
- Installed runtime templates contain no private identifiers.

### OpenResty integration tests

- An unverified API client reaches the current strict burst limit without an
  exception.
- A `rate` host exception allows requests beyond the site-wide burst.
- A `rate` host exception still receives `444` for a known bad UA and scanner
  path.
- A `full` host exception passes the same categorical cases.
- A `rate` source exception bypasses site-wide rate/connection limits.
- A `full` source exception bypasses categorical enforcement.
- A challenge-enabled `rate` host still receives the interstitial.
- A challenge-enabled `full` host bypasses the interstitial.
- `/__waf/challenge` and `/__waf/verify` safety limits remain active.
- Wrong methods on every `/__waf/*` endpoint retain their mode-dependent
  categorical behavior under both full host and full source exceptions.
- Access logs expose `allow=0`, `allow=1`, or `allow=2`.
- The unverified key differs across hosts for the same User-Agent.
- Exact hosts override leading-dot wildcards; the most-specific source CIDR
  overrides a broader source CIDR.
- Host-rate/source-full resolves to full; host-full/source-rate resolves to
  full.
- Spoofed `X-Forwarded-For`, `X-Real-IP`, `EO-Client-IP`, and
  `EO-Connecting-IP` headers cannot activate a source exception on a direct
  origin request.
- A request through a proxy configured with trusted Nginx `real_ip` ranges can
  activate a source exception using the resulting `$remote_addr`.

### Mode matrix

| WAF mode | No exception | `rate` | `full` |
|---|---|---|---|
| `on` ordinary limits | armed | skipped | skipped |
| `on` bad-UA/scanner | enforced | enforced | skipped |
| `on` interstitial | per host | per host | skipped |
| `monitor` ordinary limits | disarmed | disarmed | disarmed |
| `monitor` bad-UA/scanner | log only | log only | log only |
| `monitor` interstitial | independently per host | independently per host | skipped |
| `off` ordinary enforcement | disarmed | disarmed | disarmed |
| `off` interstitial | independently per host | independently per host | skipped |
| Any mode `/__waf/*` safety limits | armed | armed | armed |

Leading-dot host rules must contain at least two labels after the dot, which
rejects obviously over-broad entries such as `.com`. This is a conservative
syntax guard, not a bundled public-suffix database; documentation warns
operators to scope wildcard exceptions narrowly.

Run the existing shell, Python, Lua, fault-path, configuration, and HTTP
integration suites to ensure no regression in monitor mode, signed cookies,
CDN identity, challenge behavior, or installer operation.

## Release and privacy checks

Before publication:

- search the complete tracked tree and outgoing history for private domains,
  addresses, server paths, and attribution metadata;
- confirm every example uses reserved documentation data;
- confirm author and committer are
  `YoWaye <291500227+yowaye@users.noreply.github.com>`;
- run the complete test suite before push.
