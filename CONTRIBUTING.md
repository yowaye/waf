# Contributing

Thanks for taking the time. This project protects live sites, so the bar for
anything that touches the request path is deliberately high.

## Before your first pull request: sign the CLA

Every contribution requires a signed [Contributor License Agreement](CLA.md).
You keep the copyright to your work; the agreement grants the project the right
to distribute it, including under a commercial licence alongside the AGPL. See
[Licensing](README.md#license) for why the project is dual-licensed.

To sign, add this line to your first pull request description:

```text
I have read the CLA and I hereby sign it: <Full Name> <email> (GitHub: @handle)
```

One signature covers everything you contribute afterwards.

## What makes a change easy to accept

**Installing must never affect a running site.** `monitor` is the default and
must stay fully zero-enforcement. A change that can block, throttle, or redirect
traffic in `monitor` will be rejected.

**Fail safe.** Every configuration edit is backed up, proven with `nginx -t`, and
restored automatically when the test fails. Keep it that way.

**No new dependencies.** The runtime is stock OpenResty only — the bundled
`resty.*` libraries and LuaJIT `bit`. No luarocks, no opm, no extra Nginx
module, no recompile. The CLI is portable shell. If you need a library, say why
in the issue first.

**Explain the failure you are preventing.** A pull request that describes the
concrete broken state is far easier to review than one that describes the code.

## Running the tests

```bash
# Shell syntax (pure bash, no build step)
bash -n bin/ywaf install.sh

# Unit tests — no Docker, no network
bash tests/test_install_ref.sh
python3 -m unittest -v tests.test_secure_link_removal
resty tests/lua/crypto_cookie_test.lua        # needs OpenResty's `resty`

# End-to-end against real OpenResty in enforce mode (needs Docker)
cd tests/harness && docker compose up --build
python3 ../integration_test.py http://localhost:8080
```

CLI changes should also be exercised against a stub `nginx`: a script that fakes
`nginx -V` (printing `openresty/...`, `--conf-path=...`,
`--add-module=ngx_http_lua_module`) and `-t`/`-s`. Drive `bin/ywaf` with
`NGINX_BIN`, `YWAF_DIR`, `YWAF_VHOST_DIR`, and `YWAF_ASSUME_TTY=1` to reach the
interactive picker. Cover the failure paths, not only the happy one.

## Reporting a vulnerability

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## In examples and tests

Use reserved documentation values only — `example.com`, `203.0.113.0/24`,
`2001:db8::/32`. Never a real customer hostname, address, or server path.
