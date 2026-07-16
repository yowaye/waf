# OpenResty test image for YoWaye WAF end-to-end validation.
FROM openresty/openresty:alpine-fat

# openssl: secret generation; bash: the bin/ywaf CLI; curl: fault-path probes.
# resty.sha256 / resty.string
# / resty.random are already bundled with OpenResty — no luarocks required.
RUN apk add --no-cache openssl bash curl

# The repo is mounted read-only at /opt/ywaf-src. At startup we install via the
# real `ywaf` CLI (exercising it in CI), generate a secret, copy the harness test
# assets, run `nginx -t`, then start in the foreground.
ENV YWAF_DIR=/etc/nginx/ywaf
# YWAF_TEST_MODE selects the mode the harness runs in (default: on/enforce, so the
# 444 blocking path is exercised; the product default stays 'monitor').
ENV YWAF_TEST_MODE=on
CMD ["bash", "-c", "\
  /opt/ywaf-src/bin/ywaf install && \
  /opt/ywaf-src/bin/ywaf gen-secret && \
  sed -i \"s/set \\$waf_mode \\\"monitor\\\";/set \\$waf_mode \\\"$YWAF_TEST_MODE\\\";/\" /etc/nginx/ywaf/ywaf.conf && \
  cp -r /opt/ywaf-src/tests /etc/nginx/ywaf/tests && \
  openresty -c /etc/nginx/ywaf/tests/harness/nginx.conf -t && \
  exec openresty -c /etc/nginx/ywaf/tests/harness/nginx.conf -g 'daemon off;' \
"]
