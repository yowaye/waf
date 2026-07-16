#!/usr/bin/env bash
# YoWaye WAF — one-command installer.
#
#   curl -fsSL https://raw.githubusercontent.com/yowaye/waf/main/install.sh | sudo bash
#
# (Pipe form on purpose: `sudo bash <(curl …)` breaks because sudo closes the
#  process-substitution fd. `bash <(curl …)` is fine if you are already root.)
#
# Design guarantee: steps 1–4 never touch your Nginx configuration — no reload,
# no restart, no vhost edits. Only when you pick sites in step 5 (interactive,
# skippable) are the two include lines inserted, and every edit is backed up,
# proven with `nginx -t`, and auto-restored if the test fails. Reload is
# graceful (`nginx -s reload`) — existing connections are never dropped.
#
#   1. detect the environment: 宝塔/aaPanel, 1Panel, or plain Linux; find the
#      nginx/OpenResty binary and verify the Lua module
#   2. download the source to $YWAF_HOME
#   3. link the CLI into PATH — as `ywaf`, or `yowaye-waf` if an unrelated
#      `ywaf` command already exists; we never shadow another tool
#   4. assemble /etc/nginx/ywaf + generate the shared secret (ywaf init)
#   5. interactive: pick detected sites (宝塔 vhosts etc.) to protect, or enter
#      a domain/conf path — Enter skips and changes nothing
#
# Env overrides:
#   YWAF_HOME      source checkout dir            (default /usr/local/ywaf)
#   YWAF_DIR       runtime config dir             (default /etc/nginx/ywaf)
#   YWAF_REF       git branch or tag to install   (default main)
#   YWAF_MIRROR    prefix for GitHub URLs, e.g. https://mirror.ghproxy.com/
#   YWAF_NO_ENABLE=1  skip step 5
set -euo pipefail

YWAF_HOME="${YWAF_HOME:-/usr/local/ywaf}"
YWAF_DIR="${YWAF_DIR:-/etc/nginx/ywaf}"
YWAF_REF="${YWAF_REF:-main}"
REPO_URL="${YWAF_MIRROR:-}https://github.com/yowaye/waf"

log() { printf '\033[1;32m[ywaf-install]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[ywaf-install] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "please run as root (sudo)."

# ---- 1/2. fetch the source (or reuse a local checkout) ----------------------
local_root=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "$(dirname "${BASH_SOURCE[0]}")/bin/ywaf" ]; then
    local_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [ -n "$local_root" ]; then
    YWAF_HOME="$local_root"
    log "using local checkout: $YWAF_HOME"
else
    # Refuse to replace a directory we didn't create.
    if [ -e "$YWAF_HOME" ] && [ ! -f "$YWAF_HOME/bin/ywaf" ]; then
        die "$YWAF_HOME exists but is not a YoWaye WAF checkout — set YWAF_HOME elsewhere."
    fi
    fetch() {
        if command -v curl >/dev/null 2>&1; then curl -fsSL "$1"
        elif command -v wget >/dev/null 2>&1; then wget -qO- "$1"
        else die "need curl or wget"; fi
    }
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    download() {   # <heads|tags> — $YWAF_REF may be a branch or a tag
        rm -rf "$tmp/src"; mkdir -p "$tmp/src"
        fetch "$REPO_URL/archive/refs/$1/$YWAF_REF.tar.gz" | tar xz -C "$tmp/src"
    }
    log "downloading $REPO_URL ($YWAF_REF) ..."
    download heads || download tags \
        || die "download failed. In mainland China try: YWAF_MIRROR=https://mirror.ghproxy.com/ bash install.sh"
    src="$(find "$tmp/src" -maxdepth 1 -mindepth 1 -type d | head -1)"
    [ -f "$src/bin/ywaf" ] || die "downloaded archive looks wrong (no bin/ywaf)"
    rm -rf "$YWAF_HOME"
    mkdir -p "$(dirname "$YWAF_HOME")"
    mv "$src" "$YWAF_HOME"
    log "source installed to $YWAF_HOME"
fi

# ---- 3. link the CLI, never shadowing an unrelated `ywaf` command -----------
ln -sf "$YWAF_HOME/bin/ywaf" /usr/local/bin/yowaye-waf     # canonical, always
BIN="/usr/local/bin/yowaye-waf"
existing="$(command -v ywaf 2>/dev/null || true)"
if [ -z "$existing" ] \
   || [ "$(readlink -f "$existing" 2>/dev/null || echo "$existing")" = "$YWAF_HOME/bin/ywaf" ]; then
    ln -sf "$YWAF_HOME/bin/ywaf" /usr/local/bin/ywaf
    BIN="/usr/local/bin/ywaf"
else
    log "an unrelated 'ywaf' command exists at $existing — leaving it untouched."
    log "this CLI is installed as: yowaye-waf"
fi
CMD="${BIN##*/}"
log "CLI linked: $BIN"

# ---- detect environment & capability ----------------------------------------
export YWAF_DIR
"$BIN" detect || true

panel="none"
[ -d /www/server/panel ] && panel="baota"
[ -d /opt/1panel ]       && panel="1panel"

if [ "$panel" = "1panel" ]; then
    log "1Panel runs OpenResty inside Docker — files must live in the container-mounted"
    log "config dir. See docs/deploy.md (1Panel section); the steps below don't apply."
    exit 0
fi

# ---- 4. install runtime files + secret (requires Lua/OpenResty) --------------
# Touches only $YWAF_DIR and $YWAF_HOME — your Nginx configs are NOT modified.
if ! "$BIN" init; then
    if [ "$panel" = "baota" ]; then
        log "宝塔/aaPanel: 软件商店 → Nginx → 设置 → 切换版本 → openresty, 然后重新运行本脚本。"
    else
        log "Install OpenResty (https://openresty.org/en/linux-packages.html), then rerun."
    fi
    exit 1
fi

# ---- 5. pick sites to protect (interactive; Enter = skip, change nothing) ---
if [ "${YWAF_NO_ENABLE:-0}" != "1" ] && { exec 3< /dev/tty; } 2>/dev/null; then
    "$BIN" enable <&3 || true
    exec 3<&-
fi

echo
log "done. Protect (more) sites any time:"
log "  $CMD sites                    # list detected sites"
case "$panel" in
    baota) log "  $CMD enable <你的域名> && $CMD reload" ;;
    *)     log "  $CMD enable <your-domain> && $CMD reload" ;;
esac
log "monitor (log-only) mode by default — zero enforcement. When the logs look clean:"
log "  edit $YWAF_DIR/ywaf.conf -> set \$waf_mode \"on\";  then $CMD reload"
log "undo anytime: $CMD rollback"
