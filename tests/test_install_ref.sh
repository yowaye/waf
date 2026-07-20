#!/usr/bin/env bash
# Unit tests for install.sh source-archive URL handling: branches, tags, full
# commit SHAs, mirror prefixes, and invalid inputs. Loads only the pure helpers
# via YWAF_INSTALL_LIB_ONLY so nothing installs or hits the network.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
installer="$here/../install.sh"
[ -f "$installer" ] || { echo "cannot find install.sh at $installer" >&2; exit 1; }

# shellcheck disable=SC1090
YWAF_INSTALL_LIB_ONLY=1 . "$installer"

fail=0
pass=0
check() {  # <description> <expected> <actual>
    if [ "$2" = "$3" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL: %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3" >&2
    fi
}
check_rc() {  # <description> <expected-rc> <actual-rc>
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL: %s (rc expected %s got %s)\n' "$1" "$2" "$3" >&2
    fi
}

REPO="https://github.com/yowaye/waf"
SHA="0123456789abcdef0123456789abcdef01234567"   # 40 hex, sample only

# --- branch (default main) ---
check "branch main -> heads url" \
    "$REPO/archive/refs/heads/main.tar.gz" \
    "$(ywaf_archive_url main heads '')"

# --- tag ---
check "tag v1.2.3 -> tags url" \
    "$REPO/archive/refs/tags/v1.2.3.tar.gz" \
    "$(ywaf_archive_url v1.2.3 tags '')"

# --- full commit SHA uses the bare /archive/<sha>.tar.gz form ---
check "commit SHA -> bare archive url" \
    "$REPO/archive/$SHA.tar.gz" \
    "$(ywaf_archive_url "$SHA" commit '')"

# --- mirror prefix applies to commit archive URLs too ---
check "commit + mirror -> prefixed url" \
    "https://mirror.ghproxy.com/$REPO/archive/$SHA.tar.gz" \
    "$(ywaf_archive_url "$SHA" commit 'https://mirror.ghproxy.com/')"

# --- mirror prefix applies to branch URLs ---
check "branch + mirror -> prefixed url" \
    "https://mirror.ghproxy.com/$REPO/archive/refs/heads/main.tar.gz" \
    "$(ywaf_archive_url main heads 'https://mirror.ghproxy.com/')"

# --- ref classification ---
ywaf_ref_is_commit "$SHA"       && check_rc "40-hex is a commit"        0 0 || check_rc "40-hex is a commit" 0 1
ywaf_ref_is_commit main         && check_rc "main is NOT a commit"      1 0 || check_rc "main is NOT a commit" 1 1
ywaf_ref_is_commit v1.2.3       && check_rc "tag is NOT a commit"       1 0 || check_rc "tag is NOT a commit" 1 1
ywaf_ref_is_commit "0123abc"    && check_rc "short SHA is NOT a commit" 1 0 || check_rc "short SHA is NOT a commit" 1 1
# uppercase is not a valid GitHub archive commit ref (git SHAs are lowercase)
ywaf_ref_is_commit "0123456789ABCDEF0123456789ABCDEF01234567" \
    && check_rc "uppercase 40 is NOT a commit" 1 0 || check_rc "uppercase 40 is NOT a commit" 1 1

# --- invalid kind returns non-zero and prints nothing usable ---
if ywaf_archive_url "$SHA" bogus '' >/dev/null 2>&1; then
    check_rc "invalid kind rejected" 2 0
else
    check_rc "invalid kind rejected" 2 2
fi

echo "install-ref tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
