#!/usr/bin/env bash
set -euo pipefail

readonly CONFIG=/opt/ywaf-src/tests/harness/fault-nginx.conf
readonly ERROR_LOG=/tmp/ywaf-fault-error.log
readonly PID_FILE=/tmp/ywaf-fault.pid
readonly HEADERS=/tmp/ywaf-fault-headers
current_pid=""

wait_for_exit() {
    local pid=$1
    for _ in {1..50}; do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

stop_server() {
    local pid=$current_pid
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill -QUIT "$pid"
        if ! wait_for_exit "$pid"; then
            kill -TERM "$pid"
            if ! wait_for_exit "$pid"; then
                kill -KILL "$pid"
            fi
        fi
    fi
    if [[ -n "$pid" ]]; then
        wait "$pid" 2>/dev/null || true
    fi
    current_pid=""
    rm -f "$PID_FILE"
}

cleanup() {
    stop_server
    rm -f "$ERROR_LOG" "$HEADERS" "$PID_FILE"
}
trap cleanup EXIT INT TERM

resty -e 'require "resty.sha256"; require "resty.string"; require "resty.random"; require "bit"' >/dev/null
echo "PASS: OpenResty Lua dependencies available"

run_mode() {
    local mode=$1
    local status
    local count

    : > "$ERROR_LOG"
    rm -f "$PID_FILE"
    YWAF_FAULT_MODE="$mode" openresty -c "$CONFIG" -g 'daemon off;' &
    current_pid=$!

    for _ in {1..50}; do
        if [[ -s "$PID_FILE" ]]; then
            break
        fi
        sleep 0.1
    done
    if [[ ! -s "$PID_FILE" ]]; then
        echo "FAIL: $mode fault server did not start" >&2
        return 1
    fi
    for _ in 1 2 3; do
        status=$(curl -sS -D "$HEADERS" -o /dev/null -w '%{http_code}' \
            -H 'User-Agent: FaultHarness/1.0' \
            -H 'Cookie: hv_id=00000000000000000000000000000000; hv_exp=2000000000; hv_sig=0000000000000000000000000000000000000000000000000000000000000000' \
            http://127.0.0.1:18081/)
        if [[ "$status" != "200" ]]; then
            echo "FAIL: $mode fault returned HTTP $status" >&2
            return 1
        fi
        if ! grep -Eqi '^X-WAF-State: 0\r?$' "$HEADERS"; then
            echo "FAIL: $mode fault did not fail closed with X-WAF-State: 0" >&2
            return 1
        fi
    done

    if grep -Fq 'secret-sensitive-marker' "$ERROR_LOG" \
            || grep -Fq 'cookie-sensitive-marker' "$ERROR_LOG" \
            || grep -Fq 'module-sensitive-marker' "$ERROR_LOG"; then
        echo "FAIL: $mode fault leaked an injected sensitive marker" >&2
        return 1
    fi
    count=$(grep -Fc 'ywaf: cookie verification unavailable' "$ERROR_LOG" || true)
    if [[ "$count" != "1" ]]; then
        echo "FAIL: $mode fault logged sanitized failure $count times (expected 1)" >&2
        return 1
    fi

    stop_server
    echo "PASS: $mode fault continued with state 0 and one sanitized log"
}

run_mode secret
run_mode cookie
run_mode module

echo "PASS: verifier fault paths fail closed without leaking details"
