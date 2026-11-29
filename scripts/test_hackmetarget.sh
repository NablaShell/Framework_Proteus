#!/usr/bin/env bash
# Проверка live-сканера AES-ключей Framework Proteus на стенде
# tools/hackmetarget.c.
#
# Стенд собирает ключ в рантайме (SHA-256 от пароля и домена) и держит
# расписания AES-256 на стеках потоков. Скрипт:
#   1. собирает стенд и release-бинарь фреймворка;
#   2. временно включает kernel.yama.ptrace_scope=0 (иначе /proc/<pid>/mem
#      недоступен) и гарантированно возвращает исходное значение;
#   3. гоняет оба режима стенда — stream и hold;
#   4. сверяет найденный ключ с напечатанным и адрес находки с напечатанным
#      адресом расписания (enc или dec).
#
# Запуск (нужен sudo для чтения чужой памяти):
#   ./scripts/test_hackmetarget.sh
#
# Переменные окружения:
#   CC          компилятор C (по умолчанию cc)
#   HOLD_SECONDS  время жизни hold-режима (по умолчанию 30)
#   SKIP_BUILD  =1 чтобы не пересобирать стенд и фреймворк

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_BIN="$ROOT/target/hackmetarget/hackmetarget"
PROTEUS_BIN="$ROOT/target/release/framework-proteus"
CONFIG="$ROOT/configs/hackmetarget_scan.yaml"
SOURCE="$ROOT/tools/hackmetarget.c"
WORKDIR="${TMPDIR:-/tmp}/proteus-hackmetarget"
CC="${CC:-cc}"
HOLD_SECONDS="${HOLD_SECONDS:-30}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

need() {
    command -v "$1" >/dev/null 2>&1 || fail "не найден $1"
}

target_pid=""
orig_ptrace_scope=""

cleanup() {
    if [[ -n "$target_pid" ]] && kill -0 "$target_pid" 2>/dev/null; then
        kill "$target_pid" 2>/dev/null || true
        wait "$target_pid" 2>/dev/null || true
    fi
    if [[ -n "$orig_ptrace_scope" ]]; then
        sudo sysctl -w "kernel.yama.ptrace_scope=$orig_ptrace_scope" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

need "$CC"
need sudo
need cargo
need python3

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
    echo "== build =="
    mkdir -p "$(dirname "$TARGET_BIN")"
    "$CC" -O2 -g -std=gnu11 -Wall -Wextra -Wno-deprecated-declarations -pthread \
        -o "$TARGET_BIN" "$SOURCE" -lcrypto
    (cd "$ROOT" && cargo build --release --quiet)
fi

[[ -x "$TARGET_BIN" ]] || fail "нет $TARGET_BIN (соберите без SKIP_BUILD=1)"
[[ -x "$PROTEUS_BIN" ]] || fail "нет $PROTEUS_BIN (соберите без SKIP_BUILD=1)"
[[ -f "$CONFIG" ]] || fail "нет $CONFIG"

mkdir -p "$WORKDIR"

orig_ptrace_scope="$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 1)"
if [[ "$orig_ptrace_scope" != "0" ]]; then
    sudo sysctl -w kernel.yama.ptrace_scope=0 >/dev/null
fi

# hex -> decimal (адреса 0x7f... помещаются в signed 64-bit)
hex_to_dec() {
    printf '%d' "$1"
}

# Печатает "<key> <addr_dec>" из вывода сканера.
parse_scanner() {
    python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.search(r"\[PRINT\] HACKMETARGET key=([0-9a-f]+) addr=(\d+)", text)
if not m:
    sys.exit(1)
print(m.group(1), m.group(2))
PY
}

# Печатает "key enc_hex dec_hex" из лога стенда.
parse_target() {
    python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
keys = re.findall(r"\[hm\] pid=\d+ mode=\w+ key=([0-9a-f]+)", text)
enc = re.findall(r"\[hm\] enc_schedule=(0x[0-9a-f]+)", text)
dec = re.findall(r"\[hm\] dec_schedule=(0x[0-9a-f]+)", text)
if not keys:
    sys.exit("в логе стенда нет ключа")
print(keys[0], enc[0] if enc else "", dec[0] if dec else "")
PY
}

run_mode() {
    local mode="$1"
    local target_log="$WORKDIR/target_$mode.log"
    local scan_log="$WORKDIR/scan_$mode.log"

    echo
    echo "== mode: $mode =="
    rm -f "$target_log" "$scan_log"

    if [[ "$mode" == "hold" ]]; then
        "$TARGET_BIN" --mode hold --hold "$HOLD_SECONDS" >"$target_log" 2>&1 &
    else
        "$TARGET_BIN" --mode stream --work-mb 16 >"$target_log" 2>&1 &
    fi
    target_pid=$!

    # Ждём готовности стенда (расписания уже на стеке).
    local waited=0
    until grep -q '^\[hm\] ready$' "$target_log" 2>/dev/null; do
        kill -0 "$target_pid" 2>/dev/null || fail "стенд ($mode) завершился до ready"
        sleep 0.2
        waited=$((waited + 1))
        [[ "$waited" -lt 50 ]] || fail "стенд ($mode) не дошёл до ready"
    done

    sudo "$PROTEUS_BIN" "$CONFIG" >"$scan_log" 2>&1 || true

    local key addr
    read -r key addr < <(parse_scanner "$scan_log") || {
        echo "--- scan log ($mode) ---" >&2
        cat "$scan_log" >&2
        fail "сканер не напечатал найденный ключ ($mode)"
    }

    local target_key enc_hex dec_hex
    read -r target_key enc_hex dec_hex < <(parse_target "$target_log") || \
        fail "не удалось разобрать лог стенда ($mode)"

    [[ "$key" == "$target_key" ]] || \
        fail "ключ не совпал ($mode): сканер=$key стенд=$target_key"

    local matched=""
    if [[ -n "$enc_hex" ]]; then
        if [[ "$addr" == "$(hex_to_dec "$enc_hex")" ]]; then
            matched="enc_schedule=$enc_hex"
        fi
    fi
    if [[ -z "$matched" && -n "$dec_hex" ]]; then
        if [[ "$addr" == "$(hex_to_dec "$dec_hex")" ]]; then
            matched="dec_schedule=$dec_hex"
        fi
    fi
    [[ -n "$matched" ]] || \
        fail "адрес не совпал ($mode): сканер=$addr enc=$enc_hex dec=$dec_hex"

    echo "OK ($mode): key=$key addr=$addr ($matched)"

    kill "$target_pid" 2>/dev/null || true
    wait "$target_pid" 2>/dev/null || true
    target_pid=""
}

run_mode stream
run_mode hold

echo
echo "ALL OK: live AES key scanner validated on both stand modes."
