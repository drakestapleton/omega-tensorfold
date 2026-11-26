#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# gate.sh: Cross-architecture (Linux aarch64 & x86_64) verification gate for omega-tensorfold.
#
# Verifies:
#   1. Pinned seeded `omc` SHA-256 and pure-Omega source hashes against OMEGA_CORE.lock
#   2. Deterministic 2x pure-Omega compilation of tf_lock_verify.om, bridge/native.om,
#      and tf_omega_unit.om (BOTH AArch64 and target x86linux function-mode binaries)
#   3. ABI v2 C, H, Zig, and ident binding generation via native.om + static libtf_omega_native.a
#   4. Pure-Omega EGP3 cert emission + TF_OMEGA.lock generation & verification
#   5. Native execution of C ABI v2 verification harnesses (tests/test_c_abiv2.c & tests/test_c_abi.c)
#   6. Real Zig ABI v2 test suite if `zig` is installed (or honest NOT_RUN if absent)
#   7. Fail-closed 1-bit tamper negative controls (binary, object, source .om, EGP3 cert, lock root)
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
LOCK_FILE="$ROOT/OMEGA_CORE.lock"
WORK="${OMEGA_TF_WORK_DIR:-$ROOT/work}"

if [ ! -r "$LOCK_FILE" ]; then
    echo "FAIL: missing OMEGA_CORE.lock at $LOCK_FILE" >&2
    exit 2
fi

read_lock() {
    awk -F= -v k="$1" '$1 == k { print $2; exit }' "$LOCK_FILE"
}

PIN_OMC_SHA=$(read_lock OMC_SHA256)
PIN_NATIVE_SHA=$(read_lock NATIVE_OM_SHA256)
PIN_UNIT_SHA=$(read_lock TF_OMEGA_UNIT_SHA256)
PIN_LOCKVER_SHA=$(read_lock TF_LOCK_VERIFY_SHA256)

OS=$(uname -s)
ARCH=$(uname -m)
if [ "$OS" != "Linux" ]; then
    echo "FAIL: gate.sh requires Linux (got $OS)" >&2
    exit 2
fi
case "$ARCH" in
    aarch64|x86_64) ;;
    *)
        echo "FAIL: unsupported Linux architecture '$ARCH' (expected aarch64 or x86_64)" >&2
        exit 2
        ;;
esac

# Locate pinned seeded omc compiler.
OMC="${OMEGA_OMC:-}"
if [ -z "$OMC" ]; then
    for cand in \
        "$ROOT/../omega-mv/seed/out/omc" \
        "$HOME/canon/omega-mv/seed/out/omc" \
        "$HOME/drakestapleton/omega-mv/seed/out/omc"; do
        if [ -x "$cand" ]; then
            OMC="$cand"
            break
        fi
    done
fi
if [ -z "$OMC" ] || [ ! -x "$OMC" ]; then
    echo "FAIL: seeded omc not found (set OMEGA_OMC=/path/to/omega-mv/seed/out/omc)" >&2
    exit 2
fi

# Verify omc and pure-Omega source SHA-256 digests against OMEGA_CORE.lock.
verify_sha() {
    label="$1"
    file="$2"
    want="$3"
    got=$(sha256sum "$file" | awk '{print $1}')
    if [ "$got" != "$want" ]; then
        echo "FAIL: $label SHA-256 mismatch: got=$got want=$want ($file)" >&2
        exit 69
    fi
}

echo "=== [0/6] Verify OMEGA_CORE.lock pins (host=$OS/$ARCH) ==="
verify_sha "omc" "$OMC" "$PIN_OMC_SHA"
verify_sha "bridge/native.om" "$ROOT/bridge/native.om" "$PIN_NATIVE_SHA"
verify_sha "tf_omega_unit.om" "$ROOT/tf_omega_unit.om" "$PIN_UNIT_SHA"
verify_sha "tf_lock_verify.om" "$ROOT/tf_lock_verify.om" "$PIN_LOCKVER_SHA"
echo "PIN_OK omc=$PIN_OMC_SHA host=$ARCH"

# Helper to run the AArch64 seeded omc binary (natively on aarch64, via qemu-aarch64-static on x86_64).
if [ "$ARCH" = "aarch64" ]; then
    run_omc() { "$OMC"; }
    HOST_NATIVE_ARG=""
else
    QEMU_A64="${OMEGA_QEMU_AARCH64:-}"
    if [ -z "$QEMU_A64" ]; then
        if command -v qemu-aarch64-static >/dev/null 2>&1; then
            QEMU_A64=$(command -v qemu-aarch64-static)
        elif command -v qemu-aarch64 >/dev/null 2>&1; then
            QEMU_A64=$(command -v qemu-aarch64)
        fi
    fi
    if [ -z "$QEMU_A64" ] || [ ! -x "$QEMU_A64" ]; then
        echo "FAIL: x86_64 host requires qemu-aarch64-static to run AArch64 seeded omc" >&2
        exit 2
    fi
    run_omc() { "$QEMU_A64" "$OMC"; }
    HOST_NATIVE_ARG="x86linux"
fi

compile_om_2x() {
    target="$1"
    src="$2"
    out="$3"
    if [ "$target" = "x86linux" ]; then
        { printf 'target x86linux\n'; cat "$src"; } | run_omc > "$out.1"
        { printf 'target x86linux\n'; cat "$src"; } | run_omc > "$out.2"
    else
        run_omc < "$src" > "$out.1"
        run_omc < "$src" > "$out.2"
    fi
    cmp -s "$out.1" "$out.2" || { echo "FAIL: nondeterministic build for $src ($target)" >&2; exit 1; }
    mv -f "$out.1" "$out"
    rm -f "$out.2"
}

mkdir -p "$WORK"

echo "=== [1/6] Deterministic 2x pure-Omega builds (tf_lock_verify, native, tf_omega_unit aarch64 + x86linux) ==="
if [ "$ARCH" = "x86_64" ]; then
    HOST_TGT="x86linux"
else
    HOST_TGT="aarch64"
fi

compile_om_2x "$HOST_TGT" "$ROOT/tf_lock_verify.om" "$WORK/tf_lock_verify"
chmod 755 "$WORK/tf_lock_verify"

compile_om_2x "$HOST_TGT" "$ROOT/bridge/native.om" "$WORK/native"
chmod 755 "$WORK/native"

# Always compile BOTH AArch64 and target x86linux function-mode binaries deterministically!
compile_om_2x "aarch64"  "$ROOT/tf_omega_unit.om" "$WORK/tf_omega_unit.a64.bin"
compile_om_2x "x86linux" "$ROOT/tf_omega_unit.om" "$WORK/tf_omega_unit.x86.bin"

if [ "$ARCH" = "x86_64" ]; then
    cp "$WORK/tf_omega_unit.x86.bin" "$WORK/tf_omega_unit.bin"
else
    cp "$WORK/tf_omega_unit.a64.bin" "$WORK/tf_omega_unit.bin"
fi

A64_BYTES=$(wc -c < "$WORK/tf_omega_unit.a64.bin" | tr -d ' ')
X86_BYTES=$(wc -c < "$WORK/tf_omega_unit.x86.bin" | tr -d ' ')
A64_SHA=$(sha256sum "$WORK/tf_omega_unit.a64.bin" | awk '{print $1}')
X86_SHA=$(sha256sum "$WORK/tf_omega_unit.x86.bin" | awk '{print $1}')
echo "2X_DETERMINISTIC_OK a64=${A64_BYTES}B(${A64_SHA}) x86=${X86_BYTES}B(${X86_SHA})"

echo "=== [2/6] Generate omega-bridge ABI v2 bindings (C, H, Zig, ident) & static archive ==="
frame_unit() {
    bin_path="$1"
    frame_out="$2"
    bin_len=$(wc -c < "$bin_path" | tr -d ' ')
    {
        cat "$ROOT/tf_omega_unit.om"
        printf '\0%08d' "$bin_len"
        cat "$bin_path"
        printf 'omega-unit tf_omega_unit %s\n' "$PIN_OMC_SHA"
    } > "$frame_out"
}

frame_unit "$WORK/tf_omega_unit.bin" "$WORK/tf_omega_unit.in"
frame_unit "$WORK/tf_omega_unit.a64.bin" "$WORK/tf_omega_unit.a64.in"

if [ -n "$HOST_NATIVE_ARG" ]; then
    "$WORK/native" c "$HOST_NATIVE_ARG" < "$WORK/tf_omega_unit.in" > "$WORK/tf_omega_native.c"
    # Also cross-check AArch64 C binding generation succeeds cleanly.
    "$WORK/native" c < "$WORK/tf_omega_unit.a64.in" > "$WORK/tf_omega_native.a64.c"
else
    "$WORK/native" c < "$WORK/tf_omega_unit.in" > "$WORK/tf_omega_native.c"
fi
"$WORK/native" h     < "$WORK/tf_omega_unit.in" > "$WORK/tf_omega_native.h"
"$WORK/native" zig   < "$WORK/tf_omega_unit.in" > "$WORK/tf_omega_native.zig"
"$WORK/native" ident < "$WORK/tf_omega_unit.in" > "$WORK/tf_omega_native.ident"
IDENT_STR=$(cat "$WORK/tf_omega_native.ident")
echo "IDENT=$IDENT_STR"

gcc -std=c11 -c -O2 -fno-strict-aliasing -fPIC -Wall -Wextra -Werror \
    "$WORK/tf_omega_native.c" -o "$WORK/tf_omega_native.o"
rm -f "$WORK/libtf_omega_native.a"
ar rcsD "$WORK/libtf_omega_native.a" "$WORK/tf_omega_native.o"

echo "=== [3/6] Emit EGP3 cert, generate & verify TF_OMEGA.lock (native tf_lock_verify) ==="
"$WORK/tf_lock_verify" emit-egp3 "$WORK/tf_sample.egp3"
"$WORK/tf_lock_verify" generate \
    "$WORK/TF_OMEGA.lock" \
    "$ROOT/tf_omega_unit.om" "$OMC" "$WORK/tf_sample.egp3" \
    "$WORK/tf_omega_unit.bin" "$WORK/tf_omega_native.c" "$WORK/tf_omega_native.o" \
    "$WORK/tf_omega_native.zig"
"$WORK/tf_lock_verify" verify \
    "$WORK/TF_OMEGA.lock" \
    "$ROOT/tf_omega_unit.om" "$OMC" "$WORK/tf_sample.egp3" \
    "$WORK/tf_omega_unit.bin" "$WORK/tf_omega_native.c" "$WORK/tf_omega_native.o" \
    "$WORK/tf_omega_native.zig"

echo "=== [4/6] Build & execute native C ABI v2 verification harnesses ($ARCH) ==="
gcc -std=c11 -O2 -Wall -Wextra -Werror \
    "$ROOT/tests/test_c_abiv2.c" "$WORK/libtf_omega_native.a" \
    -lpthread -o "$WORK/test_c_abiv2"
"$WORK/test_c_abiv2" "$WORK/tf_sample.egp3" "$IDENT_STR"

gcc -std=c11 -O2 -Wall -Wextra -Werror \
    "$ROOT/tests/test_c_abi.c" "$WORK/libtf_omega_native.a" \
    -lpthread -o "$WORK/test_c_abi"
"$WORK/test_c_abi" "$WORK/tf_sample.egp3"

echo "=== [5/6] Zig ABI v2 test suite ==="
ZIG_BIN="${OMEGA_ZIG:-}"
if [ -z "$ZIG_BIN" ]; then
    if command -v zig >/dev/null 2>&1; then
        ZIG_BIN=$(command -v zig)
    elif [ -x "$HOME/.local/opt/zig-linux-aarch64-0.13.0/zig" ]; then
        ZIG_BIN="$HOME/.local/opt/zig-linux-aarch64-0.13.0/zig"
    elif [ -x "$HOME/.local/toolchains/zig-aarch64-linux-0.17.0/zig" ]; then
        ZIG_BIN="$HOME/.local/toolchains/zig-aarch64-linux-0.17.0/zig"
    fi
fi

if [ -n "$ZIG_BIN" ] && [ -x "$ZIG_BIN" ]; then
    ZIG_VER=$("$ZIG_BIN" version)
    echo "Using Zig $ZIG_VER ($ZIG_BIN)"
    ZIG_GLOBAL_CACHE_DIR="$WORK/zig-gcache" \
    ZIG_LOCAL_CACHE_DIR="$WORK/zig-lcache" \
    "$ZIG_BIN" test "$ROOT/src/omega_plugin.zig" "$WORK/libtf_omega_native.a" -lc
    echo "zig_tests=PASS (zig=$ZIG_VER)"
else
    echo "zig_tests=NOT_RUN (zig not installed)"
fi

echo "=== [6/6] Fail-closed 1-bit tamper negative controls (pure-Omega tf_lock_verify) ==="
flip_bit_file() {
    f="$1"
    off="$2"
    byte_dec=$(od -An -tu1 -j "$off" -N 1 "$f" | tr -d ' \n\t')
    if [ $((byte_dec % 2)) -eq 0 ]; then
        new_dec=$((byte_dec + 1))
    else
        new_dec=$((byte_dec - 1))
    fi
    new_oct=$(printf '%03o' "$new_dec")
    printf "\\$new_oct" | dd of="$f" bs=1 seek="$off" count=1 conv=notrunc 2>/dev/null
}

check_tamper() {
    label="$1"
    expect="$2"
    shift 2
    set +e
    "$@" 2>"$WORK/neg_$label.err"
    rc=$?
    set -e
    if [ "$rc" -ne "$expect" ]; then
        echo "FAIL tamper control $label: expected exit $expect, got $rc" >&2
        cat "$WORK/neg_$label.err" >&2
        exit 1
    fi
    echo "CONTROL PASS [$label]: refused fail-closed with exit $rc"
}

cp "$WORK/tf_omega_unit.bin" "$WORK/tampered.bin"
flip_bit_file "$WORK/tampered.bin" 16
check_tamper "unit_bin_1bit" 106 "$WORK/tf_lock_verify" verify \
    "$WORK/TF_OMEGA.lock" "$ROOT/tf_omega_unit.om" "$OMC" "$WORK/tf_sample.egp3" \
    "$WORK/tampered.bin" "$WORK/tf_omega_native.c" "$WORK/tf_omega_native.o" \
    "$WORK/tf_omega_native.zig"

cp "$WORK/tf_omega_native.o" "$WORK/tampered.o"
flip_bit_file "$WORK/tampered.o" 64
check_tamper "unit_obj_1bit" 106 "$WORK/tf_lock_verify" verify \
    "$WORK/TF_OMEGA.lock" "$ROOT/tf_omega_unit.om" "$OMC" "$WORK/tf_sample.egp3" \
    "$WORK/tf_omega_unit.bin" "$WORK/tf_omega_native.c" "$WORK/tampered.o" \
    "$WORK/tf_omega_native.zig"

cp "$ROOT/tf_omega_unit.om" "$WORK/tampered.om"
flip_bit_file "$WORK/tampered.om" 12
check_tamper "source_om_1bit" 101 "$WORK/tf_lock_verify" verify \
    "$WORK/TF_OMEGA.lock" "$WORK/tampered.om" "$OMC" "$WORK/tf_sample.egp3" \
    "$WORK/tf_omega_unit.bin" "$WORK/tf_omega_native.c" "$WORK/tf_omega_native.o" \
    "$WORK/tf_omega_native.zig"

cp "$WORK/tf_sample.egp3" "$WORK/tampered.egp3"
flip_bit_file "$WORK/tampered.egp3" 40
check_tamper "egp3_cert_1bit" 103 "$WORK/tf_lock_verify" verify \
    "$WORK/TF_OMEGA.lock" "$ROOT/tf_omega_unit.om" "$OMC" "$WORK/tampered.egp3" \
    "$WORK/tf_omega_unit.bin" "$WORK/tf_omega_native.c" "$WORK/tf_omega_native.o" \
    "$WORK/tf_omega_native.zig"

# Tamper 1 hex nibble in CHAIN_ROOT_SHA256 -> fail-closed exit 108.
awk '/^CHAIN_ROOT_SHA256=/ {
    v = substr($0, 19)
    c = substr(v, 1, 1)
    r = (c == "0") ? "1" : "0"
    print "CHAIN_ROOT_SHA256=" r substr(v, 2)
    next
} { print }' "$WORK/TF_OMEGA.lock" > "$WORK/tampered.lock"
check_tamper "lock_root_1hex" 108 "$WORK/tf_lock_verify" verify \
    "$WORK/tampered.lock" "$ROOT/tf_omega_unit.om" "$OMC" "$WORK/tf_sample.egp3" \
    "$WORK/tf_omega_unit.bin" "$WORK/tf_omega_native.c" "$WORK/tf_omega_native.o" \
    "$WORK/tf_omega_native.zig"

rm -f "$WORK"/tampered.* "$WORK"/neg_*.err

echo "OMEGA-TENSORFOLD GATE PASS"
