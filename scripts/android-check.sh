#!/usr/bin/env bash
# android-check — machine verification of the Android c-shared artifacts
# (TASK-004 R1.3).
#
# Fails when a toolchain, flag, or source change silently regresses any of:
#   1. the three ABI libraries exist and are valid ELF shared objects of the
#      right class and machine;
#   2. every LOAD segment is 16 KB aligned (Align 0x4000). Play requires 16 KB
#      page support for targetSdk 35+, and page alignment is toolchain- and
#      flag-dependent, so it is checked on every build (F-29 class of bug);
#   3. the spot export set is present, and the generated header's full export
#      surface matches the libraries' dynamic symbols;
#   4. the shared header and the COMMIT record exist.
#
# Usage: make android-check
#
# DIST_DIR=<dir> scripts/android-check.sh checks another artifact directory —
# used to self-test this script against a deliberately mis-aligned build
# (never commit such a build).

set -euo pipefail
export LC_ALL=C

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dist="${DIST_DIR:-$root/dist/android}"

# Prefer the llvm tools bundled with the NDK; fall back to system binutils.
host_tag=linux-x86_64
[ "$(uname -s 2>/dev/null)" = "Darwin" ] && host_tag=darwin-x86_64
ndk="${ANDROID_NDK_HOME:-}"
if [ -z "$ndk" ] && [ -n "${ANDROID_HOME:-}" ]; then
  ndk="$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
fi
readelf=readelf
nm=nm
if [ -n "$ndk" ] && [ -x "$ndk/toolchains/llvm/prebuilt/$host_tag/bin/llvm-readelf" ]; then
  readelf="$ndk/toolchains/llvm/prebuilt/$host_tag/bin/llvm-readelf"
  nm="$ndk/toolchains/llvm/prebuilt/$host_tag/bin/llvm-nm"
fi
if ! command -v "$readelf" >/dev/null 2>&1; then
  echo "android-check: readelf not available (install binutils or set ANDROID_NDK_HOME)" >&2
  exit 1
fi
if ! command -v "$nm" >/dev/null 2>&1; then
  echo "android-check: nm not available (install binutils or set ANDROID_NDK_HOME)" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

status=0
fail() {
  echo "android-check: FAIL: $*" >&2
  status=1
}

header_file="$dist/libquietly_crypto.h"
commit_file="$dist/COMMIT"
if [ ! -s "$header_file" ]; then
  fail "$header_file is missing or empty (run: make build-android)"
fi
if [ ! -s "$commit_file" ]; then
  fail "$commit_file is missing or empty (run: make build-android)"
fi
if [ -s "$header_file" ]; then
  grep -E '^extern .*quietly_[A-Za-z0-9_]+\(' "$header_file" \
    | grep -oE 'quietly_[A-Za-z0-9_]+' | sort -u >"$tmp/header_syms" || true
  if [ ! -s "$tmp/header_syms" ]; then
    fail "$header_file: no exported prototypes found (header is not a c-shared header?)"
  fi
fi

# check_abi <abi-dir> <elf class> <machine substring>
check_abi() {
  local abi="$1" want_class="$2" want_machine="$3"
  local so="$dist/$abi/libquietly_crypto.so"
  local before="$status"

  if [ ! -f "$so" ]; then
    fail "$so is missing"
    return
  fi

  local elf
  elf="$("$readelf" -h "$so" 2>&1 || true)"
  if ! grep -q "ELF" <<<"$elf"; then
    fail "$so: not an ELF file"
    return
  fi
  if ! grep -Eq "Class:[[:space:]]+$want_class$" <<<"$elf"; then
    fail "$so: want class $want_class"
    return
  fi
  if ! grep -Eq "Type:[[:space:]]+DYN" <<<"$elf"; then
    fail "$so: not a shared object (ET_DYN)"
    return
  fi
  if ! grep -E 'Machine:' <<<"$elf" | grep -q "$want_machine"; then
    fail "$so: want machine matching '$want_machine'"
    return
  fi

  # 16 KB pages: every LOAD segment must carry Align 0x4000.
  local n=0 align
  while read -r align; do
    n=$((n + 1))
    [ "$align" = "0x4000" ] \
      || fail "$so: LOAD segment $n has Align=$align, want 0x4000 (16 KB pages)"
  done < <("$readelf" -l "$so" 2>/dev/null | awk '$1 == "LOAD" { print $NF }' || true)
  if [ "$n" -eq 0 ]; then
    fail "$so: no LOAD segments found"
  fi

  # The full ABI surface: the generated header is the reference, so the
  # defined dynamic symbols must match it exactly (spot-checked below too).
  "$nm" -D "$so" 2>/dev/null | awk '$2 == "T" && $3 ~ /^quietly_/ { print $3 }' \
    | sort -u >"$tmp/nm_syms" || true
  if [ -s "$tmp/header_syms" ]; then
    if ! diff -u "$tmp/header_syms" "$tmp/nm_syms" >"$tmp/sym_diff"; then
      fail "$so: dynamic export surface differs from the generated header:"
      sed 's/^/    /' "$tmp/sym_diff" >&2
    fi
  fi

  local sym
  for sym in quietly_session_export quietly_session_import quietly_version quietly_seal_sender quietly_v2_session_open quietly_v2_identity_verify; do
    grep -qx "$sym" "$tmp/nm_syms" || fail "$so: missing exported symbol $sym"
  done

  if [ "$status" -eq "$before" ]; then
    echo "android-check: ok: $abi ($want_class, 16 KB pages, symbols)"
  else
    echo "android-check: $abi: checks failed" >&2
  fi
}

check_abi arm64-v8a ELF64 AArch64
check_abi armeabi-v7a ELF32 ARM
check_abi x86_64 ELF64 X86-64

if [ "$status" -eq 0 ]; then
  echo "android-check: all checks passed ($dist)"
fi
exit "$status"
