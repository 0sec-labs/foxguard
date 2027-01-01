#!/usr/bin/env bash
# Fail when a Linux binary needs a glibc newer than the supported baseline, or a
# shared library that a minimal image does not ship. Reads the ELF dynamic
# symbol table and NEEDED list; does not run the binary.
#
# Usage: scripts/check-glibc-baseline.sh <binary>...   (MAX_GLIBC overrides 2.34)
# 2.34 is Amazon Linux 2023, the oldest supported baseline.
set -euo pipefail

max="${MAX_GLIBC:-2.34}"
[ "$#" -gt 0 ] || { echo "usage: check-glibc-baseline.sh <binary>..." >&2; exit 2; }
command -v objdump >/dev/null 2>&1 || { echo "check-glibc-baseline: objdump (binutils) is required" >&2; exit 2; }
# Only core system libraries; anything else would be missing on a slim image.
allowed='^(libc\.so\.6|libm\.so\.6|libdl\.so\.2|libpthread\.so\.0|librt\.so\.1|libgcc_s\.so\.1|libutil\.so\.1|ld-linux-[a-z0-9_-]+\.so\.[0-9]+|linux-vdso\.so\.1)$'
status=0
for bin in "$@"; do
  [ -f "$bin" ] || { echo "check-glibc-baseline: no such file: $bin" >&2; exit 2; }
  needed="$(objdump -p "$bin" | awk '$1 == "NEEDED" { print $2 }')"
  symbols="$(objdump -T "$bin")"
  highest="$(grep -o 'GLIBC_[0-9][0-9.]*' <<<"$symbols" | sed 's/^GLIBC_//' | sort -uV | tail -n1 || true)"
  highest="${highest:-0}"
  stdcxx="$(grep -o 'GLIBCXX_[0-9][0-9.]*' <<<"$symbols" | sort -uV | tail -n1 || true)"
  echo "$bin: highest GLIBC_${highest} (limit ${max}); NEEDED: $(echo $needed)"
  if [ "$(printf '%s\n%s\n' "$highest" "$max" | sort -V | tail -n1)" != "$max" ]; then
    echo "::error::$bin needs GLIBC_${highest}, newer than the supported baseline GLIBC_${max}. Offending symbols:" >&2
    while read -r ver sym; do
      [ "$(printf '%s\n%s\n' "${ver#GLIBC_}" "$max" | sort -V | tail -n1)" = "$max" ] || echo "  $ver $sym" >&2
    done < <(grep -o '(GLIBC_[0-9.]*) *[A-Za-z0-9_@.]*' <<<"$symbols" | tr -d '()' | sort -uV)
    status=1
  fi
  if [ -n "$stdcxx" ]; then echo "::error::$bin needs libstdc++ ($stdcxx); not present on slim images" >&2; status=1; fi
  while read -r lib; do
    [ -n "$lib" ] || continue
    grep -Eq "$allowed" <<<"$lib" || { echo "::error::$bin needs unexpected shared library $lib" >&2; status=1; }
  done <<<"$needed"
done
exit "$status"
