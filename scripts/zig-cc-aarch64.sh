#!/bin/sh
# Linker wrapper for aarch64-unknown-linux-musl: zig 0.13 rejects the
# --fix-cortex-a53-843419 flag that rustc passes. Drop it, then call zig cc.
for a in "$@"; do
  shift
  [ "$a" = "--fix-cortex-a53-843419" ] || [ "$a" = "-Wl,--fix-cortex-a53-843419" ] || set -- "$@" "$a"
done
exec cargo-zigbuild zig cc -- -g -target aarch64-linux-musl "$@"
