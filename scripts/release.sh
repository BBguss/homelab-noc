#!/usr/bin/env bash
# Build the release files into dist/release: the noc binary for five systems (Linux with the hub,
# the rest agent only), install-hub.sh, licences and SHA256SUMS. Needs zig and cargo-zigbuild.
# Run it in a clean checkout of the tag, so the build id names a public commit.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || { echo "commit your changes first" >&2; exit 1; }
out=dist/release; T=${CARGO_TARGET_DIR:-target}; export CARGO_TARGET_DIR=$T CARGO_INCREMENTAL=0
# Keep the builder's folder names out of the binaries.
export RUSTFLAGS="--remap-path-prefix=$HOME=/home/user --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$PWD=/noc"
cc=$PWD/scripts/zig-cc-aarch64.sh
zb() { cargo zigbuild --release --target "$1" -p noc-cli "${@:2}"; }
zb x86_64-unknown-linux-musl
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$cc CC_aarch64_unknown_linux_musl=$cc \
  cargo build --release --target aarch64-unknown-linux-musl -p noc-cli
for t in x86_64-apple-darwin aarch64-apple-darwin x86_64-pc-windows-gnu; do zb "$t" --no-default-features; done
rm -rf "$out"; mkdir -p "$out"
cp "$T/x86_64-unknown-linux-musl/release/noc" "$out/noc-linux-amd64"
cp "$T/aarch64-unknown-linux-musl/release/noc" "$out/noc-linux-arm64"
cp "$T/x86_64-apple-darwin/release/noc" "$out/noc-darwin-amd64"
cp "$T/aarch64-apple-darwin/release/noc" "$out/noc-darwin-arm64"
cp "$T/x86_64-pc-windows-gnu/release/noc.exe" "$out/noc-windows-amd64.exe"
cp deploy/install-hub.sh LICENSE THIRD-PARTY.md "$out/"
if grep -lF "$HOME/" "$out"/noc-*; then echo "these files contain the path $HOME" >&2; exit 1; fi
(cd "$out" && sha256sum -- * > SHA256SUMS && cat SHA256SUMS)
