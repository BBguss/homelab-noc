#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== fmt"; cargo fmt --all --check
echo "== clippy"; cargo clippy --workspace --all-targets -- -D warnings
# Without the test-only dependencies, whose features can hide a build error.
echo "== production build"; cargo check -p noc-cli && cargo check -p noc-cli --no-default-features
# The replay parity test needs the private journal capture; when it is
# checked out, it must run (a skip would pass the gate vacuously).
if [ -d testdata-private ]; then
  export NOC_REQUIRE_PARITY=1
  [ -f testdata-private/kb.json ] && export NOC_REPLAY="$PWD/testdata-private/kb.json"
  [ -f testdata-private/replay.env ] && { set -a; . testdata-private/replay.env; set +a; }
  [ -f testdata-private/kb.golden.jsonl ] && export NOC_GOLDEN="$PWD/testdata-private/kb.golden.jsonl"
fi
echo "== test"; cargo test --workspace
echo "== parity diff tests"; python3 -I tools/parity/test_diff.py
echo "== third-party licences"; python3 -I scripts/third-party.py --check
echo "== deny"; cargo deny check
echo "== layers"
if grep -rnE 'std::(fs|net|process)|tokio|SystemTime' crates/noc-domain/src; then
  echo "layer violation: forbidden item in noc-domain/src" >&2; exit 1
fi
bad=$(cargo tree -p noc-domain -e normal --depth 1 --prefix none | tail -n +2 \
  | awk '{print $1}' | grep -vE '^(serde|regex|jiff|sha2)$' || true)
if [ -n "$bad" ]; then
  echo "layer violation: noc-domain depends on: $bad" >&2; exit 1
fi
echo "all green"
