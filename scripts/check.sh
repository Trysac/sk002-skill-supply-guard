#!/bin/sh
# Full local validation: build, unit and e2e tests, lite script, determinism.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
cargo build -q
log=$(mktemp)
trap 'rm -f "$log"' EXIT
cargo test -q > "$log" 2>&1 || { cat "$log" >&2; echo "tests failed" >&2; exit 1; }
grep -c "test result: ok" "$log" > /dev/null
bin=target/debug/skill-supply-guard
# determinism: two runs, byte-identical
$bin audit testdata/env-exfil --format json > "$log.1" || [ $? -eq 1 ]
$bin audit testdata/env-exfil --format json > "$log.2" || [ $? -eq 1 ]
cmp "$log.1" "$log.2"
rm -f "$log.1" "$log.2"
# exit codes through the real binary
$bin audit testdata/benign-skill > /dev/null
rc=0; $bin audit testdata/env-exfil > /dev/null || rc=$?
[ "$rc" -eq 1 ] || { echo "expected exit 1, got $rc" >&2; exit 1; }
rc=0; $bin audit testdata/does-not-exist > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || { echo "expected exit 2, got $rc" >&2; exit 1; }
# lite script
for f in skill/skill-supply-guard/scripts/*.sh; do sh -n "$f"; done
sh skill/skill-supply-guard/scripts/scan.sh testdata/benign-skill > /dev/null
rc=0; out=$(sh skill/skill-supply-guard/scripts/scan.sh testdata/curl-pipe-sh) || rc=$?
echo "$out" | grep -q 'R06' || { echo "lite scan.sh missed R06" >&2; exit 1; }
[ "$rc" -eq 1 ] || { echo "lite scan.sh should exit 1" >&2; exit 1; }
o1=$(sh skill/skill-supply-guard/scripts/scan.sh testdata/env-exfil || true)
o2=$(sh skill/skill-supply-guard/scripts/scan.sh testdata/env-exfil || true)
[ "$o1" = "$o2" ] || { echo "lite scan.sh not deterministic" >&2; exit 1; }
echo "check: OK"
