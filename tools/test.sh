#!/bin/sh
# All plugin tests, one process per file and four at a time. Usage: tools/test.sh <venv> [pytest options]
cd "$(dirname "$0")/.." || exit 1
venv=$1; shift
out=$(mktemp -d) || exit 1
trap 'rm -rf "$out"' EXIT
ls tests/test_*.py tests/*/test_*.py 2>/dev/null | xargs -P 4 -I{} sh -c '
  name=$(echo "$1" | tr / _); shift
  "$@" > "$0/$name.txt" 2>&1 && : > "$0/$name.ok"' "$out" {} "$venv/bin/python" tools/run_tests.py -q {} "$@"
failed=0
for log in "$out"/*.txt; do
  echo "$(basename "$log" .txt): $(grep -E "[0-9]+ (passed|failed|error)" "$log" | tail -1)"
  [ -e "${log%.txt}.ok" ] || { failed=1; cat "$log"; }
done
exit $failed
