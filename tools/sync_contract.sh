#!/usr/bin/env bash
# Sync read-only contract/ snapshot from home3d-backend and verify integrity.
# Usage:
#   tools/sync_contract.sh <path-to-home3d-backend>   # sync & regenerate SYNC_SOURCE.json
#   tools/sync_contract.sh --check                    # verify contract/ matches SYNC_SOURCE.json
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST="$REPO_ROOT/contract"

FILES=(
  "PROTOCOL.md"
  "PERMISSIONS.md"
  "messages.schema.json"
  "openapi.yaml"
  "vectors_tool.py"
)
DIRS=(
  "fixtures"
  "vectors"
)

if [[ "${1:-}" == "--check" ]]; then
  python3 - "$DEST" <<'PY'
import hashlib, json, pathlib, sys

dest = pathlib.Path(sys.argv[1])
manifest_path = dest / "SYNC_SOURCE.json"
if not manifest_path.is_file():
    sys.exit(f"Missing {manifest_path}")
manifest = json.loads(manifest_path.read_text())
expected = manifest.get("files", {})
actual = {}
for p in sorted(dest.rglob("*")):
    if p.is_file() and p.name != "SYNC_SOURCE.json":
        rel = p.relative_to(dest).as_posix()
        actual[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
if actual != expected:
    missing = set(expected) - set(actual)
    extra = set(actual) - set(expected)
    changed = {k for k in set(expected) & set(actual) if expected[k] != actual[k]}
    sys.exit(f"contract/ drift detected! missing={sorted(missing)} extra={sorted(extra)} changed={sorted(changed)}")
print(f"contract/ OK ({len(actual)} files match SYNC_SOURCE.json, source={manifest.get('source_commit', 'unknown')})")
PY
  exit 0
fi

SRC_REPO="${1:?Usage: tools/sync_contract.sh <path-to-home3d-backend> | --check}"
SRC_CONTRACT="$SRC_REPO/contract"
if [[ ! -d "$SRC_CONTRACT" ]]; then
  echo "Not a contract directory: $SRC_CONTRACT" >&2
  exit 1
fi

SOURCE_COMMIT="$(git -C "$SRC_REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
SOURCE_BRANCH="$(git -C "$SRC_REPO" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"

rm -rf "$DEST"
mkdir -p "$DEST"

for f in "${FILES[@]}"; do
  if [[ -f "$SRC_CONTRACT/$f" ]]; then
    cp "$SRC_CONTRACT/$f" "$DEST/$f"
  fi
done

for d in "${DIRS[@]}"; do
  if [[ -d "$SRC_CONTRACT/$d" ]]; then
    cp -R "$SRC_CONTRACT/$d" "$DEST/$d"
  fi
done

python3 - "$DEST" "$SOURCE_COMMIT" "$SOURCE_BRANCH" <<'PY'
import hashlib, json, pathlib, sys

dest = pathlib.Path(sys.argv[1])
commit = sys.argv[2]
branch = sys.argv[3]
files = {}
for p in sorted(dest.rglob("*")):
    if p.is_file() and p.name != "SYNC_SOURCE.json":
        rel = p.relative_to(dest).as_posix()
        files[rel] = hashlib.sha256(p.read_bytes()).hexdigest()

manifest = {
    "source_repo": "wu/home3d-backend",
    "source_branch": branch,
    "source_commit": commit,
    "files": files,
}
(dest / "SYNC_SOURCE.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
print(f"Synced {len(files)} contract files from {commit[:10]} ({branch})")
PY

