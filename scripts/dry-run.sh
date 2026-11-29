#!/usr/bin/env bash
#
# dry-run.sh — Preview every cleanup target as an ASCII tree. Never mutates files.
#
# Usage:
#   bash scripts/dry-run.sh
#   bash scripts/dry-run.sh --only-zero-risk
#   bash scripts/dry-run.sh --include-user-data
#   bash scripts/dry-run.sh --tree-depth 3

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "Usage: $0 [leftover scanner flags]"
  echo
  echo "Runs developer-cache and leftover dry-runs, then prints an ASCII tree"
  echo "of every file/directory that would be cleaned. No files are modified."
  echo
  echo "Flags are forwarded to scan-app-leftovers.py, for example:"
  echo "  --only-zero-risk     only 🟢 rebuildable leftover items"
  echo "  --include-user-data  also show 🟠 workspaces / dictionaries"
  echo "  --exclude NAME       skip a group or path substring (repeatable)"
  echo "  --tree-depth N       tree depth (default 2)"
  echo "  --tree-children N    max entries per directory (default 24)"
  exit 0
fi

echo "########################################################"
echo " Mac Deep Clean — DRY RUN (no deletions)"
echo "########################################################"
echo

echo ">>>>>>>> 1/2  Developer caches"
echo
bash "$ROOT/scripts/clean-dev-caches.sh" --dry-run
echo
echo ">>>>>>>> 2/2  Third-party app leftovers"
echo
python3 "$ROOT/scripts/scan-app-leftovers.py" --dry-run "$@"
echo
echo "########################################################"
echo " Dry-run finished. Nothing was deleted or moved to Trash."
echo " Review the trees above, then run with --confirm to clean."
echo "########################################################"
