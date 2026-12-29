#!/usr/bin/env bash
# dinotrust Muse adapter uninstaller. Removes the policy skill (only if
# adapter-managed), config, and the AGENTS.md block. Never touches
# MEMORY.md or any workspace data.
set -euo pipefail
REPO="dinotrust"
MUSE_HOME="${MUSE_HOME:-$HOME}"; DRY_RUN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --muse-home) MUSE_HOME="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) echo "Usage: bash adapters/muse/uninstall.sh [--muse-home DIR] [--dry-run]"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
SKILLS_DEST="$MUSE_HOME/workspace/custom-skills"
if [ -e "$SKILLS_DEST/dinotrust-policy/.dinotrust-managed" ]; then
  echo "remove $SKILLS_DEST/dinotrust-policy"
  [ "$DRY_RUN" = 1 ] || rm -rf "$SKILLS_DEST/dinotrust-policy"
else
  echo "keep $SKILLS_DEST/dinotrust-policy (not adapter-managed)"
fi
echo "remove $SKILLS_DEST/$REPO-muse"
[ "$DRY_RUN" = 1 ] || rm -rf "$SKILLS_DEST/$REPO-muse"
echo "strip adapter block from $MUSE_HOME/AGENTS.md"
if [ "$DRY_RUN" != 1 ] && [ -f "$MUSE_HOME/AGENTS.md" ]; then
  python3 - "$MUSE_HOME/AGENTS.md" "<!-- BEGIN $REPO-muse-adapter -->" "<!-- END $REPO-muse-adapter -->" <<'PY'
import sys
path, begin, end = sys.argv[1:4]
text = open(path).read()
if begin in text and end in text:
    pre, rest = text.split(begin, 1)
    _, post = rest.split(end, 1)
    with open(path, "w") as f:
        f.write((pre.rstrip() + "\n" + post.lstrip("\n")) if pre.strip() else post.lstrip("\n"))
PY
fi
[ "$DRY_RUN" = 1 ] && echo "dry-run: nothing removed" || echo "uninstalled (MEMORY.md and workspace data untouched)"
