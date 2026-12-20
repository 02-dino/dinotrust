#!/usr/bin/env bash
# migrate-wrapper-docs.sh -- move the wrapper docs of an EXISTING install from the
# inline AGENTS.md block to skills/dinotrust-wrappers + a thin AGENTS.md trigger.
#
# WHY NOT install.sh --force: a full install regenerates the whole dinotrust RULES
# block (owner ids, platform/WA sections, hand-hardened denials). Migrating docs
# must not pay that blast radius. This touches ONLY:
#   - the "# --- dinotrust wrappers begin/end ---" span in AGENTS.md
#   - <workspace>/skills/dinotrust-wrappers/ (generated)
# It never writes openclaw.json. If the agent pins agents.list[].skills, the
# script PRINTS the one id to add (`openclaw config set`) instead of editing the
# config itself -- config writes go through the validated CLI, by the operator.
#
# Same text as a fresh install: both call lib/wrapper_docs.sh::dt_wire_wrapper_docs.
#
# Usage: scripts/migrate-wrapper-docs.sh --workspace <dir> [--wrappers-dir <dir>]
#                                         [--platform openclaw] [--force] [--dry-run]
#   --wrappers-dir  default: the "Wrappers live in:" path inside the existing
#                   block, else <workspace>/wrappers. Must hold the wrapper *.py.
set -uo pipefail
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
info() { echo "-> $*"; }
warn() { echo "!! $*"; }
. "$REPO_DIR/lib/block_guard.sh"
. "$REPO_DIR/lib/wrapper_docs.sh"

WS=""; DT_WRAP_DEST=""; OPT_PLATFORM=openclaw; OPT_FORCE=false; DRY=false
while [ $# -gt 0 ]; do
  case "$1" in
    --workspace)    WS="${2%/}"; shift 2 ;;
    --wrappers-dir) DT_WRAP_DEST="${2%/}"; shift 2 ;;
    --platform)     OPT_PLATFORM="$2"; shift 2 ;;
    --force)        OPT_FORCE=true; shift ;;
    --dry-run)      DRY=true; shift ;;
    -h|--help)      sed -n 2,20p "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
[ -n "$WS" ] || { echo "--workspace required" >&2; exit 2; }
CONFIG_FILE="$WS/AGENTS.md"
[ -f "$CONFIG_FILE" ] || { echo "no $CONFIG_FILE" >&2; exit 2; }

B="# --- dinotrust wrappers begin ---"; E="# --- dinotrust wrappers end ---"
if [ -z "$DT_WRAP_DEST" ]; then
  DT_WRAP_DEST="$(_bg_extract "$CONFIG_FILE" "$B" "$E" \
    | sed -n 's/.*Wrappers live in: *`\{0,1\}\([^ `]*\)`\{0,1\}.*/\1/p' | head -n1)"
  # a thin trigger block names the dir after "by absolute path in"
  [ -n "$DT_WRAP_DEST" ] || DT_WRAP_DEST="$(_bg_extract "$CONFIG_FILE" "$B" "$E" \
    | sed -n 's/.*by absolute path in \([^;]*\);.*/\1/p' | head -n1)"
  [ -n "$DT_WRAP_DEST" ] || DT_WRAP_DEST="$WS/wrappers"
fi
ls "$DT_WRAP_DEST"/*.py >/dev/null 2>&1 || { echo "no wrapper *.py in $DT_WRAP_DEST" >&2; exit 2; }

echo "workspace:    $WS"
echo "wrappers dir: $DT_WRAP_DEST"
echo "guard:        $(block_guard_status "$CONFIG_FILE" "$B" "$E" dinotrust-wrappers 2>/dev/null || echo n/a)"
if $DRY; then echo "DRY RUN: nothing written"; exit 0; fi

dt_wire_wrapper_docs

ok=0
[ "$(grep -cF "$B" "$CONFIG_FILE")" = 1 ] || { warn "expected exactly 1 wrapper block"; ok=1; }
if [ "$OPT_PLATFORM" = openclaw ]; then
  [ -f "$WS/skills/dinotrust-wrappers/SKILL.md" ] || { warn "skill not written"; ok=1; }
  grep -q 'read skill "dinotrust-wrappers"' "$CONFIG_FILE" || { warn "trigger not written"; ok=1; }
fi
echo
echo "If this agent pins a skills allowlist (agents.list[].skills), add the skill:"
echo "  openclaw config get agents.list   # find the agent index"
echo "  openclaw config set 'agents.list[<i>].skills' '<current list + \"dinotrust-wrappers\">' --strict-json"
exit $ok
