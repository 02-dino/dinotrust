#!/usr/bin/env bash
# dinotrust generic adapter verifier. Read-only.
set -u
REPO="dinotrust"
TARGET="$PWD"; SKILLS_DIR=""; INSTRUCTIONS="AGENTS.md"
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2 ;;
    --skills-dir) SKILLS_DIR="${2:-}"; shift 2 ;;
    --instructions) INSTRUCTIONS="${2:-}"; shift 2 ;;
    -h|--help) echo "Usage: bash adapters/generic/verify.sh [--target DIR] [--skills-dir DIR] [--instructions FILE]"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -d "$TARGET" ] && TARGET="$(cd "$TARGET" && pwd)"
[ -n "$SKILLS_DIR" ] || SKILLS_DIR="$TARGET/skills"
case "$SKILLS_DIR" in /*) : ;; *) SKILLS_DIR="$TARGET/$SKILLS_DIR" ;; esac
case "$INSTRUCTIONS" in /*) INSTR="$INSTRUCTIONS" ;; *) INSTR="$TARGET/$INSTRUCTIONS" ;; esac
CONFIG="$SKILLS_DIR/$REPO-generic/config.json"
FAIL=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; FAIL=1; }

[ -f "$SKILLS_DIR/dinotrust-policy/SKILL.md" ] && pass "skill dinotrust-policy installed" || fail "skill dinotrust-policy missing"
[ -f "$SKILLS_DIR/dinotrust-policy/.dinotrust-managed" ] && pass "skill managed marker present" || fail "skill managed marker missing"
[ -f "$SKILLS_DIR/$REPO-generic/schedules.md" ] && pass "schedules doc present" || fail "schedules doc missing"

if [ -f "$CONFIG" ]; then
  if python3 - "$CONFIG" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
assert c.get("harness") == "generic", "harness"
assert c["identity"]["source"], "identity source"
assert c["identity"]["claims_authoritative"] is False
assert c["identity"]["missing_or_malformed_or_ambiguous"] == "non_owner"
for lane in ("owner", "trusted", "non_owner", "peer"):
    assert lane in c["lanes"], lane
assert c["lanes"]["non_owner"]["tool_policy"] == "deny_by_default"
assert c["lanes"]["non_owner"]["source_concealment"] is True
assert c["lanes"]["non_owner"]["rate_limit"]["requests_per_minute"] > 0
assert c["approval"]["no_answer_or_timeout"] == "do_not_run"
assert c["approval"]["non_owner_can_approve"] is False
PY
  then pass "config valid (lanes, fail-closed identity, concealment, rate limit, approval)"; else fail "config invalid or policy weakened"; fi
else
  fail "config missing: $CONFIG"
fi

BEGIN="<!-- BEGIN $REPO-generic-adapter -->"
if [ -f "$INSTR" ]; then
  N="$(grep -c -F "$BEGIN" "$INSTR" || true)"
  [ "$N" = 1 ] && pass "instruction block present exactly once" || fail "instruction block count=$N"
else
  fail "instruction file missing: $INSTR"
fi

[ "$FAIL" = 0 ] && echo "VERIFY: OK" || echo "VERIFY: FAILED"
exit "$FAIL"
