#!/usr/bin/env bash
# dinotrust Muse adapter verifier. Read-only.
set -u
REPO="dinotrust"
MUSE_HOME="${MUSE_HOME:-$HOME}"
while [ $# -gt 0 ]; do
  case "$1" in
    --muse-home) MUSE_HOME="${2:-}"; shift 2 ;;
    -h|--help) echo "Usage: bash adapters/muse/verify.sh [--muse-home DIR]"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
SKILLS_DEST="$MUSE_HOME/workspace/custom-skills"
CONFIG="$SKILLS_DEST/$REPO-muse/config.json"
FAIL=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; FAIL=1; }

[ -f "$SKILLS_DEST/dinotrust-policy/SKILL.md" ] && pass "skill dinotrust-policy installed" || fail "skill dinotrust-policy missing"
[ -f "$SKILLS_DEST/dinotrust-policy/.dinotrust-managed" ] && pass "skill managed marker present" || fail "skill managed marker missing"
[ -f "$SKILLS_DEST/$REPO-muse/schedules.md" ] && pass "schedules doc present" || fail "schedules doc missing"

if [ -f "$CONFIG" ]; then
  if python3 - "$CONFIG" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
assert c.get("harness") == "muse", "harness"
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

BEGIN="<!-- BEGIN $REPO-muse-adapter -->"
if [ -f "$MUSE_HOME/AGENTS.md" ]; then
  N="$(grep -c -F "$BEGIN" "$MUSE_HOME/AGENTS.md" || true)"
  [ "$N" = 1 ] && pass "AGENTS.md block present exactly once" || fail "AGENTS.md block count=$N"
else
  fail "AGENTS.md missing"
fi

[ "$FAIL" = 0 ] && echo "VERIFY: OK" || echo "VERIFY: FAILED"
exit "$FAIL"
