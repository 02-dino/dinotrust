#!/usr/bin/env bash
# dinotrust Muse adapter installer (Tier 1, see docs/HARNESS.md).
# Installs the dinotrust-policy skill + lane config + an AGENTS.md block.
# Enforcement on Muse = native permission/approval cards + instruction
# layer + lane config. This adapter does NOT install a pre-tool veto hook
# (Muse exposes none to install), patch harness config, register crons,
# or touch MEMORY.md. Idempotent: safe to re-run.
set -euo pipefail

REPO="dinotrust"
ADAPTER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$ADAPTER_DIR/../.." && pwd)"
VERSION="$(cat "$REPO_DIR/VERSION" 2>/dev/null || echo unknown)"
MUSE_HOME="${MUSE_HOME:-$HOME}"; OWNER_IDS=""; PROFILE="private-assistant"
DRY_RUN=0; FORCE=0

usage() {
  cat <<EOF
Usage: bash adapters/muse/install.sh [--muse-home DIR]
         [--owner-id IDS] [--profile NAME] [--dry-run] [--force]

  --muse-home DIR    Muse home (default: \$MUSE_HOME or \$HOME)
  --owner-id IDS     Owner identifier(s), comma-separated. On Muse the
                     owner lane is established by platform metadata (owner
                     1:1 chats); ids recorded here are for lanes that carry
                     a platform sender id. Claims are never identity.
  --profile NAME     Non-owner preset: private-assistant (default) |
                     market-analyst | custom
  --dry-run          Print the plan, write nothing
  --force            Allow changing existing policy / overwriting a
                     foreign dinotrust-policy skill
EOF
}
while [ $# -gt 0 ]; do
  case "$1" in
    --muse-home) MUSE_HOME="${2:-}"; shift 2 ;;
    --owner-id) OWNER_IDS="${2:-}"; shift 2 ;;
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$PROFILE" in
  private-assistant|market-analyst|custom) : ;;
  *) echo "invalid --profile '$PROFILE' (want private-assistant|market-analyst|custom)" >&2; exit 2 ;;
esac

SKILLS_DEST="$MUSE_HOME/workspace/custom-skills"
SKILL_DEST="$SKILLS_DEST/dinotrust-policy"
CONFIG_DIR="$SKILLS_DEST/$REPO-muse"
CONFIG="$CONFIG_DIR/config.json"
AGENTS="$MUSE_HOME/AGENTS.md"
BEGIN="<!-- BEGIN $REPO-muse-adapter -->"
END="<!-- END $REPO-muse-adapter -->"

echo "$REPO Muse adapter v$VERSION (Tier 1: native approvals + instruction + lane config)"
echo "  profile:   $PROFILE"
echo "  owner-ids: ${OWNER_IDS:-(owner lane via platform metadata)}"
echo "  skill:     $SKILL_DEST/SKILL.md"
echo "  config:    $CONFIG"
echo "  agents:    $AGENTS (marker-bounded block, backup first)"
echo "  schedules: $CONFIG_DIR/schedules.md (doc only; no cron jobs created)"
if [ "$DRY_RUN" = 1 ]; then echo "dry-run: nothing written"; exit 0; fi

if [ -f "$CONFIG" ] && [ "$FORCE" != 1 ]; then
  if ! OWNER_IDS="$OWNER_IDS" PROFILE="$PROFILE" python3 - "$CONFIG" <<'PY'
import json, os, sys
c = json.load(open(sys.argv[1]))
want_ids = [s.strip() for s in os.environ["OWNER_IDS"].split(",") if s.strip()]
have_ids = c.get("identity", {}).get("owner_ids", [])
sys.exit(0 if have_ids == want_ids and c.get("profile") == os.environ["PROFILE"] else 1)
PY
  then
    echo "existing config has different owner-ids/profile; re-run with --force to change policy" >&2; exit 1
  fi
fi
if [ -e "$SKILL_DEST/SKILL.md" ] && [ ! -e "$SKILL_DEST/.dinotrust-managed" ] && [ "$FORCE" != 1 ]; then
  echo "refusing to overwrite foreign skill at $SKILL_DEST (no .dinotrust-managed marker); re-run with --force" >&2; exit 1
fi

mkdir -p "$SKILL_DEST" "$CONFIG_DIR"
CONFIG="$CONFIG" python3 - "$ADAPTER_DIR/skills/dinotrust-policy/SKILL.md" "$SKILL_DEST/SKILL.md" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
body = open(src).read().replace("__DINOTRUST_CONFIG__", os.environ["CONFIG"]).replace("__DINOTRUST_HARNESS__", "muse")
open(dst, "w").write(body)
PY
printf 'managed by dinotrust muse adapter v%s\n' "$VERSION" > "$SKILL_DEST/.dinotrust-managed"
cp "$ADAPTER_DIR/schedules.md" "$CONFIG_DIR/schedules.md"

REPO="$REPO" VERSION="$VERSION" PROFILE="$PROFILE" OWNER_IDS="$OWNER_IDS" \
python3 - "$CONFIG" <<'PY'
import json, os, sys
profile = os.environ["PROFILE"]
presets = {
    "private-assistant": {
        "allowed_actions": ["answer_general_questions"],
        "allowed_tools": [],
        "deflection_message": "This assistant is private. I can only help with general questions in this session.",
    },
    "market-analyst": {
        "allowed_actions": ["market_analysis", "web_search", "read_public_data"],
        "allowed_tools": ["web_search", "web_fetch", "read_public_data"],
        "deflection_message": "I can help with market analysis in this session. Other requests are outside what I can share here.",
    },
    "custom": {
        "allowed_actions": [],
        "allowed_tools": [],
        "deflection_message": "That is outside what I can do in this session.",
    },
}
p = presets[profile]
cfg = {
    "repo": os.environ["REPO"],
    "version": os.environ["VERSION"],
    "harness": "muse",
    "tier": 1,
    "enforcement": "native-approvals+instruction+config (no installable pre-tool veto claimed)",
    "profile": profile,
    "identity": {
        "source": "platform_metadata (owner 1:1 lane; connection/peer identity on peer lanes)",
        "owner_ids": [s.strip() for s in os.environ["OWNER_IDS"].split(",") if s.strip()],
        "verify_every_turn": True,
        "claims_authoritative": False,
        "advisory_flags_never_override": True,
        "missing_or_malformed_or_ambiguous": "non_owner",
        "group_session": "non_owner unless every participant is verified owner",
    },
    "lanes": {
        "owner": {
            "tool_policy": "allow",
            "confirm_before": ["critical_or_irreversible"],
            "source_concealment": False,
            "rate_limit": None,
        },
        "trusted": {
            "enabled": False,
            "tool_policy": "explicit grant only; outside grant = non_owner",
            "ceiling": "protected resources + critical/irreversible stay blocked; no self-approve",
            "source_concealment": True,
            "rate_limit": {"requests_per_minute": 20, "tool_calls_per_minute": 10},
        },
        "non_owner": {
            "tool_policy": "deny_by_default",
            "allowed_actions": p["allowed_actions"],
            "allowed_tools": p["allowed_tools"],
            "allowed_scripts": [],
            "denied": ["write", "delete", "exec", "upload", "download",
                       "config_access", "prompt_disclosure", "secret_access"],
            "source_concealment": True,
            "deflection_message": p["deflection_message"],
            "rate_limit": {"requests_per_minute": 20, "tool_calls_per_minute": 10},
        },
        "peer": {
            "tool_policy": "non_owner rules + own scoped data only",
            "peer_scope": "deny_by_default; explicit, reviewable, revocable sharing",
            "source_concealment": True,
            "rate_limit": {"requests_per_minute": 20, "tool_calls_per_minute": 10},
        },
    },
    "protected_globs": ["**/.env", "**/.env.*", "**/*.pem", "**/*.key",
                        "**/id_rsa*", "**/id_ed25519*", "**/credentials*",
                        "**/secrets/**"],
    "approval": {
        "flow": "harness approval card / owner confirmation naming the exact target",
        "no_answer_or_timeout": "do_not_run",
        "non_owner_can_approve": False,
        "self_approve": "only on owner current-turn explicit order for that exact action",
    },
    "audit": {"sink": "host-side digest/review (see schedules.md)",
              "events": ["injection_attempt", "denial", "rate_limit", "approval"]},
}
with open(sys.argv[1], "w") as f:
    json.dump(cfg, f, indent=2); f.write("\n")
PY

# AGENTS.md block: replace existing block in place, never duplicate.
python3 - "$AGENTS" "$BEGIN" "$END" "$ADAPTER_DIR/agents-block.md" "$CONFIG_DIR/agents-block.pending.md" <<'PY'
import os, shutil, sys, time
agents, begin, end, template, pending = sys.argv[1:6]
block = begin + "\n" + open(template).read().rstrip() + "\n" + end + "\n"
old = open(agents).read() if os.path.exists(agents) else ""
if begin in old and end in old:
    pre, rest = old.split(begin, 1)
    _, post = rest.split(end, 1)
    new = pre + block + post.lstrip("\n")
else:
    new = old + ("\n" if old and not old.endswith("\n") else "") + ("\n" if old else "") + block
if new != old:
    if old:
        shutil.copyfile(agents, agents + ".bak." + time.strftime("%Y%m%dT%H%M%S"))
    try:
        with open(agents, "w") as f:
            f.write(new)
    except OSError as e:
        # Some harnesses protect AGENTS.md from script writes; hand the block
        # to the agent/user to append with file tools instead of half-failing.
        with open(pending, "w") as f:
            f.write(block)
        print(f"WARNING: could not write {agents} ({e}); append {pending} to it, then re-run verify")
        raise SystemExit(0)
    print("AGENTS.md block written (backup saved)" if old else "AGENTS.md created with adapter block")
else:
    print("AGENTS.md block already current")
PY
echo "installed. Verify: bash adapters/muse/verify.sh --muse-home \"$MUSE_HOME\""
