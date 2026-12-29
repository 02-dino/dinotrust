#!/usr/bin/env bash
# dinotrust generic adapter installer (Tier 2, see docs/HARNESS.md).
# For any shell-capable agent harness that reads an instruction file
# (AGENTS.md / CLAUDE.md / ...) and a skills directory. Installs the
# dinotrust-policy skill + lane config + a marker-bounded instruction
# block. Enforcement strength: instruction + config only, unless the
# harness adds its own veto/approval system — this adapter never claims
# a code-level block-tier it cannot wire. It does NOT patch harness
# config, register crons/timers, or touch MEMORY.md. Idempotent.
# Generic is explicit-only: --harness auto never selects it.
set -euo pipefail

REPO="dinotrust"
ADAPTER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$ADAPTER_DIR/../.." && pwd)"
VERSION="$(cat "$REPO_DIR/VERSION" 2>/dev/null || echo unknown)"
TARGET="$PWD"; SKILLS_DIR=""; INSTRUCTIONS="AGENTS.md"
OWNER_IDS=""; PROFILE="private-assistant"
IDENTITY_SOURCE="platform_injected_sender_id"
DRY_RUN=0; FORCE=0

usage() {
  cat <<EOF
Usage: bash adapters/generic/install.sh [--target DIR]
         [--skills-dir DIR] [--instructions FILE]
         [--owner-id IDS] [--profile NAME] [--identity-source NAME]
         [--dry-run] [--force]

  --target DIR       Harness home/project dir (default: current directory).
                     Default skills dir and relative --instructions resolve here.
  --skills-dir DIR   Where the policy skill + config go
                     (default: <target>/skills). Point at your harness's
                     skills dir, e.g. .claude/skills.
  --instructions FILE
                     Instruction file to receive the marker block
                     (default: AGENTS.md in --target; CLAUDE.md etc. work).
                     Relative paths resolve against --target. MEMORY.md is
                     refused: the generic adapter never writes MEMORY.md.
  --owner-id IDS     Owner platform sender id(s), comma-separated. Scope
                     with id@platform (e.g. 123@telegram). Without ids,
                     every lane classifies non-owner (fail-closed).
  --profile NAME     Non-owner preset: private-assistant (default) |
                     market-analyst | custom
  --identity-source NAME
                     The platform-injected identity field your harness
                     attaches per turn (default:
                     platform_injected_sender_id). It must be attached by
                     the platform, never user-supplied; claims, usernames,
                     and display names are never identity.
  --dry-run          Print the plan, write nothing
  --force            Allow changing existing policy / overwriting a
                     foreign dinotrust-policy skill
EOF
}
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2 ;;
    --skills-dir) SKILLS_DIR="${2:-}"; shift 2 ;;
    --instructions) INSTRUCTIONS="${2:-}"; shift 2 ;;
    --owner-id) OWNER_IDS="${2:-}"; shift 2 ;;
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --identity-source) IDENTITY_SOURCE="${2:-}"; shift 2 ;;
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
case "$(basename "$INSTRUCTIONS")" in
  MEMORY.md) echo "refusing --instructions MEMORY.md: generic adapter never writes MEMORY.md (see docs/HARNESS.md)" >&2; exit 2 ;;
esac
[ -n "$IDENTITY_SOURCE" ] || { echo "--identity-source must name the platform-injected identity field" >&2; exit 2; }

mkdir -p "$TARGET" 2>/dev/null || true
TARGET="$(cd "$TARGET" && pwd)"
[ -n "$SKILLS_DIR" ] || SKILLS_DIR="$TARGET/skills"
case "$SKILLS_DIR" in /*) : ;; *) SKILLS_DIR="$TARGET/$SKILLS_DIR" ;; esac
case "$INSTRUCTIONS" in /*) INSTR="$INSTRUCTIONS" ;; *) INSTR="$TARGET/$INSTRUCTIONS" ;; esac

SKILL_DEST="$SKILLS_DIR/dinotrust-policy"
CONFIG_DIR="$SKILLS_DIR/$REPO-generic"
CONFIG="$CONFIG_DIR/config.json"
BEGIN="<!-- BEGIN $REPO-generic-adapter -->"
END="<!-- END $REPO-generic-adapter -->"

echo "$REPO generic adapter v$VERSION (Tier 2: instruction + lane config; no code veto claimed)"
echo "  profile:         $PROFILE"
echo "  owner-ids:       ${OWNER_IDS:-(none — every lane non-owner, fail-closed)}"
echo "  identity-source: $IDENTITY_SOURCE"
echo "  target:          $TARGET"
echo "  skill:           $SKILL_DEST/SKILL.md"
echo "  config:          $CONFIG"
echo "  instructions:    $INSTR (marker-bounded block, backup first)"
echo "  schedules:       $CONFIG_DIR/schedules.md (doc only; no cron jobs created)"
if [ "$DRY_RUN" = 1 ]; then echo "dry-run: nothing written"; exit 0; fi

if [ -f "$CONFIG" ] && [ "$FORCE" != 1 ]; then
  if ! OWNER_IDS="$OWNER_IDS" PROFILE="$PROFILE" IDENTITY_SOURCE="$IDENTITY_SOURCE" python3 - "$CONFIG" <<'PY'
import json, os, sys
c = json.load(open(sys.argv[1]))
want_ids = [s.strip() for s in os.environ["OWNER_IDS"].split(",") if s.strip()]
ok = (c.get("identity", {}).get("owner_ids", []) == want_ids
      and c.get("profile") == os.environ["PROFILE"]
      and c.get("identity", {}).get("source") == os.environ["IDENTITY_SOURCE"])
sys.exit(0 if ok else 1)
PY
  then
    echo "existing config has different owner-ids/profile/identity-source; re-run with --force to change policy" >&2; exit 1
  fi
fi
if [ -e "$SKILL_DEST/SKILL.md" ] && [ ! -e "$SKILL_DEST/.dinotrust-managed" ] && [ "$FORCE" != 1 ]; then
  echo "refusing to overwrite foreign skill at $SKILL_DEST (no .dinotrust-managed marker); re-run with --force" >&2; exit 1
fi

mkdir -p "$SKILL_DEST" "$CONFIG_DIR" "$(dirname "$INSTR")"
CONFIG="$CONFIG" python3 - "$ADAPTER_DIR/skills/dinotrust-policy/SKILL.md" "$SKILL_DEST/SKILL.md" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
body = open(src).read().replace("__DINOTRUST_CONFIG__", os.environ["CONFIG"]).replace("__DINOTRUST_HARNESS__", "generic")
open(dst, "w").write(body)
PY
printf 'managed by dinotrust generic adapter v%s\n' "$VERSION" > "$SKILL_DEST/.dinotrust-managed"
cp "$ADAPTER_DIR/schedules.md" "$CONFIG_DIR/schedules.md"

REPO="$REPO" VERSION="$VERSION" PROFILE="$PROFILE" OWNER_IDS="$OWNER_IDS" \
IDENTITY_SOURCE="$IDENTITY_SOURCE" TARGET="$TARGET" SKILLS_DIR="$SKILLS_DIR" \
INSTR="$INSTR" python3 - "$CONFIG" <<'PY'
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
    "harness": "generic",
    "tier": 2,
    "enforcement": "instruction+config only (no code veto claimed; harness approvals/veto, if any, are additive)",
    "profile": profile,
    "target": os.environ["TARGET"],
    "skills_dir": os.environ["SKILLS_DIR"],
    "instructions": os.environ["INSTR"],
    "identity": {
        "source": os.environ["IDENTITY_SOURCE"],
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
        "flow": "harness approval if any, else stop-and-ask the verified owner naming the exact target",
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

# Instruction block: replace existing block in place, never duplicate.
CONFIG="$CONFIG" python3 - "$INSTR" "$BEGIN" "$END" "$ADAPTER_DIR/agents-block.md" "$CONFIG_DIR/agents-block.pending.md" <<'PY'
import os, shutil, sys, time
instr, begin, end, template, pending = sys.argv[1:6]
body = open(template).read().rstrip().replace("__DINOTRUST_CONFIG__", os.environ["CONFIG"])
block = begin + "\n" + body + "\n" + end + "\n"
old = open(instr).read() if os.path.exists(instr) else ""
if begin in old and end in old:
    pre, rest = old.split(begin, 1)
    _, post = rest.split(end, 1)
    new = pre + block + post.lstrip("\n")
else:
    new = old + ("\n" if old and not old.endswith("\n") else "") + ("\n" if old else "") + block
if new != old:
    if old:
        shutil.copyfile(instr, instr + ".bak." + time.strftime("%Y%m%dT%H%M%S"))
    try:
        with open(instr, "w") as f:
            f.write(new)
    except OSError as e:
        with open(pending, "w") as f:
            f.write(block)
        print(f"WARNING: could not write {instr} ({e}); append {pending} to it, then re-run verify")
        raise SystemExit(0)
    print("instruction block written (backup saved)" if old else "instruction file created with adapter block")
else:
    print("instruction block already current")
PY
echo "installed. Verify: bash adapters/generic/verify.sh --target \"$TARGET\" --skills-dir \"$SKILLS_DIR\" --instructions \"$INSTR\""
