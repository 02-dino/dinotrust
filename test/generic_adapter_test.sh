#!/usr/bin/env bash
# generic_adapter_test.sh -- generic (Tier 2) adapter install/verify/
# idempotency/uninstall, plus --harness dispatch incl. auto-never-generic.
# Fully sandboxed in mktemp.
set -u
R="$(cd "$(dirname "$0")/.." && pwd)"
pass=0; failn=0
t() { if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; failn=$((failn+1)); fi; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
TG="$T/project"; mkdir -p "$TG"
printf '# Memory\ncurated\n' > "$TG/MEMORY.md"
printf '# Project instructions\nkeep me\n' > "$TG/CLAUDE.md"
MEM_BEFORE="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TG/MEMORY.md")"
GA="$R/adapters/generic"
ARGS="--target $TG --skills-dir $TG/.claude/skills --instructions CLAUDE.md"
CFG="$TG/.claude/skills/dinotrust-generic/config.json"

t "dry-run writes nothing" 'bash "$GA/install.sh" $ARGS --owner-id 111 --dry-run >/dev/null && [ ! -e "$TG/.claude" ] && ! grep -q "dinotrust-generic" "$TG/CLAUDE.md"'
t "install succeeds" 'bash "$GA/install.sh" $ARGS --owner-id 111@telegram,222 --profile market-analyst --identity-source sender_id >/dev/null'
t "skill+config+schedules installed" '[ -f "$TG/.claude/skills/dinotrust-policy/SKILL.md" ] && [ -f "$CFG" ] && [ -f "$TG/.claude/skills/dinotrust-generic/schedules.md" ]'
t "config lanes + identity source" 'python3 -c "import json,sys; c=json.load(open(sys.argv[1])); assert c[\"harness\"]==\"generic\" and c[\"tier\"]==2 and c[\"identity\"][\"source\"]==\"sender_id\" and c[\"identity\"][\"owner_ids\"]==[\"111@telegram\",\"222\"] and c[\"identity\"][\"claims_authoritative\"] is False and c[\"lanes\"][\"peer\"][\"source_concealment\"] is True" "$CFG"'
t "instruction block + original kept + backup" 'grep -q "BEGIN dinotrust-generic-adapter" "$TG/CLAUDE.md" && grep -q "keep me" "$TG/CLAUDE.md" && ls "$TG"/CLAUDE.md.bak.* >/dev/null 2>&1'
t "verify passes" 'bash "$GA/verify.sh" $ARGS >/dev/null'
t "re-install idempotent" 'bash "$GA/install.sh" $ARGS --owner-id 111@telegram,222 --profile market-analyst --identity-source sender_id >/dev/null && [ "$(grep -c "BEGIN dinotrust-generic-adapter" "$TG/CLAUDE.md")" = 1 ]'
t "MEMORY.md untouched" '[ "$(python3 -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],\"rb\").read()).hexdigest())" "$TG/MEMORY.md")" = "$MEM_BEFORE" ]'
t "policy change needs --force" '! bash "$GA/install.sh" $ARGS --owner-id 999 --profile market-analyst --identity-source sender_id >/dev/null 2>&1'
t "identity-source change needs --force" '! bash "$GA/install.sh" $ARGS --owner-id 111@telegram,222 --profile market-analyst --identity-source other_field >/dev/null 2>&1'
t "policy change with --force" 'bash "$GA/install.sh" $ARGS --owner-id 999 --force >/dev/null && bash "$GA/verify.sh" $ARGS >/dev/null'
t "instructions MEMORY.md refused" '! bash "$GA/install.sh" --target "$TG" --instructions MEMORY.md >/dev/null 2>&1'
t "uninstall dry-run keeps files" 'bash "$GA/uninstall.sh" $ARGS --dry-run >/dev/null && grep -q "BEGIN dinotrust-generic-adapter" "$TG/CLAUDE.md"'
t "uninstall cleans up" 'bash "$GA/uninstall.sh" $ARGS >/dev/null && ! grep -q "BEGIN dinotrust-generic-adapter" "$TG/CLAUDE.md" && grep -q "keep me" "$TG/CLAUDE.md" && [ ! -e "$TG/.claude/skills/dinotrust-generic" ] && [ ! -e "$TG/.claude/skills/dinotrust-policy" ]'
t "MEMORY.md still untouched" '[ "$(python3 -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],\"rb\").read()).hexdigest())" "$TG/MEMORY.md")" = "$MEM_BEFORE" ]'

# Defaults: --target only, AGENTS.md + skills/ under it; no owner ids = fail-closed.
TG2="$T/defaults"; mkdir -p "$TG2"
t "defaults install+verify (no owner ids)" 'bash "$GA/install.sh" --target "$TG2" >/dev/null && bash "$GA/verify.sh" --target "$TG2" >/dev/null && [ -f "$TG2/AGENTS.md" ] && python3 -c "import json,sys; c=json.load(open(sys.argv[1])); assert c[\"identity\"][\"owner_ids\"]==[]" "$TG2/skills/dinotrust-generic/config.json"'

# Harness dispatch: generic delegation, auto never selects generic.
t "dispatch --harness generic delegates" 'bash "$R/scripts/install.sh" --harness generic --target "$TG" --dry-run | grep -q "generic adapter"'
t "dispatch rejects core-only flag for generic" '! bash "$R/scripts/install.sh" --harness generic --platform openclaw --dry-run >/dev/null 2>&1'
BIN="$T/bin"; mkdir -p "$BIN"
for c in bash cat dirname python3 grep mkdir cp rm ls; do ln -sf "$(command -v $c)" "$BIN/$c"; done
AUTO_N="$T/auto-none"; mkdir -p "$AUTO_N"
t "dispatch auto neither fails closed (never generic)" '! HOME="$AUTO_N" OPENCLAW_WORKSPACE= MUSE_HOME= PATH="$BIN" bash "$R/scripts/install.sh" --harness auto --target "$TG" --dry-run >/dev/null 2>&1'
AUTO_B="$T/auto-both"; mkdir -p "$AUTO_B/workspace/custom-skills" "$AUTO_B/.openclaw"
t "dispatch auto ambiguous fails closed (never generic)" '! HOME="$AUTO_B" OPENCLAW_WORKSPACE= MUSE_HOME= PATH="$BIN" bash "$R/scripts/install.sh" --harness auto --target "$TG" --dry-run >/dev/null 2>&1'
t "dispatch invalid harness rejected" '! bash "$R/scripts/install.sh" --harness bogus >/dev/null 2>&1'

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
