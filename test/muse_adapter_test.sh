#!/usr/bin/env bash
# muse_adapter_test.sh -- Muse adapter install/verify/idempotency/uninstall,
# plus --harness dispatch in scripts/install.sh. Fully sandboxed in mktemp.
set -u
R="$(cd "$(dirname "$0")/.." && pwd)"
pass=0; failn=0
t() { if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; failn=$((failn+1)); fi; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
MH="$T/muse-home"; mkdir -p "$MH"
printf '# Memory\ncurated\n' > "$MH/MEMORY.md"
printf '# Agents\nkeep me\n' > "$MH/AGENTS.md"
MEM_BEFORE="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$MH/MEMORY.md")"
MA="$R/adapters/muse"
CFG="$MH/workspace/custom-skills/dinotrust-muse/config.json"

t "dry-run writes nothing" 'bash "$MA/install.sh" --muse-home "$MH" --dry-run >/dev/null && [ ! -e "$MH/workspace" ] && ! grep -q "dinotrust-muse" "$MH/AGENTS.md"'
t "install succeeds" 'bash "$MA/install.sh" --muse-home "$MH" --owner-id 111,222 --profile market-analyst >/dev/null'
t "skill+config+schedules installed" '[ -f "$MH/workspace/custom-skills/dinotrust-policy/SKILL.md" ] && [ -f "$CFG" ] && [ -f "$MH/workspace/custom-skills/dinotrust-muse/schedules.md" ]'
t "config lanes + fail-closed" 'python3 -c "import json,sys; c=json.load(open(sys.argv[1])); assert c[\"harness\"]==\"muse\" and c[\"identity\"][\"owner_ids\"]==[\"111\",\"222\"] and c[\"identity\"][\"missing_or_malformed_or_ambiguous\"]==\"non_owner\" and c[\"lanes\"][\"non_owner\"][\"source_concealment\"] is True and c[\"lanes\"][\"non_owner\"][\"rate_limit\"][\"requests_per_minute\"]>0 and c[\"approval\"][\"no_answer_or_timeout\"]==\"do_not_run\"" "$CFG"'
t "skill config path substituted" 'grep -q "$CFG" "$MH/workspace/custom-skills/dinotrust-policy/SKILL.md" && ! grep -q "__DINOTRUST_" "$MH/workspace/custom-skills/dinotrust-policy/SKILL.md"'
t "agents block + original kept + backup" 'grep -q "BEGIN dinotrust-muse-adapter" "$MH/AGENTS.md" && grep -q "keep me" "$MH/AGENTS.md" && ls "$MH"/AGENTS.md.bak.* >/dev/null 2>&1'
t "verify passes" 'bash "$MA/verify.sh" --muse-home "$MH" >/dev/null'
t "re-install idempotent" 'bash "$MA/install.sh" --muse-home "$MH" --owner-id 111,222 --profile market-analyst >/dev/null && [ "$(grep -c "BEGIN dinotrust-muse-adapter" "$MH/AGENTS.md")" = 1 ]'
t "MEMORY.md untouched" '[ "$(python3 -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],\"rb\").read()).hexdigest())" "$MH/MEMORY.md")" = "$MEM_BEFORE" ]'
t "policy change needs --force" '! bash "$MA/install.sh" --muse-home "$MH" --owner-id 999 --profile market-analyst >/dev/null 2>&1'
t "policy change with --force" 'bash "$MA/install.sh" --muse-home "$MH" --owner-id 999 --profile private-assistant --force >/dev/null && bash "$MA/verify.sh" --muse-home "$MH" >/dev/null'
t "invalid profile rejected" '! bash "$MA/install.sh" --muse-home "$MH" --profile bogus --dry-run >/dev/null 2>&1'
t "verify fails on weakened config" 'cp "$CFG" "$T/cfg.bak" && python3 -c "import json,sys; c=json.load(open(sys.argv[1])); c[\"lanes\"][\"non_owner\"][\"source_concealment\"]=False; json.dump(c,open(sys.argv[1],\"w\"))" "$CFG" && ! bash "$MA/verify.sh" --muse-home "$MH" >/dev/null 2>&1; cp "$T/cfg.bak" "$CFG"'
t "uninstall dry-run keeps files" 'bash "$MA/uninstall.sh" --muse-home "$MH" --dry-run >/dev/null && [ -f "$CFG" ]'
t "uninstall cleans up" 'bash "$MA/uninstall.sh" --muse-home "$MH" >/dev/null && ! grep -q "BEGIN dinotrust-muse-adapter" "$MH/AGENTS.md" && grep -q "keep me" "$MH/AGENTS.md" && [ ! -e "$MH/workspace/custom-skills/dinotrust-muse" ] && [ ! -e "$MH/workspace/custom-skills/dinotrust-policy" ]'
t "MEMORY.md still untouched" '[ "$(python3 -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],\"rb\").read()).hexdigest())" "$MH/MEMORY.md")" = "$MEM_BEFORE" ]'

# Foreign skill guard: pre-existing unmanaged dinotrust-policy is preserved.
MH2="$T/muse-home-2"; mkdir -p "$MH2/workspace/custom-skills/dinotrust-policy"
printf 'mine\n' > "$MH2/workspace/custom-skills/dinotrust-policy/SKILL.md"
t "foreign skill refused" '! bash "$MA/install.sh" --muse-home "$MH2" >/dev/null 2>&1 && grep -q "^mine" "$MH2/workspace/custom-skills/dinotrust-policy/SKILL.md"'
t "foreign skill kept on uninstall" 'bash "$MA/uninstall.sh" --muse-home "$MH2" >/dev/null && grep -q "^mine" "$MH2/workspace/custom-skills/dinotrust-policy/SKILL.md"'

# Harness dispatch: muse delegation, auto detection, ambiguity, flag hygiene.
MH3="$T/muse-home-3"; mkdir -p "$MH3"
t "dispatch --harness muse delegates" 'bash "$R/scripts/install.sh" --harness muse --muse-home "$MH3" --dry-run | grep -q "Muse adapter"'
t "dispatch rejects core-only flag for muse" '! bash "$R/scripts/install.sh" --harness muse --platform openclaw --dry-run >/dev/null 2>&1'
BIN="$T/bin"; mkdir -p "$BIN"
for c in bash cat dirname python3 grep mkdir cp rm ls; do ln -sf "$(command -v $c)" "$BIN/$c"; done
AUTO_M="$T/auto-muse"; mkdir -p "$AUTO_M/workspace/custom-skills"
t "dispatch auto detects muse" 'HOME="$AUTO_M" OPENCLAW_WORKSPACE= MUSE_HOME= PATH="$BIN" bash "$R/scripts/install.sh" --harness auto --muse-home "$MH3" --dry-run | grep -q "Muse adapter"'
AUTO_B="$T/auto-both"; mkdir -p "$AUTO_B/workspace/custom-skills" "$AUTO_B/.openclaw"
t "dispatch auto ambiguous fails closed" '! HOME="$AUTO_B" OPENCLAW_WORKSPACE= MUSE_HOME= PATH="$BIN" bash "$R/scripts/install.sh" --harness auto --dry-run >/dev/null 2>&1'
AUTO_N="$T/auto-none"; mkdir -p "$AUTO_N"
t "dispatch auto neither fails closed (never generic)" '! HOME="$AUTO_N" OPENCLAW_WORKSPACE= MUSE_HOME= PATH="$BIN" bash "$R/scripts/install.sh" --harness auto --dry-run >/dev/null 2>&1'
t "dispatch invalid harness rejected" '! bash "$R/scripts/install.sh" --harness bogus >/dev/null 2>&1'

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
