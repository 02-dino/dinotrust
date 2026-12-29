# dinotrust on any shell-capable harness (generic adapter, Tier 2)

The generic adapter wires dinotrust's trust model into an agent harness
that has three things: a shell, an always-loaded instruction file
(`AGENTS.md`, `CLAUDE.md`, or equivalent), and a skills directory of
`SKILL.md` files. That covers shell-capable agents generally **via this
one adapter — they are not individually certified**. See
[docs/HARNESS.md](../../docs/HARNESS.md) for the trust capability contract
and tier definitions.

**Enforcement strength, honestly:** instruction + lane config only. This
adapter installs no pre-tool veto and assumes no native approval system,
so lane discipline is compliance-dependent and tracks model capability.
If your harness has its own permission/approval system, keep it on — it
is additive. If you need the code-level block-tier, run the enforce
layer on a runtime that exposes a veto (OpenClaw, Hermes, Claude Code,
Codex CLI via the core installer), or the Muse adapter where native
approval cards back the policy. Never describe a generic install as
code-enforced.

One hard prerequisite: your harness must attach a **platform-injected
identity** to each turn (sender id / authenticated session identity).
Without it there is nothing to classify, and every lane correctly
classifies non-owner (fail-closed) — the adapter will not invent
identity from usernames or chat claims.

## Install

Generic is **explicit-only** — `--harness auto` never selects it:

```bash
# Claude Code-style layout as an example
bash scripts/install.sh --harness generic \
  --target /path/to/project \
  --skills-dir /path/to/project/.claude/skills \
  --instructions CLAUDE.md \
  --owner-id 123456789 --profile market-analyst

# Defaults: --target $PWD, --skills-dir <target>/skills,
# --instructions AGENTS.md, --profile private-assistant
bash scripts/install.sh --harness generic --owner-id 123456789

# Preview first (writes nothing)
bash scripts/install.sh --harness generic --owner-id 123456789 --dry-run
```

Flags: `--target DIR`, `--skills-dir DIR`, `--instructions FILE`
(relative = against `--target`; `MEMORY.md` is refused), `--owner-id IDS`
(comma-separated, `id@platform` scoping supported; omitted = every lane
non-owner), `--profile private-assistant|market-analyst|custom`,
`--identity-source NAME` (the platform-injected identity field, default
`platform_injected_sender_id`), `--dry-run`, `--force` (change existing
policy / overwrite a foreign `dinotrust-policy` skill). The installer is
idempotent and backs up the instruction file before writing its
marker-bounded block. If the instruction file is not script-writable,
the block is saved as `agents-block.pending.md` next to the config.

## Verify / uninstall

```bash
bash adapters/generic/verify.sh --target DIR --skills-dir DIR --instructions FILE
bash adapters/generic/uninstall.sh --target DIR --skills-dir DIR --instructions FILE [--dry-run]
```

Verify checks the skill, managed marker, schedules doc, config validity
(lanes, fail-closed identity, concealment, rate limit, approval), and
that the instruction block exists exactly once. Uninstall removes the
skill (only if adapter-managed), config, and instruction block; it never
touches MEMORY.md or workspace data.

## What gets installed

- `dinotrust-policy` skill in `--skills-dir` (lane table, classification
  discipline, tool gating, concealment, rate limits, peer scope,
  approval flow), with a `.dinotrust-managed` marker.
- Lane config at `<skills-dir>/dinotrust-generic/config.json`: identity
  source + owner ids, per-lane tool policy / allowed actions / denied
  set / concealment / deflection / rate limits, protected globs,
  approval semantics, audit events. Never quote it to non-owner lanes.
- `schedules.md` next to the config: audit digest + policy/peer-scope
  review for a durable host. The installer creates no cron jobs.
- A marker-bounded block in the instruction file (replaced in place on
  re-run, backup first).

## Capability mapping

| Core need | Generic equivalent |
|---|---|
| Owner identity source | `--identity-source` field the harness injects per turn; claims/usernames never identity |
| Lane classification | Config owner ids (platform-scoped ok); ambiguous/missing ⇒ non-owner; group ⇒ non-owner unless all verified owner |
| Session identity parsing | Harness session/conversation identity; unparseable ⇒ non-owner |
| Tool gating | Instruction layer + lane config deny-by-default; harness permission system if it has one (additive) |
| Source concealment | Instruction block + policy skill in non-owner lanes |
| Rate limits | Recorded in lane config; instruction-level unless harness enforces (declared) |
| Peer scope | Config-declared per-peer scope; deny-by-default |
| Approval flow | Harness approval if any; else stop-and-ask the verified owner; no answer ⇒ do not run |
| Audit | Host-side digest/review per `schedules.md`; installer creates none |

## Non-goals

No code-veto claim. No harness config patching. No MEMORY.md rewrite —
the installer even refuses `--instructions MEMORY.md`. No cron creation,
never a schedule on an ephemeral harness timer. No secret handling.
Per-product certification is out of scope for Tier 2: if a harness needs
dedicated wiring (or grows a real pre-tool veto), it graduates via its
own adapter — see [adapters/README.md](../README.md).
