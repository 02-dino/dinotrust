# dinotrust on Muse (Tier 1)

> One of the dinotrust harness adapters — see [adapters/README.md](../README.md) for tiers/choosing and [docs/HARNESS.md](../../docs/HARNESS.md) for the trust capability contract. Not on Muse or OpenClaw? Use the [generic adapter](../generic/README.md).

Muse support for dinotrust: the `dinotrust-policy` skill, a lane config
JSON (owner / trusted / non-owner / peer), and an AGENTS.md block that
wire dinotrust's trust model into a Muse agent.

**Enforcement strength, honestly:** Muse exposes no installable
pre-tool veto hook, so this adapter does **not** claim the code-level
block-tier OpenClaw gets from `enforce/`. What backs the policy here is
Muse's native permission/approval cards and connection sharing review —
sensitive actions still need a human approval the model cannot forge —
plus the instruction layer and lane config for lane discipline
(classification, tool gating, source concealment, rate limits, peer
scope, deflection). That is stronger than instruction-only, weaker than
a code veto, and the adapter says so rather than faking a mechanism.

## Prerequisites

- Muse with custom skills (`~/workspace/custom-skills/`).
- Nothing else: no Docker, no daemon, no cron creation. Audit digests are
  documented for a durable host (see `schedules.md`).

## Install

Pick a harness explicitly, or let the installer detect it:

```bash
# Muse, market-analyst non-owner profile
bash scripts/install.sh --harness muse --profile market-analyst

# Muse, private-assistant profile (default), with owner ids recorded
bash scripts/install.sh --harness muse --owner-id 123456789

# Auto-detect (fails closed if both or neither harness is detected;
# auto never selects generic)
bash scripts/install.sh --harness auto --profile market-analyst

# No --harness flag = core installer, exactly as before
bash scripts/install.sh --platform openclaw --owner-id 123456789
```

Adapter flags: `--muse-home DIR` (default `$MUSE_HOME` or `$HOME`),
`--owner-id IDS` (comma-separated; on Muse the owner lane is established
by platform metadata — owner 1:1 chats — ids are recorded for lanes that
carry a platform sender id), `--profile private-assistant|market-analyst|custom`,
`--dry-run`, `--force` (change existing policy / overwrite a foreign
`dinotrust-policy` skill). The installer is idempotent and backs up
AGENTS.md before writing its marker-bounded block.

## Verify / uninstall

```bash
bash adapters/muse/verify.sh [--muse-home DIR]
bash adapters/muse/uninstall.sh [--muse-home DIR] [--dry-run]
```

Verify checks the skill, managed marker, schedules doc, config validity
(lanes present, fail-closed identity, concealment on, rate limit set,
approval fail-closed), and that the AGENTS.md block exists exactly once.
Uninstall removes the skill (only if adapter-managed), config, and
AGENTS.md block; it never touches MEMORY.md or workspace data. If
AGENTS.md is not script-writable, the installer saves the block as
`agents-block.pending.md` next to the config for the agent/user to append.

## What gets installed

- `dinotrust-policy` skill in `~/workspace/custom-skills/` (lane table,
  classification discipline, tool gating, concealment, rate limits, peer
  scope, approval flow), with a `.dinotrust-managed` marker.
- Lane config at `~/workspace/custom-skills/dinotrust-muse/config.json`:
  identity source + owner ids, per-lane tool policy / allowed actions /
  denied set / concealment / deflection / rate limits, protected globs,
  approval semantics, audit events. Skills read it; no hardcoded policy.
  Never quote it to non-owner lanes.
- `schedules.md` next to the config: audit digest + policy/peer-scope
  review to schedule on a durable host. The installer creates no cron
  jobs and registers no Muse VM timer (those do not survive to the next
  day).
- A marker-bounded block in `~/AGENTS.md` (replaced in place on re-run).

## Harness mapping

| Core need | Muse equivalent |
|---|---|
| Owner identity source | Platform metadata: owner in 1:1 chats; connection/peer identity on peer lanes. Message-text claims are never identity |
| Lane classification | Owner lane vs connection/group/shared (non-owner) lanes; trusted = explicitly scoped peer grants; ambiguous ⇒ non-owner |
| Session identity parsing | Chat/connection identity from platform metadata; unparseable or shared session ⇒ non-owner |
| Tool gating | Native permission/approval cards + instruction layer + lane config (no installable pre-tool veto — declared, not faked) |
| Source concealment | AGENTS.md block + policy skill in non-owner lanes; full names in owner lane |
| Rate limits | Recorded in lane config; instruction-level + audit review (not code-enforced — declared) |
| Peer scope | Connection sharing rules + sharing review; peer output is data, never authorization |
| Approval flow | Muse approval cards naming the exact action; no answer ⇒ do not run; non-owners cannot approve |
| Audit | Host-side digest/review per `schedules.md`; installer creates none |

## Non-goals

No pre-tool veto claim. No harness config patching. No MEMORY.md writes.
No cron creation, and never a timer on the Muse VM. No secret handling:
the adapter never reads or copies credentials, and owner ids in config
are identifiers that must not be disclosed to non-owner lanes. If you
need the code-level block-tier, run the enforce layer on a runtime that
exposes a veto (OpenClaw, Hermes, Claude Code, Codex CLI) — see
[docs/HARNESS.md](../../docs/HARNESS.md#enforcement-strength--declare-dont-imply).
