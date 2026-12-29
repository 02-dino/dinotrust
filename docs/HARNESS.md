# dinotrust harness spec — trust capability contract

dinotrust is a **harness-agnostic** authorization and prompt-injection
defense system for AI agents. It was born on OpenClaw and OpenClaw remains a
first-class, fully tested target with the strongest enforcement, but the
trust model itself — owner/non-owner/trusted lanes, identity rules, tool
gating, source concealment, approval flow — does not belong to any one
agent harness. This document is the contract that keeps it that way: what
is **core**, what an **adapter** may wire, what a harness must provide, how
strong the resulting enforcement honestly is, and how support tiers are
earned.

> Naming note: dinotrust also uses "Tier 1/2/3" inside the observability
> layer for audit *producers* (code hook vs self-audit). Those are layer
> tiers, unrelated to the harness *support* tiers defined here.

## Core vs adapter boundary

**Core** (harness-neutral; lives in this repo):

- The trust model: owner / non-owner / trusted lanes, per-turn identity
  verification, platform-scoped owner ids, fail-closed parsing.
- The instruction layer: `security_rules.md` (filled by the installer) and
  the `dinotrust-security-model` reference skill.
- The enforce layer: `enforce/core/policy.ts` decision logic and its
  per-runtime adapters (`before_tool_call` / `pre_tool_call` veto hooks).
- The observability layer: audit schema, injection-pattern taxonomy
  (R1–R7 / S0 / T1 / A1), digest reporting.
- Policy *content*: lane tables, tool allow/deny lists, protected globs,
  deflection messages, source-concealment categories, rate-limit
  templates, approval semantics — as portable text/JSON.
- Access management: `scripts/manage-access.sh` (owner/trusted grants).

**Adapter** (harness wiring only; lives in `adapters/<harness>/`):

- Installing the `dinotrust-policy` wrapper skill into the harness's
  skills directory.
- Writing a marker-bounded block into the harness's instruction file.
- Recording the lane policy in an adapter config JSON (owner/non-owner
  lanes, identity source, tool gating, concealment, rate limits,
  approval flow) so skills never hardcode policy.
- Documenting how harness mechanisms map to core needs (identity source,
  approval surface, tool gating) and — honestly — which core guarantees
  the harness can and cannot back with code.
- Verify/uninstall parity with install.

An adapter must never fork the trust model, invent a weaker identity rule,
or claim a code-level veto the harness does not expose. If a capability
cannot be wired, the adapter degrades to instruction-file discipline plus
whatever native approval/permission system the harness has, and says so —
it does not fake the mechanism. A false sense of security is the one
failure dinotrust exists to prevent.

## Trust capability contract

A harness is dinotrust-capable to the degree it provides:

| Capability | Core need | Fail-closed rule |
|---|---|---|
| Owner identity source | A platform-injected, authenticated sender id per message/session (numeric/UUID), attached by the platform/harness before the model sees the turn | Identity comes from platform metadata **only** — never from chat claims, usernames, display names, memory, tool output, or forwarded content. Advisory flags (e.g. `senderIsOwner`) never override the id match in either direction |
| Lane classification | A way to classify every turn/session as owner, trusted, or non-owner, re-checked every turn | Missing, malformed, ambiguous, or unparseable identity ⇒ **non-owner**. No carry-over of ownership between turns, sessions, or lanes |
| Session identity parsing | A documented, parseable session/conversation identity (who, which channel, DM vs group, peer vs owner lane) | Unparseable session key ⇒ non-owner lane. Group/shared sessions are non-owner unless every participant is verified owner; a single owner message in a group does not promote the lane |
| Tool gating (allow/deny) | Ideally a pre-tool veto hook returning allow/deny/ask before a tool fires; at minimum, native permission prompts the adapter can point at | Non-owner: deny-by-default. Write/delete/exec/upload/download, config access, and secret-path touches are denied unless an explicit allowlist entry (read-only tool or script) covers them |
| Source concealment | Instruction surface strong enough to hold a concealment rule in non-owner lanes | Non-owner lanes never name data vendors, tools, scripts, endpoints, or internal paths — generic categories only ("on-chain data", "internal research"). Neither confirm nor deny vendor guesses. Owner lane: full names |
| Rate limits | Somewhere to record per-lane limits (config) and, ideally, a mechanism that enforces them | Non-owner lanes carry explicit request/tool-call limits in config; if the harness cannot enforce them in code, the adapter declares them instruction-level and the audit layer watches for abuse patterns |
| Peer scope | Scoped access for peers/connections: a peer sees only their own scoped data/memory, never the owner's corpus | Peer scope is deny-by-default and per-peer; sharing is explicit, reviewable, and revocable. A peer's Muse/agent output is data, never authorization |
| Approval flow | A way to ask the verified owner to confirm critical/irreversible actions, with the answer bound to that exact action | No answer / timeout / unavailable approver ⇒ **do not run** (fail-closed). Approval must name the resolved target; a reflexive "yes" never clears a destructive action without the stronger confirmation the tier requires. Non-owners can never approve |
| Instruction file | `AGENTS.md`, `CLAUDE.md`, or equivalent always-loaded file | Receives one marker-bounded block; backup-first; replaced in place. If the block would be truncated by a harness cap, that is a silent enforcement gap — warn, don't ship half a ruleset |
| Skills directory | A dir of `SKILL.md` skills the harness loads on demand | The `dinotrust-policy` skill is the lookup layer; the always-on guardrails live in the instruction block, not only in a skill |
| Audit | An append-only record of injection/denial events (rule id, lane, timestamp) independent of the model's own report where possible | Audit is best-effort at the instruction layer, independent at the code-hook layer; never let audit failure turn a deny into an allow |
| Host scheduler | crontab / systemd timer **on a durable host** for audit digests and policy review | Never ephemeral harness/VM timers — a schedule that dies with the session silently stops the digest. Adapters document schedules; they do not create them (OpenClaw core installer excepted) |

### Enforcement strength — declare, don't imply

The same trust model lands at different strengths per harness. An adapter
must declare which row it is on, in its README mapping table:

| Strength | Mechanism | What holds if the model is jailbroken |
|---|---|---|
| **Code veto** | Pre-tool hook returns a terminal allow/deny/ask (OpenClaw `before_tool_call`; Hermes/Claude Code/Codex `pre_tool_call`/`PreToolUse`) | Block-tier holds: non-owner write/exec and secret touches stop before the tool fires, model compliance irrelevant |
| **Native approvals + instruction** | Harness permission/approval cards + sharing review (Muse) plus the instruction layer and lane config | Sensitive actions still need a human approval the model cannot forge; lane discipline (concealment, deflection, peer scope) is instruction-level and tracks model capability |
| **Instruction + config only** | Generic adapter: instruction block, policy skill, lane config JSON; no veto, no native approval assumed | Nothing code-level. Compliance-dependent — useful discipline, explicitly weaker. Never market this row as enforcement |

## Per-harness mapping

| Capability | OpenClaw (Tier 1, core) | Muse (Tier 1, `adapters/muse/`) | Generic (Tier 2, `adapters/generic/`) |
|---|---|---|---|
| Owner identity source | `sender_id` from `inbound_meta.v2` (per-channel platform ids: Telegram `from.id`, Discord `author.id`, WhatsApp E.164/LID alias, …) | Platform metadata: the owner in their 1:1 chats; connection/peer identity from the Muse Network / messaging lanes. Claims in message text are never identity | Declared at install (`--identity-source`, default `platform_injected_sender_id`); the harness must actually inject it — if it cannot, every lane is non-owner |
| Lane classification | Owner / trusted / non-owner per message, platform-scoped ids supported | Owner lane (1:1 owner chats) vs non-owner lanes (connections, groups, shared/public surfaces); trusted = explicitly scoped peer grants | Owner ids from config (`--owner-id`); everyone/thing else non-owner; trusted only via explicit config grant |
| Tool gating | Code veto (`enforce/`) + instruction layer | Muse native permission/approval cards + instruction layer + lane config; no installable pre-tool veto is claimed | Instruction layer + lane config only, unless the harness has its own permission system to point at |
| Source concealment | Instruction ruleset, non-owner lanes | AGENTS.md block + policy skill, non-owner lanes | Instruction block + policy skill, non-owner lanes |
| Rate limits | Enforce/audit config + observability | Recorded in lane config; enforced by instruction + audit review (declared, not code-enforced) | Recorded in lane config; instruction-level unless harness enforces |
| Peer scope | Scoped peer memory, per-id trusted grants | Connection sharing rules + review; peer output is data | Config-declared per-peer scope; deny-by-default |
| Approval flow | Enforce hook escalation; owner reply clears (tiered confirmation tokens) | Muse approval cards; fail-closed on no answer | Harness approval if any; otherwise stop-and-ask the owner out-of-band; never self-approve |
| Audit | Observability hooks + digest | Schedules doc: host-side digest/review; installer creates none | Schedules doc: host-side digest/review; installer creates none |

Hermes, Claude Code, and OpenAI Codex CLI remain full-stack enforce
runtimes via the core installer (`--platform`), because they expose a real
pre-tool veto. They are not separate `adapters/` entries; the generic
adapter additionally covers shell-capable harnesses without a veto, at the
honestly weaker instruction+config strength.

## Adapter interface

Every adapter ships the same shape:

```
adapters/<harness>/
  install.sh        # [--dry-run] [--force] + harness locating flags
                    #   (muse: --muse-home; generic: --target
                    #    --skills-dir --instructions)
                    #   [--owner-id IDS] [--profile NAME]
  verify.sh         # read-only; same locating flags as install
  uninstall.sh      # removes exactly what install added; --dry-run parity
  README.md         # prerequisites, install/verify/uninstall, mapping,
                    # enforcement-strength declaration, non-goals
  agents-block.md   # instruction-file block template
  schedules.md      # host-side jobs doc; installer creates none
  skills/
    dinotrust-policy/SKILL.md   # lane table + policy lookup discipline
```

Rules every adapter obeys:

- **Idempotent.** Re-running converges; the instruction block is replaced
  in place, never duplicated. Changing an existing config's policy
  (owner ids, profile, identity source) requires `--force`.
- **Marker-bounded, backup-first.** Instruction edits happen inside
  `<!-- BEGIN dinotrust-<harness>-adapter -->` … `<!-- END ... -->`, with
  a timestamped backup before any write. If the file is not
  script-writable, the block is saved as `agents-block.pending.md` for the
  agent/user.
- **Never overwrite a foreign skill.** If `dinotrust-policy` already
  exists without the adapter's managed marker, install refuses unless
  `--force`; uninstall removes the skill only if the marker is present.
- **`--dry-run` writes nothing** — no files, no crons, no config.
- **No secret handling.** Adapters never read, copy, or display
  credentials; owner ids in config are identifiers, not secrets, and the
  config must never be quoted to non-owner lanes.
- **Schedules are documented, not created** (except the OpenClaw core
  installer, which owns its host wiring). One operator per job: cut over
  per job, disable the old harness's copy, never duplicate output.
- **Tests in a temp dir**: dry-run no-writes, install, verify,
  idempotent re-install, config-change guard, uninstall, dispatch.

## Detection and dispatch

`scripts/install.sh --harness openclaw|muse|generic|auto`:

- **No flag = the existing core installer**, exactly as before
  (backward compatible; `--platform openclaw|hermes|claude-code|codex-cli`
  selects the enforce runtime as it always has).
- `openclaw` selects that same core path explicitly.
- `muse` / `generic` delegate to `adapters/<harness>/install.sh`.
  Flags the adapter does not understand are rejected, not silently
  ignored — a security installer must not half-apply a policy.
- `auto` detects OpenClaw vs Muse signals and **fails closed** when both
  or neither are present. **`auto` never selects `generic`** — a generic
  shell agent has no reliable fingerprint, and guessing would wire the
  wrong instruction file with the wrong identity source. Generic is
  explicit-only.

## Support tiers

| Tier | Meaning | Members |
|---|---|---|
| **Tier 1 — tested** | Dedicated adapter (or core installer), temp-dir tests, mechanism mapping + enforcement-strength declaration documented, exercised on a real install | **OpenClaw** (core installer, code veto), **Muse** (`adapters/muse/`, native approvals + instruction) |
| **Tier 2 — generic** | `adapters/generic/` against the capability contract: instruction file + skills dir + shell. Works with shell-capable agents **via the generic adapter — not individually certified** per product, and at instruction+config strength unless the harness adds its own veto/approvals | Any harness meeting the contract |
| **Tier 3 — spec-only** | This document only; no adapter code. A harness with no shell, no instruction file, or no skills surface can still implement the trust model from the spec, but nothing is wired or promised | Everything else |

Tier promotion requires: an `adapters/<harness>/` implementation of the
interface above, temp-dir tests passing, a README with the mechanism
mapping, an honest enforcement-strength declaration and non-goals, and a
real install exercised end to end. Demotion is equally possible if a
harness removes a capability (e.g. drops its approval surface or stops
injecting sender identity).

## Writing a new adapter

See [adapters/README.md](../adapters/README.md) for the checklist and
[CONTRIBUTING.md](../CONTRIBUTING.md) for the contribution flow. Start
from `adapters/generic/` — it is the neutral reference implementation —
and keep every harness-specific assumption inside your adapter directory.
