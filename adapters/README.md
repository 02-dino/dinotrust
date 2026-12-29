# dinotrust adapters

dinotrust core is harness-agnostic (see [docs/HARNESS.md](../docs/HARNESS.md)
for the core/adapter boundary and the trust capability contract). An
adapter wires that core — lane classification, tool gating, source
concealment, rate limits, peer scope, approval flow — into one agent
harness: a `dinotrust-policy` skill, a marker-bounded instruction-file
block, and a lane config JSON. Adapters declare their enforcement
strength honestly; none of them fakes a code-level veto the harness does
not expose.

## Support tiers

| Tier | Adapter | Harness | Enforcement strength |
|---|---|---|---|
| 1 — tested | core installer (`scripts/install.sh`, no `--harness` flag) | OpenClaw (+ Hermes / Claude Code / Codex CLI enforce runtimes via `--platform`) | **Code veto**: pre-tool hook block-tier + instruction layer + audit |
| 1 — tested | [`muse/`](muse/README.md) | Muse | **Native approvals + instruction + lane config**: approval cards/sharing review back the policy; no installable veto claimed |
| 2 — generic | [`generic/`](generic/README.md) | Any shell-capable agent with an instruction file + skills dir | **Instruction + lane config only**: compliance-dependent, not individually certified per product |
| 3 — spec-only | — | Everything else | [docs/HARNESS.md](../docs/HARNESS.md) only; nothing wired or promised |

## Choosing

- **OpenClaw / Hermes / Claude Code / Codex CLI** →
  `bash scripts/install.sh --platform <runtime> --owner-id <ids>`
  (no `--harness` flag, unchanged). This is the only path that installs
  the code-level enforce layer.
- **Muse** → `bash scripts/install.sh --harness muse --profile <preset>`
  (add `--owner-id` to record sender ids for lanes that carry them).
- **Anything else with a shell, an instruction file, a skills dir, and a
  platform-injected sender identity** →
  `bash scripts/install.sh --harness generic --owner-id <ids> --target <harness-home> --skills-dir <skills> --instructions <AGENTS.md|CLAUDE.md|...>`
- **Not sure** → `--harness auto` detects OpenClaw vs Muse and fails
  closed if ambiguous. It never guesses `generic`; generic is
  explicit-only, because wiring the wrong instruction file with the
  wrong identity source is a security bug, not a convenience.

Muse and generic adapters install policy surface only: no harness config
patching, no cron creation, no MEMORY.md writes, no secret handling.
Schedules (audit digest, policy review) are documented for a durable
host in each adapter's `schedules.md`.

## Writing a new adapter

Copy `generic/` as the neutral reference and satisfy the interface in
[docs/HARNESS.md](../docs/HARNESS.md#adapter-interface). See
[CONTRIBUTING.md](../CONTRIBUTING.md) for the full contribution flow.

- [ ] `install.sh` — locating flags, `--dry-run` (writes nothing),
      `--force` (policy change / foreign-skill overwrite), idempotent,
      marker-bounded instruction block with backup-first, pending-block
      fallback if the instruction file is not script-writable
- [ ] `verify.sh` — read-only, same locating flags, `VERIFY: OK/FAILED`;
      must fail if config policy is weakened (fail-closed identity,
      concealment, rate limit, approval)
- [ ] `uninstall.sh` — removes exactly what install added (skill only if
      adapter-managed), `--dry-run` parity, never touches MEMORY.md/data
- [ ] `README.md` — prerequisites, install/verify/uninstall, capability
      mapping table, **enforcement-strength declaration**, honest
      non-goals
- [ ] `agents-block.md`, `schedules.md`, `skills/dinotrust-policy/`
      (lane table, metadata-only identity, fail-closed parsing, tool
      gating, concealment, rate limits, peer scope, approval flow)
- [ ] Temp-dir test in `test/` covering dry-run no-writes, install,
      verify, idempotency, policy-change guard, foreign-skill guard,
      uninstall, dispatch
- [ ] Dispatch entry in `scripts/install.sh` (explicit selection;
      `auto` only with a reliable fingerprint and fail-closed ambiguity;
      unknown flags rejected, never silently ignored)
- [ ] No trust-model forks, no weaker identity rule, no secret handling,
      no enforcement claim the harness cannot back
