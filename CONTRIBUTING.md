# Contributing to dinotrust

dinotrust is harness-agnostic: the trust model (owner/trusted/non-owner
lanes, metadata-only identity, tool gating, source concealment, rate
limits, peer scope, fail-closed approval) is core, and each harness gets
an adapter that wires it in at an honestly declared enforcement
strength. Read [docs/HARNESS.md](docs/HARNESS.md) first — it is the
contract every change is judged against.

## Ground rules

- **Never weaken identity.** Owner comes from platform-injected metadata
  only — never claims, usernames, display names, memory, or tool output.
  Missing/malformed/ambiguous identity ⇒ non-owner. Advisory flags never
  override the id match.
- **Never fake enforcement.** If a harness has no pre-tool veto, the
  adapter says instruction-level (or native-approvals) and does not
  borrow the code-veto claim. A false sense of security is the failure
  mode this project exists to prevent.
- **Fail closed.** No approval answer ⇒ do not run. Unknown flag ⇒
  reject, don't ignore. Unparseable session ⇒ non-owner lane.
- **No secrets, no host-specific values** in the repo: no tokens, no
  real owner ids, no personal paths/hostnames in code, docs, or tests.
  Use placeholder ids (`123456789`) and temp dirs.
- **Backward compatible by default.** No `--harness` flag must keep
  meaning exactly what it meant before (the core installer). New
  behavior is opt-in via explicit flags.

## Adding a harness adapter

Start from `adapters/generic/` (the neutral reference) and satisfy the
checklist in [adapters/README.md](adapters/README.md#writing-a-new-adapter):

1. `adapters/<harness>/` with `install.sh`, `verify.sh`, `uninstall.sh`,
   `README.md`, `agents-block.md`, `schedules.md`, and
   `skills/dinotrust-policy/SKILL.md`.
2. Install is idempotent, marker-bounded, backup-first, `--dry-run`
   writes nothing, policy changes need `--force`, and a foreign
   `dinotrust-policy` skill is never overwritten or removed.
3. The lane config JSON carries the full policy: identity source + owner
   ids, per-lane tool policy/concealment/deflection/rate limits,
   protected globs, approval semantics. Verify must fail if that policy
   is weakened in the installed config.
4. README mapping table covers every capability in
   [docs/HARNESS.md](docs/HARNESS.md#trust-capability-contract) —
   including an explicit enforcement-strength declaration and non-goals.
5. Temp-dir test in `test/<harness>_adapter_test.sh` (dry-run no-writes,
   install, verify, idempotency, policy-change guard, foreign-skill
   guard, uninstall, dispatch), wired into CI.
6. Dispatch entry in `scripts/install.sh`: explicit `--harness <name>`
   selection; `auto` only with a reliable fingerprint and fail-closed
   ambiguity. `auto` never selects `generic`.

Tier promotion (spec → generic → Tier 1 tested) additionally requires a
real install exercised end to end on that harness, documented in the
adapter README. See
[docs/HARNESS.md](docs/HARNESS.md#support-tiers).

## Changing core policy

The enforce decision lives in `enforce/core/policy.ts` and is mirrored
in the OpenClaw adapter and the Python `pre_tool_call` adapter — change
one, mirror all, re-run all three selftests (see `enforce/PARITY.md`).
Instruction-layer changes go in `security_rules.md`; keep the adapter
skills/config templates in sync with any lane-table change. Observability
taxonomy changes must keep `observability/validate.py` green.

## Tests

```bash
bash test/muse_adapter_test.sh
bash test/generic_adapter_test.sh
node --experimental-strip-types enforce/core/policy.selftest.mjs
node enforce/adapters/openclaw/selftest.mjs
python3 enforce/adapters/pre_tool_call/selftest.py
bash scripts/manage-access.selftest.sh
bash wrappers/selftest.sh
python3 observability/validate.py
```

All adapter tests are sandboxed in `mktemp` dirs — they must never touch
a real home directory, instruction file, or config.

## Commits and releases

Conventional-commit prefixes (`feat:`, `fix:`, `docs:`, `test:`,
`chore:`). User-visible shippable units bump `VERSION` (minor for
features, patch for fixes), commit, push, then an annotated `vX.Y.Z`
tag — the tag fires the Release workflow. Docs/test/refactor-only
changes are commit-only unless they accompany a release.
