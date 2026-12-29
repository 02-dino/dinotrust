# dinotrust schedules (host-side; installer creates none)

**Where schedules live:** create them on a durable host (the machine/VPS
that hosts your agent backend), never as crontab/systemd timers on the
Muse VM — Muse VM timers do not survive to the next day, so a schedule
registered there silently dies and the audit digest silently stops. The
Muse installer registers no local crontab/timer. Judgment jobs keep
host-side triggers; Muse supervises over SSH.

| Job | Suggested cadence | What it does |
|---|---|---|
| Audit digest | Daily | Summarize injection attempts, denials, rate-limit hits, and approvals by lane/rule; report only on real events, silence otherwise |
| Policy review | Weekly | Diff lane config (owner ids, allowlists, protected globs, deflection) against intent; flag drift, stale trusted grants, unused allowlist entries |
| Peer-scope review | Weekly | List active peer/connection sharing grants; flag anything broader than the peer's own scoped data |

Create these on the durable host (crontab/systemd timer there), reading
the lane config installed next to this file. Cut over one job at a time
and disable the equivalent job on the old harness at cutover so output
never duplicates.
