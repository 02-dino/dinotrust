# dinotrust schedules (host-side; installer creates none)

**Where schedules live:** create them on a durable host (crontab or
systemd timer on the machine that hosts your agent backend), never on an
ephemeral harness timer — a schedule that dies with the session/VM
silently stops the audit digest. The generic installer registers no cron
jobs anywhere.

| Job | Suggested cadence | What it does |
|---|---|---|
| Audit digest | Daily | Summarize injection attempts, denials, rate-limit hits, and approvals by lane/rule; report only on real events, silence otherwise |
| Policy review | Weekly | Diff lane config (owner ids, identity source, allowlists, protected globs, deflection) against intent; flag drift and stale grants |
| Peer-scope review | Weekly | List active peer sharing grants; flag anything broader than the peer's own scoped data |

Create these on the durable host, reading the lane config installed next
to this file. Cut over one job at a time and disable the equivalent job
on the old harness at cutover so output never duplicates.
