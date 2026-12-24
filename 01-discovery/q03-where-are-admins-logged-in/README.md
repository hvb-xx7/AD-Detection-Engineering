# Q03 Where are the admins logged in?

The attacker finds the machines where privileged accounts have a session, and the machines where their own account is local admin.

**ATT&CK:** T1033 System Owner/User Discovery, T1069.001 Local Groups

## Why they ask

An admin session on a machine means credentials in memory. This is the bridge between discovery and lateral movement.

## How they ask

| Method | Example | Pipe on the target |
| --- | --- | --- |
| PowerView | `Get-NetSession`, `Find-DomainUserLocation` | srvsvc, wkssvc |
| Sysinternals | PsLoggedOn | srvsvc, winreg |
| Collector | SharpHound session collection | srvsvc |
| Local admin hunting | `Find-LocalAdminAccess` | svcctl |

## Detection

**Tier 1, on the targets (5145)**
- A user opening the srvsvc, wkssvc or winreg pipe. Caught BloodHound, PsLoggedOn and Empire's NetSessionEnum in the test data.
- A user opening the svcctl pipe, the trace of local admin hunting

Both are weak alone. One source touching many hosts is the signal, so count distinct hosts per source in your SIEM.

## Normal activity that looks the same

Monitoring tools, admins managing services. The same pipes are used by PsExec-style lateral movement, which the test data confirmed.

## Bypasses

| Bypass | Status |
| --- | --- |
| Slow scan, a few hosts per hour | Same rules, counted over 24 hours instead of 10 minutes |
| Run from a machine you do not monitor | Still caught, the log is on the target |

## Triage

1. How many hosts did the source touch? More than 20 in an hour is not normal for a user.
2. Is the source a monitoring server? If yes, filter by account.

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-session-enumeration-named-pipes-5145.yml](rules/t1-session-enumeration-named-pipes-5145.yml) | 1 | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |
| [t1-local-admin-check-svcctl-5145.yml](rules/t1-local-admin-check-svcctl-5145.yml) | 1 | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |
