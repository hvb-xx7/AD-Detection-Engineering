# Q03 Where are the admins logged in?

The attacker finds the machines where privileged accounts have an active session, and the machines where their current account is local admin.

**ATT&CK:** T1033 System Owner/User Discovery, T1069.001 Local Groups

## Why they ask

An admin session on a machine means credentials in memory. If the attacker can reach that machine, they can take them. This is the bridge between discovery and lateral movement.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| LOLBin | `quser /server:srv01`, `qwinsta /server:srv01`, `net session` | RPC |
| PowerView | `Find-DomainUserLocation`, `Get-NetSession`, `Find-LocalAdminAccess` | SMB named pipes srvsvc, wkssvc, winreg |
| Collector | SharpHound session and local admin collection | Same named pipes, on many hosts |
| From Linux | impacket and NetExec session modules | Same named pipes |

## Normal activity that looks the same

Explorer listing shares, monitoring tools, helpdesk checking sessions on terminal servers.

## Detection by tier

**Tier 1**
- [t1-session-enumeration-named-pipes-5145.yml](rules/t1-session-enumeration-named-pipes-5145.yml): srvsvc, wkssvc, winreg access over IPC$. Count per source.
- [t1-local-admin-check-svcctl-5145.yml](rules/t1-local-admin-check-svcctl-5145.yml): svcctl pipe opened by a user, the trace of local admin hunting
- [t1-lolbin-session-query.yml](rules/t1-lolbin-session-query.yml): quser, qwinsta, net session
- [t1-powershell-user-hunting.yml](rules/t1-powershell-user-hunting.yml): PowerView hunting functions

**Tier 2**
- Sysmon 3: one process opening port 445 to many hosts in a few minutes (hunt, no rule yet)

**Tier 3**
- Identity sensor SMB session enumeration alerts

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| Slow scan, a few hosts per hour | 5145 counted over 24 hours instead of 10 minutes |
| Run from Linux | 5145 on the targets, identity sensor |
| Use only winreg instead of srvsvc | Included in the 5145 rule |
| Local admin hunting without session queries | svcctl rule |

## Hardening

Newer Windows versions restrict NetSessionEnum for normal users. Test it on your server builds. For older builds, restrict it on file servers and DCs.

## Triage

1. How many hosts did the source touch? More than 20 in an hour is not normal for a user.
2. Is the source a monitoring server? If yes, filter by account.

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-session-enumeration-named-pipes-5145.yml | 1 | Tested ([results](../../tests/)) |
| t1-local-admin-check-svcctl-5145.yml | 1 | Tested ([results](../../tests/)) |
| t1-lolbin-session-query.yml | 1 | Experimental |
| t1-powershell-user-hunting.yml | 1 | Experimental |
