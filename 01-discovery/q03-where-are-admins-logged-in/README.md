# Q03 Where are the admins logged in?

The attacker finds the machines where privileged accounts have a session, and the machines where their own account is local admin.

**ATT&CK:** [T1033 System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/), [T1069.001 Local Groups](https://attack.mitre.org/techniques/T1069/001/)

## How the attack works

1. When an admin logs on to a machine, their credentials stay in that machine's memory. Whoever controls that machine can take them.
2. So the attacker asks many machines "who is logged on?" through Windows remote interfaces, reached over SMB named pipes:
    - `srvsvc` (NetSessionEnum): who has an SMB connection to this server
    - `wkssvc` (NetWkstaUserEnum): who is logged on interactively
    - `winreg` (remote registry): which user profiles are loaded
3. In parallel, they test on which machines their own account is local admin, by trying to open the Service Control Manager through the `svcctl` pipe.
4. BloodHound's collector, SharpHound, does all of this automatically and draws the result as attack paths.

## Ways to do it, and what this repo catches

| Method | Example | Pipe on the target | Caught here? |
| --- | --- | --- | --- |
| SharpHound sessions | `SharpHound.exe -c Session,LoggedOn` | srvsvc, wkssvc, winreg | Yes, named pipe rule (5145) |
| PowerView | `Get-NetSession`, `Find-DomainUserLocation` | srvsvc, wkssvc | Yes, named pipe rule (5145) |
| PsLoggedOn | `PsLoggedon.exe \\srv01` | winreg, srvsvc | Yes, named pipe rule (5145) |
| Local admin hunting | `Find-LocalAdminAccess` | svcctl | Yes, svcctl rule (5145) |
| From Linux | impacket, NetExec session modules | same pipes | Yes, the log is on the target |
| Reading event logs of a server you already control | 4624 logon events | none | No, see below |

## What normal looks like

Explorer browsing shares, monitoring tools, admins managing services remotely. The same pipes are also used by PsExec-style lateral movement, which the test data confirmed. Both rules are weak alone: one source touching many hosts is the signal.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-session-enumeration-named-pipes-5145.yml](rules/t1-session-enumeration-named-pipes-5145.yml) | 1 | A user opening srvsvc, wkssvc or winreg over IPC$ | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |
| [t1-local-admin-check-svcctl-5145.yml](rules/t1-local-admin-check-svcctl-5145.yml) | 1 | A user opening svcctl over IPC$, the trace of local admin hunting | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |

## Not covered, and why

| Gap | Why |
| --- | --- |
| A slow scan, a few hosts an hour | The rules fire per host. Count distinct hosts per source over 24 hours, not 10 minutes. |
| Sessions read from logs of a machine the attacker already controls | Nothing crosses the network. This belongs to later phases. |
| Servers without Detailed File Share auditing | No 5145, no detection. Check with `auditpol` ([telemetry](../../telemetry/tier-1-native-windows.md)). |

## Hardening

Newer Windows versions restrict NetSessionEnum and NetWkstaUserEnum for normal users. Test it on your server builds.

## Triage

1. How many hosts did the source touch? More than 20 in an hour is not normal for a user.
2. Is the source a monitoring server? If yes, filter by account.

## Similar public rules

- [First Time Seen Remote Named Pipe (5145)](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_lm_namedpipe.yml)
- [Share And Session Enumeration Using Net.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_net_view_share_and_sessions_enum.yml)

## References

- [Deconstructing Logon Session Enumeration, SpecterOps](https://specterops.io/blog/2024/06/21/deconstructing-logon-session-enumeration/)
- [SharpHound: Target Selection and API Usage, SpecterOps](https://specterops.io/blog/2018/03/05/sharphound-target-selection-and-api-usage/)
- [BloodHound inner workings part 2, Compass Security](https://blog.compass-security.com/2022/05/bloodhound-inner-workings-part-2/)
