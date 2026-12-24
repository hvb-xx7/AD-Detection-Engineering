# Q00 Who am I on this machine?

The attacker has just landed on a machine, often a normal user's laptop. Before touching the domain, they look at the machine itself: which account am I, what rights do I have, what is this machine, what is it connected to.

**ATT&CK:** [T1033 System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/), [T1082 System Information Discovery](https://attack.mitre.org/techniques/T1082/), [T1016 System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/), [T1049 System Network Connections Discovery](https://attack.mitre.org/techniques/T1049/), [T1057 Process Discovery](https://attack.mitre.org/techniques/T1057/)

## How the attack works

1. **Rights.** `whoami /priv` shows the privileges of the account. A privilege like SeImpersonate or SeDebug opens a direct path to SYSTEM. `whoami /groups` shows if the account is already a local admin.
2. **The machine.** `systeminfo` gives the Windows version and patches, so the attacker knows which local exploits might work, and the domain the machine belongs to.
3. **The network.** `ipconfig /all` shows the DNS servers (usually the domain controllers), `route print` and `arp -a` show reachable networks and neighbours, `netstat -ano` shows open connections and listening services.
4. **Running software.** `tasklist /svc` shows services and security products running on the machine.
5. **All at once.** Tools such as Seatbelt or winPEAS run all these checks, and many more, in one go.

Ransomware operators and red teams do this in the first minutes after access. The MITRE page for T1033 lists many groups and malware families that run whoami.

## Ways to do it, and what this repo catches

| Method | Example | Caught here? |
| --- | --- | --- |
| whoami with options | `whoami /all`, `whoami /priv`, `whoami /groups` | Yes, whoami rule |
| Built-in commands | `systeminfo`, `ipconfig /all`, `netstat -ano`, `arp -a`, `route print`, `tasklist /svc` | Yes, host and network rule |
| Enumeration tools | `Seatbelt.exe -group=all`, `winPEASx64.exe` | Yes, tool rule (by name or arguments) |
| Plain `whoami` with no option | `whoami` | No, see below |
| PowerShell or .NET | `[Security.Principal.WindowsIdentity]::GetCurrent()`, `Get-NetTCPConnection` | No, see below |
| Environment variables | `echo %USERNAME% %USERDOMAIN%` | No, see below |

## What normal looks like

Helpdesk staff, admins and some installers run these commands every day. Monitoring agents run netstat and tasklist. Each rule alone is low severity on purpose. The value is in the sequence: several of these commands from the same user within minutes. See [one signal is weak, a sequence is strong](../README.md#one-signal-is-weak-a-sequence-is-strong).

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-whoami-privilege-discovery.yml](rules/t1-whoami-privilege-discovery.yml) | 1 | whoami with /priv, /groups or /all | EVTX-ATTACK-SAMPLES, OTRF Security-Datasets, SigmaHQ regression data |
| [t1-host-network-discovery-commands.yml](rules/t1-host-network-discovery-commands.yml) | 1 | systeminfo, ipconfig /all, netstat, arp -a, route print, tasklist /svc or /v | EVTX-ATTACK-SAMPLES, OTRF Security-Datasets |
| [t1-host-enumeration-tool.yml](rules/t1-host-enumeration-tool.yml) | 1 | Seatbelt and winPEAS by name or by their group arguments | OTRF Security-Datasets |

## Not covered, and why

| Gap | Why |
| --- | --- |
| Plain `whoami` | Run by scripts and software constantly. Alerting on it alone would bury the SOC. It still shows up in the sequence search. |
| PowerShell and .NET calls | They write no new process, and the same calls are used by normal software. Script block logging (4104) records them, but no rule here was tested on them yet. |
| Environment variables | Reading a variable writes no event at all. |
| Renamed Seatbelt or winPEAS | The tool rule matches the name or arguments. Change both and it is missed. The command rules and the sequence search still see the commands it runs, when it runs commands. |

## Triage

1. Who is the user, and is the host an IT or admin machine?
2. What started the command? `cmd.exe` opened by Explorer is a person. `cmd.exe` opened by Word, a browser or `rundll32.exe` is not normal.
3. What else ran in the same 15 minutes on that host?

## Similar public rules

- [Security Privileges Enumeration Via Whoami.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml)
- [Group Membership Reconnaissance Via Whoami.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_groups_discovery.yml)
- [Enumerate All Information With Whoami.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml)
- [Suspicious Execution of Systeminfo](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_systeminfo_execution.yml)
- [PUA - Seatbelt Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_pua_seatbelt.yml)

## References

- [MITRE ATT&CK T1033 System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/)
- [Atomic Red Team T1033 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1033/T1033.md)
- [Seatbelt, GhostPack](https://github.com/GhostPack/Seatbelt)
