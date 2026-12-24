# Q02 Who are the admins?

The attacker lists the members of privileged groups to know which accounts to target.

**ATT&CK:** [T1069.001 Local Groups](https://attack.mitre.org/techniques/T1069/001/), [T1069.002 Domain Groups](https://attack.mitre.org/techniques/T1069/002/), [T1087.002 Domain Account](https://attack.mitre.org/techniques/T1087/002/)

## How the attack works

1. In Active Directory, any domain user can read the members of almost every group, including Domain Admins. No special right is needed.
2. The attacker asks the DC for the members of Domain Admins, Enterprise Admins and Schema Admins, and the local Administrators group of machines.
3. They also search for accounts marked `adminCount=1`: accounts that are, or once were, in a protected admin group.
4. The question reaches the DC over one of two roads: SAMR (the old Windows account interface, used by `net.exe`) or LDAP (used by PowerView, BloodHound and the AD module).

## Ways to do it, and what this repo catches

| Method | Example | Road | Caught here? |
| --- | --- | --- | --- |
| net.exe | `net group "Domain Admins" /domain` | SAMR | Yes, on the client (4688) and on the DC (4661, samr pipe) |
| Local admins | `net localgroup administrators` | SAMR | Yes, net.exe rule and 4799 |
| PowerView | `Get-DomainGroupMember "Domain Admins"`, `Get-DomainUser -AdminCount` | LDAP | Yes, PowerShell rule (4104) |
| AD module | `Get-ADGroupMember -Identity "Domain Admins"` | AD Web Services | Yes, PowerShell rule (4104) |
| Remote enumeration of local admins | SharpHound local admin collection | SAMR | Yes, 4799 with CallerProcessName "-" |
| Remote tools from Linux | impacket, Empire SAMR modules | SAMR | Yes, on the DC (4661, samr pipe) |
| LDAP from Linux | ldapsearch, bloodhound-python | LDAP | Only through [decoys](../deception/) |

## What normal looks like

Admin reporting scripts, identity management tools, audit tools, management agents checking local admins. In the test data the 4799 noise came from consent.exe (the UAC prompt), svchost.exe, SearchIndexer.exe, esentutl.exe, ntdsutil.exe and the Azure guest agent. They are filtered.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-net-privileged-group-enumeration.yml](rules/t1-net-privileged-group-enumeration.yml) | 1 | net.exe listing privileged groups. Adding or removing members is excluded. | OTRF Security-Datasets |
| [t1-powershell-privileged-group-enumeration.yml](rules/t1-powershell-privileged-group-enumeration.yml) | 1 | PowerView and AD module group queries | EVTX-to-MITRE-Attack |
| [t1-local-administrators-enumerated-4799.yml](rules/t1-local-administrators-enumerated-4799.yml) | 1 | Members of the local Administrators group read | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |
| [t1-sam-privileged-group-lookup-4661.yml](rules/t1-sam-privileged-group-lookup-4661.yml) | 1 | Domain Admins, Schema Admins or Enterprise Admins opened through SAM, on the DC | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |
| [t1-samr-pipe-access-5145.yml](rules/t1-samr-pipe-access-5145.yml) | 1 | A user account opening the samr pipe on a DC or server | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |

## Not covered, and why

| Gap | Why |
| --- | --- |
| LDAP queries from Linux or an unmanaged machine | Windows does not log LDAP searches by default. The DC can log them (Event 1644), but no rule for it was tested here yet. Decoys cover this case. |
| PowerShell 2.0 | Writes no 4104. The [downgrade rule](../evasion/) catches the switch itself. |
| Obfuscated PowerShell | Function names can be hidden. Decoys do not care about the tool. |

## Hardening

Limit who can query SAM remotely with the GPO "Network access: Restrict clients allowed to make remote calls to SAM". Test it in audit mode first.

## Triage

1. Which account and host? Is it an admin workstation?
2. Did the same source also ask Q03 or Q04 in the same hour?
3. For 4799: how many hosts reported the same source in 10 minutes? Many hosts means local admin hunting.

## Similar public rules

- [Suspicious Group And Account Reconnaissance Activity Using Net.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_net_groups_and_accounts_recon.yml)
- [AD Privileged Users or Groups Reconnaissance (4661)](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_account_discovery.yml)
- [PowerView PowerShell Cmdlets - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_powerview_malicious_commandlets.yml)

## References

- [Active Directory enumeration with PowerView, ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-powerview)
- [Active Directory Recon Without Admin Rights, adsecurity.org](https://adsecurity.org/?p=2535)
- [MITRE ATT&CK T1069.002 Domain Groups](https://attack.mitre.org/techniques/T1069/002/)
