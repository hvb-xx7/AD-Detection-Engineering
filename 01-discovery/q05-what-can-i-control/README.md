# Q05 What can I control?

The attacker reads permissions on users, groups, computers and GPOs to find objects their account can change.

**ATT&CK:** T1069.002 Domain Groups, T1615 Group Policy Discovery

## Why they ask

A "GenericAll" or "WriteDacl" on the wrong object is a path to Domain Admin without any exploit. BloodHound turns these permissions into attack paths.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| PowerView | `Find-InterestingDomainAcl -ResolveGUIDs`, `Get-DomainObjectAcl` | LDAP (reads nTSecurityDescriptor) |
| Collector | `SharpHound.exe -c All` | LDAP, SMB, RPC |
| LOLBin | `dsacls "CN=..."`, `gpresult /r` | LDAP |
| From Linux | bloodhound-python, dacledit | LDAP |

## Normal activity that looks the same

AD permission audits, backup of AD, identity management tools.

## Detection by tier

**Tier 1**
- [t1-powershell-acl-gpo-enumeration.yml](rules/t1-powershell-acl-gpo-enumeration.yml): PowerView ACL and GPO functions
- [t1-bloodhound-collector-cmdline.yml](rules/t1-bloodhound-collector-cmdline.yml): collector command line
- Decoy objects read ([deception](../deception/)). Collectors read every object, so they hit decoys early.

**Tier 2**
- [t2-bloodhound-output-file.yml](rules/t2-bloodhound-output-file.yml): collector output files

**Tier 3**
- Identity sensor LDAP reconnaissance alerts. EDR alerts for known collectors.

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| Renamed collector | Output file rule, decoys |
| Collector in memory | Sysmon 7 ([evasion](../evasion/)), decoys |
| Collector over AD Web Services | Sysmon 3 to 9389 ([evasion](../evasion/)), decoys |
| Output file renamed with a flag | Decoys, identity sensor |
| Run from Linux | Decoys, identity sensor |

## Triage

1. Is this a known AD review by your team? Check the change calendar.
2. Was the output file copied or uploaded after creation?

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-powershell-acl-gpo-enumeration.yml | 1 | Experimental |
| t1-bloodhound-collector-cmdline.yml | 1 | Experimental |
| t2-bloodhound-output-file.yml | 2 | Experimental |
