# Q02 Who are the admins?

The attacker lists the members of privileged groups to know which accounts to target.

**ATT&CK:** T1069.001 and T1069.002 Permission Groups Discovery, T1087.002 Domain Account

## Why they ask

The goal of most AD attacks is one of these accounts. This list decides where the attacker goes next.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| LOLBin | `net group "Domain Admins" /domain`, `net localgroup administrators` | SAMR over SMB |
| PowerShell AD module | `Get-ADGroupMember "Domain Admins" -Recursive` | AD Web Services (9389) |
| PowerView | `Get-DomainGroupMember "Domain Admins"`, `Get-DomainUser -AdminCount` | LDAP |
| Collector | SharpHound group collection | LDAP, SAMR |
| From Linux | ldapsearch, impacket, bloodhound-python | LDAP, SAMR |

## Normal activity that looks the same

Admin reporting scripts, identity management tools, audit tools, management agents checking local admins.

## Detection by tier

**Tier 1**
- [t1-net-privileged-group-enumeration.yml](rules/t1-net-privileged-group-enumeration.yml): net.exe listing privileged groups
- [t1-powershell-privileged-group-enumeration.yml](rules/t1-powershell-privileged-group-enumeration.yml): PowerView and AD module in 4104
- [t1-local-administrators-enumerated-4799.yml](rules/t1-local-administrators-enumerated-4799.yml): local Administrators group read
- Decoy admin account read ([deception](../deception/))

**Tier 2**
- [t2-ldap-privileged-query-client.yml](rules/t2-ldap-privileged-query-client.yml): LDAP filter for privileged accounts, with the process name

**Tier 3**
- Identity sensor LDAP and SAMR reconnaissance alerts

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| AD module over AD Web Services, no LDAP from the client | 4104, Sysmon 3 to port 9389 ([evasion](../evasion/)) |
| PowerShell 2.0 to avoid 4104 | Downgrade rules ([evasion](../evasion/)) |
| Run from Linux | Decoy read (4662), identity sensor |
| Query the group by SID instead of by name | LDAP rules still see adminCount or the group DN; decoys |

## Hardening

Limit who can query SAM remotely with the GPO "Network access: Restrict clients allowed to make remote calls to SAM". Test in audit mode first.

## Triage

1. Which account and host? Is it an admin workstation?
2. Did the same source also ask Q03 or Q04 in the same hour?
3. For 4799: how many hosts reported the same caller in 10 minutes? Many hosts means local admin hunting.

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-net-privileged-group-enumeration.yml | 1 | Experimental |
| t1-powershell-privileged-group-enumeration.yml | 1 | Experimental |
| t1-local-administrators-enumerated-4799.yml | 1 | Experimental |
| t2-ldap-privileged-query-client.yml | 2 | Experimental |
