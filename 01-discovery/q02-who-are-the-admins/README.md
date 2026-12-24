# Q02 Who are the admins?

The attacker lists the members of privileged groups to know which accounts to target.

**ATT&CK:** T1069.001 and T1069.002 Permission Groups Discovery, T1087.002 Domain Account

## Why they ask

The goal of most AD attacks is one of these accounts. This list decides where the attacker goes next.

## How they ask

| Method | Example |
| --- | --- |
| LOLBin | `net group "Domain Admins" /domain`, `net localgroup administrators` |
| AD module | `Get-ADGroupMember -Identity "Domain Admins"` |
| PowerView | `Get-DomainGroupMember "Domain Admins"` |
| Collectors and remote tools | SharpHound, Empire, CrackMapExec over SAMR |

## Detection

**Tier 1, on the machine that asks**
- net.exe listing privileged groups (4688 or Sysmon 1). Adding or removing members is filtered out.
- PowerView and AD module group queries (4104)
- Local Administrators group read (4799). CallerProcessName "-" means the read came over the network, for example SharpHound.

**Tier 1, on the domain controller**
- Domain Admins, Schema Admins or Enterprise Admins opened through SAM (4661). This is what `net group "Domain Admins" /domain` looks like on the DC.
- A user account opening the `samr` pipe (5145)

## Normal activity that looks the same

Admin scripts, identity tools, management agents checking local admins. In the test data the 4799 noise came from consent.exe (UAC), svchost.exe, SearchIndexer.exe, esentutl.exe, ntdsutil.exe and the Azure guest agent. They are filtered.

## Bypasses

| Bypass | Status |
| --- | --- |
| Run the query from a machine you do not monitor | Caught on the DC by the 4661 and samr rules |
| PowerShell 2.0 to avoid 4104 | Caught by the downgrade rule in [evasion](../evasion/) |

## Hardening

Limit who can query SAM remotely with the GPO "Network access: Restrict clients allowed to make remote calls to SAM". Test in audit mode first.

## Triage

1. Which account and host? Is it an admin workstation?
2. Did the same source also ask Q03 or Q04 in the same hour?
3. For 4799: how many hosts reported the same source in 10 minutes? Many hosts means local admin hunting.

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-net-privileged-group-enumeration.yml](rules/t1-net-privileged-group-enumeration.yml) | 1 | OTRF Security-Datasets |
| [t1-powershell-privileged-group-enumeration.yml](rules/t1-powershell-privileged-group-enumeration.yml) | 1 | EVTX-to-MITRE-Attack |
| [t1-local-administrators-enumerated-4799.yml](rules/t1-local-administrators-enumerated-4799.yml) | 1 | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |
| [t1-sam-privileged-group-lookup-4661.yml](rules/t1-sam-privileged-group-lookup-4661.yml) | 1 | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |
| [t1-samr-pipe-access-5145.yml](rules/t1-samr-pipe-access-5145.yml) | 1 | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OTRF Security-Datasets |
