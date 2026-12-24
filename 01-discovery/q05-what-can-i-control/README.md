# Q05 What can I control?

The attacker reads permissions on users, groups, computers and GPOs to find objects their account can change. BloodHound turns these permissions into attack paths.

**ATT&CK:** T1069.002 Domain Groups, T1087.002 Domain Account

## Why they ask

A "GenericAll" or "WriteDacl" on the wrong object is a path to Domain Admin without any exploit.

## How they ask

| Method | Example |
| --- | --- |
| Collector | `SharpHound.exe -c All`, `Invoke-BloodHound` |
| PowerView | `Find-InterestingDomainAcl`, `Get-DomainObjectAcl` |

## Detection

**Tier 1**
- BloodHound collector command line (4688 or Sysmon 1)
- Decoy objects read ([deception](../deception/)). A collector reads every object, so it hits decoys.

## Normal activity that looks the same

Your own team running BloodHound for an AD review.

## Bypasses

| Bypass | Status |
| --- | --- |
| Renamed collector or different arguments | Decoys ([deception](../deception/)) |
| Collector running in memory | In-memory rule ([evasion](../evasion/)), decoys |

## Triage

1. Is this a known AD review by your team? Check the change calendar.
2. Was a zip file created and copied off the host after the run?

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-bloodhound-collector-cmdline.yml](rules/t1-bloodhound-collector-cmdline.yml) | 1 | SigmaHQ regression data |
