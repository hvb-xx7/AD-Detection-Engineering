# Q07 Where can I go next?

The attacker maps trusts to other domains and forests.

**ATT&CK:** T1482 Domain Trust Discovery

## Why they ask

A trust can turn one compromised domain into a whole forest, or into a partner's network.

## How they ask

| Method | Example |
| --- | --- |
| LOLBin | `nltest /domain_trusts /all_trusts`, `dsquery * -filter "(objectClass=trustedDomain)"` |
| PowerView | `Get-DomainTrust`, `Get-ForestDomain` |
| AD module and .NET | `Get-ADTrust -Filter *`, `[System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()` |

## Detection

**Tier 1**
- nltest, dsquery and netdom listing trusts (4688 or Sysmon 1)
- PowerView, AD module and .NET trust and forest calls (4104)

## Normal activity that looks the same

Admins troubleshooting trusts.

## Bypasses

| Bypass | Status |
| --- | --- |
| Run from Linux or a machine you do not monitor | Not covered in this repo yet |

## Hardening

Use selective authentication and SID filtering on external and forest trusts.

## Triage

1. Is the user an AD admin?
2. Were there logons to the other domain from the same source afterwards?

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-lolbin-trust-discovery.yml](rules/t1-lolbin-trust-discovery.yml) | 1 | SigmaHQ regression data |
| [t1-powershell-trust-enumeration.yml](rules/t1-powershell-trust-enumeration.yml) | 1 | EVTX-to-MITRE-Attack |
