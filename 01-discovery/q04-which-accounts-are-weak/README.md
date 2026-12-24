# Q04 Which accounts are weak?

The attacker looks for accounts they can attack offline: accounts with an SPN (Kerberoasting) and accounts without Kerberos pre-authentication (AS-REP roasting).

**ATT&CK:** T1087.002 Domain Account

## Why they ask

These accounts give a password without touching any host. Service accounts with an SPN often have old passwords and high rights.

## How they ask

| Method | Example |
| --- | --- |
| LOLBin | `setspn -T corp -Q */*` |
| PowerView | `Get-DomainUser -SPN`, `Get-DomainUser -PreauthNotRequired` |

## Detection

**Tier 1**
- setspn searching for SPNs (4688 or Sysmon 1)
- PowerView and raw LDAP filters for roastable accounts in PowerShell (4104). In the test data it fired when PowerView was loaded.

## Normal activity that looks the same

Service account inventory and AD hygiene scripts, admins checking duplicate SPNs.

## Bypasses

| Bypass | Status |
| --- | --- |
| Run from Linux or a machine you do not monitor | Not covered in this repo yet |
| Skip the search and request tickets for known SPNs | Moves to credential access (Event 4769), next phase |

## Hardening

Move service accounts to gMSA. Remove SPNs from user accounts that do not need them. Make sure no account has "Do not require Kerberos pre-authentication" without a reason.

## Triage

1. Which account ran it, and from which host?
2. Did Kerberos service ticket requests (4769) follow from the same source?

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-setspn-spn-query.yml](rules/t1-setspn-spn-query.yml) | 1 | EVTX-to-MITRE-Attack |
| [t1-powershell-weak-account-enumeration.yml](rules/t1-powershell-weak-account-enumeration.yml) | 1 | SigmaHQ regression data |
