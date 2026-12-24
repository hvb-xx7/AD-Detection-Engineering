# Q08 What is shared?

The attacker lists shares and searches them for passwords, scripts, keys and backups.

**ATT&CK:** T1135 Network Share Discovery, T1083 File and Directory Discovery

## Why they ask

Scripts with passwords, config files and backups on open shares are still one of the easiest ways to get credentials.

## How they ask

| Method | Example |
| --- | --- |
| LOLBin | `net view /domain`, `net view \\srv01` |
| PowerView | `Invoke-ShareFinder`, `Find-InterestingFile` |

## Detection

**Tier 1**
- net view (4688 or Sysmon 1)
- PowerView share and file hunting functions (4104)

## Normal activity that looks the same

Users and helpdesk browsing shares. Data discovery projects by IT.

## Bypasses

| Bypass | Status |
| --- | --- |
| Other crawlers, or a run from Linux | Not covered in this repo yet |

## Hardening

Find open shares before attackers do. Remove passwords from scripts and GPO preferences.

## Triage

1. How many hosts and shares did the source touch?
2. Which files were opened? Look for .ps1, .config, .kdbx, unattend.xml.

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-lolbin-share-discovery.yml](rules/t1-lolbin-share-discovery.yml) | 1 | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack |
| [t1-powershell-share-hunting.yml](rules/t1-powershell-share-hunting.yml) | 1 | SigmaHQ regression data |
