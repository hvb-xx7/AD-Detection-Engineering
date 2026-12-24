# Q09 What is shared?

The attacker lists shares and crawls them for passwords, scripts, keys and backups.

**ATT&CK:** T1135 Network Share Discovery, T1083 File and Directory Discovery

## Why they ask

Scripts with passwords, config files and backups on open shares are still one of the easiest ways to get credentials.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| LOLBin | `net view \\srv01 /all`, `net view /domain` | SMB (srvsvc) |
| PowerView | `Invoke-ShareFinder -CheckShareAccess`, `Find-InterestingDomainShareFile` | SMB |
| Crawler | Snaffler | SMB to every reachable host |
| From Linux | NetExec share modules, smbclient | SMB |

## Normal activity that looks the same

Users and helpdesk browsing shares. Backup and data classification tools.

## Detection by tier

**Tier 1**
- [t1-lolbin-share-discovery.yml](rules/t1-lolbin-share-discovery.yml): net view
- [t1-powershell-share-hunting.yml](rules/t1-powershell-share-hunting.yml): PowerView share hunting
- [t1-share-crawler-tool.yml](rules/t1-share-crawler-tool.yml): Snaffler by name
- 5140 on servers: one source opening shares on many hosts (hunt, no rule yet)

**Tier 2**
- Sysmon 3: one process connecting to 445 on many hosts (hunt, no rule yet)

**Tier 3**
- Identity sensor SMB enumeration alerts, EDR alerts for known crawlers

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| Renamed crawler | 5140 and Sysmon 3 volume hunts |
| Slow crawl | Hunt over 24 hours, not 10 minutes |
| Run from Linux | 5140 on the file servers |

## Hardening

Find open shares before attackers do. Remove passwords from scripts and GPO preferences.

## Triage

1. How many hosts and shares did the source touch?
2. Which files were opened? Look for .ps1, .config, .kdbx, unattend.xml.

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-lolbin-share-discovery.yml | 1 | Tested ([results](../../tests/)) |
| t1-powershell-share-hunting.yml | 1 | Experimental |
| t1-share-crawler-tool.yml | 1 | Experimental |
