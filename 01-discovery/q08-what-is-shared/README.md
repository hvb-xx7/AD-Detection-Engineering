# Q08 What is shared?

The attacker lists file shares and searches them for passwords, scripts, keys and backups.

**ATT&CK:** [T1135 Network Share Discovery](https://attack.mitre.org/techniques/T1135/), [T1083 File and Directory Discovery](https://attack.mitre.org/techniques/T1083/)

## How the attack works

1. Every Windows server can publish shares, and many are readable by all domain users.
2. The attacker lists the shares of each machine, then crawls the readable ones.
3. They look for files that often hold secrets: scripts, config files, `unattend.xml`, password manager files, backups.
4. Tools such as Snaffler do the whole crawl automatically and flag interesting files.

## Ways to do it, and what this repo catches

| Method | Example | Caught here? |
| --- | --- | --- |
| net view | `net view \\srv01 /all`, `net view /domain` | Yes, net view rule |
| PowerView | `Invoke-ShareFinder`, `Find-InterestingDomainShareFile`, `Get-NetShare` | Yes, PowerShell rule (4104) |
| Snaffler | `Snaffler.exe -s -o out.log` | No, see below |
| From Linux | NetExec share modules, smbclient | No, see below |

## What normal looks like

Users and helpdesk browsing shares. Backup and data classification tools.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-lolbin-share-discovery.yml](rules/t1-lolbin-share-discovery.yml) | 1 | net view listing machines or shares | EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack |
| [t1-powershell-share-hunting.yml](rules/t1-powershell-share-hunting.yml) | 1 | PowerView share and file hunting functions | SigmaHQ regression data |

## Not covered, and why

| Gap | Why |
| --- | --- |
| Snaffler and other crawlers | A rule was written but found no public recording to test against, so it was removed until it can be tested. |
| Crawls from Linux | No endpoint log. Share access events (5140) on the file servers could show one source opening many shares, as a hunt. |

## Hardening

Find open shares before attackers do, for example by running a crawler yourself. Remove passwords from scripts and Group Policy preferences.

## Triage

1. How many hosts and shares did the source touch?
2. Which files were opened? Look for .ps1, .config, .kdbx, unattend.xml.

## Similar public rules

- [Share And Session Enumeration Using Net.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_net_view_share_and_sessions_enum.yml)
- [PowerView PowerShell Cmdlets - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_powerview_malicious_commandlets.yml)

## References

- [MITRE ATT&CK T1135 Network Share Discovery](https://attack.mitre.org/techniques/T1135/)
- [PowerView source, PowerSploit](https://github.com/PowerShellMafia/PowerSploit/blob/dev/Recon/PowerView.ps1)
- [Snaffler](https://github.com/SnaffCon/Snaffler)
