# Q07 Where can I go next?

The attacker maps the trusts between this domain and other domains or forests.

**ATT&CK:** [T1482 Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/)

## How the attack works

1. A trust lets users of one domain use resources in another. Inside one forest, every domain trusts every other.
2. The attacker lists the trusts and their direction, to see where their account, or a stolen admin account, can reach next.
3. Some trusts are weak by design. Inside a forest, the domain is not a security boundary: an admin of a child domain can usually take the whole forest.
4. MITRE lists many intrusions where `nltest /domain_trusts` was one of the first commands run.

## Ways to do it, and what this repo catches

| Method | Example | Caught here? |
| --- | --- | --- |
| nltest | `nltest /domain_trusts /all_trusts` | Yes, built-in tools rule |
| dsquery | `dsquery * -filter "(objectClass=trustedDomain)"` | Yes, built-in tools rule |
| netdom | `netdom query trust` | Yes, built-in tools rule |
| PowerView | `Get-DomainTrust`, `Get-ForestDomain`, `Get-DomainTrustMapping` | Yes, PowerShell rule (4104) |
| AD module and .NET | `Get-ADTrust -Filter *`, `[System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()` | Yes, PowerShell rule (4104) |
| From Linux | ldapsearch on trustedDomain objects | No, see below |

## What normal looks like

Admins troubleshooting trusts. Trust monitoring tools.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-lolbin-trust-discovery.yml](rules/t1-lolbin-trust-discovery.yml) | 1 | nltest, dsquery and netdom listing trusts | SigmaHQ regression data |
| [t1-powershell-trust-enumeration.yml](rules/t1-powershell-trust-enumeration.yml) | 1 | PowerView, AD module and .NET trust and forest calls | EVTX-to-MITRE-Attack |

## Not covered, and why

| Gap | Why |
| --- | --- |
| Searches from Linux or compiled tools | No endpoint log. The DC can log the search (Event 1644), but no rule for it was tested here yet. |

## Hardening

Use selective authentication and SID filtering on external and forest trusts.

## Triage

1. Is the user an AD admin?
2. Were there logons to the other domain from the same source afterwards?

## Similar public rules

- [Potential Recon Activity Via Nltest.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_nltest_recon.yml)
- [PowerView PowerShell Cmdlets - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_powerview_malicious_commandlets.yml)

## References

- [A Guide to Attacking Domain Trusts, SpecterOps](https://specterops.io/blog/2017/10/30/a-guide-to-attacking-domain-trusts/)
- [MITRE ATT&CK T1482 Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/)
