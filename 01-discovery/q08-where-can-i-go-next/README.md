# Q08 Where can I go next?

The attacker maps trusts to other domains and forests, and users or groups that exist across them.

**ATT&CK:** T1482 Domain Trust Discovery

## Why they ask

A trust can turn one compromised domain into a whole forest, or into a partner's network.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| LOLBin | `nltest /domain_trusts /all_trusts`, `dsquery * -filter "(objectClass=trustedDomain)"` | Netlogon RPC, LDAP |
| PowerView | `Get-DomainTrust`, `Get-ForestDomain`, `Get-DomainTrustMapping` | LDAP |
| AD module / .NET | `Get-ADTrust -Filter *`, `GetAllTrustRelationships()` | AD Web Services, LDAP |
| From Linux | ldapsearch on trustedDomain objects | LDAP |

## Normal activity that looks the same

Admins troubleshooting trusts, trust monitoring tools.

## Detection by tier

**Tier 1**
- [t1-lolbin-trust-discovery.yml](rules/t1-lolbin-trust-discovery.yml): nltest, dsquery, netdom
- [t1-powershell-trust-enumeration.yml](rules/t1-powershell-trust-enumeration.yml): PowerView, AD module, .NET in 4104

**Tier 2**
- [t2-ldap-trusteddomain-query-dc-1644.yml](rules/t2-ldap-trusteddomain-query-dc-1644.yml): trust objects searched, seen on the DC

**Tier 3**
- Identity sensor LDAP reconnaissance alerts

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| Run from Linux | DC 1644 |
| Renamed nltest | Sysmon OriginalFileName ([evasion](../evasion/)) |

## Hardening

Use selective authentication and SID filtering on external and forest trusts.

## Triage

1. Is the user an AD admin?
2. Were there logons to the trusted domain from the same source afterwards?

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-lolbin-trust-discovery.yml | 1 | Experimental |
| t1-powershell-trust-enumeration.yml | 1 | Experimental |
| t2-ldap-trusteddomain-query-dc-1644.yml | 2 | Experimental |
