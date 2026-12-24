# Q04 Which accounts are weak?

The attacker looks for accounts they can attack offline or without a password: accounts with an SPN (Kerberoasting), accounts without Kerberos pre-authentication (AS-REP roasting), accounts with no password required.

**ATT&CK:** T1087.002 Domain Account

## Why they ask

These accounts give a password without touching any host. Service accounts with an SPN often have old passwords and high rights.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| LOLBin | `setspn -Q */*`, `setspn -T corp -Q */*` | LDAP |
| PowerView | `Get-DomainUser -SPN`, `Get-DomainUser -PreauthNotRequired` | LDAP |
| AD module | `Get-ADUser -Filter {ServicePrincipalName -like "*"}` | AD Web Services |
| From Linux | impacket GetUserSPNs.py, GetNPUsers.py | LDAP |

LDAP filters behind these: `servicePrincipalName=*` and `userAccountControl:1.2.840.113556.1.4.803:=4194304` (no pre-auth).

## Normal activity that looks the same

Service account inventory and AD hygiene tools, admins checking duplicate SPNs.

## Detection by tier

**Tier 1**
- [t1-setspn-spn-query.yml](rules/t1-setspn-spn-query.yml): setspn search
- [t1-powershell-weak-account-enumeration.yml](rules/t1-powershell-weak-account-enumeration.yml): PowerView and filters in 4104
- Decoy SPN account read ([deception](../deception/))

**Tier 2**
- [t2-ldap-weak-account-filter-client.yml](rules/t2-ldap-weak-account-filter-client.yml): filter seen on the endpoint (OID form)
- [t2-ldap-weak-account-filter-dc-1644.yml](rules/t2-ldap-weak-account-filter-dc-1644.yml): filter seen on the DC (rewritten &value form)

**Tier 3**
- Identity sensor LDAP reconnaissance alerts

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| Run from Linux | DC 1644 rule, decoy read |
| Write the filter differently (extra spaces, OR the flags) | DC 1644 normalises part of it; decoys do not depend on the filter |
| Skip the search and request tickets for known SPNs | No discovery to catch. Moves to credential access (Event 4769). |

## Hardening

Move service accounts to gMSA. Remove SPNs from user accounts that do not need them. Make sure no account has "Do not require Kerberos pre-authentication" without a reason.

## Triage

1. Which account ran the query, and from which host or IP?
2. Did Kerberos service ticket requests (4769) follow from the same source?

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-setspn-spn-query.yml | 1 | Experimental |
| t1-powershell-weak-account-enumeration.yml | 1 | Experimental |
| t2-ldap-weak-account-filter-client.yml | 2 | Experimental |
| t2-ldap-weak-account-filter-dc-1644.yml | 2 | Experimental |
