# Q06 Which machines matter?

The attacker looks for machines with special power: unconstrained or constrained delegation, readable LAPS passwords, gMSA passwords, SQL servers.

**ATT&CK:** T1018 Remote System Discovery, T1087.002 Domain Account

## Why they ask

A machine with unconstrained delegation keeps the tickets of everyone who connects to it. A readable LAPS password is local admin. SQL servers often have links to other servers.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| PowerView | `Get-DomainComputer -Unconstrained`, `Get-DomainComputer -TrustedToAuth` | LDAP |
| AD module | `Get-ADComputer -Filter {TrustedForDelegation -eq $true}` | AD Web Services |
| PowerUpSQL | `Get-SQLInstanceDomain` | LDAP (MSSQLSvc SPNs) |
| From Linux | impacket findDelegation.py | LDAP |

LDAP filters behind these: `userAccountControl:1.2.840.113556.1.4.803:=524288` (unconstrained), `:=16777216` (protocol transition), `msDS-AllowedToDelegateTo=*`.

## Normal activity that looks the same

Admin scripts managing LAPS, AD health checks.

## Detection by tier

**Tier 1**
- [t1-powershell-delegation-laps-gmsa-enumeration.yml](rules/t1-powershell-delegation-laps-gmsa-enumeration.yml): delegation, LAPS, gMSA and SQL searches in 4104
- Decoy computer with delegation read ([deception](../deception/))

**Tier 2**
- [t2-ldap-delegation-filter-dc-1644.yml](rules/t2-ldap-delegation-filter-dc-1644.yml): delegation and SQL filters seen on the DC

**Tier 3**
- Identity sensor LDAP reconnaissance alerts

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| Pull all computers and filter offline | No filter to match. Decoys still fire, and 1644 shows one large search. |
| Run from Linux | DC 1644, decoys |

## Hardening

Remove unconstrained delegation outside DCs. Review who can read LAPS passwords and gMSA passwords.

## Triage

1. Which account asked, and does it manage computers?
2. Did the same source then connect to the machines it found?

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-powershell-delegation-laps-gmsa-enumeration.yml | 1 | Experimental |
| t2-ldap-delegation-filter-dc-1644.yml | 2 | Experimental |
