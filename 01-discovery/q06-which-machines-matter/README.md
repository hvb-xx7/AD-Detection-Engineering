# Q06 Which machines matter?

The attacker looks for machines with special power: delegation, readable LAPS and gMSA passwords, SQL servers.

**ATT&CK:** T1018 Remote System Discovery, T1087.002 Domain Account

## Why they ask

A machine with unconstrained delegation keeps the tickets of everyone who connects to it. A readable LAPS password is local admin. SQL servers often have links to other servers.

## How they ask

| Method | Example |
| --- | --- |
| PowerView | `Get-DomainComputer -Unconstrained`, `Get-DomainComputer -TrustedToAuth` |
| AD module with raw filter | `Get-ADObject -LDAPFilter '(UserAccountControl:1.2.840.113556.1.4.803:=524288)'` |
| PowerUpSQL | `Get-SQLInstanceDomain` |

## Detection

**Tier 1**
- Delegation, LAPS, gMSA and SQL searches in PowerShell (4104), by function name or raw LDAP filter
- Decoy computer read ([deception](../deception/))

## Normal activity that looks the same

Admin scripts that manage LAPS or delegation.

## Bypasses

| Bypass | Status |
| --- | --- |
| Run from Linux or a machine you do not monitor | Decoys only |
| Pull all computers and filter offline | Decoys only |

## Hardening

Remove unconstrained delegation outside DCs. Review who can read LAPS and gMSA passwords.

## Triage

1. Which account asked, and does it manage computers?
2. Did the same source then connect to the machines it found?

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-powershell-delegation-laps-gmsa-enumeration.yml](rules/t1-powershell-delegation-laps-gmsa-enumeration.yml) | 1 | SigmaHQ regression data |
