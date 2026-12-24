# Q06 Which machines matter?

The attacker looks for machines with special power: Kerberos delegation, readable LAPS and gMSA passwords, SQL servers.

**ATT&CK:** [T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/), [T1087.002 Domain Account](https://attack.mitre.org/techniques/T1087/002/)

## How the attack works

1. **Unconstrained delegation.** A machine with this setting keeps a copy of the Kerberos ticket of everyone who connects to it. Take that machine, wait for an admin, and you have the admin's ticket.
2. **Constrained delegation.** An account allowed to act on behalf of users toward some services can sometimes be abused to reach them as any user, admin included.
3. **LAPS and gMSA.** These store machine and service passwords in AD. If the wrong group can read them, the attacker reads them like any other attribute.
4. **SQL servers.** Often run with powerful service accounts and linked to other servers.
5. The discovery step is an LDAP search for these settings, for example the delegation flag `userAccountControl:1.2.840.113556.1.4.803:=524288`.

## Ways to do it, and what this repo catches

| Method | Example | Caught here? |
| --- | --- | --- |
| PowerView | `Get-DomainComputer -Unconstrained`, `Get-DomainUser -TrustedToAuth` | Yes, PowerShell rule (4104) |
| AD module with a raw filter | `Get-ADObject -LDAPFilter '(UserAccountControl:1.2.840.113556.1.4.803:=524288)'` | Yes, PowerShell rule (seen in the SigmaHQ sample) |
| Reading LAPS or gMSA attributes | `ms-Mcs-AdmPwd`, `msLAPS-Password`, `msDS-ManagedPassword` | Yes, PowerShell rule (4104) |
| PowerUpSQL | `Get-SQLInstanceDomain` | Yes, PowerShell rule (4104) |
| From Linux | impacket findDelegation.py | Only through [decoys](../deception/) |

## What normal looks like

Admin scripts that manage LAPS or delegation, AD health checks.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-powershell-delegation-laps-gmsa-enumeration.yml](rules/t1-powershell-delegation-laps-gmsa-enumeration.yml) | 1 | Delegation, LAPS, gMSA and SQL searches in PowerShell, by name or raw LDAP filter | SigmaHQ regression data |

## Not covered, and why

| Gap | Why |
| --- | --- |
| Searches from Linux or compiled tools | No 4104. The DC can log the search (Event 1644), but no rule for it was tested here yet. |
| Pulling all computers and filtering offline | No special filter to match. A decoy computer still catches the read. |

## Hardening

Remove unconstrained delegation everywhere except domain controllers. Review who can read LAPS and gMSA passwords.

## Triage

1. Which account asked, and does it manage computers?
2. Did the same source then connect to the machines it found?

## Similar public rules

- [Potential Unconstrained Delegation Discovery Via Get-ADComputer - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_potential_unconstrained_delegation_discovery.yml)

## References

- [Domain compromise via unrestricted Kerberos delegation, ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation)
- [Kerberos constrained delegation, ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-kerberos-constrained-delegation)
- [Hunting the Hound of Hades: Kerberos Delegation Attacks, SANS](https://sans.org/white-papers/hunting-hound-of-hades-kerberos-delegation-attacks-detections-defenses)
