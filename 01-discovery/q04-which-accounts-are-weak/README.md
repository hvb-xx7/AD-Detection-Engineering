# Q04 Which accounts are weak?

The attacker looks for accounts whose password they can crack offline: accounts with a service principal name (SPN), and accounts without Kerberos pre-authentication.

**ATT&CK:** [T1087.002 Domain Account](https://attack.mitre.org/techniques/T1087/002/). The attacks that follow: [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/), [T1558.004 AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/)

## How the attack works

1. **Kerberoasting.** Any domain user can ask the DC for a ticket to any service. Part of that ticket is encrypted with the password of the account that runs the service. If that account is a normal user account (not a computer), the attacker takes the ticket home and cracks the password offline. Service accounts often have old, weak passwords and high rights.
2. **AS-REP roasting.** If an account has "Do not require Kerberos pre-authentication" set, anyone can ask the DC for data encrypted with that account's password, again crackable offline.
3. **The discovery step,** covered here, is finding those accounts: a search for user accounts with an SPN, or with the pre-authentication flag set. The ticket requests themselves belong to the credential access phase.

## Ways to do it, and what this repo catches

| Method | Example | Caught here? |
| --- | --- | --- |
| setspn | `setspn -T corp -Q */*` | Yes, setspn rule |
| PowerView | `Get-DomainUser -SPN`, `Get-DomainUser -PreauthNotRequired` | Yes, PowerShell rule (4104) |
| Raw LDAP filter in PowerShell | `servicePrincipalName=*`, `userAccountControl:1.2.840.113556.1.4.803:=4194304` | Yes, PowerShell rule (4104) |
| Rubeus | `Rubeus.exe kerberoast /stats` | No, see below |
| From Linux | impacket GetUserSPNs.py, GetNPUsers.py | Only through [decoys](../deception/) |

## What normal looks like

Service account inventory and AD hygiene scripts, admins checking duplicate SPNs with setspn. In the test data the PowerShell rule fired when PowerView was loaded, because PowerView contains these filters in its own code.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-setspn-spn-query.yml](rules/t1-setspn-spn-query.yml) | 1 | setspn searching the domain for SPNs | EVTX-to-MITRE-Attack |
| [t1-powershell-weak-account-enumeration.yml](rules/t1-powershell-weak-account-enumeration.yml) | 1 | PowerView functions and LDAP filters for roastable accounts | SigmaHQ regression data |

## Not covered, and why

| Gap | Why |
| --- | --- |
| Rubeus and other compiled tools | They send LDAP from their own code: no command line to match, no 4104. A decoy account with an SPN catches the search, and the ticket requests (4769) are caught in the next phase. |
| Searches from Linux | No endpoint log. The DC can log LDAP searches (Event 1644), but no rule for it was tested here yet. |
| Tickets requested for SPNs already known | No search at all. Only the ticket request (4769) shows it. |

## Hardening

Move service accounts to gMSA (group managed service accounts, with long random passwords that rotate by themselves). Remove SPNs from user accounts that do not need them. Make sure no account has "Do not require Kerberos pre-authentication" without a reason.

## Triage

1. Which account ran the search, and from which host?
2. Did Kerberos service ticket requests (4769) follow from the same source?

## Similar public rules

- [Potential SPN Enumeration Via Setspn.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_setspn_spn_enumeration.yml)
- [PowerView PowerShell Cmdlets - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_powerview_malicious_commandlets.yml)

## References

- [Kerberoasting, ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting)
- [Cracking Kerberos TGS Tickets Using Kerberoast, adsecurity.org](https://adsecurity.org/?p=2293)
- [Roasting AS-REPs, SpecterOps](https://specterops.io/blog/2017/01/17/roasting-as-reps/)
- [MITRE ATT&CK T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
