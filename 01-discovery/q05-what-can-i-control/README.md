# Q05 What can I control?

The attacker reads the permissions on users, groups, computers and Group Policy objects, to find objects their account can change.

**ATT&CK:** [T1069.002 Domain Groups](https://attack.mitre.org/techniques/T1069/002/), [T1087.002 Domain Account](https://attack.mitre.org/techniques/T1087/002/)

## How the attack works

1. Every AD object has an access list: who can read it, who can change it. Domain users can read most of these lists.
2. A mistake in one list can be a path to admin. For example, "GenericAll" on a group lets you add yourself to it, and "WriteDacl" lets you give yourself any right.
3. Checking thousands of lists by hand is impossible, so the attacker runs BloodHound's collector, SharpHound. It downloads users, groups, sessions and permissions, and BloodHound draws the shortest path from the attacker's account to Domain Admins.
4. PowerView can do the same search from PowerShell.

## Ways to do it, and what this repo catches

| Method | Example | Caught here? |
| --- | --- | --- |
| SharpHound | `SharpHound.exe -c All`, `Invoke-BloodHound -CollectionMethod All` | Yes, collector rule (name or arguments) |
| Collector running in memory | SharpHound loaded by an implant | Yes, [in-memory rule](../evasion/) (Sysmon 7) |
| Any collector | renamed SharpHound, SOAPHound | Yes, [decoys](../deception/): a collector reads every object |
| PowerView ACL functions | `Find-InterestingDomainAcl`, `Get-DomainObjectAcl` | No, see below |
| From Linux | bloodhound-python | Only through decoys |

## What normal looks like

Your own team running BloodHound for an AD review. Agree on a schedule and an account for it, and filter that account.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-bloodhound-collector-cmdline.yml](rules/t1-bloodhound-collector-cmdline.yml) | 1 | SharpHound or Invoke-BloodHound started with its collection options | SigmaHQ regression data |

## Not covered, and why

| Gap | Why |
| --- | --- |
| PowerView ACL functions | A rule was written but found no public recording to test against, so it was removed until it can be tested. |
| Collector output files | Same reason: no recording showed the files. |
| A renamed collector with different arguments | Name and arguments are the only things this rule matches. Decoys cover it. |

## Triage

1. Is this a known AD review by your team? Check the change calendar.
2. Was a zip file created and copied off the host after the run?

## Similar public rules

- [HackTool - Bloodhound/Sharphound Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_bloodhound_sharphound.yml)

## References

- [Abusing Active Directory ACLs/ACEs, ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces)
- [An ACE Up the Sleeve, SpecterOps](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [SharpHound collection options, BloodHound documentation](https://bloodhound.specterops.io/collect-data/ce-collection/sharphound-flags)
