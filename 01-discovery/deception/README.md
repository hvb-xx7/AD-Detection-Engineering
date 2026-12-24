# Deception

## What a decoy is

A decoy is a fake object in Active Directory, for example a user account that looks like a forgotten admin, created only to be found by attackers. Nobody in the company uses it, so anybody who reads it is suspicious. People also call it a honey account or a honeytoken.

## Built into Windows, no extra product

Everything needed is already in Windows Server and Active Directory:

- **The decoy** is a normal AD object you create.
- **A SACL** (System Access Control List) is an audit list on that object. It tells Windows "write an event each time someone reads this object". Every AD object can have one, in its Advanced Security settings, Auditing tab.
- **The audit policy** "Audit Directory Service Access" makes the DC write event 4662 when the SACL triggers.

Some security products sell decoys as a feature, but you do not need them for this.

## Why it matters

The read happens on the domain controller, so the log does not depend on the attacker's tool or machine. PowerView, BloodHound, a renamed collector, a Python script from Linux: any tool that reads the decoy triggers the same event. Collectors such as SharpHound read every object, so they hit decoys early.

## Decoys for the discovery questions

| Decoy | Looks like | Question |
| --- | --- | --- |
| User with adminCount=1 and an admin-looking name | A forgotten admin account | Q02 |
| User with an SPN and an old password | A roastable service account | Q04 |
| Computer with unconstrained delegation | A high-value server | Q06 |
| Group with an interesting permission on it | An ACL abuse path | Q05 |

Never put a decoy in a real privileged group, and never give it real rights. It should look interesting, not be interesting. Disable the accounts or give them long random passwords.

## Setup

1. Create the decoy objects.
2. On each decoy, add a SACL: principal Everyone, type Success, permission "Read all properties".
3. Turn on "Audit Directory Service Access" (Success) on the domain controllers.
4. Get each decoy's objectGUID and put it in the rule:

```powershell
(Get-ADUser decoy-admin -Properties objectGUID).objectGUID
```

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-decoy-object-read-4662.yml](rules/t1-decoy-object-read-4662.yml) | 1 | Any read of a decoy object | EVTX-to-MITRE-Attack |

The rule was tested on the honeypot recording in EVTX-to-MITRE-Attack, using the GUID of the decoy in that recording. In your network you put your own GUIDs.

## Noise

Tools that read every object (AD backup, audit, your own BloodHound runs) will touch decoys. Add their accounts as filters after the first week.

## Not covered, and why

| Gap | Why |
| --- | --- |
| An attacker who only asks for one named object, like the Domain Admins group | They never read the decoy. The other rules of each question cover this. |
| An attacker who recognises the decoy | A decoy with a strange name or no history looks fake. Give it a realistic name, description and creation date. |

## References

- [The Quiet Phase: Why Active Directory Group Enumeration Deserves Your Attention, TrustedSec](https://trustedsec.com/blog/the-quiet-phase-why-active-directory-group-enumeration-deserves-your-attention)
- [Detecting LDAP enumeration and SharpHound using AD decoys, Securonix](https://medium.com/securonix-tech-blog/detecting-ldap-enumeration-and-bloodhound-s-sharphound-collector-using-active-directory-decoys-dfc840f2f644)
- [One Active Directory Account Can Be Your Best Early Warning, Black Hills Information Security](https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning/)
- [Deceptive defense: best practices for identity based honeytokens, Microsoft](https://techcommunity.microsoft.com/t5/microsoft-365-defender-blog/deceptive-defense-best-practices-for-identity-based-honeytokens/ba-p/3851641)
