# Deception

Decoys are fake AD objects that look interesting and that nobody uses. Any read of a decoy is suspicious.

The read is logged on the domain controller, so it does not depend on the tool or on the machine the attacker uses.

## Decoys for the discovery questions

| Decoy | Looks like | Question |
| --- | --- | --- |
| User with adminCount=1 and an admin-looking name | A forgotten admin account | Q02 |
| User with an SPN and an old password | A roastable service account | Q04 |
| Computer with unconstrained delegation | A high-value server | Q06 |
| Group with an interesting ACL | An ACL abuse path | Q05 |

Never put a decoy in a real privileged group, and never give it real rights. It should look interesting, not be interesting.

## Setup

1. Create the decoy objects.
2. On each decoy, add a SACL: Everyone, Success, "Read all properties".
3. Turn on "Audit Directory Service Access" (Success) on the domain controllers.
4. Get each decoy's objectGUID and put it in the rule.

```powershell
(Get-ADUser decoy-admin -Properties objectGUID).objectGUID
```

The rule was tested on the honeypot recording in EVTX-to-MITRE-Attack, using the GUID of the decoy in that recording.

## Noise

Tools that read every object (AD backup, audit, your own BloodHound runs) will touch decoys. Add their accounts as filters after the first week.

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-decoy-object-read-4662.yml](rules/t1-decoy-object-read-4662.yml) | 1 | EVTX-to-MITRE-Attack |
