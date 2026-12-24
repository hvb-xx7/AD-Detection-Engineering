# Deception

Decoys are fake AD objects that look interesting and that nobody uses. Any read of a decoy is suspicious.

Why they matter here: they work against every tool, every protocol and every syntax, including tools run from Linux. The read happens on the domain controller, so the attacker cannot avoid the log. It is the only Tier 1 control that sees unmanaged machines.

## Decoys for the discovery questions

| Decoy | Looks like | Answers question |
| --- | --- | --- |
| User with adminCount=1 and an admin-looking name | A forgotten admin account | Q02 |
| User with an SPN and an old pwdLastSet | A roastable service account | Q04 |
| Computer with unconstrained delegation | A high-value server | Q06 |
| Group with an interesting ACL on it | An ACL abuse path | Q05 |

Never put a decoy in a real privileged group, and never give it real rights. It should look interesting, not be interesting. Disable the accounts or give them long random passwords.

## Setup

1. Create the decoy objects.
2. On each decoy, add a SACL: Everyone, Success, "Read all properties".
3. Turn on "Audit Directory Service Access" (Success) on the domain controllers.
4. Note each decoy's objectGUID and put it in the rule.

```powershell
(Get-ADUser decoy-admin -Properties objectGUID).objectGUID
```

## Rule

| Rule | Tier | Status |
| --- | --- | --- |
| [t1-decoy-object-read-4662.yml](rules/t1-decoy-object-read-4662.yml) | 1 | Experimental |

## Noise

Tools that read every object (AD backup, audit, your own BloodHound runs) will touch decoys. Add their accounts as filters after the first week.
