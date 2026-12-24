# Evasion

A careful attacker knows the common rules and works around them. These rules watch the tricks themselves, so one rule covers every question.

| Trick | What it breaks | Rule | Tier |
| --- | --- | --- | --- |
| Start PowerShell 2.0 | No 4104, no AMSI: every PowerShell rule goes blind | [t1-powershell-downgrade-v2.yml](rules/t1-powershell-downgrade-v2.yml), [t1-powershell-version2-cmdline.yml](rules/t1-powershell-version2-cmdline.yml) | 1 |
| Rename a LOLBin | Rules that match on the file name | [t2-renamed-recon-lolbin.yml](rules/t2-renamed-recon-lolbin.yml) | 2 |
| Query AD over AD Web Services (9389) | LDAP client logs see nothing | [t2-adws-connection-unusual-process.yml](rules/t2-adws-connection-unusual-process.yml) | 2 |
| Run a .NET tool in memory | No file, no command line | [t2-directoryservices-loaded-unusual-process.yml](rules/t2-directoryservices-loaded-unusual-process.yml) | 2 |
| Implant or custom tool talking LDAP directly | No PowerShell, no LOLBin | [t2-ldap-connection-unusual-process.yml](rules/t2-ldap-connection-unusual-process.yml) | 2 |
| Run tools from Linux or an unmanaged machine | Every endpoint rule | Decoys ([deception](../deception/)), DC 1644, identity sensor | 1, 2, 3 |
| Change the LDAP filter syntax | String matching on filters | Decoys, DC 1644 (partly normalised) | 1, 2 |
| Go slow | Rules that count in short windows | Same rules, counted over 24 hours | |

## Gaps I know about

- An attacker with a valid account on an unmanaged machine, moving slowly, is only seen by decoys and the identity sensor.
- AMSI bypass followed by PowerShell 5 still writes 4104 for most code, but obfuscated code can hide function names. Decoys do not care about obfuscation.

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-powershell-downgrade-v2.yml | 1 | Experimental |
| t1-powershell-version2-cmdline.yml | 1 | Experimental |
| t2-renamed-recon-lolbin.yml | 2 | Experimental |
| t2-adws-connection-unusual-process.yml | 2 | Experimental |
| t2-directoryservices-loaded-unusual-process.yml | 2 | Tested ([results](../../tests/)) |
| t2-ldap-connection-unusual-process.yml | 2 | Tested ([results](../../tests/)) |
