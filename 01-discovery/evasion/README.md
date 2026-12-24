# Evasion

A careful attacker knows the common rules and works around them. These rules watch the tricks themselves, so one rule covers many questions.

| Trick | What it breaks | Rule | Tier |
| --- | --- | --- | --- |
| Start PowerShell 2.0 | No 4104 and no AMSI, every PowerShell rule goes blind | t1-powershell-downgrade-v2.yml | 1 |
| Run a .NET tool in memory | No file, no command line | t2-directoryservices-loaded-unusual-process.yml | 2 |
| Implant or custom tool talking LDAP directly | No PowerShell, no LOLBin | t2-ldap-connection-unusual-process.yml | 2 |

In the test data the in-memory rule caught Covenant (`GruntHTTP.exe`), Rubeus, SharpView and a generic payload. The LDAP rule caught Covenant, PurpleSharp, SharpView and PowerShell recon.

## Noise found in the test data and filtered

- In-memory rule: WmiPrvSE, wsmprovhost (PowerShell remoting host), mscorsvw (.NET compiler)
- LDAP rule: AD Web Services, DFSR, ADFS, dsregcmd, task hosts, IIS

PowerShell is kept in the LDAP rule on purpose. Baseline both rules for 7 days before alerting.

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-powershell-downgrade-v2.yml](rules/t1-powershell-downgrade-v2.yml) | 1 | Hayabusa samples |
| [t2-directoryservices-loaded-unusual-process.yml](rules/t2-directoryservices-loaded-unusual-process.yml) | 2 | OTRF Security-Datasets |
| [t2-ldap-connection-unusual-process.yml](rules/t2-ldap-connection-unusual-process.yml) | 2 | EVTX-ATTACK-SAMPLES, OTRF Security-Datasets |
