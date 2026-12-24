# Evasion

A careful attacker knows the common rules and works around them. These rules watch the tricks themselves, so one rule protects many questions.

## The tricks, explained

**PowerShell 2.0 (downgrade).** Modern PowerShell writes every script it runs to the log (4104) and lets antivirus scan it (AMSI). PowerShell 2.0 does neither. If it is still installed, `powershell -version 2` makes every PowerShell rule blind. Lee Holmes from Microsoft described this attack in 2017. The real fix is to remove the PowerShell 2.0 feature.

**Tools in memory.** An implant, for example a Covenant or Cobalt Strike agent, can load a .NET tool like SharpHound or Rubeus inside its own process. No file on disk, no new command line. But to talk to AD, the tool still loads Windows' AD library, `System.DirectoryServices`. A program that never queries AD, suddenly loading it, gives the tool away.

**Talking LDAP directly.** The same implant can open an LDAP connection (port 389) to a DC itself. Normal LDAP clients are few: `lsass.exe`, `svchost.exe`, admin consoles. Anything else connecting to 389 is worth a look.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-powershell-downgrade-v2.yml](rules/t1-powershell-downgrade-v2.yml) | 1 | PowerShell 2.0 engine started | Hayabusa samples |
| [t2-directoryservices-loaded-unusual-process.yml](rules/t2-directoryservices-loaded-unusual-process.yml) | 2 | The AD library loaded by a program that should not query AD | OTRF Security-Datasets |
| [t2-ldap-connection-unusual-process.yml](rules/t2-ldap-connection-unusual-process.yml) | 2 | An unusual program opening an LDAP connection to a DC | EVTX-ATTACK-SAMPLES, OTRF Security-Datasets |

In the test data the in-memory rule caught Covenant (`GruntHTTP.exe`), Rubeus, SharpView and a generic payload. The LDAP rule caught Covenant, PurpleSharp, SharpView and PowerShell recon.

## Noise found in the test data, and filtered

- In-memory rule: WmiPrvSE, wsmprovhost (PowerShell remoting host), mscorsvw (.NET compiler)
- LDAP rule: AD Web Services, DFSR, ADFS, dsregcmd, task hosts, IIS

PowerShell is kept in the LDAP rule on purpose, because attackers use it. Baseline both Sysmon rules for 7 days before alerting.

## Not covered, and why

| Gap | Why |
| --- | --- |
| Renamed Windows tools | A rule using Sysmon's original file name was written, but no public recording showed a renamed discovery tool, so it was removed until it can be tested. |
| AD Web Services (port 9389) used by unusual programs | Same: no recording to test against. SigmaHQ has a rule for it, linked below. |
| Tools run from Linux or unmanaged machines | Nothing on the endpoint to watch. Only DC-side logs and [decoys](../deception/) see them. |
| Obfuscated PowerShell | Function names can be hidden from 4104 rules. Decoys do not care about the tool. |

## Similar public rules

- [PowerShell Downgrade Attack - PowerShell](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_classic/posh_pc_downgrade_attack.yml)
- [Uncommon Connection to Active Directory Web Services](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_adws_unusual_connection.yml)

## References

- [Detecting and Preventing PowerShell Downgrade Attacks, Lee Holmes](https://www.leeholmes.com/detecting-and-preventing-powershell-downgrade-attacks/)
- [MITRE ATT&CK Downgrade Attack](https://attack.mitre.org/techniques/T1689/)
- [MITRE ATT&CK T1620 Reflective Code Loading](https://attack.mitre.org/techniques/T1620/)
