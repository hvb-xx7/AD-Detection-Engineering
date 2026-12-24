# Telemetry

**Why this folder exists.** A detection rule only reads logs. If the log is not written, or not sent to the SIEM, the rule stays silent even during a real attack, and nobody notices. Many of the Windows events these rules need are turned off by default.

**Its goal.** One place to answer, before you deploy anything: which logs does each rule need, how do I turn them on, how do I check they are really there, and what will they still not see.

| Page | What you find there |
| --- | --- |
| [tier-1-native-windows.md](tier-1-native-windows.md) | Windows audit settings and PowerShell logging. No extra software. |
| [tier-2-sysmon.md](tier-2-sysmon.md) | What Sysmon is, how to get it, and the events the rules use |
| [discovery-coverage.md](discovery-coverage.md) | Every discovery question against every log source |

## Two sides of every question

Discovery happens on two machines: the one that asks, and the one that answers.

- **The machine that asks** (events 4688, 4104, Sysmon) tells you which program asked. It sees nothing when the attacker works from a machine you do not monitor, for example a Linux laptop on the network.
- **The machine that answers** (4661 and 4662 on the domain controller, 5145 on the target servers) records the request wherever it came from, but often not which program sent it.

You need both. The first tells you what ran, the second makes sure nothing is invisible.
