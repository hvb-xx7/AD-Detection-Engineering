# Telemetry

A detection is only as good as the log behind it. This folder lists what to collect for each tier.

| Page | Content |
| --- | --- |
| [tier-1-native-windows.md](tier-1-native-windows.md) | Audit policies and PowerShell logging, no extra software |
| [tier-2-sysmon.md](tier-2-sysmon.md) | The Sysmon events the rules use |
| [discovery-coverage.md](discovery-coverage.md) | Every discovery question against every data source |

## Two sides

Discovery happens on two sides: the machine that asks, and the machine that answers.

- **The machine that asks** (4688, 4104, Sysmon) tells you which process asked. It sees nothing when the attacker runs from a machine you do not monitor.
- **The machine that answers** (4661 and 4662 on the DC, 5145 on the targets) records the request wherever it came from.

You need both.
