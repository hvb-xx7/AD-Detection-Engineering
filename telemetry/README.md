# Telemetry

A detection is only as good as the log behind it. This folder lists what to collect for each tier, what it costs, and what it still cannot see.

| Page | Content |
| --- | --- |
| [tier-1-native-windows.md](tier-1-native-windows.md) | Audit policies and PowerShell logging, no extra software |
| [tier-2-extra-telemetry.md](tier-2-extra-telemetry.md) | Sysmon, LDAP client logging, DC Event 1644 |
| [tier-3-edr-and-identity.md](tier-3-edr-and-identity.md) | What to check in your EDR and identity sensor |
| [discovery-coverage.md](discovery-coverage.md) | Every discovery question against every data source |

## The main gap

Discovery happens on two sides: the machine that asks, and the domain controller that answers.

- **Client side** (4688, 4104, Sysmon, LDAP client logs) tells you **which process** asked. It sees nothing when the attacker runs from a Linux box, a VPN laptop or any machine you do not monitor.
- **DC side** (4662, 1644, identity sensors) sees **every query**, from anywhere, but often only the source IP.

You need both. The client side gives you the process, the DC side makes sure nothing is invisible.
