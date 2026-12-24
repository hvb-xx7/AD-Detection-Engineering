# Tier 2: Sysmon

## What it is

Sysmon (System Monitor) is a free Microsoft tool. It runs as a service on each machine and writes detailed events that Windows does not write by itself: the original file name of every program, its network connections, the libraries it loads, the DNS names it looks up.

## Built in or extra?

- **Windows 11 and Windows Server 2025:** Sysmon is now a built-in optional Windows feature, turned off by default. You enable it under Optional features, then install it with `sysmon -i` and a configuration file.
- **Older Windows:** download it from Microsoft Sysinternals and install it the same way.

Either way it is Microsoft software, not a third-party product.

## The configuration file

Sysmon logs what its configuration file tells it to log. With no tuning, some events flood the SIEM. Writing a good configuration from scratch is hard, so most teams start from a community one:

- [sysmon-modular](https://github.com/olafhartong/sysmon-modular) by Olaf Hartong: built from small modules, each mapped to ATT&CK, easy to adapt. This is the one I suggest.
- [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config): a well known single-file alternative.

## Events the rules use

| Event | What it records | Used by |
| --- | --- | --- |
| 1 Process create | Every program start, with command line and original file name | Same rules as 4688, if you collect Sysmon instead |
| 3 Network connection | A program opening a connection | LDAP connections to a DC from an unusual program |
| 7 Image load | A program loading a library (DLL) | The AD library loaded by a program that should not query AD |
| 22 DNS query | A program asking DNS for a name | DC lookups made by a user program |

## Why events 3 and 7 are noisy, and how to tune them

- **Event 3:** every browser, update agent and chat app opens hundreds of connections an hour.
- **Event 7:** every program loads dozens of DLLs when it starts.

Turned on for everything, they can be the largest log source in the SIEM. Tune in two places:

1. **In the Sysmon configuration:** log only what matters. For example, event 3 only for ports such as 389 (LDAP) and 445 (SMB), and event 7 only for a short list of DLLs. sysmon-modular already ships with this kind of filtering.
2. **In the rule:** exclude known good programs. The rules in this repo already filter the noise found in the test data, for example `lsass.exe` and `svchost.exe` for LDAP, and `WmiPrvSE.exe` for the AD library.

Then baseline for a week, and add your own known tools to the filters.

## References

- [Sysmon overview, Microsoft](https://learn.microsoft.com/windows/security/operating-system-security/sysmon/overview)
- [sysmon-modular](https://github.com/olafhartong/sysmon-modular)
