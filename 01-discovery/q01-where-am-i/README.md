# Q01 Where am I in the domain?

The attacker learns the domain name and finds the domain controllers, the servers they will query for everything else.

**ATT&CK:** [T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/)

## How the attack works

1. Windows finds its domain controllers through DNS. Each DC publishes special DNS records (SRV records) such as `_ldap._tcp.dc._msdcs.corp.local`. Microsoft calls this process the DC Locator.
2. The attacker asks the same question on purpose: `nltest /dsgetdc:corp.local` returns the closest DC, `nltest /dclist:corp` returns all of them.
3. Or asks DNS directly: `nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.local`.
4. Tools do the same lookup in their own code before they start querying AD.

## Ways to do it, and what this repo catches

| Method | Example | Caught here? |
| --- | --- | --- |
| nltest | `nltest /dsgetdc:corp.local`, `nltest /dclist:corp` | Yes, built-in tools rule |
| nslookup | `nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.local` | Yes, built-in tools rule |
| A tool doing its own DNS lookup | SharpView, PurpleSharp, a PowerShell script | Yes, Sysmon 22 rule (seen in the test data) |
| Environment variables | `echo %LOGONSERVER%` | No, see below |
| From Linux | `dig SRV _ldap._tcp.dc._msdcs.corp.local` | No, see below |

## What normal looks like

Helpdesk and admins use nltest when a machine has trust or logon problems. Windows itself asks for these DNS records all the time, but from system processes (`svchost.exe`, `lsass.exe`), which the Sysmon rule filters out.

## Rules

| Rule | Tier | What it catches | Fired on |
| --- | :-: | --- | --- |
| [t1-lolbin-dc-locator-discovery.yml](rules/t1-lolbin-dc-locator-discovery.yml) | 1 | nltest and nslookup asking for domain controllers | SigmaHQ regression data |
| [t2-dns-dc-locator-query-by-user-process.yml](rules/t2-dns-dc-locator-query-by-user-process.yml) | 2 | A user program asking DNS for the DC records | OTRF Security-Datasets |

## Not covered, and why

| Gap | Why |
| --- | --- |
| `%LOGONSERVER%` and other variables | Reading a variable writes no event. This answer is free for the attacker, so focus on the next questions. |
| DNS queries from Linux or an unmanaged machine | Sysmon only runs on managed Windows machines. DNS server logs could see it, but they are not part of this repo yet. |

## Triage

1. Is the user from IT? Is the host an admin machine?
2. What ran before and after on the same host? One nltest is noise, nltest followed by group and SPN searches is an attack.

## Similar public rules

- [Potential Recon Activity Via Nltest.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_nltest_recon.yml)
- [Network Reconnaissance Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_nslookup_domain_discovery.yml)
- [DNS Server Discovery Via LDAP Query](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/dns_query/dns_query_win_dns_server_discovery_via_ldap_query.yml)

## References

- [Locating domain controllers in Windows, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/dc-locator)
- [MITRE ATT&CK T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/)
- [Active Directory reconnaissance, The Hacker Recipes](https://www.thehacker.recipes/ad/recon)
