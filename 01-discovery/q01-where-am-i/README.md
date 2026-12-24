# Q01 Where am I?

The attacker learns the domain name, the domain controllers and the site of the host they landed on.

**ATT&CK:** T1018 Remote System Discovery

## Why they ask

Every next step needs a DC to talk to. This is usually the first question, so catching it gives the most time to respond.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| LOLBin | `nltest /dsgetdc:corp.local`, `nltest /dclist:corp` | Netlogon RPC, DNS |
| LOLBin | `nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.local` | DNS SRV |
| Environment | `echo %logonserver%`, `set userdnsdomain`, `systeminfo` | None |
| PowerShell / .NET | `[System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()` | DNS, LDAP |
| From Linux | DNS SRV queries with dig or nslookup | DNS |

## Normal activity that looks the same

Helpdesk and admins use nltest when a machine has trust or logon problems. Windows itself asks for SRV records all the time, but from system processes.

## Detection by tier

**Tier 1**
- [t1-lolbin-dc-locator-discovery.yml](rules/t1-lolbin-dc-locator-discovery.yml): nltest and nslookup asking for DCs

**Tier 2**
- [t2-dns-dc-locator-query-by-user-process.yml](rules/t2-dns-dc-locator-query-by-user-process.yml): DC locator DNS query from a process that is not a system process

**Tier 3**
- Identity sensor DNS reconnaissance alerts (zone transfer and mass DNS queries)

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| Read environment variables instead of running a tool | Nothing. This answer is free. Accept it and focus on the next questions. |
| Renamed nltest | Sysmon OriginalFileName ([evasion](../evasion/)) |
| .NET call in memory | Sysmon 22 if it triggers a DNS lookup, Sysmon 7 ([evasion](../evasion/)) |

## Triage

1. Is the user from IT? Is the host a helpdesk or admin machine?
2. What ran before and after on the same host in the last 30 minutes? One nltest is noise, nltest followed by group and SPN queries is an attack.

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-lolbin-dc-locator-discovery.yml | 1 | Experimental |
| t2-dns-dc-locator-query-by-user-process.yml | 2 | Experimental |
