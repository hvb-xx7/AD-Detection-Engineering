# Q01 Where am I?

The attacker learns the domain name and finds the domain controllers.

**ATT&CK:** T1018 Remote System Discovery

## Why they ask

Every next step needs a DC to talk to. This is usually the first question, so catching it gives the most time to respond.

## How they ask

| Method | Example |
| --- | --- |
| LOLBin | `nltest /dsgetdc:corp.local`, `nltest /dclist:corp` |
| LOLBin | `nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.local` |
| Tool or script | Asks DNS for the DC records itself |

## Detection

- **Tier 1:** nltest or nslookup asking for DCs (4688 or Sysmon 1)
- **Tier 2:** a process that is not a system process asking DNS for the DC records (Sysmon 22). In the test data it caught SharpView, PurpleSharp and PowerShell.

## Normal activity that looks the same

Helpdesk and admins use nltest when a machine has trust or logon problems.

## Bypasses

| Bypass | Status |
| --- | --- |
| Read `%logonserver%` or `%userdnsdomain%` instead of running a tool | Not covered. This answer is free, focus on the next questions. |
| A tool doing its own DNS lookup | Caught by the Sysmon 22 rule |

## Triage

1. Is the user from IT? Is the host an admin machine?
2. What ran before and after on the same host? One nltest is noise, nltest followed by group and SPN queries is an attack.

## Rules

| Rule | Tier | Fired on |
| --- | --- | --- |
| [t1-lolbin-dc-locator-discovery.yml](rules/t1-lolbin-dc-locator-discovery.yml) | 1 | SigmaHQ regression data |
| [t2-dns-dc-locator-query-by-user-process.yml](rules/t2-dns-dc-locator-query-by-user-process.yml) | 2 | OTRF Security-Datasets |
