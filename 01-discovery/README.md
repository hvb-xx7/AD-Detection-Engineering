# Phase 1: Discovery

After the first foothold, the attacker asks a series of questions, first about the machine, then about the domain. Each folder is one question.

| # | Question | What the answer gives the attacker |
| --- | --- | --- |
| [Q00](q00-who-am-i-on-this-machine/) | Who am I on this machine? | Their rights, the machine, its network |
| [Q01](q01-where-am-i/) | Where am I in the domain? | The domain controllers to talk to |
| [Q02](q02-who-are-the-admins/) | Who are the admins? | The accounts to target |
| [Q03](q03-where-are-admins-logged-in/) | Where are the admins logged in? | Machines where admin credentials sit in memory |
| [Q04](q04-which-accounts-are-weak/) | Which accounts are weak? | Passwords to crack offline |
| [Q05](q05-what-can-i-control/) | What can I control? | Permission paths to admin, with no exploit |
| [Q06](q06-which-machines-matter/) | Which machines matter? | Delegation, LAPS and SQL servers to abuse |
| [Q07](q07-where-can-i-go-next/) | Where can I go next? | Other domains and forests |
| [Q08](q08-what-is-shared/) | What is shared? | Passwords left in files |

Two folders cover every question:

- [evasion/](evasion/): rules for the tricks that make the other rules blind
- [deception/](deception/): decoy objects that catch any tool

## One signal is weak, a sequence is strong

Every question on its own is often normal. A helpdesk technician runs `ipconfig /all`. An admin checks the members of Domain Admins. A monitoring tool lists sessions. If you alert on each one, the SOC drowns.

An attacker is different: they ask many questions in a row, from the same account, on the same machine, in a short time. One user running `whoami /all`, then `nltest /dclist`, then `net group "Domain Admins" /domain`, then `setspn -Q */*` within one hour is almost never normal.

So the strong detection is to count **how many different questions** the same user and host asked in one hour.

### Example in Splunk

This search reads process creation events (Sysmon 1 or 4688), gives each matching command the question it answers, and keeps the user and host combinations that asked three questions or more within one hour:

```spl
index=windows ((source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1) OR (source="XmlWinEventLog:Security" EventCode=4688))
| eval cmd=lower(coalesce(CommandLine, Process_Command_Line))
| eval question=case(
    match(cmd, "whoami.*/(priv|groups|all)|systeminfo|ipconfig.*/all"), "Q00 who am I",
    match(cmd, "nltest.*/(dsgetdc|dclist|dcname)|_ldap._tcp"), "Q01 where am I",
    match(cmd, "net1?(.exe)?\\s+(group|localgroup).*admin"), "Q02 who are the admins",
    match(cmd, "quser|qwinsta|net1?(.exe)?\\s+session"), "Q03 where are they logged in",
    match(cmd, "setspn.*\\s-q"), "Q04 weak accounts",
    match(cmd, "sharphound|-collectionmethod"), "Q05 what can I control",
    match(cmd, "nltest.*/(domain_trusts|all_trusts)"), "Q07 where next",
    match(cmd, "net1?(.exe)?\\s+view"), "Q08 what is shared")
| where isnotnull(question)
| bin _time span=1h
| stats dc(question) AS questions_asked values(question) AS questions values(cmd) AS commands BY _time, host, user
| where questions_asked >= 3
| sort - questions_asked
```

Adapt the index, source and field names to your Splunk setup. If your SIEM stores the alerts of these Sigma rules, the same idea is simpler: count the distinct rule names per user and host per hour.

### Why it works

- **It survives tool changes.** It counts questions, not tool names.
- **It cuts noise.** A helpdesk technician asks one question, an attacker asks five.
- **It gives the analyst the story.** The `commands` column shows the whole sequence in one row.

Start with a threshold of 3 and a one-hour window, then adjust after a week of results.
