# Phase 1: Discovery

After the first foothold, the attacker asks the domain nine questions. Each folder is one question.

| # | Question | Leads to |
| --- | --- | --- |
| [Q01](q01-where-am-i/) | Where am I? | Every other question |
| [Q02](q02-who-are-the-admins/) | Who are the admins? | Targets for credential theft |
| [Q03](q03-where-are-admins-logged-in/) | Where are the admins logged in? | Lateral movement |
| [Q04](q04-which-accounts-are-weak/) | Which accounts are weak? | Kerberoasting, AS-REP roasting |
| [Q05](q05-what-can-i-control/) | What can I control? | ACL abuse, GPO abuse |
| [Q06](q06-which-machines-matter/) | Which machines matter? | Delegation abuse, LAPS, SQL links |
| [Q07](q07-which-certificates-can-i-abuse/) | Which certificates can I abuse? | ADCS abuse |
| [Q08](q08-where-can-i-go-next/) | Where can I go next? | Trust abuse |
| [Q09](q09-what-is-shared/) | What is shared? | Passwords in files |

Two folders cover every question:

- [evasion/](evasion/): rules for the tricks that make other rules blind (renamed binaries, PowerShell 2.0, in-memory tools, AD Web Services)
- [deception/](deception/): decoy objects that catch every tool and every protocol

## How to read a question page

1. **Why they ask**: what the answer gives the attacker
2. **How they ask**: LOLBins, PowerShell, tools, Linux, and the protocol each one uses
3. **Normal activity**: who else does the same thing legitimately
4. **Detection by tier**: the rules, grouped by the data they need
5. **Bypasses**: how to avoid each rule, and what still catches it
6. **Hardening**: how to make the question harder to answer
7. **Triage**: first questions for the analyst

## One signal is weak, a sequence is strong

Each question alone is often normal. The same account or host asking Q01, then Q02, then Q04 in one hour is not. Correlate the alerts of this phase by user and by source host in your SIEM.
