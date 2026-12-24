# Phase 1: Discovery

After the first foothold, the attacker asks the domain a few questions. Each folder is one question.

| # | Question | Leads to |
| --- | --- | --- |
| [Q01](q01-where-am-i/) | Where am I? | Every other question |
| [Q02](q02-who-are-the-admins/) | Who are the admins? | Targets for credential theft |
| [Q03](q03-where-are-admins-logged-in/) | Where are the admins logged in? | Lateral movement |
| [Q04](q04-which-accounts-are-weak/) | Which accounts are weak? | Kerberoasting, AS-REP roasting |
| [Q05](q05-what-can-i-control/) | What can I control? | ACL abuse |
| [Q06](q06-which-machines-matter/) | Which machines matter? | Delegation abuse, LAPS, SQL links |
| [Q07](q07-where-can-i-go-next/) | Where can I go next? | Trust abuse |
| [Q08](q08-what-is-shared/) | What is shared? | Passwords in files |

Two folders cover every question:

- [evasion/](evasion/): rules for the tricks that make other rules blind
- [deception/](deception/): decoy objects that catch any tool

## One signal is weak, a sequence is strong

Each question alone is often normal. The same account or host asking Q01, then Q02, then Q04 in one hour is not. Correlate the alerts of this phase by user and by source host in your SIEM.
