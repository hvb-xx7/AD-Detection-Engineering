# Discovery coverage

Which data source answers which question. ✔ = a rule in this repo uses it. ○ = useful for hunting, no rule yet.

| Question | 4688 / Sysmon 1 | 4104 | 4799 | 4661 (DC) | 5145 | 4662 decoys | Sysmon 3/7/11/22 | LDAP Event 30 | DC 1644 | Identity sensor |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| Q01 Where am I? | ✔ | ○ | | | | | ✔ (22) | | | DNS recon |
| Q02 Who are the admins? | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | | ✔ | ○ | LDAP / SAMR recon |
| Q03 Where are admins logged in? | ✔ | ✔ | | | ✔ | | ○ (3) | | | SMB session recon |
| Q04 Which accounts are weak? | ✔ | ✔ | | | | ✔ | | ✔ | ✔ | LDAP recon |
| Q05 What can I control? | ✔ | ✔ | | | | ✔ | ✔ (11) | ○ | ○ | LDAP recon |
| Q06 Which machines matter? | | ✔ | | | | ✔ | | ○ | ✔ | LDAP recon |
| Q07 Which certificates can I abuse? | ✔ | ○ | | | | | | ○ | ✔ | Partial |
| Q08 Where can I go next? | ✔ | ✔ | | | | | | ○ | ✔ | LDAP recon |
| Q09 What is shared? | ✔ | ✔ | | | ○ | | | | | SMB recon |

## Reading this table

- A column full of ✔ that you do not collect is your biggest gap. Fix that first.
- DC-side Tier 1 sources (4661, 5145 on the DC, 4662 decoys) are the only native logs that see tools run from Linux or unmanaged machines.
- DC 1644 is the only Tier 2 source that sees every LDAP query, from anywhere.
