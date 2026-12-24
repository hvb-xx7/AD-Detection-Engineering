# Discovery coverage

Which log source each question uses. Every ✔ is a tested rule in this repo.

| Question | 4688 / Sysmon 1 | 4104 | 4799 | 4661 (DC) | 5145 | 4662 decoys | Sysmon 3 / 7 / 22 |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| Q00 Who am I on this machine? | ✔ | | | | | | |
| Q01 Where am I in the domain? | ✔ | | | | | | ✔ (22) |
| Q02 Who are the admins? | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | |
| Q03 Where are admins logged in? | | | | | ✔ | | |
| Q04 Which accounts are weak? | ✔ | ✔ | | | | ✔ | |
| Q05 What can I control? | ✔ | | | | | ✔ | ✔ (7) |
| Q06 Which machines matter? | | ✔ | | | | ✔ | |
| Q07 Where can I go next? | ✔ | ✔ | | | | | |
| Q08 What is shared? | ✔ | ✔ | | | | | |
| Evasion | | | | | | | ✔ (3, 7) |

## Reading this table

- A column you do not collect is your biggest gap. Fix that first.
- The DC and target logs (4661, 4662, 5145) still work when the attacker uses a machine you do not monitor.
