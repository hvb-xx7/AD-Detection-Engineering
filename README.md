# AD Detection Engineering

Detection engineering for Active Directory attacks, built for production networks.
Sigma rules, the logs each one needs, and what each rule misses.

I built this while preparing CRTP and CRTE. Every time I learned an attack, I asked the same thing from the other side: what would my SOC actually see?

## My philosophy

**1. Detect the question, not the tool.**
An attacker inside a domain keeps asking the same questions. Who are the admins? Where are they logged in? Which account is weak? PowerView, BloodHound and net.exe all ask these questions in different ways. Tools change, the questions stay. So this repo is organised by question.

**2. Every rule says what data it needs.**
A rule is useless if the log behind it is not collected. Each rule has a tier:

| Tier | Data | Example |
| --- | --- | --- |
| Tier 1 | Native Windows logs, turned on by policy | 4688, 4104, 4661, 4662, 4799, 5145 |
| Tier 2 | Sysmon | Events 3, 7 and 22 |

**3. Assume the attacker read my rule.**
Every question page has a bypass table: how a careful attacker avoids the rule, and whether something else still catches them. When nothing does, the page says so.

**4. Production first.**
Admins, backup agents and scanners ask the same questions every day. Each page says what normal looks like and gives the first triage steps.

**5. Only rules I am sure of.**
Every rule here fired on public recordings of real attacks, and I checked each match by hand. Rules I could not test are not in the repo.

## Structure

```
01-discovery/        8 attacker questions, plus evasion and deception
telemetry/           what to collect for each tier
templates/           page and rule templates
tools/               rule checks used by CI
```

Later phases (credential access, privilege escalation, lateral movement, persistence, domain dominance) will follow the same layout.

## Phase 1: Discovery

| # | Question | Rules |
| --- | --- | :---: |
| Q01 | [Where am I?](01-discovery/q01-where-am-i/) | 2 |
| Q02 | [Who are the admins?](01-discovery/q02-who-are-the-admins/) | 5 |
| Q03 | [Where are the admins logged in?](01-discovery/q03-where-are-admins-logged-in/) | 2 |
| Q04 | [Which accounts are weak?](01-discovery/q04-which-accounts-are-weak/) | 2 |
| Q05 | [What can I control?](01-discovery/q05-what-can-i-control/) | 1 |
| Q06 | [Which machines matter?](01-discovery/q06-which-machines-matter/) | 1 |
| Q07 | [Where can I go next?](01-discovery/q07-where-can-i-go-next/) | 2 |
| Q08 | [What is shared?](01-discovery/q08-what-is-shared/) | 2 |
| | [Evasion](01-discovery/evasion/) | 3 |
| | [Deception](01-discovery/deception/) | 1 |

21 rules. Each one fired on at least one of these public datasets: EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, SigmaHQ regression data, OTRF Security-Datasets, Hayabusa sample evtx. The dataset is named next to each rule.

## Using a rule

1. Check in [telemetry](telemetry/) that you collect the data the rule needs.
2. Convert the rule for your SIEM with sigma-cli.
3. Run it as a hunt for 7 days, add your normal activity as filters, then turn it into an alert.

The test data comes from attack labs, not real companies. Your network will have its own noise.

## Author

Hichem Belguendouz. Feedback and pull requests are welcome.
