# AD Detection Engineering

Detection engineering for Active Directory attacks, built for production networks.
Sigma rules, the telemetry each one needs, and an honest list of what each rule misses.

I built this while preparing CRTP and CRTE. Every time I learned an attack, I asked the same thing from the other side: what would my SOC actually see?

## My philosophy

**1. Detect the question, not the tool.**
An attacker inside a domain keeps asking the same questions. Who are the admins? Where are they logged in? Which account is weak? PowerView, BloodHound, net.exe and a Python script from Linux all ask these questions in different ways. Tools change every month, the questions never change. So this repo is organised by question.

**2. Every rule says what data it needs.**
A rule is useless if the log behind it is not collected. Each rule is labelled with a tier:

| Tier | Data | Example |
| --- | --- | --- |
| Tier 1 | Native Windows logs, turned on by policy | 4688, 4104, 4662, 4799, 5145 |
| Tier 2 | Extra telemetry you deploy | Sysmon, LDAP client logging, DC Event 1644 |
| Tier 3 | EDR and identity sensors | Built-in alerts and telemetry of these products |

A team with only Tier 1 still gets value. A team with all three tiers gets layers.

**3. Assume the attacker read my rule.**
Every question page has a bypass table: how a careful attacker avoids the rule, and what still catches them. LOLBins, renamed binaries, PowerShell downgrade, in-memory tools, Linux tools that never touch an endpoint. If nothing catches a bypass, the page says so.

**4. Production first.**
Admins, backup agents and scanners ask the same questions every day. Each page says what normal activity looks like and gives the first triage steps. A rule that floods the SOC is worse than no rule.

**5. Sigma only.**
Rules are written once in Sigma and work in any SIEM after conversion.

## Structure

```
01-discovery/        9 attacker questions, plus evasion and deception
telemetry/           what to collect for each tier, and the gaps
tests/               every rule run against public attack recordings, with results
templates/           page and rule templates
tools/               rule checks used by CI
```

Later phases (credential access, privilege escalation, lateral movement, persistence, domain dominance) will follow the same layout.

## Phase 1: Discovery

| # | Question | Tier 1 | Tier 2 | Tier 3 |
| --- | --- | :---: | :---: | :---: |
| Q01 | [Where am I?](01-discovery/q01-where-am-i/) | ✔ | ✔ | ✔ |
| Q02 | [Who are the admins?](01-discovery/q02-who-are-the-admins/) | ✔ | ✔ | ✔ |
| Q03 | [Where are the admins logged in?](01-discovery/q03-where-are-admins-logged-in/) | ✔ |  | ✔ |
| Q04 | [Which accounts are weak?](01-discovery/q04-which-accounts-are-weak/) | ✔ | ✔ | ✔ |
| Q05 | [What can I control?](01-discovery/q05-what-can-i-control/) | ✔ | ✔ | ✔ |
| Q06 | [Which machines matter?](01-discovery/q06-which-machines-matter/) | ✔ | ✔ | ✔ |
| Q07 | [Which certificates can I abuse?](01-discovery/q07-which-certificates-can-i-abuse/) | ✔ | ✔ | partial |
| Q08 | [Where can I go next?](01-discovery/q08-where-can-i-go-next/) | ✔ | ✔ | ✔ |
| Q09 | [What is shared?](01-discovery/q09-what-is-shared/) | ✔ |  | ✔ |
| | [Evasion](01-discovery/evasion/) and [deception](01-discovery/deception/) | ✔ | ✔ | |

## Tested against public attack data

Before calling a rule tested, I searched EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, the Hayabusa samples, SigmaHQ regression data, all OTRF Windows datasets and published research (Huntress, FalconForce, MDSec, SigmaHQ, Splunk, Elastic). The rules ran against more than 790,000 events.

| Label | Meaning | Rules |
| --- | --- | --- |
| Tested | Fired on a real attack recording, checked by hand | 21 |
| Checked | No recording found, logic and fields match published detections or real events | 15 |
| Not tested | Nothing found anywhere | 1 |

The tests found noise and gaps. I filtered the noise, added 4 rules and fixed 5 others.

Full results, sources, and how to run the test yourself: [tests/](tests/)

## Using a rule

1. Read the [telemetry](telemetry/) page and check that you collect the data the rule needs.
2. Convert the rule for your SIEM with sigma-cli.
3. Run it as a hunt for 7 days, add your normal activity as filters, then turn it into an alert.

## Author

Hichem Belguendouz. Feedback and pull requests are welcome.
