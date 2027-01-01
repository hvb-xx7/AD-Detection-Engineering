# AD Detection Engineering

Detection rules for Active Directory attacks, written in Sigma, with the logs each rule needs, how the attack really works, and what each rule misses.

The repo is for SOC analysts and detection engineers, and also for people who are starting. If you are new, read [START-HERE.md](START-HERE.md) first. It explains every word used in this repo in plain language.

I built this while preparing CRTP and CRTE. Every time I learned an attack, I asked the same thing from the other side: what would my SOC actually see?

## How it works with Close the Path

[Close the Path](https://github.com/hvb-xx7/active-directory-close-the-path) removes the weakness. This repo looks at what remains: what the attacker does, and which logs show it.

| Close the Path | This repo |
| --- | --- |
| Which weakness opens a path? | What does the attacker do on it? |
| How do we close it? | Which log shows it? |
| Who decides the change? | What does the rule miss? |

Close the path first. Detect what you cannot close.

## The approach

**1. Detect the question, not the tool.**
An attacker inside a network keeps asking the same questions. Who am I on this machine? Who are the admins? Where are they logged in? PowerView, BloodHound, net.exe and a Python script from Linux all ask these questions in different ways. Tools change, the questions stay. So this repo is organised by question.

**2. Every rule says what data it needs.**
A rule is useless if the log behind it is not collected. Each rule has a tier:

| Tier | Data | Example |
| --- | --- | --- |
| Tier 1 | Native Windows logs, turned on by policy | 4688, 4104, 4661, 4662, 4799, 5145 |
| Tier 2 | Sysmon | Events 3, 7 and 22 |

**3. Assume the attacker read the rule.**
Every question page lists the other ways to do the same attack, says which ones the rules catch, and says plainly what is not covered and why.

**4. Production first.**
Admins, backup agents and scanners ask the same questions every day. Each page says what normal looks like and gives the first triage steps.

**5. Only rules that fired on real attack data.**
Every rule here was run against public recordings of real attacks, and every match was checked by hand. Rules that could not be tested are not in the repo.

## Structure

```
START-HERE.md        the words and ideas used in this repo, for beginners
01-discovery/        9 attacker questions (Q00 to Q08), plus evasion and deception
telemetry/           which logs to turn on, why, and how to check them
tools/               the check that validates every rule
```

Later phases (credential access, privilege escalation, lateral movement, persistence, domain dominance) will follow the same layout.

## Phase 1: Discovery

| # | Question | Rules |
| --- | --- | :---: |
| Q00 | [Who am I on this machine?](01-discovery/q00-who-am-i-on-this-machine/) | 3 |
| Q01 | [Where am I in the domain?](01-discovery/q01-where-am-i/) | 2 |
| Q02 | [Who are the admins?](01-discovery/q02-who-are-the-admins/) | 5 |
| Q03 | [Where are the admins logged in?](01-discovery/q03-where-are-admins-logged-in/) | 2 |
| Q04 | [Which accounts are weak?](01-discovery/q04-which-accounts-are-weak/) | 2 |
| Q05 | [What can I control?](01-discovery/q05-what-can-i-control/) | 1 |
| Q06 | [Which machines matter?](01-discovery/q06-which-machines-matter/) | 1 |
| Q07 | [Where can I go next?](01-discovery/q07-where-can-i-go-next/) | 2 |
| Q08 | [What is shared?](01-discovery/q08-what-is-shared/) | 2 |
| | [Evasion](01-discovery/evasion/) | 3 |
| | [Deception](01-discovery/deception/) | 1 |

## How the rules were tested

**What I used.** Public recordings of real attacks. Security researchers ran attack tools in their own labs, recorded every Windows log, and published the files for free:

| Dataset | What it is |
| --- | --- |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Windows event log files, sorted by attack technique |
| [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | A large set of event logs with a lot of Active Directory activity |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | Recorded attack sessions from the Open Threat Research Forge |
| [SigmaHQ regression data](https://github.com/SigmaHQ/sigma) | Real events that SigmaHQ keeps to test its own rules |
| [Hayabusa sample evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx) | A collection of samples from several projects |

**Why public data.** Anyone can download the same files and check my results. It also covers tools and situations I could never run in a production network. Using shared test data is normal practice in detection engineering: SigmaHQ itself keeps regression data for its rules.

**How.** [Zircolite](https://github.com/wagga40/Zircolite) runs Sigma rules directly on these log files. Every match was then read by hand to confirm it was the attack and not a side event. When a rule fired on normal activity, I added a filter. When a rule missed an attack, I fixed it or wrote a new one.

**Limit.** These are lab recordings, not a real company. A rule that is quiet here can still be noisy in your network. Run each rule as a hunt for 7 days before you alert on it.

## Credit

Most of these attacks are documented by others, and many public rules cover parts of them. Each question page links the attack research it relies on (MITRE ATT&CK, ired.team, SpecterOps, adsecurity.org and others) and the similar rules that already exist in SigmaHQ. What this repo adds is the organisation by attacker question, the telemetry and coverage view, and the testing notes.

## Using a rule

1. Check in [telemetry](telemetry/) that you collect the data the rule needs.
2. Convert the rule for your SIEM with sigma-cli.
3. Run it as a hunt for 7 days, add your normal activity as filters, then turn it into an alert.

Feedback and pull requests are welcome.
