# Start here

New to detection engineering or to Active Directory? This page explains the words used everywhere in this repo. Ten minutes of reading, then every page will make sense.

## The setting

| Word | What it means |
| --- | --- |
| Active Directory (AD) | The Microsoft system that manages users, computers and permissions in most companies. It lives on servers called domain controllers. |
| Domain controller (DC) | The server that holds Active Directory and answers its questions: who is this user, which groups is she in, can she log in. |
| Domain user | Any normal account in the company. By default, a domain user can read almost everything in AD. That is why discovery is so easy for attackers. |
| Foothold | The first machine an attacker controls, often a normal user's laptop after a phishing email. |

## The attack phase

| Word | What it means |
| --- | --- |
| Discovery | The phase where the attacker, already inside, looks around: who am I, who are the admins, where can I go. Nothing is broken yet. |
| MITRE ATT&CK | A public list of attacker techniques, each with an ID like T1069. Every page links the techniques it covers. |
| LOLBin | "Living off the land" binary. A normal Windows program, like net.exe or nltest.exe, used by an attacker. No malware to find, so detection relies on how it is used. |
| PowerView, BloodHound | Popular attacker tools for AD discovery. PowerView is a PowerShell script. BloodHound collects AD data and draws attack paths. |

## The defense side

| Word | What it means |
| --- | --- |
| Event ID | Windows writes a numbered event for many actions. 4688 = a program started. 4104 = a PowerShell script ran. Each rule says which events it needs. |
| Audit policy | The Windows settings that decide which events are written. Many useful events are off by default. See [telemetry](telemetry/). |
| Sysmon | A free Microsoft tool that writes extra, more detailed events. See [telemetry/tier-2-sysmon.md](telemetry/tier-2-sysmon.md). |
| SIEM | The platform where a SOC collects and searches logs, for example Splunk, Microsoft Sentinel or Elastic. |
| Sigma | A common format to write detection rules once and convert them for any SIEM. Every rule in this repo is a Sigma file. |
| Tier | In this repo, the kind of logs a rule needs. Tier 1 = native Windows logs. Tier 2 = Sysmon. |
| False positive | An alert on normal activity. Every rule lists its known false positives. |
| Decoy | A fake object, for example an account nobody uses, placed to catch attackers. Any touch of it is suspicious. See [deception](01-discovery/deception/). |

## How to read a question page

1. **How the attack works**: the attack in a few steps, with links to the research behind it.
2. **Ways to do it**: the different methods and tools, and whether a rule here catches each one.
3. **What normal looks like**: the legitimate activity that can look the same.
4. **Rules**: each rule, the tier it needs, and the public dataset it fired on.
5. **Not covered, and why**: honest gaps.
6. **Triage**: the first questions an analyst should ask.

## Reading a Sigma rule

```yaml
title: SPN Search With Setspn          # what it detects
logsource:                             # which logs it reads
  category: process_creation           #   program start events (4688 or Sysmon 1)
detection:
  selection:
    Image|endswith: '\setspn.exe'      # the program is setspn.exe
    CommandLine|contains: ' -q'        # and it is used to search
  condition: selection
falsepositives:
  - Admins checking for duplicate SPNs # when it fires on normal activity
level: medium                          # how serious an alert is
```
