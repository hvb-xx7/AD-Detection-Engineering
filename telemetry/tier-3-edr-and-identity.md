# Tier 3: EDR and identity sensors

Tier 3 is not about writing Sigma. These products have their own detections and telemetry. The work is to know what they cover, turn on what is off, and test it.

## Identity sensor on domain controllers

Sensors that read DC traffic (for example Microsoft Defender for Identity) have built-in reconnaissance alerts for LDAP, SAMR, SMB session and DNS enumeration.

Check:

- The sensor is installed on **every** DC, including read-only DCs and the ADCS server if supported
- Reconnaissance alerts are enabled and not filtered out in your SIEM
- Your known scanners and admin tools are excluded by account, not by turning the alert off

## EDR

Check, for each item, whether your EDR records it and whether you can search it:

| Data | Why it matters |
| --- | --- |
| Full command line | Tier 1 rules work on EDR data too |
| LDAP queries with the search filter | Same value as LDAP client logs, without ETW setup |
| .NET assembly loads in memory | Catches in-memory collectors |
| Network connections per process | Catches AD Web Services and LDAP from odd processes |

## How to test Tier 3

Run a known, safe enumeration (for example `net group "Domain Admins" /domain` from a test account) and confirm that the alert or the telemetry shows up, with the right user and host. Record the result in the question page.
