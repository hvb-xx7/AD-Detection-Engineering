# Tier 2: extra telemetry

Telemetry you deploy and tune yourself.

## Sysmon

Use a maintained configuration (for example olafhartong/sysmon-modular) and check that these events are kept:

| Event | What it adds for discovery |
| --- | --- |
| 1 Process create | OriginalFileName (catches renamed LOLBins), hashes, parent process |
| 3 Network connection | Connections to 389, 636, 3268, 445 and 9389 (AD Web Services) by unusual processes |
| 7 Image load | System.DirectoryServices loaded by processes that should not query AD |
| 11 File create | Output files of collectors such as BloodHound |
| 22 DNS query | DC locator queries (_ldap._tcp) from user processes |

## LDAP client logging (Event 30)

The `Microsoft-Windows-LDAP-Client` provider logs the search filter, scope and process for every LDAP query sent through wldap32.dll.

- Turn it on: `wevtutil set-log "Microsoft-Windows-LDAP-Client/Debug" /enabled:true`
- It is an ETW debug log, so it needs an ETW collector (for example SilkETW or your SIEM agent's ETW input) to reach the SIEM.
- It does not see: AD Web Services (port 9389), tools that build their own LDAP packets, anything from Linux.

## DC Event 1644 (Field Engineering)

The domain controller logs the LDAP searches it receives, with the client IP and the filter.

Registry, on each DC:

```
HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics
  "15 Field Engineering" = 5 (DWORD)
HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters
  "Expensive Search Results Threshold" (DWORD)
  "Inefficient Search Results Threshold" (DWORD)
  "Search Time Threshold (msecs)" (DWORD)
```

Lower thresholds log more searches. Start high, measure the volume, then lower.

Important: the DC rewrites matching-rule OIDs. A filter sent as `userAccountControl:1.2.840.113556.1.4.803:=4194304` appears in 1644 as `userAccountControl & 4194304`, and the spaces are not always the same. A rule written for client logs will miss it on the DC. The 1644 rules in this repo use a regex that accepts any spacing.

Queries that come through AD Web Services show the client as `::1` (localhost) in 1644. The query and the user are still there, only the source IP is lost.

## What Tier 2 still cannot see

- Process names for queries from unmanaged machines (1644 gives only the IP)
- Queries below the 1644 thresholds
- Encrypted or custom LDAP clients on the endpoint (no Event 30)
