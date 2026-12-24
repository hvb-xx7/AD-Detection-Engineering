# Tier 2: Sysmon

Use a maintained configuration (for example olafhartong/sysmon-modular) and check that these events are kept:

| Event | Used by |
| --- | --- |
| 1 Process create | Same rules as 4688, if you collect Sysmon instead |
| 3 Network connection | LDAP connections (389, 636, 3268, 3269) from unusual processes |
| 7 Image load | System.DirectoryServices loaded by processes that should not query AD |
| 22 DNS query | DC locator queries (_ldap._tcp, _kerberos._tcp) from user processes |

Events 3 and 7 are noisy without tuning. The rules already filter the noise found in the test data.
