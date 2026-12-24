# Tier 1: native Windows logs

No extra software. Everything is turned on by Group Policy (GPO).

## Audit policies

Path in the Group Policy editor: Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration.

| Setting | Where | Events | Used by |
| --- | --- | --- | --- |
| Detailed Tracking > Audit Process Creation (Success), plus "Include command line in process creation events" | All machines | 4688 | LOLBins and tool command lines |
| Account Management > Audit Security Group Management (Success) | All machines | 4799 | Local Administrators group read |
| Object Access > Audit Detailed File Share (Success, Failure) | DCs and servers | 5145 | Named pipes: srvsvc, wkssvc, winreg, samr, svcctl |
| DS Access > Audit Directory Service Access (Success) | Domain controllers | 4661, 4662 | Privileged groups opened through SAM, decoy reads |

"Include command line in process creation events" is a separate setting: Administrative Templates > System > Audit Process Creation. Without it, 4688 shows that net.exe ran, but not what it was asked.

## PowerShell logging

Path: Administrative Templates > Windows Components > Windows PowerShell.

| Setting | Events | Used by |
| --- | --- | --- |
| Turn on PowerShell Script Block Logging | 4104 | PowerView, AD module, .NET calls |
| Windows PowerShell classic log (on by default) | 400 | PowerShell 2.0 downgrade |

## Check that a machine really logs this

A GPO can be set and still not apply, for example because another policy overrides it. Microsoft notes that Group Policy does not always report the real audit state, while auditpol does. So check on the machine itself, in an admin command prompt:

```
auditpol /get /category:*
```

It lists every audit setting and its state. Look for the lines this repo needs:

```
  Process Creation                        Success
  Security Group Management               Success
  Detailed File Share                     No Auditing     <- 5145 is never written here
  Directory Service Access                Success
```

`No Auditing` next to a setting means the events of that row are never written on that machine, and the rules that need them cannot fire. Check one workstation, one server and one domain controller.

## Volume

5145 is busy on file servers and domain controllers. Collect it, and let the rules filter computer accounts, as they already do. Test the volume on one server before rolling it out everywhere.

## What Tier 1 cannot see

- The original name of a renamed program (4688 records only the current file name)
- PowerShell 2.0 sessions, which do not write 4104 (the downgrade rule catches the switch itself)
- Which program on a remote machine sent a request to the DC

## References

- [auditpol get, Microsoft](https://learn.microsoft.com/windows-server/administration/windows-commands/auditpol-get)
- [Monitoring Active Directory for signs of compromise, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/monitoring-active-directory-for-signs-of-compromise)
