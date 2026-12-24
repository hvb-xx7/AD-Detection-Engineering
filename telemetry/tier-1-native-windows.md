# Tier 1: native Windows logs

No extra software. Everything is turned on by GPO.

## Audit policies (Advanced Audit Policy Configuration)

| Setting | Where | Events | Used by |
| --- | --- | --- | --- |
| Process Creation + "Include command line in process creation events" | All machines | 4688 | LOLBins and tool command lines |
| Security Group Management (Success) | All machines | 4799 | Local Administrators group read |
| Detailed File Share (Success, Failure) | DCs and servers | 5145 | Named pipes: srvsvc, wkssvc, winreg, samr, svcctl |
| SAM object access on DCs (check that 4661 shows Object Server "Security Account Manager") | Domain controllers | 4661 | Privileged groups opened through SAM |
| Directory Service Access (Success) + SACL on decoys | Domain controllers | 4662 | Decoy object reads |

Check a machine:

```powershell
auditpol /get /category:*
```

## PowerShell logging (GPO: Administrative Templates > Windows Components > Windows PowerShell)

| Setting | Events | Used by |
| --- | --- | --- |
| Turn on PowerShell Script Block Logging | 4104 | PowerView, AD module, .NET calls |
| Windows PowerShell classic log (on by default) | 400 | PowerShell 2.0 downgrade |

## Volume

5145 is high on file servers and DCs. Collect it, but filter computer accounts at the SIEM, as the rules already do.
