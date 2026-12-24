# Tier 1: native Windows logs

No extra software. Everything is turned on by GPO.

## Audit policies (Advanced Audit Policy Configuration)

| Subcategory | Where | Events | Used by | Volume |
| --- | --- | --- | --- | --- |
| Process Creation + "Include command line in process creation events" | All machines | 4688 | LOLBins, tool command lines | Medium |
| Security Group Management (Success) | All machines | 4798, 4799 | Local group enumeration | Low |
| Detailed File Share (Success, Failure) | DCs and servers | 5145 | Named pipes: srvsvc, wkssvc, winreg (sessions), samr (users and groups), svcctl (local admin hunting) | High on file servers |
| File Share (Success) | Servers | 5140 | Share access from many hosts | Medium |
| Directory Service Access (Success) + SACL on decoys | Domain controllers | 4662 | Decoy object reads | Low if the SACL is only on decoys |
| SAM object access (check it produces 4661 with Object Server "Security Account Manager") | Domain controllers | 4661 | Privileged groups opened through SAM, from any client | Medium |

Check a machine:

```powershell
auditpol /get /category:*
```

## PowerShell logging (GPO: Administrative Templates > Windows Components > Windows PowerShell)

| Setting | Events | Used by |
| --- | --- | --- |
| Turn on PowerShell Script Block Logging | 4104 | PowerView, AD module, in-memory scripts |
| Turn on Module Logging | 4103 | Cmdlet parameters |
| Windows PowerShell classic log | 400 | PowerShell 2.0 downgrade |

## What Tier 1 cannot see

- The original file name of a renamed binary (4688 has no OriginalFileName)
- LDAP queries and the process that sent them
- Anything done from a machine you do not monitor, except what the DC records (4661, 4662, 5145 on the DC)
- PowerShell 2.0 sessions, which do not write 4104
