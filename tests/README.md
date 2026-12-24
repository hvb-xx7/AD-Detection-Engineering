# Tests

Before calling a rule tested, I looked for real attack data and published detections for it in all of these places:

| Source | What it is | Used |
| --- | --- | --- |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | evtx recordings of attacks, by tactic | Run |
| [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | Large evtx set, a lot of AD activity (4661, 4662, 5145) | Run |
| [Hayabusa sample evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx) | Collection of samples from several projects | Run |
| [SigmaHQ regression data](https://github.com/SigmaHQ/sigma) | Real events stored for SigmaHQ rules | Run, and SigmaHQ rules compared |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | All Windows atomic datasets | Run |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Recorded attacks, many PowerShell ones | Not reachable from my test machine (Git LFS). To do. |
| Published research | Huntress "From Code to Coverage" (LDAP, 1644, ADWS), FalconForce (SOAPHound), MDSec, Unit 42, Splunk and Elastic rules | Read, to check field names and values |

In total the rules ran against more than 790,000 events. Engine: [Zircolite](https://github.com/wagga40/Zircolite).

## Three labels

- **Tested:** the rule fired on a real attack recording, and I checked by hand that the match was the attack.
- **Checked:** no recording found, but the logic and field names match published detections or real events shown by researchers.
- **Not tested:** nothing found in any of the sources above.

## Result

| Label | Rules |
| --- | --- |
| Tested | 21 |
| Checked | 15 |
| Not tested | 1 |

### Tested

| Question | Rule | Fired on |
| --- | --- | --- |
| deception | t1-decoy-object-read-4662.yml | `ID4662-4624-Honeypot account property read.evtx`<br>`ID4662-Sensitve DPAPI attributes accessed.evtx` |
| evasion | t1-powershell-downgrade-v2.yml | `T1562.010_DowngradeAttack_PowerShell.evtx` |
| evasion | t2-directoryservices-loaded-unusual-process.yml | `cmd_sharpview_pcre_net_2020-10-2920232423.json`<br>`covenant_com_wsman_automation_2020-10-13002455.json`<br>`covenant_getdomaingroup_ldap_searchrequest_domain_admins_2020-09-22141005.json`<br>`covenant_psremoting_command_2020-08-06115603.json`<br>`empire_msbuild_dcerpc_wmi_smb_2020-09-20173857.json`<br>`empire_psinject_PEinjection_2020-08-07143205.json` ... |
| evasion | t2-ldap-connection-unusual-process.yml | `cmd_sharpview_pcre_net_2020-10-2920232423.json`<br>`covenant_getdomaingroup_ldap_searchrequest_domain_admins_2020-09-22141005.json`<br>`covenant_sharpsc_stop_dcerpc_smb_svcctl_2020-08-06031938.json`<br>`discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx`<br>`empire_find_localadmin_smb_svcctl_OpenSCManager_2020-09-22021559.json`<br>`empire_powerview_ldap_ntsecuritydescriptor_2020-09-21130944.json` ... |
| q01-where-am-i | t1-lolbin-dc-locator-discovery.yml | `e6313acd-208c-44fc-a0ff-db85d572e90e.evtx` |
| q01-where-am-i | t2-dns-dc-locator-query-by-user-process.yml | `cmd_sharpview_pcre_net_2020-10-2920232423.json`<br>`empire_powerview_ldap_ntsecuritydescriptor_2020-09-21130944.json`<br>`purplesharp_ad_playbook_I_2020-10-22042947.json` |
| q02-who-are-the-admins | t1-local-administrators-enumerated-4799.yml | `4799_remote_local_groups_enumeration.evtx`<br>`ID4799-4624-Local admin group enumerated by SharpHound.evtx`<br>`discovery_local_user_or_group_windows_security_4799_4798.evtx`<br>`empire_shell_net_localgroup_administrators_2020-09-21191843.json` |
| q02-who-are-the-admins | t1-net-privileged-group-enumeration.yml | `empire_shell_net_localgroup_administrators_2020-09-21191843.json`<br>`empire_shell_rpc_samr_smb_group_domain_admins_standard_user_2020-09-21040850.json` |
| q02-who-are-the-admins | t1-powershell-privileged-group-enumeration.yml | `ID800-4103-4104-Domain group discovery via PowerShell.evtx` |
| q02-who-are-the-admins | t1-sam-privileged-group-lookup-4661.yml | `ID4661-SAM sensitive domain users & groups discovery.evtx`<br>`dicovery_4661_net_group_domain_admins_target.evtx`<br>`empire_shell_rpc_samr_smb_group_domain_admins_standard_user_2020-09-21040850.json` |
| q02-who-are-the-admins | t1-samr-pipe-access-5145.yml | `ID4656, 5145, 4674-Impacket secret dump via SMB.evtx`<br>`ID4724-5145-password reset with setNTLM (Mimikatz).evtx`<br>`ID5140-5145-Bloodhound-SharpHound enumeration via SMB.evtx`<br>`dicovery_4661_net_group_domain_admins_target.evtx`<br>`discovery_bloodhound.evtx`<br>`empire_schtasks_creation_execution_elevated_user_2020-09-21175806.json` ... |
| q03-where-are-admins-logged-in | t1-local-admin-check-svcctl-5145.yml | `ID4656, 5145, 4674-Impacket secret dump via SMB.evtx`<br>`ID47x,4661-4662,5136,4688,4697-SAM the admin (CVE-2021-42287).evtx`<br>`ID5140-5145,4688,4697-Encrypted payload deployed with service over SMB (GLOBAL).evtx`<br>`ID5145-4624-DonPAPI full extraction.evtx`<br>`ID5145-remote service creation over SMB.evtx`<br>`ID5145-remote shell execution via SMB admin share.evtx` ... |
| q03-where-are-admins-logged-in | t1-session-enumeration-named-pipes-5145.yml | `ID4624,4688,5140,5145-Eternal Romance - MS17_010_psexec (GLOBAL).evtx`<br>`ID4656, 5145, 4674-Impacket secret dump via SMB.evtx`<br>`ID4688-5145-WMIexec execution via SMB.evtx`<br>`ID5140-5145-Bloodhound-SharpHound enumeration via SMB.evtx`<br>`ID5145-4624-DonPAPI full extraction.evtx`<br>`ID5145-user file-credentials-browser dump via network share.evtx` ... |
| q04-which-accounts-are-weak | t1-powershell-weak-account-enumeration.yml | `a861d835-af37-4930-bcd6-5b178bfb54df.evtx`<br>`ddcd88cb-7f62-4ce5-86f9-1704190feb0a.evtx` |
| q04-which-accounts-are-weak | t1-setspn-spn-query.yml | `ID1-SPN discovery (SYSMON process).evtx`<br>`ID4688-List all Service Principal Names (SPN).evtx`<br>`ID4688-SPN added to an account.evtx` |
| q05-what-can-i-control | t1-bloodhound-collector-cmdline.yml | `f376c8a7-a2d0-4ddc-aa0c-16c17236d962.evtx` |
| q06-which-machines-matter | t1-powershell-delegation-laps-gmsa-enumeration.yml | `cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5.evtx` |
| q08-where-can-i-go-next | t1-lolbin-trust-discovery.yml | `3bad990e-4848-4a78-9530-b427d854aac0.evtx` |
| q08-where-can-i-go-next | t1-powershell-trust-enumeration.yml | `ID800,4103,4104-Active Directory Forest PowerShell class.evtx` |
| q09-what-is-shared | t1-lolbin-share-discovery.yml | `ID4688-Network share discovery or connection via commandline.evtx`<br>`PanacheSysmon_vs_AtomicRedTeam01.evtx` |
| q09-what-is-shared | t1-powershell-share-hunting.yml | `99c49d9c-34ea-45f7-84a7-4751ae6b2cbc.evtx`<br>`bd5971a7-626d-46ab-8176-ed643f694f68.evtx`<br>`dcd74b95-3f36-4ed9-9598-0490951643aa.evtx` |

The decoy rule was tested with the decoy GUID from the honeypot recording in EVTX-to-MITRE-Attack. In your network you put your own GUID.

### Checked

| Question | Rule | Checked against |
| --- | --- | --- |
| evasion | t1-powershell-version2-cmdline.yml | Same logic as SigmaHQ proc_creation_win_powershell_downgrade_attack |
| evasion | t2-adws-connection-unusual-process.yml | Same logic as SigmaHQ net_connection_win_adws_unusual_connection, the FalconForce SOAPHound post and the Splunk and Elastic ADWS rules |
| evasion | t2-renamed-recon-lolbin.yml | OriginalFileName nltestrk.exe confirmed in SigmaHQ proc_creation_win_nltest_recon |
| q02-who-are-the-admins | t2-ldap-privileged-query-client.yml | Same log source, Event 30 and SearchFilter field as SigmaHQ win_ldap_recon |
| q03-where-are-admins-logged-in | t1-lolbin-session-query.yml | Same tools as SigmaHQ proc_creation_win_susp_local_system_owner_account_discovery (qwinsta, quser) |
| q03-where-are-admins-logged-in | t1-powershell-user-hunting.yml | Function names match SigmaHQ posh_ps_powerview_malicious_commandlets |
| q04-which-accounts-are-weak | t2-ldap-weak-account-filter-client.yml | Same log source, Event 30 and SearchFilter field as SigmaHQ win_ldap_recon |
| q04-which-accounts-are-weak | t2-ldap-weak-account-filter-dc-1644.yml | Rewritten "& value" form shown in real 1644 events by the Huntress "From Code to Coverage" series and the Troopers 2026 talk. The field name depends on your parser. |
| q05-what-can-i-control | t1-powershell-acl-gpo-enumeration.yml | Function names match SigmaHQ posh_ps_powerview_malicious_commandlets |
| q05-what-can-i-control | t2-bloodhound-output-file.yml | Same file names as SigmaHQ file_event_win_bloodhound_collection and the Splunk rule "Detect SharpHound File Modifications" |
| q06-which-machines-matter | t2-ldap-delegation-filter-dc-1644.yml | Rewritten "& value" form shown in real 1644 events by the Huntress "From Code to Coverage" series (findDelegation.py example). The field name depends on your parser. |
| q07-which-certificates-can-i-abuse | t1-adcs-enumeration-tool-cmdline.yml | Same arguments as the Certify documentation (GhostPack/Certify README) and the Splunk rule "Detect Certify Command Line Arguments" |
| q07-which-certificates-can-i-abuse | t2-ldap-certificate-template-query-dc-1644.yml | 1644 filter field confirmed by the Huntress series and MDSec. No recording of a template search found. |
| q08-where-can-i-go-next | t2-ldap-trusteddomain-query-dc-1644.yml | 1644 filter field confirmed by the Huntress series and MDSec. No recording of a trust search found. |
| q09-what-is-shared | t1-share-crawler-tool.yml | Snaffler is listed in SigmaHQ proc_creation_win_powershell_malicious_cmdlets |

### Not tested

| Question | Rule |
| --- | --- |
| q07-which-certificates-can-i-abuse | t1-certutil-adcs-discovery.yml |

## What the tests changed

**Noise found and filtered**
- 4799 (local admins enumerated): consent.exe (UAC), svchost.exe, SearchIndexer.exe, esentutl.exe, ntdsutil.exe and the Azure guest agent all triggered it. Filtered. CallerProcessName "-" is kept, it is the remote case (SharpHound).
- net.exe privileged groups: it fired on `net localgroup administrators X /add` and `/delete`. That is account change, not discovery. Filtered.
- LDAP connection from unusual process: ADWS service, DFSR, ADFS, dsregcmd, task hosts and IIS were the noise. Filtered.
- System.DirectoryServices loaded: WmiPrvSE, wsmprovhost and mscorsvw were the noise. Filtered.

**Gaps found and fixed**
- `net group "Domain Admins" /domain` was invisible on the DC side. New rule on 4661 (SID ending -512). Works for Linux tools too.
- New rules for the `samr` pipe (user and group enumeration) and the `svcctl` pipe (local admin hunting).
- `Get-ADGroupMember -Identity 'Administrators'` was missed because the rule looked for "Admins". Fixed.
- Delegation search with the raw LDAP filter `1.2.840.113556.1.4.803:=524288` was missed (SigmaHQ sample). Added.
- `[System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()` was missed. Added to the trust rule.
- Event 1644 writes `& 4194304` with varying spaces (Huntress research). My rules expected `&4194304` with no space and would never match. Changed to a regex.

**Confirmed by the data**
- The in-memory rule caught Covenant (`GruntHTTP.exe`), Rubeus, SharpView and a generic payload loading the AD libraries.
- The `svcctl` and `srvsvc` rules also fire on PsExec-style lateral movement, and `samr` on Zerologon and secretsdump. Same pipes, also malicious.

## Limits

- These recordings come from attack labs, not real companies. A rule quiet here can still be noisy in your network. Run each rule as a hunt for 7 days before you alert on it.
- Splunk attack_data is still to do.

## Run it yourself

```bash
tests/run.sh
```
