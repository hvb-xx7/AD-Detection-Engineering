# Tests

I ran every rule against public recordings of real attacks, to check two things:

1. Does the rule fire when the attack happens?
2. Does it fire on things that are not the attack?

## Data and tool

| | |
| --- | --- |
| Recordings | [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (278 evtx files, all tactics) and [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (Windows discovery datasets) |
| Engine | [Zircolite](https://github.com/wagga40/Zircolite), which runs Sigma rules directly on the logs |
| Size | About 53,000 events |
| Run it yourself | `tests/run.sh` |

## Result

**9 rules fired on real attack recordings.** They are marked `status: test`.

**28 rules had no public recording to test against.** They stay `status: experimental` until I find or record one.

### Rules that fired

| Question | Rule | Fired on |
| --- | --- | --- |
| evasion | t2-directoryservices-loaded-unusual-process.yml | `covenant_getdomaingroup_ldap_searchrequest_domain_admins_2020-09-22141005.json` |
| evasion | t2-ldap-connection-unusual-process.yml | `DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx`<br>`covenant_getdomaingroup_ldap_searchrequest_domain_admins_2020-09-22141005.json`<br>`discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx`<br>`empire_find_localadmin_smb_svcctl_OpenSCManager_2020-09-22021559.json` |
| q02-who-are-the-admins | t1-local-administrators-enumerated-4799.yml | `4799_remote_local_groups_enumeration.evtx`<br>`discovery_local_user_or_group_windows_security_4799_4798.evtx`<br>`empire_shell_net_localgroup_administrators_2020-09-21191843.json` |
| q02-who-are-the-admins | t1-net-privileged-group-enumeration.yml | `empire_shell_net_localgroup_administrators_2020-09-21191843.json`<br>`empire_shell_rpc_samr_smb_group_domain_admins_standard_user_2020-09-21040850.json` |
| q02-who-are-the-admins | t1-sam-privileged-group-lookup-4661.yml | `dicovery_4661_net_group_domain_admins_target.evtx`<br>`empire_shell_rpc_samr_smb_group_domain_admins_standard_user_2020-09-21040850.json` |
| q02-who-are-the-admins | t1-samr-pipe-access-5145.yml | `dicovery_4661_net_group_domain_admins_target.evtx`<br>`discovery_bloodhound.evtx`<br>`empire_shell_rpc_samr_smb_group_domain_admins_standard_user_2020-09-21040850.json`<br>`empire_shell_samr_EnumDomainUsers_2020-09-21193527.json`<br>`remote_pwd_reset_rpc_mimikatz_postzerologon_target_DC.evtx` |
| q03-where-are-admins-logged-in | t1-local-admin-check-svcctl-5145.yml | `LM_REMCOM_5145_TargetHost.evtx`<br>`LM_Remote_Service01_5145_svcctl.evtx`<br>`LM_renamed_psexecsvc_5145.evtx`<br>`empire_find_localadmin_smb_svcctl_OpenSCManager_2020-09-22021559.json` |
| q03-where-are-admins-logged-in | t1-session-enumeration-named-pipes-5145.yml | `LM_renamed_psexecsvc_5145.evtx`<br>`discovery_bloodhound.evtx`<br>`discovery_psloggedon.evtx`<br>`empire_getsession_dcerpc_smb_srvsvc_NetSessEnum_2020-09-22034513.json`<br>`remote_sam_registry_access_via_backup_operator_priv.evtx` |
| q09-what-is-shared | t1-lolbin-share-discovery.yml | `PanacheSysmon_vs_AtomicRedTeam01.evtx` |

### What the tests changed

- **4799 rule:** it fired on the Azure guest agent (`WaAppAgent.exe`) in the OTRF data. That is real production noise, so I added a filter for it.
- **New rule, 4661 on the DC:** `net group "Domain Admins" /domain` was invisible to my rules on the DC side. The recordings showed the DC writes 4661 for the Domain Admins group (SID ending in -512). I added a rule for it. It works for any client, Linux tools included.
- **New rule, samr pipe:** user and group enumeration went through the `samr` pipe in every SAMR recording. Added.
- **New rule, svcctl pipe:** local admin hunting (Find-LocalAdminAccess) showed up only as access to the `svcctl` pipe. Added.
- **New rule, LDAP connection from an unusual process:** the Covenant implant and Invoke-UserHunter both opened LDAP connections from processes that never do it normally. Added.
- **Confirmed:** the in-memory rule (System.DirectoryServices loaded by an unusual process) caught the Covenant implant `GruntHTTP.exe`.

### Overlap I know about

- The `svcctl` and `srvsvc` rules also fired on PsExec-style lateral movement recordings. That is expected: same pipes. In production, the next phase rules will tell the two apart.
- The `samr` rule also fired on a Zerologon recording. Also malicious, also expected.

### Rules with no public recording yet

| Question | Rule |
| --- | --- |
| deception | t1-decoy-object-read-4662.yml |
| evasion | t1-powershell-downgrade-v2.yml |
| evasion | t1-powershell-version2-cmdline.yml |
| evasion | t2-adws-connection-unusual-process.yml |
| evasion | t2-renamed-recon-lolbin.yml |
| q01-where-am-i | t1-lolbin-dc-locator-discovery.yml |
| q01-where-am-i | t2-dns-dc-locator-query-by-user-process.yml |
| q02-who-are-the-admins | t1-powershell-privileged-group-enumeration.yml |
| q02-who-are-the-admins | t2-ldap-privileged-query-client.yml |
| q03-where-are-admins-logged-in | t1-lolbin-session-query.yml |
| q03-where-are-admins-logged-in | t1-powershell-user-hunting.yml |
| q04-which-accounts-are-weak | t1-powershell-weak-account-enumeration.yml |
| q04-which-accounts-are-weak | t1-setspn-spn-query.yml |
| q04-which-accounts-are-weak | t2-ldap-weak-account-filter-client.yml |
| q04-which-accounts-are-weak | t2-ldap-weak-account-filter-dc-1644.yml |
| q05-what-can-i-control | t1-bloodhound-collector-cmdline.yml |
| q05-what-can-i-control | t1-powershell-acl-gpo-enumeration.yml |
| q05-what-can-i-control | t2-bloodhound-output-file.yml |
| q06-which-machines-matter | t1-powershell-delegation-laps-gmsa-enumeration.yml |
| q06-which-machines-matter | t2-ldap-delegation-filter-dc-1644.yml |
| q07-which-certificates-can-i-abuse | t1-adcs-enumeration-tool-cmdline.yml |
| q07-which-certificates-can-i-abuse | t1-certutil-adcs-discovery.yml |
| q07-which-certificates-can-i-abuse | t2-ldap-certificate-template-query-dc-1644.yml |
| q08-where-can-i-go-next | t1-lolbin-trust-discovery.yml |
| q08-where-can-i-go-next | t1-powershell-trust-enumeration.yml |
| q08-where-can-i-go-next | t2-ldap-trusteddomain-query-dc-1644.yml |
| q09-what-is-shared | t1-powershell-share-hunting.yml |
| q09-what-is-shared | t1-share-crawler-tool.yml |

Most of these need data that public datasets rarely include: PowerShell 4104 with PowerView, LDAP client Event 30, DC Event 1644, decoy objects.

## Limits of this test

- These recordings are attack labs, not a real company. A rule that is quiet here can still be noisy in production. Run each rule as a hunt for 7 days in your own network before you alert on it.
- "Fired" means the rule matched the attack events. I also checked by hand that each match was the attack and not a side event.
