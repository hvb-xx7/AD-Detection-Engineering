# Q07 Which certificates can I abuse?

The attacker lists certificate authorities and templates, looking for misconfigurations (the ESC issues) that let them get a certificate for another user.

**ATT&CK:** no exact discovery technique. The abuse that follows is T1649 Steal or Forge Authentication Certificates.

## Why they ask

One bad template can give a certificate for a Domain Admin, valid for years, and it survives password resets. ADCS is in most domains and often never reviewed.

## How they ask

| Method | Example | Network |
| --- | --- | --- |
| LOLBin | `certutil -template`, `certutil -TCAInfo`, `certutil -ADCA` | LDAP, RPC |
| Certify | `Certify.exe find /vulnerable` | LDAP |
| From Linux | `certipy find -vulnerable` | LDAP |

The searches target `pKICertificateTemplate` and `pKIEnrollmentService` objects in the Configuration partition.

## Normal activity that looks the same

Every domain machine reads templates for auto-enrollment. PKI admins use certutil daily.

## Detection by tier

**Tier 1**
- [t1-certutil-adcs-discovery.yml](rules/t1-certutil-adcs-discovery.yml): certutil listing templates and CAs
- [t1-adcs-enumeration-tool-cmdline.yml](rules/t1-adcs-enumeration-tool-cmdline.yml): Certify searching for vulnerable templates

**Tier 2**
- [t2-ldap-certificate-template-query-dc-1644.yml](rules/t2-ldap-certificate-template-query-dc-1644.yml): template searches seen on the DC (hunt, rare client IPs)

**Tier 3**
- Coverage of template enumeration varies by product. Test yours. Certificate requests (Events 4886, 4887 on the CA) belong to the next phase.

## Bypasses

| Bypass | Still caught by |
| --- | --- |
| Run Certipy from Linux | DC 1644 hunt |
| Renamed certutil | Sysmon OriginalFileName (rule matches it) |
| Read templates with plain LDAP from a custom tool | DC 1644 hunt |

This is the weakest question in the repo. Discovery of ADCS looks like normal auto-enrollment. The strong detection is on the request side, in the next phase.

## Hardening

Run a template audit yourself (for example with Locksmith or PSPKIAudit) and fix what an attacker would find first.

## Triage

1. Is the user a PKI admin?
2. Did certificate requests follow from the same account?

## Rules

| Rule | Tier | Status |
| --- | --- | --- |
| t1-certutil-adcs-discovery.yml | 1 | Experimental |
| t1-adcs-enumeration-tool-cmdline.yml | 1 | Experimental |
| t2-ldap-certificate-template-query-dc-1644.yml | 2 | Experimental |
