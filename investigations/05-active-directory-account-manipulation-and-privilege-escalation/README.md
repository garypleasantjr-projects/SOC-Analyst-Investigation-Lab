# Investigation 05 — Active Directory Account Manipulation and Privilege Escalation (Simulated Attack)

## Executive Summary

An authorized account manipulation attack was simulated in an isolated Active Directory environment to investigate how a domain security group membership change can expand a user's access to restricted business information.

The SOCLAB Administrator account added finance01 to the Finance-Privileged-Access global security group. Windows Security Event ID 4728 recorded the modification, and the group's SID subsequently appeared in the user's access token. Event ID 5140 recorded access to the restricted network share from the Windows 11 endpoint, and the fictional financial report was displayed. The membership was then removed, generating Event ID 4729. Access was denied again, and a refreshed user token no longer contained the group.

**Final disposition:** Closed — Authorized Attack Simulation. Resource-specific access expansion demonstrated and remediated. No domain-wide administrative escalation or data exfiltration demonstrated.

## 1. Lab Environment and Objective

| Component | Configuration |
|---|---|
| Active Directory domain | soclab.test |
| Domain controller / resource server | DC01.soclab.test — Windows Server 2022, UTM |
| Domain controller IP | 172.16.121.10 |
| Endpoint | Windows11EndpointVM — Windows 11 Pro, VMware Fusion |
| Observed client IP | 172.16.121.131 |
| SIEM | Wazuh on Ubuntu Server |
| Organizational unit | SOC-Test-Users |
| Affected identity | SOCLAB\finance01 |
| Security group | Finance-Privileged-Access — security-enabled global group |
| Restricted resource | \\DC01.soclab.test\Finance-Restricted |

The objective was to correlate domain account manipulation with actual resource access, determine the potential confidentiality impact, and verify corrective action. The test group was assigned read access to a dedicated share containing fictional financial information. Built-in administrative groups were not targeted.

## 2. Audit Configuration and Authorization Baseline

Security Group Management success auditing was already enabled. User Account Management was configured for success and failure, and File Share and Detailed File Share auditing were enabled for both outcomes.

![Initial account management auditing](evidence/01-account-management-audit.webp)

![User account management audit configuration](evidence/02-user-account-audit-enabled.webp)

![File share audit configuration](evidence/03-file-share-auditing.webp)

Before the membership change, Windows denied access to the Finance-Restricted share. This provided the initial authorization baseline for the controlled exercise. The denial dialog does not itself display the requesting account, so its attribution relies on the known test context.

![Initial restricted share access denied](evidence/04-baseline-access-denied.webp)

The initial Event Viewer search for Events 5140 and 5145 returned 48 records in its one-hour window. The Wazuh search below returned 11 alerts over its displayed 24-hour window, all shown under rule 67017, level 3.

~~~text
agent.name:"DC01" AND (data.win.system.eventID:"5140" OR data.win.system.eventID:"5145")
~~~

These were broad searches, not counts of activity attributable exclusively to finance01 or the restricted share. The selected 5145 record in the screenshot was an Audit Success, not evidence of the initial access denial.

![Native file share audit events](evidence/05-event-viewer-share-auditing.webp)

![Wazuh network share alert summary](evidence/06-wazuh-share-alerts.webp)

## 3. Simulated Domain Account Manipulation

An authorized administrator added Finance Test User (finance01) to Finance-Privileged-Access, simulating an inappropriate assignment of resource permissions. This represents abuse of an existing administrative capability, not exploitation of a vulnerability or compromise of the Administrator account.

![Active Directory group membership after addition](evidence/07-group-member-added.webp)

Wazuh captured Security Event ID 4728, recording the addition of a member to a security-enabled global group.

~~~text
agent.name:"DC01" AND data.win.system.eventID:"4728"
~~~

| Event field | Observed value |
|---|---|
| Event ID | 4728 |
| Event record ID | 12100 |
| Reporting computer | DC01.soclab.test |
| Subject account | SOCLAB\Administrator |
| Subject Logon ID | 0x442A5 |
| Member distinguished name | CN=Finance Test User,OU=SOC-Test-Users,DC=soclab,DC=test |
| Member SID | S-1-5-21-1331804821-3874365297-2423696232-1105 |
| Group | Finance-Privileged-Access |
| Group SID | S-1-5-21-1331804821-3874365297-2423696232-1109 |

![Wazuh Event 4728 — domain group membership addition](evidence/08-wazuh-4728-group-addition.webp)

The subject fields identify the account that performed the change, while the member and group fields identify the identity receiving additional permissions and the group that was modified. These fields do not establish the human operator's identity or intent in a production investigation.

## 4. Authorization and Resource Access Analysis

The Windows endpoint's whoami output identified the interactive session as SOCLAB\finance01. The whoami /groups output showed SOCLAB\Finance-Privileged-Access as an enabled group in the access token. Its full SID matched the target group SID from Event 4728.

![Finance user identity and updated access token](evidence/09-access-token-with-finance-group.webp)

After the modification, the restricted directory was accessible and the financial report was displayed. Notepad showed the actual filename as Financial-Report.txt.txt (Explorer had displayed Financial-Report.txt). The data was entirely fictional.

![Restricted directory accessible](evidence/10-restricted-directory-access.webp)

![Fictional financial report displayed](evidence/11-financial-report-open.webp)

Wazuh also recorded Event ID 5140 for finance01 accessing the Finance-Restricted share.

| Event field | Observed value |
|---|---|
| Event ID | 5140 |
| Event record ID | 12209 |
| Subject account | SOCLAB\finance01 |
| Subject SID | S-1-5-21-1331804821-3874365297-2423696232-1105 |
| Subject Logon ID | 0x3759D7 |
| Source address | 172.16.121.131 |
| Source port | 60369 |
| Share name | Finance-Restricted |
| Share local path | C:\SOC-Lab\Finance-Restricted |
| Access mask | 0x1 |
| Requested access | ReadData (or ListDirectory) |

![Wazuh Event 5140 — restricted share access](evidence/12-wazuh-5140-share-access.webp)

The member SID recorded in Event 4728 matches the subject SID recorded in Event 5140. The group SID also matches the enabled group in the endpoint's access token. The account, group, reporting system and resource evidence therefore connect the domain group membership modification with subsequent resource access.

The 5140 record establishes share-level access, not a particular file read. The Notepad screenshot separately demonstrates that the fictional report contents were displayed in the controlled exercise. No file-specific 5145 or 4663 record was established for that read.

## 5. Remediation and Verification

The Administrator account removed Finance Test User from Finance-Privileged-Access. The Active Directory Members tab was empty afterward.

![Active Directory membership removed](evidence/13-group-membership-removed.webp)

~~~text
agent.name:"DC01" AND data.win.system.eventID:"4729"
~~~

Wazuh captured Event ID 4729, recording the removal of a member from a security-enabled global group.

| Field | Addition (4728) | Removal (4729) |
|---|---|---|
| Record ID | 12100 | 12525 |
| Subject | SOCLAB\Administrator | SOCLAB\Administrator |
| Subject Logon ID | 0x442A5 | 0x442A5 |
| Member SID ending | 1105 | 1105 |
| Group SID ending | 1109 | 1109 |
| Reporting system | DC01 | DC01 |

![Wazuh Event 4729 — domain group membership removal](evidence/14-wazuh-4729-group-removal.webp)

The full member and group SIDs matched the original addition event. The matching subject and logon ID also associate both administrative actions with the same recorded DC01 logon session.

During initial remediation verification, the endpoint's whoami /groups output still included the removed group, even though a subsequent network share access attempt was denied. Existing Windows access tokens and network authentication sessions can retain authorization information after directory membership changes; the screenshots do not independently establish the exact cause of the observed discrepancy.

![Initial post-removal token still containing group](evidence/15-post-removal-stale-token.webp)

![Restricted share access denied after removal](evidence/16-post-removal-access-denied.webp)

A later whoami /groups check as SOCLAB\finance01 showed that the group was no longer present in the refreshed access token.

![Refreshed access token without finance group](evidence/17-refreshed-access-token.webp)

The evidence confirms removal in Active Directory, a corresponding audit event, renewed access denial and absence of the group in the later token. The access-denied screenshot preceded the refreshed-token screenshot; a separate share retry after that last check was not captured.

## 6. Event Timeline and Correlation

December 5, 2026. The table uses verified DC01 Security event record IDs for relative ordering; exact event timestamps for the three expanded records were not visible in the supplied screenshots.

| Sequence | Activity | Event ID | Record ID | Evidence |
|---|---|---|---|---|
| 1 | Initial restricted share access denied | — | — | File Explorer denial |
| 2 | Administrator adds finance01 to finance group | 4728 | 12100 | Wazuh / AD membership |
| 3 | Finance group enabled in user token | — | — | whoami /groups |
| 4 | finance01 accesses restricted share | 5140 | 12209 | Wazuh share event |
| 5 | Fictional financial report displayed | — | — | Notepad |
| 6 | Administrator removes finance01 from finance group | 4729 | 12525 | Wazuh / AD membership |
| 7 | Share access denied after removal | — | — | File Explorer denial |
| 8 | Refreshed token no longer contains group | — | — | whoami /groups |

## 7. MITRE ATT&CK and Detection Coverage

| Tactics | Technique | Basis |
|---|---|---|
| Persistence, Privilege Escalation | [T1098.007 — Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | Simulated addition of an existing domain identity to a security group providing additional resource access |

This is a resource-specific authorization escalation, not elevation to Domain Admins or local administrator. The technique mapping describes simulated behavior and potential adversarial use; malicious intent or persistence across extended time was not demonstrated.

Wazuh surfaced the membership addition, share access and membership removal events. The broad share query displayed rule 67017, level 3. The screenshots did not establish the Wazuh rule IDs for the two membership events or a dedicated cross-event correlation alert.

A proposed detection improvement is to monitor additions to sensitive domain groups, correlate the member SID with subsequent resource access, and check for an approved change. No custom detection rule was implemented or validated.

## 8. Scope, Impact and Recommended Response

In a production environment, an inappropriate group membership assignment could violate least privilege and expose confidential information to a previously unauthorized identity. This simulation demonstrated read access to a specific fictional finance resource. It did not demonstrate modification, exfiltration, a compromised Administrator credential, or domain-wide administrative control.

The logs do not determine whether a change was approved, whether the responsible account was compromised, or whether other resources were accessible. A production analyst should verify the change against approval records, review the responsible administrative session and relevant endpoint and authentication telemetry, assess other group memberships and resource access, and escalate unexplained changes. If authorized to remediate, revoke the inappropriate membership and invalidate or refresh affected sessions as appropriate, then verify effective access.

## Analyst Assessment

The activity was an authorized simulated attack using genuine lab-generated security telemetry. Correlation of account and group SIDs across directory modification, endpoint token information and resource-access events demonstrated the effect of a domain authorization change. Removal of the membership, renewed share denial and the later token check supported remediation.

**Disposition:** Closed — Authorized Attack Simulation; resource-specific access expansion remediated in the reviewed lab exercise. No actual confidential business data or unauthorized third-party systems were involved.

## Evidence and References

The screenshot paths correspond to the original lab screenshots prepared for the evidence directory. Binary screenshot upload is pending; the findings above are based on the supplied screenshots.

- [Microsoft — Security group management auditing](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management)
- [Microsoft — Event 5140](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5140)
- [Microsoft — Event 5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
- [MITRE ATT&CK — T1098.007](https://attack.mitre.org/techniques/T1098/007/)
