# Investigation 05 — Active Directory Account Manipulation and Privilege Escalation (Simulated Attack)

## Executive Summary

On December 5, 2026, I conducted an authorized account manipulation simulation within my Active Directory lab to investigate the relationship between domain group membership, user authorization and access to restricted business information.

By correlating Windows Security Events 4728, 5140 and 4729 with access token information, I identified an expansion of resource permissions, assessed its confidentiality impact and verified remediation.

**Disposition:** Closed — Authorized Attack Simulation. Resource-specific privilege escalation demonstrated and remediated.

## 1. Environment and Authorization Baseline

The investigation was conducted within the `soclab.test` domain using DC01 (Windows Server 2022, `172.16.121.10`), a Windows 11 domain member and Wazuh on Ubuntu Server. I configured the `Finance-Privileged-Access` global security group to provide read access to the `Finance-Restricted` SMB share, which contained fictional financial information.

Before generating the simulated attack, I verified Security Group Management success auditing and enabled success and failure auditing for User Account Management, File Share and Detailed File Share. I attempted to access the restricted share as `SOCLAB\finance01` before assigning group membership. Access was denied, establishing the original authorization state.

![Initial restricted share access denied](evidence/04-baseline-access-denied.webp)

Supporting evidence: [Account management policy](evidence/01-account-management-audit.webp), [updated user auditing](evidence/02-user-account-audit-enabled.webp), [file share auditing](evidence/03-file-share-auditing.webp).

## 2. Account Manipulation

To simulate an unauthorized permission change, I added Finance Test User (`finance01`) to `Finance-Privileged-Access` using the domain Administrator account. Analysis of Event ID **4728** (record 12100) in Wazuh identified `SOCLAB\Administrator` as the account responsible for the modification on DC01.

![Wazuh Event 4728 — global security group membership addition](evidence/08-wazuh-4728-group-addition.webp)

I identified the administrative logon ID (`0x442A5`), the member SID ending in `-1105` and the target group SID ending in `-1109`. These identifiers allowed me to correlate the modified identity and security group with subsequent authorization and resource access activity.

Supporting evidence: [Active Directory group membership after addition](evidence/07-group-member-added.webp).

## 3. Authorization and Security Impact

Using `whoami` and `whoami /groups` on the Windows 11 endpoint, I confirmed that the session belonged to `SOCLAB\finance01` and that `Finance-Privileged-Access` was enabled within the user's access token. The group SID matched the target SID recorded in Event 4728.

![Finance user identity and updated access token](evidence/09-access-token-with-finance-group.webp)

Further analysis identified Event ID **5140** (record 12209), which recorded network share access by `finance01` from `172.16.121.131`. The subject SID matched the member SID from Event 4728, while access mask `0x1` indicated ReadData or ListDirectory access.

![Wazuh Event 5140 — restricted share access](evidence/12-wazuh-5140-share-access.webp)

I verified the impact of the permission change by opening the restricted share and displaying the contents of `Financial-Report.txt.txt`. Event 5140 establishes share-level access, while the successful opening of the report demonstrates file-read capability during the simulation. I did not establish a separate file-specific Event 5145 or 4663 for that read.

![Fictional restricted financial report displayed](evidence/11-financial-report-open.webp)

Supporting evidence: [Restricted directory access](evidence/10-restricted-directory-access.webp).

The matching SIDs and observed change in effective access establish a relationship between the account modification and access to previously restricted information. In a production environment, this activity could violate least privilege and compromise the confidentiality of business data. The escalation was limited to resource permissions; I found no evidence of domain administrator escalation, file modification or data exfiltration in the reviewed activity.

## 4. Remediation and Validation

I removed Finance Test User from `Finance-Privileged-Access` and identified Event ID **4729** (record 12525) in Wazuh. The member SID, group SID and administrative logon ID matched Event 4728, associating both modifications with the same recorded administrative session on DC01.

![Wazuh Event 4729 — global security group membership removal](evidence/14-wazuh-4729-group-removal.webp)

I then attempted to access the restricted share again as `finance01` and received an access-denied response.

![Restricted share access denied after removal](evidence/16-post-removal-access-denied.webp)

After signing out and establishing a new Windows logon session, I verified through `whoami /groups` that the finance security group was no longer present in the user's access token. The membership removal, renewed access denial and refreshed token verified remediation within the scope of the simulation.

![Refreshed access token without finance group](evidence/17-refreshed-access-token.webp)

Supporting evidence: [Empty group membership](evidence/13-group-membership-removed.webp).

## 5. Event Correlation and Detection Coverage

I correlated the DC01 Security event records to establish the sequence of group membership addition (4728 / 12100), restricted share access (5140 / 12209) and group membership removal (4729 / 12525). I used record IDs for relative ordering rather than assigning unverified timestamps.

I filtered Wazuh for Events 4728 and 4729 to identify membership changes and used the following query to review network share activity:

~~~text
agent.name:"DC01" AND (data.win.system.eventID:"5140" OR data.win.system.eventID:"5145")
~~~

The share query returned 11 Wazuh alerts over 24 hours under rule 67017, level 3. The native Security log contained 48 matching records within its one-hour filter. These broader results include background activity and are not specific to `finance01` or the finance share. The selected native 5145 event records an audit success, not the initial access denial.

Supporting evidence: [Native Security log](evidence/05-event-viewer-share-auditing.webp), [Wazuh alert summary](evidence/06-wazuh-share-alerts.webp).

I classified the simulated activity under [MITRE ATT&CK T1098.007 — Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/), associated with Privilege Escalation and Persistence. The evidence supports resource-specific authorization expansion but does not establish sustained persistence or an actual malicious intrusion.

Wazuh detected the underlying events individually. I recommend correlating membership additions to sensitive security groups with subsequent resource access by the same SID and validating the activity against approved administrative changes. Custom correlation rule implementation was outside the scope of this investigation.

## Analyst Assessment

I determined that the domain group membership change provided `finance01` with access to previously restricted financial information. By correlating the account and group SIDs across Active Directory, Windows access tokens and Wazuh telemetry, I established the security impact of the modification and verified restoration of the original authorization state.

In a production environment, I would verify whether the modification was approved, investigate the responsible administrative session, review other affected identities and resources, and escalate unexplained activity. The observed events alone do not establish malicious intent or compromise of the administrative account.

**Final disposition:** Closed — Authorized Attack Simulation. All activity occurred within my isolated lab using fictional business information.

## Evidence and References

All 17 original screenshots are available in the [evidence folder](evidence/).

- [Microsoft — Security group management auditing](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management)
- [Microsoft — Event 5140](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5140)
- [Microsoft — Event 5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
- [MITRE ATT&CK — T1098.007](https://attack.mitre.org/techniques/T1098/007/)
