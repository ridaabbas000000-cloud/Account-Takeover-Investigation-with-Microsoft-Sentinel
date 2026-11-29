# Account-Takeover-Investigation-with-Microsoft-Sentinel
![SIEM](https://img.shields.io/badge/SIEM-Microsoft%20Sentinel-0078D4?style=flat-square&logo=microsoftazure&logoColor=white)
![Query Language](https://img.shields.io/badge/Query-KQL-5C2D91?style=flat-square)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-D9381E?style=flat-square)
![Role](https://img.shields.io/badge/Focus-SOC%20Tier%201%20%7C%20Alert%20Triage-2ea44f?style=flat-square)
![Status](https://img.shields.io/badge/Verdict-True%20Positive-critical?style=flat-square)
## Executive Summary
On **November 27, 2026**, Microsoft Sentinel triggered a High-severity alert for suspicious sign-in activity on `finance.lead@corp.local`. Through custom log ingestion and KQL correlation across Entra ID, Exchange Online, and SharePoint Online, the alert was confirmed as a **True Positive Account Takeover (ATO)** originating from `198.51.100.88` (Frankfurt, DE). Following a brute-force login, the attacker registered a rogue MFA authenticator app, created malicious inbox rules to forward emails externally and purge security alerts, and  The incident was documented with full IoCs, MITRE ATT&CK mappings, and containment recommendations, and escalated to Tier 2 Incident Response for immediate remediation.

## Alert Details

Investigate this alert and decide whether it is a true or false positive.

| Field | Details |
|---|---|
| Alert | Suspicious sign-in after multiple failed attempts (possible account takeover) |
| Severity | High |
| Detection time | 2026-11-27 08:14:09 UTC |
| Affected account | finance.lead@corp.local |
| Source IP | 198.51.100.88 (Frankfurt, DE) |

## Findings

**Verdict: True positive, account takeover.**

| Time (UTC) | Event | Source | Meaning |
|---|---|---|---|
| 07:28 | Normal sign-in from Kochi, IN | Entra ID | Baseline location |
| 08:10 to 08:12 | 6 failed logins from 198.51.100.88 (Frankfurt, DE) | Entra ID | Password guessing |
| 08:14:09 | Successful sign-in after failures |Entra ID | Initial access |
| 08:19:33 | Authenticator app registered in security info | Entra ID | Persistence |
| 08:24:51 | Inbox rule forwarding to an external address | Exchange Online | Email collection |
| 08:31:18 | Bulk download from Q4_Financials_Forecast | SharePoint Online | Data theft |
| 08:38:41 | Bulk read of the mailbox (MailItemsAccessed) | Exchange Online | Email collection |
| 08:44:06 | Bulk download from Payroll_Records | SharePoint Online | Data theft |
| 08:52:19 | Email with attachment sent to an external address | Exchange Online | Exfiltration |
| 09:03:55 | Inbox rule deleting emails containing "security alert" | Exchange Online | Defense evasion |


Key evidence:

- **Impossible travel:** India at 07:28, Frankfurt at 08:10 (42 minutes apart).
- Failed logins followed by a success from the same IP.
- Account changes (new MFA method, two inbox rules) minutes after the login.
- **Threat intelligence:** IP 198.51.100.88 was reported on AbuseIPDB for email spam and brute force.
- **Scope:** the IP was used only against finance.lead. No other account was targeted from it.

  
## Indicators of Compromise

| Type | Value |
|---|---|
| IP address | 198.51.100.88 (Frankfurt, DE) |
| Account | finance.lead@corp.local |

## MITRE ATT&CK Mapping

| Activity | Tactic | Technique | ID |
|---|---|---|---|
| Brute force (failed logins) | Credential Access | Brute Force | T1110 |
| Account takeover (successful sign-in) | Initial Access | Valid Accounts: Cloud Accounts | T1078.004 |
| MFA registration (rogue authenticator app) | Persistence | Account Manipulation: Account Manipulation: Device Registration | T1098.005 |
| File access and bulk download | Collection | Data from Cloud Storage | T1530 |
| Bulk mailbox read (`MailItemsAccessed`) | Collection | Email Collection: Remote Email Collection | T1114.002 |
| Inbox rule: forwarding to an external address | Collection | Email Collection: Email Forwarding Rule | T1114.003 |
| Inbox rule: delete "security alert" emails | Defense Evasion | Hide Artifacts: Email Hiding Rules | T1564.008 |

## Recommendations

**Containment**
1. Isolate the account: disable it and revoke all active sessions and tokens.
2. Block the IP address 198.51.100.88.

**Eradication**
3. Remove the attacker's authenticator app, reset the password, and re-register MFA from a trusted device.
4. Delete both malicious inbox rules (forwarding and delete "security alert").
5. For the email sent at 08:52: identify the recipient, send a notice not to open the attachment, and block or purge the email.

## Repository Structure

* [`README.md`](README.md) — Executive summary, alert triage workflow, MITRE ATT&CK mapping, badges, and Tier 2 escalation notes.
* [`Incident Report for accounttakeover.pdf`](Incident%20Report%20for%20accounttakeover.pdf) — Formal Tier 1 alert triage report for `finance.lead@corp.local` (`198.51.100.88`, True Positive).
* [`KQL Investigation Queries.pdf`](KQL%20Investigation%20Queries.pdf) — KQL validation, timeline reconstruction, and scope-verification queries against `atoevents_CL`.

## 👤 Author

**Rida Abbas**
* **GitHub:** (https://github.com/ridaabbas000000-cloud)
