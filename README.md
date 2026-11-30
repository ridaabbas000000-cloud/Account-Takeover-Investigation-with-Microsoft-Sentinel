# 🔐 Account Takeover Investigation with Microsoft Sentinel

### SOC Analyst | Identity Threat Investigation | KQL | Microsoft Sentinel

<p align="left">
  <img src="https://img.shields.io/badge/SIEM-Microsoft%20Sentinel-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Query%20Language-KQL-purple?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Investigation-Account%20Takeover-red?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-orange?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Project-Simulated%20Lab-green?style=for-the-badge" />
</p>

---

## 📌 Project Overview

This project demonstrates a SOC-style account takeover investigation using Microsoft Sentinel and Kusto Query Language (KQL).

The investigation began with a high-severity alert involving suspicious sign-in activity against a fictional finance account.

Using custom security log ingestion and KQL queries, I investigated authentication events, suspicious account changes, Exchange Online activity, and SharePoint file access.

The investigation identified multiple indicators of account compromise, including failed login attempts followed by a successful sign-in, suspicious authenticator registration, malicious inbox rules, and bulk file downloads.

The incident was classified as a True Positive Account Takeover and documented for escalation to Tier 2 Incident Response.

---

## 🎯 Project Objectives

- Investigate suspicious authentication activity.
- Analyse failed and successful sign-in events.
- Identify suspicious geographic sign-in patterns.
- Investigate unauthorised MFA method registration.
- Detect suspicious mailbox forwarding and deletion rules.
- Investigate Exchange Online and SharePoint activity.
- Write and execute KQL queries.
- Correlate events across multiple log sources.
- Reconstruct the incident timeline.
- Identify Indicators of Compromise (IOCs).
- Map observed activity to MITRE ATT&CK.
- Document findings and escalate the incident.

---

## 🛠️ Tools & Technologies

| Category | Technology | Purpose |
|---|---|---|
| SIEM | Microsoft Sentinel | Security event investigation |
| Query Language | KQL | Log searching, filtering and correlation |
| Identity Security | Microsoft Entra ID logs | Authentication investigation |
| Email Security | Exchange Online logs | Mailbox activity investigation |
| Cloud Security | SharePoint Online logs | File access and download investigation |
| Framework | MITRE ATT&CK | Attack technique mapping |
| Documentation | Incident Report | Investigation findings and escalation |

---

## 🚨 Alert Details

| Field | Details |
|---|---|
| Alert | Suspicious sign-in after multiple failed attempts |
| Severity | High |
| Detection Time | 27 November 2026, 08:14:09 UTC |
| Affected Account | `finance.lead@corp.local` |
| Source IP | `198.51.100.88` |
| Reported Location | Frankfurt, Germany |
| Final Classification | True Positive |
| Incident Type | Account Takeover |

---

## 🔍 Investigation Workflow

### 1. Authentication Investigation

Investigated Entra ID authentication logs to identify suspicious login activity.

Key observations:

- Normal sign-in activity from Kochi, India.
- Six failed login attempts from the Frankfurt source IP.
- Successful sign-in following the failed attempts.
- Suspicious authentication activity involving the finance account.

The sequence of failed attempts followed by a successful sign-in was treated as a potential brute-force or password-guessing indicator.

### 2. Geographic Sign-in Analysis

Compared the user's normal sign-in location with the suspicious authentication location.

| Time (UTC) | Location | Activity |
|---|---|---|
| 07:28 | Kochi, India | Normal sign-in |
| 08:10–08:12 | Frankfurt, Germany | Six failed login attempts |
| 08:14:09 | Frankfurt, Germany | Successful sign-in |

The 42-minute difference between the observed locations was treated as suspicious geographic activity requiring further investigation.

### 3. MFA Registration Investigation

At 08:19:33 UTC, a new authenticator app was registered in the account's security information.

This activity raised concerns about unauthorised modification of authentication methods.

The event was investigated as a possible persistence mechanism.

### 4. Exchange Online Investigation

Investigated mailbox activity following the suspicious sign-in.

Key findings:

- An inbox rule was created to forward emails to an external address.
- Bulk mailbox access was observed through `MailItemsAccessed`.
- An additional inbox rule was created to delete emails containing "security alert".
- An email with an attachment was sent to an external address.

These findings indicated possible mailbox compromise, email collection and concealment of security notifications.

### 5. SharePoint Investigation

Investigated SharePoint Online activity associated with the affected account.

Observed activity included:

- Bulk download from `Q4_Financials_Forecast`.
- Bulk download from `Payroll_Records`.

These activities raised concerns about unauthorised access to sensitive financial information.

### 6. Incident Correlation & Timeline Reconstruction

Correlated authentication, identity, Exchange Online and SharePoint events to reconstruct the sequence of suspicious activity.

| Time (UTC) | Event | Log Source |
|---|---|---|
| 07:28 | Normal sign-in from Kochi | Entra ID |
| 08:10–08:12 | Six failed login attempts | Entra ID |
| 08:14:09 | Successful sign-in | Entra ID |
| 08:19:33 | New authenticator registration | Entra ID |
| 08:24:51 | External email forwarding rule created | Exchange Online |
| 08:31:18 | Bulk download from financial forecast folder | SharePoint Online |
| 08:38:41 | Bulk mailbox access | Exchange Online |
| 08:44:06 | Bulk download from payroll records | SharePoint Online |
| 08:52:19 | Email with attachment sent externally | Exchange Online |
| 09:03:55 | Rule created to delete security alert emails | Exchange Online |

The sequence of related events supported the account takeover assessment.

---

## 🔎 KQL Investigation

Kusto Query Language (KQL) was used to investigate and correlate events in Microsoft Sentinel.

The investigation included:

- Authentication event analysis.
- Failed and successful login investigation.
- Suspicious account activity.
- MFA registration investigation.
- Mailbox activity analysis.
- SharePoint download investigation.
- Incident timeline reconstruction.
- Scope verification.

The custom log table used in the investigation was:

`atoevents_CL`

The complete investigation queries are available in the KQL documentation included in this repository.

---

## 🧩 Indicators of Compromise

| Indicator | Value |
|---|---|
| Affected Account | `finance.lead@corp.local` |
| Source IP | `198.51.100.88` |
| Reported Location | Frankfurt, Germany |
| Suspicious Activity | Failed logins followed by successful authentication |
| Account Modification | New authenticator registration |
| Mailbox Activity | External forwarding and email deletion rules |
| Cloud Activity | Bulk SharePoint downloads |

**Note:** The IP address belongs to a reserved documentation range and is used for simulation purposes. It should not be treated as a real malicious public IP.

---

## 🗺️ MITRE ATT&CK Mapping

| Observed Activity | Tactic | Technique | Technique ID |
|---|---|---|---|
| Multiple failed login attempts | Credential Access | Brute Force | T1110 |
| Successful account access | Initial Access | Valid Accounts: Cloud Accounts | T1078.004 |
| Rogue authenticator registration | Persistence | Account Manipulation: Device Registration | T1098.005 |
| Bulk SharePoint downloads | Collection | Data from Cloud Storage | T1530 |
| Bulk mailbox access | Collection | Remote Email Collection | T1114.002 |
| External email forwarding rule | Collection | Email Forwarding Rule | T1114.003 |
| Deletion of security notification emails | Defense Evasion | Email Hiding Rules | T1564.008 |

---

## 🚨 Investigation Verdict & Escalation

**Final Classification: TRUE POSITIVE – ACCOUNT TAKEOVER**

The investigation identified multiple related indicators of account compromise.

Evidence included:

- Multiple failed login attempts followed by successful authentication.
- Suspicious geographic sign-in activity.
- Unauthorised authenticator registration.
- Malicious mailbox forwarding rules.
- Suspicious mailbox access.
- Bulk SharePoint downloads.
- Email activity involving an external recipient.
- Creation of a rule to delete security-related notifications.

The findings were documented and escalated to Tier 2 Incident Response for further investigation and remediation.

### Recommended Response Actions

The following actions were documented as recommendations for the Incident Response team.

**Containment**
- Temporarily disable or restrict the affected account.
- Revoke active sessions and authentication tokens.
- Investigate and block suspicious indicators where appropriate.

**Eradication**
- Remove unauthorised authenticator methods.
- Reset the affected account's credentials.
- Remove malicious inbox rules.
- Investigate the externally sent email and its attachment.

**Recovery**
- Restore account access after verification.
- Require secure authentication methods.
- Monitor the account for further suspicious activity.

**Important:** These are recommended response actions. The project demonstrates investigation, documentation and escalation rather than claiming that production containment or remediation was performed.

---

## 📄 Project Documentation

The repository includes two supporting investigation documents.

| Document | Description |
|---|---|
| Incident Report for accounttakeover.pdf | Incident findings, timeline, IOCs, MITRE mapping and response recommendations |
| KQL Investigation Queries.pdf | KQL queries used for investigation, timeline reconstruction and scope verification |

### Supporting Documents

- [Incident Report](./Incident%20Report%20%20for%20accounttakeover.pdf)
- [KQL Investigation Queries](./KQL%20Investigation%20Queries.pdf)

---

## 📚 Key Learnings

Through this project, I developed practical understanding of:

- Microsoft Sentinel investigation workflows.
- KQL query writing and execution.
- Authentication log analysis.
- Failed and successful sign-in investigation.
- Suspicious geographic sign-in analysis.
- MFA registration investigation.
- Exchange Online mailbox activity.
- SharePoint file access investigation.
- Cross-source event correlation.
- Account takeover investigation.
- MITRE ATT&CK mapping.
- Incident classification and escalation.
- SOC investigation documentation.

---

## ⚠️ Project Disclaimer

This is an educational SOC investigation simulation.

The organisation, user account, security events, log records and incident scenario are fictional or simulated.

The investigation was conducted using custom log data in Microsoft Sentinel. The IP address `198.51.100.88` belongs to a reserved documentation range and is not a real attacker IP.

The project demonstrates a simulated SOC investigation workflow and does not represent an actual production security incident.

Containment, eradication and recovery actions are documented as recommendations for the Incident Response team.

---

## 👩‍💻 Author

**Rida Abbas**

Aspiring SOC Analyst | Cybersecurity

[GitHub Profile](https://github.com/ridaabbas000000-cloud)
