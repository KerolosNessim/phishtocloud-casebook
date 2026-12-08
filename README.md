# PhishToCloud Intrusion Casebook

Authorized, isolated lab exercise using **synthetic data only**. Not client or employment work. No threat actor attribution.

**Data source:** the course dataset has no email, endpoint or cloud logs, so the scenario was generated with an AI assistant. The events are embedded in each query file so results can be reproduced in Azure Data Explorer.

## Stages and verdicts

| Stage | Verdict | Confidence |
|---|---|---|
| 1 Phishing | True Positive (newsletter: False Positive) | High |
| 2 Identity | True Positive (VPN user: Benign Positive) | High |
| 3 Endpoint | True Positive (inventory script: Benign Positive) | High |
| 4 Cloud | True Positive (role change: Benign Positive) | High |

Main uncertainties: password source, MFA approval method, whether mail was forwarded, content of downloaded files.

## Deliverables

- [Case ticket](case-ticket.md)
- [Timeline](timeline.md)
- [Incident report](incident-report.md)
- [Escalation package](escalation-package.md)
- [MITRE ATT&CK mapping](mitre-attack.md)
- [Queries](queries/)
- [Detection rule and test notes](detection/test-notes.md)
- [AI verification log](ai-verification-log.md)
- [Evidence screenshots](evidence/)
- [Defense outline and challenge questions](defense.md)

## MITRE ATT&CK

| Technique | Observed behaviour | Evidence | Status |
|---|---|---|---|
| T1566.001 Spearphishing Attachment | Zip attached to look-alike invoice mail | query 01 | Observed |
| T1204.002 Malicious File | User context ran the script from Downloads | query 03 | Observed |
| T1059.007 JavaScript | wscript.exe ran invoice_4471.js | query 03 | Observed |
| T1059.001 PowerShell | Hidden PowerShell child | query 03 | Observed |
| T1027.010 Command Obfuscation | -EncodedCommand | query 03 | Observed |
| T1053.005 Scheduled Task | schtasks /create /sc onlogon | query 03 | Observed (creation command) |
| T1621 MFA Request Generation | 4 denied prompts then success | query 02 | Observed |
| T1078.004 Cloud Accounts | Sign-in and actions from 203.0.113.60 | queries 02, 05 | Observed |
| T1114.003 Email Forwarding Rule | New-InboxRule forwarding outward | query 05 | Observed (rule); forwarding unconfirmed |
| T1564.008 Email Hiding Rules | Rule deletes the original | query 05 | Observed |
| T1530 Data from Cloud Storage | 12 SharePoint downloads | query 05 | Observed |
| Credential theft by the link or script | Password was known to the sign-in source | none | **Unconfirmed** |

**No threat actor attribution is made.**

## AI use

An AI assistant produced the scenario, ran the queries and wrote the documents. Claims were checked against query output; one was removed and one corrected. See the [log](ai-verification-log.md).
