# Escalation to Tier 2: LAB-PTC-001

> Authorized, isolated lab exercise on synthetic data. Not client or employment work. All times UTC, date 2026-11-10.

## Summary

True Positive, High confidence: phishing attachment ran on LAB-WS07, then MFA prompting led to a successful sign-in to nadia.k from the same address, followed by a forward-and-delete inbox rule and 12 Finance downloads.

## Timeline

| Time (UTC) | Source | Event | Evidence | Confidence |
|---|---|---|---|---|
| 08:02:14 | Email gateway | M-1002 delivered to nadia.k from billing@examp1e-invoices.example with invoice_4471.zip; SPF fail, DMARC fail | [query 01](queries/01_phishing.kql) | High |
| 08:06:02 | Sysmon process | explorer.exe started wscript.exe running invoice_4471.js on LAB-WS07 | [query 03](queries/03_endpoint_process.kql) | High |
| 08:06:05 | Sysmon process | wscript.exe started hidden, encoded PowerShell (PID 5332) | [query 03](queries/03_endpoint_process.kql) | High |
| 08:06:09 | Sysmon network | PID 5332 connected to portal-login.example.net (203.0.113.60) | [query 04](queries/04_endpoint_network.kql) | High |
| 08:06:40 | Sysmon process | PowerShell created scheduled task LabUpdater (on logon) | [query 03](queries/03_endpoint_process.kql) | High that the command ran; Medium that the task exists, because no task creation event is in the data |
| 08:11:05 - 08:13:10 | Sign-in | 4 MFA requests denied by nadia.k from 203.0.113.60 | [query 02](queries/02_identity.kql) | High |
| 08:14:02 | Sign-in | Successful sign-in with MFA from 203.0.113.60 | [query 02](queries/02_identity.kql) | High for the event; Medium that the user approved it under pressure, because the approval method is not logged |
| 08:17:30 | Cloud audit | Inbox rule forwards mail to collector@mail.example.net and deletes the original | [query 05](queries/05_cloud.kql) | High |
| 08:22:00 - 08:25:40 | Cloud audit | 12 files downloaded from Finance in SharePoint | [query 05](queries/05_cloud.kql) | High |

## Indicators

| Indicator | Type | Source | Confidence |
|---|---|---|---|
| 203.0.113.60 | IP | Sysmon network, sign-in, cloud audit | High |
| portal-login.example.net | Domain | Email URL, Sysmon network | High |
| examp1e-invoices.example | Sender domain | Email gateway | High |
| collector@mail.example.net | Forwarding address | Cloud audit | High |
| invoice_4471.zip / invoice_4471.js | File names | Email, Sysmon | Medium (names can change; no hash) |
| LabUpdater | Scheduled task name | Process command line | Medium (task event not seen) |

## Recommended containment (pending approval)

Revoke sessions and reset the account; remove the inbox rule; isolate LAB-WS07; block the indicators.

## Open questions for Tier 2

Password source; actual forwarding in message trace; file sensitivity; other recipients of M-1002.
