# Incident report LAB-PTC-001

> Authorized, isolated lab exercise on synthetic data. Not client or employment work. All times UTC, date 2026-11-10.

## Executive summary

**What happened.** An employee received a fake invoice email. The attached file ran on their computer. A few minutes later someone from the same internet address tried to sign in as them; after four refused approval requests on their phone, a sign-in succeeded. The account was then set to send mail outside the company and delete it, and 12 finance files were downloaded.

**Impact known so far.** One user account and one computer (LAB-WS07). 12 finance files downloaded.

**What is uncertain.** How the password was obtained, whether any mail was actually forwarded, what the files contain, and whether anything else is on the computer.

**What is recommended (needs approval).** End the account's sessions and reset its password and sign-in methods, remove the mail rule, isolate the computer, and block the address and domains.

## Detection and analysis

Order of investigation: email, sign-in, endpoint, cloud, then correlation.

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

## Verdicts

| Finding | Verdict | Confidence | Reason |
|---|---|---|---|
| M-1002 invoice mail | True Positive | High | Failed authentication and linked execution |
| M-1001 newsletter | False Positive | High | Passes SPF, DKIM, DMARC; no follow-on |
| nadia.k MFA denials then success | True Positive | High | Same address as endpoint connection, followed by malicious actions |
| hany.m failures then success | Benign Positive | Medium | Corporate VPN, no MFA denial; user not contacted |
| LAB-WS07 08:06 chain | True Positive | High | Script host to encoded PowerShell to persistence command |
| LAB-WS07 09:00 inventory | Benign Positive | Medium | Management agent parent, internal destination |
| Inbox rule and downloads | True Positive | High | Same address, minutes after sign-in |
| it.admin role assignment | Benign Positive | Medium | Internal address and change reference |

## Containment, eradication and recovery (recommendations only, none executed)

1. Revoke nadia.k sessions, reset password, re-register MFA.
2. Remove the inbox rule after exporting its settings.
3. Isolate LAB-WS07; then remove the LabUpdater task and script files, or reimage.
4. Block 203.0.113.60, portal-login.example.net and examp1e-invoices.example.
5. Search other mailboxes and hosts for the same indicators.

## Open questions

- Where did the password come from?
- Were messages forwarded between 08:17:30 and now?
- Which data is in the 12 files?

## Lessons

Alert on repeated MFA denials followed by success, restrict script hosts for downloaded files, and block external auto-forwarding.
