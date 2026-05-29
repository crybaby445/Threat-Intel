# Sample Telemetry — Azure/Entra Session Hijacking via Browser Cookie Theft

> **Synthetic data for detection engineering, correlation rule testing, and training.**
> All identifiers (users, hosts, IPs, GUIDs, domains) are fabricated. Do not treat as real IOCs.

## Scenario

An infostealer is delivered to a finance workstation via a malicious Office document. The
stealer harvests Microsoft Edge cookies — including the Entra/Azure session artifacts
(`ESTSAUTH`, `ESTSAUTHPERSISTENT`, `x-ms-RefreshTokenCredential`) — together with the
DPAPI-protected `Local State` AES key, stages and exfiltrates them. The adversary then
**replays the stolen session token** from attacker infrastructure to access Microsoft 365
**without triggering an MFA challenge** (the token already carries a satisfied MFA claim),
then establishes persistence by registering a new MFA method and granting an OAuth app.

This maps to the **ShinyHunters / SLSH** tradecraft profile (token theft + MFA persistence)
analyzed in [`../analysis/ti-2026-05-28_shinyhunters_Opus.md`](../analysis/ti-2026-05-28_shinyhunters_Opus.md).

## Entities

| Entity | Value |
|---|---|
| Victim user | `jordan.miller@contoso.com` (objectId `8c4a9e22-1f7b-4d3a-9c61-2a7e5f0b3d44`) |
| Victim device | `FIN-WS-0427.contoso.com` |
| Corporate egress IP | `203.0.113.45` (Seattle, US) |
| Attacker IP | `45.86.230.14` (Amsterdam, NL — hosting/VPN ASN) |
| Stealer payload | `MSTeamsUpdate.exe` (in `%APPDATA%`) |
| C2 / download | `cdn-teams-update[.]com` (185.220.101.47) |
| Exfil endpoint | `api.metrics-collector[.]net` (91.215.85.39) |
| Shared session ID | `f3a9c1d4-7e82-4b65-a0d3-19c7e4b8f201` (reused across legit + hijacked sign-in) |

## ATT&CK Coverage

| Phase | Technique | File |
|---|---|---|
| Initial Access | T1566.001 Spearphishing Attachment | sysmon |
| Execution | T1059.001 PowerShell | sysmon |
| Credential Access | T1539 Steal Web Session Cookie | sysmon |
| Credential Access | T1555.003 Credentials from Web Browsers | sysmon |
| Collection / Exfil | T1560.001, T1567.002 | sysmon |
| Lateral Movement | T1550.004 Use Alternate Auth Material: Web Session Cookie | azure_signin |
| Defense Evasion | T1078.004 Valid Accounts: Cloud | azure_signin |
| Persistence | T1098.005 Device Registration (MFA) | azure_audit |
| Persistence | T1098.003 Additional Cloud Roles / OAuth consent | azure_audit |

## Files

| File | Source | Events |
|---|---|---|
| `sysmon_session_hijack.json` | Microsoft-Windows-Sysmon/Operational | 11 |
| `azure_signin_logs.json` | Entra ID SignInLogs (Graph/Sentinel schema) | 3 |
| `azure_audit_logs.json` | Entra ID AuditLogs | 3 |
| `azure_risk_detections.json` | Entra ID Protection RiskDetections | 2 |

## Timeline (UTC)

```
14:32:11  Sysmon  WINWORD.EXE opens malicious .docm (T1566.001)
14:32:48  Sysmon  WINWORD spawns powershell.exe -enc (T1059.001)
14:32:49  Sysmon  DNS query -> cdn-teams-update[.]com
14:32:50  Sysmon  Net connection -> 185.220.101.47:443 (payload download)
14:33:02  Sysmon  FileCreate  %APPDATA%\MSTeamsUpdate.exe
14:33:05  Sysmon  MSTeamsUpdate.exe executes
14:33:07  Sysmon  ProcessAccess -> msedge.exe (read, T1555.003)
14:33:09  Sysmon  FileCreate staged copy of Edge "Cookies" (T1539)
14:33:09  Sysmon  FileCreate staged copy of Edge "Local State" (DPAPI key)
14:33:14  Sysmon  FileCreate harvest.zip (T1560.001)
14:33:18  Sysmon  Net connection -> 91.215.85.39:443 exfil (T1567.002)
-------------------------------------------------------------------
15:10:33  Entra   Hijacked sign-in from 45.86.230.14, MFA satisfied by token claim
15:14:02  Entra   RiskDetection: anomalousToken (high)
15:14:05  Entra   RiskDetection: unfamiliarFeatures (medium)
15:22:47  Entra   Audit: User registered security info (rogue Authenticator)
15:25:13  Entra   Audit: Consent to application (illicit OAuth grant)
```

## Suggested Correlation Logic

A high-fidelity detection fires when, **for the same user within a short window**, you observe:
1. Sysmon endpoint cookie-theft indicators (browser cookie file access by a non-browser process), **then**
2. An Entra sign-in with `authenticationRequirement = singleFactorAuthentication` but a successful
   MFA-protected resource access where MFA was satisfied **by a token claim** from a **new IP/ASN**, **then**
3. An Entra audit `Add registered security info` or `Consent to application` event.
