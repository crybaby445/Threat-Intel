# Azure AD / Entra Cloud Telemetry Analysis — Incident Investigation

**Sources:** `sample/azure_signin_logs.json`, `sample/azure_audit_logs.json`, `sample/azure_risk_detections.json`
**Analyst:** cloud-analyst subagent (findings derived from raw fields; embedded `_comment` used only for validation)

## Executive Summary
A single user account, **Jordan Miller (jordan.miller@contoso.com)**, was compromised via **session/token theft**. A legitimate browser session token from a corporate Windows workstation in Seattle was replayed ~72 minutes later from an Amsterdam, NL hosting-provider IP. The attacker then established three independent persistence mechanisms (rogue MFA method, illicit OAuth consent grant, defense-evasion inbox rule) within ~5 minutes of the hijack. Entra ID Protection independently flagged the token as anomalous in near-real-time.

---

## Timeline (UTC)

| Time | Source | Event | Assessment |
|---|---|---|---|
| 2026-05-27 13:58:22 | SignIn `5d2e9a01…` | Interactive sign-in, Jordan Miller → Exchange Online. Seattle US (203.0.113.45). Managed/compliant Hybrid AAD-joined device **FIN-WS-0427**. Full MFA (password + Authenticator push). `sessionId f3a9c1d4…` | **Baseline / legitimate** |
| 2026-05-27 15:10:33 | SignIn `9f3c1b78…` | **Non-interactive** sign-in → Exchange Online from **Amsterdam NL (45.86.230.14, ASN 209854)**. **Same sessionId** as baseline. `incomingTokenType: primaryRefreshToken`. MFA "satisfied by claim in the token" — no fresh MFA. **Empty deviceId**, isManaged=false, isCompliant=false. riskState=atRisk/high, riskEventTypes=[anomalousToken, unfamiliarFeatures]. Note `authenticationProcessingDetails → Root Key Identifier = f3a9c1d4…` (the baseline sessionId). | **Token replay / hijack (HIGH)** |
| 2026-05-27 15:10:34 | RiskDetection `a7f3c901…` | Entra ID Protection: **anomalousToken**, high. Reason: "issued IP, presented IP inconsistent… possible token replay." requestId ties to sign-in `9f3c1b78…` | **Confirmation** |
| 2026-05-27 15:10:34 | RiskDetection `b8042e1d…` | **unfamiliarFeatures**, medium. Unfamiliar IP/ASN/Country/Device. | **Corroboration** |
| 2026-05-27 15:18:51 | SignIn `c40b8e15…` | Same session pivots to **SharePoint Online** from 45.86.230.14. Non-interactive, PRT, unmanaged, atRisk/high. | **Data access (HIGH)** |
| 2026-05-27 15:22:47 | Audit `…QW5V2` | **Registered new Authenticator method** — device "SM-G991B (attacker-controlled)". From 45.86.230.14. correlationId `e2a7d4c0…` ties to hijack sign-in. | **Persistence — rogue MFA (HIGH)** |
| 2026-05-27 15:25:13 | Audit `…RT9X4` | **OAuth consent** to multi-tenant app **"PDF Cloud Sync"** (SP id c1d0e9f8…). Scopes: Mail.Read, Mail.ReadWrite, Files.Read.All, offline_access, User.Read. Non-admin consent. SPN https://app.pdf-cloud-sync.io. | **Persistence — illicit consent (HIGH)** |
| 2026-05-27 15:27:55 | Audit `…MK7P2` | **Inbox rule "Clean Up"** — deletes + marks-read mail containing "security info; authenticator; sign-in; verification; unusual activity". correlationId `a18c5e2b…` ties to the SharePoint sign-in. | **Persistence / defense evasion (HIGH)** |

**Impossible travel:** Seattle (47.61, -122.33) → Amsterdam (52.37, 4.90) ≈ 7,800 km in ~72 minutes ⇒ ~6,500 km/h. Physically impossible; confirms the session was stolen, not roamed.

---

## Key Independent Indicators (not relying on labels)
- **Reused sessionId** `f3a9c1d4-7e82-4b65-a0d3-19c7e4b8f201` across the legit Seattle sign-in and both Amsterdam sign-ins — strongest single token-replay tell. Further confirmed by `Root Key Identifier` equalling that sessionId.
- **MFA bypass without re-authentication**: `incomingTokenType=primaryRefreshToken`, authentication step = "Previously satisfied / MFA requirement satisfied by claim in the token", empty `mfaDetail`.
- **Device anomaly**: baseline had a real deviceId + managed/compliant Hybrid-joined host; hijack sign-ins have **empty deviceId**, isManaged=false, isCompliant=false — attacker device never enrolled.
- **Infra anomaly**: 45.86.230.14 / **ASN 209854** (hosting/VPS provider, not a residential/corporate ASN) vs. baseline corporate egress.
- **Post-auth audit clustering**: all three persistence actions share the two attacker correlationIds and originate from 45.86.230.14 within 17 minutes.

---

## IOCs

**IP addresses**
- `45.86.230.14` — attacker source (Amsterdam, NL), **ASN 209854** (hosting provider). Seen in sign-ins, risk detections, and all 3 audit events.
- `203.0.113.45` — corporate NAT egress (Seattle). Benign baseline, but is a **NAT/public address** — see correlation caveat.

**Identities**
- UPN `jordan.miller@contoso.com` / userId `8c4a9e22-1f7b-4d3a-9c61-2a7e5f0b3d44` — compromised account.

**Session / correlation identifiers**
- Stolen `sessionId`: `f3a9c1d4-7e82-4b65-a0d3-19c7e4b8f201`
- Attacker correlationIds: `e2a7d4c0-91bf-4a35-8d62-7c0e1f5a3b9d` (sign-in + MFA reg + consent), `a18c5e2b-7d40-49f1-bc36-2e9a0f6d1c47` (SharePoint + inbox rule)
- Hijack requestId: `9f3c1b78-8a22-4e0d-b4f6-c1d92e7a0b55`

**Applications / service principals**
- Malicious app **"PDF Cloud Sync"**, ServicePrincipal id `c1d0e9f8-a7b6-4c5d-8e3f-2a1b0c9d8e7f`, SPN/redirect `https://app.pdf-cloud-sync.io`
- Abused first-party resources: Exchange Online `00000002-0000-0ff1-ce00-000000000000`, SharePoint Online `00000003-0000-0ff1-ce00-000000000000`

**Attacker artifacts**
- Rogue MFA device string: `SM-G991B (attacker-controlled)` (Samsung Galaxy S21)
- Inbox rule: name `Clean Up`, id `rule-7d4a0c91`, subject keywords `security info;authenticator;sign-in;verification;unusual activity`

**Host of interest (baseline/legit)**
- Device `FIN-WS-0427`, deviceId `d9117a3e-6b54-4c08-bf21-0e2a9c7d4b88` (Windows 10, Hybrid AAD-joined)

---

## ATT&CK Techniques

| Technique | ID | Evidence | Confidence |
|---|---|---|---|
| Steal Web Session Cookie | T1539 | Reused sessionId + PRT replayed from new IP/ASN; Root Key Identifier = baseline sessionId | High |
| Use Alternate Auth Material: Web Session Cookie | T1550.004 | "MFA satisfied by claim in the token", incomingTokenType=primaryRefreshToken, no interactive MFA | High |
| Valid Accounts: Cloud Accounts | T1078.004 | Legitimate identity used from unmanaged foreign device; conditionalAccessStatus=success | High |
| (ID Protection) Anomalous token / impossible travel | — (T1078.004 support) | RiskDetection anomalousToken + unfamiliarFeatures; Seattle→Amsterdam in 72 min | High |
| Account Manipulation: Device Registration / MFA | T1098.005 | New Authenticator method "SM-G991B (attacker-controlled)" registered from attacker IP | High |
| Account Manipulation: Additional Cloud Roles/OAuth | T1098.003 | Illicit consent to "PDF Cloud Sync" with Mail.ReadWrite + Files.Read.All + offline_access | High |
| Email Collection / Cloud Storage Collection | T1114 / T1530 | SharePoint Online pivot at 15:18; mail+file OAuth scopes granted | High (intent) / Medium (exfil not directly observed) |
| Hide Artifacts: Email Hiding Rules | T1564.008 | Inbox rule auto-deleting MFA/security-alert mail | High |
| Impair Defenses (alert suppression via rule) | T1562 | Same "Clean Up" rule marks-read + deletes notifications | High |

---

## Correlation Hints for Endpoint Logs

**IMPORTANT — do not pivot on IP.** The corporate egress `203.0.113.45` is a NAT/public address and will **not** string-match the private RFC1918 IP on the workstation in Windows/Sysmon logs. The attacker IP `45.86.230.14` will not appear on the endpoint at all (token theft is off-host or via malware-exfiltrated cookie). Correlate on **username + device name + timestamp**, not IP.

1. **Pivot key = `FIN-WS-0427` + user `jordan.miller` around 13:58 UTC on 2026-05-27.** This is the host where the legitimate session token was minted and most likely stolen.
2. **Look for cookie/token theft on FIN-WS-0427 shortly before 15:10 UTC:**
   - Sysmon Event ID 1 (process create): infostealer-style processes, LOLBins, or browsers spawning unusual children.
   - Sysmon EID 11 (file create) / EID 10 (process access targeting browser processes) reading browser cookie stores / token caches (e.g., access to `%LocalAppData%\Microsoft\Edge\User Data\Default\Network\Cookies`, token broker / `Microsoft.AAD.BrokerPlugin` artifacts, or PRT extraction).
   - Sysmon EID 22 (DNS) / EID 3 (network) for connections to `pdf-cloud-sync.io` or staging infrastructure from the host.
3. **Windows Security events on FIN-WS-0427:** 4624/4648 logon context for jordan.miller near 13:58; any 4688 process creation for credential/token tooling; suspicious scheduled tasks or persistence created locally.
4. **Negative correlation as confirmation:** if there is **no** endpoint activity for jordan.miller between 15:10–15:28 UTC on FIN-WS-0427, that gap corroborates the cloud-side conclusion that the 15:10+ actions came from an external/unmanaged device, not the user's workstation.
5. **Email-client side:** check for endpoint indications the "Clean Up" inbox rule fired (mailbox sync deleting security notifications), and watch the user's helpdesk/MFA reset tickets — the rogue SM-G991B MFA method survives password resets.

## Containment Note (advisory)
Revoke all refresh tokens / sessions for the user (the PRT and rogue MFA survive a password reset alone), remove the "SM-G991B" Authenticator method, revoke the "PDF Cloud Sync" service principal consent (SP `c1d0e9f8…`), and delete inbox rule `rule-7d4a0c91`. Block ASN 209854 / 45.86.230.14 and the `pdf-cloud-sync.io` domain.

---

**Validation against `_comment` answer key:** independently-derived findings (token replay via reused sessionId, impossible travel, unmanaged device, anomalousToken, rogue MFA T1098.005, illicit consent T1098.003, inbox-rule defense evasion T1564.008) match the labeled intent in every record. No discrepancies.
