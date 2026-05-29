---
title: Phase 1 Investigation Checkpoint
incident_id: IR-2026-0527-001
subject_user: jordan.miller@contoso.com
subject_host: FIN-WS-0427.contoso.com
checkpoint_date: 2026-05-29
sources_reviewed:
  - analysis/endpoint.md
  - analysis/cloud.md
  - analysis/correlation.md
---

# Phase 1 Checkpoint — Entra Session Hijack via Browser Cookie Theft

## Current Understanding of the Attack

A financially-motivated threat actor (TTPs consistent with ShinyHunters profile) targeted
`jordan.miller@contoso.com` on host `FIN-WS-0427`. The actor delivered a macro-enabled
Word document via spearphishing, used it to drop an infostealer that exfiltrated Edge
browser session cookies and the DPAPI decryption key, decrypted them offline, and then
replayed the stolen Entra Primary Refresh Token from Amsterdam hosting infrastructure
~37 minutes later — bypassing MFA entirely. Within 17 minutes of gaining cloud access the
attacker established three independent persistence mechanisms and suppressed security alerts.

The endpoint chain and cloud hijack are treated as causally linked (same user, same device,
artifact type matches token type, timing fits the DPAPI decrypt window), but no single
field value appears in both datasets to cryptographically confirm the link — the bridge
is logical, not forensic.

---

## Confirmed Findings with Evidence

### Endpoint (High confidence — GUID-consistent process lineage)

| # | Finding | Key Evidence |
|---|---|---|
| E1 | User opened macro-enabled lure `Invoice_Q2_Reconciliation.docm` from Downloads | Sysmon EID 1: explorer→WINWORD, 14:32:11Z |
| E2 | WINWORD spawned hidden PowerShell with base64-encoded `-enc` stager | Sysmon EID 1: WINWORD→powershell -nop -w hidden -enc, 14:32:48Z |
| E3 | Stager resolved and connected to C2 `185.220.101.47` (cdn-teams-update.com) | Sysmon EID 22+3, 14:32:49–50Z |
| E4 | C2 delivered `MSTeamsUpdate.exe` (PE OriginalFileName=stub.exe) to %APPDATA% | Sysmon EID 11: PowerShell writes EXE, 14:33:02Z |
| E5 | Stealer read `msedge.exe` memory (GrantedAccess 0x1410 = read-only, not injection) | Sysmon EID 10: MSTeamsUpdate→msedge, 14:33:07Z |
| E6 | Stealer copied Edge `Network\Cookies` (contains ESTSAUTH/ESTSAUTHPERSISTENT) and `Local State` DPAPI key to Temp | Sysmon EID 11 ×2, 14:33:09Z |
| E7 | Artifacts archived as `harvest_FIN-WS-0427.zip` | Sysmon EID 11, 14:33:14Z |
| E8 | Archive exfiltrated to `91.215.85.39` (api.metrics-collector.net) over 443 | Sysmon EID 3: MSTeamsUpdate→91.215.85.39, 14:33:18Z |

Total endpoint execution window: **67 seconds** (14:32:11 → 14:33:18Z), fully automated.

### Cloud (High confidence — multiple independent corroborating signals)

| # | Finding | Key Evidence |
|---|---|---|
| C1 | Legitimate session minted at 13:58:22Z — Seattle, managed/compliant device, full MFA | SignIn `5d2e9a01`: sessionId `f3a9c1d4…`, deviceId present, MFA=Authenticator push |
| C2 | Same sessionId replayed at 15:10:33Z from Amsterdam (45.86.230.14, ASN 209854) | SignIn `9f3c1b78`: identical sessionId, PRT, empty deviceId, isManaged=false |
| C3 | MFA bypassed — satisfied by token claim with no fresh challenge | `authenticationStep: Previously satisfied`, empty mfaDetail |
| C4 | Impossible travel: Seattle→Amsterdam ~7,800 km in 72 min (~6,500 km/h) | Coordinates from both sign-in records |
| C5 | Entra ID Protection independently flagged token as anomalous (high risk) | RiskDetection `a7f3c901`: anomalousToken, "issued IP ≠ presented IP, possible token replay" |
| C6 | Attacker pivoted to SharePoint Online within 8 minutes of hijack | SignIn `c40b8e15`: 15:18:51Z, same attacker IP |
| C7 | Rogue MFA device `SM-G991B` registered | Audit 15:22:47Z, correlationId ties to hijack sign-in |
| C8 | Illicit OAuth consent — "PDF Cloud Sync" granted Mail.Read, Mail.ReadWrite, Files.Read.All, offline_access, User.Read | Audit 15:25:13Z, SP `c1d0e9f8…` |
| C9 | Inbox rule "Clean Up" created to auto-delete/mark-read security notifications | Audit 15:27:55Z, rule `rule-7d4a0c91` |

---

## Hypotheses and Confidence Levels

| Hypothesis | Confidence | Rationale |
|---|---|---|
| Endpoint theft caused the cloud hijack (causal link) | **Moderate** | Strong circumstantial: same user+device, token artifact type matches, timing fits DPAPI decrypt gap — but no shared field value across datasets confirms it forensically |
| `harvest.zip` exfiltrated to `91.215.85.39` = the cookies used in the cloud replay | **Moderate** | Adjacent timestamps, logical flow; bytes/content not confirmed by proxy data |
| `91.215.85.39` (exfil) and `45.86.230.14` (replay) are the same operator | **Low-Moderate** | Coherent operationally, but ASNs differ; no technical confirmation |
| `u.ps1` (second-stage, fileless) directed the full stealer capability | **High (existence), Low (content)** | IEX cradle confirmed in logs; script content never captured |
| SharePoint data was actually exfiltrated (not just accessed) | **Low** | Access confirmed at 15:18; no outbound data movement in available logs |
| Attacker has established tenant-wide foothold beyond jordan.miller | **Unknown** | PDF Cloud Sync multi-tenant app could affect other consenting users; no tenant-wide data available |
| Delivery was a targeted spearphishing email | **Medium-High** | .docm from Downloads, macro-enabled; sender/subject/hash not in any log |

---

## Verification Notes (from verification-analyst review)

Two findings need tightening before the final IR report:

1. **OAuth scope list** — `correlation.md` omits `Mail.Read` and `User.Read` from the consent
   summary. The full scope set (per raw audit log) is:
   `Mail.Read, Mail.ReadWrite, Files.Read.All, offline_access, User.Read`

2. **37-minute gap labeling** — Calling the gap "~37 min offline cookie decryption" is
   inferential. The logs confirm the gap exists; they do not confirm when decryption started
   or finished. The gap should be described as "~37-minute gap (consistent with offline
   AES-GCM decryption of stolen DPAPI-protected cookies, plus replay-infra setup)."

---

## What We Need to Investigate Next

### Highest priority (close the causal gap + confirm data theft)

| Priority | Source | What to pull | Resolves |
|---|---|---|---|
| P1 | **M365 Unified Audit Log** | MailItemsAccessed, FileDownloaded, SharePoint FileAccessed events for jordan.miller 15:10–15:30Z | Confirms whether data was actually exfiltrated, not just accessed |
| P1 | **Web proxy / NG-firewall** | Full session to `cdn-teams-update.com/u.ps1`; byte count to `91.215.85.39:443` at 14:33:18Z | Reveals `u.ps1` contents; proves exfil size |
| P2 | **Windows Security log (FIN-WS-0427)** | 4624/4625/4688 around 14:30–14:35Z | Confirms interactive logon at 13:58, logon source, session context; fills Sysmon-only gap |
| P2 | **Email gateway / O365 message trace** | Delivery of `Invoice_Q2_Reconciliation.docm` — sender, subject, recipients, attachment hash | Confirms delivery vector; identifies if others were targeted |
| P3 | **Tenant-wide hunt** | Sign-ins from ASN 209854; OAuth consents to "PDF Cloud Sync" (SP `c1d0e9f8…`); inbox rules named "Clean Up" | True blast radius — how many other users affected |
| P3 | **Conditional Access policy audit** | Why unmanaged foreign-IP device passed CA (`conditionalAccessStatus=success`) at 15:10 | CA gap that enabled the attack to succeed |

### Detection engineering (parallel track)

- **Endpoint:** non-browser process (GrantedAccess 0x1410) touching `msedge.exe` memory
  OR reading `User Data\Default\Network\Cookies` / `Local State` paths
- **Cloud:** non-interactive sign-in reusing a `sessionId` from a prior interactive session,
  from a different country, on an unmanaged device with empty `deviceId`
- **Cloud:** OAuth consent to apps with `offline_access` + `Mail.ReadWrite`/`Files.Read.All`
  by non-admin users
- **Cloud:** inbox rule creation matching `security info OR authenticator OR sign-in` keywords

### Containment actions (if not already taken)

Per `cloud.md` containment note: revoke all sessions/refresh tokens, remove `SM-G991B` MFA
method, revoke "PDF Cloud Sync" SP consent (`c1d0e9f8…`), delete inbox rule `rule-7d4a0c91`,
block `45.86.230.14` and ASN 209854, block `pdf-cloud-sync.io`.
Note: password reset alone is **insufficient** — the PRT and rogue MFA survive it.
