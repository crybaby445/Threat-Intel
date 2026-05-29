---
title: Unified Correlation — Entra Session Hijacking via Browser Cookie Theft
incident_id: IR-2026-0527-001
subject_user: jordan.miller@contoso.com
subject_host: FIN-WS-0427.contoso.com
incident_date: 2026-05-27
report_date: 2026-05-29
inputs:
  - analysis/endpoint.md
  - analysis/cloud.md
related:
  - analysis/ir-2026-05-27-entra-session-hijack-FIN-WS-0427.md
---

# Unified Correlation: Endpoint ↔ Cloud

Correlation of `analysis/endpoint.md` (Sysmon) and `analysis/cloud.md` (Entra) into a single
attack picture. The cross-source bridge is **user + device + timestamp ordering + stolen-artifact
↔ replayed-token type match** — *not* IP (see §3).

---

## 1. Timeline Alignment

Order matters: the legitimate session was minted **before** the endpoint was compromised, then
stolen, then replayed.

| Time (UTC) | Source | Actor | Event |
|---|---|---|---|
| **13:58:22** | Cloud | Real user | Interactive sign-in, Seattle `203.0.113.45`, managed device, full MFA → **mints `sessionId f3a9c1d4…`** |
| 14:32:11 | Endpoint | Victim (unwitting) | WINWORD opens `Invoice_Q2_Reconciliation.docm` |
| 14:32:48 | Endpoint | Malware | `powershell -enc` cradle → `u.ps1` |
| 14:32:50 | Endpoint | Malware | C2 pull from `185.220.101.47` |
| 14:33:05 | Endpoint | Malware | `MSTeamsUpdate.exe` stealer runs |
| 14:33:07–09 | Endpoint | Malware | Reads `msedge.exe` memory; steals Cookies DB + Local State key (holds `f3a9c1d4…`) |
| 14:33:18 | Endpoint | Malware | Exfil `harvest.zip` → `91.215.85.39` |
| — ~37 min gap — | | | offline cookie decryption (needs stolen DPAPI key) + replay-infra setup |
| **15:10:33** | Cloud | Attacker | Replays `f3a9c1d4…` from Amsterdam `45.86.230.14`, PRT, MFA-by-claim, empty deviceId |
| 15:10:34 | Cloud | (detection) | Entra ID Protection: `anomalousToken` (high) + `unfamiliarFeatures` (med) |
| 15:18:51 | Cloud | Attacker | Pivots to SharePoint Online |
| 15:22:47 | Cloud | Attacker | Registers rogue MFA `SM-G991B` |
| 15:25:13 | Cloud | Attacker | Illicit OAuth consent — "PDF Cloud Sync" (Mail.ReadWrite, Files.Read.All, offline_access) |
| 15:27:55 | Cloud | Attacker | Inbox rule "Clean Up" hides security mail |

**Two seams:**
- **13:58 → 14:33:** the token stolen at 14:33 is the one minted at 13:58 (reused `sessionId`).
- **14:33:18 → 15:10:33:** endpoint pins the theft to a 7-second window (14:33:09–18), refining
  the cloud-only estimate; the ~37-min gap fits offline AES-GCM decryption with the stolen key.

---

## 2. User Correlation

One identity, two name forms, two roles — **always the victim, never the malicious actor.**

| | Endpoint | Cloud |
|---|---|---|
| Identifier | `CONTOSO\jordan.miller` | `jordan.miller@contoso.com` / `8c4a9e22-1f7b-4d3a-9c61-2a7e5f0b3d44` |
| Role | Victim — ran the lure, cookies harvested | 13:58 = real user; 15:10+ = attacker impersonating him |
| Privilege | Medium, no priv-esc | Standard user (illicit consent was non-admin) |

The investigation hinges on separating jordan's legitimate 13:58 activity from the attacker-as-jordan
activity at 15:10+.

---

## 3. IP Correlation

No IP string-matches across sources — expected, not a dead end.

| IP | Where | Meaning |
|---|---|---|
| `10.42.17.83` | Endpoint only (private) | FIN-WS-0427 LAN address |
| `203.0.113.45` | Cloud only (baseline) | **Same host's NAT/public egress** |
| `185.220.101.47` | Endpoint only | Malware C2 / download |
| `91.215.85.39` | Endpoint only | Malware exfil |
| `45.86.230.14` (ASN 209854) | Cloud only | Attacker replay source |

- `10.42.17.83` ≡ `203.0.113.45` (same workstation via NAT — never string-matches).
- Attacker replay IP never touches the endpoint; malware C2/exfil IPs never appear in cloud.
- Unprovable from these logs: whether `91.215.85.39` (exfil) and `45.86.230.14` (replay) are the
  same operator — coherent but not confirmed.

**Bridge = user + device + temporal ordering + artifact/token type match.**

---

## 4. Attack Chain

```
INITIAL ACCESS  (T1566.001 / T1204.002)
  Phishing email → Invoice_Q2_Reconciliation.docm (macro) → user opens  [delivery not in logs]
        │
ENDPOINT EXEC & COLLECTION  (T1059.001, T1105, T1036.005, T1555.003, T1539, T1560.001)
  WINWORD → hidden powershell -enc → IEX u.ps1 → drops MSTeamsUpdate.exe
  → reads msedge.exe memory → steals Cookies DB + Local State key → archives harvest.zip
        │
EXFIL  (T1567.002)  → 91.215.85.39  (14:33:18)
        │  [~37 min offline cookie decryption]
PIVOT TO CLOUD — TOKEN REPLAY  (T1539 → T1550.004 → T1078.004)
  Replays f3a9c1d4 from 45.86.230.14, PRT, MFA satisfied by token claim → no password, no MFA
        │
OBJECTIVE: PERSISTENCE + DATA ACCESS  (T1098.005, T1098.003, T1114/T1530, T1564.008/T1562)
  SharePoint access · rogue MFA SM-G991B · OAuth "PDF Cloud Sync" (Mail.ReadWrite+Files.Read.All+offline_access)
  · inbox rule "Clean Up" (hide alerts)
```

- **Initial access:** spearphishing attachment, user-executed macro.
- **Endpoint actions:** download cradle → infostealer → browser cookie + DPAPI-key theft → exfil.
- **Pivot:** offline decrypt → replay stolen Entra session/PRT from foreign infra, MFA defeated by claim.
- **Objective:** durable, password-reset-resistant access to mailbox + files with alert suppression —
  data-theft/extortion posture matching the ShinyHunters profile (`ti-2026-05-28_shinyhunters_Opus.md`).

---

## 5. Confidence Assessment

**High:** endpoint chain (GUID-consistent); cookies/refresh tokens stolen and exfiltrated; token
replay occurred (overdetermined — reused sessionId + PRT + MFA-by-claim + impossible travel +
unmanaged device + independent anomalousToken detection); three persistence mechanisms established;
endpoint victim = cloud-impersonated user.

**Moderate / circumstantial:** the endpoint→cloud causal link. Strong but no shared cookie/token
*value* appears in both datasets; bridge is logical (same user, artifact type matches token type,
timing fits the decrypt gap).

**Uncertain / unproven:** `u.ps1` contents; whether exfil bytes = `harvest.zip`; whether
`91.215.85.39` and `45.86.230.14` are the same operator; whether SharePoint/mailbox data was
actually *exfiltrated* (access confirmed, outbound movement not in logs); scope beyond one user/host;
delivery vector (sender/subject/hash).

---

## 6. Gaps — Logs That Would Strengthen the Picture

| Missing source | Resolves |
|---|---|
| Windows Security log (4624/4625/4648/4672/4688) | Confirm 13:58 logon, logon type/source, other logons (endpoint is Sysmon-only) |
| Email gateway / O365 message trace | Delivery vector, sender, attachment hash, other recipients |
| Web proxy / NG-firewall | Capture `u.ps1`; byte counts to `91.215.85.39`; other hosts hitting `cdn-teams-update.com` |
| M365 Unified Audit (`MailItemsAccessed`, `FileDownloaded`, SharePoint) | Prove what data was actually read/taken after 15:10 |
| Full EDR on FIN-WS-0427 | Persistence outside the 67-sec window; full stealer behavior |
| Conditional Access + CAE state | Why an unmanaged, foreign-IP device was permitted |
| Tenant-wide pivot queries | Blast radius — other users with attacker ASN, "PDF Cloud Sync" consent, "Clean Up" rules |

**Highest-value next pulls:** (1) M365 Unified Audit Log to confirm data theft, (2) proxy logs for
`u.ps1` + exfil volume, (3) tenant-wide hunt for the OAuth app and attacker ASN.

---

## Appendix — Blast-Radius Pivot (against available sample data)

See the query results appended below / in the session. Within the four `sample/*.json` files the
incident is **scoped to a single user (jordan.miller) and a single host (FIN-WS-0427)**; no other
principals, the attacker ASN, or the malicious OAuth app appear. This bounds the *known* blast
radius to one identity **within available telemetry only** — the tenant-wide sources in the Gaps
table are required to confirm true scope.
