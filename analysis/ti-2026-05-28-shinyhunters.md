---
source_url: https://www.huntress.com/threat-library/threat-actors/shinyhunters
extracted_date: 2026-05-28
threat_actor: ShinyHunters
motivation: Financial — data theft and extortion
---

# ShinyHunters Threat Intelligence Analysis

## Threat Overview

**Threat Actor:** ShinyHunters (also tracked as UNC6040, UNC6240, UNC6395, UNC6661, UNC6671, ShinySp1d3r/SLSH ecosystem)
**Active Since:** At least 2019; actively operating as of May 2026
**Motivation:** Financially motivated — large-scale data theft followed by "pay or leak" extortion
**Nation-State Affiliation:** None confirmed; decentralized, multinational collective with known European affiliates
**Target Industries:** Technology, finance, education, luxury retail, telecommunications, gaming, healthcare, government
**Target Regions:** Global; confirmed victims across North America, Europe, Asia-Pacific

### Key Campaigns Summary

| Campaign | Date | Scale | Notable Victims |
|---|---|---|---|
| Snowflake Customer Campaign | Mid-2024 | Hundreds of orgs | Ticketmaster (560M), AT&T (109M), Santander (30M) |
| Salesloft/Drift OAuth Abuse | Aug–Sep 2025 | ~760 Salesforce orgs, 1.5B records | Cloudflare, Palo Alto Networks, CyberArk, Zscaler |
| Gainsight Salesforce Campaign | Nov 2025 | ~285 Salesforce orgs | Atlassian, DocuSign, GitLab, Verizon |
| Okta SSO Vishing Campaign | Jan 2026 | Multiple enterprise orgs | Wynn Resorts, Panera Bread, Harvard, Princeton |
| Salesforce Aura Exploitation | Mar 2026 | ~400 orgs warned | Snowflake, Okta, LastPass |
| Instructure/Canvas Breach | Apr–May 2026 | 275M records, 3.65TB | Canvas/Instructure (ransom paid) |

---

## TTPs (MITRE ATT&CK Mapping)

### Resource Development

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1583.001](https://attack.mitre.org/techniques/T1583/001/) | Acquire Infrastructure: Domains | Registers victim-impersonating phishing domains (e.g., `<company>sso[.]com`, `<company>internal[.]com`) via NICENIC (UNC6661) and Tucows (UNC6671) | High |
| [T1588.002](https://attack.mitre.org/techniques/T1588/002/) | Obtain Capabilities: Tool | Uses TruffleHog to scan source code for OAuth secrets; uses modified AuraInspector Chrome extension for Salesforce exploitation | High |
| [T1587.001](https://attack.mitre.org/techniques/T1587/001/) | Develop Capabilities: Malware | Modified Salesforce Data Loader for bulk CRM data export; custom Salesforce Aura scanning tool | Medium |

### Reconnaissance

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1598.004](https://attack.mitre.org/techniques/T1598/004/) | Phishing for Information: Spearphishing Voice | Operators call employees posing as IT support to extract SSO credentials and MFA codes before directing to phishing portals | High |

### Initial Access

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1566.004](https://attack.mitre.org/techniques/T1566/004/) | Phishing: Spearphishing Voice (Vishing) | Core initial access method — impersonating IT staff via phone, directing victims to credential harvesting portals, capturing SSO credentials and live MFA codes | High |
| [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Phishing: Spearphishing Link | Victim-branded phishing portals mimicking internal SSO, Okta, Azure AD, and support portals, deployed after vishing call | High |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Uses stolen contractor and employee credentials (not platform vulnerabilities) to access Snowflake, Salesforce, Microsoft 365, and other SaaS environments | High |
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | Exploited Salesforce Experience Cloud (Aura) misconfigurations in March 2026 campaign using modified AuraInspector and custom scanning tool | Medium |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Steal Application Access Token | Stole OAuth tokens from Salesloft/Drift (Aug 2025), Gainsight (Nov 2025), and Anodot (Apr 2026) to access downstream SaaS customers at scale | High |

### Persistence

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1098.005](https://attack.mitre.org/techniques/T1098/005/) | Account Manipulation: Device Registration | Enrolls attacker-controlled MFA device after capturing victim's SSO credentials and live MFA code during vishing call | High |
| [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | Account Manipulation: Additional Cloud Roles | Silently authorizes ToogleBox Recall Gmail add-on to maintain access and delete MFA enrollment notification emails | High |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Retains stolen session tokens and OAuth refresh tokens for persistent SaaS access | High |

### Defense Evasion

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1562.008](https://attack.mitre.org/techniques/T1562/008/) | Impair Defenses: Disable or Modify Cloud Logs | ToogleBox Recall OAuth authorization used to delete MFA enrollment notification emails from victim mailboxes, suppressing defender alerting | High |
| [T1036](https://attack.mitre.org/techniques/T1036/) | Masquerading | Modified user-agent strings: "RapeFlake" (Snowflake campaigns), "RapeForce" (Salesforce Aura), "Geny Mobile" observed in campaign activity | High |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Operates entirely within legitimate SaaS session context using stolen credentials, blending with normal user behavior | High |

### Credential Access

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1111](https://attack.mitre.org/techniques/T1111/) | Multi-Factor Authentication Interception | Captures live OTP/MFA codes from victims in real time during vishing calls (adversary-in-the-middle via phishing portal) | High |
| [T1621](https://attack.mitre.org/techniques/T1621/) | Multi-Factor Authentication Request Generation | Push-based MFA fatigue observed in some campaigns alongside vishing | Medium |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Steal Application Access Token | TruffleHog used to scan GitHub/source code repositories for hardcoded OAuth tokens (Salesloft/Drift, Gainsight, Anodot) | High |
| [T1539](https://attack.mitre.org/techniques/T1539/) | Steal Web Session Cookie | OAuth refresh token theft and abuse for persistent downstream SaaS access without re-authentication | High |

### Discovery

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1083](https://attack.mitre.org/techniques/T1083/) | File and Directory Discovery | After initial access, operators search for sensitive terms: `poc`, `confidential`, `internal`, `proposal`, `salesforce`, `vpn` across SharePoint, OneDrive, Slack | High |
| [T1580](https://attack.mitre.org/techniques/T1580/) | Cloud Infrastructure Discovery | Enumerates available cloud applications and SaaS integrations accessible through compromised SSO session | Medium |

### Collection

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1530](https://attack.mitre.org/techniques/T1530/) | Data from Cloud Storage Object | PowerShell-based bulk download of SharePoint and OneDrive files post-compromise | High |
| [T1213](https://attack.mitre.org/techniques/T1213/) | Data from Information Repositories | Accesses Salesforce, SharePoint, Slack, and Microsoft 365 to harvest enterprise data | High |
| [T1213.003](https://attack.mitre.org/techniques/T1213/003/) | Data from Information Repositories: Code Repositories | TruffleHog scans GitHub and internal code repositories for hardcoded secrets and OAuth tokens | High |

### Exfiltration

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1567.002](https://attack.mitre.org/techniques/T1567/002/) | Exfiltration Over Web Service: Exfiltration to Cloud Storage | Bulk data exfiltrated from SaaS APIs (Salesforce Data Loader, SharePoint, Snowflake) to attacker-controlled storage | High |
| [T1537](https://attack.mitre.org/techniques/T1537/) | Transfer Data to Cloud Account | Large-scale data exfiltration from Snowflake, Salesforce, SharePoint using API calls within legitimate sessions | High |

### Impact

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1657](https://attack.mitre.org/techniques/T1657/) | Financial Theft | "Pay or leak" extortion model — BTC ransom demands with 72-hour deadlines; AT&T paid $370K, Instructure/Canvas reached ransom agreement | High |
| [T1491.002](https://attack.mitre.org/techniques/T1491/002/) | Defacement: External Defacement | Defaced Canvas login portals at ~330 institutions with extortion messages (May 2026) | High |
| [T1499](https://attack.mitre.org/techniques/T1499/) | Endpoint Denial of Service | DDoS attacks used as escalation pressure against non-paying victims | Medium |

### Command and Control

| ATT&CK ID | Technique | Usage | Confidence |
|---|---|---|---|
| [T1102](https://attack.mitre.org/techniques/T1102/) | Web Service | Tox messaging for ransom negotiations; Limewire for hosting proof-of-theft data samples; Tutanota/OnionMail for extortion contact | High |
| [T1665](https://attack.mitre.org/techniques/T1665/) | Hide Infrastructure | VPN and residential proxy infrastructure (Mullvad, Oxylabs, NetNut, 9Proxy, Infatica, nsocks) to mask operational IPs | High |

---

## Indicators of Compromise

### Network Indicators — IP Addresses

| IP Address | Cluster | Notes |
|---|---|---|
| 24.242.93[.]122 | UNC6661 | Jan 2026 vishing campaign |
| 23.234.100[.]107 | UNC6661 | Jan 2026 vishing campaign |
| 23.234.100[.]235 | UNC6661 | Jan 2026 vishing campaign |
| 73.135.228[.]98 | UNC6661 | Jan 2026 vishing campaign |
| 157.131.172[.]74 | UNC6661 | Jan 2026 vishing campaign |
| 149.50.97[.]144 | UNC6661 | Jan 2026 vishing campaign |
| 67.21.178[.]234 | UNC6661 | Jan 2026 vishing campaign |
| 142.127.171[.]133 | UNC6671 | Jan 2026 vishing campaign |
| 76.64.54[.]159 | UNC6671 | Jan 2026 vishing campaign |
| 76.70.74[.]63 | UNC6671 | Jan 2026 vishing campaign |
| 206.170.208[.]23 | UNC6671 | Jan 2026 vishing campaign |
| 68.73.213[.]196 | UNC6671 | Jan 2026 vishing campaign |

> **Note:** Many IPs are commercial VPN (Mullvad) and residential proxy services. Use for hunting/correlation, not broad blocking.

### Phishing Domain Patterns

| Pattern | Description |
|---|---|
| `<company>sso[.]com` | SSO impersonation |
| `my<company>sso[.]com` | SSO impersonation variant |
| `<company>internal[.]com` | Internal portal impersonation |
| `www.<company>internal[.]com` | Internal portal variant |
| `<company>support[.]com` | IT support impersonation |
| `support-<company>[.]com` | IT support variant |
| `<company>okta[.]com` | Okta SSO impersonation |
| `<company>azure[.]com` | Azure AD impersonation |
| `<company>access[.]com` | Access portal impersonation |
| `my<company>access[.]com` | Access portal variant |

### Email / Extortion Contact

| Indicator | Type | Notes |
|---|---|---|
| `shinycorp@tutanota[.]com` | Email | UNC6240 extortion contact |
| `shinygroup@onionmail[.]com` | Email | UNC6240 extortion contact |

### Behavioral / Tool Indicators

| Indicator | Context |
|---|---|
| User-Agent: `RapeFlake` | Snowflake API calls during 2024 campaign |
| User-Agent: `RapeForce` | Salesforce Aura exploitation, Mar 2026 |
| User-Agent: `Geny Mobile` | Observed in general campaign activity |
| ToogleBox Recall OAuth authorization events | Seen in Google Workspace audit logs; used to delete MFA enrollment emails |
| PowerShell bulk SharePoint/OneDrive downloads | Mass file collection post-compromise |
| Salesforce Data Loader (modified) | Bulk CRM data export |
| TruffleHog execution against source code repos | OAuth token harvesting (pre-Salesloft, Gainsight, Anodot incidents) |
| AuraInspector Chrome extension (modified) | Salesforce Experience Cloud exploitation, Mar 2026 |
| Domains via NICENIC registrar | UNC6661 phishing infrastructure |
| Domains via Tucows registrar | UNC6671 phishing infrastructure |

---

## Simulation Plan (Atomic Red Team)

### Priority Tier 1 — High Confidence + Atomic Tests Available

These techniques are core to ShinyHunters operations and have direct Atomic Red Team coverage:

| Technique | ATT&CK ID | Atomic Test(s) | Priority Rationale |
|---|---|---|---|
| Steal Application Access Token | T1528 | `T1528` — steal app access token | Core to Salesloft, Gainsight, Anodot breach chains |
| Valid Accounts: Cloud Accounts | T1078.004 | `T1078.004` — cloud account abuse | Used in every major campaign |
| Device Registration (MFA device enrollment) | T1098.005 | `T1098.005` — register additional MFA device | Attacker-controlled MFA device enrollment is a key persistence step |
| Data from Cloud Storage (SharePoint/OneDrive) | T1530 | `T1530` — access cloud storage object | Mass file download via PowerShell observed |
| Data from Information Repositories | T1213 | `T1213` — data from information repositories | Salesforce, SharePoint, Slack data access |
| Code Repository Access | T1213.003 | `T1213.003` — search GitHub repos for secrets | TruffleHog OAuth token hunting |
| MFA Interception (AiTM) | T1111 | `T1111` — MFA interception | Proxy-based OTP capture during vishing |
| Multi-Factor Authentication Request Generation | T1621 | `T1621` — MFA request generation | Push bombing observed as supplement to vishing |
| Steal Web Session Cookie | T1539 | `T1539` — steal web session cookie | OAuth refresh token theft for persistent access |

### Priority Tier 2 — High Confidence, Limited/No Atomic Coverage

Techniques confirmed in reporting but lacking direct Atomic Red Team tests; use manual simulation or custom scripts:

| Technique | ATT&CK ID | Simulation Approach |
|---|---|---|
| Spearphishing Voice (Vishing) | T1566.004 | No atomic test — simulate via red team social engineering exercise; use GoPhish + voice component for tabletop |
| Impair Defenses: Disable Cloud Logs | T1562.008 | `T1562.008` exists (AWS/GCP focus) — adapt for Google Workspace OAuth add-on authorization suppressing email alerts |
| Phishing: Spearphishing Link | T1566.002 | `T1566.002` — spearphishing link; deploy victim-branded SSO clone page using EvilGinx2 or Modlishka for AiTM simulation |
| External Defacement | T1491.002 | `T1491.002` — website defacement; test detection of unauthorized web file modification |
| Transfer Data to Cloud Account | T1537 | `T1537` — transfer data to cloud; simulate large Salesforce API bulk export |

### Priority Tier 3 — Pre-Compromise / Non-Atomic

These are pre-compromise or infrastructure techniques that do not have endpoint-level atomic tests. Focus on detection via threat intelligence feeds and DNS monitoring:

| Technique | ATT&CK ID | Detection Approach |
|---|---|---|
| Acquire Infrastructure: Domains | T1583.001 | Monitor for newly registered domains matching `<company>sso`, `<company>okta` patterns via passive DNS or threat intel feeds |
| Obtain Capabilities: Tool (TruffleHog) | T1588.002 | Detect TruffleHog binary or process execution on endpoints; monitor for GitHub API secret scanning alerts |
| Hide Infrastructure (VPN/proxy) | T1665 | Cross-reference login source IPs against known proxy/VPN ASNs (Mullvad AS39351, Oxylabs, NetNut) |

### Recommended Test Execution Order

```
1. T1213.003  — Simulate TruffleHog scanning code repos for OAuth tokens
2. T1528      — Simulate OAuth token theft from a SaaS integration
3. T1078.004  — Authenticate to cloud environment with stolen credentials
4. T1111      — Simulate MFA interception via AiTM proxy
5. T1098.005  — Enroll attacker-controlled MFA device
6. T1562.008  — Authorize ToogleBox Recall (simulate email suppression)
7. T1530      — Bulk download from SharePoint/OneDrive via PowerShell
8. T1213      — Access and query Salesforce/Slack data
9. T1537      — Exfiltrate bulk data via SaaS API to external storage
10. T1657     — Validate detection of extortion-related data staging behavior
```

### Detection Engineering Focus Areas

Based on the TTP profile, prioritize detection for:

1. **Okta/Azure AD:** New MFA device enrollments from IP addresses not seen in prior 30 days
2. **Google Workspace:** OAuth application grants for ToogleBox Recall or unfamiliar add-ons
3. **Salesforce:** Bulk API export events (Data Loader); abnormal `RapeForce` / `RapeFlake` user-agent strings in API logs
4. **SharePoint/OneDrive:** High-volume file download events (>100 files in short window) from a single session
5. **Identity logs:** SSO authentications from residential proxy ASNs (Mullvad, Oxylabs, NetNut, 9Proxy)
6. **GitHub/SCM:** TruffleHog process execution or mass secret scanning activity
7. **Email:** Unexpected OAuth add-on authorizations coinciding with MFA enrollment events

---

## References

- Source: https://www.huntress.com/threat-library/threat-actors/shinyhunters
- MITRE ATT&CK: https://attack.mitre.org/groups/G0056/
- Google GTIG ShinyHunters/UNC6040 tracking
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
