---
source_url: https://www.huntress.com/threat-library/threat-actors/shinyhunters
extraction_date: 2026-05-28
threat_actor: ShinyHunters
aka: [UNC6040, UNC6240, UNC6395, UNC6661, UNC6671, ShinySp1d3r, SLSH, shinycorp]
motivation: Financial (data theft + extortion)
attack_group: G1052
analyst_model: Opus 4.8
---

# Threat Intelligence Analysis — ShinyHunters

> Source: [Huntress Threat Library — ShinyHunters](https://www.huntress.com/threat-library/threat-actors/shinyhunters)
> Extracted & analyzed: 2026-05-28

---

## 1. Threat Overview

**ShinyHunters** is a financially motivated cybercrime and extortion collective active since at least **2019**. It is best understood not as a fixed organization but as a **brand and loose affiliate ecosystem** that overlaps with Scattered Spider and Lapsus$ (collectively tracked as the **SLSH / ShinySp1d3r** ecosystem). Google Threat Intelligence Group (GTIG/Mandiant) tracks its activity across multiple clusters — **UNC6040, UNC6240, UNC6395, UNC6661, UNC6671** — depending on campaign and role.

| Attribute | Detail |
|---|---|
| **Primary motivation** | Financial gain via large-scale data theft and "pay or leak" extortion |
| **Nation-state affiliation** | None confirmed; decentralized, multinational (known European affiliate arrests) |
| **Active period** | 2019 → present (confirmed operational as of May 2026) |
| **Core targeting** | SaaS platforms, cloud environments, enterprise identity providers |
| **Target sectors** | Technology, finance, education, luxury retail, telecom, gaming, government, hospitality |
| **Target regions** | Global (North America, Europe, Asia-Pacific) |
| **Extortion model** | BTC ransom, 72-hour deadlines, DLS leak threats, DDoS/harassment escalation |

### Campaign Timeline

| Period | Campaign | Cluster | Scale / Impact |
|---|---|---|---|
| Mid-2024 | Snowflake customer data theft | — | Ticketmaster (560M), AT&T (109M, $370K paid), Santander (30M) |
| Aug–Sep 2025 | Salesloft/Drift OAuth abuse | UNC6395 | ~760 Salesforce orgs, ~1.5B records — *largest SaaS breach in history* |
| Nov 2025 | Gainsight OAuth abuse | — | ~285 Salesforce instances (200+ confirmed) |
| Jan 2026 | Okta SSO enterprise vishing | UNC6661, UNC6671 | SharePoint/OneDrive/Slack theft; ToogleBox Recall abuse |
| Mar 2026 | Salesforce Aura exploitation | — | ~400 orgs warned (Snowflake, Okta, LastPass) |
| Apr–May 2026 | Anodot → Instructure/Canvas | — | 275M records / 3.65TB; ~330 portals defaced; ransom paid |

---

## 2. TTPs — MITRE ATT&CK Mapping

ShinyHunters' tradecraft is **identity-centric and SaaS-native**: social engineering for initial access, OAuth/token abuse for scale, and API-driven bulk exfiltration. Notably, the group rarely relies on malware or exploits — it abuses *legitimate* credentials, tokens, and tooling.

### Resource Development (TA0042)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1583.001](https://attack.mitre.org/techniques/T1583/001/) | Acquire Infrastructure: Domains | Registers victim-branded phishing domains via **NICENIC** (UNC6661) and **Tucows** (UNC6671) | High |
| [T1585.002](https://attack.mitre.org/techniques/T1585/002/) | Establish Accounts: Email Accounts | Tutanota/OnionMail addresses created for extortion contact | High |
| [T1588.002](https://attack.mitre.org/techniques/T1588/002/) | Obtain Capabilities: Tool | Adopts **TruffleHog** (secret scanning) and modified **AuraInspector** Chrome extension | High |
| [T1587.001](https://attack.mitre.org/techniques/T1587/001/) | Develop Capabilities: Malware | Custom Salesforce Aura scanner; modified Salesforce **Data Loader** | Medium |

### Reconnaissance (TA0043)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1598.004](https://attack.mitre.org/techniques/T1598/004/) | Phishing for Information: Spearphishing Voice | Vishing calls posing as IT support to elicit SSO creds + live MFA codes | High |

### Initial Access (TA0001)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1566.004](https://attack.mitre.org/techniques/T1566/004/) | Phishing: Spearphishing Voice | **Primary initial access** — operators call employees, impersonate IT, drive them to phishing portals, capture credentials/MFA | High |
| [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Phishing: Spearphishing Link | Victim-branded portals mimicking SSO/Okta/Azure/support pages | High |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Stolen contractor/employee creds used against Snowflake, Salesforce, M365 (no platform 0-day) | High |
| [T1199](https://attack.mitre.org/techniques/T1199/) | Trusted Relationship | Abuses third-party SaaS integrations (Drift, Gainsight, Anodot) to reach *downstream* customer environments | High |
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | Salesforce Experience Cloud (**Aura**) misconfiguration exploitation, Mar 2026 | Medium |

### Credential Access (TA0006)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1111](https://attack.mitre.org/techniques/T1111/) | Multi-Factor Authentication Interception | Real-time capture of live MFA/OTP codes during vishing (AiTM) | High |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Steal Application Access Token | OAuth tokens stolen from Salesloft/Drift, Gainsight, Anodot for mass downstream access | High |
| [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | Unsecured Credentials: Credentials In Files | **TruffleHog** scans source repos for hardcoded OAuth secrets | High |
| [T1621](https://attack.mitre.org/techniques/T1621/) | MFA Request Generation | Push-fatigue pressure observed alongside vishing | Medium |

### Persistence (TA0003)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1098.005](https://attack.mitre.org/techniques/T1098/005/) | Account Manipulation: Device Registration | Enrolls **attacker-controlled MFA device** after credential capture | High |
| [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | Account Manipulation: Additional Cloud Roles | Silent authorization of **ToogleBox Recall** Gmail add-on | High |
| [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | Use Alternate Auth Material: Application Access Token | Reuses stolen OAuth/refresh tokens for persistent, password-less access | High |

### Defense Evasion (TA0005)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1564.008](https://attack.mitre.org/techniques/T1564/008/) | Hide Artifacts: Email Hiding Rules | ToogleBox Recall used to **delete MFA enrollment notification emails** | High |
| [T1036](https://attack.mitre.org/techniques/T1036/) | Masquerading | Custom user-agents (`RapeFlake`, `RapeForce`, `Geny Mobile`) | High |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Operates wholly within legitimate sessions, blending with normal user activity | High |
| [T1090.003](https://attack.mitre.org/techniques/T1090/003/) | Proxy: Multi-hop Proxy | Commercial VPN + residential proxies (Mullvad, Oxylabs, NetNut, 9Proxy, Infatica, nsocks) | High |

### Discovery (TA0007)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1083](https://attack.mitre.org/techniques/T1083/) | File and Directory Discovery | Keyword searches: `poc`, `confidential`, `internal`, `proposal`, `salesforce`, `vpn` | High |
| [T1538](https://attack.mitre.org/techniques/T1538/) | Cloud Service Dashboard | Enumerates SaaS apps reachable from compromised SSO session | Medium |
| [T1526](https://attack.mitre.org/techniques/T1526/) | Cloud Service Discovery | Maps OAuth-connected integrations for lateral SaaS reach | Medium |

### Collection (TA0009)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1530](https://attack.mitre.org/techniques/T1530/) | Data from Cloud Storage | PowerShell-based bulk SharePoint/OneDrive downloads | High |
| [T1213](https://attack.mitre.org/techniques/T1213/) | Data from Information Repositories | Harvests Salesforce, SharePoint, Slack, M365 | High |
| [T1213.003](https://attack.mitre.org/techniques/T1213/003/) | Data from Information Repositories: Code Repositories | TruffleHog scans GitHub/internal repos | High |

### Lateral Movement (TA0008)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | Use Alternate Auth Material: Application Access Token | Pivots from compromised SaaS integration into hundreds of downstream tenants (Drift→Salesforce) | High |

### Command and Control (TA0011)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1102](https://attack.mitre.org/techniques/T1102/) | Web Service | Tox negotiation, Limewire-hosted proof samples, Tor DLS | High |
| [T1665](https://attack.mitre.org/techniques/T1665/) | Hide Infrastructure | VPN/residential proxy fronting of operational IPs | High |

### Exfiltration (TA0010)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1567.002](https://attack.mitre.org/techniques/T1567/002/) | Exfiltration Over Web Service: To Cloud Storage | Bulk SaaS API export (Salesforce Data Loader, Snowflake queries) | High |
| [T1537](https://attack.mitre.org/techniques/T1537/) | Transfer Data to Cloud Account | Large-scale data movement from Snowflake/Salesforce/SharePoint | High |

### Impact (TA0040)

| ATT&CK ID | Technique | Campaign Usage | Confidence |
|---|---|---|---|
| [T1657](https://attack.mitre.org/techniques/T1657/) | Financial Theft | "Pay or leak" extortion; BTC demands, 72-hr deadlines (AT&T $370K, Telus $65M demand, Canvas paid) | High |
| [T1491.002](https://attack.mitre.org/techniques/T1491/002/) | Defacement: External Defacement | Defaced ~330 Canvas login portals with extortion messages (May 2026) | High |
| [T1485](https://attack.mitre.org/techniques/T1485/) | Data Destruction | Threatened data leak/destruction if unpaid | Medium |
| [T1498](https://attack.mitre.org/techniques/T1498/) | Network Denial of Service | DDoS as extortion-pressure escalation | Medium |

---

## 3. Indicators of Compromise

> **Hunting guidance:** Many network IOCs map to commercial VPNs and residential proxies. Use for **correlation and hunting**, not broad blocking.

### Network — IP Addresses (Jan 2026 vishing)

| IP | Cluster |
|---|---|
| 24.242.93[.]122 | UNC6661 |
| 23.234.100[.]107 | UNC6661 |
| 23.234.100[.]235 | UNC6661 |
| 73.135.228[.]98 | UNC6661 |
| 157.131.172[.]74 | UNC6661 |
| 149.50.97[.]144 | UNC6661 |
| 67.21.178[.]234 | UNC6661 |
| 142.127.171[.]133 | UNC6671 |
| 76.64.54[.]159 | UNC6671 |
| 76.70.74[.]63 | UNC6671 |
| 206.170.208[.]23 | UNC6671 |
| 68.73.213[.]196 | UNC6671 |

### Phishing Domain Patterns

```
<companyname>sso[.]com          my<companyname>sso[.]com
<companyname>internal[.]com     www.<companyname>internal[.]com
<companyname>support[.]com      support-<companyname>[.]com
<companyname>okta[.]com         <companyname>azure[.]com
<companyname>access[.]com       my<companyname>access[.]com
```
Registrars: **NICENIC** (UNC6661), **Tucows** (UNC6671)

### Extortion / Contact Infrastructure

| Indicator | Type | Notes |
|---|---|---|
| shinycorp@tutanota[.]com | Email | UNC6240 extortion contact |
| shinygroup@onionmail[.]com | Email | UNC6240 extortion contact |
| SHINYHUNTERS-branded DLS | Tor site | Pay-or-leak postings |
| Limewire | File host | Proof-of-theft samples |
| Tox | Messenger | Ransom negotiation |

### Behavioral / Tooling Signatures

| Indicator | Context |
|---|---|
| User-Agent `RapeFlake` | Snowflake campaign (2024) |
| User-Agent `RapeForce` | Salesforce Aura campaign (Mar 2026) |
| User-Agent `Geny Mobile` | General campaign activity |
| ToogleBox Recall OAuth grant | Google Workspace audit logs — MFA email deletion |
| PowerShell bulk SharePoint/OneDrive download | Mass collection |
| Salesforce Data Loader (modified) | Bulk CRM export |
| TruffleHog execution | OAuth secret harvesting from repos |
| AuraInspector (modified) Chrome extension | Salesforce Experience Cloud abuse |
| Proxy/VPN ASNs | Mullvad, Oxylabs, NetNut, 9Proxy, Infatica, nsocks |

> **No file hashes, file paths, or registry keys** were published in this source — consistent with the group's malware-light, SaaS-native tradecraft.

---

## 4. Simulation Plan (Atomic Red Team)

### Tier 1 — High confidence + Atomic coverage (run first)

| Order | Technique | ATT&CK ID | Atomic Focus |
|---|---|---|---|
| 1 | Credentials in Files | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | Simulate TruffleHog scanning repos for secrets |
| 2 | Steal Application Access Token | [T1528](https://attack.mitre.org/techniques/T1528/) | OAuth token theft from SaaS integration |
| 3 | Valid Accounts: Cloud | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Authenticate with stolen cloud creds |
| 4 | MFA Interception | [T1111](https://attack.mitre.org/techniques/T1111/) | AiTM proxy OTP capture |
| 5 | Device Registration | [T1098.005](https://attack.mitre.org/techniques/T1098/005/) | Enroll rogue MFA device |
| 6 | Data from Cloud Storage | [T1530](https://attack.mitre.org/techniques/T1530/) | Bulk SharePoint/OneDrive download |
| 7 | Data from Code Repositories | [T1213.003](https://attack.mitre.org/techniques/T1213/003/) | Mass repo secret search |
| 8 | Transfer Data to Cloud Account | [T1537](https://attack.mitre.org/techniques/T1537/) | Bulk SaaS API export |
| 9 | Use Alternate Auth Material | [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | Replay stolen app access token |

### Tier 2 — High confidence, limited/no Atomic test (custom simulation)

| Technique | ATT&CK ID | Approach |
|---|---|---|
| Spearphishing Voice | [T1566.004](https://attack.mitre.org/techniques/T1566/004/) | No atomic — run vishing tabletop / authorized social-eng exercise |
| Spearphishing Link | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Stand up victim-branded SSO clone via EvilGinx2/Modlishka (lab only) |
| Email Hiding Rules | [T1564.008](https://attack.mitre.org/techniques/T1564/008/) | Simulate Workspace/M365 inbox rule deleting MFA-enrollment alerts |
| External Defacement | [T1491.002](https://attack.mitre.org/techniques/T1491/002/) | Test detection of unauthorized web content modification |
| Financial Theft / Extortion | [T1657](https://attack.mitre.org/techniques/T1657/) | Validate detection of data-staging precursors |

### Tier 3 — Pre-compromise / infra (intel-driven detection, not endpoint atomics)

| Technique | ATT&CK ID | Detection Approach |
|---|---|---|
| Acquire Domains | [T1583.001](https://attack.mitre.org/techniques/T1583/001/) | Passive DNS / newly-registered-domain monitoring for `<company>sso/okta` patterns |
| Multi-hop Proxy | [T1090.003](https://attack.mitre.org/techniques/T1090/003/) | Correlate auth source IPs against proxy/VPN ASNs |
| Web Service C2 | [T1102](https://attack.mitre.org/techniques/T1102/) | Egress monitoring for Tox/Limewire/Tor |

---

## 5. Detection Engineering — Priority Hunts

Mapped to this project's log sources (Windows Security, Sysmon, Azure AD Sign-in, Azure AD Audit):

1. **Azure AD Audit:** New MFA device / security-info registration (`Add registered security info`) from an IP/ASN unseen in prior 30 days for that user — *core persistence step*.
2. **Azure AD Sign-in:** Successful SSO from residential-proxy/VPN ASNs (Mullvad AS39351, Oxylabs, NetNut, 9Proxy) — risk-correlate with impossible travel.
3. **Azure AD Audit:** OAuth application consent grants — flag unfamiliar/3rd-party SaaS apps (ToogleBox Recall analog), especially mail-read/delete scopes.
4. **Sysmon (Event ID 1):** `powershell.exe` process with bulk file-access patterns; (Event ID 3) network connections to SaaS APIs in high volume.
5. **Windows Security (4662 / 4624):** Anomalous logon types coinciding with new device registration.
6. **SaaS/API logs (where ingested):** Anomalous user-agents `RapeFlake` / `RapeForce`; Salesforce Bulk API / Data Loader export spikes.
7. **Cross-source correlation:** MFA enrollment event + inbox-rule creation/email deletion within a short window = high-fidelity ShinyHunters persistence signal.

---

## 6. References

- [Huntress — ShinyHunters Threat Library](https://www.huntress.com/threat-library/threat-actors/shinyhunters)
- [MITRE ATT&CK — ShinyHunters (G1052)](https://attack.mitre.org/groups/G1052/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- GTIG/Mandiant cluster tracking: UNC6040, UNC6240, UNC6395, UNC6661, UNC6671
