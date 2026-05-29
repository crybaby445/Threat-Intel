---
name: multi-source-investigation
description: End-to-end workflow for correlating multi-source logs (endpoint + cloud) across a security investigation
arguments:
  - name: codename
    description: Short investigation codename (e.g. blahblah)
    required: false
  - name: sources
    description: Comma-separated log sources involved (e.g. azure,sysmon)
    required: false
---

# Multi-Source Investigation Workflow

## Step 1: Set Up Investigation Folder

If `$codename` or `$sources` were not provided, ask the user:

> What is the investigation codename and which log sources are in scope?
> Example: `blahblah` / `azure, sysmon`

Construct the folder name as: `codename_sources-joined-by-dash_MMDDYYYY`
Example: `blahblah_azure-sysmon_05292026`

Create the folder and stub files:

```bash
mkdir -p analysis/$folder
touch analysis/$folder/endpoint.md
touch analysis/$folder/cloud.md
touch analysis/$folder/correlation.md
touch analysis/$folder/checkpoint.md
```

Confirm the folder path to the user before proceeding.

---

## Step 2: Enter Plan Mode to Scope the Investigation

Instruct the user:

> Press **Shift+Tab twice** to enter Plan Mode, then answer the scoping questions below before we start running subagents.

Scoping questions to resolve in plan mode:

- **Subject(s):** Which user accounts, hostnames, or service principals are in scope?
- **Time window:** What is the suspected incident window (start/end UTC)?
- **Log sources available:** Which of the four sources are present — Windows Security, Sysmon, Azure AD Sign-in, Azure AD Audit, Risk Detections?
- **Known IOCs:** Any IPs, domains, hashes, or usernames already identified?
- **Hypothesis:** What attack scenario are we investigating (e.g. session hijack, lateral movement, data exfil)?
- **Out of scope:** Anything explicitly excluded?

Do not proceed to Step 3 until the plan is approved.

---

## Step 3: Create Subagent Definitions for Each Source Type

Based on the sources confirmed in plan mode, select the appropriate subagents:

| Source | Subagent |
|---|---|
| Windows Security Events / Sysmon | `endpoint-analyst` |
| Azure AD Sign-in / Audit / Risk | `cloud-analyst` |

For each active subagent, draft a focused prompt that includes:
- The specific log file path(s) to read
- The subject user(s) and host(s) from Step 2
- The time window
- Any known IOCs to pivot on
- Output format: timeline table + ATT&CK mapping + Questions/Gaps section

Example endpoint-analyst prompt:
```
Analyze sample/sysmon_session_hijack.json for host FIN-WS-0427.
Subject: CONTOSO\jordan.miller. Window: 14:30–14:35Z 2026-05-27.
Known IOC: cdn-teams-update.com. Derive findings from raw fields only.
Output: chronological timeline, ATT&CK technique table, Questions/Gaps.
Write results to analysis/<folder>/endpoint.md.
```

---

## Step 4: Run Subagents in Parallel

Launch all subagents simultaneously — do not wait for one to finish before starting the next:

```
Agent(endpoint-analyst) — reads Sysmon/Security logs
Agent(cloud-analyst)    — reads Azure AD logs
```

Each subagent writes its findings to its respective stub file in the investigation folder.

Wait for all subagents to complete before proceeding to Step 5.

---

## Step 5: Switch to Opus for Correlation

Instruct the user:

> Switching to Opus for the correlation step — this is the highest-complexity reasoning task in the workflow.

```
/model opus
```

Read both subagent output files before proceeding:
- `analysis/$folder/endpoint.md`
- `analysis/$folder/cloud.md`

---

## Step 6: Correlate Findings Across Sources

Produce a unified correlation in `analysis/$folder/correlation.md` using this structure:

### Timeline Alignment
Merge both source timelines into a single chronological table. Mark each event with its source (endpoint / cloud). Identify the join points: where endpoint activity causally connects to cloud activity.

### Entity Correlation
Map identities across sources:
- Endpoint username (`DOMAIN\user`) ↔ cloud UPN (`user@tenant`)
- Endpoint hostname ↔ cloud deviceId / device name
- Note the NAT caveat: endpoint private IP will not string-match cloud public egress IP. Bridge on user + device + timestamp ordering, not IP.

### IP Correlation
Categorize every IP observed:
- Victim host private IP (endpoint only)
- Corporate NAT egress (cloud only — same host, different form)
- Attacker C2 / exfil IPs (endpoint only)
- Attacker replay / access IP (cloud only)

### Attack Chain
Reconstruct the full kill chain combining both sources. Map each step to ATT&CK technique IDs. Note where log gaps exist in the chain.

### Confidence Assessment
Rate each finding: High / Moderate / Low / Uncertain — with the reasoning for each tier.

### Gaps
List log sources that would strengthen or close open questions, ranked by investigative value.

---

## Step 7: Web Search for IOC and Technique Context

For each high-confidence IOC and novel technique identified, enrich with open-source context:

IOC lookups to perform:
- Attacker IPs — ASN, hosting provider, known threat actor association
- Malicious domains — registration date, categorization, prior campaign use
- File hashes — VirusTotal / MalwareBazaar hits, malware family

Technique context to pull:
- Any public reporting linking this TTP combination to a known threat actor
- Detection guidance or Sigma rules for novel or less-common techniques

Append enrichment findings to `analysis/$folder/correlation.md` under an **IOC Enrichment** section.

---

## Step 8: Document Findings

Write the final incident report to `analysis/ir-[date]-[codename].md` following the project naming convention. Include:

- **Executive Summary** — what happened, who was affected, what was taken or at risk
- **Timeline** — the merged chronological table from Step 6
- **Attack Chain** — the full kill chain with ATT&CK IDs
- **IOCs** — all indicators, categorized by type, with enrichment notes
- **Confidence Assessment** — from Step 6
- **Containment Recommendations** — specific, actionable steps (revoke tokens, block IPs, remove persistence, etc.)
- **Detection Gaps** — what didn't fire that should have, and what new detections to build
- **Evidence Gaps** — log sources still needed to close open questions

---

## Step 9: Compact or Checkpoint

Choose based on context:

**If the investigation is complete or paused:**

Run `/compact` with preservation instructions:

> /compact Preserve: investigation folder path, subject entities (users/hosts/IPs), confirmed attack chain, open gaps list, and any pending containment actions not yet taken.

**If the investigation is ongoing and context is getting long:**

Create a checkpoint file at `analysis/$folder/checkpoint.md` containing:
- Current understanding of the attack (2–3 sentences)
- Confirmed findings with evidence pointers (file + line)
- Open hypotheses and their confidence levels
- Exact next action (which subagent, which log file, which question)

Then run `/compact` pointing at the checkpoint file so the next session can resume without re-deriving context.
