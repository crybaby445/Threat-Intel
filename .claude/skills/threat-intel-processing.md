---
name: threat-intel-processing
description: End-to-end workflow for ingesting a threat intel report, reviewing TTPs, and planning purple team exercises
arguments:
  - name: url
    description: URL to threat intel report (optional — will prompt if omitted)
    required: false
---

# Threat Intel Processing Workflow

## Step 1: Get the Threat Intel URL

If `$url` was not provided, ask the user:

> Please provide the URL of the threat intelligence report you want to process.

Confirm the URL before proceeding.

---

## Step 2: Ingest the Report

Run the ingest-ti skill with the URL:

```
/ingest-ti $url
```

This will:
- Extract clean content via defuddle
- Map behaviors to MITRE ATT&CK techniques
- Extract IOCs
- Generate a simulation plan
- Write output to `analysis/ti-[date]-[name].md`

---

## Step 3: Review Extracted TTPs and Simulation Plan

After ingestion, open the generated file and critically review:

### TTP Quality Check
For each extracted technique, verify:
- **Coverage**: Are the major attack phases represented (Initial Access → Impact)?
- **Confidence calibration**: Are High/Medium/Low labels justified by the report detail?
- **Missing techniques**: Did the report describe behaviors that weren't mapped? Add them.
- **Over-attribution**: Flag any techniques inferred beyond what the report states.

### Simulation Plan Quality Check
- Are the suggested Atomic Red Team tests the right ones for this actor's specific variant?
- Note techniques that lack atomic tests — these need custom simulation content.
- Flag prerequisites (admin rights, specific software, domain-joined hosts) that affect test feasibility.

### IOC Completeness
- Are all IP addresses, domains, hashes, and file paths captured?
- Note any IOCs that appear in the raw report but weren't extracted.

Summarize the review with:
- Confirmed well-extracted
- Gaps or calibration issues
- Missed items that need to be added manually

---

## Step 4: (Optional) Re-run with Opus for Complex Reports

If the report is long, technically dense, or covers multiple campaigns/actors, offer to re-run with a more capable model:

> This report appears complex. Would you like to re-run the analysis with Claude Opus for deeper extraction?

If the user agrees:
1. Switch model: `/model opus`
2. Re-run: `/ingest-ti $url`
3. Compare the two outputs — note any additional TTPs, refined confidence levels, or better simulation coverage in the Opus version.
4. Merge the best of both into the final analysis file.

---

## Step 5: Plan Purple Team Exercises

Using the confirmed TTPs and simulation plan, produce a Purple Team Exercise Plan appended to the analysis file or as a separate `analysis/purpleteam-[date]-[name].md`:

### Exercise Scope
- Threat actor / campaign being emulated
- Target environment assumptions (OS, cloud, identity stack)
- Exercise duration estimate

### Technique Execution Plan

For each high-confidence technique with an available atomic test:

| Phase | Technique | ATT&CK ID | Atomic Test | Detection Target | Data Source |
|---|---|---|---|---|---|
| Execution | PowerShell encoded command | T1059.001 | Atomic T1059.001 #4 | Sysmon EID 1: -enc flag | Sysmon |

### Detection Validation Checklist
For each technique being simulated:
- [ ] What log source should fire?
- [ ] What SIEM rule / analytic covers it?
- [ ] What is the expected alert?
- [ ] Pass / Fail / Partial outcome (fill in during exercise)

### Gaps Requiring Custom Simulation
List techniques from the report that have no Atomic Red Team test and need custom adversary simulation content.

### Recommended Exercise Order
Sequence techniques to match the actor's actual kill chain (Initial Access through Impact), not alphabetically by technique ID.

### Success Criteria
- Detection rate target (e.g., >= 80% of High-confidence techniques generate an alert)
- Mean time to detect (MTTD) target
- Mandatory detections that must fire for the exercise to pass
