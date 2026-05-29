# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Goal

Build a repeatable workflow for complex threat intelligence analysis tasks, spanning ingestion through simulation and multi-source log correlation.

## Project Workflows

### 1. Threat Intel Processing
Ingest threat intelligence reports → extract TTPs (Tactics, Techniques, and Procedures) → produce simulation plans for validation and detection engineering.

### 2. Multi-Source Investigation
Correlate endpoint and cloud log sources to investigate suspicious activity across identity and host telemetry.

## Log Sources

| Source | Type |
|---|---|
| Windows Security Events | Endpoint / host |
| Sysmon Events | Endpoint / host (process, network, file) |
| Azure AD Sign-in Logs | Identity / cloud |
| Azure AD Audit Logs | Identity / cloud |

A worked example correlating all four source types end-to-end lives in `sample/` (synthetic telemetry) and `analysis/correlation.md` (unified analysis).

## Environment

This project runs inside a VS Code Dev Container (Ubuntu 24.04 with Node.js). The Claude Code CLI is automatically installed globally via npm on container start (`npm install -g @anthropic-ai/claude-code`), as defined in `.ona/automations.yaml`.

## Dev Container

- Base image: `mcr.microsoft.com/devcontainers/base:ubuntu-24.04`
- Node.js feature included (via `ghcr.io/devcontainers/features/node:1`)
- Add additional tools to `.devcontainer/Dockerfile` as needed

## Repository Layout

| Path | Purpose |
|---|---|
| `analysis/` | Generated TI / IR / analysis markdown outputs |
| `sample/` | Synthetic telemetry datasets for investigation and detection testing |
| `.claude/agents/` | Project subagents (`endpoint-analyst`, `cloud-analyst`) |
| `.claude/commands/` | Slash commands (`/ingest-ti`) |
| `.ona/automations.yaml` | Container-start automation (installs the Claude Code CLI) |

## Tooling Notes

Non-obvious gotchas confirmed in this environment:

- **defuddle (content extraction):** the correct invocation is `defuddle parse "<url>" --markdown`
  (or `--md`). The form `defuddle "<url>" --format markdown` **fails** — `--format` is not a valid
  option and a bare URL is parsed as an unknown command. Used by the `/ingest-ti` workflow.
- **JSON processing:** this container's `python3` has **no `json` module**. Use **`node`** for JSON
  parse/validation/queries, e.g. `node -e 'const d=require("./file.json"); console.log(d.length)'`.
  Node is always present.
- **Decoding PowerShell `-enc`:** the base64 payload is **UTF-16LE** — decode with
  `node -e 'console.log(Buffer.from(b64,"base64").toString("utf16le"))'`.

## Subagents (`.claude/agents/`)

- **`endpoint-analyst`** — Windows Security + Sysmon analysis; read-only (Read, Bash). Its output
  ends with a **Questions / gaps** section pointing at other sources.
- **`cloud-analyst`** — Azure AD sign-in / audit / risk analysis; read-only (Read, Bash). Its output
  ends with **Correlation Hints** for the endpoint logs.
- **Designed handoff:** run both in parallel (endpoint logs vs. cloud logs), then correlate. The two
  output sections above are the intended join points between them.

## Analysis Conventions

- **Output naming:** `analysis/ti-[date]-[name].md` (threat-intel ingest),
  `analysis/ir-[date]-[name].md` (incident report); supporting per-source notes as
  `analysis/endpoint.md`, `analysis/cloud.md`, `analysis/correlation.md`.
- **Derive findings from raw fields.** Sample datasets carry `_comment` / `RuleName` annotations that
  pre-label each step with ATT&CK IDs. Treat these as an **answer key for validation only** — derive
  conclusions from raw fields (process lineage, auth properties, IPs, `sessionId`). Production
  telemetry will not contain these annotations.
- **Correlation NAT caveat (key methodology).** Endpoint logs show the host's **private** IP
  (e.g. `10.42.17.83`) while cloud logs show the **public NAT egress** (e.g. `203.0.113.45`) — the
  same workstation, but they will **not** string-match. The attacker's replay IP appears only in
  cloud; malware C2 / exfil IPs appear only on the endpoint. **Bridge endpoint↔cloud on user +
  device + timestamp ordering, not on IP.**

## Current Artifacts

- `analysis/ti-2026-05-28_shinyhunters_Opus.md` — ShinyHunters threat-actor profile (TTPs/IOCs/
  simulation plan); `analysis/ti-2026-05-28-shinyhunters.md` is an earlier variant.
- `analysis/ir-2026-05-27-entra-session-hijack-FIN-WS-0427.md` — incident-response report.
- `analysis/endpoint.md`, `analysis/cloud.md`, `analysis/correlation.md` — per-source analyses and
  the unified correlation.
- `sample/` — "Entra session hijacking via browser cookie theft" telemetry:
  `sysmon_session_hijack.json` (11 events), `azure_signin_logs.json` (3), `azure_audit_logs.json` (3),
  `azure_risk_detections.json` (2), and `README.md` (scenario, entities, timeline).
  Subject of the scenario: `jordan.miller@contoso.com` on host `FIN-WS-0427`.
