## Context

The `fwbull status` command is implemented in `display_status` in `src/main.rs`. It queries the nftables backend to see if the table exists, and then prints status lines for a small subset of features. We need to expand this to format all 25 firewall modules across 5 logical operational groups with concise diagnostic details.

## Goals / Non-Goals

**Goals:**
- Present a complete, well-aligned visual summary of all security modules, defense layers, background workers, and endpoints.
- Format information into 5 structured visual categories:
  1. `[ Core Engine & Kernel ]`
  2. `[ Threat Defense & Reputation ]`
  3. `[ Host & Process Integrity ]`
  4. `[ Mesh, Access & Microservices ]`
  5. `[ Management, APIs & Telemetry ]`
- Provide compact parameter summaries (e.g., active feed count, port limits, intervals) without cluttering terminal output.

**Non-Goals:**
- Replace the interactive `fwbulltop` TUI dashboard (this is a static CLI inspection command).
- Perform network I/O or active probing during `fwbull status` (it inspects config and local kernel table existence).

## Decisions

- **Grouped Categorization**: Organize outputs by domain rather than a single flat list.
  - *Rationale*: With 25+ subsystems, a flat list is difficult to scan quickly. Grouping into Core Engine, Threat Defense, Host Integrity, Mesh/Access, and Telemetry provides immediate situational awareness.
- **Pure Local Inspection**: Rely on `config` and `backend.table_exists()` for fast, non-blocking execution.
  - *Rationale*: `fwbull status` must return in sub-milliseconds without hanging on remote APIs or DNS timeouts.

## Risks / Trade-offs

- [Terminal width variation] → Keep lines under 75 characters wide for seamless display on standard 80-column terminals.
