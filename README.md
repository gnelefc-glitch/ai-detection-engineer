# AI Detection Engineer — Portfolio Project

An AI-assisted SOC triage workflow: given a raw security alert, it enriches the alert with log context, runs it through a structured LLM prompt to generate an investigation summary and MITRE ATT&CK mapping, then validates and hardens the AI's draft into a deployable Sigma detection rule.

## Why

Modern SOC teams increasingly use AI to speed up triage. This project demonstrates the full loop: not just "ask an AI about an alert," but enrich → prompt → validate → tune → report — the part that actually requires analyst judgment.

## Files

| File | Contents |
|---|---|
| `01_alert_scenarios.md` | 4 synthetic SOC alerts (one expanded, three for range) |
| `02_enriched_alert.md` | Raw log snippet + enriched context for the selected alert |
| `03_ai_triage_output.md` | Structured prompt + raw AI triage output (summary, hypothesis, MITRE mapping, draft rule) |
| `04_detection_rule.yml` | Validated, tuned Sigma rule with analyst notes on what was changed from the AI's draft and why |
| `05_Final_Report.docx` | Polished executive summary + full write-up for recruiters/portfolio |

## Skills demonstrated

Alert triage · log analysis · MITRE ATT&CK mapping · Sigma rule authoring · AI-output validation · detection engineering · technical writing

## CV bullet

> Built an AI-assisted alert triage workflow that investigated synthetic SOC alerts, mapped activity to MITRE ATT&CK, and produced a validated, false-positive-tuned Sigma detection rule — documented end-to-end in a public repo.
