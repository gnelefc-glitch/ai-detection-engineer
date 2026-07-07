# Alert Scenarios

Four synthetic SOC alerts, built to look like they came from a real SIEM (fields kept realistic but data is fictional). Alert 1 is expanded into the full project; the other three are included to show range.

## Alert 1 — Suspicious PowerShell Encoded Command (EXPANDED — used for the rest of this project)

| Field | Value |
|---|---|
| Alert Title | Suspicious PowerShell Execution — Encoded Command |
| Source | EDR (endpoint detection) |
| Severity | Medium |
| User | j.omalley |
| Device | WKS-FIN-014 |
| IP (internal) | 10.12.4.87 |
| Timestamp | 2026-07-06 21:47:03 UTC |

## Alert 2 — Impossible Travel

| Field | Value |
|---|---|
| Alert Title | Impossible Travel — Same Account, Two Countries |
| Source | Identity provider (Azure AD sign-in logs) |
| Severity | High |
| User | s.chen |
| Device | Unknown (new device fingerprint) |
| IP | 203.0.113.44 (Lagos, NG) then 198.51.100.9 (Toronto, CA), 11 min apart |
| Timestamp | 2026-07-05 03:12:00 UTC / 03:23:00 UTC |

## Alert 3 — New Admin Account Created Outside Change Window

| Field | Value |
|---|---|
| Alert Title | New Domain Admin Account Created — Off-Hours |
| Source | Active Directory audit log |
| Severity | High |
| User (creator) | svc-helpdesk |
| Device | DC-01 |
| IP | 10.0.0.5 |
| Timestamp | 2026-07-04 02:58:11 UTC |

## Alert 4 — Unusual Data Access Volume

| Field | Value |
|---|---|
| Alert Title | Abnormal File Download Volume from Finance Share |
| Source | File server audit / DLP |
| Severity | Medium |
| User | r.patel |
| Device | WKS-FIN-002 |
| IP | 10.12.4.51 |
| Timestamp | 2026-07-03 17:40:00 UTC |

---
**Selected for full build-out: Alert 1 (Suspicious PowerShell Encoded Command)** — common, realistic, and maps cleanly to a well-known MITRE technique, which makes it a good first project.
