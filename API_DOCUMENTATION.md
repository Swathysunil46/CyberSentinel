# API and route notes

All pages require a signed-in account except `/login` and `/register`. Browser mutations are POST-only and require CSRF.

| Route | Method | Purpose | Role |
|---|---|---|---|
| `/api/summary` | GET | Counts, severity buckets and integration configuration | Signed-in |
| `/alerts` | GET | Alert search/filter | Signed-in |
| `/alerts/<id>/status` | POST | Update triage status | Admin, SOC Analyst |
| `/alerts/<id>/incident` | POST | Create incident from alert | Admin, SOC Analyst |
| `/incidents/<id>/update` | POST | Update case and add note | Admin, SOC Analyst |
| `/intel` | GET, POST | Manual AbuseIPDB lookup | Signed-in |
| `/response/simulate` | POST | Record non-operational demo simulation | Admin, SOC Analyst |
| `/rules/evaluate` | POST | Evaluate recent local events | Admin, SOC Analyst |
| `/users/<id>/role` | POST | Change role | Admin |

Suricata parser is callable from Python with `parse_suricata_eve(line)`; file ingestion is `ingest_eve_file(path)`. Wazuh operations are exposed by `WazuhClient.alerts()` and `.agents()`.
