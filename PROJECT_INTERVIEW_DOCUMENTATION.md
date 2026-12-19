# Interview notes

## Project summary

CyberSentinel demonstrates a small SOC workflow: normalize telemetry, apply a threshold detection, triage alerts, open incidents, preserve analyst notes and record response actions.

## Design choices

- Flask application factory keeps setup testable and configuration-specific.
- SQLAlchemy models keep SQLite convenient while allowing a PostgreSQL connection URL.
- Adapter boundaries isolate vendor APIs and log formats from detection and UI code.
- Demo data is separately flagged and labeled so portfolio screenshots cannot be mistaken for live collection.
- Mutating actions are role-gated, CSRF-protected and audited.
- Response is simulation-only to prevent accidental endpoint changes.

## Discuss limitations honestly

The Wazuh adapter is implemented but live authentication and field mapping need environment-specific integration tests. Suricata JSON ingestion is on-demand, not a managed tailer. AbuseIPDB requires a user-provided key and sends the queried IP externally. The first-run admin password is demo-only. Production use needs secret rotation, migrations, rate limiting, TLS deployment and operational review.

## Demo walkthrough

1. Sign in and explain the DEMO DATA banner.
2. Show the alert severity view, then filter and triage an alert.
3. Promote an alert to an incident and add an investigation note.
4. Run the local rule evaluator and explain the five-failure threshold.
5. Show unavailable integration states honestly.
6. Record a response simulation and inspect its audit entry in the database.
