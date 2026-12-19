# Project architecture

## Flow

```text
Suricata EVE file ─┐
Wazuh API adapter ──┼─> collectors/integrations ─> normalized SecurityEvent rows
Demo seed records ─┘                                  │
                                                      v
                                         detection engine
                                                      │
                                                      v
                                    Alert triage ─> Incident casework
                                                      │
                                   audited demo response simulation
```

## Modules

- `app/models.py`: SQLAlchemy persistence and relationships.
- `app/routes/`: authentication, dashboard, events, alerts, incidents, intel, response, rules, settings and users.
- `app/collectors/`: Suricata parser and duplicate-aware EVE reader.
- `app/detection/`: local threshold rule evaluation and deduplicated alert generation.
- `app/integrations/`: Wazuh API client, AbuseIPDB lookup and honest status reporting.
- `app/services/demo.py`: safe, clearly labeled sample data initialization.
- `app/templates/`, `app/static/`: responsive dark SOC interface.

## Data model

`User` owns credentials and role. `SecurityEvent` stores normalized source events and unique event keys. `Alert` stores detections and triage metadata. `DetectionRule` catalogs local rules. `Incident` connects through `IncidentAlert` to one or more alerts; `IncidentNote` records investigation updates. `AuditLog` records authentication, case and response changes. SQLite is used by default through SQLAlchemy URLs, allowing a future PostgreSQL URL.

## Authorization

Admin manages users. Admin and SOC Analyst can mutate alerts, incidents, run detection and record a simulation. All signed-in roles can read operational pages. Self-registration is restricted to Security Viewer. Mutating browser forms use Flask-WTF CSRF tokens.

## Roadmap

1. Add migrations and configurable password reset/bootstrap admin workflow.
2. Add authenticated Wazuh alert/agent ingestion with tested field mapping.
3. Add Windows/Linux collectors and background scheduling with checkpoints.
4. Persist integration settings via a secrets manager and add connection probes.
5. Add configurable detection predicates, endpoint inventory and exports.
6. Add deployment hardening, rate limiting, operational monitoring and live integration tests.
