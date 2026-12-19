# CyberSentinel

CyberSentinel is a local Flask mini-SOC for practicing event review, rule-based detection, alert triage, incident investigation and auditable response simulations. Demo records are explicitly labeled; integrations are reported as unconfigured unless configuration exists.

## Quick start (Windows PowerShell)

```powershell
# First open PowerShell in the CyberSentinel project folder.
py -3.10 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python run.py
```

Open http://127.0.0.1:5000. First run demo login: `admin` / `ChangeMe123!`. Change that password before any use beyond a local disposable demo. Self-registration always creates Security Viewer accounts. Set a random `SECRET_KEY` in `.env`; never commit `.env`.

## What works

- Flask-Login sessions, Werkzeug password hashes, CSRF protection, role-gated mutations, audit events.
- SQLite models for users, normalized events, alerts, detection rules, incidents, notes and audit records.
- Clearly marked sample data; local brute-force rule with 15-minute window and open-alert deduplication.
- Suricata EVE JSON parser and file ingestion function with event-key duplicate prevention.
- Wazuh API adapter using TLS verification, timeout and environment-based credentials.
- AbuseIPDB lookup with IP validation, timeout, rate-limit and unconfigured/error responses.
- Alert status workflows, alert-to-incident conversion, case notes/status, audited demo response simulation.
- Responsive SOC dashboard, severity chart, event/alert/incident tables and integration status.

External Wazuh, Suricata file ingestion and AbuseIPDB credentials have not been verified against live services in this environment. No endpoint response is executed.

## Run tests

```powershell
pytest -q
```

## Configuration

Copy `.env.example` to `.env`, set a strong `SECRET_KEY`, and populate only the integration settings you actually operate. SQLite is the default. For PostgreSQL, install a PostgreSQL DBAPI driver and set `DATABASE_URL` to a SQLAlchemy PostgreSQL URL.

### Wazuh

Set `WAZUH_URL`, `WAZUH_USERNAME`, `WAZUH_PASSWORD` in `.env`. `WazuhClient` exposes authentication, alert retrieval and agent retrieval. Configure Wazuh API TLS certificates properly; certificate verification is enabled. No default credentials are provided.

### Suricata

Set `SURICATA_EVE_PATH` to a readable local `eve.json`. Use `app.collectors.suricata.ingest_eve_file(path)` from an authorized collection workflow. This implementation reads the file on demand; it does not sniff packets or install agents.

### AbuseIPDB

Set `ABUSEIPDB_API_KEY`. The key stays server-side. Lookups are manual and disclose the submitted IP to AbuseIPDB. If the key/service is unavailable, the UI displays the error.

## Safe demo reset

Stop the server, back up or remove `instance/cybersentinel.db`, then run `python run.py`; startup recreates the schema and seeds demo records. This resets all local accounts and investigation data.

## Limitations

This is a portfolio/demo foundation, not a production SIEM. There is no background scheduler, Windows Event Log reader, Linux journal tailer, Wazuh event ingestion mapping, rule authoring UI, persistent integration settings UI, rate limiter, migrations, multi-factor authentication or full reporting/export. Endpoint counts are based on distinct hostnames seen in events; online status is intentionally unknown. Default admin credentials must be changed. Chart.js and Bootstrap are loaded from CDNs. Use TLS, a production WSGI server, strong secret management and reviewed operational controls before deployment.
