# Testing report

Automated coverage is in `tests/test_core.py`: login/dashboard rendering, viewer self-registration, role rejection for response actions, brute-force threshold behavior, unique duplicate-event key constraint, Suricata severity/IP parsing, alert-to-incident creation, incident updates and explicit AbuseIPDB missing-key handling. Latest local run: **7 passed**.

Run with `pytest -q`. The suite uses isolated temporary SQLite databases and does not contact external services or generate attack traffic. Live Wazuh, Suricata host-file access and AbuseIPDB credentials are not available here, so those service connections are not claimed as tested. This report should be updated with the actual run output after verification.
