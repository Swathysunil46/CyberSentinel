# Installation guide

1. Install Python 3.10+ and open PowerShell.
2. Enter the project folder and create/activate a virtual environment:

   ```powershell
   py -3.10 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env`; create a strong random secret and leave unconfigured service settings blank.
4. Start the app with `python run.py`; tables and clearly marked demo records are created on first launch.
5. Visit `http://127.0.0.1:5000`; sign in using the first-run demo account shown on the login page.
6. Run `pytest -q` for automated checks.

The database is under `instance/cybersentinel.db`. The app binds Flask's development server defaults; do not expose it publicly. For PostgreSQL set `DATABASE_URL` and install a compatible SQLAlchemy driver.

## Integration setup

See [README.md](README.md) for Wazuh, Suricata EVE and AbuseIPDB configuration. Keep credentials in `.env` or a deployment secret store. Do not commit secrets. Integration indicators reflect configuration only, not successful external health checks.
