import os
import requests


class WazuhClient:
    """Small Wazuh API adapter. No credentials means a clear configuration error."""
    def __init__(self, base_url=None, username=None, password=None, timeout=8):
        self.base_url = (base_url or os.getenv("WAZUH_URL", "")).rstrip("/")
        self.username = username or os.getenv("WAZUH_USERNAME", "")
        self.password = password or os.getenv("WAZUH_PASSWORD", "")
        self.timeout = timeout
        self.token = None

    def authenticate(self):
        if not all((self.base_url, self.username, self.password)):
            raise RuntimeError("Wazuh URL and credentials are not configured.")
        response = requests.get(f"{self.base_url}/security/user/authenticate", auth=(self.username, self.password), timeout=self.timeout, verify=True)
        response.raise_for_status()
        self.token = response.json()["data"]["token"]
        return True

    def _get(self, endpoint, params=None):
        if not self.token:
            self.authenticate()
        response = requests.get(f"{self.base_url}{endpoint}", headers={"Authorization": f"Bearer {self.token}"}, params=params, timeout=self.timeout, verify=True)
        response.raise_for_status()
        return response.json()

    def alerts(self, limit=100):
        return self._get("/alerts", {"limit": limit})

    def agents(self):
        return self._get("/agents", {"limit": 500})
