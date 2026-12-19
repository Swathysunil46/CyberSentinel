import os


def integration_status():
    return {
        "Wazuh": "Configured" if os.getenv("WAZUH_URL") and os.getenv("WAZUH_USERNAME") else "Not configured",
        "Suricata": "Configured" if os.getenv("SURICATA_EVE_PATH") else "Not configured",
        "AbuseIPDB": "Configured" if os.getenv("ABUSEIPDB_API_KEY") else "Not configured",
        "Local collector": "Demo mode" if os.getenv("DEMO_MODE", "true").lower() == "true" else "Ready",
    }
