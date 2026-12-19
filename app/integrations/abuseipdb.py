import ipaddress
import os
import requests


def lookup_ip(ip):
    ipaddress.ip_address(ip)
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key:
        return {"ok": False, "error": "AbuseIPDB API key is not configured."}
    try:
        response = requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90}, headers={"Key": key, "Accept": "application/json"}, timeout=8)
        if response.status_code == 429:
            return {"ok": False, "error": "AbuseIPDB rate limit reached."}
        response.raise_for_status()
        return {"ok": True, "data": response.json().get("data", {})}
    except requests.RequestException as exc:
        return {"ok": False, "error": f"Reputation lookup failed: {exc.__class__.__name__}."}
