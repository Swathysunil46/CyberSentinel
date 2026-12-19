import hashlib
import json
from datetime import datetime


def parse_suricata_eve(line):
    data = json.loads(line)
    alert = data.get("alert", {})
    timestamp = datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00")) if data.get("timestamp") else None
    return {"event_key": hashlib.sha256(line.encode()).hexdigest(), "timestamp": timestamp, "source": "suricata", "src_ip": data.get("src_ip"), "dest_ip": data.get("dest_ip"), "event_type": data.get("event_type", "network_event"), "severity": {1: "Critical", 2: "High", 3: "Medium"}.get(alert.get("severity"), "Informational"), "description": alert.get("signature", data.get("event_type", "Suricata event")), "raw_data": line}
