from collections import Counter
from datetime import timedelta
from app.models import SecurityEvent, Alert, now_utc


def detect_brute_force(events, threshold=5):
    failures = [e for e in events if (e.event_type or "").lower() in {"login_failed", "authentication_failure"}]
    by_ip = Counter(e.src_ip for e in failures if e.src_ip)
    alerts = []
    for ip, count in by_ip.items():
        if count >= threshold:
            alerts.append({"title": "Repeated failed logins", "description": f"{count} failed authentication events from {ip} in the evaluated event set.", "severity": "High", "source": "local-detection", "src_ip": ip, "rule_id": "AUTH-BRUTE-001"})
    return alerts


def evaluate_recent(threshold=5):
    since = now_utc() - timedelta(minutes=15)
    events = SecurityEvent.query.filter(SecurityEvent.timestamp >= since).all()
    created = []
    for data in detect_brute_force(events, threshold):
        duplicate = Alert.query.filter_by(rule_id=data["rule_id"], src_ip=data["src_ip"], status="New").first()
        if duplicate:
            continue
        alert = Alert(**data)
        created.append(alert)
        from app import db
        db.session.add(alert)
    from app import db
    db.session.commit()
    return created
