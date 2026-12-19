from datetime import timedelta
from app import db
from app.models import User, SecurityEvent, Alert, DetectionRule, now_utc


def seed_demo():
    if not User.query.filter_by(username="admin").first():
        user = User(username="admin", role="Admin")
        user.set_password("ChangeMe123!")
        db.session.add(user)
    rules = [
        ("AUTH-BRUTE-001", "Repeated failed logins", "Repeated failures from one source IP in 15 minutes.", "High", 5),
        ("NET-SURI-001", "Suricata network alert", "A Suricata EVE alert was received.", "Medium", 1),
        ("HOST-PRIV-001", "Privilege change", "A supported host event indicates a privilege change.", "High", 1),
    ]
    for rid, name, desc, sev, threshold in rules:
        if not db.session.get(DetectionRule, rid):
            db.session.add(DetectionRule(id=rid, name=name, description=desc, severity=sev, threshold=threshold))
    if SecurityEvent.query.filter_by(is_demo=True).count() == 0:
        samples = [
            ("login_failed", "203.0.113.44", "Failed login for analyst", "High"),
            ("login_failed", "203.0.113.44", "Failed login for analyst", "High"),
            ("login_failed", "203.0.113.44", "Failed login for analyst", "High"),
            ("login_failed", "203.0.113.44", "Failed login for analyst", "High"),
            ("login_failed", "203.0.113.44", "Failed login for analyst", "High"),
            ("login_success", "203.0.113.44", "Successful login after repeated failures", "Medium"),
            ("suricata_alert", "198.51.100.23", "DEMO DATA: ET SCAN Potential TCP Scan", "High"),
            ("privilege_change", "192.0.2.15", "DEMO DATA: local account added to privileged group", "High"),
            ("malware_indicator", "192.0.2.28", "DEMO DATA: test indicator matched in endpoint event", "Critical"),
        ]
        for i, (kind, ip, desc, severity) in enumerate(samples):
            db.session.add(SecurityEvent(event_key=f"demo-{i}", timestamp=now_utc() - timedelta(minutes=i * 3), source="DEMO DATA", hostname="lab-endpoint-01", src_ip=ip, event_type=kind, severity=severity, description=desc, is_demo=True))
        for title, desc, sev, ip, rule, status in [
            ("Repeated failed logins", "DEMO DATA: threshold exceeded from one source IP", "High", "203.0.113.44", "AUTH-BRUTE-001", "New"),
            ("Suricata port scan signature", "DEMO DATA: simulated Suricata EVE alert", "High", "198.51.100.23", "NET-SURI-001", "Investigating"),
            ("Test malware indicator", "DEMO DATA: safe test indicator event", "Critical", "192.0.2.28", "IOC-TEST-001", "New"),
        ]:
            db.session.add(Alert(title=title, description=desc, severity=sev, source="DEMO DATA", src_ip=ip, rule_id=rule, status=status, is_demo=True))
    db.session.commit()
