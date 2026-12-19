import json
from app import db
from app.models import Alert, Incident, SecurityEvent, User
from app.collectors.parsers import parse_suricata_eve
from app.detection.engine import detect_brute_force


def test_login_and_dashboard(login):
    response = login.get("/")
    assert response.status_code == 200
    assert b"SECURITY OPERATIONS CENTER" in response.data


def test_registration_is_viewer(client, app):
    response = client.post("/register", data={"username": "newviewer", "password": "a-long-password"}, follow_redirects=True)
    assert response.status_code == 200
    with app.app_context():
        assert User.query.filter_by(username="newviewer").one().role == "Security Viewer"


def test_security_viewer_cannot_run_response(client, app):
    with app.app_context():
        from app.models import User
        user = User(username="viewer", role="Security Viewer")
        user.set_password("a-long-password")
        db.session.add(user); db.session.commit()
    client.post("/login", data={"username": "viewer", "password": "a-long-password"})
    assert client.get("/response").status_code == 403


def test_bruteforce_threshold_and_duplicate_events(app):
    with app.app_context():
        events = [SecurityEvent(event_key=f"f{i}", src_ip="198.51.100.9", event_type="login_failed", description="failure", source="test") for i in range(4)]
        assert detect_brute_force(events, threshold=5) == []
        events.append(SecurityEvent(event_key="f5", src_ip="198.51.100.9", event_type="login_failed", description="failure", source="test"))
        assert len(detect_brute_force(events, threshold=5)) == 1
        db.session.add(events[-1]); db.session.commit()
        duplicate = SecurityEvent(event_key="f5", src_ip="198.51.100.9", event_type="login_failed", description="failure", source="test")
        db.session.add(duplicate)
        try:
            db.session.commit()
            assert False, "unique event key should reject duplicates"
        except Exception:
            db.session.rollback()


def test_suricata_parser():
    raw = json.dumps({"timestamp": "2025-01-01T00:00:00Z", "event_type": "alert", "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "alert": {"severity": 1, "signature": "Test signature"}})
    parsed = parse_suricata_eve(raw)
    assert parsed["severity"] == "Critical"
    assert parsed["src_ip"] == "192.0.2.1"


def test_alert_to_incident_and_status(login, app):
    with app.app_context():
        alert = Alert(title="Test alert", description="test", severity="High", source="test")
        db.session.add(alert); db.session.commit(); alert_id = alert.id
    response = login.post(f"/alerts/{alert_id}/incident", follow_redirects=True)
    assert response.status_code == 200
    with app.app_context():
        incident = Incident.query.one(); incident_id = incident.id
    response = login.post(f"/incidents/{incident_id}/update", data={"status": "Investigating", "note": "Reviewed evidence"})
    assert response.status_code == 302
    with app.app_context(): assert Incident.query.one().status == "Investigating"


def test_intel_without_key_is_explicit(login):
    response = login.post("/intel", data={"ip": "203.0.113.1"})
    assert response.status_code == 200
    assert b"API key is not configured" in response.data
