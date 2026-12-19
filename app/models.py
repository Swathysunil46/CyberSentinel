from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from app import db, login_manager


def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(30), nullable=False, default="Security Viewer")
    created_at = db.Column(db.DateTime, default=now_utc, nullable=False)

    def set_password(self, value): self.password_hash = generate_password_hash(value)
    def check_password(self, value): return check_password_hash(self.password_hash, value)


class SecurityEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    event_key = db.Column(db.String(128), unique=True, nullable=False, index=True)
    timestamp = db.Column(db.DateTime, default=now_utc, index=True)
    source = db.Column(db.String(80), nullable=False, default="local")
    hostname = db.Column(db.String(120))
    src_ip = db.Column(db.String(45), index=True)
    dest_ip = db.Column(db.String(45))
    username = db.Column(db.String(120))
    event_type = db.Column(db.String(80), index=True)
    severity = db.Column(db.String(20), default="Informational", index=True)
    description = db.Column(db.Text, nullable=False)
    raw_data = db.Column(db.Text)
    is_demo = db.Column(db.Boolean, default=False, nullable=False)


class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(180), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False, index=True)
    source = db.Column(db.String(80), nullable=False)
    src_ip = db.Column(db.String(45), index=True)
    dest_ip = db.Column(db.String(45))
    rule_id = db.Column(db.String(80))
    status = db.Column(db.String(30), default="New", index=True)
    assigned_to = db.Column(db.String(80))
    created_at = db.Column(db.DateTime, default=now_utc, index=True)
    is_demo = db.Column(db.Boolean, default=False, nullable=False)


class Incident(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(180), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(30), default="Open", index=True)
    assigned_to = db.Column(db.String(80))
    resolution = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=now_utc)
    alerts = db.relationship("IncidentAlert", back_populates="incident", cascade="all, delete-orphan")
    notes = db.relationship("IncidentNote", back_populates="incident", cascade="all, delete-orphan")


class IncidentAlert(db.Model):
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"), primary_key=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alert.id"), primary_key=True)
    incident = db.relationship("Incident", back_populates="alerts")
    alert = db.relationship("Alert")


class IncidentNote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"), nullable=False)
    author = db.Column(db.String(80), nullable=False)
    note = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=now_utc)
    incident = db.relationship("Incident", back_populates="notes")


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(120), nullable=False)
    detail = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=now_utc, index=True)


class DetectionRule(db.Model):
    id = db.Column(db.String(80), primary_key=True)
    name = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    enabled = db.Column(db.Boolean, default=True)
    threshold = db.Column(db.Integer, default=5)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))
