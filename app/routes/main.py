import ipaddress
from functools import wraps
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, abort
from flask_login import login_required, current_user
from sqlalchemy import func
from app import db
from app.models import SecurityEvent, Alert, Incident, IncidentAlert, IncidentNote, AuditLog
from app.detection.engine import evaluate_recent
from app.integrations.status import integration_status
from app.integrations.abuseipdb import lookup_ip

bp = Blueprint("main", __name__)


def roles(*allowed):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role not in allowed:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator


@bp.app_errorhandler(403)
def forbidden(_): return render_template("error.html", code=403, message="Your role cannot perform this action."), 403


@bp.route("/")
@login_required
def dashboard():
    severity = db.session.query(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all()
    return render_template("dashboard.html", events=SecurityEvent.query.order_by(SecurityEvent.timestamp.desc()).limit(8).all(), alerts=Alert.query.order_by(Alert.created_at.desc()).limit(6).all(), statuses=integration_status(), counts={"events": SecurityEvent.query.count(), "alerts": Alert.query.count(), "critical": Alert.query.filter_by(severity="Critical").count(), "incidents": Incident.query.filter(Incident.status.notin_(["Resolved", "Closed"])).count(), "endpoints": db.session.query(SecurityEvent.hostname).filter(SecurityEvent.hostname.isnot(None)).distinct().count(), "online": "—"}, severity=severity)


@bp.route("/events")
@login_required
def events(): return render_template("events.html", events=SecurityEvent.query.order_by(SecurityEvent.timestamp.desc()).limit(300).all())


@bp.route("/alerts")
@login_required
def alerts():
    query = Alert.query
    severity = request.args.get("severity")
    status = request.args.get("status")
    search = request.args.get("q", "").strip()
    if severity: query = query.filter_by(severity=severity)
    if status: query = query.filter_by(status=status)
    if search: query = query.filter(Alert.title.ilike(f"%{search}%") | Alert.src_ip.ilike(f"%{search}%"))
    return render_template("alerts.html", alerts=query.order_by(Alert.created_at.desc()).all())


@bp.post("/alerts/<int:alert_id>/status")
@roles("Admin", "SOC Analyst")
def alert_status(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    status = request.form.get("status")
    if status not in {"New", "Investigating", "Escalated", "Resolved", "False Positive"}: abort(400)
    alert.status = status
    db.session.add(AuditLog(actor=current_user.username, action="alert_status", detail=f"Alert {alert.id}: {status}"))
    db.session.commit()
    return redirect(url_for("main.alerts"))


@bp.post("/alerts/<int:alert_id>/incident")
@roles("Admin", "SOC Analyst")
def create_incident(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    incident = Incident(title=alert.title, description=alert.description, severity=alert.severity, assigned_to=current_user.username)
    db.session.add(incident)
    db.session.flush()
    db.session.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id))
    db.session.add(AuditLog(actor=current_user.username, action="incident_created", detail=f"Incident {incident.id} from alert {alert.id}"))
    db.session.commit()
    flash("Incident created.", "success")
    return redirect(url_for("main.incident_detail", incident_id=incident.id))


@bp.route("/incidents")
@login_required
def incidents(): return render_template("incidents.html", incidents=Incident.query.order_by(Incident.created_at.desc()).all())


@bp.route("/incidents/<int:incident_id>")
@login_required
def incident_detail(incident_id): return render_template("incident_detail.html", incident=db.get_or_404(Incident, incident_id))


@bp.post("/incidents/<int:incident_id>/update")
@roles("Admin", "SOC Analyst")
def update_incident(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    status = request.form.get("status")
    if status not in {"Open", "Investigating", "Contained", "Resolved", "Closed"}: abort(400)
    incident.status = status
    incident.assigned_to = request.form.get("assigned_to", "").strip() or current_user.username
    note = request.form.get("note", "").strip()
    resolution = request.form.get("resolution", "").strip()
    if note: db.session.add(IncidentNote(incident_id=incident.id, author=current_user.username, note=note))
    if resolution: incident.resolution = resolution
    db.session.add(AuditLog(actor=current_user.username, action="incident_updated", detail=f"Incident {incident.id}: {status}"))
    db.session.commit()
    return redirect(url_for("main.incident_detail", incident_id=incident.id))


@bp.route("/intel", methods=["GET", "POST"])
@login_required
def intel():
    result = None
    if request.method == "POST":
        try: result = lookup_ip(request.form.get("ip", "").strip())
        except ValueError: result = {"ok": False, "error": "Enter a valid IPv4 or IPv6 address."}
    return render_template("intel.html", result=result)


@bp.route("/response")
@roles("Admin", "SOC Analyst")
def response(): return render_template("response.html")


@bp.post("/response/simulate")
@roles("Admin", "SOC Analyst")
def simulate_response():
    ip = request.form.get("ip", "").strip()
    try: ipaddress.ip_address(ip)
    except ValueError: abort(400)
    db.session.add(AuditLog(actor=current_user.username, action="simulated_isolation", detail=f"DEMO ONLY: simulated isolation of {ip}; no host action performed"))
    db.session.commit()
    flash(f"DEMO ONLY: isolation simulation recorded for {ip}. No endpoint was changed.", "success")
    return redirect(url_for("main.response"))


@bp.route("/rules")
@login_required
def rules():
    from app.models import DetectionRule
    return render_template("rules.html", rules=DetectionRule.query.order_by(DetectionRule.id).all())


@bp.post("/rules/evaluate")
@roles("Admin", "SOC Analyst")
def evaluate():
    count = len(evaluate_recent())
    flash(f"Detection run complete: {count} new alert(s) created.", "success")
    return redirect(url_for("main.rules"))


@bp.route("/settings")
@login_required
def settings(): return render_template("settings.html", statuses=integration_status())


@bp.route("/users")
@roles("Admin")
def users():
    from app.models import User
    return render_template("users.html", users=User.query.order_by(User.username).all())


@bp.post("/users/<int:user_id>/role")
@roles("Admin")
def user_role(user_id):
    from app.models import User
    user = db.get_or_404(User, user_id)
    role = request.form.get("role")
    if role not in {"Admin", "SOC Analyst", "Security Viewer"}: abort(400)
    user.role = role
    db.session.add(AuditLog(actor=current_user.username, action="role_changed", detail=f"{user.username}: {role}"))
    db.session.commit()
    return redirect(url_for("main.users"))


@bp.route("/api/summary")
@login_required
def api_summary():
    return jsonify({"events": SecurityEvent.query.count(), "alerts": Alert.query.count(), "active_incidents": Incident.query.filter(Incident.status.notin_(["Resolved", "Closed"])).count(), "severity": dict(db.session.query(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all()), "integrations": integration_status()})
