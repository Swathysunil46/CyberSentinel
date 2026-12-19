import json
from pathlib import Path
from app import db
from app.models import SecurityEvent
from app.collectors.parsers import parse_suricata_eve


def ingest_eve_file(path):
    """Ingest newline-delimited Suricata EVE JSON; duplicate lines are ignored."""
    saved = 0
    with Path(path).open("r", encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            event = parse_suricata_eve(line)
            if not SecurityEvent.query.filter_by(event_key=event["event_key"]).first():
                db.session.add(SecurityEvent(**event))
                saved += 1
    db.session.commit()
    return saved
