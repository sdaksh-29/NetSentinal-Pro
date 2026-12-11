"""Threat management: history, filtering, evidence, status workflow and investigation notes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..models import InvestigationNote, ThreatAlert
from ..netutils import utc_now
from ..responses import ApiError, ok, paginated
from ..runtime import Runtime
from ..schemas import NoteCreateRequest, ThreatPatchRequest
from ..serializers import alert_to_dict, note_to_dict
from ..services.queries import alert_detail, build_threat_filters, list_threats
from .deps import Pagination, get_runtime

router = APIRouter(tags=["threats"])

TRANSITIONS = {
    ("OPEN", "ACKNOWLEDGED"),
    ("OPEN", "RESOLVED"),
    ("ACKNOWLEDGED", "RESOLVED"),
    ("ACKNOWLEDGED", "OPEN"),
    ("RESOLVED", "OPEN"),
}
ACTION_FOR_STATUS = {"ACKNOWLEDGED": "ACKNOWLEDGED", "RESOLVED": "RESOLVED", "OPEN": "REOPENED"}


@router.get("/api/threats", summary="Threat history with search, filters, sorting and pagination")
def threats(
    mode: str | None = Query(None, description="LIVE | SIMULATION | ALL"),
    severity: str | None = Query(None, description="Comma separated, e.g. HIGH,CRITICAL"),
    threat_type: str | None = Query(None),
    status: str | None = Query(None),
    search: str | None = Query(None, max_length=64, description="Source or destination IP (substring)"),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    session_id: int | None = Query(None, ge=1),
    sort: str | None = Query(None),
    pagination: Pagination = Depends(),
    runtime: Runtime = Depends(get_runtime),
):
    filters = build_threat_filters(mode, severity, threat_type, status, search, date_from, date_to, session_id, sort)
    with runtime.db.session() as db:
        items, total = list_threats(db, filters, pagination.page, pagination.page_size)
    return paginated(items, total, pagination.page, pagination.page_size)


@router.get("/api/threats/{alert_id}", summary="Full alert evidence with investigation notes")
def threat(alert_id: int, runtime: Runtime = Depends(get_runtime)):
    with runtime.db.session() as db:
        return ok(alert_detail(db, alert_id))


@router.patch("/api/threats/{alert_id}", summary="Acknowledge / resolve / reopen an alert and/or add a note")
def patch_threat(alert_id: int, body: ThreatPatchRequest, runtime: Runtime = Depends(get_runtime)):
    author = (body.author or runtime.settings_service.get("ui").get("operator_name") or "Operator")[:40]
    with runtime.db.session() as db:
        alert = db.get(ThreatAlert, alert_id)
        if alert is None:
            raise ApiError(404, "NOT_FOUND", f"Alert {alert_id} was not found")
        status_changed = False
        if body.status and body.status != alert.status:
            if (alert.status, body.status) not in TRANSITIONS:
                raise ApiError(409, "INVALID_TRANSITION", f"Cannot change an alert from {alert.status} to {body.status}")
            now = utc_now()
            alert.status = body.status
            if body.status == "ACKNOWLEDGED":
                alert.acknowledged_at = now
            elif body.status == "RESOLVED":
                alert.resolved_at = now
            else:
                alert.resolved_at = None
            text = body.note.strip() if body.note and body.note.strip() else f"Status changed to {body.status}"
            db.add(InvestigationNote(alert_id=alert_id, author=author, text=text, action=ACTION_FOR_STATUS[body.status]))
            status_changed = True
        if body.note and body.note.strip() and not status_changed:
            db.add(InvestigationNote(alert_id=alert_id, author=author, text=body.note.strip(), action="NOTE"))
        db.flush()
        detail = alert_detail(db, alert_id)
        mode = alert.mode
    runtime.on_alert_status_changed(mode, alert_id, detail["status"])
    runtime.ws.broadcast("alert_update", {k: v for k, v in detail.items() if k != "notes"})
    return ok(detail)


@router.post("/api/threats/{alert_id}/notes", status_code=201, summary="Add an investigation note")
def add_note(alert_id: int, body: NoteCreateRequest, runtime: Runtime = Depends(get_runtime)):
    text = body.text.strip()
    if not text:
        raise ApiError(422, "VALIDATION_ERROR", "Note text cannot be empty", [{"field": "text", "message": "required"}])
    author = (body.author or runtime.settings_service.get("ui").get("operator_name") or "Operator")[:40]
    with runtime.db.session() as db:
        alert = db.get(ThreatAlert, alert_id)
        if alert is None:
            raise ApiError(404, "NOT_FOUND", f"Alert {alert_id} was not found")
        note = InvestigationNote(alert_id=alert_id, author=author, text=text, action="NOTE")
        db.add(note)
        db.flush()
        payload = note_to_dict(note)
        count = len(alert_detail(db, alert_id)["notes"])
        summary = alert_to_dict(alert, notes_count=count)
    runtime.ws.broadcast("alert_update", summary)
    return ok(payload)
