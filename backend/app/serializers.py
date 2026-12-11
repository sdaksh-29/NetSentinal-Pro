"""
NetSentinel Pro — ORM → JSON serialisers (API contract shapes).
"""

from __future__ import annotations

from .models import Device, InvestigationNote, MonitoringSession, NetworkEventRecord, Report, ThreatAlert
from .netutils import dt_to_ts, iso
from .rules import MODULES, RULES_BY_ID, THREAT_TYPES


def note_to_dict(note: InvestigationNote) -> dict:
    return {
        "id": note.id,
        "alert_id": note.alert_id,
        "author": note.author,
        "text": note.text,
        "action": note.action,
        "created_at": iso(note.created_at),
    }


def alert_to_dict(alert: ThreatAlert, notes: list[InvestigationNote] | None = None, notes_count: int = 0) -> dict:
    rule = RULES_BY_ID.get(alert.rule_id)
    data = {
        "id": alert.id,
        "mode": alert.mode,
        "session_id": alert.session_id,
        "threat_type": alert.threat_type,
        "threat_type_label": THREAT_TYPES.get(alert.threat_type, alert.threat_type),
        "rule_id": alert.rule_id,
        "rule_name": rule.name if rule else alert.rule_id,
        "module": rule.module if rule else None,
        "module_name": MODULES.get(rule.module) if rule else None,
        "title": alert.title,
        "description": alert.description,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "observed_value": alert.observed_value,
        "score_breakdown": alert.score_breakdown or [],
        "evidence": alert.evidence or {},
        "evidence_summary": alert.evidence_summary or [],
        "recommended_actions": alert.recommended_actions or [],
        "status": alert.status,
        "occurrences": alert.occurrences,
        "first_seen": iso(alert.first_seen),
        "last_seen": iso(alert.last_seen),
        "detected_at": iso(alert.detected_at),
        "acknowledged_at": iso(alert.acknowledged_at),
        "resolved_at": iso(alert.resolved_at),
        "updated_at": iso(alert.updated_at),
        "notes_count": notes_count,
    }
    if notes is not None:
        data["notes"] = [note_to_dict(n) for n in notes]
        data["notes_count"] = len(notes)
    return data


def device_to_dict(device: Device, alert_count: int = 0, open_alert_count: int = 0, status: str | None = None) -> dict:
    return {
        "id": device.id,
        "mode": device.mode,
        "ip": device.ip,
        "hostname": device.hostname,
        "device_type": device.device_type,
        "type_basis": device.type_basis,
        "is_internal": device.is_internal,
        "first_seen": iso(device.first_seen),
        "last_seen": iso(device.last_seen),
        "packets_sent": device.packets_sent,
        "packets_received": device.packets_received,
        "bytes_sent": device.bytes_sent,
        "bytes_received": device.bytes_received,
        "total_events": device.total_events,
        "status": status or device.status,
        "alert_count": alert_count,
        "open_alert_count": open_alert_count,
    }


def event_to_dict(event: NetworkEventRecord) -> dict:
    return {
        "id": event.id,
        "mode": event.mode,
        "session_id": event.session_id,
        "timestamp": iso(event.timestamp),
        "kind": event.kind,
        "protocol": event.protocol,
        "src_ip": event.src_ip,
        "src_port": event.src_port,
        "dst_ip": event.dst_ip,
        "dst_port": event.dst_port,
        "size": event.size,
        "tcp_flags": event.tcp_flags,
        "dns_query": event.dns_query,
        "info": event.info,
    }


def session_to_dict(session: MonitoringSession) -> dict:
    duration = None
    if session.started_at:
        end = session.ended_at
        if end is not None:
            duration = round(dt_to_ts(end) - dt_to_ts(session.started_at), 1)
    return {
        "id": session.id,
        "mode": session.mode,
        "status": session.status,
        "interface": session.interface,
        "filter_preset": session.filter_preset,
        "promiscuous": session.promiscuous,
        "scenario": session.scenario,
        "operator": session.operator,
        "started_at": iso(session.started_at),
        "ended_at": iso(session.ended_at),
        "duration_seconds": duration,
        "packets_total": session.packets_total,
        "bytes_total": session.bytes_total,
        "events_stored": session.events_stored,
        "alerts_count": session.alerts_count,
        "error_message": session.error_message,
    }


def report_to_dict(report: Report) -> dict:
    return {
        "id": report.id,
        "report_type": report.report_type,
        "title": report.title,
        "mode": report.mode,
        "period_start": iso(report.period_start),
        "period_end": iso(report.period_end),
        "session_id": report.session_id,
        "created_at": iso(report.created_at),
        "file_name": report.file_name,
        "file_size": report.file_size,
        "has_data": report.has_data,
        "summary": report.summary or {},
        "download_url": f"/api/reports/{report.id}/download",
    }
