"""
NetSentinel Pro — PDF security reports (ReportLab) and CSV exports.

Every figure in a report is read from the database for the selected period /
session / mode.  When nothing was recorded the report says so explicitly —
no numbers are ever invented.
"""

from __future__ import annotations

import csv
import io
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy import and_, func, or_, select

from ..models import Device, MonitoringSession, NetworkEventRecord, Report, ThreatAlert, TrafficSnapshot
from ..netutils import format_bytes, iso, utc_now
from ..responses import ApiError
from ..rules import RULES_BY_ID, THREAT_TYPES
from ..schemas import ReportGenerateRequest
from ..scoring import SEVERITIES
from ..serializers import report_to_dict

REPORT_ID_PATTERN = re.compile(r"^NSR-\d{8}-[0-9A-F]{6}$")

NAVY = colors.HexColor("#0B1222")
PANEL = colors.HexColor("#111A2E")
ACCENT = colors.HexColor("#3B82F6")
CYAN = colors.HexColor("#22D3EE")
MUTED = colors.HexColor("#64748B")
LIGHT = colors.HexColor("#EEF2F8")
SEVERITY_COLORS = {
    "LOW": colors.HexColor("#64748B"),
    "MEDIUM": colors.HexColor("#EAB308"),
    "HIGH": colors.HexColor("#F97316"),
    "CRITICAL": colors.HexColor("#EF4444"),
}
PROTOCOL_COLORS = [colors.HexColor(c) for c in ("#3B82F6", "#22D3EE", "#F59E0B", "#A855F7", "#64748B")]

_PDF_REPLACEMENTS = {"→": "->", "←": "<-", "≥": ">=", "≤": "<=", "≈": "~", "✓": "OK", "•": "-", "\u2009": " "}


def pdf_text(value) -> str:
    """Make text safe for ReportLab Paragraph markup with the built-in fonts."""
    text = "" if value is None else str(value)
    for old, new in _PDF_REPLACEMENTS.items():
        text = text.replace(old, new)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.encode("cp1252", errors="replace").decode("cp1252")


def new_report_id() -> str:
    return f"NSR-{utc_now():%Y%m%d}-{secrets.token_hex(3).upper()}"


# ── data collection ─────────────────────────────────────────────────────────
def _tz_label(offset_minutes: int) -> str:
    local = -offset_minutes  # JavaScript offsets are UTC minus local time
    sign = "+" if local >= 0 else "-"
    return f"UTC{sign}{abs(local) // 60:02d}:{abs(local) % 60:02d}"


def _period_for(req: ReportGenerateRequest, db) -> tuple[datetime | None, datetime | None, MonitoringSession | None, str, str]:
    shift = timedelta(minutes=req.tz_offset_minutes)  # local midnight expressed in UTC
    if req.report_type == "daily":
        start = datetime(req.date.year, req.date.month, req.date.day) + shift
        title = f"Daily report — {req.date.isoformat()} (local day, {_tz_label(req.tz_offset_minutes)})"
        return start, start + timedelta(days=1), None, req.mode, title
    if req.report_type == "custom":
        start = datetime(req.date_from.year, req.date_from.month, req.date_from.day) + shift
        end = datetime(req.date_to.year, req.date_to.month, req.date_to.day) + timedelta(days=1) + shift
        title = (
            f"Custom report — {req.date_from.isoformat()} to {req.date_to.isoformat()} "
            f"(local days, {_tz_label(req.tz_offset_minutes)})"
        )
        return start, end, None, req.mode, title
    session = db.get(MonitoringSession, req.session_id)
    if session is None:
        raise ApiError(404, "NOT_FOUND", f"Monitoring session {req.session_id} was not found")
    end = session.ended_at or utc_now()
    return session.started_at, end, session, session.mode, f"Session report — session #{session.id} ({session.mode})"


def collect_report_data(db, req: ReportGenerateRequest) -> dict:
    start, end, session, mode, title = _period_for(req, db)
    mode_filter = None if mode in (None, "ALL") else mode

    def scoped(model, time_column):
        conditions = []
        if session is not None:
            conditions.append(model.session_id == session.id)
        else:
            conditions += [time_column >= start, time_column < end]
            if mode_filter:
                conditions.append(model.mode == mode_filter)
        return conditions

    snap_rows = db.execute(
        select(
            TrafficSnapshot.packets, TrafficSnapshot.bytes, TrafficSnapshot.tcp, TrafficSnapshot.udp, TrafficSnapshot.icmp,
            TrafficSnapshot.dns, TrafficSnapshot.other, TrafficSnapshot.inbound_bytes, TrafficSnapshot.outbound_bytes,
            TrafficSnapshot.internal_bytes, TrafficSnapshot.mode,
        ).where(*scoped(TrafficSnapshot, TrafficSnapshot.bucket_start))
    ).all()
    snaps = pd.DataFrame(
        snap_rows,
        columns=["packets", "bytes", "tcp", "udp", "icmp", "dns", "other", "inbound", "outbound", "internal", "mode"],
    )
    traffic = {col: int(snaps[col].sum()) if not snaps.empty else 0 for col in snaps.columns if col != "mode"}
    if session is not None:
        traffic["packets"] = max(traffic["packets"], int(session.packets_total or 0))
        traffic["bytes"] = max(traffic["bytes"], int(session.bytes_total or 0))

    event_conditions = scoped(NetworkEventRecord, NetworkEventRecord.timestamp)
    events_total = int(db.scalar(select(func.count(NetworkEventRecord.id)).where(*event_conditions)) or 0)
    top_talkers = [
        {"ip": ip, "events": int(n)}
        for ip, n in db.execute(
            select(NetworkEventRecord.src_ip, func.count())
            .where(*event_conditions, NetworkEventRecord.src_ip.isnot(None))
            .group_by(NetworkEventRecord.src_ip)
            .order_by(func.count().desc())
            .limit(8)
        )
    ]

    alert_rows = db.scalars(
        select(ThreatAlert).where(*scoped(ThreatAlert, ThreatAlert.detected_at)).order_by(ThreatAlert.detected_at)
    ).all()
    alerts = pd.DataFrame(
        [
            {
                "id": a.id, "severity": a.severity, "threat_type": a.threat_type, "status": a.status,
                "source_ip": a.source_ip, "risk": a.risk_score, "mode": a.mode,
            }
            for a in alert_rows
        ],
        columns=["id", "severity", "threat_type", "status", "source_ip", "risk", "mode"],
    )
    severity_counts = {sev: 0 for sev in SEVERITIES}
    type_counts = {t: 0 for t in THREAT_TYPES}
    status_counts = {s: 0 for s in ("OPEN", "ACKNOWLEDGED", "RESOLVED")}
    top_ips: list[dict] = []
    if not alerts.empty:
        severity_counts.update({k: int(v) for k, v in alerts["severity"].value_counts().items()})
        type_counts.update({k: int(v) for k, v in alerts["threat_type"].value_counts().items()})
        status_counts.update({k: int(v) for k, v in alerts["status"].value_counts().items()})
        rank = {sev: i for i, sev in enumerate(SEVERITIES)}
        with_src = alerts.dropna(subset=["source_ip"]).copy()
        if not with_src.empty:
            with_src["rank"] = with_src["severity"].map(rank)
            grouped = (
                with_src.groupby("source_ip")
                .agg(alerts=("id", "size"), max_rank=("rank", "max"), max_risk=("risk", "max"))
                .sort_values(["max_rank", "alerts", "max_risk"], ascending=False)
                .head(10)
            )
            top_ips = [
                {"ip": ip, "alerts": int(r.alerts), "max_severity": SEVERITIES[int(r.max_rank)], "max_risk": int(r.max_risk)}
                for ip, r in grouped.iterrows()
            ]

    if session is not None:
        sessions = [session]
    else:
        session_query = select(MonitoringSession).where(
            MonitoringSession.started_at < end,
            or_(MonitoringSession.ended_at.is_(None), MonitoringSession.ended_at >= start),
        )
        if mode_filter:
            session_query = session_query.where(MonitoringSession.mode == mode_filter)
        sessions = db.scalars(session_query.order_by(MonitoringSession.started_at)).all()

    device_conditions = [Device.last_seen >= start, Device.first_seen < end]
    if session is not None or mode_filter:
        device_conditions.append(Device.mode == (session.mode if session is not None else mode_filter))
    devices = int(db.scalar(select(func.count(Device.id)).where(*device_conditions)) or 0)

    top_alerts = sorted(alert_rows, key=lambda a: (a.risk_score, a.detected_at), reverse=True)[:25]
    actions: dict[str, list[str]] = {}
    for alert in top_alerts:
        bucket = actions.setdefault(alert.threat_type, [])
        for action in alert.recommended_actions or []:
            if action not in bucket and len(bucket) < 5:
                bucket.append(action)

    modes_present = sorted({s.mode for s in sessions} | (set(alerts["mode"]) if not alerts.empty else set()) |
                           (set(snaps["mode"]) if not snaps.empty else set()))
    has_data = bool(traffic.get("packets") or events_total or len(alert_rows))
    return {
        "title": title,
        "mode": mode or "ALL",
        "modes_present": modes_present,
        "period_start": start,
        "period_end": end,
        "session": session,
        "sessions": sessions,
        "traffic": traffic,
        "events_total": events_total,
        "top_talkers": top_talkers,
        "alerts_total": len(alert_rows),
        "severity_counts": severity_counts,
        "type_counts": type_counts,
        "status_counts": status_counts,
        "top_ips": top_ips,
        "top_alerts": top_alerts,
        "actions": actions,
        "devices": devices,
        "has_data": has_data,
    }


# ── PDF rendering ───────────────────────────────────────────────────────────
def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=base["Title"], fontName="Helvetica-Bold", fontSize=20, textColor=NAVY, alignment=TA_LEFT, spaceAfter=4),
        "subtitle": ParagraphStyle("st", parent=base["Normal"], fontSize=10.5, textColor=MUTED, spaceAfter=10),
        "h1": ParagraphStyle("h1", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=13.5, textColor=NAVY, spaceBefore=12, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=base["Heading3"], fontName="Helvetica-Bold", fontSize=10.5, textColor=NAVY, spaceBefore=8, spaceAfter=3),
        "body": ParagraphStyle("b", parent=base["Normal"], fontSize=9.2, leading=12.5),
        "small": ParagraphStyle("s", parent=base["Normal"], fontSize=8, leading=10.5, textColor=MUTED),
        "bullet": ParagraphStyle("bl", parent=base["Normal"], fontSize=9, leading=12, leftIndent=10, bulletIndent=2),
        "notice": ParagraphStyle("n", parent=base["Normal"], fontSize=11, leading=15, textColor=colors.HexColor("#7C2D12"),
                                 backColor=colors.HexColor("#FFF7ED"), borderPadding=8, spaceBefore=8, spaceAfter=8),
        "cell": ParagraphStyle("c", parent=base["Normal"], fontSize=8.4, leading=10.5),
    }


def _table(rows, widths, header=True, zebra=True):
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]
    if header:
        style += [
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ]
    if zebra:
        for row in range(1 if header else 0, len(rows)):
            if row % 2 == 0:
                style.append(("BACKGROUND", (0, row), (-1, row), LIGHT))
    table.setStyle(TableStyle(style))
    return table


def _bar_chart(values: dict[str, int], title: str) -> Drawing:
    drawing = Drawing(170 * mm, 62 * mm)
    chart = VerticalBarChart()
    chart.x, chart.y, chart.width, chart.height = 14 * mm, 10 * mm, 150 * mm, 42 * mm
    chart.data = [list(values.values())]
    chart.categoryAxis.categoryNames = list(values.keys())
    chart.categoryAxis.labels.fontSize = 8
    chart.valueAxis.labels.fontSize = 7
    chart.valueAxis.valueMin = 0
    chart.bars[0].fillColor = ACCENT
    chart.bars[0].strokeColor = None
    for index, color in enumerate(PROTOCOL_COLORS[: len(values)]):
        chart.bars[(0, index)].fillColor = color
    drawing.add(chart)
    drawing.add(String(14 * mm, 56 * mm, title, fontName="Helvetica-Bold", fontSize=9, fillColor=NAVY))
    return drawing


def _pie(values: dict[str, int], palette: dict) -> Drawing:
    data = {k: v for k, v in values.items() if v}
    drawing = Drawing(80 * mm, 52 * mm)
    if not data:
        drawing.add(String(10 * mm, 25 * mm, "No alerts", fontName="Helvetica", fontSize=9, fillColor=MUTED))
        return drawing
    pie = Pie()
    pie.x, pie.y, pie.width, pie.height = 18 * mm, 4 * mm, 42 * mm, 42 * mm
    pie.data = list(data.values())
    pie.labels = [f"{k} ({v})" for k, v in data.items()]
    pie.simpleLabels = True
    pie.slices.fontSize = 7.5
    pie.slices.strokeColor = colors.white
    for index, key in enumerate(data):
        pie.slices[index].fillColor = palette.get(key, ACCENT)
    drawing.add(pie)
    return drawing


def _fmt_dt(value) -> str:
    if value is None:
        return "—"
    text = iso(value) or "—"
    return text.replace("T", " ").replace("Z", " UTC")[:23] + (" UTC" if "UTC" not in text else "")


def render_pdf(path: Path, report_id: str, data: dict, operator: str, version: str) -> None:
    styles = _styles()
    generated = utc_now()
    mode = data["mode"]
    if mode == "SIMULATION":
        mode_note = "SIMULATION — synthetic events generated by the NetSentinel Simulation Lab. They do not represent real network attacks."
    elif mode == "LIVE":
        mode_note = "LIVE — metadata captured passively from the selected network interface."
    else:
        present = ", ".join(data["modes_present"]) or "none"
        mode_note = f"ALL modes (data present: {present}). Live and simulated records are labelled separately below."

    def on_page(canvas, doc):
        canvas.saveState()
        width, height = A4
        canvas.setFillColor(NAVY)
        canvas.rect(0, height - 18 * mm, width, 18 * mm, stroke=0, fill=1)
        canvas.setFillColor(CYAN)
        canvas.circle(16 * mm, height - 9 * mm, 3.2 * mm, stroke=0, fill=1)
        canvas.setFillColor(NAVY)
        canvas.circle(16 * mm, height - 9 * mm, 1.6 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 12)
        canvas.drawString(22 * mm, height - 10.5 * mm, "NetSentinel Pro")
        canvas.setFont("Helvetica", 8.5)
        canvas.drawString(58 * mm, height - 10.5 * mm, "Network Intrusion Detection & Threat Intelligence — Security Report")
        canvas.drawRightString(width - 12 * mm, height - 10.5 * mm, f"Mode: {mode}")
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 7.2)
        canvas.drawString(12 * mm, 9 * mm, f"Report {report_id}  |  Generated {_fmt_dt(generated)}  |  NetSentinel Pro v{version}")
        canvas.drawRightString(width - 12 * mm, 9 * mm, f"Page {doc.page}")
        canvas.drawString(
            12 * mm, 5.5 * mm,
            "Findings are rule-based indicators that require analyst verification. NetSentinel Pro is an educational IDS.",
        )
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(path), pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm, topMargin=26 * mm, bottomMargin=18 * mm,
        title=f"NetSentinel Pro report {report_id}", author="NetSentinel Pro", subject=data["title"],
    )
    story = [
        Paragraph("Network Security Report", styles["title"]),
        Paragraph(pdf_text(data["title"]), styles["subtitle"]),
    ]
    meta = [
        ["Report ID", report_id, "Generated", _fmt_dt(generated)],
        ["Period start", _fmt_dt(data["period_start"]), "Period end", _fmt_dt(data["period_end"])],
        ["Monitoring mode", mode, "Prepared by", pdf_text(operator)],
    ]
    meta_table = Table(meta, colWidths=[30 * mm, 58 * mm, 28 * mm, 66 * mm])
    meta_table.setStyle(
        TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.6),
            ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
            ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ])
    )
    story += [
        meta_table,
        Spacer(1, 6),
        Paragraph(f"<b>Data source:</b> {pdf_text(mode_note)}", styles["small"]),
        Paragraph("All times in this report are shown in UTC.", styles["small"]),
    ]

    if not data["has_data"]:
        story += [
            Spacer(1, 10),
            Paragraph(
                "<b>No data is available for the selected period.</b> NetSentinel Pro recorded no packets, network events "
                "or alerts in this scope, so no statistics are shown. Start live monitoring or run a Simulation Lab "
                "scenario and generate the report again.",
                styles["notice"],
            ),
        ]
        doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
        return

    traffic = data["traffic"]
    sev = data["severity_counts"]
    active = data["status_counts"].get("OPEN", 0) + data["status_counts"].get("ACKNOWLEDGED", 0)
    story += [Paragraph("1. Executive summary", styles["h1"])]
    summary_rows = [
        ["Metric", "Value"],
        ["Total packets analysed", f"{traffic.get('packets', 0):,}"],
        ["Total traffic volume", format_bytes(traffic.get("bytes", 0))],
        ["Network events stored", f"{data['events_total']:,}"],
        ["Total alerts", f"{data['alerts_total']:,}"],
        ["Active alerts (open / acknowledged)", f"{active:,}"],
        ["Critical / High alerts", f"{sev.get('CRITICAL', 0)} / {sev.get('HIGH', 0)}"],
        ["Devices observed", f"{data['devices']:,}"],
        ["Monitoring sessions in scope", f"{len(data['sessions'])}"],
    ]
    story.append(_table(summary_rows, [90 * mm, 60 * mm]))

    story.append(Paragraph("2. Monitoring session details", styles["h1"]))
    session_rows = [["ID", "Mode", "Status", "Interface / scenario", "Started", "Ended", "Packets", "Alerts"]]
    for s in data["sessions"][:30]:
        source = s.interface or (s.scenario or "simulation").replace(",", ", ")
        session_rows.append([
            str(s.id), s.mode, s.status, Paragraph(pdf_text(source), styles["cell"]),
            _fmt_dt(s.started_at)[:19], _fmt_dt(s.ended_at)[:19] if s.ended_at else "running",
            f"{s.packets_total or 0:,}", str(s.alerts_count or 0),
        ])
    if len(session_rows) == 1:
        session_rows.append(["—", "—", "—", "No sessions overlap this period", "—", "—", "—", "—"])
    story.append(_table(session_rows, [10 * mm, 22 * mm, 20 * mm, 42 * mm, 29 * mm, 29 * mm, 16 * mm, 13 * mm]))

    story.append(Paragraph("3. Traffic analytics", styles["h1"]))
    protocols = {"TCP": traffic.get("tcp", 0), "UDP": traffic.get("udp", 0), "ICMP": traffic.get("icmp", 0),
                 "DNS": traffic.get("dns", 0), "Other": traffic.get("other", 0)}
    total_proto = sum(protocols.values()) or 1
    proto_rows = [["Protocol", "Packets", "Share"]] + [[k, f"{v:,}", f"{v / total_proto:.1%}"] for k, v in protocols.items()]
    story.append(_table(proto_rows, [40 * mm, 40 * mm, 30 * mm]))
    if sum(protocols.values()):
        story.append(_bar_chart(protocols, "Packets by protocol"))
    direction_rows = [
        ["Direction", "Bytes"],
        ["Inbound (external -> monitored network)", format_bytes(traffic.get("inbound", 0))],
        ["Outbound (monitored network -> external)", format_bytes(traffic.get("outbound", 0))],
        ["Internal / local", format_bytes(traffic.get("internal", 0))],
    ]
    story.append(_table(direction_rows, [100 * mm, 50 * mm]))
    if data["top_talkers"]:
        story.append(Paragraph("Most active sources (stored connection events)", styles["h2"]))
        story.append(_table([["Source IP", "Events"]] + [[t["ip"], f"{t['events']:,}"] for t in data["top_talkers"]], [70 * mm, 40 * mm]))

    story.append(Paragraph("4. Threat overview", styles["h1"]))
    sev_rows = [["Severity", "Alerts"]] + [[k, str(v)] for k, v in sev.items()]
    type_rows = [["Threat category", "Alerts"]] + [[THREAT_TYPES[k], str(v)] for k, v in data["type_counts"].items()]
    overview = Table(
        [[_table(sev_rows, [30 * mm, 20 * mm]), _pie(sev, SEVERITY_COLORS), _table(type_rows, [48 * mm, 16 * mm])]],
        colWidths=[54 * mm, 62 * mm, 68 * mm],
    )
    overview.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(overview)
    status_line = ", ".join(f"{k.title()}: {v}" for k, v in data["status_counts"].items())
    story.append(Paragraph(f"Alert status — {status_line}.", styles["small"]))

    story.append(Paragraph("5. Top suspicious IP addresses", styles["h1"]))
    if data["top_ips"]:
        ip_rows = [["Source IP", "Alerts", "Highest severity", "Max. risk score"]] + [
            [t["ip"], str(t["alerts"]), t["max_severity"], str(t["max_risk"])] for t in data["top_ips"]
        ]
        story.append(_table(ip_rows, [55 * mm, 25 * mm, 40 * mm, 35 * mm]))
    else:
        story.append(Paragraph("No alert had a single identifiable source address in this scope.", styles["body"]))

    story.append(PageBreak())
    story.append(Paragraph("6. Alert evidence (highest risk first)", styles["h1"]))
    story.append(Paragraph(
        "Risk scores are rule-based (0-100): base score of the rule + intensity (10 points per doubling of the threshold, "
        "max 30) + 10 if the source is outside the monitored network + 5 if the target is a server/router/gateway + 5 if "
        "the pattern repeated at least 3 times. They are not machine-learning probabilities.",
        styles["small"],
    ))
    if not data["top_alerts"]:
        story.append(Paragraph("No alerts were raised in this scope.", styles["body"]))
    for alert in data["top_alerts"]:
        rule = RULES_BY_ID.get(alert.rule_id)
        header = (
            f"<font color='{SEVERITY_COLORS[alert.severity].hexval().replace('0x', '#')}'><b>{alert.severity}</b></font> "
            f"&nbsp;#{alert.id} &nbsp;{pdf_text(alert.title)} &nbsp;<font color='#64748B'>({alert.mode}, risk {alert.risk_score})</font>"
        )
        block = [Paragraph(header, styles["h2"])]
        block.append(Paragraph(
            f"<b>Rule:</b> {pdf_text(rule.name if rule else alert.rule_id)} &nbsp; <b>Detected:</b> {_fmt_dt(alert.detected_at)} "
            f"&nbsp; <b>Status:</b> {alert.status} &nbsp; <b>Occurrences:</b> {alert.occurrences}",
            styles["small"],
        ))
        block.append(Paragraph(
            f"<b>Source:</b> {pdf_text(alert.source_ip or 'multiple / not applicable')} &nbsp; "
            f"<b>Destination:</b> {pdf_text(alert.destination_ip or 'multiple / not applicable')}",
            styles["small"],
        ))
        block.append(Paragraph(pdf_text(alert.description), styles["body"]))
        for line in (alert.evidence_summary or [])[:5]:
            block.append(Paragraph(pdf_text(line), styles["bullet"], bulletText="-"))
        breakdown = "; ".join(f"{pdf_text(b.get('factor'))} (+{b.get('points')})" for b in (alert.score_breakdown or []))
        block.append(Paragraph(f"<b>Score breakdown:</b> {breakdown}", styles["small"]))
        block.append(Spacer(1, 4))
        story.append(KeepTogether(block))

    story.append(Paragraph("7. Recommended defensive actions", styles["h1"]))
    if data["actions"]:
        for threat_type, items in data["actions"].items():
            story.append(Paragraph(THREAT_TYPES.get(threat_type, threat_type), styles["h2"]))
            for item in items:
                story.append(Paragraph(pdf_text(item), styles["bullet"], bulletText="-"))
    else:
        story.append(Paragraph("No specific actions — no alerts were raised. Continue routine monitoring.", styles["body"]))

    story.append(Paragraph("8. Summary and conclusion", styles["h1"]))
    for sentence in conclusion_sentences(data):
        story.append(Paragraph(pdf_text(sentence), styles["body"]))
        story.append(Spacer(1, 3))
    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)


def conclusion_sentences(data: dict) -> list[str]:
    traffic = data["traffic"]
    sev = data["severity_counts"]
    sentences = [
        f"During the reporting period NetSentinel Pro analysed {traffic.get('packets', 0):,} packets "
        f"({format_bytes(traffic.get('bytes', 0))}) and stored {data['events_total']:,} network events "
        f"from {data['devices']} observed device(s).",
    ]
    if data["alerts_total"]:
        top_type = max(data["type_counts"].items(), key=lambda kv: kv[1])
        sentences.append(
            f"{data['alerts_total']} alert(s) were raised: {sev['CRITICAL']} critical, {sev['HIGH']} high, "
            f"{sev['MEDIUM']} medium and {sev['LOW']} low. The most frequent category was "
            f"{THREAT_TYPES[top_type[0]]} ({top_type[1]} alert(s))."
        )
        if data["top_ips"]:
            top = data["top_ips"][0]
            sentences.append(
                f"The most significant source address was {top['ip']} with {top['alerts']} alert(s) "
                f"(highest severity {top['max_severity']})."
            )
        open_count = data["status_counts"]["OPEN"] + data["status_counts"]["ACKNOWLEDGED"]
        sentences.append(
            f"{open_count} alert(s) remain open or acknowledged and should be investigated using the evidence and "
            f"recommended actions above; {data['status_counts']['RESOLVED']} alert(s) have been resolved."
        )
    else:
        sentences.append("No suspicious patterns exceeded the configured detection thresholds in this period.")
    if "SIMULATION" in data["modes_present"]:
        sentences.append(
            "Records labelled SIMULATION were produced by the Simulation Lab for demonstration and testing; they do not "
            "describe real attacks on any network."
        )
    sentences.append(
        "All detections are rule-based indicators. Thresholds can be tuned in Settings to balance false positives and "
        "false negatives, and every alert should be verified by an analyst before taking action."
    )
    return sentences


def generate_report(runtime, req: ReportGenerateRequest) -> dict:
    reports_dir = runtime.settings.reports_dir
    reports_dir.mkdir(parents=True, exist_ok=True)
    with runtime.db.session() as db:
        data = collect_report_data(db, req)
        report_id = new_report_id()
        while db.get(Report, report_id) is not None:  # pragma: no cover - astronomically unlikely
            report_id = new_report_id()
        file_name = f"{report_id}.pdf"
        path = (reports_dir / file_name).resolve()
        if path.parent != reports_dir.resolve():  # pragma: no cover - defensive
            raise ApiError(500, "INTERNAL_ERROR", "Invalid report path")
        operator = runtime.settings_service.get("ui").get("operator_name", "Operator")
        render_pdf(path, report_id, data, operator, runtime.settings.version)
        sev = data["severity_counts"]
        report = Report(
            id=report_id,
            report_type=req.report_type,
            title=data["title"],
            mode=data["mode"],
            period_start=data["period_start"],
            period_end=data["period_end"],
            session_id=data["session"].id if data["session"] is not None else None,
            file_name=file_name,
            file_size=path.stat().st_size,
            has_data=data["has_data"],
            summary={
                "packets": data["traffic"].get("packets", 0),
                "bytes": data["traffic"].get("bytes", 0),
                "events": data["events_total"],
                "alerts": data["alerts_total"],
                "critical": sev.get("CRITICAL", 0),
                "high": sev.get("HIGH", 0),
                "devices": data["devices"],
            },
        )
        db.add(report)
        db.flush()
        return report_to_dict(report)


def report_file(runtime, report_id: str) -> tuple[Path, Report]:
    if not REPORT_ID_PATTERN.match(report_id or ""):
        raise ApiError(404, "NOT_FOUND", "Report not found")
    with runtime.db.session() as db:
        report = db.get(Report, report_id)
        if report is None:
            raise ApiError(404, "NOT_FOUND", "Report not found")
        reports_dir = runtime.settings.reports_dir.resolve()
        path = (reports_dir / report.file_name).resolve()
        if path.parent != reports_dir or not path.is_file():
            raise ApiError(404, "NOT_FOUND", "The report file is missing; generate the report again.")
        return path, report


# ── CSV export ──────────────────────────────────────────────────────────────
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    """Prevent spreadsheet formula injection in exported cells."""
    if value is None:
        return ""
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def stream_csv(header: list[str], rows_iter):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate(0)
    for count, row in enumerate(rows_iter, start=1):
        writer.writerow([csv_safe(v) for v in row])
        if count % 500 == 0:
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)
    remainder = buffer.getvalue()
    if remainder:
        yield remainder


THREAT_CSV_HEADER = [
    "id", "detected_at_utc", "mode", "threat_type", "rule_id", "severity", "risk_score", "status", "source_ip",
    "destination_ip", "occurrences", "first_seen_utc", "last_seen_utc", "title", "description", "evidence_summary",
    "recommended_actions",
]
EVENT_CSV_HEADER = [
    "id", "timestamp_utc", "mode", "session_id", "kind", "protocol", "src_ip", "src_port", "dst_ip", "dst_port",
    "size_bytes", "tcp_flags", "dns_query", "info",
]


def threat_csv_row(alert: ThreatAlert) -> list:
    return [
        alert.id, iso(alert.detected_at), alert.mode, alert.threat_type, alert.rule_id, alert.severity, alert.risk_score,
        alert.status, alert.source_ip, alert.destination_ip, alert.occurrences, iso(alert.first_seen), iso(alert.last_seen),
        alert.title, alert.description, " | ".join(alert.evidence_summary or []), " | ".join(alert.recommended_actions or []),
    ]


def event_csv_row(event: NetworkEventRecord) -> list:
    return [
        event.id, iso(event.timestamp), event.mode, event.session_id, event.kind, event.protocol, event.src_ip,
        event.src_port, event.dst_ip, event.dst_port, event.size, event.tcp_flags, event.dns_query, event.info,
    ]
