"""PDF reports and CSV exports."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy import func, select

from ..models import Report
from ..netutils import utc_now
from ..responses import paginated
from ..runtime import Runtime
from ..schemas import ReportGenerateRequest
from ..serializers import report_to_dict
from ..services.queries import build_threat_filters, iter_events, iter_threats, parse_date_param, parse_mode
from ..services.report_service import (
    EVENT_CSV_HEADER,
    THREAT_CSV_HEADER,
    event_csv_row,
    generate_report,
    report_file,
    stream_csv,
    threat_csv_row,
)
from .deps import Pagination, get_runtime

router = APIRouter(tags=["reports"])


@router.get("/api/reports", summary="Generated reports")
def reports(pagination: Pagination = Depends(), runtime: Runtime = Depends(get_runtime)):
    with runtime.db.session() as db:
        total = int(db.scalar(select(func.count(Report.id))) or 0)
        rows = db.scalars(
            select(Report).order_by(Report.created_at.desc()).offset((pagination.page - 1) * pagination.page_size).limit(pagination.page_size)
        )
        items = [report_to_dict(r) for r in rows]
    return paginated(items, total, pagination.page, pagination.page_size)


@router.post("/api/reports/generate", status_code=201, summary="Generate a daily, session or custom-range PDF report")
async def generate(body: ReportGenerateRequest, runtime: Runtime = Depends(get_runtime)):
    report = await asyncio.to_thread(generate_report, runtime, body)
    return {"success": True, "data": report}


@router.get("/api/reports/{report_id}/download", summary="Download a report PDF")
def download(report_id: str, runtime: Runtime = Depends(get_runtime)):
    path, report = report_file(runtime, report_id)
    return FileResponse(path, media_type="application/pdf", filename=f"NetSentinel-Pro-{report.id}.pdf")


def _csv_response(generator, prefix: str) -> StreamingResponse:
    name = f"netsentinel-{prefix}-{utc_now():%Y%m%d-%H%M%S}.csv"
    return StreamingResponse(
        generator, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}"'}
    )


@router.get("/api/export/threats.csv", summary="Export threat records as CSV (same filters as /api/threats)")
def export_threats(
    mode: str | None = Query(None),
    severity: str | None = Query(None),
    threat_type: str | None = Query(None),
    status: str | None = Query(None),
    search: str | None = Query(None, max_length=64),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    session_id: int | None = Query(None, ge=1),
    sort: str | None = Query(None),
    runtime: Runtime = Depends(get_runtime),
):
    filters = build_threat_filters(mode, severity, threat_type, status, search, date_from, date_to, session_id, sort)

    def rows():
        with runtime.db.session() as db:
            for alert in iter_threats(db, filters):
                yield threat_csv_row(alert)

    return _csv_response(stream_csv(THREAT_CSV_HEADER, rows()), "threats")


@router.get("/api/export/events.csv", summary="Export stored network events as CSV (max 100 000 rows)")
def export_events(
    mode: str | None = Query(None),
    session_id: int | None = Query(None, ge=1),
    ip: str | None = Query(None, max_length=64),
    protocol: str | None = Query(None),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    runtime: Runtime = Depends(get_runtime),
):
    selected_mode = parse_mode(mode)
    start = parse_date_param(date_from, "date_from")
    end = parse_date_param(date_to, "date_to", end=True)

    def rows():
        with runtime.db.session() as db:
            for event in iter_events(db, selected_mode, session_id, ip, protocol, start, end):
                yield event_csv_row(event)

    return _csv_response(stream_csv(EVENT_CSV_HEADER, rows()), "events")
