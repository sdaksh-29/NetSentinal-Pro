"""
NetSentinel Pro — ORM models.

Privacy note: no packet payloads, passwords, tokens or cookies are stored.
``network_events`` only holds header metadata (addresses, ports, protocol,
size, TCP flags) and, for DNS, the queried name (truncated) because it is
required for DNS-anomaly detection.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite has no native time-zone type)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class MonitoringSession(Base):
    """One run of live capture or one simulation session."""

    __tablename__ = "monitoring_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mode: Mapped[str] = mapped_column(String(16), index=True)  # LIVE | SIMULATION
    status: Mapped[str] = mapped_column(String(16), default="RUNNING", index=True)
    interface: Mapped[Optional[str]] = mapped_column(String(255))
    filter_preset: Mapped[Optional[str]] = mapped_column(String(16))
    promiscuous: Mapped[bool] = mapped_column(Boolean, default=False)
    scenario: Mapped[Optional[str]] = mapped_column(String(255))
    operator: Mapped[Optional[str]] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    packets_total: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_total: Mapped[int] = mapped_column(BigInteger, default=0)
    events_stored: Mapped[int] = mapped_column(BigInteger, default=0)
    alerts_count: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[Optional[str]] = mapped_column(Text)


class Device(Base):
    """A host (identified by IP) observed in a given mode."""

    __tablename__ = "devices"
    __table_args__ = (
        UniqueConstraint("mode", "ip", name="uq_devices_mode_ip"),
        Index("ix_devices_mode_last_seen", "mode", "last_seen"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mode: Mapped[str] = mapped_column(String(16), index=True)
    ip: Mapped[str] = mapped_column(String(45), index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255))  # simulation profiles only
    device_type: Mapped[str] = mapped_column(String(16), default="unknown")
    type_basis: Mapped[Optional[str]] = mapped_column(String(255))
    is_internal: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    packets_sent: Mapped[int] = mapped_column(BigInteger, default=0)
    packets_received: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_sent: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_received: Mapped[int] = mapped_column(BigInteger, default=0)
    total_events: Mapped[int] = mapped_column(BigInteger, default=0)
    status: Mapped[str] = mapped_column(String(16), default="normal")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class NetworkEventRecord(Base):
    """Metadata of a notable network event (connection attempt, DNS query, ICMP, auth event…)."""

    __tablename__ = "network_events"
    __table_args__ = (Index("ix_events_mode_ts", "mode", "timestamp"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("monitoring_sessions.id", ondelete="CASCADE"), index=True
    )
    mode: Mapped[str] = mapped_column(String(16), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    kind: Mapped[str] = mapped_column(String(24), default="packet")
    protocol: Mapped[str] = mapped_column(String(8), index=True)
    src_ip: Mapped[Optional[str]] = mapped_column(String(45), index=True)
    dst_ip: Mapped[Optional[str]] = mapped_column(String(45), index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer)
    size: Mapped[int] = mapped_column(Integer, default=0)
    tcp_flags: Mapped[Optional[str]] = mapped_column(String(12))
    dns_query: Mapped[Optional[str]] = mapped_column(String(255))
    info: Mapped[Optional[str]] = mapped_column(String(255))
    src_device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))
    dst_device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))


class DetectionRule(Base):
    """Configurable detection rule (thresholds editable from the Settings page)."""

    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    module: Mapped[str] = mapped_column(String(2))
    threat_type: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    base_score: Mapped[int] = mapped_column(Integer, default=50)
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    default_params: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class ThreatAlert(Base):
    """A detection result with transparent evidence and a rule-based risk score."""

    __tablename__ = "threat_alerts"
    __table_args__ = (
        Index("ix_alerts_mode_detected", "mode", "detected_at"),
        Index("ix_alerts_status_severity", "status", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("monitoring_sessions.id", ondelete="SET NULL"), index=True
    )
    mode: Mapped[str] = mapped_column(String(16), index=True)
    threat_type: Mapped[str] = mapped_column(String(32), index=True)
    rule_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("detection_rules.rule_id", ondelete="RESTRICT"), index=True
    )
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text, default="")
    source_ip: Mapped[Optional[str]] = mapped_column(String(45), index=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45), index=True)
    source_device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))
    destination_device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    observed_value: Mapped[float] = mapped_column(Float, default=0.0)
    score_breakdown: Mapped[list] = mapped_column(JSON, default=list)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    evidence_summary: Mapped[list] = mapped_column(JSON, default=list)
    recommended_actions: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(16), default="OPEN", index=True)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    notes: Mapped[list["InvestigationNote"]] = relationship(
        back_populates="alert",
        cascade="all, delete-orphan",
        order_by="InvestigationNote.created_at",
    )


class InvestigationNote(Base):
    """Analyst note or status-change record attached to an alert."""

    __tablename__ = "investigation_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("threat_alerts.id", ondelete="CASCADE"), index=True)
    author: Mapped[str] = mapped_column(String(64), default="Operator")
    text: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(String(16), default="NOTE")  # NOTE | ACKNOWLEDGED | RESOLVED | REOPENED
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    alert: Mapped[ThreatAlert] = relationship(back_populates="notes")


class ApplicationSetting(Base):
    """Key/value settings (one JSON document per settings category)."""

    __tablename__ = "application_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class TrafficSnapshot(Base):
    """Aggregated traffic counters for a 10-second bucket (historical charts / reports)."""

    __tablename__ = "traffic_snapshots"
    __table_args__ = (Index("ix_snapshots_mode_bucket", "mode", "bucket_start"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("monitoring_sessions.id", ondelete="CASCADE"), index=True
    )
    mode: Mapped[str] = mapped_column(String(16), index=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    bucket_seconds: Mapped[int] = mapped_column(Integer, default=10)
    packets: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    tcp: Mapped[int] = mapped_column(BigInteger, default=0)
    udp: Mapped[int] = mapped_column(BigInteger, default=0)
    icmp: Mapped[int] = mapped_column(BigInteger, default=0)
    dns: Mapped[int] = mapped_column(BigInteger, default=0)
    other: Mapped[int] = mapped_column(BigInteger, default=0)
    inbound_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    outbound_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    internal_bytes: Mapped[int] = mapped_column(BigInteger, default=0)


class Report(Base):
    """Metadata of a generated PDF report (file lives in the reports directory)."""

    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    report_type: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(200))
    mode: Mapped[str] = mapped_column(String(16), default="ALL")
    period_start: Mapped[Optional[datetime]] = mapped_column(DateTime)
    period_end: Mapped[Optional[datetime]] = mapped_column(DateTime)
    session_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("monitoring_sessions.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    file_name: Mapped[str] = mapped_column(String(128))
    file_size: Mapped[int] = mapped_column(Integer, default=0)
    has_data: Mapped[bool] = mapped_column(Boolean, default=False)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
