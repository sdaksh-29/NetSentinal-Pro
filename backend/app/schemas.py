"""
NetSentinel Pro — Pydantic request / settings schemas (input validation).
"""

from __future__ import annotations

import re
from datetime import date as Date
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .netutils import validate_cidr

Mode = Literal["LIVE", "SIMULATION"]
ModeFilter = Literal["ALL", "LIVE", "SIMULATION"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
AlertStatus = Literal["OPEN", "ACKNOWLEDGED", "RESOLVED"]
FilterPreset = Literal["all", "ip", "tcp", "udp", "dns", "icmp"]
ScenarioId = Literal[
    "normal", "port_scan", "brute_force", "suspicious_outbound", "syn_flood", "dns_anomaly", "icmp_anomaly", "mixed"
]

_SAFE_NAME = re.compile(r"^[\w .,'@()\-]{1,40}$", re.UNICODE)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ── monitoring / simulation ─────────────────────────────────────────────────
class MonitoringStartRequest(StrictModel):
    interface: str = Field(min_length=1, max_length=255)
    filter_preset: FilterPreset = "all"
    promiscuous: bool = False
    authorized: bool = False


class SimulationStartRequest(StrictModel):
    scenario: ScenarioId
    speed: Optional[float] = Field(default=None, ge=0.25, le=5.0)
    seed: Optional[int] = Field(default=None, ge=0, le=2_147_483_647)
    background_traffic: Optional[bool] = None


class SimulationResetRequest(StrictModel):
    confirm: bool = False


class DatabaseResetRequest(StrictModel):
    confirm: str = Field(default="", max_length=10)


# ── threats ─────────────────────────────────────────────────────────────────
class ThreatPatchRequest(StrictModel):
    status: Optional[AlertStatus] = None
    note: Optional[str] = Field(default=None, max_length=2000)
    author: Optional[str] = Field(default=None, max_length=40)

    @model_validator(mode="after")
    def _at_least_one(self):
        if self.status is None and not (self.note and self.note.strip()):
            raise ValueError("Provide a new status and/or a non-empty note")
        return self


class NoteCreateRequest(StrictModel):
    text: str = Field(min_length=1, max_length=2000)
    author: Optional[str] = Field(default=None, max_length=40)


# ── reports ─────────────────────────────────────────────────────────────────
class ReportGenerateRequest(StrictModel):
    report_type: Literal["daily", "session", "custom"]
    date: Optional[Date] = None
    session_id: Optional[int] = Field(default=None, ge=1)
    date_from: Optional[Date] = None
    date_to: Optional[Date] = None
    mode: ModeFilter = "ALL"
    #: Browser time-zone offset (JavaScript ``Date.getTimezoneOffset()``, e.g. -330 for IST) so that
    #: "daily" and "custom" reports cover the operator's local calendar days.
    tz_offset_minutes: int = Field(default=0, ge=-840, le=840)

    @model_validator(mode="after")
    def _check(self):
        if self.report_type == "daily" and self.date is None:
            raise ValueError("'date' is required for a daily report")
        if self.report_type == "session" and self.session_id is None:
            raise ValueError("'session_id' is required for a session report")
        if self.report_type == "custom":
            if self.date_from is None or self.date_to is None:
                raise ValueError("'date_from' and 'date_to' are required for a custom report")
            if self.date_from > self.date_to:
                raise ValueError("'date_from' must be on or before 'date_to'")
            if (self.date_to - self.date_from).days > 366:
                raise ValueError("The custom date range cannot exceed 366 days")
        return self


# ── settings categories ─────────────────────────────────────────────────────
class CaptureSettings(StrictModel):
    interface: Optional[str] = Field(default=None, max_length=255)
    filter_preset: FilterPreset = "all"
    promiscuous: bool = False
    internal_networks: list[str] = Field(min_length=1, max_length=32)
    max_events_per_second: int = Field(ge=10, le=5000)

    @field_validator("internal_networks")
    @classmethod
    def _cidrs(cls, values: list[str]) -> list[str]:
        cleaned = []
        for value in values:
            try:
                cleaned.append(validate_cidr(value))
            except ValueError:
                raise ValueError(f"'{value}' is not a valid network in CIDR notation (e.g. 192.168.1.0/24)")
        return cleaned


class AlertSettings(StrictModel):
    cooldown_seconds: int = Field(ge=5, le=3600)
    toast_min_severity: Severity = "MEDIUM"
    sound: bool = False
    status_window_minutes: int = Field(ge=1, le=1440)


class RetentionSettings(StrictModel):
    event_retention_days: int = Field(ge=1, le=365)
    max_events: int = Field(ge=1000, le=5_000_000)
    alert_retention_days: int = Field(ge=1, le=3650)


class SimulationSettings(StrictModel):
    speed: float = Field(ge=0.25, le=5.0)
    seed: int = Field(ge=0, le=2_147_483_647)
    background_traffic: bool = True
    autostart_normal: bool = False


class UiSettings(StrictModel):
    theme: Literal["navy", "classic"] = "navy"
    reduced_motion: bool = False
    show_all_labels: bool = False
    auto_rotate: bool = False
    operator_name: str = Field(default="Operator", min_length=1, max_length=40)

    @field_validator("operator_name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not _SAFE_NAME.match(value):
            raise ValueError("Use 1-40 letters, digits, spaces or . , ' @ ( ) - characters")
        return value


SETTINGS_MODELS: dict[str, type[StrictModel]] = {
    "capture": CaptureSettings,
    "alerts": AlertSettings,
    "retention": RetentionSettings,
    "simulation": SimulationSettings,
    "ui": UiSettings,
}


# ── legacy /inject (original simulate_attack.py format) ─────────────────────
class InjectedEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: str = Field(default="network_event", max_length=40)
    timestamp: str = Field(default="", max_length=64)
    source_node: str = Field(default="", max_length=64)
    source_ip: str = Field(default="", max_length=45)
    source_hostname: str = Field(default="", max_length=128)
    target_node: str = Field(default="", max_length=64)
    target_ip: str = Field(default="", max_length=45)
    target_hostname: str = Field(default="", max_length=128)
    event_type: str = Field(default="", max_length=40)
    port: int = Field(default=0, ge=0, le=65535)
    threat: bool = False
    severity: str = Field(default="none", max_length=16)
    message: str = Field(default="", max_length=300)
    size_kb: Optional[float] = Field(default=None, ge=0, le=100_000_000)
