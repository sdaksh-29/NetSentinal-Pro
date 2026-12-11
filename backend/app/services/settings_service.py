"""
NetSentinel Pro — application settings and detection-rule configuration.

Settings are stored in ``application_settings`` (one JSON document per
category) and rules in ``detection_rules``.  Defaults are seeded on start-up
without overwriting user changes.
"""

from __future__ import annotations

import copy
import logging
import threading

from pydantic import ValidationError
from sqlalchemy import func, select

from ..config import Settings
from ..database import Database
from ..models import (
    ApplicationSetting,
    DetectionRule,
    Device,
    InvestigationNote,
    MonitoringSession,
    NetworkEventRecord,
    Report,
    ThreatAlert,
    TrafficSnapshot,
)
from ..netutils import DEFAULT_INTERNAL_NETWORKS
from ..responses import ApiError
from ..rules import MODULES, RULE_DEFS, RULES_BY_ID, THREAT_TYPES, RuleConfig, validate_rule_params
from ..schemas import SETTINGS_MODELS

logger = logging.getLogger("netsentinel.settings")


def default_settings(operator_name: str = "Operator") -> dict:
    return {
        "capture": {
            "interface": None,
            "filter_preset": "all",
            "promiscuous": False,
            "internal_networks": list(DEFAULT_INTERNAL_NETWORKS),
            "max_events_per_second": 200,
        },
        "alerts": {"cooldown_seconds": 60, "toast_min_severity": "MEDIUM", "sound": False, "status_window_minutes": 60},
        "retention": {"event_retention_days": 7, "max_events": 200_000, "alert_retention_days": 90},
        "simulation": {"speed": 1.0, "seed": 42, "background_traffic": True, "autostart_normal": False},
        "ui": {
            "theme": "navy",
            "reduced_motion": False,
            "show_all_labels": False,
            "auto_rotate": False,
            "operator_name": operator_name or "Operator",
        },
    }


class SettingsService:
    def __init__(self, db: Database, config: Settings):
        self.db = db
        self.config = config
        self._lock = threading.RLock()
        self._settings: dict = default_settings(config.operator_name)
        self._rules: dict[str, RuleConfig] = {}
        self.listeners: list = []  # callables invoked after a successful update

    # ── loading / seeding ──────────────────────────────────────────────
    def load(self) -> None:
        defaults = default_settings(self.config.operator_name)
        with self._lock, self.db.session() as db:
            stored = {row.key: row for row in db.scalars(select(ApplicationSetting))}
            merged: dict = {}
            for category, default_values in defaults.items():
                row = stored.get(category)
                values = copy.deepcopy(default_values)
                if row is not None and isinstance(row.value, dict):
                    values.update({k: v for k, v in row.value.items() if k in default_values})
                try:
                    values = SETTINGS_MODELS[category].model_validate(values).model_dump()
                except ValidationError:
                    logger.warning("Stored '%s' settings were invalid; defaults restored", category)
                    values = copy.deepcopy(default_values)
                merged[category] = values
                if row is None:
                    db.add(ApplicationSetting(key=category, value=values))
                elif row.value != values:
                    row.value = values
            existing = {row.rule_id: row for row in db.scalars(select(DetectionRule))}
            for rule in RULE_DEFS:
                row = existing.get(rule.rule_id)
                if row is None:
                    db.add(
                        DetectionRule(
                            rule_id=rule.rule_id,
                            module=rule.module,
                            threat_type=rule.threat_type,
                            name=rule.name,
                            description=rule.description,
                            enabled=True,
                            base_score=rule.base_score,
                            params=dict(rule.params),
                            default_params=dict(rule.params),
                        )
                    )
                else:
                    params = dict(rule.params)
                    clean, _errors = validate_rule_params(rule.rule_id, {k: v for k, v in (row.params or {}).items() if k in rule.params})
                    params.update(clean)
                    row.params = params
                    row.default_params = dict(rule.params)
                    row.name, row.description = rule.name, rule.description
                    row.module, row.threat_type = rule.module, rule.threat_type
            db.flush()
            self._settings = merged
            self._reload_rules(db)

    def _reload_rules(self, db) -> None:
        rules = {}
        for row in db.scalars(select(DetectionRule)):
            if row.rule_id in RULES_BY_ID:
                rules[row.rule_id] = RuleConfig(row.rule_id, bool(row.enabled), int(row.base_score), dict(row.params or {}))
        for rule in RULE_DEFS:  # safety net
            rules.setdefault(rule.rule_id, RuleConfig(rule.rule_id, True, rule.base_score, dict(rule.params)))
        self._rules = rules

    # ── accessors ──────────────────────────────────────────────────────
    def get(self, category: str) -> dict:
        with self._lock:
            return copy.deepcopy(self._settings.get(category, {}))

    def all(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._settings)

    def rule_configs(self) -> dict[str, RuleConfig]:
        with self._lock:
            return {k: RuleConfig(v.rule_id, v.enabled, v.base_score, dict(v.params)) for k, v in self._rules.items()}

    def rules_payload(self) -> list[dict]:
        rules = self.rule_configs()
        payload = []
        for rule in RULE_DEFS:
            config = rules[rule.rule_id]
            payload.append(
                {
                    "rule_id": rule.rule_id,
                    "module": rule.module,
                    "module_name": MODULES[rule.module],
                    "threat_type": rule.threat_type,
                    "threat_type_label": THREAT_TYPES[rule.threat_type],
                    "name": rule.name,
                    "description": rule.description,
                    "enabled": config.enabled,
                    "base_score": config.base_score,
                    "default_base_score": rule.base_score,
                    "params": dict(config.params),
                    "default_params": dict(rule.params),
                    "param_schema": {name: spec.as_dict() for name, spec in rule.param_schema.items()},
                }
            )
        return payload

    def database_info(self) -> dict:
        counts = {}
        models = {
            "devices": Device,
            "network_events": NetworkEventRecord,
            "threat_alerts": ThreatAlert,
            "monitoring_sessions": MonitoringSession,
            "investigation_notes": InvestigationNote,
            "detection_rules": DetectionRule,
            "application_settings": ApplicationSetting,
            "traffic_snapshots": TrafficSnapshot,
            "reports": Report,
        }
        with self.db.session() as db:
            for name, model in models.items():
                counts[name] = int(db.scalar(select(func.count()).select_from(model)) or 0)
        return {
            "path": str(self.db.path),
            "size_bytes": self.db.size_bytes(),
            "schema_version": self.db.schema_version(),
            "engine": "SQLite (WAL journal mode) via SQLAlchemy",
            "counts": counts,
        }

    def payload(self) -> dict:
        return {"settings": self.all(), "rules": self.rules_payload(), "database": self.database_info()}

    # ── updates ────────────────────────────────────────────────────────
    def update(self, body: dict) -> dict:
        if not isinstance(body, dict):
            raise ApiError(422, "VALIDATION_ERROR", "Request body must be a JSON object")
        unknown = [key for key in body if key not in SETTINGS_MODELS and key != "rules"]
        errors: list[dict] = [{"field": key, "message": "unknown settings category"} for key in unknown]
        new_settings = self.all()
        for category, model in SETTINGS_MODELS.items():
            if category not in body:
                continue
            provided = body[category]
            if not isinstance(provided, dict):
                errors.append({"field": category, "message": "must be an object"})
                continue
            merged = {**new_settings[category], **provided}
            try:
                new_settings[category] = model.model_validate(merged).model_dump()
            except ValidationError as exc:
                for err in exc.errors():
                    location = ".".join(str(part) for part in err.get("loc", ()))
                    errors.append({"field": f"{category}.{location}" if location else category, "message": err.get("msg")})

        rule_updates: dict[str, dict] = {}
        if "rules" in body:
            if not isinstance(body["rules"], list):
                errors.append({"field": "rules", "message": "must be a list"})
            else:
                for index, item in enumerate(body["rules"]):
                    if not isinstance(item, dict) or item.get("rule_id") not in RULES_BY_ID:
                        errors.append({"field": f"rules[{index}].rule_id", "message": "unknown rule"})
                        continue
                    rule_id = item["rule_id"]
                    update: dict = {}
                    if "enabled" in item:
                        if not isinstance(item["enabled"], bool):
                            errors.append({"field": f"rules.{rule_id}.enabled", "message": "must be true or false"})
                        else:
                            update["enabled"] = item["enabled"]
                    if "base_score" in item:
                        score = item["base_score"]
                        if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
                            errors.append({"field": f"rules.{rule_id}.base_score", "message": "must be a whole number between 0 and 100"})
                        else:
                            update["base_score"] = score
                    if "params" in item:
                        if not isinstance(item["params"], dict):
                            errors.append({"field": f"rules.{rule_id}.params", "message": "must be an object"})
                        else:
                            clean, param_errors = validate_rule_params(rule_id, item["params"])
                            errors.extend(param_errors)
                            update["params"] = clean
                    rule_updates[rule_id] = update
        if errors:
            raise ApiError(422, "VALIDATION_ERROR", "Some settings are invalid", errors)

        with self._lock, self.db.session() as db:
            for category in SETTINGS_MODELS:
                if category in body:
                    row = db.get(ApplicationSetting, category)
                    if row is None:
                        db.add(ApplicationSetting(key=category, value=new_settings[category]))
                    else:
                        row.value = new_settings[category]
            if rule_updates:
                rows = {row.rule_id: row for row in db.scalars(select(DetectionRule).where(DetectionRule.rule_id.in_(list(rule_updates))))}
                for rule_id, update in rule_updates.items():
                    row = rows[rule_id]
                    if "enabled" in update:
                        row.enabled = update["enabled"]
                    if "base_score" in update:
                        row.base_score = update["base_score"]
                    if "params" in update:
                        row.params = {**(row.params or {}), **update["params"]}
            db.flush()
            self._settings = new_settings
            self._reload_rules(db)
        self._notify()
        return self.payload()

    def reset_rules(self) -> dict:
        with self._lock, self.db.session() as db:
            for row in db.scalars(select(DetectionRule)):
                rule = RULES_BY_ID.get(row.rule_id)
                if rule is None:
                    continue
                row.params = dict(rule.params)
                row.base_score = rule.base_score
                row.enabled = True
            db.flush()
            self._reload_rules(db)
        self._notify()
        return self.payload()

    def _notify(self) -> None:
        for listener in list(self.listeners):
            try:
                listener()
            except Exception:  # pragma: no cover
                logger.exception("Settings listener failed")
