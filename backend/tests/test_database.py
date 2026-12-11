"""Database layer tests: schema, constraints, pragmas and unusual Windows-style paths."""

from sqlalchemy import inspect, text

from app.database import SCHEMA_VERSION, Database

EXPECTED_TABLES = {
    "devices", "network_events", "threat_alerts", "monitoring_sessions", "detection_rules",
    "investigation_notes", "application_settings", "traffic_snapshots", "reports",
}


def test_schema_initialisation_is_idempotent_and_versioned(tmp_path):
    db = Database(tmp_path / "folder with spaces #1" / "netsentinel.db")
    assert db.init_schema() == SCHEMA_VERSION
    assert db.init_schema() == SCHEMA_VERSION  # safe to run again
    inspector = inspect(db.engine)
    assert EXPECTED_TABLES <= set(inspector.get_table_names())
    alert_fks = {fk["referred_table"] for fk in inspector.get_foreign_keys("threat_alerts")}
    assert {"monitoring_sessions", "detection_rules", "devices"} <= alert_fks
    event_indexes = {ix["name"] for ix in inspector.get_indexes("network_events")}
    assert "ix_events_mode_ts" in event_indexes
    unique = inspector.get_unique_constraints("devices")
    assert any(set(c["column_names"]) == {"mode", "ip"} for c in unique)
    with db.engine.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
        assert conn.execute(text("PRAGMA journal_mode")).scalar().lower() == "wal"
    assert db.check()["status"] == "ok"
    db.dispose()
