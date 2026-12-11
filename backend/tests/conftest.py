import sys
import time
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import load_settings  # noqa: E402
from app.main import create_app  # noqa: E402


def make_settings(directory: Path):
    return load_settings(
        data_dir=directory,
        db_path=directory / "test.db",
        reports_dir=directory / "reports",
        log_dir=directory / "logs",
        serve_frontend=False,
    )


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path)


@pytest.fixture
def client(settings):
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


def wait_for(predicate, timeout: float = 30.0, interval: float = 0.25):
    """Poll ``predicate`` until it returns a truthy value (or fail after ``timeout`` seconds)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError(f"condition not met within {timeout} s")


def run_scenario(client, scenario: str, speed: float = 5.0, background: bool = False, timeout: float = 60.0) -> dict:
    response = client.post(
        "/api/simulation/start", json={"scenario": scenario, "speed": speed, "background_traffic": background}
    )
    assert response.status_code == 200, response.text

    def finished():
        status = client.get("/api/simulation/status").json()["data"]
        result = status.get("last_result")
        return result if result and result["scenario"] == scenario else None

    return wait_for(finished, timeout=timeout)
