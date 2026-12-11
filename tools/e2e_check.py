"""
NetSentinel Pro — browser end-to-end check and documentation screenshots
========================================================================

Drives the real dashboard in headless Chrome (Playwright) against a real
backend, verifies the main workflows and captures the screenshots used in the
project report.

    pip install playwright httpx
    python tools/e2e_check.py --start-servers          # starts a fresh backend + Vite dev server
    python tools/e2e_check.py                          # use servers that are already running

Outputs: docs/test-results/e2e_results.json and docs/screenshots/*.png
Requires a Chrome/Chromium executable (``--chrome``; default: /usr/bin/google-chrome or Playwright's browser).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
from playwright.async_api import async_playwright

ROOT = Path(__file__).resolve().parents[1]
CHROME_ARGS = ["--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist", "--no-sandbox"]
IGNORED_CONSOLE = (
    "THREE.Clock: This module has been deprecated",  # emitted by three.js internals used by @react-three/fiber
    "Download the React DevTools",
)


class Results:
    def __init__(self):
        self.checks: list[dict] = []

    def add(self, name: str, passed: bool, details: str = "") -> bool:
        self.checks.append({"name": name, "passed": bool(passed), "details": details})
        print(f"[{'PASS' if passed else 'FAIL'}] {name}" + (f" — {details}" if details else ""))
        return passed


def wait_port(url: str, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(url, timeout=2).status_code < 500:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    return False


class Servers:
    """Starts a fresh backend (temporary database) and the Vite dev server."""

    def __init__(self, python: str, npm: str):
        self.python = python
        self.npm = npm
        self.data_dir = Path(tempfile.mkdtemp(prefix="netsentinel-e2e-"))
        self.backend: subprocess.Popen | None = None
        self.frontend: subprocess.Popen | None = None

    def start_backend(self) -> None:
        env = {**os.environ, "NETSENTINEL_DATA_DIR": str(self.data_dir), "NETSENTINEL_LOG_DIR": str(self.data_dir / "logs"),
               "NETSENTINEL_SERVE_FRONTEND": "false"}
        self.backend = subprocess.Popen([self.python, "run.py"], cwd=ROOT / "backend", env=env,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        if not wait_port("http://127.0.0.1:8000/api/health", 60):
            raise RuntimeError("backend did not start")

    def stop_backend(self) -> None:
        if self.backend and self.backend.poll() is None:
            self.backend.send_signal(signal.SIGINT)
            try:
                self.backend.wait(15)
            except subprocess.TimeoutExpired:
                self.backend.kill()
        self.backend = None

    def start_frontend(self) -> None:
        self.frontend = subprocess.Popen([self.npm, "run", "dev"], cwd=ROOT / "frontend", stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL, start_new_session=True)
        if not wait_port("http://127.0.0.1:5173/", 90):
            raise RuntimeError("frontend did not start")

    def stop_all(self) -> None:
        self.stop_backend()
        if self.frontend and self.frontend.poll() is None:
            os.killpg(os.getpgid(self.frontend.pid), signal.SIGTERM)
            try:
                self.frontend.wait(10)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(self.frontend.pid), signal.SIGKILL)


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--frontend", default="http://127.0.0.1:5173")
    parser.add_argument("--backend", default="http://127.0.0.1:8000")
    parser.add_argument("--chrome", default="/usr/bin/google-chrome" if Path("/usr/bin/google-chrome").exists() else None)
    parser.add_argument("--start-servers", action="store_true", help="start a fresh backend + Vite dev server")
    parser.add_argument("--python", default=sys.executable, help="Python used to start the backend")
    parser.add_argument("--npm", default=shutil.which("npm") or "npm")
    parser.add_argument("--screenshots", default=str(ROOT / "docs" / "screenshots"))
    parser.add_argument("--results", default=str(ROOT / "docs" / "test-results" / "e2e_results.json"))
    parser.add_argument("--speed", type=float, default=1.0, help="speed of the demo scenario")
    args = parser.parse_args()

    shots = Path(args.screenshots)
    shots.mkdir(parents=True, exist_ok=True)
    Path(args.results).parent.mkdir(parents=True, exist_ok=True)
    results = Results()
    console_errors: list[str] = []          # during normal operation
    outage_errors: list[str] = []           # expected while the backend is deliberately stopped
    phase = {"name": "normal"}
    servers = Servers(args.python, args.npm) if args.start_servers else None
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    api = httpx.Client(base_url=args.backend, timeout=15)
    viewport = {"width": 1600, "height": 900}

    try:
        if servers:
            servers.start_backend()
            servers.start_frontend()
        results.add("Backend starts and /api/health responds", api.get("/api/health").json()["data"]["status"] == "ok")
        results.add("Frontend dev server responds", wait_port(args.frontend, 30))

        async with async_playwright() as pw:
            launch = {"headless": True, "args": CHROME_ARGS}
            if args.chrome:
                launch["executable_path"] = args.chrome
            browser = await pw.chromium.launch(**launch)
            context = await browser.new_context(viewport=viewport, device_scale_factor=1)
            page = await context.new_page()

            def on_console(message):
                if message.type == "error" and not any(s in message.text for s in IGNORED_CONSOLE):
                    target = outage_errors if phase["name"] == "outage" else console_errors
                    target.append(f"console.error: {message.text}")

            page.on("console", on_console)
            page.on("pageerror", lambda exc: console_errors.append(f"pageerror: {exc}"))

            async def visit(path: str, settle: float = 2.5):
                await page.goto(args.frontend + path, wait_until="domcontentloaded")
                await page.wait_for_load_state("networkidle")
                await page.wait_for_timeout(int(settle * 1000))

            async def redact():
                # Privacy: blur drop-downs that list this computer's network interfaces / IP addresses,
                # so screenshots never reveal details of the machine that produced them.
                await page.evaluate(
                    """() => {
                        const ip = /\\b(\\d{1,3}\\.){3}\\d{1,3}\\b|fe80::|system default/i;
                        document.querySelectorAll('select').forEach((sel) => {
                            const text = Array.from(sel.options).map((o) => o.text).join(' ');
                            if (ip.test(text)) sel.style.filter = 'blur(6px)';
                        });
                    }"""
                )

            async def shot(name: str):
                await redact()
                await page.screenshot(path=str(shots / f"{name}.png"))

            async def body_text() -> str:
                return await page.inner_text("body")

            # 1. Idle state — nothing is faked
            await visit("/", 3)
            text = await body_text()
            overview = api.get("/api/dashboard/overview", params={"mode": "SIMULATION"}).json()["data"]
            results.add("Overview loads in IDLE state with real (zero) metrics",
                        "IDLE" in text.upper() and overview["totals"]["packets_analyzed"] == 0,
                        f"packets_analyzed={overview['totals']['packets_analyzed']}")
            results.add("WebSocket connects (System health shows Connected)", "Connected" in text)
            await shot("01_overview_idle")

            for path, name in (("/threats/history", "threat_history"), ("/devices", "device_inventory"), ("/analytics", "traffic_analytics")):
                await visit(path)
                results.add(f"{name.replace('_', ' ').title()} page shows an empty state before any data",
                            bool(re.search(r"no (alerts|devices|data|traffic)", (await body_text()), re.I)))

            # 2. Simulation Lab → RUN DEMO SCENARIO
            await visit("/simulation")
            await shot("02_simulation_lab_idle")
            if args.speed != 1.0:
                api.put("/api/settings", json={"simulation": {"speed": args.speed}})
            await page.get_by_role("button", name=re.compile("RUN DEMO SCENARIO", re.I)).click()
            await page.wait_for_timeout(2500)
            status = api.get("/api/monitoring/status").json()["data"]
            results.add("RUN DEMO SCENARIO starts a SIMULATION session", status["state"] == "SIMULATION" and status["simulation"]["scenario"] == "mixed")
            results.add("Top bar shows the SIMULATION mode badge", "SIMULATION" in (await body_text()))
            await page.wait_for_timeout(22000)
            await shot("03_simulation_lab_running")

            await visit("/", 4)
            await shot("04_overview_simulation")
            overview = api.get("/api/dashboard/overview", params={"mode": "SIMULATION"}).json()["data"]
            results.add("Dashboard metrics are populated from the running simulation",
                        overview["totals"]["packets_analyzed"] > 0 and overview["totals"]["alerts_total"] > 0,
                        f"packets={overview['totals']['packets_analyzed']} alerts={overview['totals']['alerts_total']}")

            await visit("/network", 4)
            await shot("05_live_network_topology")
            canvas = page.locator("canvas").first
            box = await canvas.bounding_box()
            if box:
                await page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
                await page.wait_for_timeout(1500)
            await shot("06_live_network_node_selected")

            # wait for the scenario to finish
            deadline = time.time() + 150 / max(args.speed, 0.25)
            result = None
            while time.time() < deadline:
                result = api.get("/api/simulation/status").json()["data"].get("last_result")
                if result and result.get("scenario") == "mixed":
                    break
                await asyncio.sleep(2)
            results.add("Demo scenario completes and every expected threat type is detected",
                        bool(result) and result.get("outcome") == "completed" and not result.get("missing"),
                        json.dumps({k: result.get(k) for k in ("detected", "missing", "alerts_triggered")}) if result else "no result")
            await visit("/simulation", 2)
            await shot("07_simulation_lab_completed")

            await visit("/threats/intel", 3)
            await shot("08_threat_intelligence")

            # 3. Threat management
            await visit("/threats/history", 3)
            await shot("09_threat_history")
            rows = page.locator("table tbody tr")
            results.add("Threat history lists persisted alerts", await rows.count() > 0, f"rows on page: {await rows.count()}")
            await rows.first.click()
            await page.wait_for_timeout(1500)
            await shot("10_threat_detail_evidence")
            drawer_text = await body_text()
            results.add("Alert detail shows evidence, risk-score breakdown and recommended actions",
                        bool(re.search(r"recommend", drawer_text, re.I)) and bool(re.search(r"factor", drawer_text, re.I)))
            first_id = api.get("/api/threats", params={"page_size": 1}).json()["data"][0]["id"]
            dialog = page.get_by_role("dialog").last
            ack = dialog.get_by_role("button", name=re.compile(r"^\s*Acknowledge\s*$", re.I))
            if await ack.count():
                await ack.first.click()
                await page.wait_for_timeout(1500)
            note_box = dialog.locator("textarea").first
            if await note_box.count():
                await note_box.fill("E2E check: evidence reviewed; source is the simulated attacker host.")
                await dialog.get_by_role("button", name=re.compile("Save note", re.I)).first.click()
                await page.wait_for_timeout(1500)
            detail = api.get(f"/api/threats/{first_id}").json()["data"]
            results.add("Acknowledge + investigation note are saved to the database",
                        detail["status"] == "ACKNOWLEDGED" and any("E2E check" in n["text"] for n in detail["notes"]),
                        f"status={detail['status']} notes={detail['notes_count']}")
            await shot("11_threat_acknowledged_note")
            await page.keyboard.press("Escape")
            await page.wait_for_timeout(500)

            search = page.get_by_placeholder("e.g. 10.0.0.66")
            if await search.count():
                await search.fill("10.0.0.66")
                await page.wait_for_timeout(2000)
                texts = await rows.all_inner_texts()
                results.add("Search by IP filters the threat history",
                            bool(texts) and all("10.0.0.66" in t for t in texts), f"{len(texts)} rows")
                await shot("12_threat_history_search")

            # 4. Devices
            await visit("/devices", 3)
            await shot("13_device_inventory")
            web = page.locator("table tbody tr").filter(has_text="web-srv-01")
            if await web.count():
                await web.first.click()
                await page.wait_for_timeout(2000)
                await shot("14_device_detail")
                results.add("Device inventory shows inferred device details", "web-srv-01" in (await body_text()))
            await page.keyboard.press("Escape")

            # 5. Analytics
            await visit("/analytics", 4)
            await shot("15_traffic_analytics")
            analytics = api.get("/api/analytics/traffic", params={"range": "1h"}).json()["data"]
            results.add("Traffic analytics has stored data", analytics["has_data"], f"packets={analytics['totals']['packets']}")

            # 6. Reports
            await visit("/reports", 2)
            before = api.get("/api/reports").json()["meta"]["total"]
            generate = page.get_by_role("button", name=re.compile(r"Generate", re.I))
            if await generate.count():
                await generate.first.click()
                await page.wait_for_timeout(5000)
            after = api.get("/api/reports").json()
            results.add("PDF report is generated from the UI", after["meta"]["total"] > before, f"reports={after['meta']['total']}")
            if after["data"]:
                pdf = api.get(after["data"][0]["download_url"])
                results.add("Report PDF downloads", pdf.status_code == 200 and pdf.content.startswith(b"%PDF"), f"{len(pdf.content)} bytes")
            csv_response = api.get("/api/export/threats.csv")
            results.add("CSV export works", csv_response.status_code == 200 and csv_response.text.startswith("id,"),
                        f"{len(csv_response.text.splitlines()) - 1} rows")
            await shot("16_reports")

            # 7. Settings
            await visit("/settings", 2)
            await shot("17_settings")
            detection = page.get_by_role("tab", name=re.compile("Detection", re.I))
            if await detection.count():
                await detection.first.click()
                await page.wait_for_timeout(1000)
                await shot("18_settings_detection_thresholds")

            # 8. Stop the simulation from the UI
            await visit("/simulation", 2)
            await page.get_by_role("button", name=re.compile("STOP SIMULATION", re.I)).click()
            await page.wait_for_timeout(3000)
            results.add("STOP SIMULATION ends the session", api.get("/api/monitoring/status").json()["data"]["state"] == "IDLE")

            # 9. Live capture without privileges is handled honestly
            await visit("/network", 3)
            caps = api.get("/api/network/interfaces").json()["data"]["capture"]
            text = await body_text()
            if caps["available"]:
                results.add("Live capture available on this machine", True, "capture privileges present")
            else:
                results.add("Missing capture permission is explained with a simulation fallback",
                            bool(re.search(r"not available", text, re.I)) and bool(re.search(r"simulation", text, re.I)), caps["reason"])
            await shot("19_live_capture_unavailable")

            # 10. Backend disconnection and recovery
            if servers:
                await visit("/", 2)
                phase["name"] = "outage"
                servers.stop_backend()
                await page.wait_for_timeout(14000)
                text = await body_text()
                results.add("Dashboard shows the backend as offline when it stops",
                            bool(re.search(r"offline|disconnected|reconnecting", text, re.I)))
                await shot("20_backend_offline")
                servers.start_backend()
                await page.wait_for_timeout(16000)
                text = await body_text()
                results.add("Dashboard reconnects automatically when the backend returns",
                            "Operational" in text and "Connected" in text)
                phase["name"] = "normal"
                after_restart = api.get("/api/threats").json()["meta"]["total"]
                results.add("Threat history is still there after the backend restart", after_restart > 0, f"alerts={after_restart}")

            # 11. Classic theme (original NetSentinel look)
            api.put("/api/settings", json={"ui": {"theme": "classic"}})
            await visit("/", 4)
            await shot("21_classic_theme")
            api.put("/api/settings", json={"ui": {"theme": "navy"}})

            await browser.close()
    except Exception as exc:  # record unexpected failures instead of crashing silently
        results.add("E2E run completed without an unexpected exception", False, repr(exc))
    finally:
        if servers:
            servers.stop_all()

    results.add("No browser console errors during normal operation", not console_errors, f"{len(console_errors)} error(s)")
    payload = {
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "browser": "Headless Chrome (software WebGL)",
        "viewport": f"{viewport['width']}x{viewport['height']}",
        "checks": results.checks,
        "console_errors": console_errors,
        "console_errors_during_intentional_outage": outage_errors,
        "passed": sum(1 for c in results.checks if c["passed"]),
        "failed": sum(1 for c in results.checks if not c["passed"]),
    }
    Path(args.results).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\n{payload['passed']} passed, {payload['failed']} failed — results in {args.results}")
    return 0 if payload["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
