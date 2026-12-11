"""
NetSentinel Pro — collect real test results into docs/test_results.json and docs/TEST_REPORT.md.

Inputs (all produced by actually running the checks):
  docs/test-results/backend-junit.xml        pytest --junitxml (Python version recorded inside)
  docs/test-results/backend-py312-junit.xml  same suite under Python 3.12 (optional)
  docs/test-results/frontend-junit.xml       vitest --reporter=junit (optional)
  docs/test-results/e2e_results.json         browser end-to-end checks (optional)
  docs/test-results/live_capture_selftest.log real passive capture self-test output (optional)
  docs/test-results/frontend_build.log / frontend_lint.log (optional)

Nothing is invented: missing inputs are reported as "not run".
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "docs" / "test-results"


def scrub_junit(path: Path) -> None:
    """Remove machine-identifying attributes (host name) that pytest writes into JUnit XML."""
    text = path.read_text(encoding="utf-8", errors="replace")
    cleaned = re.sub(r'hostname="[^"]*"', 'hostname="test-machine"', text)
    if cleaned != text:
        path.write_text(cleaned, encoding="utf-8")


def junit_summary(path: Path) -> dict | None:
    if not path.is_file():
        return None
    scrub_junit(path)
    tree = ET.parse(path)
    root = tree.getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    total = failures = errors = skipped = 0
    duration = 0.0
    cases = []
    for suite in suites:
        for case in suite.iter("testcase"):
            total += 1
            status = "passed"
            if case.find("failure") is not None:
                status, failures = "failed", failures + 1
            elif case.find("error") is not None:
                status, errors = "error", errors + 1
            elif case.find("skipped") is not None:
                status, skipped = "skipped", skipped + 1
            duration += float(case.get("time", 0) or 0)
            cases.append({"name": case.get("name"), "classname": case.get("classname"), "status": status})
    passed = total - failures - errors - skipped
    return {
        "total": total, "passed": passed, "failed": failures + errors, "skipped": skipped,
        "duration_seconds": round(duration, 2), "cases": cases,
    }


def read_text(path: Path) -> str | None:
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None


def scrub_files() -> None:
    """Privacy: replace absolute paths / home directories / host names in every result file."""
    root = str(ROOT)
    patterns = [
        (re.escape(root), "."),
        (r"/(?:usr/local/[^/\s\"']+/)?home/[^/\s\"']+", "~"),
        (r"[A-Za-z]:\\\\Users\\\\[^\\\\\s\"']+", "~"),
        (r'hostname="[^"]*"', 'hostname="test-machine"'),
    ]
    for path in RESULTS.glob("*"):
        if not path.is_file() or path.suffix.lower() not in {".log", ".xml", ".json", ".txt"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        cleaned = text
        for pattern, replacement in patterns:
            cleaned = re.sub(pattern, replacement, cleaned)
        if cleaned != text:
            path.write_text(cleaned, encoding="utf-8")


def main() -> int:
    RESULTS.mkdir(parents=True, exist_ok=True)
    scrub_files()
    data: dict = {"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    data["backend_tests"] = junit_summary(RESULTS / "backend-junit.xml")
    data["backend_tests_python312"] = junit_summary(RESULTS / "backend-py312-junit.xml")
    data["frontend_tests"] = junit_summary(RESULTS / "frontend-junit.xml")
    e2e_path = RESULTS / "e2e_results.json"
    data["e2e"] = json.loads(e2e_path.read_text()) if e2e_path.is_file() else None
    selftest = read_text(RESULTS / "live_capture_selftest.log")
    if selftest:
        match = re.search(r"RESULT: (PASS|FAIL)[^\n]*", selftest)
        packets = re.search(r"Packets analysed\s*:\s*(\d+)", selftest)
        data["live_capture_selftest"] = {
            "result": match.group(1) if match else "UNKNOWN",
            "packets_analysed": int(packets.group(1)) if packets else None,
            "environment": "Linux container (python:3.12-slim, root, isolated network namespace, loopback interface)",
        }
    else:
        data["live_capture_selftest"] = None
    for name in ("frontend_build", "frontend_lint"):
        text = read_text(RESULTS / f"{name}.log")
        data[name] = {"ran": text is not None, "tail": text.strip().splitlines()[-6:] if text else []}
    (ROOT / "docs" / "test_results.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    lines = ["# NetSentinel Pro — Test Report", "",
             f"Generated: {data['generated_at']} (UTC). Every number below comes from an actual test run; "
             "inputs are stored in `docs/test-results/`.", ""]

    def junit_section(title: str, summary: dict | None, command: str):
        lines.append(f"## {title}")
        lines.append("")
        lines.append(f"Command: `{command}`")
        lines.append("")
        if not summary:
            lines.append("_Not run._")
            lines.append("")
            return
        lines.append("| Total | Passed | Failed | Skipped | Duration |")
        lines.append("|---|---|---|---|---|")
        lines.append(f"| {summary['total']} | {summary['passed']} | {summary['failed']} | {summary['skipped']} | {summary['duration_seconds']} s |")
        lines.append("")
        groups: dict[str, list] = {}
        for case in summary["cases"]:
            groups.setdefault(case["classname"] or "tests", []).append(case)
        lines.append("<details><summary>Individual test cases</summary>")
        lines.append("")
        lines.append("| Test module | Test case | Result |")
        lines.append("|---|---|---|")
        for group, cases in groups.items():
            for case in cases:
                lines.append(f"| `{group}` | `{case['name']}` | {case['status']} |")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    junit_section("Backend — automated tests (development Python)", data["backend_tests"], "cd backend && python -m pytest")
    junit_section("Backend — automated tests under Python 3.12", data["backend_tests_python312"],
                  "docker run python:3.12-slim … python -m pytest")
    junit_section("Frontend — unit tests (Vitest)", data["frontend_tests"], "cd frontend && npm test")

    lines.append("## Frontend build and lint")
    lines.append("")
    for name, label in (("frontend_build", "npm run build"), ("frontend_lint", "npm run lint")):
        entry = data[name]
        lines.append(f"**{label}:** " + ("ran — last lines:" if entry["ran"] else "_not run_"))
        if entry["ran"]:
            lines.append("```")
            lines.extend(entry["tail"])
            lines.append("```")
        lines.append("")

    lines.append("## Live passive capture self-test")
    lines.append("")
    st = data["live_capture_selftest"]
    if st:
        lines.append(f"Result: **{st['result']}** — {st['packets_analysed']} real packets analysed. Environment: {st['environment']}.")
        lines.append("Command: `python backend/tools/live_capture_selftest.py` (run it on the Windows laptop with Npcap to verify there).")
    else:
        lines.append("_Not run._")
    lines.append("")

    lines.append("## Browser end-to-end checks")
    lines.append("")
    e2e = data["e2e"]
    if e2e:
        lines.append(f"Browser: {e2e.get('browser')} · Viewport: {e2e.get('viewport')} · Started: {e2e.get('started_at')}")
        lines.append("")
        lines.append("| # | Check | Result | Details |")
        lines.append("|---|---|---|---|")
        for index, check in enumerate(e2e.get("checks", []), start=1):
            details = str(check.get("details", "")).replace("|", "\\|")[:160]
            lines.append(f"| {index} | {check['name']} | {'PASS' if check['passed'] else 'FAIL'} | {details} |")
        lines.append("")
        errors = e2e.get("console_errors", [])
        lines.append(f"Browser console errors during normal operation: **{len(errors)}**")
        for err in errors[:20]:
            lines.append(f"- `{err[:200]}`")
        outage = e2e.get("console_errors_during_intentional_outage", [])
        if outage:
            lines.append("")
            lines.append(f"Expected browser network errors while the backend was deliberately stopped (disconnection test): {len(outage)} "
                         "(WebSocket handshake failures / 502 from the dev-server proxy; the dashboard showed *Backend offline* and recovered automatically).")
        lines.append("")
    else:
        lines.append("_Not run._")
        lines.append("")

    lines.append("## Not verified in this environment")
    lines.append("")
    lines.append("- Windows `.bat` scripts and Npcap capture were not executed (development machine runs Linux); run "
                 "`RUN_PROJECT.bat` and `backend\\tools\\live_capture_selftest.py` once on the Windows laptop.")
    lines.append("- Node.js 25 was not available here; the frontend was built and tested with the Node.js version recorded in the build log.")
    lines.append("")
    (ROOT / "docs" / "TEST_REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print("wrote docs/test_results.json and docs/TEST_REPORT.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
