"""
NetSentinel Pro — live capture self-test
========================================

Checks that *real* passive capture works on this computer, end to end:

1. starts a private backend instance on 127.0.0.1 (temporary database),
2. starts live monitoring on the chosen interface (default: the loopback adapter),
3. generates a little traffic to that backend itself (HTTP requests to localhost),
4. verifies that packets were captured, analysed and stored, then stops capture.

Only your own computer's loopback traffic is involved. Capture privileges are
required (Npcap on Windows — the "Npcap Loopback Adapter" is installed by default —
or root / CAP_NET_RAW on Linux).

Usage::

    python tools/live_capture_selftest.py                       # loopback adapter
    python tools/live_capture_selftest.py --interface "Wi-Fi"   # any interface name from the dashboard
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402
import uvicorn  # noqa: E402

from app.config import load_settings  # noqa: E402
from app.main import create_app  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--interface", help="interface name (default: loopback adapter)")
    parser.add_argument("--port", type=int, default=8765, help="temporary backend port (default 8765)")
    parser.add_argument("--filter", default="all", choices=["all", "ip", "tcp", "udp", "dns", "icmp"])
    args = parser.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="netsentinel-selftest-"))
    settings = load_settings(
        port=args.port, data_dir=tmp, db_path=tmp / "selftest.db", reports_dir=tmp / "reports",
        log_dir=tmp / "logs", serve_frontend=False, log_level="WARNING",
    )
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=args.port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{args.port}"
    passed = False
    try:
        with httpx.Client(timeout=10) as client:
            for _ in range(100):
                try:
                    if client.get(f"{base}/api/health").status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            listing = client.get(f"{base}/api/network/interfaces").json()["data"]
            caps = listing["capture"]
            print(f"Platform: {caps['platform']}  Scapy: {caps['scapy_version']}  capture available: {caps['available']}")
            if not caps["available"]:
                print(f"Capture unavailable: {caps['reason']}\nHelp: {caps['help']}")
                return 2
            names = [i["name"] for i in listing["interfaces"]]
            loopbacks = [i["name"] for i in listing["interfaces"] if i["is_loopback"]]
            interface = args.interface or (loopbacks[0] if loopbacks else listing["default_interface"])
            print(f"Interfaces: {names}\nUsing interface: {interface}")
            started = client.post(
                f"{base}/api/monitoring/start",
                json={"interface": interface, "filter_preset": args.filter, "authorized": True},
            )
            if started.status_code != 200:
                error = started.json()["error"]
                print(f"Could not start capture: {error['code']} — {error['message']}")
                if error.get("details"):
                    print(f"Help: {error['details'].get('help')}")
                return 3
            print("Capture started; generating local traffic …")
            for _ in range(40):
                # "Connection: close" forces a new TCP connection (SYN handshake) for every request
                client.get(f"{base}/api/health", headers={"Connection": "close"})
                time.sleep(0.05)
            time.sleep(3)
            stats = client.get(f"{base}/api/traffic/statistics", params={"mode": "LIVE"}).json()["data"]
            live = client.get(f"{base}/api/monitoring/status").json()["data"]["live"]
            client.post(f"{base}/api/monitoring/stop")
            devices = client.get(f"{base}/api/devices", params={"mode": "LIVE"}).json()
            events = client.get(f"{base}/api/events", params={"mode": "LIVE", "page_size": 3}).json()
            sessions = client.get(f"{base}/api/sessions", params={"mode": "LIVE"}).json()["data"]
            print(f"Packets captured by sniffer : {live['packets_captured']}")
            print(f"Packets analysed            : {stats['packets_total']}  ({stats['bytes_total']} bytes)")
            print(f"Protocol distribution       : {stats['protocols']}")
            print(f"Top sources                 : {[s['ip'] for s in stats['top_sources'][:5]]}")
            print(f"Devices stored              : {devices['meta']['total']}")
            print(f"Network events stored       : {events['meta']['total']}")
            for event in events["data"]:
                print(f"   e.g. {event['timestamp']} {event['info']}")
            print(f"Session                     : #{sessions[0]['id']} {sessions[0]['status']} on {sessions[0]['interface']}")
            passed = stats["packets_total"] > 0 and events["meta"]["total"] > 0 and sessions[0]["status"] == "STOPPED"
    finally:
        server.should_exit = True
        thread.join(10)
    print("RESULT:", "PASS — live passive capture works" if passed else "FAIL — no packets were analysed")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
