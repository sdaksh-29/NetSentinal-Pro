#!/usr/bin/env python3
"""
NetSentinel — Attack Simulator (CLI)
====================================

Injects *synthetic* attack event sequences into the backend so the detection
engine can be demonstrated live.  Nothing is sent to any real host: the events
are posted to the local NetSentinel backend, which labels them SIMULATION.

Usage:
    python simulate_attack.py                       # Default: port scan (original behaviour)
    python simulate_attack.py --type brute_force    # Brute-force attack
    python simulate_attack.py --type both           # Both attacks sequentially (original)
    python simulate_attack.py --type exfil          # Large outbound transfer (data-exfiltration indicator)
    python simulate_attack.py --type all            # Port scan + brute force + exfiltration
    python simulate_attack.py --scenario mixed      # Run a Simulation Lab scenario through the API
    python simulate_attack.py --host http://127.0.0.1:8000

The /inject endpoint only accepts requests from this computer (localhost).
"""

import argparse
import asyncio
import sys
from datetime import datetime, timezone

import httpx

# ── Configuration ────────────────────────────────────────────────────────────
DEFAULT_BACKEND = "http://127.0.0.1:8000"

ATTACKER = {
    "id": "node-99",
    "ip": "10.0.0.66",
    "hostname": "unknown-external",
}

# Target the web server for maximum visual impact
TARGET = {
    "id": "node-2",
    "ip": "192.168.1.10",
    "hostname": "web-srv-01",
}

# Internal host and external (documentation-range) destination for the exfiltration demo
EXFIL_SOURCE = {"id": "node-7", "ip": "192.168.1.30", "hostname": "nas-backup"}
EXFIL_DESTINATION = {"id": "ext-50", "ip": "203.0.113.50", "hostname": "upload-host.example"}

# Ports to "scan" during a port scan attack
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 3389, 5432, 8080, 8443]

SCENARIOS = ["normal", "port_scan", "brute_force", "suspicious_outbound", "syn_flood", "dns_anomaly", "icmp_anomaly", "mixed"]


# ── Helpers ──────────────────────────────────────────────────────────────────
def timestamp():
    return datetime.now(timezone.utc).isoformat()


def make_event(event_type: str, port: int = 0, message: str = "", source=None, target=None, **extra) -> dict:
    source = source or ATTACKER
    target = target or TARGET
    event = {
        "type": "network_event",
        "timestamp": timestamp(),
        "source_node": source["id"],
        "source_ip": source["ip"],
        "source_hostname": source["hostname"],
        "target_node": target["id"],
        "target_ip": target["ip"],
        "target_hostname": target["hostname"],
        "event_type": event_type,
        "port": port,
        "threat": False,  # Let the detector decide
        "severity": "none",
        "message": message,
    }
    event.update(extra)
    return event


async def post_event(client: httpx.AsyncClient, backend: str, event: dict) -> bool:
    try:
        resp = await client.post(f"{backend}/inject", json=event)
    except httpx.HTTPError as exc:
        print(f"  \033[91m✗ request failed: {exc}\033[0m")
        return False
    if resp.status_code != 200:
        print(f"  \033[91m✗ backend answered {resp.status_code}: {resp.text[:160]}\033[0m")
        return False
    return True


# ── Attack Sequences ────────────────────────────────────────────────────────
async def port_scan_attack(client: httpx.AsyncClient, backend: str):
    """Simulate a port scan: rapid connection attempts to many distinct ports."""
    print("\n\033[91m╔══════════════════════════════════════════════════╗\033[0m")
    print("\033[91m║  ⚠  LAUNCHING PORT SCAN ATTACK (SIMULATED)      ║\033[0m")
    print(f"\033[91m║  Source: {ATTACKER['ip']:>15}  (external)          ║\033[0m")
    print(f"\033[91m║  Target: {TARGET['ip']:>15}  ({TARGET['hostname']})     ║\033[0m")
    print(f"\033[91m║  Ports:  {len(SCAN_PORTS)} sequential probes               ║\033[0m")
    print("\033[91m╚══════════════════════════════════════════════════╝\033[0m\n")

    for i, port in enumerate(SCAN_PORTS):
        event = make_event(event_type="port_scan_probe", port=port, message=f"SYN probe to port {port} — no response")
        status = "✓" if await post_event(client, backend, event) else "✗"
        print(f"  [{status}] Probe {i+1:>2}/{len(SCAN_PORTS)} → port {port}")
        await asyncio.sleep(0.12)  # Fast but not instant — feels realistic

    print("\n\033[91m  ◆ Port scan sequence complete — check dashboard\033[0m\n")


async def brute_force_attack(client: httpx.AsyncClient, backend: str):
    """Simulate a brute-force login attack: rapid failed auth attempts."""
    print("\n\033[91m╔══════════════════════════════════════════════════╗\033[0m")
    print("\033[91m║  ⚠  LAUNCHING BRUTE FORCE ATTACK (SIMULATED)    ║\033[0m")
    print(f"\033[91m║  Source: {ATTACKER['ip']:>15}  (external)          ║\033[0m")
    print(f"\033[91m║  Target: {TARGET['ip']:>15}  ({TARGET['hostname']})     ║\033[0m")
    print("\033[91m║  Method: SSH auth (port 22)                      ║\033[0m")
    print("\033[91m╚══════════════════════════════════════════════════╝\033[0m\n")

    attempts = 8
    usernames = ["root", "admin", "deploy", "ubuntu", "postgres", "www-data", "git", "backup"]

    for i in range(attempts):
        event = make_event(
            event_type="auth_failure",
            port=22,
            message=f"Simulated SSH log: auth failed — user '{usernames[i]}' — attempt {i+1}",
        )
        status = "✓" if await post_event(client, backend, event) else "✗"
        print(f"  [{status}] Auth attempt {i+1:>2}/{attempts} — user '{usernames[i]}' — DENIED")
        await asyncio.sleep(0.3)  # Slightly slower than port scan

    print("\n\033[91m  ◆ Brute force sequence complete — check dashboard\033[0m\n")


async def exfil_attack(client: httpx.AsyncClient, backend: str):
    """Simulate an abnormally large outbound transfer (data-exfiltration *indicator*)."""
    print("\n\033[93m╔══════════════════════════════════════════════════╗\033[0m")
    print("\033[93m║  ⚠  SIMULATING LARGE OUTBOUND TRANSFER           ║\033[0m")
    print(f"\033[93m║  Source: {EXFIL_SOURCE['ip']:>15}  ({EXFIL_SOURCE['hostname']})      ║\033[0m")
    print(f"\033[93m║  Dest:   {EXFIL_DESTINATION['ip']:>15}  (documentation IP) ║\033[0m")
    print("\033[93m╚══════════════════════════════════════════════════╝\033[0m\n")
    event = make_event(
        event_type="data_transfer",
        port=443,
        message="Simulated upload of 75 MB",
        source=EXFIL_SOURCE,
        target=EXFIL_DESTINATION,
        size_kb=75_000,
    )
    status = "✓" if await post_event(client, backend, event) else "✗"
    print(f"  [{status}] 75 MB transfer {EXFIL_SOURCE['ip']} → {EXFIL_DESTINATION['ip']}:443")
    print("\n\033[93m  ◆ Transfer injected — check dashboard\033[0m\n")


async def run_scenario(client: httpx.AsyncClient, backend: str, scenario: str, speed: float):
    """Start a Simulation Lab scenario through the NetSentinel Pro API."""
    resp = await client.post(f"{backend}/api/simulation/start", json={"scenario": scenario, "speed": speed})
    body = resp.json()
    if resp.status_code != 200:
        print(f"  \033[91m✗ {body.get('error', {}).get('message', resp.text)}\033[0m")
        return
    sim = body["data"]["simulation"]
    print(f"  \033[92m✓ Scenario '{sim['scenario_name']}' started in session #{sim['session_id']}\033[0m")
    print("    Watch the dashboard (Simulation Lab / Overview). Stop it there or with --stop.")


# ── Main ─────────────────────────────────────────────────────────────────────
async def main():
    parser = argparse.ArgumentParser(
        description="NetSentinel Attack Simulator — inject synthetic attacks for demo (localhost only)",
    )
    parser.add_argument(
        "--type",
        choices=["port_scan", "brute_force", "both", "exfil", "all"],
        default="port_scan",
        help="Type of attack to simulate via /inject (default: port_scan)",
    )
    parser.add_argument("--scenario", choices=SCENARIOS, help="Run a Simulation Lab scenario via the API instead")
    parser.add_argument("--speed", type=float, default=1.0, help="Scenario speed 0.25-5 (with --scenario)")
    parser.add_argument("--stop", action="store_true", help="Stop the running simulation and exit")
    parser.add_argument("--host", default=DEFAULT_BACKEND, help=f"Backend URL (default: {DEFAULT_BACKEND})")
    args = parser.parse_args()

    print("by Abhinav")
    print("  _   _ _____ _____ ____  _____ _   _ _____ ___ _   _ _____ _     ")
    print(" | \\ | | ____|_   _/ ___|| ____| \\ | |_   _|_ _| \\ | | ____| |    ")
    print(" |  \\| |  _|   | | \\___ \\|  _| |  \\| | | |  | ||  \\| |  _| | |    ")
    print(" | |\\  | |___  | |  ___) | |___| |\\  | | |  | || |\\  | |___| |___ ")
    print(" |_| \\_|_____| |_| |____/|_____|_| \\_| |_| |___|_| \\_|_____|_____|")
    print("by Abhinav")
    print(f"  Attack Simulator (synthetic events only) — connecting to {args.host}")

    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            health = await client.get(f"{args.host}/health")
            data = health.json()
            print(f"  Backend status: \033[92m{data['status']}\033[0m — {data.get('clients', 0)} client(s) connected — state {data.get('state', '?')}\n")
        except Exception as e:
            print(f"\n  \033[91m✗ Cannot reach backend at {args.host}\033[0m")
            print(f"    Error: {e}")
            print("    Make sure the backend is running: python run.py  (or START_BACKEND.bat on Windows)\n")
            sys.exit(1)

        if args.stop:
            await client.post(f"{args.host}/api/simulation/stop")
            print("  \033[92m✓ Simulation stopped\033[0m\n")
            return
        if args.scenario:
            await run_scenario(client, args.host, args.scenario, args.speed)
            return

        if args.type == "port_scan":
            await port_scan_attack(client, args.host)
        elif args.type == "brute_force":
            await brute_force_attack(client, args.host)
        elif args.type == "exfil":
            await exfil_attack(client, args.host)
        elif args.type in ("both", "all"):
            await port_scan_attack(client, args.host)
            print("  Waiting 3 seconds before next attack...\n")
            await asyncio.sleep(3)
            await brute_force_attack(client, args.host)
            if args.type == "all":
                print("  Waiting 3 seconds before next attack...\n")
                await asyncio.sleep(3)
                await exfil_attack(client, args.host)

    print("  \033[92m✓ Simulation complete\033[0m\n")


if __name__ == "__main__":
    if sys.platform == "win32":  # enable ANSI colours / UTF-8 box characters on Windows consoles
        try:
            import os

            os.system("")
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    asyncio.run(main())
