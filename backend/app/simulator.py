"""
NetSentinel Pro — Network Traffic Simulator (Simulation Lab)
============================================================

This module **preserves the original NetSentinel simulator** (device pool,
attacker node, message templates, ``get_topology``, ``get_base_connections``
and ``generate_normal_event``) and extends it with:

* :func:`legacy_event_to_network_events` — converts the original high-level
  events (``connection``, ``port_scan_probe``, ``auth_failure`` …) into the
  packet-metadata format used by the detection engine;
* :class:`NormalTrafficGenerator` — realistic background LAN traffic;
* seeded, reproducible attack **scenarios** for the Simulation Lab.

Safety: nothing here sends packets.  Events are synthetic Python objects that
are clearly labelled ``SIMULATION``.  Addresses come from the simulated LAN
(192.168.1.0/24), the original attacker address (10.0.0.66) or IANA
documentation/benchmark ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
198.18.0.0/15) that are never routed on the Internet.
"""

from __future__ import annotations

import random
import string
import time
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .events import NetworkEvent

# ═════════════════════════════════════════════════════════════════════════════
# ORIGINAL NETSENTINEL SIMULATOR (kept unchanged)
# ═════════════════════════════════════════════════════════════════════════════

# ── Device Pool ──────────────────────────────────────────────────────────────
DEVICES = [
    {"id": "node-1",  "ip": "192.168.1.1",   "hostname": "gw-router",       "type": "router",     "role": "Gateway Router"},
    {"id": "node-2",  "ip": "192.168.1.10",  "hostname": "web-srv-01",      "type": "server",     "role": "Web Server"},
    {"id": "node-3",  "ip": "192.168.1.11",  "hostname": "db-primary",      "type": "server",     "role": "Database Primary"},
    {"id": "node-4",  "ip": "192.168.1.12",  "hostname": "api-gateway",     "type": "server",     "role": "API Gateway"},
    {"id": "node-5",  "ip": "192.168.1.20",  "hostname": "dev-laptop-mk",   "type": "workstation", "role": "Developer Workstation"},
    {"id": "node-6",  "ip": "192.168.1.21",  "hostname": "dev-laptop-sr",   "type": "workstation", "role": "Developer Workstation"},
    {"id": "node-7",  "ip": "192.168.1.30",  "hostname": "nas-backup",      "type": "storage",    "role": "NAS Backup"},
    {"id": "node-8",  "ip": "192.168.1.40",  "hostname": "print-srv",       "type": "iot",        "role": "Print Server"},
    {"id": "node-9",  "ip": "192.168.1.41",  "hostname": "iot-thermostat",  "type": "iot",        "role": "IoT Thermostat"},
    {"id": "node-10", "ip": "192.168.1.50",  "hostname": "vpn-endpoint",    "type": "server",     "role": "VPN Endpoint"},
    {"id": "node-11", "ip": "192.168.1.51",  "hostname": "mail-srv",        "type": "server",     "role": "Mail Server"},
    {"id": "node-12", "ip": "192.168.1.60",  "hostname": "monitoring-agent", "type": "server",    "role": "Monitoring Agent"},
]

# The attacker node — only appears when an attack scenario runs
ATTACKER_NODE = {
    "id": "node-99",
    "ip": "10.0.0.66",
    "hostname": "unknown-external",
    "type": "external",
    "role": "Unknown External Host",
}

COMMON_PORTS = [22, 53, 80, 443, 993, 3306, 5432, 8080, 8443]

NORMAL_EVENT_TYPES = [
    "heartbeat",
    "connection",
    "data_transfer",
    "dns_lookup",
    "auth_success",
]

NORMAL_MESSAGES = {
    "heartbeat": [
        "Heartbeat OK — latency {latency}ms",
        "Keep-alive acknowledged — {latency}ms RTT",
        "Health check passed",
    ],
    "connection": [
        "TCP connection established on port {port}",
        "TLS handshake completed on port {port}",
        "Session opened on port {port}",
    ],
    "data_transfer": [
        "Transferred {size}KB outbound on port {port}",
        "Received {size}KB inbound on port {port}",
        "Streaming {size}KB via port {port}",
    ],
    "dns_lookup": [
        "DNS resolved {domain}",
        "DNS query for {domain} — cached",
        "Reverse DNS lookup completed",
    ],
    "auth_success": [
        "SSH authentication successful",
        "Login session established",
        "API key validated",
    ],
}

SAMPLE_DOMAINS = [
    "api.internal.local",
    "cdn.assets.net",
    "updates.vendor.io",
    "telemetry.monitoring.local",
    "ntp.pool.org",
]


def get_topology():
    """Return the initial network topology for the frontend."""
    return [
        {
            "id": d["id"],
            "ip": d["ip"],
            "hostname": d["hostname"],
            "type": d["type"],
            "role": d["role"],
        }
        for d in DEVICES
    ]


def get_base_connections():
    """Return a set of default connections between devices."""
    return [
        {"source": "node-1", "target": "node-2"},   # router → web server
        {"source": "node-1", "target": "node-4"},   # router → api gateway
        {"source": "node-1", "target": "node-10"},  # router → vpn
        {"source": "node-2", "target": "node-3"},   # web → db
        {"source": "node-4", "target": "node-3"},   # api → db
        {"source": "node-4", "target": "node-2"},   # api → web
        {"source": "node-5", "target": "node-1"},   # dev laptop → router
        {"source": "node-6", "target": "node-1"},   # dev laptop → router
        {"source": "node-5", "target": "node-2"},   # dev → web server
        {"source": "node-6", "target": "node-4"},   # dev → api gateway
        {"source": "node-7", "target": "node-3"},   # nas → db
        {"source": "node-7", "target": "node-1"},   # nas → router
        {"source": "node-8", "target": "node-1"},   # print → router
        {"source": "node-9", "target": "node-1"},   # iot → router
        {"source": "node-11", "target": "node-1"},  # mail → router
        {"source": "node-12", "target": "node-2"},  # monitoring → web
        {"source": "node-12", "target": "node-3"},  # monitoring → db
        {"source": "node-12", "target": "node-4"},  # monitoring → api
    ]


def generate_normal_event():
    """Generate a single normal network event (original high-level format)."""
    event_type = random.choice(NORMAL_EVENT_TYPES)
    source = random.choice(DEVICES)
    # Pick a target that isn't the source
    target = random.choice([d for d in DEVICES if d["id"] != source["id"]])
    port = random.choice(COMMON_PORTS)

    # Build message
    msg_template = random.choice(NORMAL_MESSAGES[event_type])
    message = msg_template.format(
        latency=random.randint(1, 45),
        port=port,
        size=random.randint(1, 2048),
        domain=random.choice(SAMPLE_DOMAINS),
    )

    return {
        "type": "network_event",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_node": source["id"],
        "source_ip": source["ip"],
        "source_hostname": source["hostname"],
        "target_node": target["id"],
        "target_ip": target["ip"],
        "target_hostname": target["hostname"],
        "event_type": event_type,
        "port": port,
        "threat": False,
        "severity": "none",
        "message": message,
    }


# ═════════════════════════════════════════════════════════════════════════════
# NETSENTINEL PRO EXTENSIONS
# ═════════════════════════════════════════════════════════════════════════════

#: The simulated LAN is the "internal" network in SIMULATION mode, so the
#: original attacker 10.0.0.66 ("unknown-external") is outside it.
SIM_INTERNAL_NETWORKS = ["192.168.1.0/24"]

_TYPE_MAP = {
    "router": "router",
    "server": "server",
    "workstation": "client",
    "storage": "server",
    "iot": "client",
    "external": "unknown",
}

#: Simulated external hosts (documentation address ranges only).
EXTERNAL_HOSTS = [
    {"ip": "203.0.113.10", "hostname": "cdn-edge.example", "type": "server", "role": "External CDN (simulated)"},
    {"ip": "203.0.113.123", "hostname": "ntp.example", "type": "server", "role": "External NTP server (simulated)"},
    {"ip": "198.51.100.10", "hostname": "mail-relay.example", "type": "server", "role": "External mail relay (simulated)"},
    {"ip": "203.0.113.50", "hostname": "upload-host.example", "type": "unknown", "role": "External upload destination (simulated)"},
    {"ip": "198.51.100.23", "hostname": "ext-host-23.example", "type": "unknown", "role": "External host on uncommon port (simulated)"},
]

_BY_HOSTNAME = {d["hostname"]: d for d in DEVICES}
ROUTER = _BY_HOSTNAME["gw-router"]["ip"]
WEB = _BY_HOSTNAME["web-srv-01"]["ip"]
DB = _BY_HOSTNAME["db-primary"]["ip"]
API = _BY_HOSTNAME["api-gateway"]["ip"]
NAS = _BY_HOSTNAME["nas-backup"]["ip"]
THERMOSTAT = _BY_HOSTNAME["iot-thermostat"]["ip"]
MAIL = _BY_HOSTNAME["mail-srv"]["ip"]
MONITOR = _BY_HOSTNAME["monitoring-agent"]["ip"]
DEV_SR = _BY_HOSTNAME["dev-laptop-sr"]["ip"]
ATTACKER = ATTACKER_NODE["ip"]
CDN = "203.0.113.10"
NTP = "203.0.113.123"
MAIL_RELAY = "198.51.100.10"
UPLOAD_HOST = "203.0.113.50"
BEACON_HOST = "198.51.100.23"


def sim_profiles() -> list[dict]:
    """Device profiles (hostname / type / basis) for the simulated network."""
    profiles = [
        {
            "ip": d["ip"],
            "hostname": d["hostname"],
            "device_type": _TYPE_MAP.get(d["type"], "unknown"),
            "type_basis": f"Simulated device role: {d['role']}",
        }
        for d in DEVICES
    ]
    profiles.append(
        {
            "ip": ATTACKER_NODE["ip"],
            "hostname": ATTACKER_NODE["hostname"],
            "device_type": "unknown",
            "type_basis": f"Simulated device role: {ATTACKER_NODE['role']}",
        }
    )
    for host in EXTERNAL_HOSTS:
        profiles.append(
            {
                "ip": host["ip"],
                "hostname": host["hostname"],
                "device_type": host["type"],
                "type_basis": f"Simulated device role: {host['role']}",
            }
        )
    return profiles


# ── packet-metadata builders ────────────────────────────────────────────────
def _tcp(ts, src, sport, dst, dport, flags, size, info="", **extra) -> NetworkEvent:
    return NetworkEvent(
        ts=ts, mode="SIMULATION", protocol="TCP", src_ip=src, dst_ip=dst, src_port=sport,
        dst_port=dport, size=size, tcp_flags=flags, info=info, **extra,
    )


def _handshake(ts, src, sport, dst, dport) -> list[NetworkEvent]:
    return [
        _tcp(ts, src, sport, dst, dport, "S", 66),
        _tcp(ts + 0.001, dst, dport, src, sport, "SA", 66),
        _tcp(ts + 0.002, src, sport, dst, dport, "A", 54),
    ]


def _dns(ts, client, resolver, qname, rcode=0, qtype="A") -> list[NetworkEvent]:
    sport = 53000 + (zlib.crc32(qname.encode()) % 12000)
    query = NetworkEvent(
        ts=ts, mode="SIMULATION", protocol="DNS", src_ip=client, dst_ip=resolver, src_port=sport,
        dst_port=53, size=60 + len(qname), dns_query=qname, dns_qtype=qtype, transport="UDP",
    )
    response = NetworkEvent(
        ts=ts + 0.004, mode="SIMULATION", protocol="DNS", src_ip=resolver, dst_ip=client, src_port=53,
        dst_port=sport, size=90 + len(qname), dns_query=qname, dns_qtype=qtype, dns_is_response=True,
        dns_rcode=rcode, transport="UDP",
    )
    return [query, response]


def _icmp(ts, src, dst, icmp_type, size=98) -> NetworkEvent:
    return NetworkEvent(
        ts=ts, mode="SIMULATION", protocol="ICMP", src_ip=src, dst_ip=dst, size=size,
        icmp_type=icmp_type, icmp_code=0,
    )


def _ephemeral(rng: random.Random) -> int:
    return rng.randint(49152, 65535)


def _random_label(rng: random.Random, length: int) -> str:
    alphabet = string.ascii_lowercase + "234567"
    return "".join(rng.choice(alphabet) for _ in range(length))


# ── conversion of the ORIGINAL event format ─────────────────────────────────
_legacy_rng = random.Random(1234)


def legacy_event_to_network_events(
    event: dict, mode: str = "SIMULATION", ts: float | None = None, session_id: int | None = None
) -> list[NetworkEvent]:
    """Convert an original NetSentinel event (as sent by ``simulate_attack.py``)."""
    ts = ts or time.time()
    event_type = (event.get("event_type") or "").strip()
    src = event.get("source_ip") or None
    dst = event.get("target_ip") or None
    port = int(event.get("port") or 0) or None
    message = (event.get("message") or "")[:200]
    sport = _ephemeral(_legacy_rng)

    if event_type == "port_scan_probe":
        events = [_tcp(ts, src, sport, dst, port or 0, "S", 60, message)]
    elif event_type == "connection":
        events = _handshake(ts, src, sport, dst, port or 443)
        events[0].info = message
    elif event_type == "auth_failure":
        service_port = port or 22
        events = _handshake(ts, src, sport, dst, service_port)
        events.append(
            NetworkEvent(
                ts=ts + 0.01, mode=mode, protocol="TCP", src_ip=src, dst_ip=dst, src_port=sport,
                dst_port=service_port, kind="auth_failure", service="SSH" if service_port == 22 else None,
                info=message or "Authentication failed",
            )
        )
    elif event_type == "auth_success":
        events = [
            NetworkEvent(
                ts=ts, mode=mode, protocol="TCP", src_ip=src, dst_ip=dst, src_port=sport, dst_port=port or 22,
                kind="auth_success", service="SSH" if (port or 22) == 22 else None, info=message or "Login OK",
            )
        ]
    elif event_type == "data_transfer":
        size_kb = event.get("size_kb")
        nbytes = int(float(size_kb) * 1000) if size_kb else _legacy_rng.randint(1, 2048) * 1000
        events = [
            NetworkEvent(
                ts=ts, mode=mode, protocol="TCP", src_ip=src, dst_ip=dst, src_port=sport, dst_port=port or 443,
                kind="transfer", transfer_bytes=nbytes, info=message,
            )
        ]
    elif event_type == "dns_lookup":
        domain = next((d for d in SAMPLE_DOMAINS if d in message), SAMPLE_DOMAINS[0])
        events = _dns(ts, src, dst or ROUTER, domain)
    elif event_type == "heartbeat":
        events = [_icmp(ts, src, dst, 8), _icmp(ts + 0.002, dst, src, 0)]
    else:
        events = [_tcp(ts, src, sport, dst, port or 0, "PA", 120, message)]

    for ev in events:
        ev.mode = mode
        ev.session_id = session_id
        ev.scenario = ev.scenario or "legacy_inject"
    return events


# ── normal background traffic ───────────────────────────────────────────────
class NormalTrafficGenerator:
    """Steady, realistic LAN traffic that must NOT trigger alerts with default thresholds."""

    #: (activity, weight) — about 6 activities per second at speed 1.0
    ACTIVITIES = [
        ("web", 0.30),
        ("api_db", 0.18),
        ("dns", 0.20),
        ("outbound_https", 0.12),
        ("icmp_check", 0.06),
        ("ntp", 0.04),
        ("backup", 0.04),
        ("mail", 0.02),
        ("ssh_login", 0.02),
        ("iot_telemetry", 0.01),
    ]
    ACTIVITIES_PER_SECOND = 6.0

    def __init__(self, rng: random.Random):
        self.rng = rng
        self.workstations = [d["ip"] for d in DEVICES if d["type"] in ("workstation",)]
        self.clients = [d["ip"] for d in DEVICES if d["type"] in ("workstation", "iot")]
        self.all_ips = [d["ip"] for d in DEVICES]
        self._names = [a for a, _ in self.ACTIVITIES]
        self._weights = [w for _, w in self.ACTIVITIES]
        self._db_pool: dict[tuple[str, int], int] = {}   # persistent (pooled) database connections
        self._ping_targets = [ip for ip in self.all_ips if ip != MONITOR]
        self._ping_index = 0

    def tick(self, now: float, dt: float) -> list[NetworkEvent]:
        expected = self.ACTIVITIES_PER_SECOND * dt
        count = int(expected)
        if self.rng.random() < expected - count:
            count += 1
        events: list[NetworkEvent] = []
        for i in range(count):
            activity = self.rng.choices(self._names, weights=self._weights)[0]
            events.extend(getattr(self, f"_{activity}")(now + i * 0.003))
        return events

    # each activity returns a short, complete conversation
    def _session(self, ts, src, dst, dport, up=(1, 3), down=(1, 4), down_size=(400, 1460)) -> list[NetworkEvent]:
        rng = self.rng
        sport = _ephemeral(rng)
        events = _handshake(ts, src, sport, dst, dport)
        t = ts + 0.003
        for _ in range(rng.randint(*up)):
            events.append(_tcp(t, src, sport, dst, dport, "PA", rng.randint(120, 900)))
            t += 0.001
        for _ in range(rng.randint(*down)):
            events.append(_tcp(t, dst, dport, src, sport, "PA", rng.randint(*down_size)))
            t += 0.001
        events.append(_tcp(t, src, sport, dst, dport, "FA", 54))
        events.append(_tcp(t + 0.001, dst, dport, src, sport, "FA", 54))
        return events

    def _web(self, ts):
        return self._session(ts, self.rng.choice(self.clients), self.rng.choice([WEB, API]), self.rng.choice([443, 443, 80]))

    def _api_db(self, ts):
        # Application servers use connection pools: queries reuse long-lived TCP connections,
        # so repeated SYNs to the database port (a brute-force indicator) do not occur.
        rng = self.rng
        src, port = rng.choice([(API, 5432), (WEB, 3306), (WEB, 5432)])
        events: list[NetworkEvent] = []
        sport = self._db_pool.get((src, port))
        if sport is None or rng.random() < 0.01:
            sport = _ephemeral(rng)
            self._db_pool[(src, port)] = sport
            events.extend(_handshake(ts, src, sport, DB, port))
        t = ts + 0.003
        for _ in range(rng.randint(1, 2)):
            events.append(_tcp(t, src, sport, DB, port, "PA", rng.randint(90, 600)))
            t += 0.001
        for _ in range(rng.randint(1, 3)):
            events.append(_tcp(t, DB, port, src, sport, "PA", rng.randint(200, 1460)))
            t += 0.001
        return events

    def _dns(self, ts):
        return _dns(ts, self.rng.choice(self.all_ips[1:]), ROUTER, self.rng.choice(SAMPLE_DOMAINS))

    def _outbound_https(self, ts):
        return self._session(ts, self.rng.choice(self.workstations), CDN, 443, down=(2, 6))

    def _icmp_check(self, ts):
        # The monitoring agent pings devices one after another (round robin), slowly.
        target = self._ping_targets[self._ping_index % len(self._ping_targets)]
        self._ping_index += 1
        return [_icmp(ts, MONITOR, target, 8), _icmp(ts + 0.002, target, MONITOR, 0)]

    def _ntp(self, ts):
        src = self.rng.choice(self.all_ips)
        sport = _ephemeral(self.rng)
        return [
            NetworkEvent(ts=ts, mode="SIMULATION", protocol="UDP", src_ip=src, dst_ip=NTP, src_port=sport, dst_port=123, size=90),
            NetworkEvent(ts=ts + 0.02, mode="SIMULATION", protocol="UDP", src_ip=NTP, dst_ip=src, src_port=123, dst_port=sport, size=90),
        ]

    def _backup(self, ts):
        # internal backup traffic: database → NAS (rsync), larger segments, stays inside the LAN
        return self._session(ts, DB, NAS, 873, up=(2, 4), down=(1, 1), down_size=(54, 120))

    def _mail(self, ts):
        return self._session(ts, MAIL, MAIL_RELAY, 25, up=(1, 3), down=(1, 2))

    def _ssh_login(self, ts):
        src = self.rng.choice(self.workstations)
        events = self._session(ts, src, WEB, 22, up=(1, 2), down=(1, 2))
        events.insert(
            3,
            NetworkEvent(
                ts=ts + 0.0025, mode="SIMULATION", protocol="TCP", src_ip=src, dst_ip=WEB, src_port=events[0].src_port,
                dst_port=22, kind="auth_success", service="SSH", info="Simulated SSH log: authentication successful",
            ),
        )
        return events

    def _iot_telemetry(self, ts):
        return self._session(ts, THERMOSTAT, CDN, 443, up=(1, 1), down=(1, 1), down_size=(80, 200))


# ── scenario definitions ────────────────────────────────────────────────────
@dataclass(frozen=True)
class ScenarioInfo:
    id: str
    name: str
    description: str
    expected: tuple[str, ...]
    continuous: bool = False
    duration_seconds: float | None = None
    phases: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "duration_seconds": self.duration_seconds,
            "expected_detections": list(self.expected),
            "continuous": self.continuous,
            "phases": list(self.phases),
        }


SCENARIOS: dict[str, ScenarioInfo] = {
    s.id: s
    for s in [
        ScenarioInfo(
            "normal",
            "Normal network activity",
            "Steady background traffic in the simulated office LAN: web and API sessions, database queries, "
            "DNS lookups, health-check pings, NTP, mail and backups. Should not trigger alerts.",
            (),
            continuous=True,
            phases=("Background traffic",),
        ),
        ScenarioInfo(
            "port_scan",
            "Port scan pattern",
            "Host 10.0.0.66 (outside the simulated LAN) sends TCP SYN probes to 20 ports on web-srv-01 "
            "(192.168.1.10) in ~2.4 s — the original NetSentinel demo attack.",
            ("PORT_SCAN",),
            duration_seconds=10,
            phases=("Baseline", "Port scan", "Cool-down"),
        ),
        ScenarioInfo(
            "brute_force",
            "Repeated connection attempts",
            "10.0.0.66 opens 16 SSH connections to web-srv-01 in ~6 s while a simulated SSH log reports "
            "failed logins for common usernames.",
            ("BRUTE_FORCE",),
            duration_seconds=13,
            phases=("Baseline", "SSH brute-force pattern", "Cool-down"),
        ),
        ScenarioInfo(
            "suspicious_outbound",
            "Unusual outbound traffic",
            "nas-backup uploads ~60 MB to an external host (203.0.113.50) in 8 s, then iot-thermostat opens "
            "repeated connections to 198.51.100.23 on uncommon port 4444 (beacon-like).",
            ("SUSPICIOUS_OUTBOUND",),
            duration_seconds=23,
            phases=("Baseline", "Large outbound transfer", "Beacon-like connections", "Cool-down"),
        ),
        ScenarioInfo(
            "syn_flood",
            "SYN flood indicators",
            "~780 TCP SYN packets from spoofed benchmark-range addresses (198.18.0.0/15) hit web-srv-01:80 in "
            "3 s; handshakes are never completed.",
            ("SYN_FLOOD",),
            duration_seconds=10,
            phases=("Baseline", "SYN flood", "Cool-down"),
        ),
        ScenarioInfo(
            "dns_anomaly",
            "DNS anomaly patterns",
            "dev-laptop-sr sends 90 queries with long random sub-domains of tunnel-test.example, followed by "
            "25 look-ups of non-existent domains (NXDOMAIN).",
            ("DNS_ANOMALY",),
            duration_seconds=15,
            phases=("Baseline", "Long random sub-domains", "NXDOMAIN burst", "Cool-down"),
        ),
        ScenarioInfo(
            "icmp_anomaly",
            "ICMP sweep & burst",
            "10.0.0.66 pings 30 addresses of the simulated LAN (host discovery) and then floods gw-router with "
            "200 echo requests in 3 s.",
            ("ICMP_ANOMALY",),
            duration_seconds=13,
            phases=("Baseline", "ICMP sweep", "ICMP burst", "Cool-down"),
        ),
        ScenarioInfo(
            "mixed",
            "Full demo — mixed suspicious activity",
            "The guided RUN DEMO SCENARIO: baseline traffic followed by a port scan, SSH brute-force pattern, "
            "large outbound transfer and beaconing, SYN flood, DNS anomalies and an ICMP sweep/burst.",
            ("PORT_SCAN", "BRUTE_FORCE", "SUSPICIOUS_OUTBOUND", "SYN_FLOOD", "DNS_ANOMALY", "ICMP_ANOMALY"),
            duration_seconds=70,
            phases=(
                "Baseline", "Port scan", "SSH brute-force pattern", "Large outbound transfer",
                "Beacon-like connections", "SYN flood", "Long random sub-domains", "NXDOMAIN burst",
                "ICMP sweep", "ICMP burst", "Cool-down",
            ),
        ),
    ]
}


class ScenarioStopped(Exception):
    """Raised inside a scenario when the operator stops the simulation."""


class ScenarioContext:
    """API available to scenario phases (implemented by the simulation controller)."""

    def __init__(self, rng: random.Random, emit, sleep, set_phase):
        self.rng = rng
        self.emit = emit            # async (list[NetworkEvent]) -> None
        self.sleep = sleep          # async (seconds) -> None, speed adjusted
        self.set_phase = set_phase  # (name) -> None

    @staticmethod
    def now() -> float:
        return time.time()


# Attack phases (each is an async function taking a ScenarioContext) ────────
async def phase_port_scan(ctx: ScenarioContext) -> None:
    ctx.set_phase("Port scan")
    ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 3389, 5432, 8080, 8443, 1433, 5900, 6379]
    open_ports = {22, 80, 443}
    for port in ports:
        ts = ctx.now()
        sport = _ephemeral(ctx.rng)
        events = [_tcp(ts, ATTACKER, sport, WEB, port, "S", 60, f"SYN probe to port {port}")]
        if port in open_ports:
            events.append(_tcp(ts + 0.002, WEB, port, ATTACKER, sport, "SA", 60))
            events.append(_tcp(ts + 0.003, ATTACKER, sport, WEB, port, "R", 54))
        else:
            events.append(_tcp(ts + 0.002, WEB, port, ATTACKER, sport, "RA", 54))
        await ctx.emit(events)
        await ctx.sleep(0.12)


async def phase_brute_force(ctx: ScenarioContext) -> None:
    ctx.set_phase("SSH brute-force pattern")
    usernames = ["root", "admin", "deploy", "ubuntu", "postgres", "www-data", "git", "backup"]
    for attempt in range(16):
        ts = ctx.now()
        sport = _ephemeral(ctx.rng)
        user = usernames[attempt % len(usernames)]
        events = _handshake(ts, ATTACKER, sport, WEB, 22)
        events.append(_tcp(ts + 0.004, ATTACKER, sport, WEB, 22, "PA", 180))
        events.append(_tcp(ts + 0.005, WEB, 22, ATTACKER, sport, "PA", 120))
        events.append(
            NetworkEvent(
                ts=ts + 0.006, mode="SIMULATION", protocol="TCP", src_ip=ATTACKER, dst_ip=WEB, src_port=sport,
                dst_port=22, kind="auth_failure", service="SSH",
                info=f"Simulated SSH log: authentication failed for user '{user}' (attempt {attempt + 1})",
            )
        )
        events.append(_tcp(ts + 0.007, WEB, 22, ATTACKER, sport, "FA", 54))
        await ctx.emit(events)
        await ctx.sleep(0.35)


async def phase_large_upload(ctx: ScenarioContext) -> None:
    ctx.set_phase("Large outbound transfer")
    sport = _ephemeral(ctx.rng)
    await ctx.emit(_handshake(ctx.now(), NAS, sport, UPLOAD_HOST, 443))
    segment = 65_160  # TSO-sized segments, as seen on a sending host
    for _ in range(160):  # 160 × 6 segments ≈ 62.6 MB in ~8 s
        ts = ctx.now()
        events = [_tcp(ts + i * 0.001, NAS, sport, UPLOAD_HOST, 443, "PA", segment) for i in range(6)]
        events.append(_tcp(ts + 0.007, UPLOAD_HOST, 443, NAS, sport, "A", 54))
        await ctx.emit(events)
        await ctx.sleep(0.05)
    await ctx.emit([_tcp(ctx.now(), NAS, sport, UPLOAD_HOST, 443, "FA", 54)])


async def phase_beacon(ctx: ScenarioContext) -> None:
    ctx.set_phase("Beacon-like connections")
    for _ in range(24):
        ts = ctx.now()
        sport = _ephemeral(ctx.rng)
        events = _handshake(ts, THERMOSTAT, sport, BEACON_HOST, 4444)
        events.append(_tcp(ts + 0.004, THERMOSTAT, sport, BEACON_HOST, 4444, "PA", 310))
        events.append(_tcp(ts + 0.006, BEACON_HOST, 4444, THERMOSTAT, sport, "PA", 96))
        events.append(_tcp(ts + 0.008, THERMOSTAT, sport, BEACON_HOST, 4444, "FA", 54))
        await ctx.emit(events)
        await ctx.sleep(0.3)


async def phase_syn_flood(ctx: ScenarioContext) -> None:
    ctx.set_phase("SYN flood")
    for _ in range(60):  # 60 × 13 SYNs ≈ 780 SYNs in ~3 s
        ts = ctx.now()
        events = []
        for i in range(13):
            src = f"198.{18 + ctx.rng.randint(0, 1)}.{ctx.rng.randint(0, 255)}.{ctx.rng.randint(1, 254)}"
            sport = _ephemeral(ctx.rng)
            events.append(_tcp(ts + i * 0.0005, src, sport, WEB, 80, "S", 60))
            if ctx.rng.random() < 0.25:
                events.append(_tcp(ts + i * 0.0005 + 0.0002, WEB, 80, src, sport, "SA", 60))
        await ctx.emit(events)
        await ctx.sleep(0.05)


async def phase_dns_tunnel(ctx: ScenarioContext) -> None:
    ctx.set_phase("Long random sub-domains")
    for _ in range(90):
        qname = f"{_random_label(ctx.rng, 52)}.{_random_label(ctx.rng, 6)}.tunnel-test.example"
        await ctx.emit(_dns(ctx.now(), DEV_SR, ROUTER, qname, qtype="TXT"))
        await ctx.sleep(0.06)


async def phase_nxdomain(ctx: ScenarioContext) -> None:
    ctx.set_phase("NXDOMAIN burst")
    for _ in range(25):
        qname = f"{_random_label(ctx.rng, 12)}.example"
        await ctx.emit(_dns(ctx.now(), DEV_SR, ROUTER, qname, rcode=3))
        await ctx.sleep(0.12)


async def phase_icmp_sweep(ctx: ScenarioContext) -> None:
    ctx.set_phase("ICMP sweep")
    existing = {d["ip"] for d in DEVICES}
    for host in range(1, 61, 2):
        target = f"192.168.1.{host}"
        ts = ctx.now()
        events = [_icmp(ts, ATTACKER, target, 8)]
        if target in existing:
            events.append(_icmp(ts + 0.002, target, ATTACKER, 0))
        await ctx.emit(events)
        await ctx.sleep(0.08)


async def phase_icmp_burst(ctx: ScenarioContext) -> None:
    ctx.set_phase("ICMP burst")
    for _ in range(50):  # 50 × 4 = 200 echo requests in ~3 s
        ts = ctx.now()
        events = []
        for i in range(4):
            events.append(_icmp(ts + i * 0.002, ATTACKER, ROUTER, 8, size=1042))
            events.append(_icmp(ts + i * 0.002 + 0.001, ROUTER, ATTACKER, 0, size=1042))
        await ctx.emit(events)
        await ctx.sleep(0.06)


async def _baseline(ctx: ScenarioContext, seconds: float, name: str = "Baseline") -> None:
    ctx.set_phase(name)
    await ctx.sleep(seconds)


_SINGLE = {
    "port_scan": [phase_port_scan],
    "brute_force": [phase_brute_force],
    "suspicious_outbound": [phase_large_upload, phase_beacon],
    "syn_flood": [phase_syn_flood],
    "dns_anomaly": [phase_dns_tunnel, phase_nxdomain],
    "icmp_anomaly": [phase_icmp_sweep, phase_icmp_burst],
}


async def run_attack_scenario(scenario_id: str, ctx: ScenarioContext) -> None:
    """Run the attack phases of a scenario (background traffic runs separately)."""
    if scenario_id == "normal":
        return
    if scenario_id == "mixed":
        await _baseline(ctx, 5)
        groups = ["port_scan", "brute_force", "suspicious_outbound", "syn_flood", "dns_anomaly", "icmp_anomaly"]
        for index, group in enumerate(groups):
            for phase in _SINGLE[group]:
                await phase(ctx)
            if index < len(groups) - 1:
                await _baseline(ctx, 3, "Pause")
        await _baseline(ctx, 4, "Cool-down")
        return
    phases = _SINGLE.get(scenario_id)
    if phases is None:
        raise ValueError(f"Unknown scenario: {scenario_id}")
    await _baseline(ctx, 4)
    for phase in phases:
        await phase(ctx)
    await _baseline(ctx, 3, "Cool-down")
