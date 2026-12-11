"""Unit tests for the rule-based detection engine (deterministic event timestamps)."""

from app.detector import DetectionEngine, ThreatDetector
from app.events import NetworkEvent
from app.netutils import IpClassifier
from app.rules import default_rule_configs

SIM = IpClassifier(["192.168.1.0/24"])
T0 = 1_700_000_000.0


def engine(**overrides):
    rules = default_rule_configs()
    for rule_id, changes in overrides.items():
        for key, value in changes.items():
            if key in ("enabled", "base_score"):
                setattr(rules[rule_id], key, value)
            else:
                rules[rule_id].params[key] = value
    return DetectionEngine(rules, SIM)


def tcp(ts, src, sport, dst, dport, flags, size=60):
    return NetworkEvent(ts=ts, mode="SIMULATION", protocol="TCP", src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, tcp_flags=flags, size=size)


def run(eng, events):
    findings = []
    for ev in events:
        findings.extend(eng.process(ev))
    return findings


def rules_of(findings):
    return [f.rule_id for f in findings]


# ── Module A ────────────────────────────────────────────────────────────────
def test_port_scan_fires_exactly_at_threshold_with_evidence():
    eng = engine()
    nine = [tcp(T0 + i * 0.1, "10.0.0.66", 40000 + i, "192.168.1.10", 20 + i, "S") for i in range(9)]
    assert run(eng, nine) == []
    tenth = run(eng, [tcp(T0 + 1.0, "10.0.0.66", 40010, "192.168.1.10", 3389, "S")])
    assert rules_of(tenth) == ["port_scan.distinct_ports"]
    finding = tenth[0]
    assert finding.observed == 10 and finding.threshold == 10
    assert 3389 in finding.evidence["ports"] and finding.evidence["window_seconds"] == 5.0
    assert finding.src_ip == "10.0.0.66" and finding.dst_ip == "192.168.1.10"


def test_port_scan_escalates_only_when_intensity_doubles():
    eng = engine()
    events = [tcp(T0 + i * 0.1, "10.0.0.66", 40000 + i, "192.168.1.10", 1000 + i, "S") for i in range(25)]
    findings = run(eng, events)
    assert [f.observed for f in findings if f.rule_id == "port_scan.distinct_ports"] == [10, 20]


def test_port_scan_window_expiry_prevents_false_positive():
    eng = engine()
    first = [tcp(T0 + i * 0.1, "10.0.0.66", 40000 + i, "192.168.1.10", 100 + i, "S") for i in range(9)]
    later = [tcp(T0 + 20 + i * 0.1, "10.0.0.66", 41000 + i, "192.168.1.10", 200 + i, "S") for i in range(9)]
    assert run(eng, first + later) == []


def test_server_responses_to_many_ephemeral_ports_are_not_a_scan():
    eng = engine()
    responses = [tcp(T0 + i * 0.05, "192.168.1.10", 443, "192.168.1.20", 50000 + i, "SA") for i in range(50)]
    data = [tcp(T0 + i * 0.05, "192.168.1.10", 443, "192.168.1.20", 50000 + i, "PA", 1400) for i in range(50)]
    assert run(eng, responses + data) == []


def test_host_sweep_detects_one_port_across_many_hosts():
    eng = engine()
    events = [tcp(T0 + i * 0.2, "10.0.0.66", 40000 + i, f"192.168.1.{i + 1}", 445, "S") for i in range(20)]
    findings = run(eng, events)
    sweep = [f for f in findings if f.rule_id == "port_scan.host_sweep"]
    assert len(sweep) == 1 and sweep[0].dst_ip is None and sweep[0].port == 445


# ── Module B ────────────────────────────────────────────────────────────────
def test_auth_failures_trigger_brute_force():
    eng = engine()
    events = [
        NetworkEvent(ts=T0 + i, mode="SIMULATION", protocol="TCP", src_ip="10.0.0.66", dst_ip="192.168.1.10",
                     src_port=50000 + i, dst_port=22, kind="auth_failure", service="SSH", info=f"failed {i}")
        for i in range(5)
    ]
    findings = run(eng, events)
    assert rules_of(findings) == ["brute_force.auth_failures"]
    assert findings[0].evidence["failed_attempts"] == 5
    assert findings[0].evidence["event_source"] == "Simulated SSH authentication log"


def test_repeated_connections_to_login_service_but_not_to_https():
    eng = engine()
    ssh = [tcp(T0 + i * 2, "10.0.0.66", 50000 + i, "192.168.1.10", 22, "S") for i in range(15)]
    https = [tcp(T0 + i * 0.5, "192.168.1.20", 52000 + i, "192.168.1.10", 443, "S") for i in range(40)]
    findings = run(eng, ssh + https)
    assert rules_of(findings) == ["brute_force.repeated_connections"]
    assert "not inspected" in findings[0].evidence["note"]


# ── Module C ────────────────────────────────────────────────────────────────
def test_outbound_volume_and_large_flow():
    eng = engine()
    segments = [tcp(T0 + i * 0.01, "192.168.1.30", 51000, "203.0.113.50", 443, "PA", 65_000) for i in range(800)]
    findings = run(eng, segments)
    assert "exfil.outbound_volume" in rules_of(findings)
    assert "exfil.large_transfer" in rules_of(findings)


def test_internal_transfers_are_not_exfiltration_indicators():
    eng = engine()
    segments = [tcp(T0 + i * 0.01, "192.168.1.11", 51000, "192.168.1.30", 873, "PA", 65_000) for i in range(1000)]
    assert run(eng, segments) == []


def test_legacy_transfer_event_large_transfer():
    eng = engine()
    ev = NetworkEvent(ts=T0, mode="SIMULATION", protocol="TCP", src_ip="192.168.1.30", dst_ip="203.0.113.50",
                      src_port=50000, dst_port=443, kind="transfer", transfer_bytes=75_000_000)
    assert "exfil.large_transfer" in rules_of(eng.process(ev))


def test_repeated_unusual_destination_only_for_uncommon_ports():
    eng = engine()
    beacon = [tcp(T0 + i * 0.3, "192.168.1.41", 50000 + i, "198.51.100.23", 4444, "S") for i in range(20)]
    https = [tcp(T0 + i * 0.3, "192.168.1.41", 52000 + i, "203.0.113.10", 443, "S") for i in range(40)]
    findings = run(eng, beacon + https)
    assert rules_of(findings) == ["exfil.repeated_unusual_destination"]
    assert findings[0].port == 4444


# ── Module D ────────────────────────────────────────────────────────────────
def test_syn_flood_with_incomplete_handshakes():
    eng = engine()
    flood = [tcp(T0 + i * 0.005, f"198.18.{i // 250}.{i % 250 + 1}", 40000 + i, "192.168.1.10", 80, "S") for i in range(150)]
    findings = run(eng, flood)
    assert rules_of(findings) == ["syn_flood.syn_rate"]
    assert findings[0].evidence["incomplete_ratio"] == 1.0
    assert findings[0].context["source_external"] is True


def test_many_completed_handshakes_are_not_a_flood():
    eng = engine()
    events = []
    for i in range(200):
        ts = T0 + i * 0.01
        events += [
            tcp(ts, "192.168.1.20", 40000 + i, "192.168.1.10", 443, "S"),
            tcp(ts + 0.001, "192.168.1.10", 443, "192.168.1.20", 40000 + i, "SA"),
            tcp(ts + 0.002, "192.168.1.20", 40000 + i, "192.168.1.10", 443, "A"),
        ]
    assert "syn_flood.syn_rate" not in rules_of(run(eng, events))


# ── Module E ────────────────────────────────────────────────────────────────
def icmp(ts, src, dst, icmp_type):
    return NetworkEvent(ts=ts, mode="SIMULATION", protocol="ICMP", src_ip=src, dst_ip=dst, icmp_type=icmp_type, size=98)


def test_icmp_burst_and_sweep_attribute_requests_not_replies():
    eng = engine()
    burst = []
    for i in range(50):
        burst.append(icmp(T0 + i * 0.05, "10.0.0.66", "192.168.1.1", 8))
        burst.append(icmp(T0 + i * 0.05 + 0.001, "192.168.1.1", "10.0.0.66", 0))
    findings = run(eng, burst)
    assert rules_of(findings) == ["icmp.rate"] and findings[0].src_ip == "10.0.0.66"
    sweep = [icmp(T0 + 100 + i * 0.2, "10.0.0.66", f"192.168.1.{i + 1}", 8) for i in range(10)]
    assert "icmp.sweep" in rules_of(run(eng, sweep))


# ── Module F ────────────────────────────────────────────────────────────────
def dns(ts, src, qname, response=False, rcode=0):
    return NetworkEvent(ts=ts, mode="SIMULATION", protocol="DNS", src_ip="192.168.1.1" if response else src,
                        dst_ip=src if response else "192.168.1.1", src_port=53 if response else 53001,
                        dst_port=53001 if response else 53, dns_query=qname, dns_qtype="A",
                        dns_is_response=response, dns_rcode=rcode if response else None)


def test_dns_long_query_and_unique_subdomains():
    eng = engine()
    label = "a" * 52
    findings = run(eng, [dns(T0 + i * 0.1, "192.168.1.21", f"{label}{i:03d}.tunnel-test.example") for i in range(25)])
    rules = rules_of(findings)
    assert rules.count("dns.long_query") == 1  # held back for 30 s per parent domain
    assert "dns.unique_subdomains" in rules
    long_query = next(f for f in findings if f.rule_id == "dns.long_query")
    assert long_query.evidence["parent_domain"] == "tunnel-test.example"


def test_dns_query_rate_and_nxdomain():
    eng = engine()
    queries = [dns(T0 + i * 0.05, "192.168.1.21", "cdn.assets.net") for i in range(80)]
    assert "dns.query_rate" in rules_of(run(eng, queries))
    failures = [dns(T0 + 100 + i, "192.168.1.21", f"x{i}.example", response=True, rcode=3) for i in range(20)]
    nx = [f for f in run(eng, failures) if f.rule_id == "dns.nxdomain_rate"]
    assert len(nx) == 1 and nx[0].src_ip == "192.168.1.21"


def test_normal_dns_does_not_alert():
    eng = engine()
    names = ["api.internal.local", "cdn.assets.net", "updates.vendor.io", "ntp.pool.org"]
    events = [dns(T0 + i * 2, "192.168.1.20", names[i % 4]) for i in range(100)]
    assert run(eng, events) == []


# ── configuration ───────────────────────────────────────────────────────────
def test_disabled_rule_and_custom_threshold():
    eng = engine(**{"port_scan.distinct_ports": {"enabled": False}})
    events = [tcp(T0 + i * 0.1, "10.0.0.66", 40000 + i, "192.168.1.10", 100 + i, "S") for i in range(30)]
    assert "port_scan.distinct_ports" not in rules_of(run(eng, events))
    eng = engine(**{"port_scan.distinct_ports": {"threshold": 4}})
    events = [tcp(T0 + i * 0.1, "10.0.0.66", 40000 + i, "192.168.1.10", 100 + i, "S") for i in range(4)]
    assert rules_of(run(eng, events)) == ["port_scan.distinct_ports"]


def test_original_threat_detector_interface_is_preserved():
    detector = ThreatDetector()
    result = None
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 143, 443, 445]):
        result = detector.analyze({
            "event_type": "port_scan_probe", "source_ip": "10.0.0.66", "target_ip": "192.168.1.10",
            "port": port, "source_node": "node-99", "target_node": "node-2",
        })
    assert result is not None
    assert result["threat_type"] == "port_scan" and result["severity"] == "critical"
    assert set(result) == {"threat_type", "severity", "source_node", "target_node", "message", "details"}


def test_topology_only_creates_devices_that_send_traffic():
    from app.topology import TopologyTracker

    topology = TopologyTracker("SIMULATION", SIM)
    # ping sweep of addresses that never answer + one real host that replies
    for i in range(1, 11):
        topology.observe(NetworkEvent(ts=T0 + i, mode="SIMULATION", protocol="ICMP", src_ip="192.168.1.60",
                                      dst_ip=f"192.168.1.{100 + i}", icmp_type=8, size=98))
    topology.observe(NetworkEvent(ts=T0 + 20, mode="SIMULATION", protocol="ICMP", src_ip="192.168.1.1",
                                  dst_ip="192.168.1.60", icmp_type=0, size=98))
    assert set(topology.devices) == {"192.168.1.60", "192.168.1.1"}
    # spoofed external sources sending a single SYN are not promoted to devices
    for i in range(50):
        topology.observe(tcp(T0 + 30 + i * 0.01, f"198.18.0.{i + 1}", 40000 + i, "192.168.1.60", 80, "S"))
    assert not any(ip.startswith("198.18.") for ip in topology.devices)
