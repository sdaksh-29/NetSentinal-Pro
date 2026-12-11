"""Simulation Lab tests using a virtual clock (fast and deterministic)."""

import asyncio
import random

import pytest

from app.detector import DetectionEngine
from app.netutils import IpClassifier
from app.simulator import (
    SCENARIOS,
    SIM_INTERNAL_NETWORKS,
    NormalTrafficGenerator,
    ScenarioContext,
    legacy_event_to_network_events,
    run_attack_scenario,
)

T0 = 1_700_000_000.0


class VirtualContext(ScenarioContext):
    """Scenario context whose clock only advances when the scenario sleeps."""

    def __init__(self, seed: int):
        self.clock = T0
        self.events = []
        self.phases = []
        super().__init__(random.Random(seed), self._emit, self._sleep, self.phases.append)

    def now(self) -> float:  # type: ignore[override]
        return self.clock

    async def _emit(self, events):
        self.events.extend(events)

    async def _sleep(self, seconds):
        self.clock += seconds


def collect(scenario: str, seed: int = 42) -> VirtualContext:
    ctx = VirtualContext(seed)
    asyncio.run(run_attack_scenario(scenario, ctx))
    return ctx


def detect(events) -> set[str]:
    engine = DetectionEngine(classifier=IpClassifier(SIM_INTERNAL_NETWORKS))
    found = set()
    for ev in sorted(events, key=lambda e: e.ts):
        for finding in engine.process(ev):
            found.add(finding.threat_type)
    return found


def test_normal_background_traffic_raises_no_alerts():
    generator = NormalTrafficGenerator(random.Random(43))
    events = []
    clock = T0
    for _ in range(int(300 / 0.2)):  # five virtual minutes
        events.extend(generator.tick(clock, 0.2))
        clock += 0.2
    assert len(events) > 5000
    assert detect(events) == set()


@pytest.mark.parametrize("scenario", [s for s in SCENARIOS if s != "normal"])
def test_each_scenario_triggers_its_expected_detections(scenario):
    ctx = collect(scenario)
    assert ctx.events, "scenario produced no events"
    assert all(ev.mode == "SIMULATION" for ev in ctx.events)
    assert detect(ctx.events) >= set(SCENARIOS[scenario].expected)


def test_scenarios_are_reproducible_with_the_same_seed():
    def signature(ctx):
        return [(e.protocol, e.src_ip, e.dst_ip, e.src_port, e.dst_port, e.tcp_flags, e.dns_query) for e in ctx.events]

    assert signature(collect("mixed", 7)) == signature(collect("mixed", 7))
    assert signature(collect("syn_flood", 7)) != signature(collect("syn_flood", 8))


def test_simulation_uses_only_reserved_or_lab_addresses():
    ctx = collect("mixed")
    allowed_prefixes = ("192.168.1.", "10.0.0.66", "203.0.113.", "198.51.100.", "198.18.", "198.19.")
    for ev in ctx.events:
        for ip in (ev.src_ip, ev.dst_ip):
            assert ip is None or ip.startswith(allowed_prefixes), ip


def test_legacy_event_conversion_keeps_original_semantics():
    probe = legacy_event_to_network_events({"event_type": "port_scan_probe", "source_ip": "10.0.0.66", "target_ip": "192.168.1.10", "port": 23})
    assert probe[0].protocol == "TCP" and probe[0].is_syn and probe[0].dst_port == 23
    failure = legacy_event_to_network_events({"event_type": "auth_failure", "source_ip": "10.0.0.66", "target_ip": "192.168.1.10", "port": 22})
    assert failure[-1].kind == "auth_failure" and failure[-1].service == "SSH"
    transfer = legacy_event_to_network_events({"event_type": "data_transfer", "source_ip": "192.168.1.30", "target_ip": "203.0.113.50", "size_kb": 60000})
    assert transfer[0].kind == "transfer" and transfer[0].transfer_bytes == 60_000_000
