"""Packet parser tests with crafted Scapy packets (offline — nothing is sent on any network)."""

import pytest

scapy = pytest.importorskip("scapy")

from scapy.layers.dns import DNS, DNSQR  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402

from app.capture import BPF_PRESETS, LiveCapture, detect_capabilities, list_interfaces, parse_packet  # noqa: E402


def test_tcp_syn_metadata():
    pkt = Ether() / IP(src="192.168.1.20", dst="192.168.1.10") / TCP(sport=51544, dport=443, flags="S")
    ev = parse_packet(pkt)
    assert (ev.protocol, ev.src_ip, ev.dst_ip, ev.src_port, ev.dst_port, ev.tcp_flags) == (
        "TCP", "192.168.1.20", "192.168.1.10", 51544, 443, "S",
    )
    assert ev.is_syn and ev.size == len(pkt) and ev.mode == "LIVE"


def test_payload_is_never_kept():
    secret = b"POST /login user=admin&password=SuperSecret123"
    pkt = Ether() / IP(src="192.168.1.20", dst="203.0.113.5") / TCP(sport=50000, dport=80, flags="PA") / Raw(load=secret)
    ev = parse_packet(pkt)
    dumped = repr(ev) + str(ev.summary("x")) + str(ev.record())
    assert "SuperSecret123" not in dumped and "password" not in dumped
    assert ev.size == len(pkt)


def test_dns_query_and_nxdomain_response():
    query = Ether() / IP(src="192.168.1.21", dst="192.168.1.1") / UDP(sport=53001, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.org", qtype="A"))
    ev = parse_packet(query)
    assert ev.protocol == "DNS" and ev.transport == "UDP"
    assert ev.dns_query == "example.org" and ev.dns_qtype == "A" and ev.dns_is_response is False
    response = Ether() / IP(src="192.168.1.1", dst="192.168.1.21") / UDP(sport=53, dport=53001) / DNS(
        qr=1, rcode=3, qd=DNSQR(qname="doesnotexist.example")
    )
    ev = parse_packet(response)
    assert ev.dns_is_response is True and ev.dns_rcode == 3


def test_icmp_and_icmpv6_echo():
    ev = parse_packet(Ether() / IP(src="10.0.0.66", dst="192.168.1.1") / ICMP(type=8))
    assert ev.protocol == "ICMP" and ev.icmp_type == 8 and ev.is_icmp_echo_request
    ev6 = parse_packet(Ether() / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest())
    assert ev6.protocol == "ICMP" and ev6.icmp_type == 128


def test_non_ip_frames_are_counted_as_other():
    ev = parse_packet(Ether() / ARP(psrc="192.168.1.5", pdst="192.168.1.1"))
    assert ev.protocol == "OTHER" and ev.src_ip is None


def test_only_safe_filter_presets_exist():
    assert set(BPF_PRESETS) == {"all", "ip", "tcp", "udp", "dns", "icmp"}


def test_capability_detection_reports_a_reason_when_unavailable():
    caps = detect_capabilities()
    assert set(caps) >= {"available", "reason", "help", "platform", "privileged"}
    if not caps["available"]:
        assert caps["reason"] and caps["help"]


def test_interface_listing_never_raises():
    listing = list_interfaces()
    assert "interfaces" in listing and isinstance(listing["interfaces"], list)


def test_loopback_duplicates_are_dropped_but_real_repeats_are_kept():
    capture = LiveCapture()
    capture.dedupe = True
    first = Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=40000, dport=8000, flags="S")
    first.time = 1000.0
    duplicate = first.copy()
    duplicate.time = 1000.0002
    later = first.copy()
    later.time = 1001.0
    for packet in (first, duplicate, later):
        capture._on_packet(packet)
    assert capture.packets_captured == 2 and len(capture.drain()) == 2
