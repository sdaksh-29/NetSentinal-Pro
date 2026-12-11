"""
NetSentinel Pro — detection rule catalogue.

Each rule has a transparent description, default thresholds (editable from
Settings → Detection), a base risk score and defensive recommendations.
Placeholders ``{src}``, ``{dst}``, ``{port}`` and ``{service}`` in the
recommendations are filled in when an alert is created.
"""

from __future__ import annotations

from dataclasses import dataclass, field

THREAT_TYPES = {
    "PORT_SCAN": "Port scan",
    "BRUTE_FORCE": "Brute-force pattern",
    "SUSPICIOUS_OUTBOUND": "Suspicious outbound traffic",
    "SYN_FLOOD": "SYN flood indicators",
    "ICMP_ANOMALY": "ICMP anomaly",
    "DNS_ANOMALY": "DNS anomaly",
}

MODULES = {
    "A": "Port scanning",
    "B": "Brute-force patterns",
    "C": "Suspicious outbound / exfiltration indicators",
    "D": "SYN flood indicators",
    "E": "ICMP anomalies",
    "F": "DNS anomalies",
}

#: Ports of services that perform authentication (brute-force module).
AUTH_SERVICE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP",
    389: "LDAP", 445: "SMB", 587: "SMTP submission", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1433: "MS SQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC",
}

#: Destination ports that are common for legitimate outbound traffic.
COMMON_OUTBOUND_PORTS = {
    20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 500, 587, 853, 993, 995,
    1194, 3478, 3479, 3480, 3481, 4500, 5222, 5223, 5228, 8080, 8443, 19302,
    19303, 19304, 19305, 19306, 19307, 19308, 19309, 51820,
}


@dataclass(frozen=True)
class ParamSpec:
    label: str
    type: str  # "int" | "float"
    min: float
    max: float
    unit: str = ""

    def as_dict(self) -> dict:
        return {"label": self.label, "type": self.type, "min": self.min, "max": self.max, "unit": self.unit}


@dataclass(frozen=True)
class RuleDef:
    rule_id: str
    module: str
    threat_type: str
    name: str
    title: str
    description: str
    base_score: int
    params: dict
    param_schema: dict[str, ParamSpec]
    actions: tuple[str, ...] = field(default_factory=tuple)


_WINDOW = lambda default_max=3600: ParamSpec("Time window", "float", 1, default_max, "s")  # noqa: E731

RULE_DEFS: list[RuleDef] = [
    # ── Module A: port scanning ────────────────────────────────────────
    RuleDef(
        rule_id="port_scan.distinct_ports",
        module="A",
        threat_type="PORT_SCAN",
        name="Port scan — many ports on one host",
        title="Port scan pattern detected",
        description=(
            "One source attempted connections (TCP SYN without ACK, or UDP to ports below 1024) "
            "to many different destination ports on the same host within the time window (vertical scan)."
        ),
        base_score=50,
        params={"threshold": 10, "window_seconds": 5.0},
        param_schema={"threshold": ParamSpec("Distinct ports", "int", 2, 1000), "window_seconds": _WINDOW()},
        actions=(
            "Confirm whether {src} is an authorised scanner (for example an IT vulnerability scan).",
            "If unauthorised, block {src} at the firewall or router ACL.",
            "Review the services exposed on {dst} and close ports that are not needed.",
            "Watch for follow-up connection attempts to the ports that responded.",
        ),
    ),
    RuleDef(
        rule_id="port_scan.host_sweep",
        module="A",
        threat_type="PORT_SCAN",
        name="Host sweep — one port across many hosts",
        title="Network sweep pattern detected",
        description=(
            "One source attempted connections to the same port on many internal hosts within the "
            "time window (horizontal scan / service discovery)."
        ),
        base_score=50,
        params={"threshold": 20, "window_seconds": 10.0},
        param_schema={"threshold": ParamSpec("Distinct hosts", "int", 2, 5000), "window_seconds": _WINDOW()},
        actions=(
            "Verify whether {src} is an authorised inventory or monitoring tool.",
            "If unexpected, isolate {src} and check it for malware or misuse.",
            "Restrict access to port {port} with host firewalls or network segmentation.",
        ),
    ),
    # ── Module B: brute-force patterns ─────────────────────────────────
    RuleDef(
        rule_id="brute_force.auth_failures",
        module="B",
        threat_type="BRUTE_FORCE",
        name="Brute force — repeated authentication failures",
        title="Repeated authentication failures",
        description=(
            "Many failed authentication events from one source against one service within the time "
            "window. Requires an authentication event source (the Simulation Lab provides a simulated "
            "SSH log); NetSentinel never reads credentials from network traffic."
        ),
        base_score=55,
        params={"threshold": 5, "window_seconds": 10.0},
        param_schema={"threshold": ParamSpec("Failed attempts", "int", 2, 1000), "window_seconds": _WINDOW()},
        actions=(
            "Review the authentication logs of {service} on {dst}.",
            "Enable account lockout or rate limiting (for example fail2ban) for {service}.",
            "Use key-based authentication or MFA and disable password logins where possible.",
            "Block or rate-limit {src} if the attempts are not legitimate.",
        ),
    ),
    RuleDef(
        rule_id="brute_force.repeated_connections",
        module="B",
        threat_type="BRUTE_FORCE",
        name="Brute-force pattern — repeated connections to a login service",
        title="Repeated connections to an authentication service",
        description=(
            "Many new TCP connections from one source to a login service port (SSH, RDP, FTP, SMB, "
            "databases…) within the time window. Traffic is usually encrypted, so login success or "
            "failure cannot be seen — this is a connection-pattern indicator only."
        ),
        base_score=45,
        params={"threshold": 15, "window_seconds": 60.0},
        param_schema={"threshold": ParamSpec("Connection attempts", "int", 2, 5000), "window_seconds": _WINDOW()},
        actions=(
            "Check the {service} logs on {dst} for failed logins from {src}.",
            "Rate-limit new connections to port {port} and enable lockout policies.",
            "Restrict {service} to trusted networks or a VPN.",
            "Block {src} if the activity is not expected.",
        ),
    ),
    # ── Module C: suspicious outbound / exfiltration indicators ───────
    RuleDef(
        rule_id="exfil.outbound_volume",
        module="C",
        threat_type="SUSPICIOUS_OUTBOUND",
        name="Unusually high outbound volume",
        title="Unusually high outbound traffic volume",
        description=(
            "An internal host sent an unusually large amount of data to external destinations within "
            "the time window. This is an indicator only — backups or cloud sync can be legitimate."
        ),
        base_score=45,
        params={"threshold_mb": 50.0, "window_seconds": 60.0},
        param_schema={"threshold_mb": ParamSpec("Outbound volume", "float", 1, 100000, "MB"), "window_seconds": _WINDOW()},
        actions=(
            "Confirm with the owner of {src} whether a large upload was expected (backup, cloud sync).",
            "Check the ownership and reputation of the destination address(es).",
            "Review proxy or firewall logs to identify the application responsible.",
            "If unexpected, isolate {src} and preserve evidence for investigation.",
        ),
    ),
    RuleDef(
        rule_id="exfil.large_transfer",
        module="C",
        threat_type="SUSPICIOUS_OUTBOUND",
        name="Abnormally large single transfer",
        title="Abnormally large outbound transfer",
        description=(
            "A single outbound flow/transfer from an internal host to an external host exceeded the "
            "size threshold. Indicator only — not confirmed data theft."
        ),
        base_score=45,
        params={"threshold_mb": 50.0},
        param_schema={"threshold_mb": ParamSpec("Transfer size", "float", 1, 100000, "MB")},
        actions=(
            "Verify the transfer from {src} to {dst} with the device owner.",
            "Check the destination {dst} against reputation / threat-intelligence sources.",
            "Inspect data-loss-prevention or proxy logs if available.",
        ),
    ),
    RuleDef(
        rule_id="exfil.destination_fanout",
        module="C",
        threat_type="SUSPICIOUS_OUTBOUND",
        name="Unusual destination pattern (fan-out)",
        title="Unusual number of external destinations",
        description="An internal host contacted an unusually large number of distinct external hosts within the time window.",
        base_score=35,
        params={"threshold": 100, "window_seconds": 60.0},
        param_schema={"threshold": ParamSpec("Distinct external hosts", "int", 5, 100000), "window_seconds": _WINDOW()},
        actions=(
            "Identify the application on {src} responsible for the connections.",
            "Check {src} for malware, peer-to-peer software or misconfiguration.",
            "Consider egress filtering for unexpected destinations.",
        ),
    ),
    RuleDef(
        rule_id="exfil.repeated_unusual_destination",
        module="C",
        threat_type="SUSPICIOUS_OUTBOUND",
        name="Repeated connections to an unusual destination",
        title="Repeated connections to an unusual destination",
        description=(
            "An internal host repeatedly opened connections to the same external host on an uncommon "
            "port (beacon-like pattern). Indicator only."
        ),
        base_score=40,
        params={"threshold": 20, "window_seconds": 300.0},
        param_schema={"threshold": ParamSpec("Connections", "int", 2, 100000), "window_seconds": _WINDOW(86400)},
        actions=(
            "Identify the process on {src} that connects to {dst}:{port}.",
            "Check {dst} against threat-intelligence or reputation services.",
            "Block {dst}:{port} at the firewall if it is not a known business service.",
        ),
    ),
    # ── Module D: SYN flood indicators ─────────────────────────────────
    RuleDef(
        rule_id="syn_flood.syn_rate",
        module="D",
        threat_type="SYN_FLOOD",
        name="SYN flood indicator",
        title="SYN flood indicators",
        description=(
            "A high rate of TCP SYN packets towards one target with mostly incomplete handshakes "
            "(the final ACK is never observed) within the time window."
        ),
        base_score=60,
        params={"threshold": 150, "window_seconds": 5.0, "min_incomplete_ratio": 0.7},
        param_schema={
            "threshold": ParamSpec("SYN packets", "int", 10, 1000000),
            "window_seconds": _WINDOW(600),
            "min_incomplete_ratio": ParamSpec("Min. incomplete handshake ratio", "float", 0, 1),
        },
        actions=(
            "Enable SYN cookies / SYN flood protection on {dst}.",
            "Rate-limit incoming SYN packets at the firewall or router.",
            "If the traffic is volumetric, contact the upstream provider.",
            "Monitor the availability of the services on {dst}.",
        ),
    ),
    # ── Module E: ICMP anomalies ───────────────────────────────────────
    RuleDef(
        rule_id="icmp.rate",
        module="E",
        threat_type="ICMP_ANOMALY",
        name="ICMP burst",
        title="Unusual ICMP packet rate",
        description="One source sent an unusually high number of ICMP packets within the time window.",
        base_score=35,
        params={"threshold": 50, "window_seconds": 5.0},
        param_schema={"threshold": ParamSpec("ICMP packets", "int", 5, 1000000), "window_seconds": _WINDOW()},
        actions=(
            "Rate-limit ICMP echo requests at the network edge.",
            "Check whether {src} runs a monitoring tool or a misconfigured script.",
            "Block {src} if the burst is not expected.",
        ),
    ),
    RuleDef(
        rule_id="icmp.sweep",
        module="E",
        threat_type="ICMP_ANOMALY",
        name="ICMP sweep (host discovery)",
        title="ICMP host-discovery sweep",
        description="One source sent ICMP echo requests to many distinct hosts within the time window.",
        base_score=40,
        params={"threshold": 10, "window_seconds": 10.0},
        param_schema={"threshold": ParamSpec("Distinct hosts", "int", 3, 100000), "window_seconds": _WINDOW()},
        actions=(
            "Verify whether {src} is an authorised network-discovery tool.",
            "Consider blocking ICMP echo requests from untrusted networks.",
            "Watch {src} for follow-up port scanning.",
        ),
    ),
    # ── Module F: DNS anomalies ────────────────────────────────────────
    RuleDef(
        rule_id="dns.query_rate",
        module="F",
        threat_type="DNS_ANOMALY",
        name="High DNS query rate",
        title="Unusually high DNS query rate",
        description="One host sent an unusually high number of DNS queries within the time window.",
        base_score=35,
        params={"threshold": 80, "window_seconds": 10.0},
        param_schema={"threshold": ParamSpec("DNS queries", "int", 5, 1000000), "window_seconds": _WINDOW()},
        actions=(
            "Identify the process on {src} generating the DNS queries.",
            "Check {src} for malware or misconfigured software.",
            "Consider DNS rate limiting on the resolver.",
        ),
    ),
    RuleDef(
        rule_id="dns.long_query",
        module="F",
        threat_type="DNS_ANOMALY",
        name="Excessively long DNS query names",
        title="Excessively long DNS query name",
        description=(
            "A DNS query name exceeded the configured length (or contained a very long label). Long, "
            "random-looking names can indicate DNS tunnelling, but some legitimate services also use "
            "them — verification is required."
        ),
        base_score=40,
        params={"max_length": 80, "max_label_length": 45},
        param_schema={
            "max_length": ParamSpec("Max. name length", "int", 20, 253, "chars"),
            "max_label_length": ParamSpec("Max. label length", "int", 10, 63, "chars"),
        },
        actions=(
            "Review which application on {src} queried the domain.",
            "Long random-looking names can indicate DNS tunnelling — verify before blocking.",
            "Use DNS filtering / RPZ to block the domain if it is confirmed unwanted.",
        ),
    ),
    RuleDef(
        rule_id="dns.unique_subdomains",
        module="F",
        threat_type="DNS_ANOMALY",
        name="Many unique sub-domains",
        title="Repeated unique sub-domain queries",
        description=(
            "One host queried many distinct sub-domains of the same parent domain within the time "
            "window — a pattern consistent with DNS tunnelling or data encoding (not proof)."
        ),
        base_score=45,
        params={"threshold": 25, "window_seconds": 60.0},
        param_schema={"threshold": ParamSpec("Distinct sub-domains", "int", 3, 100000), "window_seconds": _WINDOW()},
        actions=(
            "Inspect {src} for DNS-tunnelling or data-encoding tools.",
            "Check the registration and reputation of the parent domain.",
            "Block the parent domain at the resolver only if it is confirmed malicious.",
        ),
    ),
    RuleDef(
        rule_id="dns.nxdomain_rate",
        module="F",
        threat_type="DNS_ANOMALY",
        name="Repeated NXDOMAIN responses",
        title="High rate of failed DNS lookups (NXDOMAIN)",
        description=(
            "One host received many NXDOMAIN (non-existent domain) responses within the time window — "
            "consistent with domain-generation algorithms or misconfiguration."
        ),
        base_score=35,
        params={"threshold": 20, "window_seconds": 60.0},
        param_schema={"threshold": ParamSpec("NXDOMAIN responses", "int", 3, 100000), "window_seconds": _WINDOW()},
        actions=(
            "Check {src} for malware using domain-generation algorithms or for misconfiguration.",
            "Review the failed domain names listed in the evidence.",
            "Consider sinkholing or blocking suspicious domains at the resolver.",
        ),
    ),
]

RULES_BY_ID: dict[str, RuleDef] = {rule.rule_id: rule for rule in RULE_DEFS}


@dataclass
class RuleConfig:
    """Effective (possibly user-modified) configuration of a rule."""

    rule_id: str
    enabled: bool
    base_score: int
    params: dict

    @property
    def definition(self) -> RuleDef:
        return RULES_BY_ID[self.rule_id]

    def param(self, name: str) -> float:
        value = self.params.get(name)
        if value is None:
            value = self.definition.params[name]
        return value


def default_rule_configs() -> dict[str, RuleConfig]:
    return {
        rule.rule_id: RuleConfig(rule.rule_id, True, rule.base_score, dict(rule.params))
        for rule in RULE_DEFS
    }


def validate_rule_params(rule_id: str, params: dict) -> tuple[dict, list[dict]]:
    """Validate/normalise user supplied params; returns (clean_params, errors)."""
    rule = RULES_BY_ID[rule_id]
    clean: dict = {}
    errors: list[dict] = []
    for name, value in params.items():
        spec = rule.param_schema.get(name)
        field_name = f"rules.{rule_id}.params.{name}"
        if spec is None:
            errors.append({"field": field_name, "message": "unknown parameter"})
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append({"field": field_name, "message": "must be a number"})
            continue
        if spec.type == "int":
            if float(value) != int(value):
                errors.append({"field": field_name, "message": "must be a whole number"})
                continue
            value = int(value)
        else:
            value = float(value)
        if value < spec.min or value > spec.max:
            errors.append({"field": field_name, "message": f"must be between {spec.min:g} and {spec.max:g}"})
            continue
        clean[name] = value
    return clean, errors
