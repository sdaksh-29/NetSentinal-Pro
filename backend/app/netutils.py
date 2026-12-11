"""
NetSentinel Pro — networking and time helpers.
"""

from __future__ import annotations

import ipaddress
from datetime import date, datetime, timedelta, timezone

#: Default "internal" (monitored) networks for live capture: RFC 1918 private
#: ranges, link-local and IPv6 unique-local / link-local ranges.
DEFAULT_INTERNAL_NETWORKS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
]

_INTERNAL_CLASSES = {"internal", "loopback"}
_LOCAL_DEST_CLASSES = {"internal", "loopback", "multicast", "broadcast"}


class IpClassifier:
    """Classifies addresses relative to the configured internal networks."""

    def __init__(self, internal_networks: list[str] | None = None):
        self.set_networks(internal_networks or DEFAULT_INTERNAL_NETWORKS)

    def set_networks(self, networks: list[str]) -> None:
        parsed = [ipaddress.ip_network(n, strict=False) for n in networks]
        self._v4 = [n for n in parsed if n.version == 4]
        self._v6 = [n for n in parsed if n.version == 6]
        self.networks = [str(n) for n in parsed]
        self._cache: dict[str, str] = {}

    def classify(self, ip: str | None) -> str:
        """Return internal | external | loopback | multicast | broadcast | unspecified | invalid."""
        if not ip:
            return "invalid"
        cached = self._cache.get(ip)
        if cached is not None:
            return cached
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            result = "invalid"
        else:
            if addr.is_unspecified:
                result = "unspecified"
            elif addr.is_loopback:
                result = "loopback"
            elif addr.is_multicast:
                result = "multicast"
            elif addr.version == 4 and (ip == "255.255.255.255" or ip.endswith(".255")):
                result = "broadcast"
            elif any(addr in net for net in (self._v4 if addr.version == 4 else self._v6)):
                result = "internal"
            else:
                result = "external"
        if len(self._cache) > 50_000:
            self._cache.clear()
        self._cache[ip] = result
        return result

    def is_internal(self, ip: str | None) -> bool:
        return self.classify(ip) in _INTERNAL_CLASSES

    def is_external(self, ip: str | None) -> bool:
        return self.classify(ip) == "external"

    def is_host(self, ip: str | None) -> bool:
        """True for unicast host addresses that should appear as devices."""
        return self.classify(ip) in {"internal", "external", "loopback"}

    def direction(self, src: str | None, dst: str | None) -> str:
        """inbound | outbound | internal | external (relative to the monitored network)."""
        src_internal = self.classify(src) in _INTERNAL_CLASSES
        dst_local = self.classify(dst) in _LOCAL_DEST_CLASSES
        if src_internal and dst_local:
            return "internal"
        if src_internal:
            return "outbound"
        if dst_local:
            return "inbound"
        return "external"


def validate_cidr(value: str) -> str:
    """Normalise a CIDR string or raise ``ValueError``."""
    return str(ipaddress.ip_network(value.strip(), strict=False))


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# ── DNS helpers ─────────────────────────────────────────────────────────────
_MULTI_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "net.in",
    "org.in", "ac.in", "gov.in", "edu.in", "res.in", "co.jp", "ne.jp", "or.jp", "com.br",
    "com.cn", "com.sg", "co.nz", "co.za", "com.mx", "com.tr",
}


def parent_domain(qname: str) -> str:
    """Approximate registered domain (eTLD+1) using a small suffix list."""
    labels = [label for label in qname.lower().rstrip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _MULTI_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def truncate(text: str | None, length: int) -> str | None:
    if text is None:
        return None
    return text if len(text) <= length else text[: length - 1] + "…"


# ── time helpers (all timestamps are UTC) ───────────────────────────────────
def ts_to_dt(ts: float) -> datetime:
    """Epoch seconds → naive UTC datetime."""
    return datetime.fromtimestamp(ts, timezone.utc).replace(tzinfo=None)


def dt_to_ts(dt: datetime) -> float:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def iso(value: datetime | float | None) -> str | None:
    """Format as ISO-8601 UTC with millisecond precision and a ``Z`` suffix."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        value = ts_to_dt(float(value))
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def parse_datetime(value: str | date | datetime | None, *, end_of_day: bool = False) -> datetime | None:
    """Parse ``YYYY-MM-DD`` or ISO-8601 into a naive UTC datetime.

    A bare date means the UTC day; with ``end_of_day`` it returns the start of
    the *next* day (exclusive upper bound).
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, date):
        dt = datetime(value.year, value.month, value.day)
        return dt + timedelta(days=1) if end_of_day else dt
    else:
        text = str(value).strip()
        if len(text) == 10:
            day = date.fromisoformat(text)
            dt = datetime(day.year, day.month, day.day)
            return dt + timedelta(days=1) if end_of_day else dt
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def format_bytes(num: float) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(num)
    for unit in units:
        if abs(value) < 1000 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1000.0
    return f"{value:.1f} TB"  # pragma: no cover
