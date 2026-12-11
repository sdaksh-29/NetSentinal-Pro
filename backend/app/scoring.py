"""
NetSentinel Pro — transparent, rule-based risk scoring.

The risk score is **not** a machine-learning probability. It is the sum of a
few explainable factors, each recorded in the alert's ``score_breakdown``:

====================================================  ==============
Factor                                                Points
====================================================  ==============
Base score of the matching rule                       rule specific
Intensity: +10 for every doubling of the threshold    0 … +30
Source address is outside the monitored network       +10
Target is a server, router or gateway                 +5
Pattern repeated (alert aggregated ≥ 3 times)         +5
====================================================  ==============

The total is capped to 0-100 and mapped to a severity:
``0-39 LOW · 40-59 MEDIUM · 60-79 HIGH · 80-100 CRITICAL``.
"""

from __future__ import annotations

import math

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def severity_for_score(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def max_severity(*severities: str | None) -> str | None:
    best = None
    for sev in severities:
        if sev and (best is None or SEVERITY_RANK[sev] > SEVERITY_RANK[best]):
            best = sev
    return best


def compute_risk(
    *,
    base_score: int,
    observed: float,
    threshold: float,
    source_external: bool,
    target_critical: bool,
    occurrences: int = 1,
) -> tuple[int, str, list[dict]]:
    """Return ``(risk_score, severity, breakdown)``."""
    breakdown = [{"factor": "Base score of the matching detection rule", "points": int(base_score)}]

    ratio = (observed / threshold) if threshold else 1.0
    doublings = int(math.floor(math.log2(ratio))) if ratio >= 1 else 0
    intensity = min(30, 10 * max(0, doublings))
    breakdown.append(
        {
            "factor": f"Intensity: observed {observed:g} vs threshold {threshold:g} "
            f"({ratio:.1f}x, {doublings} doubling(s))",
            "points": intensity,
        }
    )
    total = base_score + intensity
    if source_external:
        breakdown.append({"factor": "Source is outside the monitored network", "points": 10})
        total += 10
    if target_critical:
        breakdown.append({"factor": "Target is a server, router or gateway", "points": 5})
        total += 5
    if occurrences >= 3:
        breakdown.append({"factor": f"Pattern repeated {occurrences} times", "points": 5})
        total += 5
    total = max(0, min(100, int(total)))
    return total, severity_for_score(total), breakdown
