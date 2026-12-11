"""Risk scoring, IP classification and helper tests."""

from app.netutils import IpClassifier, parent_domain, parse_datetime
from app.scoring import compute_risk, severity_for_score
from app.services.report_service import csv_safe, pdf_text


def test_severity_bands():
    assert [severity_for_score(s) for s in (0, 39, 40, 59, 60, 79, 80, 100)] == [
        "LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL",
    ]


def test_risk_score_is_transparent_sum_of_factors():
    score, severity, breakdown = compute_risk(
        base_score=50, observed=20, threshold=10, source_external=True, target_critical=True, occurrences=3
    )
    assert score == 50 + 10 + 10 + 5 + 5 == 80
    assert severity == "CRITICAL"
    assert sum(item["points"] for item in breakdown) == score


def test_intensity_is_capped_and_score_bounded():
    score, _, breakdown = compute_risk(base_score=90, observed=10_000, threshold=1, source_external=True, target_critical=True)
    assert breakdown[1]["points"] == 30
    assert score == 100


def test_ip_classifier_directions():
    lan = IpClassifier(["192.168.1.0/24"])
    assert lan.direction("192.168.1.5", "203.0.113.9") == "outbound"
    assert lan.direction("203.0.113.9", "192.168.1.5") == "inbound"
    assert lan.direction("192.168.1.5", "192.168.1.6") == "internal"
    assert lan.direction("192.168.1.5", "224.0.0.251") == "internal"
    assert lan.classify("10.0.0.66") == "external"
    assert lan.is_host("255.255.255.255") is False
    default = IpClassifier()
    assert default.is_internal("10.1.2.3") and default.is_internal("fe80::1") and default.is_external("8.8.8.8")


def test_parent_domain_and_dates():
    assert parent_domain("a.b.tunnel-test.example") == "tunnel-test.example"
    assert parent_domain("www.example.co.in") == "example.co.in"
    assert parse_datetime("2026-11-22").isoformat() == "2026-11-22T00:00:00"
    assert parse_datetime("2026-11-22", end_of_day=True).isoformat() == "2026-11-23T00:00:00"
    assert parse_datetime("2026-11-22T10:00:00+05:30").isoformat() == "2026-11-22T04:30:00"


def test_csv_formula_injection_is_neutralised():
    assert csv_safe("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert csv_safe("-2+3") == "'-2+3"
    assert csv_safe("192.168.1.1") == "192.168.1.1"
    assert csv_safe(None) == ""


def test_pdf_text_escapes_markup_and_unsupported_glyphs():
    # "→" becomes "->" and markup characters are escaped for ReportLab paragraphs
    assert pdf_text("a → b <script>") == "a -&gt; b &lt;script&gt;"
