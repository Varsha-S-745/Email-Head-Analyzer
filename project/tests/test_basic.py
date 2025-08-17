import json
from analyzer import analyze_headers, parse_raw_headers

def test_minimal_headers():
    raw = "From: Alice <alice@example.com>\nReturn-Path: <bounce@example.com>\nReceived: from mail.example.com (1.2.3.4)\n"
    headers = parse_raw_headers(raw)
    result = analyze_headers(headers)
    assert result.summary["From"].startswith("Alice")
    assert result.risk_score >= 0 and result.risk_score <= 100

def test_auth_results_pass():
    raw = "From: Alice <alice@example.com>\nReturn-Path: <bounce@example.com>\nAuthentication-Results: spf=pass dkim=pass dmarc=pass\nReceived: from mail.example.com (1.2.3.4)\n"
    headers = parse_raw_headers(raw)
    result = analyze_headers(headers)
    statuses = {c.key:c.status for c in result.checks}
    assert statuses.get("spf_status") == "pass"
    assert statuses.get("dkim_status") == "pass"
    assert statuses.get("dmarc_status") == "pass"
