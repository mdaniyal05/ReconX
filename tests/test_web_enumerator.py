from reconx.scanners.web_enumerator import (
    analyze_security_headers,
    classify_response,
    join_url,
    normalize_base_url,
)


def test_missing_headers_are_flagged():
    findings = analyze_security_headers({})
    missing = {finding.header for finding in findings if not finding.present}
    assert "Content-Security-Policy" in missing
    assert "X-Frame-Options" in missing


def test_present_header_is_recorded():
    findings = analyze_security_headers({"Content-Security-Policy": "default-src 'self'"})
    csp = next(finding for finding in findings if finding.header == "Content-Security-Policy")
    assert csp.present is True
    assert csp.value == "default-src 'self'"


def test_server_header_adds_finding():
    findings = analyze_security_headers({"Server": "Apache/2.4.49"})
    assert any(finding.header == "Server" for finding in findings)


def test_classify_response_ignores_not_found():
    assert classify_response("http://x/missing", 404, 0) is None


def test_classify_response_accessible():
    finding = classify_response("http://x/admin", 200, 10)
    assert finding is not None
    assert finding.note == "accessible"


def test_classify_response_restricted():
    finding = classify_response("http://x/secret", 403, 0)
    assert finding.note == "access restricted"


def test_normalize_and_join():
    assert normalize_base_url("192.168.56.101") == "http://192.168.56.101/"
    assert normalize_base_url("http://x") == "http://x/"
    assert join_url("http://x/", "/admin") == "http://x/admin"
