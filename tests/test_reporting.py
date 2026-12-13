import json

import pytest

from reconx.core.models import (
    Assessment,
    DnsFinding,
    DnsRecord,
    HostFinding,
    PortFinding,
    PortState,
    SecurityHeaderFinding,
    ServiceIdentity,
    Severity,
    SubdomainFinding,
    VulnerabilityHint,
    WebFinding,
    WebPathFinding,
)
from reconx.core.serialization import to_serializable
from reconx.reporting import render_report
from reconx.reporting.json_reporter import render as render_json
from reconx.reporting.markdown_reporter import render as render_markdown
from reconx.reporting.report_builder import summarize


def sample_assessment() -> Assessment:
    service = ServiceIdentity(name="ftp", product="vsftpd", version="2.3.4", banner="220 (vsFTPd 2.3.4)")
    vulnerability = VulnerabilityHint(
        identifier="CVE-2011-2523",
        title="vsftpd 2.3.4 backdoor",
        severity=Severity.CRITICAL,
        description="Backdoor command execution.",
        affected="vsftpd 2.3.4",
        references=["https://nvd.nist.gov/vuln/detail/CVE-2011-2523"],
    )
    port = PortFinding(port=21, state=PortState.OPEN, service=service, vulnerabilities=[vulnerability])
    host = HostFinding(address="192.168.56.101", ports=[port])
    web = WebFinding(
        base_url="http://192.168.56.101/",
        status_code=200,
        server="Apache",
        header_findings=[
            SecurityHeaderFinding(
                header="Content-Security-Policy",
                present=False,
                severity=Severity.MEDIUM,
                recommendation="Add a CSP.",
            )
        ],
        exposed_files=[
            WebPathFinding(
                url="http://192.168.56.101/.git/HEAD",
                status_code=200,
                severity=Severity.HIGH,
                note="Exposed Git metadata.",
            )
        ],
        discovered_paths=[
            WebPathFinding(url="http://192.168.56.101/admin", status_code=200, note="accessible")
        ],
    )
    dns = DnsFinding(
        domain="lab.local",
        records=[DnsRecord(record_type="A", name="lab.local", value="192.168.56.101")],
        subdomains=[SubdomainFinding(name="www.lab.local", addresses=["192.168.56.101"])],
    )
    return Assessment(
        target="192.168.56.101",
        command="auto",
        profile="normal",
        started_at="2026-12-09T10:00:00+00:00",
        finished_at="2026-12-09T10:00:30+00:00",
        hosts=[host],
        web=[web],
        dns=[dns],
    )


def test_summary_counts():
    summary = summarize(sample_assessment())
    assert summary["open_ports"] == 1
    assert summary["services"] == 1
    assert summary["vulnerabilities"]["total"] == 1
    assert summary["vulnerabilities"]["by_severity"]["critical"] == 1
    assert summary["vulnerabilities"]["by_severity"]["high"] == 1
    assert summary["vulnerabilities"]["by_severity"]["medium"] == 1
    assert summary["web"]["exposed_files"] == 1
    assert summary["dns"]["subdomains"] == 1
    assert summary["duration_seconds"] == 30.0


def test_json_report_is_valid():
    payload = json.loads(render_json(sample_assessment()))
    assert payload["summary"]["open_ports"] == 1
    assert payload["assessment"]["hosts"][0]["ports"][0]["service"]["product"] == "vsftpd"
    assert payload["assessment"]["hosts"][0]["ports"][0]["vulnerabilities"][0]["severity"] == "critical"


def test_markdown_report_contains_findings():
    text = render_markdown(sample_assessment())
    assert "# ReconX Assessment Report" in text
    assert "CVE-2011-2523" in text
    assert "vsftpd 2.3.4" in text


def test_html_report_renders():
    pytest.importorskip("jinja2")
    html = render_report(sample_assessment(), "html")
    assert "<html" in html
    assert "192.168.56.101" in html
    assert "CVE-2011-2523" in html
    assert "sev-critical" in html
    assert "Severity." not in html


def test_serialization_converts_enums():
    data = to_serializable(sample_assessment())
    assert data["hosts"][0]["ports"][0]["state"] == "open"
    assert to_serializable(Severity.HIGH) == "high"
