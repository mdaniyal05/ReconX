from __future__ import annotations

from datetime import datetime

from reconx.core.models import (
    Assessment,
    SEVERITY_RANK,
    Severity,
    VulnerabilityHint,
)

SEVERITY_LABELS = [severity.value for severity in Severity]


def collect_vulnerabilities(assessment: Assessment) -> list[VulnerabilityHint]:
    vulnerabilities: list[VulnerabilityHint] = []
    for host in assessment.hosts:
        for port in host.ports:
            vulnerabilities.extend(port.vulnerabilities)
    vulnerabilities.sort(key=lambda hint: SEVERITY_RANK[hint.severity], reverse=True)
    return vulnerabilities


def _empty_severity_counts() -> dict[str, int]:
    return {label: 0 for label in SEVERITY_LABELS}


def severity_breakdown(assessment: Assessment) -> dict[str, int]:
    counts = _empty_severity_counts()
    for vulnerability in collect_vulnerabilities(assessment):
        counts[vulnerability.severity.value] += 1
    for web in assessment.web:
        for exposed in web.exposed_files:
            counts[exposed.severity.value] += 1
        for header in web.header_findings:
            if not header.present:
                counts[header.severity.value] += 1
    return counts


def duration_seconds(assessment: Assessment) -> float | None:
    if not assessment.finished_at:
        return None
    try:
        started = datetime.fromisoformat(assessment.started_at)
        finished = datetime.fromisoformat(assessment.finished_at)
    except ValueError:
        return None
    return round((finished - started).total_seconds(), 2)


def summarize(assessment: Assessment) -> dict:
    open_port_count = sum(len(host.open_ports) for host in assessment.hosts)
    service_count = sum(
        1
        for host in assessment.hosts
        for port in host.ports
        if port.service and port.service.product
    )
    vulnerabilities = collect_vulnerabilities(assessment)
    web_path_count = sum(len(web.discovered_paths) for web in assessment.web)
    exposed_file_count = sum(len(web.exposed_files) for web in assessment.web)
    missing_header_count = sum(
        1 for web in assessment.web for header in web.header_findings if not header.present
    )
    dns_record_count = sum(len(entry.records) for entry in assessment.dns)
    subdomain_count = sum(len(entry.subdomains) for entry in assessment.dns)

    return {
        "hosts": {
            "total": len(assessment.hosts),
            "alive": sum(1 for host in assessment.hosts if host.is_alive),
        },
        "open_ports": open_port_count,
        "services": service_count,
        "vulnerabilities": {
            "total": len(vulnerabilities),
            "by_severity": severity_breakdown(assessment),
        },
        "web": {
            "paths": web_path_count,
            "exposed_files": exposed_file_count,
            "missing_headers": missing_header_count,
        },
        "dns": {
            "records": dns_record_count,
            "subdomains": subdomain_count,
        },
        "duration_seconds": duration_seconds(assessment),
    }
