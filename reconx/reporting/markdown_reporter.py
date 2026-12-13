from __future__ import annotations

from reconx.core.models import Assessment
from reconx.reporting.report_builder import (
    collect_vulnerabilities,
    duration_seconds,
    summarize,
)


def _service_text(port) -> str:
    if not port.service:
        return ""
    service = port.service
    parts = [piece for piece in (service.product, service.version) if piece]
    label = " ".join(parts) if parts else (service.name or "")
    return label


def _hosts_section(assessment: Assessment) -> list[str]:
    lines = ["## Hosts and Ports", ""]
    if not assessment.hosts:
        lines.append("_No hosts recorded._")
        lines.append("")
        return lines
    for host in assessment.hosts:
        header = f"### {host.address}"
        if host.hostname:
            header += f" ({host.hostname})"
        lines.append(header)
        if host.discovery_method:
            lines.append(f"Discovered via {host.discovery_method}.")
        lines.append("")
        open_ports = host.open_ports
        if not open_ports:
            lines.append("_No open ports._")
            lines.append("")
            continue
        lines.append("| Port | Service | Version/Banner | Vulnerabilities |")
        lines.append("| --- | --- | --- | --- |")
        for port in open_ports:
            service_name = (port.service.name if port.service else "") or ""
            detail = _service_text(port)
            vuln_ids = ", ".join(hint.identifier for hint in port.vulnerabilities) or "-"
            lines.append(
                f"| {port.port}/{port.protocol} | {service_name} | {detail or '-'} | {vuln_ids} |"
            )
        lines.append("")
    return lines


def _vulnerabilities_section(assessment: Assessment) -> list[str]:
    vulnerabilities = collect_vulnerabilities(assessment)
    lines = ["## Vulnerability Hints", ""]
    if not vulnerabilities:
        lines.append("_No known-vulnerable versions matched._")
        lines.append("")
        return lines
    for hint in vulnerabilities:
        lines.append(f"### {hint.identifier} - {hint.title}")
        lines.append(f"- **Severity:** {hint.severity.value}")
        lines.append(f"- **Affected:** {hint.affected}")
        lines.append(f"- **Details:** {hint.description}")
        if hint.references:
            references = ", ".join(hint.references)
            lines.append(f"- **References:** {references}")
        lines.append("")
    return lines


def _web_section(assessment: Assessment) -> list[str]:
    if not assessment.web:
        return []
    lines = ["## Web Enumeration", ""]
    for web in assessment.web:
        lines.append(f"### {web.base_url}")
        if web.status_code is not None:
            lines.append(f"- Root status: {web.status_code}")
        if web.server:
            lines.append(f"- Server: {web.server}")
        lines.append("")

        missing = [header for header in web.header_findings if not header.present]
        if missing:
            lines.append("**Missing security headers**")
            lines.append("")
            lines.append("| Header | Severity | Recommendation |")
            lines.append("| --- | --- | --- |")
            for header in missing:
                lines.append(
                    f"| {header.header} | {header.severity.value} | {header.recommendation or ''} |"
                )
            lines.append("")

        if web.exposed_files:
            lines.append("**Exposed files**")
            lines.append("")
            lines.append("| URL | Status | Severity | Note |")
            lines.append("| --- | --- | --- | --- |")
            for item in web.exposed_files:
                lines.append(
                    f"| {item.url} | {item.status_code} | {item.severity.value} | {item.note or ''} |"
                )
            lines.append("")

        if web.discovered_paths:
            lines.append("**Discovered paths**")
            lines.append("")
            lines.append("| URL | Status | Length | Note |")
            lines.append("| --- | --- | --- | --- |")
            for item in web.discovered_paths:
                length = "" if item.content_length is None else item.content_length
                lines.append(
                    f"| {item.url} | {item.status_code} | {length} | {item.note or ''} |"
                )
            lines.append("")
    return lines


def _dns_section(assessment: Assessment) -> list[str]:
    if not assessment.dns:
        return []
    lines = ["## DNS Enumeration", ""]
    for entry in assessment.dns:
        lines.append(f"### {entry.domain}")
        lines.append("")
        if entry.records:
            lines.append("| Type | Name | Value |")
            lines.append("| --- | --- | --- |")
            for record in entry.records:
                lines.append(f"| {record.record_type} | {record.name} | {record.value} |")
            lines.append("")
        if entry.subdomains:
            lines.append("**Subdomains**")
            lines.append("")
            lines.append("| Subdomain | Addresses |")
            lines.append("| --- | --- |")
            for subdomain in entry.subdomains:
                lines.append(f"| {subdomain.name} | {', '.join(subdomain.addresses)} |")
            lines.append("")
    return lines


def render(assessment: Assessment) -> str:
    summary = summarize(assessment)
    duration = duration_seconds(assessment)
    lines = [
        "# ReconX Assessment Report",
        "",
        f"- **Target:** {assessment.target}",
        f"- **Command:** {assessment.command}",
        f"- **Profile:** {assessment.profile}",
        f"- **Started:** {assessment.started_at}",
        f"- **Finished:** {assessment.finished_at or 'n/a'}",
    ]
    if duration is not None:
        lines.append(f"- **Duration:** {duration} seconds")
    lines.append("")

    severity = summary["vulnerabilities"]["by_severity"]
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Hosts (alive/total) | {summary['hosts']['alive']}/{summary['hosts']['total']} |")
    lines.append(f"| Open ports | {summary['open_ports']} |")
    lines.append(f"| Identified services | {summary['services']} |")
    lines.append(f"| Vulnerability hints | {summary['vulnerabilities']['total']} |")
    lines.append(f"| Web paths found | {summary['web']['paths']} |")
    lines.append(f"| Exposed files | {summary['web']['exposed_files']} |")
    lines.append(f"| Missing security headers | {summary['web']['missing_headers']} |")
    lines.append(f"| DNS records | {summary['dns']['records']} |")
    lines.append(f"| Subdomains | {summary['dns']['subdomains']} |")
    lines.append("")
    lines.append(
        "Risk counts - "
        f"critical: {severity['critical']}, high: {severity['high']}, "
        f"medium: {severity['medium']}, low: {severity['low']}, info: {severity['info']}."
    )
    lines.append("")

    lines.extend(_hosts_section(assessment))
    lines.extend(_vulnerabilities_section(assessment))
    lines.extend(_web_section(assessment))
    lines.extend(_dns_section(assessment))

    if assessment.notes:
        lines.append("## Notes")
        lines.append("")
        for note in assessment.notes:
            lines.append(f"- {note}")
        lines.append("")

    lines.append("---")
    lines.append(
        "_Generated by ReconX for authorized lab use. No targets were exploited or modified._"
    )
    lines.append("")
    return "\n".join(lines)
