from __future__ import annotations

from reconx.core.models import Assessment
from reconx.reporting.report_builder import (
    collect_vulnerabilities,
    duration_seconds,
    summarize,
)


def _print(console, text: str) -> None:
    console.print(text, markup=False, highlight=False)


def _render_table(console, headers: list[str], rows: list[list[str]]) -> None:
    if not rows:
        _print(console, "  (none)")
        return
    column_count = len(headers)
    widths = [len(header) for header in headers]
    for row in rows:
        for index in range(column_count):
            widths[index] = max(widths[index], len(str(row[index])))

    def format_row(cells) -> str:
        return "  ".join(str(cells[index]).ljust(widths[index]) for index in range(column_count))

    _print(console, format_row(headers))
    _print(console, "  ".join("-" * widths[index] for index in range(column_count)))
    for row in rows:
        _print(console, format_row(row))


def _service_label(port) -> str:
    if not port.service:
        return ""
    service = port.service
    pieces = [piece for piece in (service.product, service.version) if piece]
    if pieces:
        return " ".join(pieces)
    return service.name or ""


def _render_hosts(console, assessment: Assessment) -> None:
    console.rule("Hosts and Ports")
    if not assessment.hosts:
        _print(console, "  No hosts recorded.")
        return
    for host in assessment.hosts:
        title = host.address
        if host.hostname:
            title += f" ({host.hostname})"
        if host.discovery_method:
            title += f"  [{host.discovery_method}]"
        _print(console, "")
        _print(console, title)
        open_ports = host.open_ports
        if not open_ports:
            _print(console, "  No open ports.")
            continue
        rows = []
        for port in open_ports:
            service_name = (port.service.name if port.service else "") or ""
            vulns = ", ".join(hint.identifier for hint in port.vulnerabilities) or "-"
            rows.append(
                [
                    f"{port.port}/{port.protocol}",
                    service_name,
                    _service_label(port) or "-",
                    vulns,
                ]
            )
        _render_table(console, ["PORT", "SERVICE", "DETAIL", "VULNS"], rows)


def _render_vulnerabilities(console, assessment: Assessment) -> None:
    vulnerabilities = collect_vulnerabilities(assessment)
    console.rule("Vulnerability Hints")
    if not vulnerabilities:
        _print(console, "  No known-vulnerable versions matched.")
        return
    rows = [
        [hint.severity.value.upper(), hint.identifier, hint.affected, hint.title]
        for hint in vulnerabilities
    ]
    _render_table(console, ["SEVERITY", "ID", "AFFECTED", "TITLE"], rows)


def _render_web(console, assessment: Assessment) -> None:
    if not assessment.web:
        return
    console.rule("Web Enumeration")
    for web in assessment.web:
        _print(console, "")
        header = web.base_url
        if web.status_code is not None:
            header += f"  (status {web.status_code})"
        if web.server:
            header += f"  server={web.server}"
        _print(console, header)

        missing = [item for item in web.header_findings if not item.present]
        if missing:
            _print(console, "  Missing security headers:")
            _render_table(
                console,
                ["HEADER", "SEVERITY"],
                [[item.header, item.severity.value.upper()] for item in missing],
            )
        if web.exposed_files:
            _print(console, "  Exposed files:")
            _render_table(
                console,
                ["URL", "STATUS", "SEVERITY"],
                [
                    [item.url, str(item.status_code), item.severity.value.upper()]
                    for item in web.exposed_files
                ],
            )
        if web.discovered_paths:
            _print(console, "  Discovered paths:")
            _render_table(
                console,
                ["URL", "STATUS", "NOTE"],
                [[item.url, str(item.status_code), item.note or ""] for item in web.discovered_paths],
            )


def _render_dns(console, assessment: Assessment) -> None:
    if not assessment.dns:
        return
    console.rule("DNS Enumeration")
    for entry in assessment.dns:
        _print(console, "")
        _print(console, entry.domain)
        if entry.records:
            _render_table(
                console,
                ["TYPE", "NAME", "VALUE"],
                [[record.record_type, record.name, record.value] for record in entry.records],
            )
        if entry.subdomains:
            _print(console, "  Subdomains:")
            _render_table(
                console,
                ["SUBDOMAIN", "ADDRESSES"],
                [[item.name, ", ".join(item.addresses)] for item in entry.subdomains],
            )


def render_assessment(console, assessment: Assessment) -> None:
    summary = summarize(assessment)
    risk = summary["vulnerabilities"]["by_severity"]
    duration = duration_seconds(assessment)

    console.rule("ReconX Assessment")
    _print(console, f"Target:   {assessment.target}")
    _print(console, f"Command:  {assessment.command}")
    _print(console, f"Profile:  {assessment.profile}")
    if duration is not None:
        _print(console, f"Duration: {duration}s")
    _print(console, "")
    _print(
        console,
        "Summary: "
        f"hosts {summary['hosts']['alive']}/{summary['hosts']['total']}, "
        f"open ports {summary['open_ports']}, "
        f"services {summary['services']}, "
        f"vuln hints {summary['vulnerabilities']['total']}, "
        f"web paths {summary['web']['paths']}, "
        f"exposed {summary['web']['exposed_files']}, "
        f"subdomains {summary['dns']['subdomains']}",
    )
    _print(
        console,
        "Risk:    "
        f"critical {risk['critical']}, high {risk['high']}, "
        f"medium {risk['medium']}, low {risk['low']}, info {risk['info']}",
    )

    _render_hosts(console, assessment)
    _render_vulnerabilities(console, assessment)
    _render_web(console, assessment)
    _render_dns(console, assessment)

    for note in assessment.notes:
        _print(console, f"note: {note}")
