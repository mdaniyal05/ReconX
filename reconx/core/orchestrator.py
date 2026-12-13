from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from reconx.config import WEB_SERVICE_PORTS, ScanProfile, read_wordlist
from reconx.core.audit_log import AuditLog
from reconx.core.exceptions import ReconXError
from reconx.core.models import Assessment, HostFinding, ServiceIdentity
from reconx.core.scope_guard import ScopeGuard
from reconx.scanners.banner_grabber import BannerGrabber
from reconx.scanners.host_discovery import HostDiscovery
from reconx.scanners.port_scanner import PortScanner, parse_port_specification
from reconx.scanners.service_signatures import ServiceIdentifier
from reconx.scanners.vulnerability_hints import VulnerabilityMatcher

HTTPS_PORTS = {443, 8443}
Announcer = Callable[[str], None]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AssessmentOrchestrator:
    def __init__(
        self,
        profile: ScanProfile,
        scope_guard: ScopeGuard,
        audit_log: AuditLog,
        service_identifier: ServiceIdentifier | None = None,
        vulnerability_matcher: VulnerabilityMatcher | None = None,
        announce: Announcer | None = None,
    ):
        self.profile = profile
        self.scope_guard = scope_guard
        self.audit_log = audit_log
        self.service_identifier = service_identifier or ServiceIdentifier.from_files()
        self.vulnerability_matcher = vulnerability_matcher or VulnerabilityMatcher.from_file()
        self.announce = announce or (lambda message: None)
        self.port_services = self.service_identifier.port_services

    def run(self, target: str, assume_yes: bool = False) -> Assessment:
        resolved = self.scope_guard.authorize(target, assume_yes=assume_yes)
        assessment = Assessment(
            target=target,
            command="auto",
            profile=self.profile.name,
            started_at=_now(),
        )

        if resolved.kind == "network":
            self.announce(f"Discovering live hosts in {resolved.raw} ...")
            hosts = HostDiscovery(
                timeout=self.profile.connect_timeout,
                max_workers=self.profile.max_workers,
            ).discover(resolved.raw)
            assessment.notes.append(f"Host discovery found {len(hosts)} live host(s).")
        else:
            address = str(resolved.addresses[0]) if resolved.addresses else resolved.raw
            hosts = [HostFinding(address=address, hostname=resolved.hostname, is_alive=True)]

        for host in hosts:
            self._scan_host(host)
        assessment.hosts = hosts

        if self.profile.run_web_enumeration:
            self._enumerate_web(assessment)

        if self.profile.run_dns_enumeration:
            if resolved.hostname:
                self._enumerate_dns(assessment, resolved.hostname)
            else:
                assessment.notes.append("DNS enumeration skipped: target is not a hostname.")

        assessment.finished_at = _now()
        self.audit_log.record(
            action="auto",
            target=target,
            outcome="completed",
            detail={
                "hosts": len(assessment.hosts),
                "open_ports": sum(len(host.open_ports) for host in assessment.hosts),
            },
        )
        return assessment

    def _scan_host(self, host: HostFinding) -> None:
        self.announce(f"Scanning ports on {host.address} ...")
        ports = parse_port_specification(self.profile.ports, sorted(self.port_services))
        scanner = PortScanner(
            connect_timeout=self.profile.connect_timeout,
            max_workers=self.profile.max_workers,
        )
        host.ports = scanner.scan(host.address, ports)

        if not host.ports:
            return

        grabber = BannerGrabber(timeout=max(self.profile.connect_timeout, 2.0)) if self.profile.grab_banners else None
        if grabber:
            self.announce(f"Grabbing banners on {host.address} ...")

        for port in host.ports:
            banner = grabber.grab(host.address, port.port) if grabber else None
            port.service = self.service_identifier.identify(port.port, banner)
            if self.profile.check_vulnerabilities:
                port.vulnerabilities = self.vulnerability_matcher.match(port.service)

    def _enumerate_web(self, assessment: Assessment) -> None:
        from reconx.scanners.web_enumerator import WebEnumerator

        targets = []
        for host in assessment.hosts:
            for port in host.open_ports:
                if port.port in WEB_SERVICE_PORTS:
                    targets.append((host.address, port.port))

        if not targets:
            return

        try:
            enumerator = WebEnumerator(
                request_timeout=self.profile.web_request_timeout,
                max_workers=self.profile.web_max_workers,
            )
        except ReconXError as error:
            assessment.notes.append(str(error))
            return

        wordlist = read_wordlist(self.profile.web_wordlist)
        for address, port in targets:
            scheme = "https" if port in HTTPS_PORTS else "http"
            base_url = f"{scheme}://{address}:{port}/"
            self.announce(f"Enumerating web content at {base_url} ...")
            assessment.web.append(enumerator.enumerate(base_url, wordlist))

    def _enumerate_dns(self, assessment: Assessment, domain: str) -> None:
        from reconx.scanners.dns_enumerator import DnsEnumerator

        try:
            enumerator = DnsEnumerator(
                timeout=self.profile.dns_timeout,
                max_workers=self.profile.dns_max_workers,
            )
        except ReconXError as error:
            assessment.notes.append(str(error))
            return

        wordlist = read_wordlist(self.profile.dns_wordlist)
        self.announce(f"Enumerating DNS for {domain} ...")
        assessment.dns.append(enumerator.enumerate(domain, wordlist))
