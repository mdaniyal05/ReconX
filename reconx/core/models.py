from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PortState(Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass
class ServiceIdentity:
    name: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None


@dataclass
class VulnerabilityHint:
    identifier: str
    title: str
    severity: Severity
    description: str
    affected: str
    references: list[str] = field(default_factory=list)


@dataclass
class PortFinding:
    port: int
    protocol: str = "tcp"
    state: PortState = PortState.OPEN
    service: ServiceIdentity | None = None
    vulnerabilities: list[VulnerabilityHint] = field(default_factory=list)


@dataclass
class HostFinding:
    address: str
    hostname: str | None = None
    is_alive: bool = True
    discovery_method: str | None = None
    ports: list[PortFinding] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortFinding]:
        return [port for port in self.ports if port.state is PortState.OPEN]


@dataclass
class WebPathFinding:
    url: str
    status_code: int
    content_length: int | None = None
    note: str | None = None
    severity: Severity = Severity.INFO


@dataclass
class SecurityHeaderFinding:
    header: str
    present: bool
    value: str | None = None
    severity: Severity = Severity.INFO
    recommendation: str | None = None


@dataclass
class WebFinding:
    base_url: str
    server: str | None = None
    status_code: int | None = None
    discovered_paths: list[WebPathFinding] = field(default_factory=list)
    header_findings: list[SecurityHeaderFinding] = field(default_factory=list)
    exposed_files: list[WebPathFinding] = field(default_factory=list)


@dataclass
class DnsRecord:
    record_type: str
    name: str
    value: str


@dataclass
class SubdomainFinding:
    name: str
    addresses: list[str] = field(default_factory=list)


@dataclass
class DnsFinding:
    domain: str
    records: list[DnsRecord] = field(default_factory=list)
    subdomains: list[SubdomainFinding] = field(default_factory=list)


@dataclass
class Assessment:
    target: str
    command: str
    profile: str
    started_at: str
    finished_at: str | None = None
    hosts: list[HostFinding] = field(default_factory=list)
    web: list[WebFinding] = field(default_factory=list)
    dns: list[DnsFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
