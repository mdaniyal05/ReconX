from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from reconx import __version__
from reconx.config import (
    DEFAULT_AUDIT_LOG,
    DEFAULT_PROFILE,
    PROFILES,
    get_profile,
    load_config_file,
    read_wordlist,
)
from reconx.console import build_console
from reconx.core.audit_log import AuditLog
from reconx.core.exceptions import (
    AuthorizationDeclined,
    ReconXError,
    ScopeError,
)
from reconx.core.models import Assessment, HostFinding
from reconx.core.orchestrator import AssessmentOrchestrator
from reconx.core.scope_guard import ScopeGuard, ScopePolicy
from reconx.presentation import render_assessment
from reconx.reporting import FILE_EXTENSIONS, write_report
from reconx.scanners.banner_grabber import BannerGrabber
from reconx.scanners.host_discovery import HostDiscovery
from reconx.scanners.port_scanner import PortScanner, parse_port_specification
from reconx.scanners.service_signatures import ServiceIdentifier
from reconx.scanners.vulnerability_hints import VulnerabilityMatcher

REPORT_FORMAT_ALIASES = {"json": "json", "md": "markdown", "markdown": "markdown", "html": "html"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _add_common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default=DEFAULT_PROFILE,
        help="Scan profile controlling depth and speed.",
    )
    parser.add_argument(
        "--report",
        choices=["json", "markdown", "md", "html"],
        help="Write a report file in the given format.",
    )
    parser.add_argument("--output", help="Path for the report file.")
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Assert authorization without an interactive prompt (still logged).",
    )
    parser.add_argument(
        "--allow-network",
        action="append",
        metavar="CIDR",
        help="Add a network to the allowed scope (repeatable).",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        metavar="HOST",
        help="Add a host to the allowed scope (repeatable).",
    )
    parser.add_argument("--config", help="Path to a JSON scope configuration file.")
    parser.add_argument("--audit-log", help="Path to the audit log file.")
    parser.add_argument("--no-color", action="store_true", help="Disable coloured output.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconx",
        description="Lab-only reconnaissance, scanning and enumeration tool.",
    )
    parser.add_argument("--version", action="version", version=f"reconx {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser("scan", help="Scan a single host for open ports.")
    scan_parser.add_argument("target", help="Target IP address or hostname.")
    scan_parser.add_argument("--ports", help="Port specification (top100, all, 1-1024, 22,80,443).")
    scan_parser.add_argument("--banners", action="store_true", help="Grab service banners.")
    scan_parser.add_argument("--vulns", action="store_true", help="Match versions against the vuln database.")
    _add_common_arguments(scan_parser)

    auto_parser = subparsers.add_parser("auto", help="Run a full chained assessment.")
    auto_parser.add_argument("target", help="Target IP, hostname or network.")
    _add_common_arguments(auto_parser)

    discover_parser = subparsers.add_parser("discover", help="Find live hosts in a network.")
    discover_parser.add_argument("network", help="Network in CIDR notation, e.g. 192.168.56.0/24.")
    _add_common_arguments(discover_parser)

    web_parser = subparsers.add_parser("web", help="Enumerate a web service.")
    web_parser.add_argument("url", help="Base URL, e.g. http://192.168.56.101.")
    _add_common_arguments(web_parser)

    dns_parser = subparsers.add_parser("dns", help="Enumerate DNS records and subdomains.")
    dns_parser.add_argument("domain", help="Domain name, e.g. lab.local.")
    _add_common_arguments(dns_parser)

    return parser


def _load_config_data(args: argparse.Namespace) -> dict:
    if args.config:
        return load_config_file(Path(args.config))
    return {}


def _build_policy(args: argparse.Namespace, config_data: dict) -> ScopePolicy:
    policy = ScopePolicy.from_defaults()
    for network in config_data.get("allowed_networks", []):
        policy.add_network(network)
    for host in config_data.get("allowed_hosts", []):
        policy.add_host(host)
    for network in args.allow_network or []:
        policy.add_network(network)
    for host in args.allow_host or []:
        policy.add_host(host)
    return policy


def _resolve_audit_path(args: argparse.Namespace, config_data: dict) -> Path:
    if args.audit_log:
        return Path(args.audit_log)
    if config_data.get("audit_log"):
        return Path(config_data["audit_log"])
    return DEFAULT_AUDIT_LOG


def _extract_host(url: str) -> str:
    candidate = url if "://" in url else "http://" + url
    hostname = urlparse(candidate).hostname
    if not hostname:
        raise ReconXError(f"Could not determine host from URL '{url}'.")
    return hostname


def _determine_output_path(args: argparse.Namespace, assessment: Assessment) -> Path:
    if args.output:
        return Path(args.output)
    report_format = REPORT_FORMAT_ALIASES[args.report]
    extension = FILE_EXTENSIONS[report_format]
    safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", assessment.target)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path("reports") / f"reconx-{safe_target}-{stamp}{extension}"


def _scan_single_target(args, guard, profile, audit, console) -> Assessment:
    started = _now()
    resolved = guard.authorize(args.target, assume_yes=args.yes)
    address = str(resolved.addresses[0]) if resolved.addresses else resolved.raw

    identifier = ServiceIdentifier.from_files()
    specification = args.ports or profile.ports
    ports = parse_port_specification(specification, sorted(identifier.port_services))
    scanner = PortScanner(connect_timeout=profile.connect_timeout, max_workers=profile.max_workers)

    with console.status(f"Scanning {len(ports)} ports on {address} ..."):
        host = HostFinding(
            address=address,
            hostname=resolved.hostname,
            is_alive=True,
            ports=scanner.scan(address, ports),
        )

    grab_banners = args.banners or profile.grab_banners
    check_vulnerabilities = args.vulns or profile.check_vulnerabilities
    matcher = VulnerabilityMatcher.from_file() if check_vulnerabilities else None
    grabber = BannerGrabber(timeout=max(profile.connect_timeout, 2.0)) if grab_banners else None

    if host.ports and grabber:
        with console.status(f"Grabbing banners on {address} ..."):
            for port in host.ports:
                banner = grabber.grab(address, port.port)
                port.service = identifier.identify(port.port, banner)
                if matcher:
                    port.vulnerabilities = matcher.match(port.service)
    else:
        for port in host.ports:
            port.service = identifier.identify(port.port, None)
            if matcher:
                port.vulnerabilities = matcher.match(port.service)

    return Assessment(
        target=args.target,
        command="scan",
        profile=profile.name,
        started_at=started,
        finished_at=_now(),
        hosts=[host],
    )


def _run_auto(args, guard, profile, audit, console) -> Assessment:
    orchestrator = AssessmentOrchestrator(
        profile=profile,
        scope_guard=guard,
        audit_log=audit,
        announce=lambda message: console.print(message, markup=False, highlight=False),
    )
    return orchestrator.run(args.target, assume_yes=args.yes)


def _run_discover(args, guard, profile, audit, console) -> Assessment:
    started = _now()
    guard.authorize(args.network, assume_yes=args.yes)
    discovery = HostDiscovery(timeout=profile.connect_timeout, max_workers=profile.max_workers)
    with console.status(f"Discovering live hosts in {args.network} ..."):
        hosts = discovery.discover(args.network)
    return Assessment(
        target=args.network,
        command="discover",
        profile=profile.name,
        started_at=started,
        finished_at=_now(),
        hosts=hosts,
    )


def _run_web(args, guard, profile, audit, console) -> Assessment:
    from reconx.scanners.web_enumerator import WebEnumerator

    started = _now()
    guard.authorize(_extract_host(args.url), assume_yes=args.yes)
    enumerator = WebEnumerator(
        request_timeout=profile.web_request_timeout, max_workers=profile.web_max_workers
    )
    wordlist = read_wordlist(profile.web_wordlist)
    with console.status(f"Enumerating web content at {args.url} ..."):
        web_finding = enumerator.enumerate(args.url, wordlist)
    return Assessment(
        target=args.url,
        command="web",
        profile=profile.name,
        started_at=started,
        finished_at=_now(),
        web=[web_finding],
    )


def _run_dns(args, guard, profile, audit, console) -> Assessment:
    from reconx.scanners.dns_enumerator import DnsEnumerator

    started = _now()
    guard.authorize(args.domain, assume_yes=args.yes)
    enumerator = DnsEnumerator(timeout=profile.dns_timeout, max_workers=profile.dns_max_workers)
    wordlist = read_wordlist(profile.dns_wordlist)
    with console.status(f"Enumerating DNS for {args.domain} ..."):
        dns_finding = enumerator.enumerate(args.domain, wordlist)
    return Assessment(
        target=args.domain,
        command="dns",
        profile=profile.name,
        started_at=started,
        finished_at=_now(),
        dns=[dns_finding],
    )


COMMAND_HANDLERS = {
    "scan": _scan_single_target,
    "auto": _run_auto,
    "discover": _run_discover,
    "web": _run_web,
    "dns": _run_dns,
}


def _execute(args: argparse.Namespace, console) -> int:
    config_data = _load_config_data(args)
    policy = _build_policy(args, config_data)
    audit = AuditLog(_resolve_audit_path(args, config_data))
    guard = ScopeGuard(policy, audit)
    profile = get_profile(args.profile)

    handler = COMMAND_HANDLERS[args.command]
    assessment = handler(args, guard, profile, audit, console)

    render_assessment(console, assessment)

    if args.report:
        report_format = REPORT_FORMAT_ALIASES[args.report]
        output_path = _determine_output_path(args, assessment)
        write_report(assessment, report_format, output_path)
        console.print(f"\nReport written to {output_path}", markup=False, highlight=False)

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2

    console = build_console(no_color=args.no_color)
    try:
        return _execute(args, console)
    except AuthorizationDeclined as error:
        console.print(f"Authorization declined: {error}", markup=False, highlight=False)
        return 3
    except ScopeError as error:
        console.print(f"Out of scope: {error}", markup=False, highlight=False)
        return 4
    except ReconXError as error:
        console.print(f"Error: {error}", markup=False, highlight=False)
        return 1
    except KeyboardInterrupt:
        console.print("Interrupted.", markup=False, highlight=False)
        return 130


if __name__ == "__main__":
    sys.exit(main())
