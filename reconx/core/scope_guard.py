from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable

from reconx.config import DEFAULT_ALLOWED_NETWORKS
from reconx.core.audit_log import AuditLog
from reconx.core.exceptions import (
    AuthorizationDeclined,
    ConfigError,
    ScopeError,
    TargetResolutionError,
)

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

AFFIRMATIVE_ANSWERS = {"y", "yes"}


@dataclass
class ResolvedTarget:
    raw: str
    kind: str
    addresses: list[IpAddress]
    hostname: str | None = None
    network: IpNetwork | None = None


@dataclass
class ScopePolicy:
    allowed_networks: list[IpNetwork]
    allowed_hosts: set[str] = field(default_factory=set)
    require_confirmation: bool = True

    @classmethod
    def from_defaults(cls) -> "ScopePolicy":
        networks = [ipaddress.ip_network(entry) for entry in DEFAULT_ALLOWED_NETWORKS]
        return cls(allowed_networks=networks)

    def add_network(self, value: str) -> None:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as error:
            raise ConfigError(f"Invalid network '{value}': {error}")
        self.allowed_networks.append(network)

    def add_host(self, value: str) -> None:
        self.allowed_hosts.add(value.strip())

    def network_containing(self, address: IpAddress) -> IpNetwork | None:
        for network in self.allowed_networks:
            if address.version == network.version and address in network:
                return network
        return None


def _default_resolver(hostname: str) -> list[IpAddress]:
    results: list[IpAddress] = []
    seen: set[str] = set()
    for info in socket.getaddrinfo(hostname, None):
        literal = info[4][0]
        if literal not in seen:
            seen.add(literal)
            results.append(ipaddress.ip_address(literal))
    return results


class ScopeGuard:
    def __init__(
        self,
        policy: ScopePolicy,
        audit_log: AuditLog,
        prompt: Callable[[str], str] = input,
        resolver: Callable[[str], list[IpAddress]] | None = None,
    ):
        self.policy = policy
        self.audit_log = audit_log
        self._prompt = prompt
        self._resolver = resolver or _default_resolver

    def resolve(self, target: str) -> ResolvedTarget:
        cleaned = target.strip()
        if not cleaned:
            raise TargetResolutionError("Empty target.")
        if "/" in cleaned:
            try:
                network = ipaddress.ip_network(cleaned, strict=False)
            except ValueError as error:
                raise TargetResolutionError(f"Invalid network '{cleaned}': {error}")
            return ResolvedTarget(raw=cleaned, kind="network", addresses=[], network=network)
        try:
            address = ipaddress.ip_address(cleaned)
            return ResolvedTarget(raw=cleaned, kind="host", addresses=[address])
        except ValueError:
            pass
        try:
            addresses = self._resolver(cleaned)
        except socket.gaierror as error:
            raise TargetResolutionError(f"Could not resolve '{cleaned}': {error}")
        if not addresses:
            raise TargetResolutionError(f"Could not resolve '{cleaned}'.")
        return ResolvedTarget(raw=cleaned, kind="host", addresses=addresses, hostname=cleaned)

    def evaluate(self, resolved: ResolvedTarget) -> tuple[bool, list[str]]:
        if resolved.hostname and resolved.hostname in self.policy.allowed_hosts:
            return True, [f"host '{resolved.hostname}' is on the allowlist"]
        if resolved.raw in self.policy.allowed_hosts:
            return True, [f"'{resolved.raw}' is on the allowlist"]

        if resolved.kind == "network" and resolved.network is not None:
            for allowed in self.policy.allowed_networks:
                if resolved.network.version == allowed.version and resolved.network.subnet_of(allowed):
                    return True, [f"network {resolved.network} is within allowed range {allowed}"]
            return False, [f"network {resolved.network} is not within any allowed range"]

        reasons: list[str] = []
        out_of_scope: list[str] = []
        for address in resolved.addresses:
            containing = self.policy.network_containing(address)
            if containing is None:
                out_of_scope.append(str(address))
            else:
                reasons.append(f"{address} is within {containing}")
        if out_of_scope:
            return False, [f"address {item} is outside the allowed scope" for item in out_of_scope]
        return True, reasons

    def authorize(self, target: str, assume_yes: bool = False) -> ResolvedTarget:
        resolved = self.resolve(target)
        addresses = [str(address) for address in resolved.addresses]
        in_scope, reasons = self.evaluate(resolved)

        if not in_scope:
            self.audit_log.record(
                action="authorize",
                target=resolved.raw,
                outcome="refused-out-of-scope",
                detail={"addresses": addresses, "reasons": reasons},
            )
            raise ScopeError(
                f"Target '{resolved.raw}' is out of scope: {'; '.join(reasons)}. "
                "Extend scope with --allow-network or --allow-host if this is an authorized lab target."
            )

        if self.policy.require_confirmation and not assume_yes:
            if not self._ask_for_confirmation(resolved):
                self.audit_log.record(
                    action="authorize",
                    target=resolved.raw,
                    outcome="declined",
                    detail={"addresses": addresses, "reasons": reasons},
                )
                raise AuthorizationDeclined(
                    f"Authorization declined by operator for '{resolved.raw}'."
                )
            method = "interactive-confirmation"
        else:
            method = "assume-yes-flag" if assume_yes else "confirmation-disabled"

        self.audit_log.record(
            action="authorize",
            target=resolved.raw,
            outcome="authorized",
            detail={"method": method, "addresses": addresses, "reasons": reasons},
        )
        return resolved

    def _ask_for_confirmation(self, resolved: ResolvedTarget) -> bool:
        descriptor = resolved.raw
        if resolved.addresses:
            descriptor += " ({})".format(", ".join(str(a) for a in resolved.addresses))
        message = (
            f"You are about to run ReconX against {descriptor}.\n"
            "Confirm that you are authorized to test this target [y/N]: "
        )
        try:
            answer = self._prompt(message)
        except EOFError:
            return False
        return str(answer).strip().lower() in AFFIRMATIVE_ANSWERS
