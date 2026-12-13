from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from reconx.config import COMMON_PORTS_FILE, SERVICE_SIGNATURES_FILE
from reconx.core.models import ServiceIdentity


@dataclass
class ServiceSignature:
    name: str
    product: str | None
    pattern: re.Pattern
    version_group: int | None


def load_signatures(path: Path = SERVICE_SIGNATURES_FILE) -> list[ServiceSignature]:
    entries = json.loads(Path(path).read_text(encoding="utf-8"))
    signatures: list[ServiceSignature] = []
    for entry in entries:
        signatures.append(
            ServiceSignature(
                name=entry["name"],
                product=entry.get("product"),
                pattern=re.compile(entry["pattern"], re.IGNORECASE),
                version_group=entry.get("version_group"),
            )
        )
    return signatures


def load_port_services(path: Path = COMMON_PORTS_FILE) -> dict[int, str]:
    entries = json.loads(Path(path).read_text(encoding="utf-8"))
    return {int(entry["port"]): entry["service"] for entry in entries if entry.get("service")}


class ServiceIdentifier:
    def __init__(self, signatures: list[ServiceSignature], port_services: dict[int, str]):
        self.signatures = signatures
        self.port_services = port_services

    @classmethod
    def from_files(
        cls,
        signatures_path: Path = SERVICE_SIGNATURES_FILE,
        ports_path: Path = COMMON_PORTS_FILE,
    ) -> "ServiceIdentifier":
        return cls(load_signatures(signatures_path), load_port_services(ports_path))

    def identify(self, port: int, banner: str | None) -> ServiceIdentity:
        identity = ServiceIdentity(name=self.port_services.get(port), banner=banner)
        if not banner:
            return identity

        for signature in self.signatures:
            match = signature.pattern.search(banner)
            if not match:
                continue
            identity.name = signature.name or identity.name
            identity.product = signature.product
            identity.version = self._extract_version(match, signature.version_group)
            break
        return identity

    @staticmethod
    def _extract_version(match: re.Match, version_group: int | None) -> str | None:
        if not version_group:
            return None
        if version_group > len(match.groups()):
            return None
        captured = match.group(version_group)
        return captured or None
