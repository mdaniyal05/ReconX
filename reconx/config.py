from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from reconx.core.exceptions import ConfigError

PACKAGE_ROOT = Path(__file__).resolve().parent
DATA_DIR = PACKAGE_ROOT / "data"
WORDLIST_DIR = DATA_DIR / "wordlists"
TEMPLATE_DIR = PACKAGE_ROOT / "reporting" / "templates"

COMMON_PORTS_FILE = DATA_DIR / "common_ports.json"
SERVICE_SIGNATURES_FILE = DATA_DIR / "service_signatures.json"
VULNERABILITY_DATABASE_FILE = DATA_DIR / "vulnerable_versions.json"

DEFAULT_AUDIT_LOG = Path("logs") / "reconx-audit.jsonl"

DEFAULT_ALLOWED_NETWORKS = [
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
]

WEB_SERVICE_PORTS = {80, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9090}


@dataclass(frozen=True)
class ScanProfile:
    name: str
    ports: str
    connect_timeout: float
    max_workers: int
    grab_banners: bool
    check_vulnerabilities: bool
    run_web_enumeration: bool
    run_dns_enumeration: bool
    web_request_timeout: float
    web_max_workers: int
    web_wordlist: str
    dns_wordlist: str
    dns_timeout: float
    dns_max_workers: int


PROFILES: dict[str, ScanProfile] = {
    "quick": ScanProfile(
        name="quick",
        ports="top100",
        connect_timeout=0.5,
        max_workers=200,
        grab_banners=False,
        check_vulnerabilities=False,
        run_web_enumeration=False,
        run_dns_enumeration=False,
        web_request_timeout=4.0,
        web_max_workers=20,
        web_wordlist="web_common.txt",
        dns_wordlist="subdomains_common.txt",
        dns_timeout=3.0,
        dns_max_workers=20,
    ),
    "normal": ScanProfile(
        name="normal",
        ports="top100",
        connect_timeout=1.0,
        max_workers=100,
        grab_banners=True,
        check_vulnerabilities=True,
        run_web_enumeration=True,
        run_dns_enumeration=False,
        web_request_timeout=5.0,
        web_max_workers=20,
        web_wordlist="web_common.txt",
        dns_wordlist="subdomains_common.txt",
        dns_timeout=3.0,
        dns_max_workers=20,
    ),
    "thorough": ScanProfile(
        name="thorough",
        ports="1-1024",
        connect_timeout=2.0,
        max_workers=50,
        grab_banners=True,
        check_vulnerabilities=True,
        run_web_enumeration=True,
        run_dns_enumeration=True,
        web_request_timeout=6.0,
        web_max_workers=15,
        web_wordlist="web_common.txt",
        dns_wordlist="subdomains_common.txt",
        dns_timeout=4.0,
        dns_max_workers=15,
    ),
}

DEFAULT_PROFILE = "normal"


def get_profile(name: str) -> ScanProfile:
    try:
        return PROFILES[name]
    except KeyError:
        available = ", ".join(sorted(PROFILES))
        raise ConfigError(f"Unknown profile '{name}'. Available profiles: {available}.")


def wordlist_path(name: str) -> Path:
    candidate = Path(name)
    if candidate.is_absolute() or candidate.exists():
        return candidate
    return WORDLIST_DIR / name


def read_wordlist(name: str) -> list[str]:
    path = wordlist_path(name)
    if not path.exists():
        raise ConfigError(f"Wordlist not found: {path}")
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_config_file(path: Path) -> dict:
    if not path.exists():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ConfigError(f"Invalid JSON in configuration file {path}: {error}")
