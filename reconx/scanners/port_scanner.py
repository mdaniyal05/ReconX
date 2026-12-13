from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from reconx.core.exceptions import ConfigError
from reconx.core.models import PortFinding, PortState

TOP_PORTS_KEYWORDS = {"top", "top100", "top-100"}
ALL_PORTS_KEYWORDS = {"all", "*", "1-65535"}

ProgressCallback = Callable[[int, int], None]


def _parse_single_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise ConfigError(f"Invalid port '{value}'.")
    if not 1 <= port <= 65535:
        raise ConfigError(f"Port out of range (1-65535): {port}.")
    return port


def parse_port_specification(specification: str, top_ports: list[int]) -> list[int]:
    cleaned = specification.strip().lower()
    if cleaned in TOP_PORTS_KEYWORDS:
        return sorted(set(top_ports))
    if cleaned in ALL_PORTS_KEYWORDS:
        return list(range(1, 65536))

    ports: set[int] = set()
    for token in cleaned.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_text, end_text = token.split("-", 1)
            start = _parse_single_port(start_text)
            end = _parse_single_port(end_text)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(_parse_single_port(token))

    if not ports:
        raise ConfigError(f"No valid ports in specification '{specification}'.")
    return sorted(ports)


class PortScanner:
    def __init__(self, connect_timeout: float = 1.0, max_workers: int = 100):
        self.connect_timeout = connect_timeout
        self.max_workers = max_workers

    def probe(self, address: str, port: int) -> PortState:
        try:
            with socket.create_connection((address, port), timeout=self.connect_timeout):
                return PortState.OPEN
        except ConnectionRefusedError:
            return PortState.CLOSED
        except (socket.timeout, TimeoutError):
            return PortState.FILTERED
        except OSError:
            return PortState.FILTERED

    def scan(
        self,
        address: str,
        ports: list[int],
        progress_callback: ProgressCallback | None = None,
    ) -> list[PortFinding]:
        open_findings: list[PortFinding] = []
        total = len(ports)
        if total == 0:
            return open_findings

        completed = 0
        worker_count = min(self.max_workers, total)
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            future_to_port = {
                executor.submit(self.probe, address, port): port for port in ports
            }
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                state = future.result()
                completed += 1
                if progress_callback:
                    progress_callback(completed, total)
                if state is PortState.OPEN:
                    open_findings.append(PortFinding(port=port, state=state))

        open_findings.sort(key=lambda finding: finding.port)
        return open_findings
