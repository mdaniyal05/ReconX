from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from reconx.core.exceptions import ConfigError
from reconx.core.models import HostFinding, PortState

DEFAULT_PROBE_PORTS = [80, 443, 22, 445, 3389, 8080, 21, 25, 3306]
DEFAULT_MAX_HOSTS = 1024

ProgressCallback = Callable[[int, int], None]


class HostDiscovery:
    def __init__(
        self,
        probe_ports: list[int] | None = None,
        timeout: float = 1.0,
        max_workers: int = 100,
        max_hosts: int = DEFAULT_MAX_HOSTS,
    ):
        self.probe_ports = probe_ports or list(DEFAULT_PROBE_PORTS)
        self.timeout = timeout
        self.max_workers = max_workers
        self.max_hosts = max_hosts

    def _probe(self, address: str, port: int) -> PortState:
        try:
            with socket.create_connection((address, port), timeout=self.timeout):
                return PortState.OPEN
        except ConnectionRefusedError:
            return PortState.CLOSED
        except (socket.timeout, TimeoutError):
            return PortState.FILTERED
        except OSError:
            return PortState.FILTERED

    def _probe_host(self, address: str) -> tuple[bool, str | None]:
        for port in self.probe_ports:
            state = self._probe(address, port)
            if state in (PortState.OPEN, PortState.CLOSED):
                return True, f"tcp/{port} {state.value}"
        return False, None

    def discover(
        self,
        network_specification: str,
        progress_callback: ProgressCallback | None = None,
    ) -> list[HostFinding]:
        try:
            network = ipaddress.ip_network(network_specification, strict=False)
        except ValueError as error:
            raise ConfigError(f"Invalid network '{network_specification}': {error}")

        candidates = list(network.hosts()) or [network.network_address]
        if len(candidates) > self.max_hosts:
            raise ConfigError(
                f"Network {network} contains {len(candidates)} hosts, which exceeds the "
                f"limit of {self.max_hosts}. Narrow the range (for example a /24)."
            )

        alive: list[HostFinding] = []
        total = len(candidates)
        completed = 0
        worker_count = min(self.max_workers, max(total, 1))
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            future_to_host = {
                executor.submit(self._probe_host, str(host)): host for host in candidates
            }
            for future in as_completed(future_to_host):
                host = future_to_host[future]
                is_alive, method = future.result()
                completed += 1
                if progress_callback:
                    progress_callback(completed, total)
                if is_alive:
                    alive.append(
                        HostFinding(address=str(host), is_alive=True, discovery_method=method)
                    )

        alive.sort(key=lambda finding: ipaddress.ip_address(finding.address))
        return alive
