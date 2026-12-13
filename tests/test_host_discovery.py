import pytest

from reconx.core.exceptions import ConfigError
from reconx.scanners.host_discovery import HostDiscovery


def test_invalid_network_raises():
    with pytest.raises(ConfigError):
        HostDiscovery().discover("not-a-network")


def test_network_too_large_raises():
    with pytest.raises(ConfigError):
        HostDiscovery(max_hosts=4).discover("10.0.0.0/24")


def test_alive_host_detected(listening_port):
    discovery = HostDiscovery(probe_ports=[listening_port], timeout=0.5, max_workers=4)
    hosts = discovery.discover("127.0.0.1/32")
    assert len(hosts) == 1
    assert hosts[0].address == "127.0.0.1"
    assert hosts[0].is_alive is True
