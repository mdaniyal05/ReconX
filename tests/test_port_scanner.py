import pytest

from reconx.core.exceptions import ConfigError
from reconx.core.models import PortState
from reconx.scanners.port_scanner import PortScanner, parse_port_specification

TOP_SAMPLE = [22, 80, 443]


def test_top_keyword_returns_top_list():
    assert parse_port_specification("top100", TOP_SAMPLE) == [22, 80, 443]


def test_explicit_list():
    assert parse_port_specification("443,22,80", TOP_SAMPLE) == [22, 80, 443]


def test_range_expands():
    assert parse_port_specification("80-82", TOP_SAMPLE) == [80, 81, 82]


def test_reversed_range_is_normalized():
    assert parse_port_specification("82-80", TOP_SAMPLE) == [80, 81, 82]


def test_all_keyword():
    ports = parse_port_specification("all", TOP_SAMPLE)
    assert ports[0] == 1 and ports[-1] == 65535 and len(ports) == 65535


def test_invalid_token_raises():
    with pytest.raises(ConfigError):
        parse_port_specification("http", TOP_SAMPLE)


def test_out_of_range_raises():
    with pytest.raises(ConfigError):
        parse_port_specification("70000", TOP_SAMPLE)


def test_open_port_detected(listening_port, closed_port):
    scanner = PortScanner(connect_timeout=0.5, max_workers=10)
    findings = scanner.scan("127.0.0.1", [listening_port, closed_port])
    found_ports = {finding.port for finding in findings}
    assert listening_port in found_ports
    assert closed_port not in found_ports
    assert all(finding.state is PortState.OPEN for finding in findings)


def test_probe_states(listening_port, closed_port):
    scanner = PortScanner(connect_timeout=0.5)
    assert scanner.probe("127.0.0.1", listening_port) is PortState.OPEN
    assert scanner.probe("127.0.0.1", closed_port) in (PortState.CLOSED, PortState.FILTERED)
