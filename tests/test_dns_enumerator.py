import pytest

pytest.importorskip("dns.resolver")

import dns.exception

from reconx.scanners.dns_enumerator import DnsEnumerator


class FakeAnswer:
    def __init__(self, text: str):
        self._text = text

    def to_text(self) -> str:
        return self._text


def test_empty_wordlist_returns_no_subdomains():
    enumerator = DnsEnumerator()
    assert enumerator.bruteforce_subdomains("lab.local", []) == []


def test_lookup_records_collects_answers(monkeypatch):
    enumerator = DnsEnumerator()

    def fake_resolve(name, record_type):
        if record_type == "A":
            return [FakeAnswer("192.168.56.10")]
        raise dns.exception.DNSException()

    monkeypatch.setattr(enumerator._resolver, "resolve", fake_resolve)
    records = enumerator.lookup_records("lab.local", ("A", "MX"))
    assert len(records) == 1
    assert records[0].record_type == "A"
    assert records[0].value == "192.168.56.10"


def test_bruteforce_finds_resolving_subdomain(monkeypatch):
    enumerator = DnsEnumerator()

    def fake_resolve(name, record_type):
        if name == "www.lab.local" and record_type == "A":
            return [FakeAnswer("192.168.56.10")]
        raise dns.exception.DNSException()

    monkeypatch.setattr(enumerator._resolver, "resolve", fake_resolve)
    found = enumerator.bruteforce_subdomains("lab.local", ["www", "mail"])
    assert [item.name for item in found] == ["www.lab.local"]
    assert found[0].addresses == ["192.168.56.10"]
