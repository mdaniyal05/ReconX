from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from reconx.core.exceptions import ReconXError
from reconx.core.models import DnsFinding, DnsRecord, SubdomainFinding

try:
    import dns.exception
    import dns.resolver
except ImportError:
    dns = None

ProgressCallback = Callable[[int, int], None]

DEFAULT_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")


class DnsEnumerator:
    def __init__(
        self,
        timeout: float = 3.0,
        max_workers: int = 20,
        nameservers: list[str] | None = None,
    ):
        if dns is None:
            raise ReconXError("DNS enumeration requires the 'dnspython' package. Install requirements.txt.")
        self.timeout = timeout
        self.max_workers = max_workers
        self._resolver = dns.resolver.Resolver()
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout
        if nameservers:
            self._resolver.nameservers = nameservers

    def lookup_records(
        self,
        domain: str,
        record_types: tuple[str, ...] = DEFAULT_RECORD_TYPES,
    ) -> list[DnsRecord]:
        records: list[DnsRecord] = []
        for record_type in record_types:
            try:
                answers = self._resolver.resolve(domain, record_type)
            except dns.exception.DNSException:
                continue
            for item in answers:
                records.append(
                    DnsRecord(record_type=record_type, name=domain, value=item.to_text())
                )
        return records

    def _resolve_host(self, fqdn: str) -> tuple[str, list[str]]:
        addresses: list[str] = []
        for record_type in ("A", "AAAA"):
            try:
                answers = self._resolver.resolve(fqdn, record_type)
            except dns.exception.DNSException:
                continue
            addresses.extend(item.to_text() for item in answers)
        return fqdn, addresses

    def bruteforce_subdomains(
        self,
        domain: str,
        wordlist: list[str],
        progress_callback: ProgressCallback | None = None,
    ) -> list[SubdomainFinding]:
        words = [word.strip() for word in wordlist if word.strip()]
        found: list[SubdomainFinding] = []
        total = len(words)
        if total == 0:
            return found

        completed = 0
        worker_count = min(self.max_workers, total)
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            future_to_word = {
                executor.submit(self._resolve_host, f"{word}.{domain}"): word for word in words
            }
            for future in as_completed(future_to_word):
                completed += 1
                if progress_callback:
                    progress_callback(completed, total)
                name, addresses = future.result()
                if addresses:
                    found.append(SubdomainFinding(name=name, addresses=addresses))

        found.sort(key=lambda finding: finding.name)
        return found

    def enumerate(
        self,
        domain: str,
        wordlist: list[str],
        record_types: tuple[str, ...] = DEFAULT_RECORD_TYPES,
        progress_callback: ProgressCallback | None = None,
    ) -> DnsFinding:
        finding = DnsFinding(domain=domain)
        finding.records = self.lookup_records(domain, record_types)
        finding.subdomains = self.bruteforce_subdomains(domain, wordlist, progress_callback)
        return finding
