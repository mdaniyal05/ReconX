from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Mapping

from reconx.core.exceptions import ReconXError
from reconx.core.models import SecurityHeaderFinding, Severity, WebFinding, WebPathFinding

try:
    import requests
except ImportError:
    requests = None

ProgressCallback = Callable[[int, int], None]

SECURITY_HEADERS = [
    ("Content-Security-Policy", Severity.MEDIUM, "Define a Content-Security-Policy to restrict resource origins."),
    ("Strict-Transport-Security", Severity.MEDIUM, "Send Strict-Transport-Security to enforce HTTPS."),
    ("X-Frame-Options", Severity.LOW, "Set X-Frame-Options or a frame-ancestors policy to prevent clickjacking."),
    ("X-Content-Type-Options", Severity.LOW, "Set X-Content-Type-Options: nosniff."),
    ("Referrer-Policy", Severity.LOW, "Set a Referrer-Policy to control referrer leakage."),
    ("Permissions-Policy", Severity.LOW, "Set a Permissions-Policy to limit powerful browser features."),
]

SENSITIVE_PATHS = [
    (".git/HEAD", Severity.HIGH, "Exposed Git repository metadata."),
    (".git/config", Severity.HIGH, "Exposed Git configuration."),
    (".env", Severity.HIGH, "Exposed environment file may leak secrets."),
    (".htaccess", Severity.MEDIUM, "Exposed Apache access configuration."),
    ("web.config", Severity.MEDIUM, "Exposed IIS configuration."),
    ("backup.zip", Severity.MEDIUM, "Exposed backup archive."),
    ("database.sql", Severity.HIGH, "Exposed database dump."),
    (".DS_Store", Severity.LOW, "Exposed macOS directory index."),
    ("phpinfo.php", Severity.MEDIUM, "Exposed PHP configuration page."),
    ("server-status", Severity.LOW, "Exposed Apache server-status page."),
]

INTERESTING_STATUS_CODES = {200, 201, 202, 203, 204, 206, 301, 302, 307, 308, 401, 403, 405, 500}
ACCESSIBLE_STATUS_CODES = {200, 206}


def analyze_security_headers(headers: Mapping[str, str]) -> list[SecurityHeaderFinding]:
    lower_headers = {key.lower(): value for key, value in headers.items()}
    findings: list[SecurityHeaderFinding] = []
    for name, severity, recommendation in SECURITY_HEADERS:
        value = lower_headers.get(name.lower())
        if value:
            findings.append(SecurityHeaderFinding(header=name, present=True, value=value))
        else:
            findings.append(
                SecurityHeaderFinding(
                    header=name, present=False, severity=severity, recommendation=recommendation
                )
            )
    server = lower_headers.get("server")
    if server:
        findings.append(
            SecurityHeaderFinding(
                header="Server",
                present=True,
                value=server,
                recommendation="Consider suppressing the Server banner to reduce information disclosure.",
            )
        )
    return findings


def classify_response(url: str, status_code: int, content_length: int | None) -> WebPathFinding | None:
    if status_code not in INTERESTING_STATUS_CODES:
        return None
    severity = Severity.INFO
    note = "accessible"
    if status_code in (401, 403):
        note = "access restricted"
        severity = Severity.LOW
    elif status_code in (301, 302, 307, 308):
        note = "redirect"
    elif status_code == 405:
        note = "method not allowed"
    elif status_code == 500:
        note = "server error"
        severity = Severity.LOW
    return WebPathFinding(
        url=url, status_code=status_code, content_length=content_length, note=note, severity=severity
    )


def normalize_base_url(base_url: str) -> str:
    base = base_url.strip()
    if not base.startswith(("http://", "https://")):
        base = "http://" + base
    if not base.endswith("/"):
        base += "/"
    return base


def join_url(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


class WebEnumerator:
    def __init__(
        self,
        request_timeout: float = 5.0,
        max_workers: int = 20,
        user_agent: str = "ReconX/0.1",
        verify_tls: bool = False,
    ):
        if requests is None:
            raise ReconXError("Web enumeration requires the 'requests' package. Install requirements.txt.")
        self.request_timeout = request_timeout
        self.max_workers = max_workers
        self.verify_tls = verify_tls
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": user_agent})
        if not verify_tls:
            try:
                requests.packages.urllib3.disable_warnings()
            except Exception:
                pass

    def enumerate(
        self,
        base_url: str,
        wordlist: list[str],
        progress_callback: ProgressCallback | None = None,
    ) -> WebFinding:
        base = normalize_base_url(base_url)
        finding = WebFinding(base_url=base)

        root_response = self._request(base)
        if root_response is not None:
            finding.status_code = root_response.status_code
            finding.server = root_response.headers.get("Server")
            finding.header_findings = analyze_security_headers(root_response.headers)

        finding.exposed_files = self._check_sensitive_paths(base)
        finding.discovered_paths = self._discover_paths(base, wordlist, progress_callback)
        return finding

    def _request(self, url: str):
        try:
            return self._session.get(
                url, timeout=self.request_timeout, allow_redirects=False, verify=self.verify_tls
            )
        except requests.RequestException:
            return None

    @staticmethod
    def _content_length(response) -> int | None:
        try:
            return len(response.content)
        except Exception:
            return None

    def _check_sensitive_paths(self, base: str) -> list[WebPathFinding]:
        findings: list[WebPathFinding] = []
        for path, severity, note in SENSITIVE_PATHS:
            url = join_url(base, path)
            response = self._request(url)
            if response is None:
                continue
            if response.status_code in ACCESSIBLE_STATUS_CODES:
                findings.append(
                    WebPathFinding(
                        url=url,
                        status_code=response.status_code,
                        content_length=self._content_length(response),
                        note=note,
                        severity=severity,
                    )
                )
        return findings

    def _discover_paths(
        self,
        base: str,
        wordlist: list[str],
        progress_callback: ProgressCallback | None,
    ) -> list[WebPathFinding]:
        words = [word.strip() for word in wordlist if word.strip()]
        results: list[WebPathFinding] = []
        total = len(words)
        if total == 0:
            return results

        completed = 0
        worker_count = min(self.max_workers, total)
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            future_to_word = {
                executor.submit(self._probe_path, base, word): word for word in words
            }
            for future in as_completed(future_to_word):
                completed += 1
                if progress_callback:
                    progress_callback(completed, total)
                outcome = future.result()
                if outcome is not None:
                    results.append(outcome)

        results.sort(key=lambda finding: finding.url)
        return results

    def _probe_path(self, base: str, word: str) -> WebPathFinding | None:
        url = join_url(base, word)
        response = self._request(url)
        if response is None:
            return None
        return classify_response(url, response.status_code, self._content_length(response))
