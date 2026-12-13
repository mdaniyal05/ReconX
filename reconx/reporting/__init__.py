from __future__ import annotations

from pathlib import Path

from reconx.core.exceptions import ReconXError
from reconx.core.models import Assessment

SUPPORTED_FORMATS = ("json", "markdown", "html")
FILE_EXTENSIONS = {"json": ".json", "markdown": ".md", "html": ".html"}


def render_report(assessment: Assessment, report_format: str) -> str:
    normalized = report_format.strip().lower()
    if normalized == "json":
        from reconx.reporting.json_reporter import render

        return render(assessment)
    if normalized in ("markdown", "md"):
        from reconx.reporting.markdown_reporter import render

        return render(assessment)
    if normalized == "html":
        from reconx.reporting.html_reporter import render

        return render(assessment)
    raise ReconXError(
        f"Unsupported report format '{report_format}'. Choose one of: {', '.join(SUPPORTED_FORMATS)}."
    )


def write_report(assessment: Assessment, report_format: str, path: Path) -> Path:
    content = render_report(assessment, report_format)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
